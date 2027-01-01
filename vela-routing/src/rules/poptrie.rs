//! Compact IPv4 bitmap-compressed lookup table (Poptrie / DIR-16-8-8 style).
//!
//! Uses a flat 65,536-entry /16 L1 table (128 KiB, fits inside L2/L3 cache) for O(1) single-read
//! matching of all prefixes `<= /16`, and compact 256-bit (4x u64) bitmap-compressed L2/L3 blocks
//! indexed via hardware `POPCNT` (`u64::count_ones`) for `/17../32` prefixes.

use std::net::Ipv4Addr;

use cidr::Ipv4Cidr;

const L1_FLAG_DIRECT: u32 = 0x8000_0000;
const L1_VALUE_MASK: u32 = 0x7fff_ffff;

/// Compact 256-way node using four 64-bit bitmaps (`POPCNT` offset indexing).
#[derive(Clone, Debug, Default)]
struct BitmapBlock256 {
    /// Bit `i` is 1 when slot `i` resolves directly to a leaf value (in `leaves`).
    leaf_bitmap: [u64; 4],
    /// Bit `i` is 1 when slot `i` points to a child `BitmapBlock256` (in `children`).
    child_bitmap: [u64; 4],
    /// Direct values stored in popcount order for `leaf_bitmap`.
    leaves: Vec<u16>,
    /// Indices into `PoptrieV4::blocks` stored in popcount order for `child_bitmap`.
    children: Vec<u32>,
}

impl BitmapBlock256 {
    #[inline]
    fn bit_pos(idx: u8) -> (usize, u64) {
        ((idx >> 6) as usize, 1u64 << (idx & 63))
    }

    #[inline]
    fn popcount_rank(bitmap: &[u64; 4], idx: u8) -> usize {
        let word = (idx >> 6) as usize;
        let bit = idx & 63;
        let mut rank = 0usize;
        for w in 0..word {
            rank += bitmap[w].count_ones() as usize;
        }
        let mask = (1u64 << bit) - 1;
        rank + (bitmap[word] & mask).count_ones() as usize
    }

    #[inline]
    fn lookup(&self, idx: u8) -> BlockLookup {
        let (w, bit) = Self::bit_pos(idx);
        if (self.child_bitmap[w] & bit) != 0 {
            let rank = Self::popcount_rank(&self.child_bitmap, idx);
            return BlockLookup::Child(self.children[rank]);
        }
        if (self.leaf_bitmap[w] & bit) != 0 {
            let rank = Self::popcount_rank(&self.leaf_bitmap, idx);
            return BlockLookup::Leaf(self.leaves[rank]);
        }
        BlockLookup::None
    }
}

#[derive(Clone, Copy)]
enum BlockLookup {
    None,
    Leaf(u16),
    Child(u32),
}

/// Immutable IPv4 longest-prefix-match table storing compact `u16` values (`0` = no match).
#[derive(Clone, Debug)]
pub struct PoptrieV4 {
    /// Top 16 bits flat lookup:
    /// - if `(entry & L1_FLAG_DIRECT) != 0`: leaf value = `entry & L1_VALUE_MASK` (0 = miss)
    /// - else: index into `blocks[entry as usize]` for octets 2 and 3.
    l1: Box<[u32; 65_536]>,
    blocks: Vec<BitmapBlock256>,
}

impl PoptrieV4 {
    /// Build a compressed `PoptrieV4` from `(cidr, value)` pairs where `value` is in `1..=0x7fff`.
    /// Longest prefix wins; ties are broken by last-inserted entry.
    pub fn build(entries: &[(Ipv4Cidr, u16)]) -> Self {
        let mut sorted: Vec<(u32, u8, u16)> = entries
            .iter()
            .filter(|(_, v)| *v != 0 && *v <= 0x7fff)
            .map(|(c, v)| (u32::from(c.first_address()), c.network_length(), *v))
            .collect();
        // Sort shortest prefix first so longer prefixes overwrite shorter ones naturally.
        sorted.sort_by_key(|&(_, len, _)| len);

        let mut l1_default = vec![0u16; 65_536];
        let mut l1_needs_sub = vec![false; 65_536];

        // First pass: apply all <= /16 prefixes directly onto L1 and mark /17../32 buckets.
        for &(net, len, val) in &sorted {
            if len <= 16 {
                let start = (net >> 16) as usize;
                let count = 1usize << (16 - len);
                for slot in &mut l1_default[start..start + count] {
                    *slot = val;
                }
            } else {
                l1_needs_sub[(net >> 16) as usize] = true;
            }
        }

        // Group > /16 entries by their /16 bucket.
        let mut per_bucket: Vec<(usize, Vec<(u32, u8, u16)>)> = Vec::new();
        let mut bucket_index = vec![usize::MAX; 65_536];
        for &(net, len, val) in &sorted {
            if len > 16 {
                let b = (net >> 16) as usize;
                let pos = if bucket_index[b] == usize::MAX {
                    let idx = per_bucket.len();
                    bucket_index[b] = idx;
                    per_bucket.push((b, Vec::new()));
                    idx
                } else {
                    bucket_index[b]
                };
                per_bucket[pos].1.push((net, len, val));
            }
        }

        let mut l1 = Box::new([L1_FLAG_DIRECT; 65_536]);
        for i in 0..65_536 {
            l1[i] = L1_FLAG_DIRECT | (u32::from(l1_default[i]) & L1_VALUE_MASK);
        }

        let mut blocks: Vec<BitmapBlock256> = Vec::new();
        for (bucket, sub_entries) in per_bucket {
            let base_val = l1_default[bucket];
            let mut l2_vals = [base_val; 256];
            let mut l2_needs_l3 = [false; 256];
            for &(net, len, val) in &sub_entries {
                if len <= 24 {
                    let start = ((net >> 8) & 0xff) as usize;
                    let count = 1usize << (24 - len);
                    for slot in &mut l2_vals[start..start + count] {
                        *slot = val;
                    }
                } else {
                    l2_needs_l3[((net >> 8) & 0xff) as usize] = true;
                }
            }

            // Build L3 blocks for any /25../32 entries under this /16 bucket.
            let mut l3_block_for_o2 = [u32::MAX; 256];
            for o2 in 0..256usize {
                if !l2_needs_l3[o2] {
                    continue;
                }
                let mut l3_vals = [l2_vals[o2]; 256];
                for &(net, len, val) in &sub_entries {
                    if len > 24 && (((net >> 8) & 0xff) as usize) == o2 {
                        let start = (net & 0xff) as usize;
                        let count = 1usize << (32 - len);
                        for slot in &mut l3_vals[start..start + count] {
                            *slot = val;
                        }
                    }
                }
                let blk = compress_leaf_block(&l3_vals);
                let blk_id = blocks.len() as u32;
                blocks.push(blk);
                l3_block_for_o2[o2] = blk_id;
            }

            let l2_blk = compress_mixed_block(&l2_vals, &l3_block_for_o2);
            let l2_id = blocks.len();
            assert!(
                l2_id < (L1_FLAG_DIRECT as usize),
                "poptrie block table overflow"
            );
            blocks.push(l2_blk);
            l1[bucket] = l2_id as u32;
        }

        Self { l1, blocks }
    }

    /// Lookup an IPv4 address in O(1) (1..3 array accesses). Returns `None` when value is `0`.
    #[inline]
    pub fn lookup(&self, ip: Ipv4Addr) -> Option<u16> {
        let raw = u32::from(ip);
        let entry = self.l1[(raw >> 16) as usize];
        if (entry & L1_FLAG_DIRECT) != 0 {
            let v = (entry & L1_VALUE_MASK) as u16;
            return (v != 0).then_some(v);
        }
        let l2 = &self.blocks[entry as usize];
        match l2.lookup(((raw >> 8) & 0xff) as u8) {
            BlockLookup::None => None,
            BlockLookup::Leaf(v) => (v != 0).then_some(v),
            BlockLookup::Child(l3_idx) => {
                match self.blocks[l3_idx as usize].lookup((raw & 0xff) as u8) {
                    BlockLookup::Leaf(v) if v != 0 => Some(v),
                    _ => None,
                }
            }
        }
    }

    #[inline]
    pub fn matches(&self, ip: Ipv4Addr) -> bool {
        self.lookup(ip).is_some()
    }

    /// Export raw L1 `/16` flat table for direct Linux BPF `ARRAY` map upload (when all prefixes <= /16
    /// or paired with L2 lookup).
    pub fn l1_raw(&self) -> &[u32; 65_536] {
        &self.l1
    }
}

fn compress_leaf_block(vals: &[u16; 256]) -> BitmapBlock256 {
    let mut blk = BitmapBlock256::default();
    for (i, &v) in vals.iter().enumerate() {
        if v != 0 {
            let (w, bit) = BitmapBlock256::bit_pos(i as u8);
            blk.leaf_bitmap[w] |= bit;
            blk.leaves.push(v);
        }
    }
    blk
}

fn compress_mixed_block(vals: &[u16; 256], children: &[u32; 256]) -> BitmapBlock256 {
    let mut blk = BitmapBlock256::default();
    for i in 0..256 {
        let (w, bit) = BitmapBlock256::bit_pos(i as u8);
        if children[i] != u32::MAX {
            blk.child_bitmap[w] |= bit;
            blk.children.push(children[i]);
        } else if vals[i] != 0 {
            blk.leaf_bitmap[w] |= bit;
            blk.leaves.push(vals[i]);
        }
    }
    blk
}

#[cfg(test)]
mod tests {
    use super::*;
    use prefix_trie::PrefixMap;

    #[test]
    fn poptrie_v4_matches_prefix_trie_across_mixed_prefix_lengths() {
        let raw_rules: Vec<(&str, u16)> = vec![
            ("10.0.0.0/8", 1),
            ("10.0.2.0/23", 2),
            ("10.0.2.1/32", 3),
            ("172.16.0.0/12", 4),
            ("192.168.110.0/24", 5),
            ("192.168.110.128/25", 6),
            ("192.168.110.130/32", 7),
            ("1.1.1.0/24", 8),
            ("8.8.8.8/32", 9),
            ("203.0.113.0/26", 10),
        ];

        let mut reference = PrefixMap::<Ipv4Cidr, u16>::new();
        let mut entries = Vec::new();
        for (s, v) in raw_rules {
            let cidr: Ipv4Cidr = s.parse().unwrap();
            reference.insert(cidr, v);
            entries.push((cidr, v));
        }

        let poptrie = PoptrieV4::build(&entries);
        let probes = [
            "10.0.2.1",
            "10.0.2.2",
            "10.0.3.254",
            "10.0.4.1",
            "10.5.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "172.32.0.1",
            "192.168.110.1",
            "192.168.110.129",
            "192.168.110.130",
            "192.168.111.1",
            "1.1.1.1",
            "1.1.2.1",
            "8.8.8.8",
            "8.8.8.9",
            "203.0.113.63",
            "203.0.113.64",
            "114.114.114.114",
        ];
        for p in probes {
            let ip: Ipv4Addr = p.parse().unwrap();
            let expected = reference.get_lpm(&Ipv4Cidr::new_host(ip)).map(|(_, &v)| v);
            assert_eq!(poptrie.lookup(ip), expected, "mismatch for {ip}");
        }
    }

    #[test]
    fn poptrie_v4_handles_more_than_32768_slash24_blocks_without_drops() {
        // 40,000 distinct /16 buckets exceeds the old 0x8000 (32,768) u16 L1 limit.
        let mut entries = Vec::with_capacity(40_000);
        for i in 0..40_000u32 {
            let a = (i / 256) as u8;
            let b = (i % 256) as u8;
            let c = ((i * 3) % 256) as u8;
            let cidr = Ipv4Cidr::new(Ipv4Addr::new(a, b, c, 0), 24).unwrap();
            let val = ((i % 30_000) + 1) as u16;
            entries.push((cidr, val));
        }
        let poptrie = PoptrieV4::build(&entries);
        for &(cidr, expected_val) in &entries {
            let hit_ip = cidr.first_address();
            assert_eq!(
                poptrie.lookup(hit_ip),
                Some(expected_val),
                "dropped prefix {cidr}"
            );
            // Adjacent /24 in the same /16 must miss.
            let o = hit_ip.octets();
            let miss_ip = Ipv4Addr::new(o[0], o[1], o[2].wrapping_add(1), 1);
            assert_eq!(poptrie.lookup(miss_ip), None, "unexpected hit {miss_ip}");
        }
    }

    #[test]
    #[ignore = "release microbenchmark"]
    fn bench_poptrie_v4_10k_cidrs() {
        use std::hint::black_box;
        use std::time::Instant;

        let mut entries = Vec::with_capacity(10_000);
        let mut reference = PrefixMap::<Ipv4Cidr, u16>::new();
        for i in 0..10_000u32 {
            let a = ((i / 250) % 200) + 1;
            let b = (i % 250) + 1;
            let c = ((i * 7) % 254) as u8;
            let plen = match i % 5 {
                0 => 16,
                1 => 20,
                2 => 22,
                3 => 24,
                _ => 28,
            };
            let raw = Ipv4Addr::new(a as u8, b as u8, c, 0);
            let cidr = Ipv4Cidr::new(raw, plen).unwrap_or_else(|_| {
                let mask = if plen == 0 { 0 } else { !0u32 << (32 - plen) };
                Ipv4Cidr::new(Ipv4Addr::from(u32::from(raw) & mask), plen).unwrap()
            });
            let val = ((i % 4095) + 1) as u16;
            reference.insert(cidr, val);
            entries.push((cidr, val));
        }

        let t_build = Instant::now();
        let poptrie = PoptrieV4::build(&entries);
        let build_ms = t_build.elapsed().as_secs_f64() * 1e3;

        let probes: Vec<Ipv4Addr> = (0..100_000u32)
            .map(|i| {
                let x = i.wrapping_mul(0x9e37_79b9);
                Ipv4Addr::new(
                    ((x >> 24) as u8 % 220) + 1,
                    ((x >> 16) as u8 % 250) + 1,
                    (x >> 8) as u8,
                    x as u8,
                )
            })
            .collect();

        // Cross-check exact equivalence on first 2,000 probes
        for &ip in &probes[..2_000] {
            let expected = reference.get_lpm(&Ipv4Cidr::new_host(ip)).map(|(_, &v)| v);
            assert_eq!(poptrie.lookup(ip), expected, "mismatch for {ip}");
        }

        let iters = 20usize;
        let total = iters * probes.len();
        let t0 = Instant::now();
        let mut acc = 0u64;
        for _ in 0..iters {
            for &ip in &probes {
                acc = acc.wrapping_add(u64::from(poptrie.lookup(black_box(ip)).unwrap_or(0)));
            }
        }
        let poptrie_ns = t0.elapsed().as_nanos() as f64 / total as f64;

        let t1 = Instant::now();
        let mut acc2 = 0u64;
        for _ in 0..iters {
            for &ip in &probes {
                let host = Ipv4Cidr::new_host(black_box(ip));
                acc2 = acc2.wrapping_add(u64::from(
                    reference.get_lpm(&host).map(|(_, &v)| v).unwrap_or(0),
                ));
            }
        }
        let trie_ns = t1.elapsed().as_nanos() as f64 / total as f64;
        assert_eq!(acc, acc2);
        println!(
            "BENCH_POPTRIE_V4 cidrs=10000 build_ms={build_ms:.2} poptrie_ns={poptrie_ns:.2} prefix_trie_ns={trie_ns:.2} speedup={:.2}x",
            trie_ns / poptrie_ns
        );
    }
}
