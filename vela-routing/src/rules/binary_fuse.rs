//! Compact, zero-dependency 16-bit Binary Fuse Filter (Graf & Lemire, ACM JEA 2022).
//!
//! Achieves ~18 bits/key (~220 KiB for 100k exact domains) with ~0.0015% false-positive rate
//! and O(1) lookup (3 array reads + 2 XORs, zero pointer chasing, zero false negatives).

/// Fast splitmix64 finalizer for hashing domain strings / keys into 64-bit fingerprints.
#[inline]
pub fn hash_str_64(s: &str) -> u64 {
    // FNV-1a 64-bit seeded + splitmix64 avalanche for uniform 64-bit distribution.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    mix64(h)
}

#[inline]
fn mix64(mut k: u64) -> u64 {
    k ^= k >> 33;
    k = k.wrapping_mul(0xff51_afd7_ed55_8ccd);
    k ^= k >> 33;
    k = k.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    k ^ (k >> 33)
}

#[inline]
fn hash_with_seed(key: u64, seed: u64) -> u64 {
    mix64(key.wrapping_add(seed))
}

#[inline]
fn fingerprint16(hash: u64) -> u16 {
    (hash ^ (hash >> 32)) as u16
}

/// 3-wise Binary Fuse Filter with 16-bit fingerprints.
#[derive(Clone, Debug)]
pub struct BinaryFuse16 {
    seed: u64,
    segment_length: u32,
    segment_length_mask: u32,
    segment_count_length: u32,
    fingerprints: Box<[u16]>,
}

impl BinaryFuse16 {
    /// Build a 16-bit Binary Fuse Filter from pre-hashed 64-bit keys.
    /// Returns `None` if construction fails after retries (caller safely falls back to exact map).
    pub fn build(keys: &[u64]) -> Option<Self> {
        let size = keys.len();
        if size == 0 {
            return None;
        }
        let arity: u32 = 3;
        let segment_length = calculate_segment_length(arity, size);
        let segment_length_mask = segment_length - 1;
        let size_factor = calculate_size_factor(arity, size);
        let capacity = if size <= 1 {
            0usize
        } else {
            ((size as f64) * size_factor).round() as usize
        };
        let init_segment_count = capacity
            .div_ceil(segment_length as usize)
            .max(arity as usize);
        let array_length = (init_segment_count * segment_length as usize).max(3);
        let segment_count = (array_length / segment_length as usize).max(arity as usize);
        let segment_count_length =
            ((segment_count - (arity as usize) + 1) * segment_length as usize) as u32;
        if segment_count_length == 0 {
            return None;
        }

        let mut fingerprints = vec![0u16; array_length].into_boxed_slice();
        let mut reverse_order = vec![0u64; size + 1];
        let mut reverse_h = vec![0u8; size];
        let mut alone = vec![0u32; array_length];
        let mut t2count = vec![0u8; array_length];
        let mut t2hash = vec![0u64; array_length];
        let mut start_pos = [0usize; 1 << 16];

        let mut rng_state: u64 = 0x726b_2b9d_438b_9d4d;
        for _attempt in 0..32 {
            rng_state = mix64(rng_state.wrapping_add(0x9e37_79b9_7f4a_7c15));
            let seed = rng_state;

            t2count.fill(0);
            t2hash.fill(0);
            reverse_order[size] = 1;

            // Counting-sort keys into segments for better locality and deduplication guard.
            let seg_buckets = segment_count.min(start_pos.len());
            for s in &mut start_pos[..seg_buckets] {
                *s = 0;
            }
            for &key in keys {
                let h = hash_with_seed(key, seed);
                let seg = ((h >> 32) as usize * seg_buckets) >> 32;
                start_pos[seg] += 1;
            }
            let mut sum = 0usize;
            for s in &mut start_pos[..seg_buckets] {
                let count = *s;
                *s = sum;
                sum += count;
            }
            for &key in keys {
                let h = hash_with_seed(key, seed);
                let seg = ((h >> 32) as usize * seg_buckets) >> 32;
                let idx = start_pos[seg];
                start_pos[seg] = idx + 1;
                reverse_order[idx] = h;
            }

            let mut overflow = false;
            for &h in &reverse_order[..size] {
                let (h0, h1, h2) =
                    hash_indices(h, segment_length, segment_length_mask, segment_count_length);
                for idx in [h0, h1, h2] {
                    t2hash[idx] ^= h;
                    let c = t2count[idx].wrapping_add(4);
                    t2count[idx] = c;
                    if c < 4 {
                        overflow = true;
                        break;
                    }
                }
                if overflow {
                    break;
                }
            }
            if overflow {
                continue;
            }

            let mut qsize = 0usize;
            for (i, &c) in t2count.iter().enumerate() {
                if (c >> 2) == 1 {
                    alone[qsize] = i as u32;
                    qsize += 1;
                }
            }

            let mut stack_size = 0usize;
            while qsize > 0 {
                qsize -= 1;
                let index = alone[qsize] as usize;
                if (t2count[index] >> 2) == 1 {
                    let h = t2hash[index];
                    let (h0, h1, h2) =
                        hash_indices(h, segment_length, segment_length_mask, segment_count_length);
                    let found = if index == h0 {
                        0u8
                    } else if index == h1 {
                        1u8
                    } else {
                        2u8
                    };
                    reverse_h[stack_size] = found;
                    reverse_order[stack_size] = h;
                    stack_size += 1;
                    for (slot_idx, idx) in [h0, h1, h2].into_iter().enumerate() {
                        if slot_idx as u8 == found {
                            t2count[idx] = 0;
                            continue;
                        }
                        t2hash[idx] ^= h;
                        t2count[idx] = t2count[idx].wrapping_sub(4);
                        if (t2count[idx] >> 2) == 1 {
                            alone[qsize] = idx as u32;
                            qsize += 1;
                        }
                    }
                }
            }

            if stack_size != size {
                continue;
            }

            fingerprints.fill(0);
            for i in (0..size).rev() {
                let h = reverse_order[i];
                let fp = fingerprint16(h);
                let (h0, h1, h2) =
                    hash_indices(h, segment_length, segment_length_mask, segment_count_length);
                match reverse_h[i] {
                    0 => fingerprints[h0] = fp ^ fingerprints[h1] ^ fingerprints[h2],
                    1 => fingerprints[h1] = fp ^ fingerprints[h0] ^ fingerprints[h2],
                    _ => fingerprints[h2] = fp ^ fingerprints[h0] ^ fingerprints[h1],
                }
            }

            return Some(Self {
                seed,
                segment_length,
                segment_length_mask,
                segment_count_length,
                fingerprints,
            });
        }
        None
    }

    #[inline]
    pub fn contains_hash(&self, key: u64) -> bool {
        let h = hash_with_seed(key, self.seed);
        let fp = fingerprint16(h);
        let (h0, h1, h2) = hash_indices(
            h,
            self.segment_length,
            self.segment_length_mask,
            self.segment_count_length,
        );
        // SAFETY: `hash_indices` always produces indices strictly inside `fingerprints.len()`.
        let actual = self.fingerprints[h0] ^ self.fingerprints[h1] ^ self.fingerprints[h2];
        actual == fp
    }

    #[inline]
    pub fn memory_bytes(&self) -> usize {
        self.fingerprints.len() * std::mem::size_of::<u16>()
    }
}

#[inline]
fn hash_indices(
    hash: u64,
    segment_length: u32,
    segment_length_mask: u32,
    segment_count_length: u32,
) -> (usize, usize, usize) {
    let hi = ((u128::from(hash) * u128::from(segment_count_length)) >> 64) as u32;
    let h0 = hi;
    let mut h1 = h0 + segment_length;
    let mut h2 = h1 + segment_length;
    h1 ^= ((hash >> 18) as u32) & segment_length_mask;
    h2 ^= (hash as u32) & segment_length_mask;
    (h0 as usize, h1 as usize, h2 as usize)
}

fn calculate_segment_length(arity: u32, size: usize) -> u32 {
    if size == 0 {
        return 4;
    }
    if arity == 3 {
        let exp = (((size as f64).ln() / 3.33_f64.ln() + 2.25).floor() as u32).clamp(2, 18);
        1u32 << exp
    } else {
        let exp = (((size as f64).ln() / 2.91_f64.ln() - 0.5).floor() as u32).clamp(2, 18);
        1u32 << exp
    }
}

fn calculate_size_factor(arity: u32, size: usize) -> f64 {
    if arity == 3 {
        let factor = 1.125_f64.max(0.875 + 0.25 * 1_000_000_f64.ln() / (size.max(2) as f64).ln());
        factor.min(2.5)
    } else {
        let factor = 1.075_f64.max(0.77 + 0.305 * 600_000_f64.ln() / (size.max(2) as f64).ln());
        factor.min(2.5)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_fuse16_has_zero_false_negatives_and_low_fpr() {
        let keys: Vec<u64> = (0..20_000u64)
            .map(|i| hash_str_64(&format!("sub{i}.example-{}.com", i % 97)))
            .collect();
        let filter = BinaryFuse16::build(&keys).expect("filter build should succeed");

        for &k in &keys {
            assert!(filter.contains_hash(k), "false negative detected");
        }

        let mut fps = 0usize;
        for i in 0..50_000u64 {
            let probe = hash_str_64(&format!("miss-{i}.nonexistent.invalid"));
            if filter.contains_hash(probe) {
                fps += 1;
            }
        }
        // Expected ~0.0015% (~0.75 hits in 50,000); allow generous bound < 0.05%.
        assert!(fps < 25, "unexpectedly high false positives: {fps}");
        // 20k keys * ~18 bits/key ~= 45 KiB (< 75 KiB even with small-set overhead).
        assert!(filter.memory_bytes() < 75 * 1024);
    }

    #[test]
    #[ignore = "release microbenchmark"]
    fn bench_binary_fuse16_100k_domains() {
        use std::collections::HashSet;
        use std::hint::black_box;
        use std::time::Instant;

        let domains: Vec<String> = (0..100_000u64)
            .map(|i| format!("host-{i}.svc-{}.example.com", i % 251))
            .collect();
        let keys: Vec<u64> = domains.iter().map(|d| hash_str_64(d)).collect();

        let t_build = Instant::now();
        let filter = BinaryFuse16::build(&keys).expect("build 100k BinaryFuse16");
        let build_ms = t_build.elapsed().as_secs_f64() * 1e3;

        let set: HashSet<String> = domains.iter().cloned().collect();
        let set_mem_est: usize = domains
            .iter()
            .map(|s| s.capacity() + std::mem::size_of::<String>())
            .sum();

        let miss_domains: Vec<String> = (0..100_000u64)
            .map(|i| format!("miss-{i}.other-{}.invalid", i % 251))
            .collect();
        let miss_keys: Vec<u64> = miss_domains.iter().map(|d| hash_str_64(d)).collect();

        let iters = 10usize;
        let total_ops = iters * keys.len();

        let t0 = Instant::now();
        let mut hits = 0usize;
        for _ in 0..iters {
            for &k in &keys {
                if filter.contains_hash(black_box(k)) {
                    hits += 1;
                }
            }
        }
        let bf_hit_ns = t0.elapsed().as_nanos() as f64 / total_ops as f64;
        assert_eq!(hits, total_ops);

        let t1 = Instant::now();
        let mut fps = 0usize;
        for _ in 0..iters {
            for &k in &miss_keys {
                if filter.contains_hash(black_box(k)) {
                    fps += 1;
                }
            }
        }
        let bf_miss_ns = t1.elapsed().as_nanos() as f64 / total_ops as f64;

        let t2 = Instant::now();
        let mut set_hits = 0usize;
        for _ in 0..iters {
            for d in &domains {
                if set.contains(black_box(d.as_str())) {
                    set_hits += 1;
                }
            }
        }
        let hashset_hit_ns = t2.elapsed().as_nanos() as f64 / total_ops as f64;
        assert_eq!(set_hits, total_ops);

        let t3 = Instant::now();
        let mut set_miss = 0usize;
        for _ in 0..iters {
            for d in &miss_domains {
                if set.contains(black_box(d.as_str())) {
                    set_miss += 1;
                }
            }
        }
        let hashset_miss_ns = t3.elapsed().as_nanos() as f64 / total_ops as f64;
        assert_eq!(set_miss, 0);

        let bits_per_key = (filter.memory_bytes() as f64 * 8.0) / keys.len() as f64;
        let fpr_pct = (fps as f64 / total_ops as f64) * 100.0;
        println!(
            "BENCH_BINARY_FUSE16 keys=100000 build_ms={build_ms:.2} bf_bytes={} ({bits_per_key:.2} b/key) hashset_est_bytes={set_mem_est} bf_hit_ns={bf_hit_ns:.2} bf_miss_ns={bf_miss_ns:.2} hashset_hit_ns={hashset_hit_ns:.2} hashset_miss_ns={hashset_miss_ns:.2} fpr_pct={fpr_pct:.4}%",
            filter.memory_bytes()
        );
    }
}
