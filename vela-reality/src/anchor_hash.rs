//! AnchorHash: O(1) Minimal-Disruption Consistent Hashing (Mendelson et al., IEEE/ACM ToN 2021).
//!
//! Used by `NativeL3ClientPool` to steer flows across parallel REALITY lanes without reshuffling
//! surviving flows when an individual lane reconnects or degrades.

const MAX_ANCHOR_BUCKETS: usize = 64;

#[inline]
fn hash_bucket(key: u64, bucket: u32) -> u64 {
    let mut x = key ^ (u64::from(bucket).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Compact fixed-capacity AnchorHash table (stack-friendly, O(1) amortized lookup & updates).
#[derive(Clone, Debug)]
pub struct AnchorHash {
    capacity: usize,
    /// `a[b] == 0` means bucket `b` is currently working; otherwise `a[b]` stores the working set
    /// size right after `b` was removed.
    a: [u16; MAX_ANCHOR_BUCKETS],
    /// Working set stack: active buckets sit in `w[0..working_len]`.
    w: [u16; MAX_ANCHOR_BUCKETS],
    /// Location of bucket `b` in `w`.
    l: [u16; MAX_ANCHOR_BUCKETS],
    /// Replacement bucket recorded when `b` was removed.
    k: [u16; MAX_ANCHOR_BUCKETS],
    /// Removed buckets stack (top = most recently removed).
    removed: [u16; MAX_ANCHOR_BUCKETS],
    removed_len: usize,
    working_len: usize,
}

impl AnchorHash {
    /// Initialize an AnchorHash with `capacity` buckets (`1..=64`), all initially active.
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(1, MAX_ANCHOR_BUCKETS);
        let mut w = [0u16; MAX_ANCHOR_BUCKETS];
        let mut l = [0u16; MAX_ANCHOR_BUCKETS];
        let mut k = [0u16; MAX_ANCHOR_BUCKETS];
        for i in 0..cap {
            w[i] = i as u16;
            l[i] = i as u16;
            k[i] = i as u16;
        }
        Self {
            capacity: cap,
            a: [0u16; MAX_ANCHOR_BUCKETS],
            w,
            l,
            k,
            removed: [0u16; MAX_ANCHOR_BUCKETS],
            removed_len: 0,
            working_len: cap,
        }
    }

    #[inline]
    pub fn working_count(&self) -> usize {
        self.working_len
    }

    #[inline]
    pub fn is_active(&self, bucket: usize) -> bool {
        bucket < self.capacity && self.a[bucket] == 0
    }

    /// Map a 64-bit flow hash to an active bucket index with minimal disruption
    /// (Algorithm 1 of Mendelson et al., IEEE/ACM ToN 2021).
    #[inline]
    pub fn get_bucket(&self, key: u64) -> Option<usize> {
        if self.working_len == 0 {
            return None;
        }
        let mut b = (hash_bucket(key, 0) % (self.capacity as u64)) as usize;
        while self.a[b] > 0 {
            let mut h = (hash_bucket(key, (b as u32) + 1) % u64::from(self.a[b])) as usize;
            while self.a[h] >= self.a[b] {
                h = self.k[h] as usize;
            }
            b = h;
        }
        Some(b)
    }

    /// Mark an active bucket as removed (O(1)); only flows mapped to `bucket` migrate.
    pub fn remove_bucket(&mut self, bucket: usize) -> bool {
        if bucket >= self.capacity || self.a[bucket] != 0 || self.working_len <= 1 {
            return false;
        }
        self.working_len -= 1;
        let n = self.working_len;
        self.a[bucket] = n as u16;
        let loc = self.l[bucket] as usize;
        let last_bucket = self.w[n] as usize;
        self.w[loc] = last_bucket as u16;
        self.l[last_bucket] = loc as u16;
        self.k[bucket] = last_bucket as u16;
        self.removed[self.removed_len] = bucket as u16;
        self.removed_len += 1;
        true
    }

    /// Restore a previously removed bucket (LIFO exact restore, or rebuild working set if out-of-order).
    pub fn restore_bucket(&mut self, bucket: usize) -> bool {
        if bucket >= self.capacity || self.a[bucket] == 0 {
            return false;
        }
        if self.removed_len > 0 && self.removed[self.removed_len - 1] as usize == bucket {
            self.removed_len -= 1;
            let n = self.working_len;
            let replacement = self.k[bucket] as usize;
            let loc = self.l[replacement] as usize;
            self.w[n] = replacement as u16;
            self.l[replacement] = n as u16;
            self.w[loc] = bucket as u16;
            self.l[bucket] = loc as u16;
            self.a[bucket] = 0;
            self.k[bucket] = bucket as u16;
            self.working_len += 1;
            return true;
        }
        // Out-of-order restoration: preserve current active set + restored bucket cleanly.
        let mut active = [false; MAX_ANCHOR_BUCKETS];
        for i in 0..self.capacity {
            active[i] = self.a[i] == 0 || i == bucket;
        }
        let mut rebuilt = Self::new(self.capacity);
        for i in (0..self.capacity).rev() {
            if !active[i] {
                rebuilt.remove_bucket(i);
            }
        }
        *self = rebuilt;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_hash_preserves_unaffected_flows_on_lane_removal() {
        let mut ah = AnchorHash::new(4);
        let flows: Vec<u64> = (1..=4000u64)
            .map(|i| i.wrapping_mul(0x517c_c1b7_2722_0a95))
            .collect();
        let before: Vec<usize> = flows.iter().map(|&f| ah.get_bucket(f).unwrap()).collect();

        assert!(ah.remove_bucket(2));
        assert_eq!(ah.working_count(), 3);

        let mut moved_from_other = 0usize;
        let mut moved_from_2 = 0usize;
        for (&f, &old_b) in flows.iter().zip(before.iter()) {
            let new_b = ah.get_bucket(f).unwrap();
            assert_ne!(new_b, 2);
            if old_b == 2 {
                moved_from_2 += 1;
            } else if new_b != old_b {
                moved_from_other += 1;
            }
        }
        assert!(moved_from_2 > 700, "bucket 2 should hold ~25% of flows");
        assert_eq!(moved_from_other, 0, "flows on healthy lanes must not move");

        assert!(ah.restore_bucket(2));
        for (&f, &old_b) in flows.iter().zip(before.iter()) {
            assert_eq!(ah.get_bucket(f).unwrap(), old_b);
        }

        // Verify multi-bucket removal in arbitrary orders terminates and hits only active buckets.
        let mut ah2 = AnchorHash::new(8);
        for rem in [0usize, 7, 3, 5, 1, 6, 2] {
            assert!(ah2.remove_bucket(rem));
            for &f in &flows[..500] {
                let b = ah2.get_bucket(f).unwrap();
                assert!(ah2.is_active(b), "selected inactive bucket {b}");
            }
        }
        assert_eq!(ah2.get_bucket(12345), Some(4));
        assert!(ah2.restore_bucket(0));
        assert!(ah2.is_active(0));
    }

    #[test]
    #[ignore = "release microbenchmark"]
    fn bench_anchor_hash_o1_and_disruption() {
        use std::hint::black_box;
        use std::time::Instant;

        let mut ah = AnchorHash::new(8);
        let flows: Vec<u64> = (0..100_000u64)
            .map(|i| i.wrapping_mul(0x517c_c1b7_2722_0a95))
            .collect();
        let before_ah: Vec<usize> = flows.iter().map(|&f| ah.get_bucket(f).unwrap()).collect();
        let before_mod: Vec<usize> = flows.iter().map(|&f| (f % 8) as usize).collect();

        ah.remove_bucket(3);
        let moved_ah = flows
            .iter()
            .zip(before_ah.iter())
            .filter(|&(&f, &old)| ah.get_bucket(f).unwrap() != old)
            .count();
        let moved_mod = flows
            .iter()
            .zip(before_mod.iter())
            .filter(|&(&f, &old)| (f % 7) as usize != old)
            .count();

        let iters = 50usize;
        let total = iters * flows.len();
        let t0 = Instant::now();
        let mut acc = 0usize;
        for _ in 0..iters {
            for &f in &flows {
                acc = acc.wrapping_add(ah.get_bucket(black_box(f)).unwrap());
            }
        }
        let ns_per_op = t0.elapsed().as_nanos() as f64 / total as f64;
        black_box(acc);
        println!(
            "BENCH_ANCHOR_HASH buckets=8->7 ns_per_op={ns_per_op:.2} anchor_disruption_pct={:.2}% modulo_disruption_pct={:.2}%",
            moved_ah as f64 * 100.0 / flows.len() as f64,
            moved_mod as f64 * 100.0 / flows.len() as f64,
        );
    }
}
