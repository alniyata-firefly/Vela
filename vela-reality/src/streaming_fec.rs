//! Sliding-window Random Linear Code (RLC) streaming FEC over GF(2^8) (RFC 8681 / Tambur NSDI 2023)
//! paired with an online Gilbert-Elliott two-state Markov burst-loss estimator.
//!
//! Unlike fixed-block Reed-Solomon codes, source packets are forwarded immediately with zero
//! encoding delay while repair packets linearly combine a rolling window `[base_seq .. next_seq)`.
//! Incremental Gaussian elimination recovers both isolated and multi-packet burst losses as soon
//! as received rank reaches the missing count, eliminating block-boundary recovery cliffs.

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;

/// Maximum sliding encoding window width (packets).
pub const MAX_RLC_WINDOW: usize = 32;

// ============================================================================
// GF(2^8) Arithmetic (Primitive Polynomial x^8 + x^4 + x^3 + x^2 + 1 = 0x11d)
// ============================================================================

struct Gf256Tables {
    exp: [u8; 512],
    log: [u8; 256],
}

const fn build_gf256_tables() -> Gf256Tables {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    Gf256Tables { exp, log }
}

static GF256: Gf256Tables = build_gf256_tables();

#[inline(always)]
pub(crate) fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF256.exp[GF256.log[a as usize] as usize + GF256.log[b as usize] as usize]
    }
}

#[inline(always)]
pub(crate) fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0);
    GF256.exp[255 - GF256.log[a as usize] as usize]
}

/// Compute `dst[i] ^= coeff * src[i]` over GF(2^8).
#[inline]
fn gf_mul_add_slice(dst: &mut [u8], src: &[u8], coeff: u8) {
    debug_assert_eq!(dst.len(), src.len());
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
        return;
    }
    let log_c = GF256.log[coeff as usize] as usize;
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        if s != 0 {
            *d ^= GF256.exp[log_c + GF256.log[s as usize] as usize];
        }
    }
}

/// Scale `dst[i] *= coeff` in place over GF(2^8).
#[inline]
fn gf_scale_slice(dst: &mut [u8], coeff: u8) {
    if coeff == 1 {
        return;
    }
    if coeff == 0 {
        dst.fill(0);
        return;
    }
    let log_c = GF256.log[coeff as usize] as usize;
    for d in dst.iter_mut() {
        let v = *d;
        if v != 0 {
            *d = GF256.exp[log_c + GF256.log[v as usize] as usize];
        }
    }
}

/// Deterministic non-zero GF(2^8) coefficient generator from `(seed, offset)` using splitmix64,
/// eliminating coefficient-vector wire overhead (4-byte header describes any window up to 32 pkts).
#[inline]
pub fn rlc_coeff(seed: u16, offset: usize) -> u8 {
    let mut z = ((seed as u64) << 16) | ((offset as u64) & 0xffff);
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    let b = ((z ^ (z >> 31)) & 0xff) as u8;
    if b == 0 { 1 } else { b }
}

// ============================================================================
// Gilbert-Elliott Online Burst-Loss Estimator
// ============================================================================

/// Online 2-state Markov (Gilbert-Elliott) burst-loss estimator.
/// Tracks transitions between Good (`G`, received) and Bad (`B`, lost) states via exponential
/// decay so adaptive streaming FEC matches current link burstiness without offline calibration.
#[derive(Debug, Clone)]
pub struct GilbertElliottEstimator {
    last_lost: bool,
    initialized: bool,
    g_total: f64,
    g_to_b: f64,
    b_total: f64,
    b_to_g: f64,
    decay: f64,
}

impl Default for GilbertElliottEstimator {
    fn default() -> Self {
        Self::new()
    }
}

impl GilbertElliottEstimator {
    pub fn new() -> Self {
        Self {
            last_lost: false,
            initialized: false,
            g_total: 10.0,
            g_to_b: 0.05,
            b_total: 1.0,
            b_to_g: 0.5,
            decay: 0.992,
        }
    }

    pub fn observe(&mut self, lost: bool) {
        self.g_total = (self.g_total * self.decay).max(1.0);
        self.g_to_b *= self.decay;
        self.b_total = (self.b_total * self.decay).max(0.5);
        self.b_to_g *= self.decay;

        if self.initialized {
            if self.last_lost {
                self.b_total += 1.0;
                if !lost {
                    self.b_to_g += 1.0;
                }
            } else {
                self.g_total += 1.0;
                if lost {
                    self.g_to_b += 1.0;
                }
            }
        }
        self.last_lost = lost;
        self.initialized = true;
    }

    /// Estimated transition probability $p_{GB} = P(B \mid G)$.
    pub fn p_gb(&self) -> f64 {
        (self.g_to_b / self.g_total).clamp(0.0, 1.0)
    }

    /// Estimated recovery transition probability $p_{BG} = P(G \mid B)$.
    pub fn p_bg(&self) -> f64 {
        (self.b_to_g / self.b_total).clamp(0.05, 1.0)
    }

    /// Steady-state packet loss rate $\pi_B = \frac{p_{GB}}{p_{GB} + p_{BG}}$.
    pub fn steady_loss_rate(&self) -> f64 {
        let p = self.p_gb();
        let r = self.p_bg();
        p / (p + r)
    }

    /// Expected consecutive burst loss length $E[B] = 1 / p_{BG}$.
    pub fn mean_burst_len(&self) -> f64 {
        1.0 / self.p_bg()
    }

    /// Recommend `(window_width, repair_every_n_source_packets)` (`None` = FEC off when clean).
    /// Targets surviving `ceil(2.5 * mean_burst_len)` erasures within bounded window `<= 24`.
    pub fn recommend_fec_params(&self) -> (usize, Option<usize>) {
        let loss = self.steady_loss_rate();
        if loss < 0.008 {
            return (8, None);
        }
        let burst = self.mean_burst_len();
        // Window covers at least 3x expected burst length to avoid block/window cliff.
        let window = ((burst * 3.5).ceil() as usize).clamp(8, 24);
        // Redundancy target: 1.5x loss rate + burst safety margin, capped at 50% (1 repair / 2 src).
        let target_ratio = (loss * 1.6 + 0.04 * (burst - 1.0).max(0.0)).clamp(0.08, 0.50);
        let interval = (1.0 / target_ratio).round().clamp(2.0, 12.0) as usize;
        (window, Some(interval))
    }
}

// ============================================================================
// Sliding-Window RLC Encoder
// ============================================================================

/// Wire-ready RLC repair symbol covering `[base_seq .. base_seq + win_len)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RlcRepairPacket {
    pub base_seq: u32,
    pub win_len: u8,
    pub seed: u16,
    /// Encoded `[orig_len_be: u16, payload...]` linear combination over GF(2^8).
    pub coded_payload: Vec<u8>,
}

pub struct SlidingRlcEncoder {
    next_seq: u32,
    next_seed: u16,
    max_window: usize,
    window: VecDeque<(u32, Vec<u8>)>,
}

impl SlidingRlcEncoder {
    pub fn new(max_window: usize) -> Self {
        Self {
            next_seq: 0,
            next_seed: 1,
            max_window: max_window.clamp(2, MAX_RLC_WINDOW),
            window: VecDeque::with_capacity(MAX_RLC_WINDOW),
        }
    }

    pub fn set_max_window(&mut self, max_window: usize) {
        self.max_window = max_window.clamp(2, MAX_RLC_WINDOW);
        while self.window.len() > self.max_window {
            self.window.pop_front();
        }
    }

    /// Record an outgoing source packet (prepends 2-byte big-endian length for variable-size
    /// packet recovery) and return its assigned monotonic sequence number.
    pub fn push_source(&mut self, payload: &[u8]) -> u32 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let mut framed = Vec::with_capacity(2 + payload.len());
        framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        framed.extend_from_slice(payload);
        if self.window.len() >= self.max_window {
            self.window.pop_front();
        }
        self.window.push_back((seq, framed));
        seq
    }

    /// Generate one sliding-window RLC repair packet over all currently buffered source symbols.
    pub fn generate_repair(&mut self) -> Option<RlcRepairPacket> {
        let win_len = self.window.len();
        if win_len == 0 {
            return None;
        }
        let base_seq = self.window.front()?.0;
        let seed = self.next_seed;
        self.next_seed = self.next_seed.wrapping_add(1).max(1);
        let max_len = self.window.iter().map(|(_, p)| p.len()).max().unwrap_or(0);
        let mut coded = vec![0u8; max_len];

        for (offset, (_, pkt)) in self.window.iter().enumerate() {
            let c = rlc_coeff(seed, offset);
            gf_mul_add_slice(&mut coded[..pkt.len()], pkt, c);
        }

        Some(RlcRepairPacket {
            base_seq,
            win_len: win_len as u8,
            seed,
            coded_payload: coded,
        })
    }
}

// ============================================================================
// Incremental Gaussian-Elimination Sliding-Window RLC Decoder
// ============================================================================

#[derive(Debug, Clone)]
struct RepairEquation {
    /// Non-zero `(seq, coeff)` terms sorted by `seq`.
    terms: BTreeMap<u32, u8>,
    data: Vec<u8>,
}

pub struct SlidingRlcDecoder {
    max_history: usize,
    /// Received or recovered source symbols `seq -> [len_be: 2B, payload...]`.
    known: BTreeMap<u32, Vec<u8>>,
    /// Active upper-triangular repair equations keyed by their pivot (smallest unknown `seq`).
    pivots: BTreeMap<u32, RepairEquation>,
    pub recovered_count: u64,
}

impl SlidingRlcDecoder {
    pub fn new(max_history: usize) -> Self {
        Self {
            max_history: max_history.max(MAX_RLC_WINDOW * 2),
            known: BTreeMap::new(),
            pivots: BTreeMap::new(),
            recovered_count: 0,
        }
    }

    /// Return `true` if `seq` has already been received natively or recovered via RLC repair.
    #[inline]
    pub fn has_seen(&self, seq: u32) -> bool {
        self.known.contains_key(&seq)
    }

    /// Ingest a natively received source packet and return any previously missing packets
    /// newly unlocked by back-substitution (along with their `seq`).
    pub fn on_source(&mut self, seq: u32, payload: &[u8]) -> Vec<(u32, Bytes)> {
        if self.known.contains_key(&seq) {
            return Vec::new();
        }
        let mut framed = Vec::with_capacity(2 + payload.len());
        framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        framed.extend_from_slice(payload);
        self.known.insert(seq, framed);
        let recovered = self.reduce_and_recover();
        self.prune_old();
        recovered
    }

    /// Ingest an RLC repair packet and return any missing source packets recovered on the fly.
    pub fn on_repair(&mut self, repair: &RlcRepairPacket) -> Vec<(u32, Bytes)> {
        let win_len = (repair.win_len as usize).min(MAX_RLC_WINDOW);
        if win_len == 0 || repair.coded_payload.len() < 2 {
            return Vec::new();
        }

        let mut eq = RepairEquation {
            terms: BTreeMap::new(),
            data: repair.coded_payload.clone(),
        };

        // Substitute all already-known source packets out of this equation immediately.
        for offset in 0..win_len {
            let seq = repair.base_seq.wrapping_add(offset as u32);
            let coeff = rlc_coeff(repair.seed, offset);
            if let Some(known_data) = self.known.get(&seq) {
                if eq.data.len() < known_data.len() {
                    eq.data.resize(known_data.len(), 0);
                }
                gf_mul_add_slice(&mut eq.data[..known_data.len()], known_data, coeff);
            } else {
                eq.terms.insert(seq, coeff);
            }
        }

        if eq.terms.is_empty() {
            return Vec::new();
        }

        self.insert_equation(eq);
        let recovered = self.reduce_and_recover();
        self.prune_old();
        recovered
    }

    fn insert_equation(&mut self, mut eq: RepairEquation) {
        loop {
            let Some((&pivot_seq, &pivot_coeff)) = eq.terms.iter().next() else {
                return;
            };
            if pivot_coeff == 0 {
                eq.terms.remove(&pivot_seq);
                continue;
            }
            if let Some(existing) = self.pivots.get(&pivot_seq) {
                // Eliminate `pivot_seq` using the normalized existing pivot row.
                let factor = pivot_coeff;
                if eq.data.len() < existing.data.len() {
                    eq.data.resize(existing.data.len(), 0);
                }
                gf_mul_add_slice(&mut eq.data[..existing.data.len()], &existing.data, factor);
                for (&col, &ec) in &existing.terms {
                    let prod = gf_mul(factor, ec);
                    let entry = eq.terms.entry(col).or_insert(0);
                    *entry ^= prod;
                    if *entry == 0 {
                        eq.terms.remove(&col);
                    }
                }
            } else {
                // Normalize row so leading pivot coefficient = 1 and store.
                if pivot_coeff != 1 {
                    let inv = gf_inv(pivot_coeff);
                    gf_scale_slice(&mut eq.data, inv);
                    for c in eq.terms.values_mut() {
                        *c = gf_mul(*c, inv);
                    }
                }
                self.pivots.insert(pivot_seq, eq);
                return;
            }
        }
    }

    fn reduce_and_recover(&mut self) -> Vec<(u32, Bytes)> {
        let mut recovered_out = Vec::new();
        loop {
            let mut progress = false;

            // 1. Substitute any newly known symbols into all active pivot equations.
            let old_pivots = std::mem::take(&mut self.pivots);
            let mut reinserts = Vec::new();
            for (_, mut eq) in old_pivots {
                let to_sub: Vec<(u32, u8)> = eq
                    .terms
                    .iter()
                    .filter(|(seq, _)| self.known.contains_key(seq))
                    .map(|(&seq, &c)| (seq, c))
                    .collect();
                for (seq, coeff) in to_sub {
                    eq.terms.remove(&seq);
                    if let Some(known_data) = self.known.get(&seq) {
                        if eq.data.len() < known_data.len() {
                            eq.data.resize(known_data.len(), 0);
                        }
                        gf_mul_add_slice(&mut eq.data[..known_data.len()], known_data, coeff);
                    }
                }
                if eq.terms.len() == 1 {
                    let (&seq, &coeff) = eq.terms.iter().next().unwrap();
                    if coeff != 0 {
                        if coeff != 1 {
                            gf_scale_slice(&mut eq.data, gf_inv(coeff));
                        }
                        if eq.data.len() >= 2 {
                            let orig_len = u16::from_be_bytes([eq.data[0], eq.data[1]]) as usize;
                            if 2 + orig_len <= eq.data.len() {
                                eq.data.truncate(2 + orig_len);
                                let payload = Bytes::copy_from_slice(&eq.data[2..2 + orig_len]);
                                self.known.insert(seq, eq.data);
                                self.recovered_count += 1;
                                recovered_out.push((seq, payload));
                                progress = true;
                                continue;
                            }
                        }
                    }
                } else if !eq.terms.is_empty() {
                    reinserts.push(eq);
                }
            }
            for eq in reinserts {
                self.insert_equation(eq);
            }

            // 2. Back-substitute from highest pivot downwards (e.g. if pivot k has 1 unknown,
            // it was already solved above; if pivot j < k contains pivot k, eliminate k).
            if !progress && self.pivots.len() >= 2 {
                let keys: Vec<u32> = self.pivots.keys().copied().collect();
                for &hi in keys.iter().rev() {
                    let Some(hi_eq) = self.pivots.get(&hi).cloned() else {
                        continue;
                    };
                    if hi_eq.terms.len() == 1 {
                        self.pivots.remove(&hi);
                        let mut data = hi_eq.data;
                        if data.len() >= 2 {
                            let orig_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                            if 2 + orig_len <= data.len() {
                                data.truncate(2 + orig_len);
                                let payload = Bytes::copy_from_slice(&data[2..2 + orig_len]);
                                self.known.insert(hi, data);
                                self.recovered_count += 1;
                                recovered_out.push((hi, payload));
                                progress = true;
                            }
                        }
                        continue;
                    }
                    for &lo in &keys {
                        if lo >= hi {
                            break;
                        }
                        if let Some(lo_eq) = self.pivots.get_mut(&lo) {
                            if let Some(&factor) = lo_eq.terms.get(&hi) {
                                if lo_eq.data.len() < hi_eq.data.len() {
                                    lo_eq.data.resize(hi_eq.data.len(), 0);
                                }
                                gf_mul_add_slice(
                                    &mut lo_eq.data[..hi_eq.data.len()],
                                    &hi_eq.data,
                                    factor,
                                );
                                for (&col, &hc) in &hi_eq.terms {
                                    let prod = gf_mul(factor, hc);
                                    let entry = lo_eq.terms.entry(col).or_insert(0);
                                    *entry ^= prod;
                                    if *entry == 0 {
                                        lo_eq.terms.remove(&col);
                                    }
                                }
                                if lo_eq.terms.len() == 1 {
                                    progress = true;
                                }
                            }
                        }
                    }
                }
            }

            if !progress {
                break;
            }
        }
        recovered_out.sort_by_key(|(seq, _)| *seq);
        recovered_out
    }

    fn prune_old(&mut self) {
        while self.known.len() > self.max_history {
            self.known.pop_first();
        }
        while self.pivots.len() > MAX_RLC_WINDOW {
            self.pivots.pop_first();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf256_inverses_and_multiplication_are_exact() {
        for a in 1u8..=255 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1);
            assert_eq!(gf_mul(a, 0), 0);
            assert_eq!(gf_mul(0, a), 0);
            assert_eq!(gf_mul(a, 1), a);
        }
    }

    #[test]
    fn sliding_rlc_recovers_consecutive_4_packet_burst_of_variable_sizes() {
        let mut enc = SlidingRlcEncoder::new(16);
        let mut dec = SlidingRlcDecoder::new(64);
        let mut originals = Vec::new();
        let mut received = BTreeMap::new();

        // Send 20 packets of varying lengths; drop a 4-packet consecutive burst [6, 7, 8, 9].
        for i in 0..20usize {
            let len = 48 + (i * 53) % 900;
            let payload: Vec<u8> = (0..len).map(|b| ((i * 17 + b * 13) & 0xff) as u8).collect();
            let seq = enc.push_source(&payload);
            originals.push((seq, payload.clone()));

            if !(6..=9).contains(&i) {
                received.insert(seq, Bytes::from(payload.clone()));
                for (rseq, rpkt) in dec.on_source(seq, &payload) {
                    received.insert(rseq, rpkt);
                }
            }
            // Emit 1 repair packet every 3 source packets (~33% redundancy).
            if (i + 1) % 3 == 0 {
                let rep = enc.generate_repair().unwrap();
                for (rseq, rpkt) in dec.on_repair(&rep) {
                    received.insert(rseq, rpkt);
                }
            }
        }
        // One trailing repair to cover tail burst if needed.
        if let Some(rep) = enc.generate_repair() {
            for (rseq, rpkt) in dec.on_repair(&rep) {
                received.insert(rseq, rpkt);
            }
        }

        for (seq, orig) in &originals {
            let got = received
                .get(seq)
                .unwrap_or_else(|| panic!("packet seq={seq} was not recovered"));
            assert_eq!(got.as_ref(), orig.as_slice());
        }
        assert_eq!(dec.recovered_count, 4);
    }

    #[test]
    fn gilbert_elliott_estimator_tracks_clean_vs_bursty_channel() {
        let mut ge = GilbertElliottEstimator::new();
        for _ in 0..200 {
            ge.observe(false);
        }
        assert!(ge.steady_loss_rate() < 0.008);
        assert_eq!(ge.recommend_fec_params().1, None);

        // Simulate 10% bursty loss with burst length ~4.
        for cycle in 0..60 {
            for i in 0..40 {
                ge.observe(i >= 36 || (cycle % 5 == 0 && i == 10));
            }
        }
        assert!(ge.steady_loss_rate() > 0.07);
        assert!(ge.mean_burst_len() > 2.0);
        let (win, interval) = ge.recommend_fec_params();
        assert!(win >= 10);
        assert!(interval.is_some());
    }

    #[test]
    fn decoder_hard_caps_known_and_pivots_under_non_increasing_seqs() {
        let max_hist = MAX_RLC_WINDOW * 2;
        let mut dec = SlidingRlcDecoder::new(max_hist);

        // Strictly decreasing source seqs must not grow `known` past `max_history`.
        for i in 0..300u32 {
            let seq = 10_000 - i;
            let _ = dec.on_source(seq, &[0xAB; 32]);
            assert!(dec.known.len() <= max_hist);
        }
        assert_eq!(dec.known.len(), max_hist);
        // Lowest keys were evicted first, retaining the highest `max_hist` keys.
        assert_eq!(
            *dec.known.keys().next().unwrap(),
            10_000 - (max_hist as u32) + 1
        );
        assert_eq!(*dec.known.keys().next_back().unwrap(), 10_000);

        // Strictly decreasing disjoint repair windows must not grow `pivots` past `MAX_RLC_WINDOW`.
        for i in 0..200u32 {
            let base_seq = 50_000 - i * 10;
            let repair = RlcRepairPacket {
                base_seq,
                win_len: 4,
                seed: (i as u16).wrapping_add(1),
                coded_payload: vec![0x00, 0x04, 1, 2, 3, 4],
            };
            let _ = dec.on_repair(&repair);
            assert!(dec.pivots.len() <= MAX_RLC_WINDOW);
        }
        assert_eq!(dec.pivots.len(), MAX_RLC_WINDOW);
        assert_eq!(
            *dec.pivots.keys().next().unwrap(),
            50_000 - ((MAX_RLC_WINDOW as u32) - 1) * 10
        );
        assert_eq!(*dec.pivots.keys().next_back().unwrap(), 50_000);
    }
}
