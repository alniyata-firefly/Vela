//! Control-theoretic and online-learning transport primitives for Vela Native Protocol v2:
//! - Copa delay-based congestion control (Arun & Balakrishnan, USENIX NSDI 2018)
//! - ECF Earliest Completion First multipath scheduler (Lim et al., ACM CoNEXT 2017)
//! - Peekaboo 4D LinUCB contextual bandit path selector (Wu et al., IEEE JSAC 2020)
//! - CoDel sojourn-time AQM (RFC 8289) + RFC 6040 outer-to-inner ECN CE propagation

use std::collections::VecDeque;
use std::time::{Duration, Instant};

// ============================================================================
// Copa Delay-Based Congestion Control (USENIX NSDI 2018)
// ============================================================================

const COPA_MSS_BYTES: f64 = 1280.0;
const COPA_MIN_CWND_BYTES: f64 = 4.0 * COPA_MSS_BYTES;
const COPA_MAX_CWND_BYTES: f64 = 32.0 * 1024.0 * 1024.0;
const COPA_RTT_MIN_WINDOW: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub struct CopaController {
    cwnd_bytes: f64,
    /// Sensitivity parameter $\delta$ (default `0.5`; lowered in TCP-competitive mode).
    delta: f64,
    /// Velocity parameter $v$ accelerating convergence when moving consistently in one direction.
    velocity: f64,
    last_dir_up: Option<bool>,
    same_dir_rtts: u32,
    last_velocity_update: Instant,
    rtt_samples: VecDeque<(Instant, u64)>,
    standing_samples: VecDeque<(Instant, u64)>,
    rtt_min_us: u64,
    rtt_standing_us: u64,
    empty_queue_rtts: u32,
    congested_rtts: u32,
    last_mode_check: Instant,
}

impl CopaController {
    pub fn new(now: Instant) -> Self {
        Self {
            cwnd_bytes: 16.0 * COPA_MSS_BYTES,
            delta: 0.5,
            velocity: 1.0,
            last_dir_up: None,
            same_dir_rtts: 0,
            last_velocity_update: now,
            rtt_samples: VecDeque::with_capacity(64),
            standing_samples: VecDeque::with_capacity(32),
            rtt_min_us: 0,
            rtt_standing_us: 0,
            empty_queue_rtts: 0,
            congested_rtts: 0,
            last_mode_check: now,
        }
    }

    pub fn cwnd_bytes(&self) -> usize {
        self.cwnd_bytes.round() as usize
    }

    pub fn delta(&self) -> f64 {
        self.delta
    }

    pub fn queuing_delay_us(&self) -> u64 {
        self.rtt_standing_us.saturating_sub(self.rtt_min_us)
    }

    /// Update Copa state upon acknowledging `acked_bytes` with measured `rtt_us`.
    pub fn on_ack(&mut self, acked_bytes: usize, rtt_us: u64, now: Instant) {
        let rtt_us = rtt_us.max(100);
        self.rtt_samples.push_back((now, rtt_us));
        while let Some(&(ts, _)) = self.rtt_samples.front() {
            if now.saturating_duration_since(ts) > COPA_RTT_MIN_WINDOW {
                self.rtt_samples.pop_front();
            } else {
                break;
            }
        }
        self.rtt_min_us = self
            .rtt_samples
            .iter()
            .map(|&(_, r)| r)
            .min()
            .unwrap_or(rtt_us);

        // Standing RTT = minimum RTT over the most recent RTT / 2 window (filters ACK compression).
        let standing_win = Duration::from_micros((self.rtt_min_us / 2).max(1_000));
        self.standing_samples.push_back((now, rtt_us));
        while let Some(&(ts, _)) = self.standing_samples.front() {
            if now.saturating_duration_since(ts) > standing_win {
                self.standing_samples.pop_front();
            } else {
                break;
            }
        }
        self.rtt_standing_us = self
            .standing_samples
            .iter()
            .map(|&(_, r)| r)
            .min()
            .unwrap_or(rtt_us);

        let dq_s = (self.queuing_delay_us() as f64) / 1_000_000.0;
        let rtt_s = (self.rtt_standing_us as f64) / 1_000_000.0;
        let current_rate = self.cwnd_bytes / rtt_s.max(1e-4);

        // Competitive mode check once per RTT (Arun & Balakrishnan, NSDI 2018 Sec. 3.3):
        // Revert cleanly toward default delta=0.5 whenever the queue nearly empties; only lower
        // delta when an external buffer-filler keeps the queue non-empty even after we back off
        // (verified via congestive loss or prolonged non-empty queue at low cwnd).
        if now.saturating_duration_since(self.last_mode_check) >= Duration::from_micros(rtt_us) {
            self.last_mode_check = now;
            let rtt_max = self
                .rtt_samples
                .iter()
                .map(|&(_, r)| r)
                .max()
                .unwrap_or(rtt_us);
            let span = rtt_max.saturating_sub(self.rtt_min_us);
            let near_empty = self.queuing_delay_us() <= (span / 10).max(500);
            if near_empty {
                self.empty_queue_rtts += 1;
                self.congested_rtts = 0;
                if self.empty_queue_rtts >= 5 {
                    self.delta = (self.delta * 1.25).min(0.5);
                }
            } else {
                self.congested_rtts += 1;
                self.empty_queue_rtts = 0;
                if self.congested_rtts >= 5 && self.cwnd_bytes <= COPA_MIN_CWND_BYTES * 1.5 {
                    // External buffer-filling flow kept queue full despite our backoff.
                    self.delta = (self.delta * 0.5).max(0.05);
                    self.congested_rtts = 0;
                }
            }
        }

        // Target rate lambda = MSS / (delta * d_q) (bytes/sec).
        let should_increase = if dq_s <= 1e-5 {
            true
        } else {
            let target_rate = COPA_MSS_BYTES / (self.delta * dq_s);
            current_rate <= target_rate
        };

        // Velocity acceleration once per RTT when moving in the same direction for >= 3 RTTs.
        if now.saturating_duration_since(self.last_velocity_update) >= Duration::from_micros(rtt_us)
        {
            self.last_velocity_update = now;
            if self.last_dir_up == Some(should_increase) {
                self.same_dir_rtts += 1;
                if self.same_dir_rtts >= 3 {
                    self.velocity = (self.velocity * 2.0).min(64.0);
                }
            } else {
                self.last_dir_up = Some(should_increase);
                self.same_dir_rtts = 0;
                self.velocity = 1.0;
            }
        }

        let packets_acked = (acked_bytes as f64 / COPA_MSS_BYTES).max(0.25);
        let step = (self.velocity * COPA_MSS_BYTES * COPA_MSS_BYTES * packets_acked)
            / (self.delta * self.cwnd_bytes.max(COPA_MSS_BYTES));

        if should_increase {
            self.cwnd_bytes = (self.cwnd_bytes + step).min(COPA_MAX_CWND_BYTES);
        } else {
            self.cwnd_bytes = (self.cwnd_bytes - step).max(COPA_MIN_CWND_BYTES);
        }
    }

    /// React only to unrecovered congestive loss (decoupled from FEC-recovered random drops).
    pub fn on_congestive_loss(&mut self) {
        self.velocity = 1.0;
        self.same_dir_rtts = 0;
        self.cwnd_bytes = (self.cwnd_bytes * 0.8).max(COPA_MIN_CWND_BYTES);
    }

    /// Pacing interval for sending a packet of `pkt_bytes` at `2 * cwnd / rtt_standing`.
    pub fn pacing_interval(&self, pkt_bytes: usize) -> Duration {
        let rtt_us = self.rtt_standing_us.max(self.rtt_min_us).max(2_000) as f64;
        let rate_bytes_per_us = (2.0 * self.cwnd_bytes) / rtt_us;
        if rate_bytes_per_us <= 0.0 {
            return Duration::ZERO;
        }
        let interval_us = (pkt_bytes as f64 / rate_bytes_per_us).clamp(0.0, 50_000.0);
        Duration::from_micros(interval_us as u64)
    }
}

// ============================================================================
// ECF: Earliest Completion First Multipath Scheduler (ACM CoNEXT 2017)
// ============================================================================

#[derive(Debug, Clone, Copy)]
pub struct LaneScheduleMetrics {
    pub alive: bool,
    pub srtt_us: u64,
    pub rttvar_us: u64,
    pub queued_bytes: usize,
    pub cwnd_bytes: usize,
    pub queue_full: bool,
}

/// Select the lane minimizing expected packet completion time (Lim et al., ACM CoNEXT 2017),
/// keeping flow affinity on `primary_idx` while lightly loaded and diverting cleanly to a faster
/// or less-queued lane when `primary_idx`'s completion time violates the ECF waiting inequality.
pub fn select_lane_ecf(primary_idx: usize, lanes: &[LaneScheduleMetrics]) -> usize {
    if lanes.len() <= 1 {
        return 0;
    }
    let primary_idx = primary_idx.min(lanes.len() - 1);
    let p = lanes[primary_idx];
    // Preserve AnchorHash flow affinity when primary is alive and below 16 KiB queued.
    if p.alive && !p.queue_full && p.queued_bytes < 16 * 1024 {
        return primary_idx;
    }

    let est_completion_us = |m: LaneScheduleMetrics| -> u64 {
        let rtt = m.srtt_us.max(1_000);
        let cwnd = m.cwnd_bytes.max(16 * 1024) as u128;
        let drain_us = ((m.queued_bytes as u128) * (rtt as u128)) / cwnd;
        (drain_us as u64)
            .saturating_add(rtt)
            .saturating_add(m.rttvar_us)
    };

    let primary_eta = if p.alive && !p.queue_full {
        est_completion_us(p)
    } else {
        u64::MAX
    };

    let mut best_idx = primary_idx;
    let mut best_eta = primary_eta;
    for (idx, &m) in lanes.iter().enumerate() {
        if idx == primary_idx || !m.alive || m.queue_full {
            continue;
        }
        let eta = est_completion_us(m);
        // ECF beta = 0.25 hysteresis prevents ping-ponging across nearly equal lanes.
        if eta.saturating_mul(5) < best_eta.saturating_mul(4) {
            best_idx = idx;
            best_eta = eta;
        }
    }
    best_idx
}

// ============================================================================
// Peekaboo 4D Contextual Bandit Path Selector (LinUCB, IEEE JSAC 2020)
// ============================================================================

/// Zero-allocation stack-resident 4D LinUCB bandit (Sherman-Morrison $O(d^2)$ inverse update)
/// for online heterogeneous path selection (e.g. TCP kTLS vs UDP AEGIS-RLC, or Wi-Fi vs 5G).
#[derive(Debug, Clone)]
pub struct LinUcbPathBandit {
    alpha: f64,
    arms: Vec<LinUcbArm>,
}

#[derive(Debug, Clone)]
struct LinUcbArm {
    /// $A^{-1} \in \mathbb{R}^{4 \times 4}$, initialized to $I_4$.
    a_inv: [[f64; 4]; 4],
    /// $b \in \mathbb{R}^4$.
    b: [f64; 4],
}

impl LinUcbArm {
    fn new() -> Self {
        Self {
            a_inv: [
                [1.0, 0.0, 0.0, 0.0],
                [0.0, 1.0, 0.0, 0.0],
                [0.0, 0.0, 1.0, 0.0],
                [0.0, 0.0, 0.0, 1.0],
            ],
            b: [0.0; 4],
        }
    }

    #[inline]
    fn mat_vec(&self, x: &[f64; 4]) -> [f64; 4] {
        let mut out = [0.0; 4];
        for i in 0..4 {
            out[i] = self.a_inv[i][0] * x[0]
                + self.a_inv[i][1] * x[1]
                + self.a_inv[i][2] * x[2]
                + self.a_inv[i][3] * x[3];
        }
        out
    }

    #[inline]
    fn score(&self, x: &[f64; 4], alpha: f64) -> f64 {
        let theta = self.mat_vec(&self.b);
        let a_inv_x = self.mat_vec(x);
        let mean = theta[0] * x[0] + theta[1] * x[1] + theta[2] * x[2] + theta[3] * x[3];
        let var = (x[0] * a_inv_x[0] + x[1] * a_inv_x[1] + x[2] * a_inv_x[2] + x[3] * a_inv_x[3])
            .max(0.0);
        mean + alpha * var.sqrt()
    }

    /// Rank-1 Sherman-Morrison update: $A^{-1} \leftarrow A^{-1} - \frac{(A^{-1}x)(A^{-1}x)^T}{1 + x^T A^{-1} x}$.
    #[inline]
    fn update(&mut self, x: &[f64; 4], reward: f64) {
        let u = self.mat_vec(x);
        let denom = 1.0 + x[0] * u[0] + x[1] * u[1] + x[2] * u[2] + x[3] * u[3];
        if denom > 1e-12 {
            let inv_d = 1.0 / denom;
            for i in 0..4 {
                for j in 0..4 {
                    self.a_inv[i][j] -= (u[i] * u[j]) * inv_d;
                }
            }
        }
        for i in 0..4 {
            self.b[i] += reward * x[i];
        }
    }
}

impl LinUcbPathBandit {
    pub fn new(num_arms: usize, alpha: f64) -> Self {
        let arms = (0..num_arms.max(1)).map(|_| LinUcbArm::new()).collect();
        Self {
            alpha: alpha.max(0.01),
            arms,
        }
    }

    /// Build normalized 4D context vector `[bias=1, norm_rtt, norm_qdelay, norm_loss]`.
    #[inline]
    pub fn context(rtt_us: u64, qdelay_us: u64, loss_rate: f64) -> [f64; 4] {
        [
            1.0,
            ((rtt_us as f64) / 200_000.0).clamp(0.0, 2.0),
            ((qdelay_us as f64) / 100_000.0).clamp(0.0, 2.0),
            loss_rate.clamp(0.0, 1.0),
        ]
    }

    pub fn select(&self, contexts: &[(usize, [f64; 4])]) -> Option<usize> {
        let mut best_arm = None;
        let mut best_score = f64::NEG_INFINITY;
        for &(arm, ref ctx) in contexts {
            if let Some(model) = self.arms.get(arm) {
                let s = model.score(ctx, self.alpha);
                if s > best_score {
                    best_score = s;
                    best_arm = Some(arm);
                }
            }
        }
        best_arm
    }

    pub fn observe_reward(&mut self, arm: usize, ctx: &[f64; 4], reward: f64) {
        if let Some(model) = self.arms.get_mut(arm) {
            model.update(ctx, reward);
        }
    }
}

// ============================================================================
// CoDel Sojourn-Time AQM (RFC 8289) + RFC 6040 ECN CE Propagation
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoDelAction {
    Pass,
    MarkEcnOrDrop,
}

#[derive(Debug, Clone)]
pub struct CoDelSojournAqm {
    target: Duration,
    interval: Duration,
    first_above_time: Option<Instant>,
    drop_next: Option<Instant>,
    dropping: bool,
    count: u32,
}

impl Default for CoDelSojournAqm {
    fn default() -> Self {
        Self::new(Duration::from_millis(5), Duration::from_millis(100))
    }
}

impl CoDelSojournAqm {
    pub fn new(target: Duration, interval: Duration) -> Self {
        Self {
            target,
            interval,
            first_above_time: None,
            drop_next: None,
            dropping: false,
            count: 0,
        }
    }

    pub fn evaluate(&mut self, enqueued_at: Instant, now: Instant) -> CoDelAction {
        let sojourn = now.saturating_duration_since(enqueued_at);
        if sojourn < self.target {
            self.first_above_time = None;
            self.dropping = false;
            return CoDelAction::Pass;
        }
        let first = *self.first_above_time.get_or_insert(now);
        let ok_to_drop = now.saturating_duration_since(first) >= self.interval;

        if self.dropping {
            if !ok_to_drop {
                self.dropping = false;
                return CoDelAction::Pass;
            }
            if self.drop_next.is_some_and(|next| now >= next) {
                self.count = self.count.saturating_add(1).max(1);
                let inv_sqrt = 1.0 / (self.count as f64).sqrt();
                let next_step =
                    Duration::from_secs_f64((self.interval.as_secs_f64() * inv_sqrt).max(0.001));
                self.drop_next = Some(now + next_step);
                return CoDelAction::MarkEcnOrDrop;
            }
            return CoDelAction::Pass;
        }

        if ok_to_drop {
            self.dropping = true;
            self.count = 1;
            self.drop_next = Some(now + self.interval);
            return CoDelAction::MarkEcnOrDrop;
        }
        CoDelAction::Pass
    }
}

/// Propagate tunnel congestion into an inner IPv4 or IPv6 L3 packet's ECN field per RFC 6040:
/// - If inner packet is `ECT(0)` (`0b10`) or `ECT(1)` (`0b01`), marks `CE` (`0b11`) in place
///   (updating IPv4 header checksum incrementally via RFC 1624) and returns `true`.
/// - If already `CE` (`0b11`), returns `true`.
/// - If `Not-ECT` (`0b00`), leaves untouched and returns `false`.
pub fn mark_inner_l3_ecn_ce(ip_pkt: &mut [u8]) -> bool {
    if ip_pkt.is_empty() {
        return false;
    }
    match ip_pkt[0] >> 4 {
        4 if ip_pkt.len() >= 20 => {
            let old_tos = ip_pkt[1];
            let ecn = old_tos & 0x03;
            if ecn == 0 {
                return false;
            }
            if ecn == 0x03 {
                return true;
            }
            let new_tos = (old_tos & 0xfc) | 0x03;
            let old_word = u16::from_be_bytes([ip_pkt[0], old_tos]);
            let new_word = u16::from_be_bytes([ip_pkt[0], new_tos]);
            ip_pkt[1] = new_tos;
            // RFC 1624 single 16-bit word checksum update.
            let old_csum = u16::from_be_bytes([ip_pkt[10], ip_pkt[11]]);
            let mut sum = (!old_csum) as u32 + (!old_word) as u32 + (new_word as u32);
            while (sum >> 16) != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            let new_csum = !(sum as u16);
            ip_pkt[10..12].copy_from_slice(&new_csum.to_be_bytes());
            true
        }
        6 if ip_pkt.len() >= 40 => {
            // IPv6 Traffic Class: low 4 bits of byte 0 (DSCP hi) + high 4 bits of byte 1 (DSCP lo + ECN).
            let ecn = (ip_pkt[1] >> 4) & 0x03;
            if ecn == 0 {
                return false;
            }
            ip_pkt[1] |= 0x30;
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copa_reduces_cwnd_on_standing_queue_and_grows_on_clean_link() {
        let t0 = Instant::now();
        let mut copa = CopaController::new(t0);
        let init_cwnd = copa.cwnd_bytes();
        // Clean link (no queuing delay): cwnd grows smoothly.
        for i in 1..=20u64 {
            copa.on_ack(1280, 20_000, t0 + Duration::from_millis(i * 10));
        }
        let grown = copa.cwnd_bytes();
        assert!(grown > init_cwnd, "cwnd should grow on clean link");

        // Sustained 40ms queuing delay: cwnd shrinks to drain queue.
        for i in 21..=60u64 {
            copa.on_ack(1280, 60_000, t0 + Duration::from_millis(i * 20));
        }
        assert!(
            copa.cwnd_bytes() < grown,
            "cwnd should contract under standing queuing delay"
        );
    }

    #[test]
    fn ecf_preserves_affinity_when_light_and_diverts_from_congested_slow_lane() {
        let lanes_light = [
            LaneScheduleMetrics {
                alive: true,
                srtt_us: 20_000,
                rttvar_us: 2_000,
                queued_bytes: 4_096,
                cwnd_bytes: 128 * 1024,
                queue_full: false,
            },
            LaneScheduleMetrics {
                alive: true,
                srtt_us: 15_000,
                rttvar_us: 1_000,
                queued_bytes: 0,
                cwnd_bytes: 128 * 1024,
                queue_full: false,
            },
        ];
        assert_eq!(select_lane_ecf(0, &lanes_light), 0);

        let lanes_bloated = [
            LaneScheduleMetrics {
                alive: true,
                srtt_us: 80_000,
                rttvar_us: 15_000,
                queued_bytes: 256 * 1024,
                cwnd_bytes: 64 * 1024,
                queue_full: false,
            },
            LaneScheduleMetrics {
                alive: true,
                srtt_us: 20_000,
                rttvar_us: 2_000,
                queued_bytes: 2_048,
                cwnd_bytes: 128 * 1024,
                queue_full: false,
            },
        ];
        assert_eq!(select_lane_ecf(0, &lanes_bloated), 1);
    }

    #[test]
    fn linucb_converges_onto_faster_lower_loss_arm() {
        let mut bandit = LinUcbPathBandit::new(2, 0.3);
        let fast_ctx = LinUcbPathBandit::context(18_000, 1_000, 0.005);
        let slow_ctx = LinUcbPathBandit::context(95_000, 40_000, 0.08);
        for _ in 0..40 {
            let chosen = bandit.select(&[(0, slow_ctx), (1, fast_ctx)]).unwrap();
            if chosen == 1 {
                bandit.observe_reward(1, &fast_ctx, 1.0);
            } else {
                bandit.observe_reward(0, &slow_ctx, 0.1);
            }
        }
        assert_eq!(bandit.select(&[(0, slow_ctx), (1, fast_ctx)]), Some(1));
    }

    #[test]
    fn codel_and_rfc6040_ecn_mark_ipv4_and_ipv6_with_valid_checksum() {
        let t0 = Instant::now();
        let mut codel = CoDelSojournAqm::default();
        assert_eq!(
            codel.evaluate(t0, t0 + Duration::from_millis(2)),
            CoDelAction::Pass
        );
        assert_eq!(
            codel.evaluate(t0, t0 + Duration::from_millis(20)),
            CoDelAction::Pass
        );
        // Sojourn stays > 5ms for >= 100ms -> triggers ECN CE marking.
        assert_eq!(
            codel.evaluate(
                t0 + Duration::from_millis(10),
                t0 + Duration::from_millis(130)
            ),
            CoDelAction::MarkEcnOrDrop
        );

        // IPv4 ECT(0) -> CE with valid header checksum
        let mut v4 = [0u8; 20];
        v4[0] = 0x45;
        v4[1] = 0x02; // ECT(0)
        v4[2..4].copy_from_slice(&20u16.to_be_bytes());
        v4[8] = 64;
        v4[9] = 6;
        v4[12..16].copy_from_slice(&[10, 0, 0, 1]);
        v4[16..20].copy_from_slice(&[1, 1, 1, 1]);
        let mut sum = 0u32;
        for c in v4.chunks_exact(2) {
            sum += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let csum = !(sum as u16);
        v4[10..12].copy_from_slice(&csum.to_be_bytes());

        assert!(mark_inner_l3_ecn_ce(&mut v4));
        assert_eq!(v4[1] & 0x03, 0x03);
        let mut verify = 0u32;
        for c in v4.chunks_exact(2) {
            verify += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        while (verify >> 16) != 0 {
            verify = (verify & 0xffff) + (verify >> 16);
        }
        assert_eq!(!(verify as u16), 0);

        // IPv6 ECT(1) -> CE
        let mut v6 = [0u8; 40];
        v6[0] = 0x60;
        v6[1] = 0x10; // ECT(1) in Traffic Class bits [1:0]
        assert!(mark_inner_l3_ecn_ce(&mut v6));
        assert_eq!((v6[1] >> 4) & 0x03, 0x03);

        // Not-ECT stays untouched
        let mut v4_not_ect = [0u8; 20];
        v4_not_ect[0] = 0x45;
        v4_not_ect[1] = 0x00;
        assert!(!mark_inner_l3_ecn_ce(&mut v4_not_ect));
        assert_eq!(v4_not_ect[1], 0x00);
    }
}
