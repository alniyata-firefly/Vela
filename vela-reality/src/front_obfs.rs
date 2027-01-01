//! FRONT-inspired zero-delay front-loaded Rayleigh padding engine (Gong & Wang, USENIX Security 2020)
//! compatible with Linux kTLS (operates strictly inside the v2 frame `pad_len: u8` header field
//! and zero-delay `L3_FLAG_DUMMY` obfuscation frames).

use std::time::{Duration, Instant};

use rand::Rng;

/// Window after session/flow startup during which Rayleigh-weighted front padding is active.
/// Steady-state bulk transfer beyond this window pays zero padding bandwidth overhead.
const FRONT_TRACE_WINDOW: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct FrontPaddingEngine {
    enabled: bool,
    started_at: Instant,
    /// Rayleigh scale parameter $\sigma$ (seconds) sampled freshly per session/trace.
    sigma_secs: f64,
    /// Remaining front-loaded dummy frames scheduled for this trace.
    remaining_dummies: u16,
    frames_padded: u32,
}

impl FrontPaddingEngine {
    pub fn new(enabled: bool, now: Instant) -> Self {
        let mut rng = rand::thread_rng();
        let sigma_secs = rng.gen_range(0.25..=0.85);
        let remaining_dummies = if enabled { rng.gen_range(2..=8) } else { 0 };
        Self {
            enabled,
            started_at: now,
            sigma_secs,
            remaining_dummies,
            frames_padded: 0,
        }
    }

    /// Sample Rayleigh-distributed time offset $t = \sigma \sqrt{-2 \ln(1 - U)}$.
    pub fn sample_rayleigh_delay(&self) -> Duration {
        let u: f64 = rand::thread_rng().gen_range(0.001..0.999);
        let secs = (self.sigma_secs * (-2.0 * (1.0 - u).ln()).sqrt())
            .min(FRONT_TRACE_WINDOW.as_secs_f64());
        Duration::from_secs_f64(secs)
    }

    /// Choose kTLS-compatible trailing random padding length (`0..=255`) for a frame of
    /// `payload_len` bytes. Targets high-mutual-information trace front and small control/TLS
    /// handshake records; drops to `0` once steady-state bulk transfer is reached.
    pub fn choose_pad_len(&mut self, payload_len: usize, is_control: bool, now: Instant) -> u8 {
        if !self.enabled {
            return 0;
        }
        let mut rng = rand::thread_rng();
        if is_control {
            // Always break fixed 12-byte PING/PONG and HELLO length fingerprints.
            return rng.gen_range(16..=160);
        }
        let elapsed = now.saturating_duration_since(self.started_at);
        if elapsed > FRONT_TRACE_WINDOW && self.frames_padded >= 32 {
            return 0;
        }
        if payload_len >= 1350 {
            return 0;
        }
        // Rayleigh PDF weight peaks in the trace front and decays cleanly to zero.
        let t = elapsed.as_secs_f64().max(0.02);
        let s2 = self.sigma_secs * self.sigma_secs;
        let density = (t / s2) * (-0.5 * t * t / s2).exp();
        let weight = (density * self.sigma_secs * 1.65).clamp(0.0, 1.0);
        if weight < 0.05 && self.frames_padded >= 16 {
            return 0;
        }
        self.frames_padded = self.frames_padded.saturating_add(1);
        let max_pad = (240.0 * weight).round().clamp(24.0, 240.0) as u8;
        rng.gen_range(8..=max_pad)
    }

    /// Consume one zero-delay front-loaded dummy frame budget (returns dummy payload length).
    pub fn take_front_dummy_len(&mut self, now: Instant) -> Option<usize> {
        if !self.enabled || self.remaining_dummies == 0 {
            return None;
        }
        if now.saturating_duration_since(self.started_at) > FRONT_TRACE_WINDOW {
            self.remaining_dummies = 0;
            return None;
        }
        self.remaining_dummies -= 1;
        Some(rand::thread_rng().gen_range(64..=320))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn front_padding_obfuscates_front_and_drops_to_zero_in_steady_state() {
        let t0 = Instant::now();
        let mut eng = FrontPaddingEngine::new(true, t0);
        assert!(eng.choose_pad_len(8, true, t0) >= 16);

        let mut front_nonzero = 0;
        for i in 0..40 {
            let p = eng.choose_pad_len(120, false, t0 + Duration::from_millis(i * 10));
            if p > 0 {
                front_nonzero += 1;
            }
        }
        assert!(front_nonzero >= 20);
        // Steady-state bulk transfer (> 2s, >= 32 padded frames) incurs 0% padding tax.
        assert_eq!(
            eng.choose_pad_len(500, false, t0 + Duration::from_secs(5)),
            0
        );
        // Large MTU/GSO frames never waste padding.
        assert_eq!(eng.choose_pad_len(1420, false, t0), 0);
    }
}
