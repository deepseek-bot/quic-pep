use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

/// Dynamic delay-based uplink rate limiter (RTT-paced AIMD / Vegas-style) shared across
/// all client TCP->QUIC streams to prevent WAN uplink bufferbloat (e.g. 5G cellular
/// modems with multi-second RLC buffers) while auto-expanding on high-speed links
/// (e.g. Gigabit fiber) with zero static speed configuration.
pub const UPLINK_INITIAL_BPS: u64 = 32_000_000;
pub const UPLINK_MIN_BPS: u64 = 8_000_000;
pub const UPLINK_MAX_BPS: u64 = 500_000_000;

const ACTIVE_TX_THRESHOLD_BPS: f64 = 4_000_000.0;
const WARMUP_GRACE_SECS: f64 = 1.0;

// Separate normal 5G cellular scheduling jitter (+50..110ms) from true uplink
// bufferbloat (+300..3500ms). When both paths are UP, `shared_delta_ms` = min(d4, d6)
// isolates shared WAN congestion from single-path remote jitter.
const CLEAN_SHARED_DELTA_MS: f64 = 85.0;
const CLEAN_DUAL_MAX_DELTA_MS: f64 = 250.0;
const MODERATE_SHARED_DELTA_MS: f64 = 150.0;
const MODERATE_DUAL_MAX_DELTA_MS: f64 = 450.0;
const SEVERE_SHARED_DELTA_MS: f64 = 320.0;
const SEVERE_DUAL_MAX_DELTA_MS: f64 = 700.0;

const EXPAND_UTIL_RATIO: f64 = 0.55;
const MIN_BURST_BYTES: f64 = 160.0 * 1024.0;
const MAX_BURST_BYTES: f64 = 1024.0 * 1024.0;
const BURST_WINDOW_SECS: f64 = 0.08;

struct BucketState {
    tokens: f64,
    last_refill: Instant,
    idle_secs: f64,
    active_secs: f64,
    brake_cooldown_secs: f64,
    expand_cooldown_secs: f64,
}

pub struct UplinkLimiter {
    rate_bps: AtomicU64,
    tx_bytes_window: AtomicU64,
    bucket: StdMutex<BucketState>,
}

impl UplinkLimiter {
    pub fn new() -> Self {
        let init_burst = burst_for_rate(UPLINK_INITIAL_BPS);
        Self {
            rate_bps: AtomicU64::new(UPLINK_INITIAL_BPS),
            tx_bytes_window: AtomicU64::new(0),
            bucket: StdMutex::new(BucketState {
                tokens: init_burst,
                last_refill: Instant::now(),
                idle_secs: 0.0,
                active_secs: 0.0,
                brake_cooldown_secs: 0.0,
                expand_cooldown_secs: 0.0,
            }),
        }
    }

    pub fn current_rate_mbps(&self) -> f64 {
        self.rate_bps.load(Ordering::Relaxed) as f64 / 1_000_000.0
    }

    /// Reserve `bytes` from the shared dynamic uplink token bucket.
    /// Small interactive bursts (ACKs, HTTP GET, TLS handshakes, gaming) complete
    /// immediately with 0ms sleep; sustained bulk uploads exceeding the dynamic cap
    /// sleep briefly, backpressuring `tcp_r.read_buf` via local TCP flow control.
    pub async fn acquire(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.tx_bytes_window
            .fetch_add(bytes as u64, Ordering::Relaxed);

        let wait = {
            let mut g = self.bucket.lock().unwrap();
            let now = Instant::now();
            let dt = now.duration_since(g.last_refill).as_secs_f64();
            g.last_refill = now;

            let rate_bps = self.rate_bps.load(Ordering::Relaxed);
            let bytes_per_sec = (rate_bps as f64) / 8.0;
            let max_burst = burst_for_rate(rate_bps);

            g.tokens = (g.tokens + dt * bytes_per_sec).min(max_burst);
            g.tokens -= bytes as f64;

            if g.tokens >= 0.0 {
                Duration::ZERO
            } else {
                let deficit = -g.tokens;
                let secs = (deficit / bytes_per_sec).clamp(0.001, 0.25);
                Duration::from_secs_f64(secs)
            }
        };

        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }

    /// Periodic controller tick (recommended every 250ms).
    /// `rtt_secs`: current minimum active tunnel RTT in seconds (used to pace cooldowns
    ///   so one RTT spike never triggers multi-tick double-braking before SRTT settles).
    /// `shared_delta_ms`: minimum `(rtt - base_rtt)` across active UP paths.
    /// `max_delta_ms`: maximum `(rtt - base_rtt)` across active UP paths.
    /// `dual_paths`: true when both v4 and v6 tunnels are UP.
    pub fn on_tick(
        &self,
        dt_secs: f64,
        rtt_secs: f64,
        shared_delta_ms: f64,
        max_delta_ms: f64,
        dual_paths: bool,
    ) -> f64 {
        let d_bytes = self.tx_bytes_window.swap(0, Ordering::Relaxed);
        let dt = dt_secs.max(0.05);
        let tx_bps = (d_bytes as f64 * 8.0) / dt;
        self.apply_control(dt, rtt_secs, tx_bps, shared_delta_ms, max_delta_ms, dual_paths)
    }

    /// Pure control-law step (exposed for deterministic unit testing).
    pub fn apply_control(
        &self,
        dt_secs: f64,
        rtt_secs: f64,
        tx_bps: f64,
        shared_delta_ms: f64,
        max_delta_ms: f64,
        dual_paths: bool,
    ) -> f64 {
        let cur = self.rate_bps.load(Ordering::Relaxed) as f64;
        let rtt = rtt_secs.clamp(0.02, 1.0);
        let mut g = self.bucket.lock().unwrap();

        g.brake_cooldown_secs = (g.brake_cooldown_secs - dt_secs).max(0.0);
        g.expand_cooldown_secs = (g.expand_cooldown_secs - dt_secs).max(0.0);

        let mod_max_thresh = if dual_paths {
            MODERATE_DUAL_MAX_DELTA_MS
        } else {
            MODERATE_SHARED_DELTA_MS
        };
        let sev_max_thresh = if dual_paths {
            SEVERE_DUAL_MAX_DELTA_MS
        } else {
            SEVERE_SHARED_DELTA_MS
        };
        let clean_max_thresh = if dual_paths {
            CLEAN_DUAL_MAX_DELTA_MS
        } else {
            CLEAN_SHARED_DELTA_MS
        };

        let next = if tx_bps >= ACTIVE_TX_THRESHOLD_BPS {
            g.idle_secs = 0.0;
            g.active_secs += dt_secs;

            let is_severe =
                shared_delta_ms >= SEVERE_SHARED_DELTA_MS || max_delta_ms >= sev_max_thresh;
            let is_moderate =
                shared_delta_ms >= MODERATE_SHARED_DELTA_MS || max_delta_ms >= mod_max_thresh;
            let is_clean =
                shared_delta_ms < CLEAN_SHARED_DELTA_MS && max_delta_ms < clean_max_thresh;

            let brake_cd = (2.0 * rtt).clamp(0.70, 2.0);
            let expand_cd = (1.5 * rtt).clamp(0.35, 0.75);

            if is_severe && g.brake_cooldown_secs <= 0.0 {
                g.brake_cooldown_secs = brake_cd;
                g.expand_cooldown_secs = brake_cd;
                (cur * 0.65).max(UPLINK_MIN_BPS as f64)
            } else if is_moderate
                && g.active_secs > WARMUP_GRACE_SECS
                && g.brake_cooldown_secs <= 0.0
            {
                g.brake_cooldown_secs = brake_cd;
                g.expand_cooldown_secs = brake_cd;
                (cur * 0.82).max(UPLINK_MIN_BPS as f64)
            } else if is_clean
                && g.brake_cooldown_secs <= 0.0
                && g.expand_cooldown_secs <= 0.0
                && tx_bps >= cur * EXPAND_UTIL_RATIO
            {
                g.expand_cooldown_secs = expand_cd;
                (cur * 1.25 + 4_000_000.0).min(UPLINK_MAX_BPS as f64)
            } else {
                cur
            }
        } else {
            g.active_secs = 0.0;
            g.idle_secs += dt_secs;
            if g.idle_secs >= 5.0 && cur < UPLINK_INITIAL_BPS as f64 {
                (cur + 6_000_000.0 * dt_secs).min(UPLINK_INITIAL_BPS as f64)
            } else if g.idle_secs >= 30.0 && cur > (UPLINK_INITIAL_BPS * 2) as f64 {
                (cur - 15_000_000.0 * dt_secs).max((UPLINK_INITIAL_BPS * 2) as f64)
            } else {
                cur
            }
        };

        let next_u64 = (next.round() as u64).clamp(UPLINK_MIN_BPS, UPLINK_MAX_BPS);
        self.rate_bps.store(next_u64, Ordering::Relaxed);
        let max_burst = burst_for_rate(next_u64);
        if g.tokens > max_burst {
            g.tokens = max_burst;
        }
        next_u64 as f64 / 1_000_000.0
    }
}

fn burst_for_rate(rate_bps: u64) -> f64 {
    let b = (rate_bps as f64 / 8.0) * BURST_WINDOW_SECS;
    b.clamp(MIN_BURST_BYTES, MAX_BURST_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_quickly_on_clean_fiber_even_with_v6_jitter() {
        let lim = UplinkLimiter::new();
        assert!((lim.current_rate_mbps() - 32.0).abs() < 0.1);
        // Simulate 3.0s (12 ticks of 250ms) on 150ms RTT fiber with v6 jitter +95ms
        for _ in 0..12 {
            let cur_bps = lim.current_rate_mbps() * 1_000_000.0;
            lim.apply_control(0.25, 0.15, cur_bps * 0.85, 18.0, 95.0, true);
        }
        assert!(
            lim.current_rate_mbps() >= 120.0,
            "should auto-expand >=120 Mbps in 3s on clean fiber, got {:.1}M",
            lim.current_rate_mbps()
        );
    }

    #[test]
    fn single_bloat_event_does_not_double_brake_within_rtt_cooldown() {
        let lim = UplinkLimiter::new();
        // Warm up past 1.0s grace
        for _ in 0..5 {
            lim.apply_control(0.25, 0.30, 30_000_000.0, 40.0, 90.0, true);
        }
        let before = lim.current_rate_mbps();
        // Sustain +200ms delta for 3 consecutive 250ms ticks (0.75s, ~2.5 RTTs):
        // cooldown (0.70s) must allow ONLY ONE moderate brake (~0.82x), never collapsing to floor.
        let r1 = lim.apply_control(0.25, 0.30, 30_000_000.0, 200.0, 240.0, true);
        let r2 = lim.apply_control(0.25, 0.30, 30_000_000.0, 200.0, 240.0, true);
        let r3 = lim.apply_control(0.25, 0.30, 30_000_000.0, 200.0, 240.0, true);
        assert!(r1 < before * 0.90, "first tick should brake moderately");
        assert!(
            (r2 - r1).abs() < 0.1 && (r3 - r1).abs() < 0.1,
            "cooldown must prevent multi-tick double braking: r1={:.1} r2={:.1} r3={:.1}",
            r1,
            r2,
            r3
        );
    }

    #[test]
    fn download_to_upload_warmup_grace_ignores_residual_srtt() {
        let lim = UplinkLimiter::new();
        // First 1.0s of upload right after heavy download carries +180ms residual SRTT
        for _ in 0..4 {
            lim.apply_control(0.25, 0.29, 25_000_000.0, 180.0, 230.0, true);
        }
        assert!(
            (lim.current_rate_mbps() - 32.0).abs() < 0.1,
            "1s warmup grace must ignore residual moderate download SRTT, got {:.1}M",
            lim.current_rate_mbps()
        );
    }

    #[test]
    fn severe_bufferbloat_brakes_immediately_even_during_warmup() {
        let lim = UplinkLimiter::new();
        let after = lim.apply_control(0.25, 0.30, 30_000_000.0, 400.0, 500.0, true);
        assert!(
            after < 22.0,
            "severe bufferbloat (>=320ms) must brake immediately, got {:.1}M",
            after
        );
    }

    #[test]
    fn ignores_downlink_rtt_jitter_when_uplink_is_idle() {
        let lim = UplinkLimiter::new();
        // Heavy download (only ~1.5 Mbps on t2q) + 400ms RTT spike
        for _ in 0..10 {
            lim.apply_control(0.25, 0.30, 1_500_000.0, 400.0, 500.0, true);
        }
        assert!(
            (lim.current_rate_mbps() - 32.0).abs() < 0.1,
            "pure download must never shrink uplink cap, got {:.1}M",
            lim.current_rate_mbps()
        );
    }

    #[test]
    fn recovers_toward_initial_after_idle() {
        let lim = UplinkLimiter::new();
        // Repeatedly trigger severe bloat across cooldown windows to push cap low
        for _ in 0..12 {
            lim.apply_control(0.50, 0.30, 15_000_000.0, 400.0, 500.0, true);
        }
        assert!(lim.current_rate_mbps() <= 10.0);
        // Idle for 10 seconds -> should recover back toward initial 32 Mbps
        for _ in 0..40 {
            lim.apply_control(0.25, 0.30, 0.0, 0.0, 0.0, true);
        }
        assert!(
            lim.current_rate_mbps() >= 31.5,
            "should recover toward initial 32M after idle, got {:.1}M",
            lim.current_rate_mbps()
        );
    }
}
