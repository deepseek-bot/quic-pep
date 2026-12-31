use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

/// Dynamic delay-based uplink rate limiter (RTT-paced AIMD / Vegas-style with
/// derivative anti-windup) shared across all client TCP->QUIC streams to prevent
/// WAN uplink bufferbloat (e.g. 5G cellular modems with multi-second RLC buffers)
/// while auto-expanding on high-speed links (e.g. Gigabit fiber) with zero static
/// speed configuration.
pub const UPLINK_INITIAL_BPS: u64 = 12_000_000;
pub const UPLINK_MIN_BPS: u64 = 2_000_000;
pub const UPLINK_MAX_BPS: u64 = 500_000_000;

const ACTIVE_TX_THRESHOLD_BPS: f64 = 2_000_000.0;
const WARMUP_GRACE_SECS: f64 = 0.75;

// Separate normal 5G cellular scheduling jitter (+50..110ms) from true uplink
// bufferbloat (+300..3500ms). When both paths are UP, `shared_delta_ms` = min(d4, d6)
// isolates shared WAN congestion from single-path remote jitter.
const CLEAN_SHARED_DELTA_MS: f64 = 90.0;
const CLEAN_DUAL_MAX_DELTA_MS: f64 = 260.0;
const MODERATE_SHARED_DELTA_MS: f64 = 160.0;
const MODERATE_DUAL_MAX_DELTA_MS: f64 = 360.0;
const SEVERE_SHARED_DELTA_MS: f64 = 420.0;
const SEVERE_DUAL_MAX_DELTA_MS: f64 = 600.0;
const CATASTROPHIC_SHARED_DELTA_MS: f64 = 800.0;
const DRAINING_DROP_MS: f64 = 15.0;
const FAST_DRAIN_MIN_DROP_MS: f64 = 40.0;
const FAST_DRAIN_DROP_RATIO: f64 = 0.10;

const EXPAND_UTIL_RATIO: f64 = 0.55;
const RECOVER_UTIL_RATIO: f64 = 0.65;
const MIN_BURST_BYTES: f64 = 64.0 * 1024.0;
const MAX_BURST_BYTES: f64 = 1024.0 * 1024.0;
const BURST_WINDOW_SECS: f64 = 0.08;

struct BucketState {
    tokens: f64,
    last_refill: Instant,
    idle_secs: f64,
    active_secs: f64,
    brake_cooldown_secs: f64,
    expand_cooldown_secs: f64,
    last_eval_shared_delta_ms: f64,
    last_eval_max_delta_ms: f64,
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
                last_eval_shared_delta_ms: 0.0,
                last_eval_max_delta_ms: 0.0,
            }),
        }
    }

    pub fn current_rate_mbps(&self) -> f64 {
        self.rate_bps.load(Ordering::Relaxed) as f64 / 1_000_000.0
    }

    /// Account interactive stream bytes (< 256 KiB) for telemetry without sleeping on
    /// the bulk token bucket, so HTTP requests, TLS handshakes, SSH keystrokes, and
    /// gaming traffic are never blocked up to 250ms behind a saturated bulk upload.
    #[inline]
    pub fn record_interactive(&self, bytes: usize) {
        if bytes > 0 {
            self.tx_bytes_window
                .fetch_add(bytes as u64, Ordering::Relaxed);
        }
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
        self.apply_control(
            dt,
            rtt_secs,
            tx_bps,
            shared_delta_ms,
            max_delta_ms,
            dual_paths,
        )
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

        let active_thresh = (cur * 0.50).min(ACTIVE_TX_THRESHOLD_BPS);
        let next = if tx_bps >= active_thresh {
            g.idle_secs = 0.0;
            g.active_secs += dt_secs;

            let is_catastrophic = shared_delta_ms >= CATASTROPHIC_SHARED_DELTA_MS;
            let is_severe =
                shared_delta_ms >= SEVERE_SHARED_DELTA_MS || max_delta_ms >= sev_max_thresh;
            let is_moderate =
                shared_delta_ms >= MODERATE_SHARED_DELTA_MS || max_delta_ms >= mod_max_thresh;
            let is_clean =
                shared_delta_ms < CLEAN_SHARED_DELTA_MS && max_delta_ms < clean_max_thresh;

            // Derivative anti-windup: if the queue is already visibly draining since the
            // last brake/evaluation, hold steady for ~1 RTT instead of cascading brakes
            // down to the floor while waiting for a multi-second cellular RLC buffer to empty.
            let is_draining = if shared_delta_ms >= MODERATE_SHARED_DELTA_MS {
                shared_delta_ms + DRAINING_DROP_MS < g.last_eval_shared_delta_ms
            } else {
                max_delta_ms + DRAINING_DROP_MS < g.last_eval_max_delta_ms
            };
            let is_fast_draining = if shared_delta_ms >= SEVERE_SHARED_DELTA_MS {
                let req = (g.last_eval_shared_delta_ms * FAST_DRAIN_DROP_RATIO)
                    .max(FAST_DRAIN_MIN_DROP_MS);
                g.last_eval_shared_delta_ms > 0.0
                    && shared_delta_ms + req <= g.last_eval_shared_delta_ms
            } else {
                let req = (g.last_eval_max_delta_ms * FAST_DRAIN_DROP_RATIO)
                    .max(FAST_DRAIN_MIN_DROP_MS);
                g.last_eval_max_delta_ms > 0.0 && max_delta_ms + req <= g.last_eval_max_delta_ms
            };

            let brake_cd = (2.0 * rtt).clamp(0.75, 2.0);
            let drain_hold_cd = rtt.clamp(0.40, 1.0);
            let expand_cd = (1.5 * rtt).clamp(0.35, 0.75);
            let min_expand_active = (2.0 * rtt).clamp(0.55, 1.0);

            if is_catastrophic && g.brake_cooldown_secs <= 0.0 {
                g.last_eval_shared_delta_ms = shared_delta_ms;
                g.last_eval_max_delta_ms = max_delta_ms;
                g.expand_cooldown_secs = brake_cd;
                if is_fast_draining {
                    g.brake_cooldown_secs = drain_hold_cd;
                    cur
                } else {
                    g.brake_cooldown_secs = brake_cd.min(1.0);
                    (cur * 0.55).max(UPLINK_MIN_BPS as f64)
                }
            } else if is_severe && g.brake_cooldown_secs <= 0.0 {
                g.last_eval_shared_delta_ms = shared_delta_ms;
                g.last_eval_max_delta_ms = max_delta_ms;
                g.expand_cooldown_secs = brake_cd;
                if is_fast_draining {
                    g.brake_cooldown_secs = drain_hold_cd;
                    cur
                } else {
                    g.brake_cooldown_secs = brake_cd;
                    (cur * 0.70).max(UPLINK_MIN_BPS as f64)
                }
            } else if is_moderate
                && g.active_secs > WARMUP_GRACE_SECS
                && g.brake_cooldown_secs <= 0.0
            {
                g.last_eval_shared_delta_ms = shared_delta_ms;
                g.last_eval_max_delta_ms = max_delta_ms;
                if is_draining {
                    g.brake_cooldown_secs = drain_hold_cd;
                    g.expand_cooldown_secs = expand_cd;
                    cur
                } else {
                    g.brake_cooldown_secs = brake_cd;
                    g.expand_cooldown_secs = brake_cd;
                    (cur * 0.85).max(UPLINK_MIN_BPS as f64)
                }
            } else if is_clean
                && g.active_secs >= min_expand_active
                && g.brake_cooldown_secs <= 0.0
                && g.expand_cooldown_secs <= 0.0
                && tx_bps >= cur * EXPAND_UTIL_RATIO
            {
                g.expand_cooldown_secs = expand_cd;
                g.last_eval_shared_delta_ms = shared_delta_ms;
                g.last_eval_max_delta_ms = max_delta_ms;
                (cur * 1.30 + 4_000_000.0).min(UPLINK_MAX_BPS as f64)
            } else if !is_moderate
                && cur < UPLINK_INITIAL_BPS as f64
                && g.active_secs >= min_expand_active
                && g.brake_cooldown_secs <= 0.0
                && g.expand_cooldown_secs <= 0.0
                && tx_bps >= cur * RECOVER_UTIL_RATIO
            {
                // Gentle recovery when knocked below initial rate on a jittery cellular link
                // that is no longer moderately congested (e.g. +95..140ms normal 5G jitter).
                g.expand_cooldown_secs = expand_cd;
                g.last_eval_shared_delta_ms = shared_delta_ms;
                g.last_eval_max_delta_ms = max_delta_ms;
                (cur + 2_000_000.0).min(UPLINK_INITIAL_BPS as f64)
            } else {
                if g.brake_cooldown_secs <= 0.0 {
                    // Track draining progress when holding steady
                    g.last_eval_shared_delta_ms = shared_delta_ms;
                    g.last_eval_max_delta_ms = max_delta_ms;
                }
                cur
            }
        } else {
            g.active_secs = 0.0;
            g.idle_secs += dt_secs;
            g.last_eval_shared_delta_ms = shared_delta_ms;
            g.last_eval_max_delta_ms = max_delta_ms;
            if g.idle_secs >= 5.0 && cur < UPLINK_INITIAL_BPS as f64 {
                (cur + 6_000_000.0 * dt_secs).min(UPLINK_INITIAL_BPS as f64)
            } else if g.idle_secs >= 15.0 && cur > UPLINK_INITIAL_BPS as f64 {
                (cur - 12_000_000.0 * dt_secs).max(UPLINK_INITIAL_BPS as f64)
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
        assert!((lim.current_rate_mbps() - 12.0).abs() < 0.1);
        // Simulate 4.0s (16 ticks of 250ms) on 150ms RTT fiber with v6 jitter +95ms
        for _ in 0..16 {
            let cur_bps = lim.current_rate_mbps() * 1_000_000.0;
            lim.apply_control(0.25, 0.15, cur_bps * 0.85, 18.0, 95.0, true);
        }
        assert!(
            lim.current_rate_mbps() >= 120.0,
            "should auto-expand >=120 Mbps in 4s on clean fiber, got {:.1}M",
            lim.current_rate_mbps()
        );
    }

    #[test]
    fn does_not_expand_blindly_before_first_rtt_feedback() {
        let lim = UplinkLimiter::new();
        // First 0.50s (2 ticks) on 300ms RTT link: must hold initial 12M until feedback arrives
        lim.apply_control(0.25, 0.30, 11_000_000.0, 5.0, 10.0, true);
        lim.apply_control(0.25, 0.30, 11_000_000.0, 5.0, 10.0, true);
        assert!(
            (lim.current_rate_mbps() - 12.0).abs() < 0.1,
            "should not expand before 1.5*RTT feedback, got {:.1}M",
            lim.current_rate_mbps()
        );
    }

    #[test]
    fn derivative_guard_holds_steady_while_queue_is_draining() {
        let lim = UplinkLimiter::new();
        // Warm up past grace and expand once
        for _ in 0..5 {
            lim.apply_control(0.25, 0.30, 19_000_000.0, 40.0, 90.0, true);
        }
        // First moderate bloat spike at +260ms -> brakes once
        let r1 = lim.apply_control(0.25, 0.30, 22_000_000.0, 260.0, 300.0, true);
        // After cooldown (0.75s), queue is visibly draining (260ms -> 200ms) -> must NOT brake again
        lim.apply_control(0.75, 0.30, 18_000_000.0, 200.0, 240.0, true);
        let r2 = lim.current_rate_mbps();
        assert!(
            (r2 - r1).abs() < 0.1,
            "should hold steady while moderate queue is actively draining: r1={:.1} r2={:.1}",
            r1,
            r2
        );
    }

    #[test]
    fn single_bloat_event_does_not_double_brake_within_rtt_cooldown() {
        let lim = UplinkLimiter::new();
        for _ in 0..4 {
            lim.apply_control(0.25, 0.30, 18_000_000.0, 40.0, 90.0, true);
        }
        let before = lim.current_rate_mbps();
        let r1 = lim.apply_control(0.25, 0.30, 18_000_000.0, 220.0, 260.0, true);
        let r2 = lim.apply_control(0.25, 0.30, 18_000_000.0, 220.0, 260.0, true);
        let r3 = lim.apply_control(0.25, 0.30, 18_000_000.0, 220.0, 260.0, true);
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
    fn severe_bufferbloat_brakes_immediately_even_during_warmup() {
        let lim = UplinkLimiter::new();
        let after = lim.apply_control(0.25, 0.30, 18_000_000.0, 450.0, 550.0, true);
        assert!(
            after < 15.0,
            "severe bufferbloat (>=420ms) must brake immediately, got {:.1}M",
            after
        );
    }

    #[test]
    fn ignores_downlink_rtt_jitter_when_uplink_is_idle() {
        let lim = UplinkLimiter::new();
        for _ in 0..10 {
            lim.apply_control(0.25, 0.30, 1_500_000.0, 500.0, 600.0, true);
        }
        assert!(
            (lim.current_rate_mbps() - 12.0).abs() < 0.1,
            "pure download must never shrink uplink cap, got {:.1}M",
            lim.current_rate_mbps()
        );
    }

    #[test]
    fn recovers_toward_initial_after_idle_from_both_directions() {
        let lim = UplinkLimiter::new();
        // Push low
        for _ in 0..12 {
            lim.apply_control(0.80, 0.30, 15_000_000.0, 500.0, 600.0, true);
        }
        assert!(lim.current_rate_mbps() <= 10.0);
        // Idle 10s -> recovers back to 12M
        for _ in 0..40 {
            lim.apply_control(0.25, 0.30, 0.0, 0.0, 0.0, true);
        }
        assert!(
            (lim.current_rate_mbps() - 12.0).abs() < 0.5,
            "should recover toward initial 12M after idle, got {:.1}M",
            lim.current_rate_mbps()
        );
        // Expand high on fiber, then idle 25s -> relaxes back to 12M
        for _ in 0..12 {
            let cur = lim.current_rate_mbps() * 1_000_000.0;
            lim.apply_control(0.25, 0.10, cur * 0.9, 10.0, 15.0, true);
        }
        assert!(lim.current_rate_mbps() > 60.0);
        for _ in 0..100 {
            lim.apply_control(0.25, 0.10, 0.0, 0.0, 0.0, true);
        }
        assert!(
            (lim.current_rate_mbps() - 12.0).abs() < 0.5,
            "should relax back down to 12M after extended idle, got {:.1}M",
            lim.current_rate_mbps()
        );
    }

    #[test]
    fn dual_path_single_leg_severe_bloat_brakes_before_1s_rtt() {
        let lim = UplinkLimiter::new();
        // Warm up and expand once
        for _ in 0..5 {
            lim.apply_control(0.25, 0.30, 19_000_000.0, 20.0, 50.0, true);
        }
        let peak = lim.current_rate_mbps();
        // One leg spikes +650ms while idle peer shows +120ms -> must trigger severe brake
        let after = lim.apply_control(0.25, 0.30, 25_000_000.0, 120.0, 650.0, true);
        assert!(
            after < peak * 0.75,
            "single-leg +650ms bloat in dual mode must brake immediately: peak={:.1} after={:.1}",
            peak,
            after
        );
    }

    #[test]
    fn catastrophic_cellular_bloat_brakes_fast_below_8m() {
        let lim = UplinkLimiter::new();
        // Simulate weak cellular uplink (<8M) where shared RTT stays bloated at +1200ms over 2.5s
        for _ in 0..10 {
            lim.apply_control(0.25, 1.0, 12_000_000.0, 1200.0, 1400.0, true);
        }
        assert!(
            lim.current_rate_mbps() <= 6.5,
            "catastrophic >800ms shared bloat must brake below 6.5M within 2.5s, got {:.1}M",
            lim.current_rate_mbps()
        );
    }

    #[test]
    fn draining_catastrophic_queue_does_not_cascade_brake_to_floor() {
        let lim = UplinkLimiter::new();
        // Single huge cellular spike (+2200ms) -> brakes once from 12M to ~6.6M
        let r1 = lim.apply_control(0.25, 0.80, 11_000_000.0, 2200.0, 2400.0, true);
        assert!(r1 <= 7.0 && r1 >= 6.0, "expected single 0.55x brake (~6.6M), got {:.1}M", r1);

        // Next 3 seconds: queue visibly drains 2200 -> 1500 -> 900 -> 450ms -> must HOLD ~6.6M
        // instead of cascading 6.6 -> 3.6 -> 2.0M while modem RLC buffer finishes emptying.
        for &(delta, rtt) in &[
            (1800.0, 0.70),
            (1500.0, 0.65),
            (1200.0, 0.60),
            (900.0, 0.55),
            (600.0, 0.45),
            (450.0, 0.40),
        ] {
            lim.apply_control(0.50, rtt, 6_000_000.0, delta, delta + 100.0, true);
        }
        assert!(
            (lim.current_rate_mbps() - r1).abs() < 0.2,
            "fast-draining RLC queue must not cascade-brake to floor: r1={:.1}M now={:.1}M",
            r1,
            lim.current_rate_mbps()
        );
    }

    #[test]
    fn moderate_draining_guard_holds_across_sub_rtt_ticks() {
        let lim = UplinkLimiter::new();
        for _ in 0..5 {
            lim.apply_control(0.25, 0.33, 11_000_000.0, 40.0, 80.0, false);
        }
        let r1 = lim.apply_control(0.25, 0.33, 15_000_000.0, 260.0, 260.0, false);
        // After cooldown (0.75s), queue drops 260 -> 210ms on tick A, then stays 210ms on
        // tick B 250ms later (< 1 RTT of 330ms): must NOT re-brake on tick B.
        lim.apply_control(0.75, 0.33, 12_000_000.0, 210.0, 210.0, false);
        lim.apply_control(0.25, 0.33, 12_000_000.0, 210.0, 210.0, false);
        assert!(
            (lim.current_rate_mbps() - r1).abs() < 0.1,
            "sub-RTT tick after draining hold must not double-brake: r1={:.1} now={:.1}",
            r1,
            lim.current_rate_mbps()
        );
    }

    #[test]
    fn weak_uplink_recovers_gently_under_cellular_jitter() {
        let lim = UplinkLimiter::new();
        // Push down to ~3.6M via persistent bloat
        for _ in 0..6 {
            lim.apply_control(0.50, 0.60, 10_000_000.0, 1000.0, 1000.0, false);
        }
        assert!(lim.current_rate_mbps() <= 4.0);

        // Once queue settles to normal 5G single-path jitter (+115ms, >90ms clean but <160ms moderate),
        // rate must gently recover toward 12M instead of staying pinned at 2-3M.
        for _ in 0..16 {
            let cur = lim.current_rate_mbps() * 1_000_000.0;
            lim.apply_control(0.25, 0.33, cur * 0.90, 115.0, 115.0, false);
        }
        assert!(
            lim.current_rate_mbps() >= 9.0,
            "weak uplink should recover gently under +115ms jitter, got {:.1}M",
            lim.current_rate_mbps()
        );
    }

    #[test]
    fn interactive_recording_accounts_tx_without_touching_bulk_deficit() {
        let lim = UplinkLimiter::new();
        {
            // Simulate a deeply saturated bulk upload pushing tokens negative
            let mut g = lim.bucket.lock().unwrap();
            g.tokens = -500_000.0;
        }
        lim.record_interactive(4096);
        assert_eq!(lim.tx_bytes_window.load(Ordering::Relaxed), 4096);
        // Bulk token bucket remains untouched while interactive bytes bypass sleep
        assert_eq!(lim.bucket.lock().unwrap().tokens, -500_000.0);
    }
}
