use crate::asym::{probe_direct_v4, send_punch_async, AsymClientSocket};
use crate::obfs::wrap_udp_socket;
use crate::proto::{
    build_asym_transport_config, build_client_transport_config, crypto_provider,
    decode_pong_stats_payload, load_psk, parse_port_range, relay_bidi_tracked,
    write_mp_relay_header, write_relay_header, PeerDownlinkStats, RelayTarget, ALPN_H3,
    CTRL_AUTH_OK, CTRL_MAGIC, CTRL_PING, CTRL_PONG, CTRL_PONG_STATS, PING_FLAG_WANT_STATS,
    PRIO_CTRL, PRIO_INTERACTIVE, PSK_LEN,
};
use crate::sock::{bind_tproxy_v4, bind_tproxy_v6, bind_udp_socket, tune_tcp};
use crate::stripe::{
    relay_bidi_mp_client, run_client_uni_acceptor, StripeHub, CTRL_JOIN_GROUP, GROUP_ID_LEN,
};
use crate::uplink::UplinkLimiter;
use anyhow::{anyhow, bail, Context, Result};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, Endpoint, EndpointConfig, VarInt};
use rand::Rng;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::{Mutex as AsyncMutex, Notify, RwLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelMode {
    Failover,
    DualActive,
}

pub struct ClientOpts {
    pub sni: String,
    pub primary: Ipv4Addr,
    pub fallback: Ipv6Addr,
    pub ports: String,
    pub psk_file: PathBuf,
    pub tproxy_v4: SocketAddrV4,
    pub tproxy_v6: SocketAddrV6,
    pub nft_script: Option<PathBuf>,
    pub primary_probe_secs: u64,
    pub backoff_init_secs: u64,
    pub backoff_max_secs: u64,
    pub mode: TunnelMode,
    pub ramp_secs: u64,
    pub probe_init_secs: u64,
    pub probe_max_secs: u64,
    pub obfs: bool,
    pub asym_v4: bool,
    pub stripe: bool,
    pub v4_conns: usize,
    pub v6_conns: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathKind {
    V4,
    V6,
}

impl PathKind {
    fn label(self) -> &'static str {
        match self {
            PathKind::V4 => "v4",
            PathKind::V6 => "v6",
        }
    }
}

const HB_INTERVAL_OK: Duration = Duration::from_secs(3);
const HB_INTERVAL_MISS: Duration = Duration::from_millis(500);
const HB_TIMEOUT: Duration = Duration::from_millis(2500);
const HB_MAX_MISSES: u32 = 3;

const IPV4_PROBATION_PINGS: u32 = 4;
const IPV4_PROBATION_INTERVAL: Duration = Duration::from_secs(5);
const IPV4_PROBATION_TIMEOUT: Duration = Duration::from_secs(4);
const IPV4_SHORT_LIVED_SECS: u64 = 600;
const IPV4_STABLE_RESET_SECS: u64 = 900;
const IPV4_PROBE_MAX_SECS: u64 = 7200;

const DUAL_PROBATION_PINGS: u32 = 3;
const DUAL_PROBATION_INTERVAL: Duration = Duration::from_secs(4);
const DUAL_PROBATION_TIMEOUT: Duration = Duration::from_secs(4);
const DUAL_SHORT_LIVED_SECS: u64 = 120;
const DUAL_STABLE_RESET_SECS: u64 = 300;
const ASYM_ROTATE_INTERVAL: Duration = Duration::from_secs(180);
const ASYM_PREV_DRAIN_SECS: u64 = 6;
const ASYM_DIRECT_PROBE_INIT_SECS: u64 = 600;
const ASYM_DIRECT_PROBE_MAX_SECS: u64 = 3600;
const ASYM_DIRECT_SHORT_LIVED_SECS: u64 = 900;
const ASYM_DIRECT_STABLE_RESET_SECS: u64 = 1800;

const TELEMETRY_TICK_MS: u64 = 500;
const STREAM_BUSY_BYTES_PER_TICK: usize = 16 * 1024;
const STREAM_BUSY_HOLD_TICKS: u8 = 3;
const RECENT_OPEN_WINDOW: Duration = Duration::from_millis(1200);
const INITIAL_BW_EST_MBPS: f64 = 30.0;
const IDLE_HIGH_BW_ANCHOR_MBPS: f64 = 80.0;
const IDLE_HIGH_BW_STALE_SECS: u64 = 600;
const MIN_BW_EST_MBPS: f64 = 5.0;
const MAX_BW_EST_MBPS: f64 = 500.0;

const RAMP_INITIAL_BOOT: f64 = 0.25;
const RAMP_INITIAL_RECOVERY: f64 = 0.12;
const RAMP_BACKOFF_FACTOR: f64 = 0.75;

const EXPLORE_STALE_SECS: f64 = 45.0;
const EXPLORE_GAIN: f64 = 0.45;
const RTT_EXPONENT: f64 = 1.3;

#[derive(Debug, Clone)]
struct PathMetrics {
    rtt_ms: f64,
    base_rtt_ms: f64,
    jitter_ms: f64,
    rx_mbps: f64,
    tx_mbps: f64,
    est_bw_mbps: f64,
    peer_dl_loss: f64,
    health: f64,
    ramp_progress: f64,
    hb_misses: u32,
    tx_stall_ms: f64,
    last_measured_at: Option<Instant>,
    last_explore_at: Option<Instant>,
    connected_at: Instant,
    next_open_token: u64,
    recent_opens: VecDeque<(Instant, u64)>,
}

fn loss_health_penalty(loss_rate: f64, black_holes: u64) -> f64 {
    if black_holes > 0 {
        return 0.40;
    }
    if loss_rate <= 0.01 {
        1.0
    } else if loss_rate <= 0.05 {
        // 1% -> 1.00, 5% -> 0.75
        1.0 - (loss_rate - 0.01) * (0.25 / 0.04)
    } else if loss_rate <= 0.15 {
        // 5% -> 0.75, 15% -> 0.25
        0.75 - (loss_rate - 0.05) * (0.50 / 0.10)
    } else {
        0.20
    }
}

struct TelemetrySample {
    dt_secs: f64,
    inst_rx_mbps: f64,
    inst_tx_mbps: f64,
    conn_rtt_ms: Option<f64>,
    loss_rate: f64,
    black_holes: u64,
    tx_stall_ms: f64,
    busy_streams: usize,
    ramp_secs: u64,
    now: Instant,
}

impl PathMetrics {
    fn new(init_rtt_ms: u64, initial_ramp: f64, now: Instant) -> Self {
        Self::new_with_bw(init_rtt_ms, initial_ramp, INITIAL_BW_EST_MBPS, now)
    }

    fn new_with_bw(
        init_rtt_ms: u64,
        initial_ramp: f64,
        initial_est_bw: f64,
        now: Instant,
    ) -> Self {
        let rtt = (init_rtt_ms as f64).max(1.0);
        Self {
            rtt_ms: rtt,
            base_rtt_ms: rtt,
            jitter_ms: 0.0,
            rx_mbps: 0.0,
            tx_mbps: 0.0,
            est_bw_mbps: initial_est_bw.clamp(MIN_BW_EST_MBPS, MAX_BW_EST_MBPS),
            peer_dl_loss: 0.0,
            health: 1.0,
            ramp_progress: initial_ramp.clamp(RAMP_INITIAL_RECOVERY, 1.0),
            hb_misses: 0,
            tx_stall_ms: 0.0,
            last_measured_at: None,
            last_explore_at: None,
            connected_at: now,
            next_open_token: 1,
            recent_opens: VecDeque::new(),
        }
    }

    fn prune_recent_opens(&mut self, now: Instant) -> usize {
        while let Some(&(opened_at, _)) = self.recent_opens.front() {
            if now.duration_since(opened_at) > RECENT_OPEN_WINDOW {
                self.recent_opens.pop_front();
            } else {
                break;
            }
        }
        self.recent_opens.len()
    }

    fn record_open(&mut self, now: Instant) -> u64 {
        self.prune_recent_opens(now);
        let token = self.next_open_token;
        self.next_open_token = self.next_open_token.wrapping_add(1).max(1);
        self.recent_opens.push_back((now, token));
        token
    }

    fn remove_recent_open(&mut self, token: u64) {
        if let Some(pos) = self.recent_opens.iter().position(|&(_, t)| t == token) {
            self.recent_opens.remove(pos);
        }
    }

    fn record_hb_ok(&mut self, rtt_ms: u64, peer_stats: Option<PeerDownlinkStats>) {
        let sample = (rtt_ms as f64).max(1.0);
        let diff = (sample - self.rtt_ms).abs();
        self.jitter_ms = 0.75 * self.jitter_ms + 0.25 * diff;
        self.rtt_ms = 0.70 * self.rtt_ms + 0.30 * sample;
        if sample < self.base_rtt_ms {
            self.base_rtt_ms = 0.65 * self.base_rtt_ms + 0.35 * sample;
        }
        self.hb_misses = 0;
        self.tx_stall_ms = 0.0;

        if let Some(ps) = peer_stats {
            let reported = ps.loss_rate.clamp(0.0, 1.0);
            // Fast attack on newly reported server-side downlink loss, smooth decay on clean
            // reports so a chronically lossy lane does not look 100% healthy between bursts,
            // while recovering cleanly once the underlying route actually stabilizes.
            if reported >= self.peer_dl_loss {
                self.peer_dl_loss = 0.25 * self.peer_dl_loss + 0.75 * reported;
            } else {
                self.peer_dl_loss = 0.70 * self.peer_dl_loss + 0.30 * reported;
                if self.peer_dl_loss < 0.001 {
                    self.peer_dl_loss = 0.0;
                }
            }
        }
    }

    fn record_hb_miss(&mut self, misses: u32) {
        self.hb_misses = misses;
        self.health = (self.health * 0.5).max(0.10);
        if self.ramp_progress < 1.0 {
            self.ramp_progress =
                (self.ramp_progress * RAMP_BACKOFF_FACTOR).max(RAMP_INITIAL_RECOVERY);
        }
    }

    /// Closed-loop continuous telemetry update:
    /// - tracks smoothed throughput, RTT & queue inflation
    /// - probes bandwidth headroom upward when clean & unsaturated, clamps on queueing/loss
    /// - drives QoS-friendly AIMD ramp where faster/cleaner paths climb faster and carry more load
    fn update_telemetry(&mut self, s: &TelemetrySample) {
        let dt = s.dt_secs.max(0.1);
        let alpha = (dt / (dt + 0.6)).clamp(0.20, 0.65);
        self.rx_mbps = (1.0 - alpha) * self.rx_mbps + alpha * s.inst_rx_mbps;
        self.tx_mbps = (1.0 - alpha) * self.tx_mbps + alpha * s.inst_tx_mbps;
        self.tx_stall_ms = s.tx_stall_ms;
        let load_mbps = self.rx_mbps.max(self.tx_mbps);
        let inst_load_mbps = s.inst_rx_mbps.max(s.inst_tx_mbps);

        if let Some(conn_rtt) = s.conn_rtt_ms {
            if (1.0..5000.0).contains(&conn_rtt) {
                let diff = (conn_rtt - self.rtt_ms).abs();
                self.jitter_ms = 0.80 * self.jitter_ms + 0.20 * diff;
                self.rtt_ms = 0.72 * self.rtt_ms + 0.28 * conn_rtt;
            }
        }

        // Minimum-filtered baseline RTT with slow upward drift (+1.5 ms/min) to adapt to route shifts
        if self.rtt_ms < self.base_rtt_ms {
            self.base_rtt_ms = 0.65 * self.base_rtt_ms + 0.35 * self.rtt_ms;
        } else {
            self.base_rtt_ms = (self.base_rtt_ms + 0.025 * dt).min(self.rtt_ms);
        }
        let queue_delta_ms = (self.rtt_ms - self.base_rtt_ms).max(0.0);
        let queue_inflation = queue_delta_ms / self.base_rtt_ms.max(10.0);

        // Continuous health score [0.10, 1.0], combining both local uplink loss and
        // server-reported downlink loss symmetrically across all lanes.
        let eff_loss = s.loss_rate.max(self.peer_dl_loss);
        let rtt_ratio = (self.base_rtt_ms / self.rtt_ms.max(1.0)).clamp(0.45, 1.0);
        let miss_penalty = 0.5_f64.powi(self.hb_misses as i32);
        let loss_penalty = loss_health_penalty(eff_loss, s.black_holes);
        let target_health = (rtt_ratio * miss_penalty * loss_penalty).clamp(0.10, 1.0);
        if target_health < self.health {
            self.health = 0.40 * self.health + 0.60 * target_health;
        } else {
            self.health = 0.78 * self.health + 0.22 * target_health;
        }

        // Closed-loop QoS AIMD ramp:
        // Clean traffic delivery proves headroom and accelerates ramp up to 4x;
        // genuine path trouble (loss > 4%, blackholes, or repeated heartbeat misses >= 2)
        // steps ramp back multiplicatively. Clean zero-loss high-rate queueing (`heavy_rtt_bloat`)
        // or a single transient heartbeat miss pauses climbing without crushing a healthy
        // saturated lane down to ramp=12% (cap=1 stream).
        let heavy_rtt_bloat = queue_inflation > 0.70 && queue_delta_ms > 120.0;
        let hard_stressed = self.hb_misses >= 2 || s.black_holes > 0 || eff_loss > 0.04;
        let stressed =
            hard_stressed || self.hb_misses > 0 || (heavy_rtt_bloat && inst_load_mbps > 5.0);
        if hard_stressed {
            if self.ramp_progress < 1.0 || s.black_holes > 0 || self.hb_misses >= 2 {
                let factor = RAMP_BACKOFF_FACTOR.powf(dt.min(1.0));
                self.ramp_progress = (self.ramp_progress * factor).max(RAMP_INITIAL_RECOVERY);
            }
        } else if !stressed && self.ramp_progress < 1.0 {
            let base_step = dt / (s.ramp_secs.max(10) as f64);
            let clean_traffic_boost =
                if inst_load_mbps >= 2.0 && !heavy_rtt_bloat && queue_delta_ms < 100.0 && eff_loss < 0.01 {
                    1.0 + (load_mbps / 25.0).min(3.0)
                } else {
                    1.0
                };
            self.ramp_progress = (self.ramp_progress + base_step * clean_traffic_boost).min(1.0);
        }

        // Fast headroom-aware downlink bandwidth estimator (BBR-style delivery + queueing feedback).
        // Driven strictly by downlink (`rx_mbps`) so pure-upload cellular congestion (or asym-v4
        // IPv6-routed uplink traffic) never overwrites or crushes a path's downlink capacity estimate.
        // Treat `--stripe`-loaded secondary lanes (`inst_rx_mbps >= 5.0`) symmetrically with
        // primary-owned busy streams, and cap speculative flat-RTT upward probing at +20% above
        // proven delivery so smooth low-queue BBR cannot hallucinate phantom headroom on a
        // saturated high-RTT lane and hijack interactive short flows.
        let eff_busy = s.busy_streams.max(usize::from(s.inst_rx_mbps >= 5.0));
        if s.inst_rx_mbps >= 2.0 {
            self.last_measured_at = Some(s.now);
            let congested = s.black_holes > 0
                || self.hb_misses > 0
                || eff_loss > 0.02
                || (queue_inflation > 0.22 && queue_delta_ms > 45.0);

            if s.inst_rx_mbps > self.est_bw_mbps {
                // Immediately lift estimate when path proves higher downlink delivery rate
                self.est_bw_mbps = (0.35 * self.est_bw_mbps + 0.65 * s.inst_rx_mbps)
                    .min(MAX_BW_EST_MBPS);
            } else if congested && eff_busy >= 1 {
                // Queue buildup or loss under active downlink load -> converge onto true bottleneck capacity
                let pull = if s.black_holes > 0 || eff_loss > 0.05 {
                    0.30
                } else {
                    0.18
                };
                self.est_bw_mbps = ((1.0 - pull) * self.est_bw_mbps
                    + pull * self.rx_mbps.max(MIN_BW_EST_MBPS))
                .max(MIN_BW_EST_MBPS);
            } else if eff_busy >= 1
                && self.rx_mbps >= self.est_bw_mbps * 0.65
                && queue_inflation < 0.10
                && eff_loss < 0.01
            {
                // Clean downlink delivery approaching estimate with flat RTT -> probe remaining
                // headroom upward, bounded to +20% (or +10M) above proven delivery rate.
                let probe_ceiling = (self.rx_mbps * 1.20)
                    .max(self.rx_mbps + 10.0)
                    .min(MAX_BW_EST_MBPS);
                if self.est_bw_mbps < probe_ceiling {
                    let growth = (self.est_bw_mbps * 0.12 + 3.0) * dt;
                    self.est_bw_mbps = (self.est_bw_mbps + growth).min(probe_ceiling);
                }
            } else if s.busy_streams >= 2 && self.rx_mbps < self.est_bw_mbps * 0.80 {
                // Multiple active downlink streams plateauing below estimate -> gently tighten estimate
                let decay = 0.10 * dt.min(1.0);
                self.est_bw_mbps = ((1.0 - decay) * self.est_bw_mbps
                    + decay * self.rx_mbps.max(MIN_BW_EST_MBPS))
                .max(MIN_BW_EST_MBPS);
            }
        } else if s.inst_tx_mbps >= 2.0 {
            // Pure upload in progress: keep downlink `est_bw_mbps` intact.
        } else {
            // Stale idle path that was previously throttled low gently relaxes toward neutral prior;
            // likewise, a long-idle path carrying a stale benchmark peak (>80M) relaxes very gently
            // (~23 min half-life after 10 min idle) so short browsing pauses never erase proven
            // capacity gaps, while multi-hour day/evening shifts still adapt symmetrically.
            let idle_secs = match self.last_measured_at {
                Some(t) => s.now.duration_since(t).as_secs(),
                None => s.now.duration_since(self.connected_at).as_secs(),
            };
            let stale_low = match self.last_measured_at {
                Some(_) => idle_secs >= 60,
                None => idle_secs >= 30,
            };
            if stale_low && self.health >= 0.90 && self.est_bw_mbps < INITIAL_BW_EST_MBPS {
                let relax = (0.015 * dt).min(0.05);
                self.est_bw_mbps =
                    (1.0 - relax) * self.est_bw_mbps + relax * INITIAL_BW_EST_MBPS;
            } else if self.last_measured_at.is_some()
                && idle_secs >= IDLE_HIGH_BW_STALE_SECS
                && self.est_bw_mbps > IDLE_HIGH_BW_ANCHOR_MBPS
            {
                let relax = (0.0005 * dt).min(0.01);
                self.est_bw_mbps =
                    (1.0 - relax) * self.est_bw_mbps + relax * IDLE_HIGH_BW_ANCHOR_MBPS;
            }
        }
    }
}

struct ActivePath {
    kind: PathKind,
    lane_name: String,
    conn: Connection,
    stable_id: usize,
    #[allow(dead_code)]
    desc: String,
    open_streams: Arc<AtomicUsize>,
    busy_streams: Arc<AtomicUsize>,
    stream_trackers: StdMutex<Vec<(Weak<AtomicUsize>, u8)>>,
    metrics: Arc<StdMutex<PathMetrics>>,
}

impl ActivePath {
    fn new(
        kind: PathKind,
        conn: Connection,
        desc: String,
        init_rtt_ms: u64,
        initial_ramp: f64,
    ) -> Self {
        Self::new_with_bw(
            kind,
            kind.label().to_string(),
            conn,
            desc,
            init_rtt_ms,
            initial_ramp,
            INITIAL_BW_EST_MBPS,
        )
    }

    fn new_with_bw(
        kind: PathKind,
        lane_name: String,
        conn: Connection,
        desc: String,
        init_rtt_ms: u64,
        initial_ramp: f64,
        initial_est_bw: f64,
    ) -> Self {
        let stable_id = conn.stable_id();
        Self {
            kind,
            lane_name,
            conn,
            stable_id,
            desc,
            open_streams: Arc::new(AtomicUsize::new(0)),
            busy_streams: Arc::new(AtomicUsize::new(0)),
            stream_trackers: StdMutex::new(Vec::new()),
            metrics: Arc::new(StdMutex::new(PathMetrics::new_with_bw(
                init_rtt_ms,
                initial_ramp,
                initial_est_bw,
                Instant::now(),
            ))),
        }
    }

    fn register_stream_tracker(&self) -> Arc<AtomicUsize> {
        let counter = Arc::new(AtomicUsize::new(0));
        self.stream_trackers
            .lock()
            .unwrap()
            .push((Arc::downgrade(&counter), 0));
        counter
    }

    fn sample_busy_streams(&self) -> usize {
        let mut trackers = self.stream_trackers.lock().unwrap();
        let mut busy = 0usize;
        trackers.retain_mut(|(weak, hold_ticks)| {
            let Some(counter) = weak.upgrade() else {
                return false;
            };
            let bytes = counter.swap(0, Ordering::Relaxed);
            if bytes >= STREAM_BUSY_BYTES_PER_TICK {
                *hold_ticks = STREAM_BUSY_HOLD_TICKS;
                busy += 1;
            } else if *hold_ticks > 0 {
                *hold_ticks -= 1;
                if *hold_ticks > 0 {
                    busy += 1;
                }
            }
            true
        });
        self.busy_streams.store(busy, Ordering::Relaxed);
        busy
    }

    fn snapshot(&self, now: Instant) -> PathSnapshot {
        let mut m = self.metrics.lock().unwrap();
        let recent_opens = m.prune_recent_opens(now);
        let stall_thresh_ms = tx_stall_threshold_ms(m.base_rtt_ms, m.jitter_ms);
        let suspect = m.hb_misses > 0 || m.tx_stall_ms >= stall_thresh_ms;
        PathSnapshot {
            rtt_ms: m.rtt_ms,
            jitter_ms: m.jitter_ms,
            rx_mbps: m.rx_mbps,
            tx_mbps: m.tx_mbps,
            est_bw_mbps: m.est_bw_mbps,
            loss_rate: m.peer_dl_loss,
            health: m.health,
            ramp_progress: m.ramp_progress,
            suspect,
            open_streams: self.open_streams.load(Ordering::Relaxed),
            busy_streams: self.busy_streams.load(Ordering::Relaxed),
            recent_opens,
            last_measured_at: m.last_measured_at,
            last_explore_at: m.last_explore_at,
        }
    }
}

fn tx_stall_threshold_ms(base_rtt_ms: f64, jitter_ms: f64) -> f64 {
    (base_rtt_ms * 3.5 + jitter_ms * 4.0).clamp(1500.0, 3000.0)
}

/// True when the lane carries meaningful user-facing TX flight (`active_streams > 0`
/// where `active_streams = busy_streams + recent_opens`, or at least `2 * MTU` in flight).
/// Suppresses false `TX ACK stall` alarms on idle keep-alive sockets (`open_streams > 0`
/// with 0 active traffic) when a lone heartbeat/PING packet triggers PTO under high loss.
fn has_meaningful_tx_flight(active_streams: usize, bytes_in_flight: u64, current_mtu: u16) -> bool {
    if bytes_in_flight == 0 {
        return false;
    }
    let min_idle_flight = (current_mtu as u64).saturating_mul(2).max(2400);
    active_streams > 0 || bytes_in_flight >= min_idle_flight
}

fn next_direct_probe_secs_after_failure(cur_secs: u64, init_secs: u64) -> u64 {
    let base = cur_secs.max(init_secs);
    base.saturating_mul(2).min(ASYM_DIRECT_PROBE_MAX_SECS)
}

fn next_direct_probe_secs_after_direct_drop(cur_secs: u64, init_secs: u64, lived_secs: u64) -> u64 {
    if lived_secs >= ASYM_DIRECT_STABLE_RESET_SECS {
        init_secs
    } else if lived_secs < ASYM_DIRECT_SHORT_LIVED_SECS {
        next_direct_probe_secs_after_failure(cur_secs, init_secs)
    } else {
        cur_secs.max(init_secs).min(ASYM_DIRECT_PROBE_MAX_SECS)
    }
}

/// When all tunnel paths drop simultaneously (WAN reconnect, SIM switch, or ISP
/// failover), clear sticky `use_asym` and reset `direct_probe_secs` backoff so a
/// clean new uplink immediately uses direct IPv4 instead of waiting up to 3600s.
fn reset_asym_after_all_paths_down(
    use_asym: &mut bool,
    direct_probe_secs: &AtomicU64,
    direct_probe_init: u64,
    lane_name: &str,
) {
    *use_asym = false;
    if direct_probe_init > 0 {
        let prev = direct_probe_secs.swap(direct_probe_init, Ordering::Relaxed);
        if prev != direct_probe_init {
            eprintln!(
                "INFO dual-active {} resetting asym-v4 direct probe backoff {}s -> {}s after all paths dropped",
                lane_name, prev, direct_probe_init
            );
        }
    }
}

fn asym_rotate_interval() -> Duration {
    if let Ok(v) = std::env::var("QUIC_PEP_ASYM_ROTATE_SECS") {
        if let Ok(secs) = v.parse::<u64>() {
            if (3..=3600).contains(&secs) {
                return Duration::from_secs(secs);
            }
        }
    }
    ASYM_ROTATE_INTERVAL
}

fn asym_direct_probe_init_override() -> Option<u64> {
    std::env::var("QUIC_PEP_ASYM_DIRECT_PROBE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
}

#[derive(Debug, Clone)]
struct PathSnapshot {
    rtt_ms: f64,
    jitter_ms: f64,
    rx_mbps: f64,
    tx_mbps: f64,
    est_bw_mbps: f64,
    loss_rate: f64,
    health: f64,
    ramp_progress: f64,
    suspect: bool,
    open_streams: usize,
    busy_streams: usize,
    recent_opens: usize,
    last_measured_at: Option<Instant>,
    last_explore_at: Option<Instant>,
}

impl PathSnapshot {
    fn active_streams(&self) -> usize {
        self.busy_streams + self.recent_opens
    }

    fn is_under_ramp_cap(&self) -> bool {
        match ramp_max_streams(self.ramp_progress) {
            Some(cap) => {
                self.active_streams() < cap && self.open_streams < cap.saturating_mul(4)
            }
            None => true,
        }
    }
}

fn ramp_max_streams(ramp_progress: f64) -> Option<usize> {
    if ramp_progress >= 0.995 {
        None
    } else {
        // Continuous exponential ramp: 0.12 -> 1, 0.25 -> 2, 0.50 -> 4, 0.75 -> 8, 0.95 -> 13
        let cap = 16.0_f64.powf(ramp_progress.clamp(0.0, 1.0)).floor() as usize;
        Some(cap.max(1))
    }
}

fn effective_capacity(s: &PathSnapshot) -> f64 {
    (s.est_bw_mbps.max(MIN_BW_EST_MBPS) * s.health * s.ramp_progress).max(1.0)
}

fn committed_usage(s: &PathSnapshot, cap: f64) -> f64 {
    let measured = s.rx_mbps.max(s.tx_mbps);
    // Reserve bandwidth per recently opened (not-yet-measured) stream using busy_streams
    // rather than total active_streams so a burst of N concurrent opens genuinely consumes
    // headroom and spills overflow to peer lanes instead of shrinking 1/(N+1) forever.
    let per_recent = (cap / (s.busy_streams as f64 + 2.0)).min(35.0);
    measured + (s.recent_opens as f64) * per_recent
}

/// Unified symmetric score for any path (no mode switches, no hardcoded v4/v6 asymmetry):
///   Score = (0.65 * Headroom + 0.35 * FairShare + UCB_ExploreBonus * health) / RTT^1.3
fn path_score(me: &PathSnapshot, peer: &PathSnapshot, now: Instant) -> (f64, bool) {
    let my_cap = effective_capacity(me);
    let my_usage = committed_usage(me, my_cap);
    let headroom = (my_cap - my_usage).max(0.0);
    // Secondary `--stripe` uni-streams saturate a peer lane without registering a local
    // `OpenStreamGuard` on it. Treat any lane already carrying substantial traffic
    // (>= 5 Mbps or >= 25% of effective capacity) as having at least 1 active stream so it
    // does not claim an inflated `cap / 1` fair share or phantom UCB exploration bonus and
    // hijack interactive short flows onto a higher-RTT path.
    let measured_bw = me.rx_mbps.max(me.tx_mbps);
    let eff_streams = if me.active_streams() == 0
        && (measured_bw >= 5.0 || my_usage >= my_cap * 0.25)
    {
        1
    } else {
        me.active_streams()
    };
    let fair_share = my_cap / (eff_streams as f64 + 1.0);
    let base_bw = 0.65 * headroom + 0.35 * fair_share;

    let mut explore_bonus = 0.0;
    // Allow UCB exploration whenever the path is genuinely idle and not degraded by
    // misses/loss/blackholes (health >= 0.60 tolerates normal cellular idle RTT jitter).
    if eff_streams == 0 && me.health >= 0.60 {
        let peer_cap = effective_capacity(peer);
        let peer_usage = committed_usage(peer, peer_cap);
        let peer_util = (peer_usage / peer_cap).clamp(0.0, 1.0);
        if peer_util >= 0.30 || peer.active_streams() >= 2 {
            let fresh_at = match (me.last_measured_at, me.last_explore_at) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            let stale_frac = match fresh_at {
                Some(t) => {
                    (now.duration_since(t).as_secs_f64() / EXPLORE_STALE_SECS).clamp(0.0, 1.0)
                }
                None => 1.0,
            };
            explore_bonus = EXPLORE_GAIN * stale_frac * peer_util * peer_cap.max(40.0);
        }
    }

    // Probabilistic retransmission latency penalty for a ~16 KiB (~12-pkt) burst:
    // 0% loss -> 0ms (zero impact on clean jittery cellular links);
    // sustained downlink loss inflates effective RTT symmetrically regardless of lane.
    let loss_retx_ms = if me.loss_rate > 0.005 {
        let p_retx = 1.0 - (1.0 - me.loss_rate.clamp(0.0, 0.99)).powi(12);
        p_retx * me.rtt_ms.max(10.0)
    } else {
        0.0
    };
    let effective_rtt = me.rtt_ms.max(10.0) + 1.5 * me.jitter_ms.max(0.0) + loss_retx_ms;
    let rtt_denom = effective_rtt.powf(RTT_EXPONENT);
    let health_weight = me.health.clamp(0.10, 1.0);
    // `base_bw` already scales linearly with `me.health` via `effective_capacity`;
    // apply `health_weight` only to `explore_bonus` to avoid squaring health penalties.
    (
        (base_bw + explore_bonus * health_weight) / rtt_denom,
        explore_bonus > 0.5,
    )
}

/// Symmetric N-lane bandwidth-probing selector (zero hardcoded v4/v6 preference).
/// Evaluates every online lane by its live probed headroom, fair share, UCB exploration
/// bonus against the busiest peer, health, and RTT^1.3, returning `(chosen_idx, backup_idx, used_explore)`.
fn decide_best_lanes(
    candidates: &[PathSnapshot],
    now: Instant,
) -> Option<(usize, Option<usize>, bool)> {
    let n = candidates.len();
    if n == 0 {
        return None;
    }
    if n == 1 {
        return Some((0, None, false));
    }

    // Soft-quarantine suspect lanes (heartbeat miss or active TX ACK stall >= 1.5..2.5s)
    // whenever at least one healthy lane is online so new TCP streams avoid a blackholing
    // lane within ~1.5s instead of waiting for full 3-miss teardown.
    let healthy: Vec<usize> = (0..n).filter(|&i| !candidates[i].suspect).collect();
    let pool = if !healthy.is_empty() {
        healthy
    } else {
        (0..n).collect()
    };

    let mut allowed: Vec<usize> = pool
        .iter()
        .copied()
        .filter(|&i| candidates[i].is_under_ramp_cap())
        .collect();
    if allowed.is_empty() {
        allowed = pool;
    }

    let score_for = |i: usize| -> (f64, bool) {
        // Compare against the busiest other online lane so UCB exploration triggers whenever
        // any peer lane is under load.
        let mut peer_idx = if i == 0 { 1 } else { 0 };
        let mut best_load = -1.0f64;
        for j in 0..n {
            if j == i {
                continue;
            }
            let p = &candidates[j];
            let cap = effective_capacity(p);
            let util = (committed_usage(p, cap) / cap).clamp(0.0, 1.0);
            let load_key = util + (p.active_streams() as f64) * 0.25;
            if load_key > best_load {
                best_load = load_key;
                peer_idx = j;
            }
        }
        path_score(&candidates[i], &candidates[peer_idx], now)
    };

    let mut scored_allowed: Vec<(usize, f64, bool)> = allowed
        .iter()
        .map(|&i| {
            let (sc, exp) = score_for(i);
            (i, sc, exp)
        })
        .collect();
    scored_allowed.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });

    let (chosen, _, used_explore) = scored_allowed[0];
    let backup = if scored_allowed.len() >= 2 {
        Some(scored_allowed[1].0)
    } else {
        let mut others: Vec<(usize, f64)> = (0..n)
            .filter(|&i| i != chosen)
            .map(|i| (i, score_for(i).0))
            .collect();
        others.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        others.first().map(|&(i, _)| i)
    };
    Some((chosen, backup, used_explore))
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PathDecision {
    chosen: PathKind,
    used_explore: bool,
}

#[cfg(test)]
fn decide_dual_path(v4: &PathSnapshot, v6: &PathSnapshot, now: Instant) -> PathDecision {
    let (idx, _, used_explore) = decide_best_lanes(&[v4.clone(), v6.clone()], now).unwrap();
    PathDecision {
        chosen: if idx == 0 { PathKind::V4 } else { PathKind::V6 },
        used_explore,
    }
}

struct OpenStreamGuard {
    open_streams: Arc<AtomicUsize>,
}

impl OpenStreamGuard {
    fn new(open_streams: Arc<AtomicUsize>) -> Self {
        open_streams.fetch_add(1, Ordering::Relaxed);
        Self { open_streams }
    }
}

impl Drop for OpenStreamGuard {
    fn drop(&mut self) {
        self.open_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

struct RecentOpenGuard {
    metrics: Arc<StdMutex<PathMetrics>>,
    token: u64,
}

impl RecentOpenGuard {
    fn new(metrics: Arc<StdMutex<PathMetrics>>, token: u64) -> Self {
        Self { metrics, token }
    }
}

impl Drop for RecentOpenGuard {
    fn drop(&mut self) {
        self.metrics.lock().unwrap().remove_recent_open(self.token);
    }
}

struct LaneSlots {
    lanes: Vec<Option<Arc<ActivePath>>>,
}

struct SharedState {
    mode: TunnelMode,
    stripe: bool,
    stripe_hub: Arc<StripeHub>,
    uplink: Arc<UplinkLimiter>,
    slots: RwLock<LaneSlots>,
    ready_notify: Notify,
    both_down_notify: Notify,
}

impl SharedState {
    fn new(mode: TunnelMode, stripe: bool, total_lanes: usize) -> Self {
        Self {
            mode,
            stripe,
            stripe_hub: Arc::new(StripeHub::new()),
            uplink: Arc::new(UplinkLimiter::new()),
            slots: RwLock::new(LaneSlots {
                lanes: vec![None; total_lanes.max(2)],
            }),
            ready_notify: Notify::new(),
            both_down_notify: Notify::new(),
        }
    }

    async fn has_any_active(&self) -> bool {
        let guard = self.slots.read().await;
        guard.lanes.iter().any(|s| s.is_some())
    }

    async fn is_other_active(&self, lane_idx: usize) -> bool {
        let guard = self.slots.read().await;
        guard
            .lanes
            .iter()
            .enumerate()
            .any(|(i, s)| i != lane_idx && s.is_some())
    }

    async fn has_kind_active(&self, kind: PathKind) -> bool {
        let guard = self.slots.read().await;
        guard
            .lanes
            .iter()
            .any(|s| matches!(s, Some(ap) if ap.kind == kind))
    }

    /// Used by Failover mode: atomically replace active tunnel and clear all other slots.
    async fn set_active_exclusive(&self, path: Arc<ActivePath>) {
        let mut guard = self.slots.write().await;
        for slot in &mut guard.lanes {
            *slot = None;
        }
        let idx = match path.kind {
            PathKind::V4 => 0,
            PathKind::V6 => 1.min(guard.lanes.len() - 1),
        };
        guard.lanes[idx] = Some(path);
        self.ready_notify.notify_waiters();
    }

    /// Used by DualActive / N-lane pool mode: set only the specified lane slot.
    async fn set_lane(&self, lane_idx: usize, path: Arc<ActivePath>) {
        let mut guard = self.slots.write().await;
        if lane_idx < guard.lanes.len() {
            guard.lanes[lane_idx] = Some(path);
        }
        self.ready_notify.notify_waiters();
    }

    async fn clear_lane_if_same(&self, lane_idx: usize, stable_id: usize) -> bool {
        let mut guard = self.slots.write().await;
        if let Some(slot) = guard.lanes.get_mut(lane_idx) {
            if let Some(cur) = slot.as_ref() {
                if cur.stable_id == stable_id {
                    *slot = None;
                }
            }
        }
        let any_left = guard.lanes.iter().any(|s| s.is_some());
        if !any_left {
            self.both_down_notify.notify_waiters();
        }
        any_left
    }

    async fn clear_kind_if_same(&self, kind: PathKind, stable_id: usize) -> bool {
        let idx = match kind {
            PathKind::V4 => 0,
            PathKind::V6 => 1,
        };
        self.clear_lane_if_same(idx, stable_id).await
    }

    async fn clear_all(&self) {
        let mut guard = self.slots.write().await;
        for slot in &mut guard.lanes {
            *slot = None;
        }
        self.both_down_notify.notify_waiters();
    }

    /// Select preferred lane and optional backup lane for a new TPROXY stream via live bandwidth probing.
    async fn select_paths(&self) -> Option<(Arc<ActivePath>, Option<Arc<ActivePath>>, RecentOpenGuard)> {
        let guard = self.slots.read().await;
        let online: Vec<Arc<ActivePath>> = guard
            .lanes
            .iter()
            .filter_map(|s| s.as_ref().cloned())
            .collect();
        drop(guard);

        if online.is_empty() {
            return None;
        }
        let now = Instant::now();
        if online.len() == 1 {
            let token = online[0].metrics.lock().unwrap().record_open(now);
            let open_guard = RecentOpenGuard::new(online[0].metrics.clone(), token);
            return Some((online[0].clone(), None, open_guard));
        }

        let snaps: Vec<PathSnapshot> = online.iter().map(|ap| ap.snapshot(now)).collect();
        let (chosen_i, backup_i, used_explore) = decide_best_lanes(&snaps, now)?;
        let chosen = online[chosen_i].clone();
        let backup = backup_i.map(|bi| online[bi].clone());
        let token = {
            let mut m = chosen.metrics.lock().unwrap();
            let tok = m.record_open(now);
            if used_explore {
                m.last_explore_at = Some(now);
            }
            tok
        };
        let open_guard = RecentOpenGuard::new(chosen.metrics.clone(), token);
        Some((chosen, backup, open_guard))
    }
}

struct NftController {
    script: Option<PathBuf>,
    enabled: AsyncMutex<bool>,
}

impl NftController {
    fn new(script: Option<PathBuf>) -> Self {
        Self {
            script,
            enabled: AsyncMutex::new(false),
        }
    }

    async fn force_disable(&self) {
        let mut guard = self.enabled.lock().await;
        run_nft_script(&self.script, "disable").await;
        *guard = false;
    }

    async fn sync_with_state(&self, state: &SharedState) {
        let mut guard = self.enabled.lock().await;
        let want = state.has_any_active().await;
        if want && !*guard {
            run_nft_script(&self.script, "enable").await;
            *guard = true;
        } else if !want && *guard {
            run_nft_script(&self.script, "disable").await;
            *guard = false;
        }
    }
}

fn build_client_config() -> Result<ClientConfig> {
    build_client_config_with_transport(build_client_transport_config())
}

fn build_asym_client_config() -> Result<ClientConfig> {
    build_client_config_with_transport(build_asym_transport_config())
}

fn build_client_config_with_transport(
    transport: Arc<quinn::TransportConfig>,
) -> Result<ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Ok(ca_path) = std::env::var("QUIC_PEP_TEST_CA") {
        let pem = std::fs::read(&ca_path)
            .with_context(|| format!("read QUIC_PEP_TEST_CA {}", ca_path))?;
        let mut rd = std::io::BufReader::new(pem.as_slice());
        for cert in rustls_pemfile::certs(&mut rd) {
            roots.add(cert?).context("add test CA cert")?;
        }
    }

    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow!("build TLS13 client config: {}", e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![ALPN_H3.to_vec()];

    let quic_tls = QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| anyhow!("build QUIC client TLS config: {}", e))?;
    let mut cfg = ClientConfig::new(Arc::new(quic_tls));
    cfg.transport_config(transport);
    Ok(cfg)
}

fn pick_port(min_port: u16, max_port: u16) -> u16 {
    if min_port == max_port {
        min_port
    } else {
        rand::thread_rng().gen_range(min_port..=max_port)
    }
}

async fn run_nft_script(script: &Option<PathBuf>, action: &str) {
    let Some(path) = script else { return };
    match Command::new(path).arg(action).output().await {
        Ok(out) if out.status.success() => {
            eprintln!("INFO nft script {} {} succeeded", path.display(), action);
        }
        Ok(out) => {
            eprintln!(
                "ERROR nft script {} {} failed (code {:?}): {}",
                path.display(),
                action,
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Err(e) => {
            eprintln!("ERROR failed to run nft script {}: {}", path.display(), e);
        }
    }
}

struct HeartbeatClient {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    buf: [u8; 13],
    filled: usize,
    next_seq: u64,
}

impl HeartbeatClient {
    fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            send,
            recv,
            buf: [0u8; 13],
            filled: 0,
            next_seq: 1,
        }
    }

    async fn join_group(&mut self, group_id: [u8; GROUP_ID_LEN]) -> Result<()> {
        let mut msg = [0u8; 1 + GROUP_ID_LEN];
        msg[0] = CTRL_JOIN_GROUP;
        msg[1..].copy_from_slice(&group_id);
        tokio::time::timeout(Duration::from_secs(3), self.send.write_all(&msg))
            .await
            .context("join_group write timeout")??;
        Ok(())
    }

    async fn ping(&mut self, timeout: Duration) -> Result<(u64, Option<PeerDownlinkStats>)> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1) & !PING_FLAG_WANT_STATS;
        if self.next_seq == 0 {
            self.next_seq = 1;
        }
        let wire_seq = seq | PING_FLAG_WANT_STATS;
        let start = Instant::now();
        let deadline = tokio::time::Instant::now() + timeout;

        let mut ping = [0u8; 9];
        ping[0] = CTRL_PING;
        ping[1..9].copy_from_slice(&wire_seq.to_be_bytes());
        tokio::time::timeout_at(deadline, self.send.write_all(&ping))
            .await
            .context("heartbeat write timeout")??;

        loop {
            while self.filled < 9 {
                let n = tokio::time::timeout_at(
                    deadline,
                    self.recv.read(&mut self.buf[self.filled..9]),
                )
                .await
                .context("heartbeat read timeout")??
                .ok_or_else(|| anyhow!("heartbeat stream closed by peer"))?;
                if n == 0 {
                    bail!("heartbeat stream EOF");
                }
                self.filled += n;
            }

            let frame_len = match self.buf[0] {
                CTRL_PONG => 9,
                CTRL_PONG_STATS => 13,
                other => {
                    self.filled = 0;
                    bail!("unexpected heartbeat reply 0x{:02x}", other);
                }
            };

            while self.filled < frame_len {
                let n = tokio::time::timeout_at(
                    deadline,
                    self.recv.read(&mut self.buf[self.filled..frame_len]),
                )
                .await
                .context("heartbeat stats read timeout")??
                .ok_or_else(|| anyhow!("heartbeat stream closed by peer"))?;
                if n == 0 {
                    bail!("heartbeat stream EOF");
                }
                self.filled += n;
            }
            self.filled = 0;

            let echo_seq = u64::from_be_bytes(self.buf[1..9].try_into().unwrap())
                & !PING_FLAG_WANT_STATS;
            let peer_stats = if self.buf[0] == CTRL_PONG_STATS {
                let payload: [u8; 4] = self.buf[9..13].try_into().unwrap();
                Some(decode_pong_stats_payload(&payload))
            } else {
                None
            };

            if echo_seq == seq {
                return Ok((start.elapsed().as_millis() as u64, peer_stats));
            }
            if echo_seq < seq {
                continue;
            }
            bail!(
                "heartbeat sequence mismatch (got {}, expected {})",
                echo_seq,
                seq
            );
        }
    }
}

struct ConnectedSession {
    conn: Connection,
    hb: HeartbeatClient,
    addr: SocketAddr,
    init_rtt_ms: u64,
}

async fn dial_and_auth(
    ep: &Endpoint,
    ip: IpAddr,
    port_range: (u16, u16),
    sni: &str,
    psk: [u8; PSK_LEN],
    timeout: Duration,
) -> Result<ConnectedSession> {
    let port = pick_port(port_range.0, port_range.1);
    let addr = SocketAddr::new(ip, port);

    let connecting = ep
        .connect(addr, sni)
        .with_context(|| format!("start QUIC connect to {}", addr))?;
    let conn = tokio::time::timeout(timeout, connecting)
        .await
        .with_context(|| format!("QUIC handshake timeout to {}", addr))?
        .with_context(|| format!("QUIC handshake error to {}", addr))?;

    let (mut ctrl_send, mut ctrl_recv) =
        tokio::time::timeout(Duration::from_secs(3), conn.open_bi())
            .await
            .context("open control stream timeout")??;
    let _ = ctrl_send.set_priority(PRIO_CTRL);

    let mut auth = [0u8; 4 + PSK_LEN];
    auth[..4].copy_from_slice(&CTRL_MAGIC);
    auth[4..].copy_from_slice(&psk);
    ctrl_send.write_all(&auth).await?;

    let mut resp = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(3), ctrl_recv.read_exact(&mut resp))
        .await
        .context("auth response timeout")??;
    if resp[0] != CTRL_AUTH_OK {
        conn.close(VarInt::from_u32(0), b"");
        bail!("auth rejected by {}", addr);
    }

    let mut hb = HeartbeatClient::new(ctrl_send, ctrl_recv);
    let (rtt, _) = hb
        .ping(Duration::from_secs(4))
        .await
        .with_context(|| format!("initial heartbeat failed on {}", addr))?;
    eprintln!("INFO QUIC connected and verified {} (rtt={}ms)", addr, rtt);

    Ok(ConnectedSession {
        conn,
        hb,
        addr,
        init_rtt_ms: rtt,
    })
}

enum ProbeOutcome {
    Passed(ConnectedSession),
    DialFailed(anyhow::Error),
    ProbationFailed(anyhow::Error),
}

async fn run_probation(
    sess: &mut ConnectedSession,
    pings: u32,
    interval: Duration,
    timeout: Duration,
    label: &str,
) -> Result<()> {
    eprintln!(
        "INFO {} {} passed initial handshake; starting {}s probation ({} checks)",
        label,
        sess.addr,
        pings as u64 * interval.as_secs(),
        pings
    );

    for step in 1..=pings {
        tokio::select! {
            _ = sess.conn.closed() => {
                bail!("connection closed during probation {}/{}", step, pings);
            }
            _ = tokio::time::sleep(interval) => {}
        }

        match sess.hb.ping(timeout).await {
            Ok((rtt, _)) => {
                sess.init_rtt_ms = rtt;
            }
            Err(e) => {
                sess.conn.close(VarInt::from_u32(0), b"probation_fail");
                bail!("probation check {}/{} failed: {:#}", step, pings, e);
            }
        }
    }
    Ok(())
}

async fn probe_and_probate_primary(
    ep_v4: Endpoint,
    primary: Ipv4Addr,
    port_range: (u16, u16),
    sni: String,
    psk: [u8; PSK_LEN],
) -> ProbeOutcome {
    let mut sess = match dial_and_auth(
        &ep_v4,
        IpAddr::V4(primary),
        port_range,
        &sni,
        psk,
        Duration::from_secs(4),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return ProbeOutcome::DialFailed(e),
    };

    if let Err(e) = run_probation(
        &mut sess,
        IPV4_PROBATION_PINGS,
        IPV4_PROBATION_INTERVAL,
        IPV4_PROBATION_TIMEOUT,
        "primary IPv4",
    )
    .await
    {
        return ProbeOutcome::ProbationFailed(e);
    }

    ProbeOutcome::Passed(sess)
}

async fn monitor_heartbeat(
    conn: Connection,
    mut hb: HeartbeatClient,
    desc: String,
    metrics: Option<Arc<StdMutex<PathMetrics>>>,
    stall_notify: Option<Arc<Notify>>,
) {
    let mut consecutive_misses = 0u32;

    loop {
        let wait = if consecutive_misses == 0 {
            HB_INTERVAL_OK
        } else {
            HB_INTERVAL_MISS
        };
        let stall_fut = async {
            match &stall_notify {
                Some(n) => n.notified().await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = conn.closed() => {
                eprintln!("WARN QUIC connection {} closed by transport", desc);
                break;
            }
            _ = tokio::time::sleep(wait) => {}
            _ = stall_fut, if consecutive_misses == 0 => {
                eprintln!("WARN TX ACK stall detected on {}; triggering immediate heartbeat check", desc);
            }
        }

        tokio::select! {
            _ = conn.closed() => {
                eprintln!("WARN QUIC connection {} closed by transport", desc);
                break;
            }
            res = hb.ping(HB_TIMEOUT) => {
                match res {
                    Ok((rtt, peer_stats)) => {
                        if consecutive_misses > 0 {
                            eprintln!(
                                "INFO heartbeat recovered on {} after {} miss(es) (rtt={}ms)",
                                desc, consecutive_misses, rtt
                            );
                        }
                        consecutive_misses = 0;
                        if let Some(m) = &metrics {
                            m.lock().unwrap().record_hb_ok(rtt, peer_stats);
                        }
                    }
                    Err(e) => {
                        consecutive_misses += 1;
                        if let Some(m) = &metrics {
                            m.lock().unwrap().record_hb_miss(consecutive_misses);
                        }
                        eprintln!(
                            "WARN heartbeat miss {}/{} on {}: {:#}",
                            consecutive_misses, HB_MAX_MISSES, desc, e
                        );
                        if consecutive_misses >= HB_MAX_MISSES {
                            conn.close(VarInt::from_u32(0), b"hb_timeout");
                            break;
                        }
                    }
                }
            }
        }
    }
}

async fn run_path_telemetry(
    path: Arc<ActivePath>,
    ramp_secs: u64,
    stall_notify: Arc<Notify>,
) {
    let mut prev_stats = path.conn.stats();
    let mut prev_acked_bytes = prev_stats.path.acked_bytes;
    let mut prev_tick = Instant::now();
    let mut last_ack_progress = prev_tick;
    let mut stall_notified = false;

    loop {
        tokio::select! {
            _ = path.conn.closed() => break,
            _ = tokio::time::sleep(Duration::from_millis(TELEMETRY_TICK_MS)) => {}
        }

        let now = Instant::now();
        let dt = now.duration_since(prev_tick).as_secs_f64().max(0.1);
        prev_tick = now;

        let stats = path.conn.stats();
        let busy = path.sample_busy_streams();
        let recent_opens = path.metrics.lock().unwrap().prune_recent_opens(now);
        let active_streams = busy.saturating_add(recent_opens);
        let meaningful_flight = has_meaningful_tx_flight(
            active_streams,
            stats.path.bytes_in_flight,
            stats.path.current_mtu,
        );
        if stats.path.acked_bytes > prev_acked_bytes || !meaningful_flight {
            prev_acked_bytes = stats.path.acked_bytes;
            last_ack_progress = now;
            stall_notified = false;
        }
        let tx_stall_ms = if meaningful_flight {
            now.duration_since(last_ack_progress).as_secs_f64() * 1000.0
        } else {
            0.0
        };
        let d_rx = stats.udp_rx.bytes.saturating_sub(prev_stats.udp_rx.bytes);
        let d_tx = stats.udp_tx.bytes.saturating_sub(prev_stats.udp_tx.bytes);
        let d_sent = stats
            .path
            .sent_packets
            .saturating_sub(prev_stats.path.sent_packets);
        let d_lost = stats
            .path
            .lost_packets
            .saturating_sub(prev_stats.path.lost_packets);
        let d_bh = stats
            .path
            .black_holes_detected
            .saturating_sub(prev_stats.path.black_holes_detected);
        prev_stats = stats;

        let inst_rx_mbps = (d_rx as f64 * 8.0) / (dt * 1_000_000.0);
        let inst_tx_mbps = (d_tx as f64 * 8.0) / (dt * 1_000_000.0);
        let loss_rate = if d_sent >= 8 {
            d_lost as f64 / d_sent as f64
        } else {
            0.0
        };
        let conn_rtt_ms = if d_rx > 0 || d_tx > 0 {
            Some(stats.path.rtt.as_secs_f64() * 1000.0)
        } else {
            None
        };

        let sample = TelemetrySample {
            dt_secs: dt,
            inst_rx_mbps,
            inst_tx_mbps,
            conn_rtt_ms,
            loss_rate,
            black_holes: d_bh,
            tx_stall_ms,
            busy_streams: busy,
            ramp_secs,
            now,
        };
        let stall_thresh_ms = {
            let mut m = path.metrics.lock().unwrap();
            m.update_telemetry(&sample);
            tx_stall_threshold_ms(m.base_rtt_ms, m.jitter_ms)
        };
        if tx_stall_ms >= stall_thresh_ms && !stall_notified {
            stall_notified = true;
            stall_notify.notify_one();
        }
    }
}

async fn run_dual_stats_logger(state: Arc<SharedState>, lane_names: Vec<String>) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let lanes = {
            let g = state.slots.read().await;
            g.lanes.clone()
        };

        let mut parts = Vec::with_capacity(lanes.len());
        let mut any_active = false;
        for (i, slot) in lanes.iter().enumerate() {
            let fallback_name = lane_names
                .get(i)
                .map(|s| s.as_str())
                .unwrap_or("lane");
            match slot {
                None => parts.push(format!("{}=[DOWN]", fallback_name)),
                Some(ap) => {
                    let m = ap.metrics.lock().unwrap();
                    let open = ap.open_streams.load(Ordering::Relaxed);
                    let busy = ap.busy_streams.load(Ordering::Relaxed);
                    if m.rx_mbps >= 0.2 || m.tx_mbps >= 0.2 || open > 0 || m.ramp_progress < 0.999 {
                        any_active = true;
                    }
                    let dl_note = if m.peer_dl_loss >= 0.005 {
                        format!(" dl_loss={:.1}%", m.peer_dl_loss * 100.0)
                    } else {
                        String::new()
                    };
                    parts.push(format!(
                        "{}=[UP rtt={:.0}ms(base={:.0}) rx={:.1}M tx={:.1}M est={:.0}M st={}/{} ramp={:.0}% hp={:.2}{}]",
                        ap.lane_name,
                        m.rtt_ms,
                        m.base_rtt_ms,
                        m.rx_mbps,
                        m.tx_mbps,
                        m.est_bw_mbps,
                        busy,
                        open,
                        m.ramp_progress * 100.0,
                        m.health,
                        dl_note
                    ));
                }
            }
        }

        if any_active {
            eprintln!(
                "INFO dual-active stats: {} up_cap={:.0}M",
                parts.join(" "),
                state.uplink.current_rate_mbps()
            );
        }
    }
}

/// 250ms background controller feeding live RTT inflation into the shared dynamic
/// `UplinkLimiter`. Evaluates active uploading lanes so idle 3s-heartbeat lanes cannot
/// mask cellular uplink bufferbloat; sets `dual_paths=true` only when both v4 and v6
/// path families are represented in the evaluated set.
async fn run_uplink_controller(state: Arc<SharedState>) {
    const TICK_MS: u64 = 250;
    let mut last = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(TICK_MS)).await;
        let now = Instant::now();
        let dt = now.duration_since(last).as_secs_f64();
        last = now;

        let online: Vec<Arc<ActivePath>> = {
            let g = state.slots.read().await;
            g.lanes.iter().filter_map(|s| s.as_ref().cloned()).collect()
        };

        let samples: Vec<(f64, f64, bool, PathKind)> = online
            .iter()
            .map(|ap| {
                let cur_ms = ap.conn.rtt().as_secs_f64() * 1000.0;
                let (base_ms, tx_mbps) = {
                    let m = ap.metrics.lock().unwrap();
                    (m.base_rtt_ms, m.tx_mbps)
                };
                let tx_active = tx_mbps >= 1.0 || ap.busy_streams.load(Ordering::Relaxed) > 0;
                (
                    (cur_ms - base_ms).max(0.0),
                    (cur_ms / 1000.0).max(0.02),
                    tx_active,
                    ap.kind,
                )
            })
            .collect();

        let (shared_delta, max_delta, min_rtt_secs, dual_paths) = if samples.is_empty() {
            (0.0, 0.0, 0.25, false)
        } else {
            let active: Vec<&(f64, f64, bool, PathKind)> =
                samples.iter().filter(|s| s.2).collect();
            let eval: Vec<&(f64, f64, bool, PathKind)> = if !active.is_empty() {
                active
            } else {
                samples.iter().collect()
            };
            let mut min_d = f64::INFINITY;
            let mut max_d = 0.0f64;
            let mut min_r = f64::INFINITY;
            let mut has_v4 = false;
            let mut has_v6 = false;
            for &&(d, r, _, k) in &eval {
                min_d = min_d.min(d);
                max_d = max_d.max(d);
                min_r = min_r.min(r);
                match k {
                    PathKind::V4 => has_v4 = true,
                    PathKind::V6 => has_v6 = true,
                }
            }
            (min_d, max_d, min_r, has_v4 && has_v6)
        };

        state
            .uplink
            .on_tick(dt, min_rtt_secs, shared_delta, max_delta, dual_paths);
    }
}

#[derive(Clone)]
struct AsymV4Opts {
    fallback_v6: Ipv6Addr,
    obfs: bool,
}

struct AsymActiveHandle {
    ep: Endpoint,
    sock: Arc<AsymClientSocket>,
    server_v4: SocketAddr,
}

async fn wait_for_punch_ack(
    sock: &AsymClientSocket,
    expected_seq: u8,
    timeout: Duration,
) -> bool {
    let ack_notify = sock.punch_ack_notify();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let notified = ack_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if sock.last_punch_ack_seq() == Some(expected_seq) {
            return true;
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return sock.last_punch_ack_seq() == Some(expected_seq);
        }
        if tokio::time::timeout(rem, notified).await.is_err() {
            return sock.last_punch_ack_seq() == Some(expected_seq);
        }
    }
}

async fn dial_asym_v4(
    primary_v4: Ipv4Addr,
    fallback_v6: Ipv6Addr,
    port_range: (u16, u16),
    sni: &str,
    psk: [u8; PSK_LEN],
    obfs: bool,
) -> Result<(ConnectedSession, AsymActiveHandle)> {
    let port = pick_port(port_range.0, port_range.1);
    let server_v4 = SocketAddr::new(IpAddr::V4(primary_v4), port);
    let server_v6 = SocketAddr::new(IpAddr::V6(fallback_v6), port);

    let mut sid = [0u8; 6];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut sid);

    let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let obfs_key = obfs.then_some(&psk);

    let udp_v4 = bind_udp_socket(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
        None,
    )?;
    let sock_v4 = wrap_udp_socket(udp_v4, &runtime, obfs_key)?;

    let udp_v6 = bind_udp_socket(
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
        Some(true),
    )?;
    let sock_v6 = wrap_udp_socket(udp_v6, &runtime, obfs_key)?;

    let asym_sock = Arc::new(AsymClientSocket::new(
        psk,
        sid,
        server_v6,
        sock_v6,
        sock_v4.clone(),
    ));
    let mut ep = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        asym_sock.clone(),
        runtime,
    )?;
    ep.set_default_client_config(build_asym_client_config()?);

    // Wait for punch ACK (retry at most once if lost -> <= 2 of 5 upstream allowance)
    let mut punched = false;
    for attempt in 0u8..2 {
        asym_sock.clear_punch_ack_seq();
        if let Err(e) = send_punch_async(&sock_v4, &psk, sid, server_v4, attempt).await {
            if attempt == 1 {
                ep.close(VarInt::from_u32(0), b"punch_send_err");
                return Err(e).context("send asym-v4 punch packet");
            }
        }
        if wait_for_punch_ack(&asym_sock, attempt, Duration::from_millis(1500)).await {
            punched = true;
            break;
        }
    }
    if !punched {
        ep.close(VarInt::from_u32(0), b"punch_timeout");
        bail!("asym-v4 punch ACK timeout from {}", server_v4);
    }

    let sess = match dial_and_auth(
        &ep,
        IpAddr::V4(primary_v4),
        (port, port),
        sni,
        psk,
        Duration::from_secs(5),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            ep.close(VarInt::from_u32(0), b"asym_dial_fail");
            return Err(e);
        }
    };

    Ok((
        sess,
        AsymActiveHandle {
            ep,
            sock: asym_sock,
            server_v4,
        },
    ))
}

async fn run_asym_nat_rotator(
    sock: Arc<AsymClientSocket>,
    server_v4: SocketAddr,
    psk: [u8; PSK_LEN],
    obfs: bool,
    stagger_secs: u64,
) {
    let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let obfs_key = obfs.then_some(&psk);
    let base_interval = asym_rotate_interval();
    let mut seq = 1u8;
    let mut first = true;

    loop {
        let wait = if first {
            first = false;
            base_interval + Duration::from_secs(stagger_secs)
        } else {
            base_interval
        };
        tokio::time::sleep(wait).await;
        seq = seq.wrapping_add(1);
        let udp_v4 = match bind_udp_socket(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            None,
        ) {
            Ok(u) => u,
            Err(e) => {
                eprintln!("WARN asym-v4 failed to bind rotation socket: {:#}", e);
                continue;
            }
        };
        let new_v4 = match wrap_udp_socket(udp_v4, &runtime, obfs_key) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("WARN asym-v4 failed to wrap rotation socket: {:#}", e);
                continue;
            }
        };

        // True confirm-before-swap Make-Before-Break:
        // Stage `new_v4` into `AsymClientSocket::pending` so Quinn immediately polls it
        // (zero lost QUIC packets if the server switches right away), then require an
        // authenticated `KIND_PUNCH_ACK(seq)` before promoting `pending -> cur`.
        // If blocked or lost, abort and keep the live `cur` NAT port completely untouched.
        sock.clear_punch_ack_seq();
        sock.stage_rotation_v4(new_v4.clone());
        let mut confirmed = false;
        for attempt in 0u8..2 {
            if let Err(e) =
                send_punch_async(&new_v4, &psk, sock.session_id(), server_v4, seq).await
            {
                eprintln!(
                    "WARN asym-v4 NAT port rotation punch send failed (attempt={}): {}",
                    attempt + 1,
                    e
                );
                break;
            }
            if wait_for_punch_ack(&sock, seq, Duration::from_millis(1500)).await {
                confirmed = true;
                break;
            }
        }

        if confirmed {
            sock.commit_rotation_v4();
            eprintln!(
                "INFO asym-v4 rotated IPv4 NAT punch port (sid={:02x}{:02x} seq={} confirmed)",
                sock.session_id()[0],
                sock.session_id()[1],
                seq
            );
            tokio::time::sleep(Duration::from_secs(ASYM_PREV_DRAIN_SECS)).await;
            sock.clear_prev_v4();
        } else {
            sock.abort_rotation_v4();
            eprintln!(
                "WARN asym-v4 NAT port rotation punch ACK timeout (sid={:02x}{:02x} seq={}); keeping existing IPv4 NAT port",
                sock.session_id()[0],
                sock.session_id()[1],
                seq
            );
        }
    }
}

async fn wait_for_direct_v4_recovery(
    ep_v4: Endpoint,
    primary: Ipv4Addr,
    port_range: (u16, u16),
    sni: String,
    psk: [u8; PSK_LEN],
    stagger_secs: u64,
    probe_secs: Arc<AtomicU64>,
    init_secs: u64,
) -> ConnectedSession {
    if init_secs == 0 {
        std::future::pending::<()>().await;
    }
    let mut first = true;
    loop {
        let cur_secs = probe_secs.load(Ordering::Relaxed).max(init_secs);
        let jitter_secs = if cur_secs >= 60 {
            rand::thread_rng().gen_range(0..=45)
        } else {
            0
        };
        let extra = if first {
            first = false;
            stagger_secs + jitter_secs
        } else {
            jitter_secs
        };
        tokio::time::sleep(Duration::from_secs(cur_secs.saturating_add(extra))).await;
        let port = pick_port(port_range.0, port_range.1);
        let server_v4 = SocketAddr::new(IpAddr::V4(primary), port);
        if !probe_direct_v4(psk, server_v4).await {
            let next = next_direct_probe_secs_after_failure(cur_secs, init_secs);
            probe_secs.store(next, Ordering::Relaxed);
            eprintln!(
                "INFO asym-v4 direct recovery probe failed on {}; backing off direct probe to {}s",
                server_v4, next
            );
            continue;
        }
        eprintln!(
            "INFO asym-v4 direct recovery probe 6/6 passed on {}; attempting Make-Before-Break direct dial",
            server_v4
        );
        let Ok(mut sess) = dial_and_auth(
            &ep_v4,
            IpAddr::V4(primary),
            (port, port),
            &sni,
            psk,
            Duration::from_secs(4),
        )
        .await
        else {
            let next = next_direct_probe_secs_after_failure(cur_secs, init_secs);
            probe_secs.store(next, Ordering::Relaxed);
            eprintln!(
                "WARN v4 direct recovery dial failed on {}; backing off direct probe to {}s",
                server_v4, next
            );
            continue;
        };
        if let Err(e) = run_probation(
            &mut sess,
            DUAL_PROBATION_PINGS,
            DUAL_PROBATION_INTERVAL,
            DUAL_PROBATION_TIMEOUT,
            "v4-direct-recover",
        )
        .await
        {
            let next = next_direct_probe_secs_after_failure(cur_secs, init_secs);
            probe_secs.store(next, Ordering::Relaxed);
            eprintln!(
                "WARN v4 direct recovery probation failed: {:#}; backing off direct probe to {}s",
                e, next
            );
            continue;
        }
        return sess;
    }
}

#[allow(clippy::too_many_arguments)]
async fn supervise_dual_path(
    lane_idx: usize,
    lane_name: String,
    kind: PathKind,
    ep: Endpoint,
    ip: IpAddr,
    port_range: (u16, u16),
    sni: String,
    psk: [u8; PSK_LEN],
    state: Arc<SharedState>,
    nft: Arc<NftController>,
    ramp_secs: u64,
    probe_init_secs: u64,
    probe_max_secs: u64,
    asym_opts: Option<AsymV4Opts>,
    group_id: [u8; GROUP_ID_LEN],
    start_delay: Duration,
    rot_stagger_secs: u64,
) {
    if !start_delay.is_zero() {
        tokio::time::sleep(start_delay).await;
    }
    let init_probe = probe_init_secs.max(5);
    let max_probe = probe_max_secs.max(init_probe);
    let mut probe_secs = init_probe;
    let mut had_failure = false;
    let mut use_asym = false;
    let mut pending_direct: Option<ConnectedSession> = None;
    let mut last_est_bw: f64 = INITIAL_BW_EST_MBPS;
    let direct_probe_init = asym_direct_probe_init_override().unwrap_or(ASYM_DIRECT_PROBE_INIT_SECS);
    let direct_probe_secs = Arc::new(AtomicU64::new(direct_probe_init));

    loop {
        let mut asym_handle: Option<AsymActiveHandle> = None;
        let from_pending_direct = pending_direct.is_some();

        let mut sess = if let Some(s) = pending_direct.take() {
            use_asym = false;
            s
        } else if use_asym {
            let Some(ref aopts) = asym_opts else {
                use_asym = false;
                continue;
            };
            let IpAddr::V4(primary_v4) = ip else {
                use_asym = false;
                continue;
            };
            match dial_asym_v4(
                primary_v4,
                aopts.fallback_v6,
                port_range,
                &sni,
                psk,
                aopts.obfs,
            )
            .await
            {
                Ok((s, handle)) => {
                    asym_handle = Some(handle);
                    s
                }
                Err(e) => {
                    had_failure = true;
                    let other_up = state.is_other_active(lane_idx).await;
                    if !state.has_kind_active(PathKind::V6).await {
                        // If IPv6 is also down, return to direct mode on next attempt
                        use_asym = false;
                    }
                    if !other_up {
                        reset_asym_after_all_paths_down(
                            &mut use_asym,
                            &direct_probe_secs,
                            direct_probe_init,
                            &lane_name,
                        );
                    }
                    let wait_secs = if other_up {
                        probe_secs
                    } else {
                        probe_secs.min(init_probe)
                    };
                    eprintln!(
                        "WARN dual-active {}-asym dial failed ({:#}); next probe in {}s (other_up={})",
                        lane_name, e, wait_secs, other_up
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(wait_secs)) => {}
                        _ = state.both_down_notify.notified(), if other_up => {
                            reset_asym_after_all_paths_down(
                                &mut use_asym,
                                &direct_probe_secs,
                                direct_probe_init,
                                &lane_name,
                            );
                        }
                    }
                    probe_secs = probe_secs.saturating_mul(2).min(max_probe);
                    continue;
                }
            }
        } else {
            let dial_timeout = match kind {
                PathKind::V4 => Duration::from_secs(4),
                PathKind::V6 => Duration::from_secs(5),
            };
            match dial_and_auth(&ep, ip, port_range, &sni, psk, dial_timeout).await {
                Ok(s) => s,
                Err(e) => {
                    had_failure = true;
                    let other_up = state.is_other_active(lane_idx).await;
                    let v6_up = state.has_kind_active(PathKind::V6).await;
                    if asym_opts.is_some() && v6_up {
                        eprintln!(
                            "INFO dual-active {} direct dial failed ({:#}); switching immediately to asym-v4 (IPv6-Up / IPv4-Down)",
                            lane_name, e
                        );
                        use_asym = true;
                        probe_secs = init_probe;
                        continue;
                    }
                    let wait_secs = if other_up {
                        probe_secs
                    } else {
                        probe_secs.min(init_probe)
                    };
                    eprintln!(
                        "WARN dual-active {} dial failed ({:#}); next probe in {}s (other_up={})",
                        lane_name, e, wait_secs, other_up
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(wait_secs)) => {}
                        _ = state.both_down_notify.notified(), if other_up => {
                            reset_asym_after_all_paths_down(
                                &mut use_asym,
                                &direct_probe_secs,
                                direct_probe_init,
                                &lane_name,
                            );
                            eprintln!(
                                "INFO dual-active {} waking early because all paths are down",
                                lane_name
                            );
                        }
                    }
                    probe_secs = probe_secs.saturating_mul(2).min(max_probe);
                    continue;
                }
            }
        };

        // If recovering after a failure while another lane is alive, run probation first
        // (skip probation for already-probated Make-Before-Break direct recovery)
        let other_up = state.is_other_active(lane_idx).await;
        if had_failure && other_up && asym_handle.is_none() && !use_asym && !from_pending_direct {
            if let Err(e) = run_probation(
                &mut sess,
                DUAL_PROBATION_PINGS,
                DUAL_PROBATION_INTERVAL,
                DUAL_PROBATION_TIMEOUT,
                &lane_name,
            )
            .await
            {
                if asym_opts.is_some() && state.has_kind_active(PathKind::V6).await {
                    eprintln!(
                        "INFO dual-active {} direct failed probation ({:#}); switching immediately to asym-v4",
                        lane_name, e
                    );
                    use_asym = true;
                    probe_secs = init_probe;
                    continue;
                }
                eprintln!(
                    "WARN dual-active {} failed probation ({:#}); next probe in {}s",
                    lane_name, e, probe_secs
                );
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(probe_secs)) => {}
                    _ = state.both_down_notify.notified() => {}
                }
                probe_secs = probe_secs.saturating_mul(2).min(max_probe);
                continue;
            }
        }

        let is_asym_now = asym_handle.is_some();
        let initial_ramp = if from_pending_direct {
            0.50
        } else if is_asym_now {
            RAMP_INITIAL_BOOT
        } else if had_failure {
            RAMP_INITIAL_RECOVERY
        } else {
            RAMP_INITIAL_BOOT
        };
        let initial_est_bw = if from_pending_direct || is_asym_now {
            (last_est_bw * 0.85).max(INITIAL_BW_EST_MBPS)
        } else {
            INITIAL_BW_EST_MBPS
        };

        let desc = if is_asym_now {
            format!("{}(dual-{}-asym)", sess.addr, lane_name)
        } else {
            format!("{}(dual-{})", sess.addr, lane_name)
        };
        let active_path = Arc::new(ActivePath::new_with_bw(
            kind,
            lane_name.clone(),
            sess.conn.clone(),
            desc.clone(),
            sess.init_rtt_ms,
            initial_ramp,
            initial_est_bw,
        ));
        let stable_id = active_path.stable_id;

        eprintln!(
            "INFO dual-active {} online: {} rtt={}ms initial_ramp={:.0}%",
            if is_asym_now {
                format!("{}-asym", lane_name)
            } else {
                lane_name.clone()
            },
            sess.addr,
            sess.init_rtt_ms,
            initial_ramp * 100.0
        );

        if state.stripe {
            if let Err(e) = sess.hb.join_group(group_id).await {
                eprintln!("WARN mp-stripe join_group failed on {}: {:#}", desc, e);
            } else {
                tokio::spawn(run_client_uni_acceptor(
                    sess.conn.clone(),
                    state.stripe_hub.clone(),
                ));
            }
        }

        state.set_lane(lane_idx, active_path.clone()).await;
        nft.sync_with_state(&state).await;

        let connected_at = Instant::now();
        let stall_notify = Arc::new(Notify::new());
        let telem_task = tokio::spawn(run_path_telemetry(
            active_path.clone(),
            ramp_secs,
            stall_notify.clone(),
        ));

        let mut rotated_to_direct = false;
        if let Some(handle) = asym_handle {
            let obfs_flag = asym_opts.as_ref().map(|a| a.obfs).unwrap_or(false);
            let rot_task = tokio::spawn(run_asym_nat_rotator(
                handle.sock.clone(),
                handle.server_v4,
                psk,
                obfs_flag,
                rot_stagger_secs,
            ));
            let IpAddr::V4(primary_v4) = ip else {
                unreachable!()
            };
            let direct_fut = wait_for_direct_v4_recovery(
                ep.clone(),
                primary_v4,
                port_range,
                sni.clone(),
                psk,
                rot_stagger_secs,
                direct_probe_secs.clone(),
                direct_probe_init,
            );
            tokio::pin!(direct_fut);

            tokio::select! {
                _ = monitor_heartbeat(
                    sess.conn.clone(),
                    sess.hb,
                    desc,
                    Some(active_path.metrics.clone()),
                    Some(stall_notify.clone()),
                ) => {}
                direct_sess = &mut direct_fut => {
                    eprintln!(
                        "INFO dual-active {} Make-Before-Break switched back from asym-v4 to direct ({})",
                        lane_name, direct_sess.addr
                    );
                    pending_direct = Some(direct_sess);
                    rotated_to_direct = true;
                }
            }

            rot_task.abort();
            telem_task.abort();
            last_est_bw = active_path.metrics.lock().unwrap().est_bw_mbps;
            if rotated_to_direct {
                // Keep old asym endpoint draining existing streams in background for 15s,
                // while new streams immediately take the direct session on next loop iteration.
                let old_ep = handle.ep;
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(15)).await;
                    old_ep.close(VarInt::from_u32(0), b"direct_upgrade");
                });
                probe_secs = init_probe;
                continue;
            }
            handle.ep.close(VarInt::from_u32(0), b"asym_offline");
        } else {
            monitor_heartbeat(
                sess.conn.clone(),
                sess.hb,
                desc,
                Some(active_path.metrics.clone()),
                Some(stall_notify.clone()),
            )
            .await;
            telem_task.abort();
            last_est_bw = active_path.metrics.lock().unwrap().est_bw_mbps;
        }

        let lived_secs = connected_at.elapsed().as_secs();
        had_failure = true;

        let any_left = state.clear_lane_if_same(lane_idx, stable_id).await;
        nft.sync_with_state(&state).await;

        if lived_secs >= DUAL_STABLE_RESET_SECS {
            probe_secs = init_probe;
        } else if lived_secs < DUAL_SHORT_LIVED_SECS {
            probe_secs = probe_secs.saturating_mul(2).min(max_probe);
        }

        // If a Direct v4 session just dropped while IPv6 is up and asym-v4 is enabled,
        // immediately try Asym without waiting 20s, and back off direct recovery probes
        // when direct v4 was short-lived (< 15 min) to avoid repeatedly triggering ISP blocks.
        if !is_asym_now && asym_opts.is_some() && state.has_kind_active(PathKind::V6).await {
            if direct_probe_init > 0 {
                let prev_dp = direct_probe_secs.load(Ordering::Relaxed);
                let next_dp = next_direct_probe_secs_after_direct_drop(
                    prev_dp,
                    direct_probe_init,
                    lived_secs,
                );
                direct_probe_secs.store(next_dp, Ordering::Relaxed);
                eprintln!(
                    "WARN dual-active {} direct offline after {}s; immediately switching to asym-v4 (next direct probe in {}s)",
                    lane_name, lived_secs, next_dp
                );
            } else {
                eprintln!(
                    "WARN dual-active {} direct offline after {}s; immediately switching to asym-v4",
                    lane_name, lived_secs
                );
            }
            use_asym = true;
            probe_secs = init_probe;
            continue;
        }

        let wait_secs = if any_left {
            probe_secs
        } else {
            reset_asym_after_all_paths_down(
                &mut use_asym,
                &direct_probe_secs,
                direct_probe_init,
                &lane_name,
            );
            eprintln!(
                "WARN dual-active all paths down; TPROXY disabled (fallback awg0); retrying {} in {}s",
                lane_name, init_probe
            );
            init_probe
        };

        eprintln!(
            "WARN dual-active {} offline after {}s; next probe in {}s",
            if is_asym_now {
                format!("{}-asym", lane_name)
            } else {
                lane_name.clone()
            },
            lived_secs,
            wait_secs
        );

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(wait_secs)) => {}
            _ = state.both_down_notify.notified(), if any_left => {
                reset_asym_after_all_paths_down(
                    &mut use_asym,
                    &direct_probe_secs,
                    direct_probe_init,
                    &lane_name,
                );
                eprintln!(
                    "INFO dual-active {} waking early because all paths dropped",
                    lane_name
                );
            }
        }
    }
}

fn build_lane_endpoint(
    kind: PathKind,
    client_cfg: ClientConfig,
    runtime: &Arc<dyn quinn::Runtime>,
    obfs_key: Option<&[u8; PSK_LEN]>,
) -> Result<Endpoint> {
    let udp = match kind {
        PathKind::V4 => bind_udp_socket(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            None,
        )?,
        PathKind::V6 => bind_udp_socket(
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
            Some(true),
        )?,
    };
    let sock = wrap_udp_socket(udp, runtime, obfs_key)?;
    let mut ep = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        sock,
        runtime.clone(),
    )?;
    ep.set_default_client_config(client_cfg);
    Ok(ep)
}

#[allow(clippy::too_many_arguments)]
async fn manage_dual_active(
    v4_eps: Vec<Endpoint>,
    v6_eps: Vec<Endpoint>,
    state: Arc<SharedState>,
    nft: Arc<NftController>,
    sni: String,
    primary: Ipv4Addr,
    fallback: Ipv6Addr,
    port_range: (u16, u16),
    psk: [u8; PSK_LEN],
    ramp_secs: u64,
    probe_init_secs: u64,
    probe_max_secs: u64,
    asym_v4: bool,
    obfs: bool,
) {
    let v4_cnt = v4_eps.len();
    let v6_cnt = v6_eps.len();
    eprintln!(
        "INFO starting dual-active manager (v4_conns={} v6_conns={} ramp={}s probe_init={}s probe_max={}s asym_v4={} stripe={})",
        v4_cnt, v6_cnt, ramp_secs, probe_init_secs, probe_max_secs, asym_v4, state.stripe
    );

    let mut group_id = [0u8; GROUP_ID_LEN];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut group_id);

    let v4_asym_opts = asym_v4.then_some(AsymV4Opts {
        fallback_v6: fallback,
        obfs,
    });

    let mut handles = Vec::with_capacity(v4_cnt + v6_cnt + 1);
    let mut lane_names = Vec::with_capacity(v4_cnt + v6_cnt);
    let mut lane_idx = 0usize;

    for (i, ep) in v4_eps.into_iter().enumerate() {
        let name = if v4_cnt == 1 {
            "v4".to_string()
        } else {
            format!("v4#{}", i)
        };
        lane_names.push(name.clone());
        let idx = lane_idx;
        lane_idx += 1;
        let stagger = (i as u64) * 60;
        let delay = Duration::from_millis((idx as u64) * 150);
        handles.push(tokio::spawn(supervise_dual_path(
            idx,
            name,
            PathKind::V4,
            ep,
            IpAddr::V4(primary),
            port_range,
            sni.clone(),
            psk,
            state.clone(),
            nft.clone(),
            ramp_secs,
            probe_init_secs,
            probe_max_secs,
            v4_asym_opts.clone(),
            group_id,
            delay,
            stagger,
        )));
    }

    for (i, ep) in v6_eps.into_iter().enumerate() {
        let name = if v6_cnt == 1 {
            "v6".to_string()
        } else {
            format!("v6#{}", i)
        };
        lane_names.push(name.clone());
        let idx = lane_idx;
        lane_idx += 1;
        let delay = Duration::from_millis((idx as u64) * 150);
        handles.push(tokio::spawn(supervise_dual_path(
            idx,
            name,
            PathKind::V6,
            ep,
            IpAddr::V6(fallback),
            port_range,
            sni.clone(),
            psk,
            state.clone(),
            nft.clone(),
            ramp_secs,
            probe_init_secs,
            probe_max_secs,
            None,
            group_id,
            delay,
            0,
        )));
    }

    let log_fut = run_dual_stats_logger(state, lane_names);
    log_fut.await;
    for h in handles {
        h.abort();
    }
}

pub async fn run_client(opts: ClientOpts) -> Result<()> {
    let psk = load_psk(&opts.psk_file)?;
    let port_range = parse_port_range(&opts.ports)?;
    let client_cfg = build_client_config()?;

    let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let obfs_key = opts.obfs.then_some(&psk);

    let v4_cnt = match opts.mode {
        TunnelMode::DualActive => opts.v4_conns.clamp(1, 6),
        TunnelMode::Failover => 1,
    };
    let v6_cnt = match opts.mode {
        TunnelMode::DualActive => opts.v6_conns.clamp(1, 6),
        TunnelMode::Failover => 1,
    };

    let mut v4_eps = Vec::with_capacity(v4_cnt);
    for _ in 0..v4_cnt {
        v4_eps.push(build_lane_endpoint(
            PathKind::V4,
            client_cfg.clone(),
            &runtime,
            obfs_key,
        )?);
    }
    let mut v6_eps = Vec::with_capacity(v6_cnt);
    for _ in 0..v6_cnt {
        v6_eps.push(build_lane_endpoint(
            PathKind::V6,
            client_cfg.clone(),
            &runtime,
            obfs_key,
        )?);
    }

    let listener_v4 = bind_tproxy_v4(opts.tproxy_v4)?;
    let listener_v6 = bind_tproxy_v6(opts.tproxy_v6)?;
    eprintln!(
        "INFO quic-pep client TPROXY bound mode={:?} v4={} v6={} primary={} fallback={} ports={} obfs={} v4_conns={} v6_conns={}",
        opts.mode, opts.tproxy_v4, opts.tproxy_v6, opts.primary, opts.fallback, opts.ports, opts.obfs, v4_cnt, v6_cnt
    );

    let nft = Arc::new(NftController::new(opts.nft_script.clone()));
    // Ensure clean state on startup (awg0 handles traffic until QUIC is verified up)
    nft.force_disable().await;

    let state = Arc::new(SharedState::new(opts.mode, opts.stripe, v4_cnt + v6_cnt));
    let state_up = state.clone();
    tokio::spawn(async move {
        run_uplink_controller(state_up).await;
    });
    let state_v4 = state.clone();
    tokio::spawn(async move {
        accept_loop(listener_v4, state_v4, false).await;
    });
    let state_v6 = state.clone();
    tokio::spawn(async move {
        accept_loop(listener_v6, state_v6, true).await;
    });

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    let v4_close = v4_eps.clone();
    let v6_close = v6_eps.clone();
    let manager_fut = async {
        match opts.mode {
            TunnelMode::Failover => {
                manage_tunnels_failover(
                    v4_eps[0].clone(),
                    v6_eps[0].clone(),
                    state.clone(),
                    nft.clone(),
                    opts.sni.clone(),
                    opts.primary,
                    opts.fallback,
                    port_range,
                    psk,
                    opts.primary_probe_secs,
                    opts.backoff_init_secs,
                    opts.backoff_max_secs,
                )
                .await;
            }
            TunnelMode::DualActive => {
                manage_dual_active(
                    v4_eps,
                    v6_eps,
                    state.clone(),
                    nft.clone(),
                    opts.sni.clone(),
                    opts.primary,
                    opts.fallback,
                    port_range,
                    psk,
                    opts.ramp_secs,
                    opts.probe_init_secs,
                    opts.probe_max_secs,
                    opts.asym_v4,
                    opts.obfs,
                )
                .await;
            }
        }
    };

    tokio::select! {
        _ = manager_fut => {}
        _ = sigterm.recv() => {
            eprintln!("INFO received SIGTERM, disabling TPROXY and shutting down");
        }
        _ = tokio::signal::ctrl_c() => {
            eprintln!("INFO received SIGINT, disabling TPROXY and shutting down");
        }
    }

    state.clear_all().await;
    nft.force_disable().await;
    for ep in v4_close {
        ep.close(VarInt::from_u32(0), b"");
    }
    for ep in v6_close {
        ep.close(VarInt::from_u32(0), b"");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn manage_tunnels_failover(
    ep_v4: Endpoint,
    ep_v6: Endpoint,
    state: Arc<SharedState>,
    nft: Arc<NftController>,
    sni: String,
    primary: Ipv4Addr,
    fallback: Ipv6Addr,
    port_range: (u16, u16),
    psk: [u8; PSK_LEN],
    primary_probe_secs: u64,
    backoff_init_secs: u64,
    backoff_max_secs: u64,
) {
    let mut backoff_secs = backoff_init_secs;
    let mut v4_probe_secs = primary_probe_secs;
    let v4_probe_max_secs = IPV4_PROBE_MAX_SECS.max(primary_probe_secs);

    loop {
        // Attempt primary (IPv4) first, then fallback (IPv6)
        let session = match dial_and_auth(
            &ep_v4,
            IpAddr::V4(primary),
            port_range,
            &sni,
            psk,
            Duration::from_secs(4),
        )
        .await
        {
            Ok(s) => Some((s, true)),
            Err(e4) => {
                eprintln!("WARN primary IPv4 dial failed: {:#}; trying fallback IPv6", e4);
                match dial_and_auth(
                    &ep_v6,
                    IpAddr::V6(fallback),
                    port_range,
                    &sni,
                    psk,
                    Duration::from_secs(5),
                )
                .await
                {
                    Ok(s) => Some((s, false)),
                    Err(e6) => {
                        eprintln!("WARN fallback IPv6 dial failed: {:#}", e6);
                        None
                    }
                }
            }
        };

        let Some((mut cur_sess, mut is_primary)) = session else {
            state.clear_all().await;
            nft.sync_with_state(&state).await;
            eprintln!(
                "WARN both QUIC paths unavailable; traffic on awg0; next probe in {}s",
                backoff_secs
            );
            tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
            backoff_secs = (backoff_secs.saturating_mul(2)).min(backoff_max_secs);
            continue;
        };

        backoff_secs = backoff_init_secs;
        loop {
            let kind = if is_primary { PathKind::V4 } else { PathKind::V6 };
            let desc = format!(
                "{}({})",
                cur_sess.addr,
                if is_primary { "primary-v4" } else { "fallback-v6" }
            );
            let active_path = Arc::new(ActivePath::new(
                kind,
                cur_sess.conn.clone(),
                desc.clone(),
                cur_sess.init_rtt_ms,
                1.0,
            ));
            let stable_id = active_path.stable_id;
            state.set_active_exclusive(active_path).await;
            nft.sync_with_state(&state).await;

            let hb_task = tokio::spawn(monitor_heartbeat(
                cur_sess.conn.clone(),
                cur_sess.hb,
                desc.clone(),
                None,
                None,
            ));

            if is_primary {
                let connected_at = Instant::now();
                let _ = hb_task.await;
                let lived_secs = connected_at.elapsed().as_secs();
                if lived_secs >= IPV4_STABLE_RESET_SECS {
                    if v4_probe_secs != primary_probe_secs {
                        eprintln!(
                            "INFO primary IPv4 ran stably for {}s; resetting probe interval to {}s",
                            lived_secs, primary_probe_secs
                        );
                    }
                    v4_probe_secs = primary_probe_secs;
                } else if lived_secs < IPV4_SHORT_LIVED_SECS {
                    v4_probe_secs = v4_probe_secs.saturating_mul(2).min(v4_probe_max_secs);
                    eprintln!(
                        "WARN primary IPv4 short-lived ({}s < {}s); next IPv4 probe backoff to {}s",
                        lived_secs, IPV4_SHORT_LIVED_SECS, v4_probe_secs
                    );
                }

                state.clear_kind_if_same(PathKind::V4, stable_id).await;
                eprintln!("WARN primary IPv4 lost; failing over quickly to IPv6");
                match dial_and_auth(
                    &ep_v6,
                    IpAddr::V6(fallback),
                    port_range,
                    &sni,
                    psk,
                    Duration::from_secs(5),
                )
                .await
                {
                    Ok(s6) => {
                        cur_sess = s6;
                        is_primary = false;
                        continue;
                    }
                    Err(e) => {
                        eprintln!(
                            "WARN immediate IPv6 failover failed ({:#}); falling back to awg0",
                            e
                        );
                        state.clear_all().await;
                        nft.sync_with_state(&state).await;
                        eprintln!(
                            "WARN both QUIC paths unavailable; traffic on awg0; next probe in {}s",
                            backoff_secs
                        );
                        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                        backoff_secs = (backoff_secs.saturating_mul(2)).min(backoff_max_secs);
                        break;
                    }
                }
            } else {
                let mut next_probe =
                    Box::pin(tokio::time::sleep(Duration::from_secs(v4_probe_secs)));
                let mut probe_task: Option<tokio::task::JoinHandle<ProbeOutcome>> = None;
                let mut hb_fut = hb_task;
                let mut upgraded: Option<ConnectedSession> = None;

                loop {
                    tokio::select! {
                        _ = &mut hb_fut => {
                            if let Some(h) = probe_task.take() {
                                h.abort();
                            }
                            state.clear_kind_if_same(PathKind::V6, stable_id).await;
                            eprintln!("WARN fallback IPv6 lost; retrying quick reconnect");
                            break;
                        }
                        _ = &mut next_probe, if probe_task.is_none() => {
                            eprintln!(
                                "INFO probing primary IPv4 {} for make-before-break failback (interval={}s)",
                                primary, v4_probe_secs
                            );
                            probe_task = Some(tokio::spawn(probe_and_probate_primary(
                                ep_v4.clone(),
                                primary,
                                port_range,
                                sni.clone(),
                                psk,
                            )));
                        }
                        res = async { probe_task.as_mut().unwrap().await }, if probe_task.is_some() => {
                            probe_task = None;
                            match res {
                                Ok(ProbeOutcome::Passed(s4)) => {
                                    eprintln!("INFO primary IPv4 passed probation; switching new flows (existing IPv6 flows drain naturally)");
                                    hb_fut.abort();
                                    upgraded = Some(s4);
                                    break;
                                }
                                Ok(ProbeOutcome::DialFailed(e)) => {
                                    eprintln!(
                                        "INFO primary IPv4 still unavailable ({:#}); staying on IPv6 (next probe in {}s)",
                                        e, v4_probe_secs
                                    );
                                    next_probe
                                        .as_mut()
                                        .reset(tokio::time::Instant::now() + Duration::from_secs(v4_probe_secs));
                                }
                                Ok(ProbeOutcome::ProbationFailed(e)) => {
                                    v4_probe_secs = v4_probe_secs.saturating_mul(2).min(v4_probe_max_secs);
                                    eprintln!(
                                        "WARN primary IPv4 failed probation ({:#}); staying on IPv6 (next probe backoff to {}s)",
                                        e, v4_probe_secs
                                    );
                                    next_probe
                                        .as_mut()
                                        .reset(tokio::time::Instant::now() + Duration::from_secs(v4_probe_secs));
                                }
                                Err(e) => {
                                    eprintln!("WARN primary IPv4 probe task error: {}; staying on IPv6", e);
                                    next_probe
                                        .as_mut()
                                        .reset(tokio::time::Instant::now() + Duration::from_secs(v4_probe_secs));
                                }
                            }
                        }
                    }
                }

                if let Some(s4) = upgraded {
                    cur_sess = s4;
                    is_primary = true;
                    continue;
                } else {
                    match dial_and_auth(
                        &ep_v6,
                        IpAddr::V6(fallback),
                        port_range,
                        &sni,
                        psk,
                        Duration::from_secs(4),
                    )
                    .await
                    {
                        Ok(s6) => {
                            cur_sess = s6;
                            is_primary = false;
                            continue;
                        }
                        Err(_) => {
                            match dial_and_auth(
                                &ep_v4,
                                IpAddr::V4(primary),
                                port_range,
                                &sni,
                                psk,
                                Duration::from_secs(3),
                            )
                            .await
                            {
                                Ok(s4) => {
                                    cur_sess = s4;
                                    is_primary = true;
                                    continue;
                                }
                                Err(e) => {
                                    eprintln!(
                                        "WARN fast reconnect failed ({:#}); falling back to awg0",
                                        e
                                    );
                                    state.clear_all().await;
                                    nft.sync_with_state(&state).await;
                                    eprintln!(
                                        "WARN both QUIC paths unavailable; traffic on awg0; next probe in {}s",
                                        backoff_secs
                                    );
                                    tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                                    backoff_secs =
                                        (backoff_secs.saturating_mul(2)).min(backoff_max_secs);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

async fn accept_loop(listener: TcpListener, state: Arc<SharedState>, is_v6: bool) {
    loop {
        match listener.accept().await {
            Ok((tcp, peer_addr)) => {
                let st = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_tproxy_tcp(tcp, peer_addr, st, is_v6).await {
                        eprintln!("WARN tproxy stream error ({}): {:#}", peer_addr, e);
                    }
                });
            }
            Err(e) => {
                eprintln!("ERROR tproxy accept error (v6={}): {}", is_v6, e);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn open_stream_with_fallback(
    primary: Arc<ActivePath>,
    backup: Option<Arc<ActivePath>>,
) -> Result<(Arc<ActivePath>, quinn::SendStream, quinn::RecvStream)> {
    match tokio::time::timeout(Duration::from_secs(3), primary.conn.open_bi()).await {
        Ok(Ok((s, r))) => Ok((primary, s, r)),
        first_err => {
            if let Some(alt) = backup {
                let (s, r) = tokio::time::timeout(Duration::from_secs(3), alt.conn.open_bi())
                    .await
                    .context("open backup QUIC stream timeout")??;
                Ok((alt, s, r))
            } else {
                match first_err {
                    Ok(Err(e)) => Err(e).context("open QUIC stream failed"),
                    Err(_) => bail!("open QUIC stream timeout"),
                    Ok(Ok(_)) => unreachable!(),
                }
            }
        }
    }
}

async fn handle_tproxy_tcp(
    tcp: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<SharedState>,
    is_v6: bool,
) -> Result<()> {
    tune_tcp(&tcp);
    let orig_dst = tcp.local_addr().context("get TPROXY original dst")?;

    let target = match (peer_addr, orig_dst, is_v6) {
        (SocketAddr::V4(_), SocketAddr::V4(dst), false) => RelayTarget::V4 {
            dst: *dst.ip(),
            port: dst.port(),
        },
        (SocketAddr::V6(src), SocketAddr::V6(dst), true) => RelayTarget::V6 {
            src: *src.ip(),
            dst: *dst.ip(),
            port: dst.port(),
        },
        _ => bail!(
            "mismatched TPROXY address family src={} dst={}",
            peer_addr,
            orig_dst
        ),
    };

    // Wait briefly if a failover swap is in progress
    let (chosen, backup, mut _recent_guard) = match state.select_paths().await {
        Some(triple) => triple,
        None => {
            let notified = state.ready_notify.notified();
            match tokio::time::timeout(Duration::from_secs(2), notified).await {
                Ok(()) => state
                    .select_paths()
                    .await
                    .ok_or_else(|| anyhow!("no active QUIC tunnel"))?,
                Err(_) => bail!("no active QUIC tunnel available"),
            }
        }
    };

    let chosen_id = chosen.stable_id;
    let (active_path, mut q_send, q_recv) = open_stream_with_fallback(chosen, backup).await?;
    let _ = q_send.set_priority(PRIO_INTERACTIVE);
    if active_path.stable_id != chosen_id {
        let tok = active_path.metrics.lock().unwrap().record_open(Instant::now());
        _recent_guard = RecentOpenGuard::new(active_path.metrics.clone(), tok);
    }
    let _open_guard = OpenStreamGuard::new(active_path.open_streams.clone());

    let stream_tracker = match state.mode {
        TunnelMode::DualActive => Some(active_path.register_stream_tracker()),
        TunnelMode::Failover => None,
    };
    if state.stripe && state.mode == TunnelMode::DualActive {
        let (uid, sec_rx) = state.stripe_hub.register();
        if let Err(e) = write_mp_relay_header(&mut q_send, uid, target).await {
            state.stripe_hub.unregister(uid);
            return Err(e);
        }
        relay_bidi_mp_client(
            tcp,
            q_send,
            q_recv,
            stream_tracker,
            Some(state.uplink.clone()),
            state.stripe_hub.clone(),
            uid,
            sec_rx,
        )
        .await;
    } else {
        // 0-RTT stream header pipelining: write target header and immediately start
        // forwarding client payload (e.g. TLS ClientHello) without waiting for an extra RTT.
        write_relay_header(&mut q_send, target).await?;
        relay_bidi_tracked(
            tcp,
            q_send,
            q_recv,
            stream_tracker,
            Some(state.uplink.clone()),
        )
        .await;
    }
    Ok(())
}

pub fn check_path_exists(p: &Path) -> Result<()> {
    if !p.exists() {
        bail!("file does not exist: {}", p.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_snap(
        rtt: f64,
        rx: f64,
        est: f64,
        health: f64,
        ramp: f64,
        open: usize,
        busy: usize,
        recent: usize,
        last_measured: Option<Instant>,
    ) -> PathSnapshot {
        PathSnapshot {
            rtt_ms: rtt,
            jitter_ms: 0.0,
            rx_mbps: rx,
            tx_mbps: 0.0,
            est_bw_mbps: est,
            loss_rate: 0.0,
            health,
            ramp_progress: ramp,
            suspect: false,
            open_streams: open,
            busy_streams: busy,
            recent_opens: recent,
            last_measured_at: last_measured,
            last_explore_at: None,
        }
    }

    #[test]
    fn symmetric_cold_boot_probes_both_paths_immediately() {
        let now = Instant::now();
        // Both paths boot identically (est=30M, ramp=0.25)
        let v4_idle = mk_snap(235.0, 0.0, 30.0, 1.0, 0.25, 0, 0, 0, None);
        let v6_idle = mk_snap(325.0, 0.0, 30.0, 1.0, 0.25, 0, 0, 0, None);
        let first = decide_dual_path(&v4_idle, &v6_idle, now);
        assert_eq!(first.chosen, PathKind::V4);

        // Second concurrent stream arrives immediately -> goes to v6 so both climb in parallel
        let v4_one = mk_snap(235.0, 0.0, 30.0, 1.0, 0.25, 1, 0, 1, None);
        let second = decide_dual_path(&v4_one, &v6_idle, now);
        assert_eq!(second.chosen, PathKind::V6);
    }

    #[test]
    fn faster_climbing_path_naturally_carries_more_load() {
        let start = Instant::now();
        let mut m4 = PathMetrics::new(235, RAMP_INITIAL_BOOT, start);
        let mut m6 = PathMetrics::new(325, RAMP_INITIAL_BOOT, start);

        // Simulate 15 seconds (30 ticks of 0.5s) where v4 climbs cleanly to 120M
        // while v6 saturates around 35M with mild RTT inflation
        for tick in 1..=30 {
            let now = start + Duration::from_millis(tick * 500);
            m4.update_telemetry(&TelemetrySample {
                dt_secs: 0.5,
                inst_rx_mbps: (20.0 + tick as f64 * 4.0).min(120.0),
                inst_tx_mbps: 0.5,
                conn_rtt_ms: Some(238.0),
                loss_rate: 0.0,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 2,
                ramp_secs: 120,
                now,
            });
            m6.update_telemetry(&TelemetrySample {
                dt_secs: 0.5,
                inst_rx_mbps: 35.0,
                inst_tx_mbps: 0.5,
                conn_rtt_ms: Some(390.0),
                loss_rate: 0.025,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 2,
                ramp_secs: 120,
                now,
            });
        }

        assert!(
            m4.ramp_progress > m6.ramp_progress + 0.15,
            "v4 ramp ({:.2}) should outpace v6 ramp ({:.2})",
            m4.ramp_progress,
            m6.ramp_progress
        );
        assert!(
            m4.est_bw_mbps > m6.est_bw_mbps * 2.5,
            "v4 bw ({:.1}M) should far exceed v6 bw ({:.1}M)",
            m4.est_bw_mbps,
            m6.est_bw_mbps
        );
    }

    #[test]
    fn daytime_light_load_naturally_prefers_faster_v4_without_mode_switch() {
        let now = Instant::now();
        let v4 = mk_snap(235.0, 20.0, 160.0, 1.0, 1.0, 1, 1, 0, Some(now));
        let v6 = mk_snap(325.0, 0.0, 70.0, 1.0, 1.0, 0, 0, 0, Some(now));
        let dec = decide_dual_path(&v4, &v6, now);
        assert_eq!(dec.chosen, PathKind::V4);
        assert!(!dec.used_explore);
    }

    #[test]
    fn striped_busy_slow_lane_does_not_steal_interactive_streams_from_fast_lane() {
        let now = Instant::now();
        // Both lanes saturated by a single `--stripe` download: v4 owns the primary stream
        // (open=1, busy=1), while v6 carries 91 Mbps via secondary uni-stream (open=0, busy=0).
        // New interactive 4KB streams must stay on low-RTT v4 instead of being hijacked onto v6.
        let v4 = mk_snap(150.0, 95.0, 100.0, 1.0, 1.0, 1, 1, 0, Some(now));
        let v6 = mk_snap(250.0, 91.0, 100.0, 1.0, 1.0, 0, 0, 0, Some(now));
        let dec = decide_dual_path(&v4, &v6, now);
        assert_eq!(dec.chosen, PathKind::V4);
        assert!(!dec.used_explore);
    }

    #[test]
    fn daytime_heavy_load_spills_overflow_to_v6() {
        let now = Instant::now();
        let v4 = mk_snap(255.0, 150.0, 160.0, 0.92, 1.0, 4, 4, 0, Some(now));
        let v6 = mk_snap(325.0, 0.0, 70.0, 1.0, 1.0, 0, 0, 0, Some(now));
        let dec = decide_dual_path(&v4, &v6, now);
        assert_eq!(dec.chosen, PathKind::V6);
    }

    #[test]
    fn evening_peak_balances_streams_by_headroom() {
        let now = Instant::now();
        let v4 = mk_snap(328.0, 34.0, 78.0, 0.95, 1.0, 1, 1, 0, Some(now));
        let v6 = mk_snap(376.0, 0.0, 68.0, 0.95, 1.0, 0, 0, 0, Some(now));
        let dec = decide_dual_path(&v4, &v6, now);
        assert_eq!(dec.chosen, PathKind::V6);
    }

    #[test]
    fn symmetric_reversal_prefers_v6_when_v4_degrades() {
        let now = Instant::now();
        // If ISP throttles v4 while v6 stays clean, symmetric algorithm naturally favors v6
        let v4 = mk_snap(430.0, 10.0, 18.0, 0.65, 1.0, 1, 1, 0, Some(now));
        let v6 = mk_snap(315.0, 15.0, 95.0, 1.0, 1.0, 1, 1, 0, Some(now));
        let dec = decide_dual_path(&v4, &v6, now);
        assert_eq!(dec.chosen, PathKind::V6);
    }

    #[test]
    fn recovered_path_gets_one_probe_then_respects_qos_cap() {
        let now = Instant::now();
        // Freshly recovered v4 (ramp=0.12 => max 1 active stream), empty while v6 is loaded
        let v4_empty = mk_snap(260.0, 0.0, 30.0, 1.0, 0.12, 0, 0, 0, None);
        let v6_busy = mk_snap(340.0, 55.0, 70.0, 1.0, 1.0, 3, 3, 0, Some(now));
        let first = decide_dual_path(&v4_empty, &v6_busy, now);
        assert_eq!(first.chosen, PathKind::V4);
        assert!(first.used_explore);

        // Once v4 has 1 active stream, QoS ramp cap holds subsequent streams on v6
        let v4_at_cap = mk_snap(260.0, 15.0, 30.0, 1.0, 0.12, 1, 1, 0, Some(now));
        let second = decide_dual_path(&v4_at_cap, &v6_busy, now);
        assert_eq!(second.chosen, PathKind::V6);
    }

    #[test]
    fn ucb_rediscovers_stale_quiet_path_under_peer_load() {
        let now = Instant::now();
        let stale = now.checked_sub(Duration::from_secs(60));
        // v4 was previously throttled to 12M and sat idle for 60s while v6 carries heavy load
        let v4 = mk_snap(245.0, 0.0, 12.0, 0.98, 1.0, 0, 0, 0, stale);
        let v6 = mk_snap(355.0, 58.0, 70.0, 1.0, 1.0, 2, 2, 0, Some(now));
        let dec = decide_dual_path(&v4, &v6, now);
        assert_eq!(dec.chosen, PathKind::V4);
        assert!(dec.used_explore);
    }

    #[test]
    fn stressed_path_backs_off_ramp() {
        let start = Instant::now();
        let mut m = PathMetrics::new(250, 0.60, start);
        let now = start + Duration::from_secs(1);
        m.update_telemetry(&TelemetrySample {
            dt_secs: 1.0,
            inst_rx_mbps: 12.0,
            inst_tx_mbps: 0.2,
            conn_rtt_ms: Some(420.0),
            loss_rate: 0.08,
            black_holes: 0,
            tx_stall_ms: 0.0,
            busy_streams: 2,
            ramp_secs: 120,
            now,
        });
        assert!(m.ramp_progress < 0.50, "ramp should back off on 8% loss");
        assert!(m.health < 0.85, "health should degrade on loss + RTT bloat");
    }

    #[test]
    fn low_rtt_5g_normal_queueing_keeps_climbing_and_drain_tail_preserves_est() {
        let start = Instant::now();
        let mut m = PathMetrics::new(145, RAMP_INITIAL_BOOT, start);

        // Simulate 12s of clean 110 Mbps load on a 145ms US link with +70ms normal 5G bufferbloat (215ms)
        for tick in 1..=24 {
            let now = start + Duration::from_millis(tick * 500);
            m.update_telemetry(&TelemetrySample {
                dt_secs: 0.5,
                inst_rx_mbps: 110.0,
                inst_tx_mbps: 0.5,
                conn_rtt_ms: Some(215.0),
                loss_rate: 0.0,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 3,
                ramp_secs: 120,
                now,
            });
        }
        assert!(
            m.ramp_progress > 0.55,
            "5G normal +70ms queueing at 110M should keep climbing fast (got {:.2})",
            m.ramp_progress
        );
        assert!(
            m.est_bw_mbps >= 100.0,
            "est_bw should stay >=100M under 110M delivery (got {:.1}M)",
            m.est_bw_mbps
        );

        // Simulate 6s post-download idle drain tail while RTT decays back toward 145ms
        let peak_est = m.est_bw_mbps;
        for tick in 25..=36 {
            let now = start + Duration::from_millis(tick * 500);
            m.update_telemetry(&TelemetrySample {
                dt_secs: 0.5,
                inst_rx_mbps: 0.0,
                inst_tx_mbps: 0.0,
                conn_rtt_ms: Some(180.0),
                loss_rate: 0.0,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 0,
                ramp_secs: 120,
                now,
            });
        }
        assert!(
            (m.est_bw_mbps - peak_est).abs() < 1.0,
            "post-download drain tail must not erase est_bw ({:.1}M -> {:.1}M)",
            peak_est,
            m.est_bw_mbps
        );
    }

    #[test]
    fn jittery_degraded_path_yields_web_streams_to_clean_path() {
        let now = Instant::now();
        // Clean path with modest estimate vs jittery/degraded peer with slightly higher stale estimate
        let mut clean = mk_snap(335.0, 0.0, 45.0, 0.96, 1.0, 0, 0, 0, Some(now));
        clean.jitter_ms = 8.0;
        let mut jittery = mk_snap(410.0, 0.0, 75.0, 0.72, 1.0, 0, 0, 0, Some(now));
        jittery.jitter_ms = 65.0;
        let dec = decide_dual_path(&clean, &jittery, now);
        assert_eq!(dec.chosen, PathKind::V4);
    }

    #[test]
    fn stale_high_bw_relaxes_toward_neutral_anchor_after_long_idle() {
        let start = Instant::now();
        let mut m = PathMetrics::new_with_bw(325, 1.0, 170.0, start);
        m.last_measured_at = Some(start);
        // Short 5-minute browsing pause must preserve proven capacity advantage
        for step in 1..=300 {
            let now = start + Duration::from_secs(step);
            m.update_telemetry(&TelemetrySample {
                dt_secs: 1.0,
                inst_rx_mbps: 0.0,
                inst_tx_mbps: 0.0,
                conn_rtt_ms: Some(325.0),
                loss_rate: 0.0,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 0,
                ramp_secs: 120,
                now,
            });
        }
        assert!(
            (m.est_bw_mbps - 170.0).abs() < 0.1,
            "5-minute browsing pause must not erase proven est_bw (got {:.1}M)",
            m.est_bw_mbps
        );

        // After 40 minutes idle (30 min past 10-min stale threshold), relax gently toward 80M anchor
        for step in 1..=1800 {
            let now = start + Duration::from_secs(IDLE_HIGH_BW_STALE_SECS + step);
            m.update_telemetry(&TelemetrySample {
                dt_secs: 1.0,
                inst_rx_mbps: 0.0,
                inst_tx_mbps: 0.0,
                conn_rtt_ms: Some(325.0),
                loss_rate: 0.0,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 0,
                ramp_secs: 120,
                now,
            });
        }
        assert!(
            m.est_bw_mbps < 130.0 && m.est_bw_mbps >= IDLE_HIGH_BW_ANCHOR_MBPS,
            "stale high est_bw should relax gently toward 80M anchor after long idle (got {:.1}M)",
            m.est_bw_mbps
        );
    }

    #[test]
    fn peer_downlink_loss_steers_traffic_away_symmetrically_regardless_of_lane() {
        let start = Instant::now();
        // Case 1: v6 has 14% server-reported downlink loss while v4 is clean (0%)
        let mut m4 = PathMetrics::new_with_bw(280, 1.0, 60.0, start);
        let mut m6 = PathMetrics::new_with_bw(320, 1.0, 60.0, start);
        for step in 1..=3 {
            let now = start + Duration::from_secs(step * 3);
            m4.record_hb_ok(282, Some(PeerDownlinkStats { loss_rate: 0.0, tx_mbps: 100.0 }));
            m6.record_hb_ok(325, Some(PeerDownlinkStats { loss_rate: 0.14, tx_mbps: 50.0 }));
            m4.update_telemetry(&TelemetrySample {
                dt_secs: 0.5,
                inst_rx_mbps: 0.0,
                inst_tx_mbps: 0.0,
                conn_rtt_ms: Some(282.0),
                loss_rate: 0.0,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 0,
                ramp_secs: 120,
                now,
            });
            m6.update_telemetry(&TelemetrySample {
                dt_secs: 0.5,
                inst_rx_mbps: 0.0,
                inst_tx_mbps: 0.0,
                conn_rtt_ms: Some(325.0),
                loss_rate: 0.0,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 0,
                ramp_secs: 120,
                now,
            });
        }
        assert!(m4.health > 0.90 && m6.health < 0.50, "v6 health should drop on 14% dl loss (v4={:.2} v6={:.2})", m4.health, m6.health);
        let mut s4 = mk_snap(m4.rtt_ms, 0.0, m4.est_bw_mbps, m4.health, 1.0, 1, 1, 2, Some(start));
        s4.loss_rate = m4.peer_dl_loss;
        let mut s6 = mk_snap(m6.rtt_ms, 0.0, m6.est_bw_mbps, m6.health, 1.0, 0, 0, 0, Some(start));
        s6.loss_rate = m6.peer_dl_loss;
        let dec1 = decide_dual_path(&s4, &s6, start + Duration::from_secs(60));
        assert_eq!(dec1.chosen, PathKind::V4, "clean v4 must win over 14% dl-loss v6 even with recent opens");
        assert!(!dec1.used_explore, "lossy lane (hp<0.60) must not trigger UCB exploration");

        // Case 2 (exact symmetric mirror): v4 has 14% downlink loss while v6 is clean (0%)
        let mut m4_bad = PathMetrics::new_with_bw(280, 1.0, 60.0, start);
        let mut m6_clean = PathMetrics::new_with_bw(320, 1.0, 60.0, start);
        for step in 1..=3 {
            let now = start + Duration::from_secs(step * 3);
            m4_bad.record_hb_ok(282, Some(PeerDownlinkStats { loss_rate: 0.14, tx_mbps: 50.0 }));
            m6_clean.record_hb_ok(325, Some(PeerDownlinkStats { loss_rate: 0.0, tx_mbps: 100.0 }));
            m4_bad.update_telemetry(&TelemetrySample {
                dt_secs: 0.5,
                inst_rx_mbps: 0.0,
                inst_tx_mbps: 0.0,
                conn_rtt_ms: Some(282.0),
                loss_rate: 0.0,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 0,
                ramp_secs: 120,
                now,
            });
            m6_clean.update_telemetry(&TelemetrySample {
                dt_secs: 0.5,
                inst_rx_mbps: 0.0,
                inst_tx_mbps: 0.0,
                conn_rtt_ms: Some(325.0),
                loss_rate: 0.0,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 0,
                ramp_secs: 120,
                now,
            });
        }
        assert!(m4_bad.health < 0.50 && m6_clean.health > 0.90, "v4 health should drop symmetrically on 14% dl loss");
        let mut s4b = mk_snap(m4_bad.rtt_ms, 0.0, m4_bad.est_bw_mbps, m4_bad.health, 1.0, 0, 0, 0, Some(start));
        s4b.loss_rate = m4_bad.peer_dl_loss;
        let mut s6c = mk_snap(m6_clean.rtt_ms, 0.0, m6_clean.est_bw_mbps, m6_clean.health, 1.0, 1, 1, 1, Some(start));
        s6c.loss_rate = m6_clean.peer_dl_loss;
        let dec2 = decide_dual_path(&s4b, &s6c, start + Duration::from_secs(60));
        assert_eq!(dec2.chosen, PathKind::V6, "clean v6 must symmetrically win when v4 has 14% dl loss");
    }

    #[test]
    fn pure_upload_congestion_does_not_poison_downlink_est_bw() {
        let start = Instant::now();
        let mut m4 = PathMetrics::new_with_bw(330, 1.0, 85.0, start);
        let mut m6 = PathMetrics::new_with_bw(325, 1.0, 26.0, start);

        // Simulate 10s upload phase: v4 sees 9M uplink + 666ms RTT bloat; v6 sees 51M clean uplink.
        for tick in 1..=20 {
            let now = start + Duration::from_millis(tick * 500);
            m4.update_telemetry(&TelemetrySample {
                dt_secs: 0.5,
                inst_rx_mbps: 0.1,
                inst_tx_mbps: 9.0,
                conn_rtt_ms: Some(666.0),
                loss_rate: 0.01,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 1,
                ramp_secs: 120,
                now,
            });
            m6.update_telemetry(&TelemetrySample {
                dt_secs: 0.5,
                inst_rx_mbps: 0.1,
                inst_tx_mbps: 51.0,
                conn_rtt_ms: Some(450.0),
                loss_rate: 0.0,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 1,
                ramp_secs: 120,
                now,
            });
        }

        assert!(
            (m4.est_bw_mbps - 85.0).abs() < 0.1,
            "upload bloat must not crush v4 downlink est_bw (got {:.1}M)",
            m4.est_bw_mbps
        );
        assert!(
            (m6.est_bw_mbps - 26.0).abs() < 0.1,
            "pure upload must not inflate v6 downlink est_bw (got {:.1}M)",
            m6.est_bw_mbps
        );
    }

    #[test]
    fn nway_pool_distributes_by_probed_bandwidth_without_hardcoded_bias() {
        let now = Instant::now();
        // 5-lane pool: lane 0/1/2 (v4) and lane 3/4 (v6), where lane 3 probed highest free headroom
        let lanes = vec![
            mk_snap(335.0, 55.0, 65.0, 0.95, 1.0, 1, 1, 0, Some(now)), // 10M free
            mk_snap(335.0, 50.0, 65.0, 0.95, 1.0, 1, 1, 0, Some(now)), // 15M free
            mk_snap(420.0, 10.0, 20.0, 0.55, 1.0, 1, 1, 0, Some(now)), // degraded
            mk_snap(330.0, 5.0, 95.0, 0.98, 1.0, 0, 0, 0, Some(now)),  // 90M free (best!)
            mk_snap(340.0, 0.0, 50.0, 0.95, 1.0, 0, 0, 0, Some(now)),  // 50M free (2nd best)
        ];
        let (chosen, backup, _) = decide_best_lanes(&lanes, now).unwrap();
        assert_eq!(chosen, 3, "highest probed headroom lane must win regardless of index");
        assert_eq!(backup, Some(4), "second highest headroom lane should be backup");
    }

    #[test]
    fn burst_concurrent_streams_spill_to_peer_proportional_to_probed_capacity() {
        let now = Instant::now();
        // Observed DE asym-v4 + v6 state: v4 est=130M hp=0.94 rtt=350ms,
        // v6 est=48M hp=0.76 rtt=428ms. A 6-stream burst must spill streams onto v6
        // rather than starving v6 with squared health penalty and unbounded recent_opens.
        let mut v4 = mk_snap(350.0, 0.0, 130.0, 0.94, 1.0, 0, 0, 0, Some(now));
        let mut v6 = mk_snap(428.0, 0.0, 48.0, 0.76, 1.0, 0, 0, 0, Some(now));
        let mut v4_picks = 0usize;
        let mut v6_picks = 0usize;
        for _ in 0..6 {
            let dec = decide_dual_path(&v4, &v6, now);
            match dec.chosen {
                PathKind::V4 => {
                    v4_picks += 1;
                    v4.recent_opens += 1;
                    v4.open_streams += 1;
                }
                PathKind::V6 => {
                    v6_picks += 1;
                    v6.recent_opens += 1;
                    v6.open_streams += 1;
                }
            }
        }
        assert!(
            v4_picks >= 3 && v6_picks >= 1,
            "6-stream burst should split across v4 ({}) and v6 ({})",
            v4_picks,
            v6_picks
        );
    }

    #[test]
    fn single_transient_hb_miss_does_not_crush_established_ramp() {
        let start = Instant::now();
        let mut m = PathMetrics::new_with_bw(328, 1.0, 80.0, start);
        m.record_hb_miss(1);
        // Simulate 4s (8 ticks of 0.5s) waiting for retry heartbeat to recover
        for tick in 1..=8 {
            let now = start + Duration::from_millis(tick * 500);
            m.update_telemetry(&TelemetrySample {
                dt_secs: 0.5,
                inst_rx_mbps: 0.0,
                inst_tx_mbps: 2.0,
                conn_rtt_ms: Some(450.0),
                loss_rate: 0.0,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 0,
                ramp_secs: 120,
                now,
            });
        }
        assert!(
            (m.ramp_progress - 1.0).abs() < 1e-6,
            "single transient hb miss must not collapse established ramp=100% (got {:.2})",
            m.ramp_progress
        );

        // Two consecutive misses (sustained trouble) must still back off ramp
        m.record_hb_miss(2);
        m.update_telemetry(&TelemetrySample {
            dt_secs: 1.0,
            inst_rx_mbps: 0.0,
            inst_tx_mbps: 0.0,
            conn_rtt_ms: Some(900.0),
            loss_rate: 0.0,
            black_holes: 0,
            tx_stall_ms: 0.0,
            busy_streams: 0,
            ramp_secs: 120,
            now: start + Duration::from_secs(5),
        });
        assert!(
            m.ramp_progress < 0.85,
            "repeated hb misses (>=2) must still back off ramp (got {:.2})",
            m.ramp_progress
        );
    }

    #[test]
    fn clean_saturated_queueing_pauses_ramp_without_crushing_and_closed_probes_clear_recent_opens() {
        let start = Instant::now();
        let mut m = PathMetrics::new(280, RAMP_INITIAL_BOOT, start);
        // Clean 115 Mbps saturated download with heavy +240ms queueing (0% loss, 0 misses)
        for tick in 1..=20 {
            let now = start + Duration::from_millis(tick * 500);
            m.update_telemetry(&TelemetrySample {
                dt_secs: 0.5,
                inst_rx_mbps: 115.0,
                inst_tx_mbps: 0.4,
                conn_rtt_ms: Some(520.0),
                loss_rate: 0.0,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 1,
                ramp_secs: 120,
                now,
            });
        }
        assert!(
            m.ramp_progress >= RAMP_INITIAL_BOOT && m.ramp_progress < 0.35,
            "clean zero-loss queueing must pause ramp instead of crushing it to 12% (got {:.2})",
            m.ramp_progress
        );

        // Sequential short probes open and close: closing clears their tokens immediately
        let mut tokens = Vec::new();
        for i in 0..6 {
            let t = start + Duration::from_millis(10_000 + i * 100);
            let tok = m.record_open(t);
            tokens.push(tok);
            m.remove_recent_open(tok);
        }
        assert_eq!(
            m.prune_recent_opens(start + Duration::from_millis(10_700)),
            0,
            "already-closed short probes must not leave ghost recent_opens load"
        );
    }

    #[test]
    fn suspect_blackholing_lane_is_soft_quarantined_even_against_saturated_peer() {
        let now = Instant::now();
        // v4 is low-RTT and appears idle (rx=0, health=0.5 after 1 HB miss or TX stall),
        // while v6 is healthy and 95% saturated. New streams must soft-quarantine v4 and
        // route to healthy v6 instead of blackholing until 3-miss teardown.
        let mut v4_suspect = mk_snap(150.0, 0.0, 100.0, 0.50, 1.0, 0, 0, 0, Some(now));
        v4_suspect.suspect = true;
        let v6_busy = mk_snap(250.0, 95.0, 100.0, 1.0, 1.0, 2, 2, 0, Some(now));
        let dec = decide_dual_path(&v4_suspect, &v6_busy, now);
        assert_eq!(
            dec.chosen,
            PathKind::V6,
            "suspect lane must never steal new streams from a healthy peer"
        );

        // If ALL lanes are suspect, gracefully fall back to scoring all lanes
        let mut v6_also_suspect = v6_busy.clone();
        v6_also_suspect.suspect = true;
        let fallback = decide_best_lanes(&[v4_suspect, v6_also_suspect], now);
        assert!(fallback.is_some());
    }

    #[test]
    fn striped_secondary_flat_bbr_does_not_hallucinate_headroom_over_fast_primary() {
        let start = Instant::now();
        let mut m4 = PathMetrics::new_with_bw(150, 1.0, 95.0, start);
        let mut m6 = PathMetrics::new_with_bw(250, 1.0, 95.0, start);

        // Simulate 15s of dual-lane `--stripe` saturation under smooth BBR:
        // v4 (150ms) has busy_streams=1 and +20ms queue (13.3% inflation);
        // v6 (250ms) has busy_streams=0 (secondary uni-stream) and +20ms queue (8% inflation).
        for tick in 1..=30 {
            let now = start + Duration::from_millis(tick * 500);
            m4.update_telemetry(&TelemetrySample {
                dt_secs: 0.5,
                inst_rx_mbps: 94.0,
                inst_tx_mbps: 0.2,
                conn_rtt_ms: Some(170.0),
                loss_rate: 0.0,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 1,
                ramp_secs: 120,
                now,
            });
            m6.update_telemetry(&TelemetrySample {
                dt_secs: 0.5,
                inst_rx_mbps: 92.0,
                inst_tx_mbps: 0.2,
                conn_rtt_ms: Some(270.0),
                loss_rate: 0.0,
                black_holes: 0,
                tx_stall_ms: 0.0,
                busy_streams: 0,
                ramp_secs: 120,
                now,
            });
        }

        assert!(
            m6.est_bw_mbps <= 115.0,
            "smooth flat-RTT v6 est_bw must stay bounded near proven 92M delivery (got {:.1}M)",
            m6.est_bw_mbps
        );
        let now = start + Duration::from_secs(15);
        let s4 = mk_snap(m4.rtt_ms, m4.rx_mbps, m4.est_bw_mbps, m4.health, 1.0, 1, 1, 0, Some(now));
        let s6 = mk_snap(m6.rtt_ms, m6.rx_mbps, m6.est_bw_mbps, m6.health, 1.0, 0, 0, 0, Some(now));
        let dec = decide_dual_path(&s4, &s6, now);
        assert_eq!(
            dec.chosen,
            PathKind::V4,
            "low-RTT v4 must keep interactive/SSE flows when both lanes are equally saturated (v4_est={:.1}M v6_est={:.1}M)",
            m4.est_bw_mbps,
            m6.est_bw_mbps
        );
    }

    #[test]
    fn idle_heartbeat_in_flight_does_not_trigger_tx_stall_while_active_streams_do() {
        // Completely idle lane (0 open streams) with only a lone ~80B heartbeat/PING in flight
        // must NOT trigger TX ACK stall alarms during evening-peak packet loss.
        assert!(!has_meaningful_tx_flight(0, 0, 1372));
        assert!(!has_meaningful_tx_flight(0, 80, 1372));
        assert!(!has_meaningful_tx_flight(0, 1372, 1372));

        // Any active user TCP stream (even tiny 200B HTTP GET) OR >= 2*MTU in flight MUST count.
        assert!(has_meaningful_tx_flight(1, 200, 1372));
        assert!(has_meaningful_tx_flight(0, 2744, 1372));

        // Stall threshold scales cleanly with jitter while keeping 150ms clean links at 1500ms.
        assert!((tx_stall_threshold_ms(150.0, 5.0) - 1500.0).abs() < 1e-6);
        assert!(tx_stall_threshold_ms(325.0, 45.0) >= 1300.0);
        assert!(tx_stall_threshold_ms(325.0, 100.0) <= 3000.0);
    }

    #[test]
    fn asym_direct_probe_backoff_escalates_on_failures_and_resets_after_stable_run() {
        let init = ASYM_DIRECT_PROBE_INIT_SECS; // 600s
        let b1 = next_direct_probe_secs_after_failure(init, init);
        let b2 = next_direct_probe_secs_after_failure(b1, init);
        let b3 = next_direct_probe_secs_after_failure(b2, init);
        let b4 = next_direct_probe_secs_after_failure(b3, init);
        assert_eq!(b1, 1200);
        assert_eq!(b2, 2400);
        assert_eq!(b3, 3600);
        assert_eq!(b4, 3600);

        // Short-lived direct session (7 min = 420s < 900s) doubles backoff
        assert_eq!(next_direct_probe_secs_after_direct_drop(600, init, 420), 1200);
        // Medium session (20 min = 1200s) holds current backoff
        assert_eq!(next_direct_probe_secs_after_direct_drop(1200, init, 1200), 1200);
        // Stable session (>= 30 min = 1800s) resets backoff back to 600s
        assert_eq!(next_direct_probe_secs_after_direct_drop(3600, init, 1800), 600);

        // Full outage / SIM switch resets sticky asym flag and backs off to init
        let mut use_asym = true;
        let cur = AtomicU64::new(3600);
        reset_asym_after_all_paths_down(&mut use_asym, &cur, init, "v4");
        assert!(!use_asym);
        assert_eq!(cur.load(Ordering::Relaxed), init);
    }
}
