use anyhow::{anyhow, bail, Result};
use bytes::{Bytes, BytesMut};
use quinn::{Connection, RecvStream, SendStream, VarInt};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::poll_fn;
use std::io::IoSlice;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::proto::{COPY_BUF_SIZE, INTERACTIVE_BYTES_THRESHOLD, PRIO_BULK, PRIO_INTERACTIVE};

pub const CTRL_JOIN_GROUP: u8 = 0x03;
pub const STREAM_MP_TCP_V4: u8 = 0x24;
pub const STREAM_MP_TCP_V6: u8 = 0x26;
pub const UNI_STRIPE_MAGIC: u8 = 0x31;

pub const GROUP_ID_LEN: usize = 16;
const FRAME_HDR_LEN: usize = 12;
const MAX_FRAME_LEN: usize = 256 * 1024;
const REORDER_PAUSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_REORDER_BYTES: usize = 32 * 1024 * 1024;
/// Process-wide client reorder memory budget across all concurrent striped streams:
/// single-flow transfers still get the full 8/32 MiB per-stream budget, while heavy
/// multi-flow concurrency on 512 MiB routers backpressures fast lanes once aggregate
/// out-of-order memory crosses 16 MiB (hard cap 48 MiB).
const GLOBAL_REORDER_PAUSE_BYTES: usize = 16 * 1024 * 1024;
const GLOBAL_REORDER_MAX_BYTES: usize = 48 * 1024 * 1024;
const RX_SLAB_CAP: usize = 256 * 1024;
const HDR_SLAB_CAP: usize = 4096;
/// If client reorder buffer stays paused with zero `next_seq` progress for this long
/// (e.g. secondary lane silently blackholed while primary carries rescued frames),
/// temporarily unpause primary so rescued `next_seq` frames break the HoL stall.
const CLIENT_STALL_UNPAUSE_MS: u64 = 400;

/// Only activate secondary-path striping once a stream has delivered at least 256 KiB,
/// keeping short web/API/interactive flows 100% zero-overhead on their primary path.
const STRIPE_ACTIVATE_BYTES: usize = 256 * 1024;
/// Maximum one-sided RTT lag above the fastest active lane to admit a sibling lane.
/// With JIT unsent-buffer pacing (`unsent_stream_bytes` capped to ~45ms per lane),
/// clean high-RTT lanes (e.g. IPv4 50-140ms + IPv6 260-350ms) aggregate smoothly with
/// minimal reorder memory (~delta_OWD * fast_bw).
/// Override via `QUIC_PEP_STRIPE_MAX_RTT_DIFF_MS` on the server without recompiling.
const DEFAULT_MAX_SIBLING_RTT_DIFF_MS: f64 = 400.0;
const SEC_LOSS_GRACE_MIN_MS: u64 = 600;
const SEC_LOSS_GRACE_MAX_MS: u64 = 1100;
const SEC_RTT_GRACE_MS: u64 = 1000;
const STATS_REFRESH_SECS: f64 = 0.15;
const MIN_LOSS_SAMPLE_PKTS: u64 = 40;
/// Strict loss gate for single-flow striping: a 64 KiB chunk spans ~50 QUIC packets,
/// so even 5% loss causes >92% per-chunk retransmission probability and head-of-line stalls
/// clean sibling lanes inside the client reorder buffer. Admit only cleanly probing lanes
/// (<= 2.5% loss) and evict above 8%.
const MAX_OPEN_LOSS_RATE: f64 = 0.025;
const MAX_KEEP_LOSS_RATE: f64 = 0.08;
const HIGH_LOSS_COOLDOWN_BASE_SECS: u64 = 10;
const HIGH_LOSS_COOLDOWN_MAX_SECS: u64 = 120;
const HIGH_LOSS_STRIKE_RESET_SECS: u64 = 180;
const HIGH_LOSS_CLEAN_RESET_PKTS: u64 = 120;
const PATH_CHANNEL_CAP: usize = 4;
const SEC_RETRY_INTERVAL_SECS: u64 = 2;
/// Just-in-time per-lane unsent queue cap (like TCP_NOTSENT_LOWAT for MP-QUIC):
/// keeps ~45ms of wire bytes ready inside Quinn's SendBuffer so BBR never goes app-limited,
/// while preventing multi-megabyte send-buffer dumps that cause asymmetric-bandwidth sawtooth
/// stalls and multi-second HoL blocking across large IPv4/IPv6 RTT differentials.
const UNSENT_TARGET_MS: f64 = 45.0;
const MIN_UNSENT_CAP_BYTES: usize = 256 * 1024;
const MAX_UNSENT_CAP_BYTES: usize = 2 * 1024 * 1024;
const PACING_SLEEP_MS: u64 = 2;
/// Zero-copy `Bytes` refcount ring retained per secondary lane for speculative duplicate
/// rescue onto the primary if the secondary suffers `high_loss`, `stall_blackhole`, or closes.
/// Dynamically sized to cover the lane's live `bytes_in_flight + unsent_bytes` up to 12 MiB
/// (zero extra payload heap allocation because Quinn's SendBuffer holds the same `Bytes`).
const RESCUE_MIN_BYTES: usize = 3 * 1024 * 1024;
const RESCUE_MAX_BYTES: usize = 12 * 1024 * 1024;
const RESCUE_MAX_AGE_SECS: u64 = 5;

/// Activity window for counting truly concurrent bulk streams on the server.
/// Idle HTTP/1.1 or HTTP/2 keep-alive connections (even if they previously transferred
/// >256 KiB or still exchange tiny pings) stop counting as active bulk streams after
/// `BULK_IDLE_MS`, preventing them from permanently locking out single-flow striping.
const BULK_WINDOW_MS: u64 = 500;
const BULK_WINDOW_MIN_BYTES: usize = 64 * 1024;
const BULK_IDLE_MS: u64 = 1500;

fn mono_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let base = *EPOCH.get_or_init(Instant::now);
    Instant::now().saturating_duration_since(base).as_millis() as u64
}

fn max_sibling_rtt_diff_ms() -> f64 {
    static VAL: OnceLock<f64> = OnceLock::new();
    *VAL.get_or_init(|| {
        std::env::var("QUIC_PEP_STRIPE_MAX_RTT_DIFF_MS")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0 && *v <= 1500.0)
            .unwrap_or(DEFAULT_MAX_SIBLING_RTT_DIFF_MS)
    })
}

fn close_sibling_rtt_diff_ms(open_ms: f64, fastest_rtt_ms: f64) -> f64 {
    if open_ms <= 0.0 {
        0.0
    } else {
        // Hysteresis above admission threshold + proportional cellular queueing tolerance
        // so clean 0%-loss high-RTT siblings never flap-evict under normal jitter/ProbeUP.
        (open_ms * 1.75)
            .max(open_ms + 250.0)
            .max(fastest_rtt_ms * 0.60)
    }
}

/// Compute per-lane RTT eviction limit. Clean low-loss lanes whose propagation baseline
/// (`min_rtt_ms`) is within the admission window are allowed normal BBR cwnd_gain=2.0
/// ProbeUP/Startup queueing (`2.1 * min_rtt + 120ms`) without false `high_rtt` eviction.
fn sibling_rtt_evict_limit_ms(
    fastest_rtt_ms: f64,
    open_ms: f64,
    eff_open_diff_ms: f64,
    ss: &ServerPathSnapshot,
) -> f64 {
    let base_limit = fastest_rtt_ms + close_sibling_rtt_diff_ms(open_ms, fastest_rtt_ms);
    if ss.loss_rate <= MAX_OPEN_LOSS_RATE && ss.min_rtt_ms <= fastest_rtt_ms + eff_open_diff_ms {
        base_limit.max(ss.min_rtt_ms * 2.1 + 120.0)
    } else {
        base_limit
    }
}

/// RTT-aware loss eviction grace window (2.5x RTT, clamped to 600..1100ms) so transient
/// pre-RACK reordering bursts on jittery high-RTT cellular links clear without false
/// `high_loss` evictions, while sustained >=8% loss still evicts within ~1s.
fn sec_loss_grace_duration(sec_rtt_ms: f64) -> Duration {
    let ms = (sec_rtt_ms * 2.5)
        .round()
        .clamp(SEC_LOSS_GRACE_MIN_MS as f64, SEC_LOSS_GRACE_MAX_MS as f64) as u64;
    Duration::from_millis(ms)
}

/// Silent-blackhole detection threshold (ms): if a secondary lane has active unacked
/// `bytes_in_flight > 0` and receives zero UDP datagrams (ACKs) for 3.5 RTTs (1.2s..2.5s),
/// evict it immediately as `stall_blackhole` and rescue all unacked frames onto primary.
fn sec_stall_blackhole_ms(sec_rtt_ms: f64) -> f64 {
    (sec_rtt_ms * 3.5).clamp(1200.0, 2500.0)
}

#[derive(Debug, Clone)]
pub enum StripeFrame {
    Chunk { seq: u64, data: Bytes },
    Eof { seq: u64 },
}

pub async fn write_stripe_frame(
    send: &mut SendStream,
    frame: &StripeFrame,
    hdr_slab: &mut BytesMut,
) -> Result<()> {
    if hdr_slab.capacity() < FRAME_HDR_LEN {
        hdr_slab.reserve(HDR_SLAB_CAP);
    }
    match frame {
        StripeFrame::Chunk { seq, data } => {
            hdr_slab.extend_from_slice(&seq.to_be_bytes());
            hdr_slab.extend_from_slice(&(data.len() as u32).to_be_bytes());
            let hdr = hdr_slab.split().freeze();
            if !data.is_empty() {
                let mut bufs = [hdr, data.clone()];
                send.write_all_chunks(&mut bufs).await?;
            } else {
                send.write_chunk(hdr).await?;
            }
        }
        StripeFrame::Eof { seq } => {
            hdr_slab.extend_from_slice(&seq.to_be_bytes());
            hdr_slab.extend_from_slice(&0u32.to_be_bytes());
            let hdr = hdr_slab.split().freeze();
            send.write_chunk(hdr).await?;
        }
    }
    Ok(())
}

/// Zero-zeroing stripe frame reader:
/// - Fast path: if Quinn's stream buffer already holds a single chunk covering `len` bytes,
///   return that `Bytes` directly with zero allocation and zero memcpy.
/// - Multi-chunk path: assemble into a reusable `BytesMut` slab (no `vec![0u8; len]` zero-fill
///   and in-place buffer reuse when prior chunks have flushed to TCP).
pub async fn read_stripe_frame(
    recv: &mut RecvStream,
    slab: &mut BytesMut,
) -> Result<Option<StripeFrame>> {
    let mut hdr = [0u8; FRAME_HDR_LEN];
    match recv.read_exact(&mut hdr).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(anyhow!("read stripe frame header: {}", e)),
    }
    let seq = u64::from_be_bytes(hdr[0..8].try_into().unwrap());
    let len = u32::from_be_bytes(hdr[8..12].try_into().unwrap()) as usize;
    if len == 0 {
        return Ok(Some(StripeFrame::Eof { seq }));
    }
    if len > MAX_FRAME_LEN {
        bail!("stripe frame too large: {} bytes", len);
    }
    let Some(first) = recv
        .read_chunk(len, true)
        .await
        .map_err(|e| anyhow!("read stripe frame payload ({}B): {}", len, e))?
    else {
        bail!("unexpected EOF reading stripe frame payload ({}B)", len);
    };
    if first.bytes.len() == len {
        return Ok(Some(StripeFrame::Chunk {
            seq,
            data: first.bytes,
        }));
    }
    if slab.capacity() < len {
        slab.reserve(len.max(RX_SLAB_CAP));
    }
    slab.extend_from_slice(&first.bytes);
    let mut remaining = len - first.bytes.len();
    while remaining > 0 {
        let Some(chunk) = recv
            .read_chunk(remaining, true)
            .await
            .map_err(|e| anyhow!("read stripe frame payload ({}B): {}", len, e))?
        else {
            bail!(
                "unexpected EOF reading stripe frame payload ({}B remaining)",
                remaining
            );
        };
        slab.extend_from_slice(&chunk.bytes);
        remaining -= chunk.bytes.len();
    }
    Ok(Some(StripeFrame::Chunk {
        seq,
        data: slab.split().freeze(),
    }))
}

/// Write a slice of `Bytes` chunks to an async writer using vectored I/O (`writev`),
/// collapsing bursts of contiguous reordered chunks into minimal syscalls.
async fn write_bytes_vectored<W: AsyncWrite + Unpin>(
    w: &mut W,
    chunks: &[Bytes],
) -> std::io::Result<usize> {
    const MAX_IOV: usize = 16;
    let mut idx = 0usize;
    let mut offset = 0usize;
    let mut total_written = 0usize;
    while idx < chunks.len() {
        if chunks[idx].len() <= offset {
            idx += 1;
            offset = 0;
            continue;
        }
        let mut slices: [IoSlice<'_>; MAX_IOV] = [IoSlice::new(&[]); MAX_IOV];
        let mut sc = 0usize;
        let mut i = idx;
        while i < chunks.len() && sc < MAX_IOV {
            let s = if i == idx {
                &chunks[i][offset..]
            } else {
                &chunks[i][..]
            };
            if !s.is_empty() {
                slices[sc] = IoSlice::new(s);
                sc += 1;
            }
            i += 1;
        }
        if sc == 0 {
            break;
        }
        let mut written = w.write_vectored(&slices[..sc]).await?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write_vectored returned 0",
            ));
        }
        total_written += written;
        while idx < chunks.len() && written > 0 {
            let rem = chunks[idx].len().saturating_sub(offset);
            if written >= rem {
                written -= rem;
                idx += 1;
                offset = 0;
            } else {
                offset += written;
                written = 0;
            }
        }
    }
    Ok(total_written)
}

/// Pure in-order reassembly state machine (unit-tested independently of I/O).
#[derive(Debug, Default)]
pub struct ReorderBuffer {
    next_seq: u64,
    eof_seq: Option<u64>,
    pending: BTreeMap<u64, Bytes>,
    pending_bytes: usize,
}

impl ReorderBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Push a frame and collect all newly contiguous ready chunks in order.
    /// Returns `(ready_chunks, reached_eof)`.
    pub fn push(&mut self, frame: StripeFrame) -> Result<(Vec<Bytes>, bool)> {
        match frame {
            StripeFrame::Eof { seq } => {
                self.eof_seq = Some(seq);
                Ok((Vec::new(), self.is_eof()))
            }
            StripeFrame::Chunk { seq, data } => {
                if seq < self.next_seq {
                    // Duplicate chunk (e.g. secondary fallback resend), ignore safely.
                    return Ok((Vec::new(), self.is_eof()));
                }
                let mut ready = Vec::new();
                if seq == self.next_seq {
                    ready.push(data);
                    self.next_seq += 1;
                    while let Some(b) = self.pending.remove(&self.next_seq) {
                        self.pending_bytes = self.pending_bytes.saturating_sub(b.len());
                        ready.push(b);
                        self.next_seq += 1;
                    }
                } else if !self.pending.contains_key(&seq) {
                    if self.pending_bytes + data.len() > MAX_REORDER_BYTES {
                        bail!(
                            "reorder buffer exceeded {} bytes (next_seq={}, got={})",
                            MAX_REORDER_BYTES,
                            self.next_seq,
                            seq
                        );
                    }
                    self.pending_bytes += data.len();
                    self.pending.insert(seq, data);
                }
                Ok((ready, self.is_eof()))
            }
        }
    }

    pub fn is_eof(&self) -> bool {
        matches!(self.eof_seq, Some(eof) if self.next_seq >= eof)
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }
}

pub type SecondaryStreamRx = mpsc::Receiver<mpsc::Receiver<StripeFrame>>;
type SecondaryStreamTx = mpsc::Sender<mpsc::Receiver<StripeFrame>>;

/// Client-side hub routing incoming secondary uni-streams to the owning TCP relay task.
/// Each secondary uni-stream receives its own dedicated frame channel so the client
/// reorder loop can apply deadlock-free per-lane backpressure across N parallel lanes.
pub struct StripeHub {
    next_uid: AtomicU64,
    streams: StdMutex<HashMap<u64, SecondaryStreamTx>>,
    global_reorder_bytes: AtomicUsize,
}

impl StripeHub {
    pub fn new() -> Self {
        let seed: u64 = rand::random::<u64>() & 0x00ff_ffff_ffff_0000;
        Self {
            next_uid: AtomicU64::new(seed.max(1)),
            streams: StdMutex::new(HashMap::new()),
            global_reorder_bytes: AtomicUsize::new(0),
        }
    }

    pub fn global_reorder_bytes(&self) -> usize {
        self.global_reorder_bytes.load(Ordering::Relaxed)
    }

    fn add_reorder_bytes(&self, n: usize) {
        if n > 0 {
            self.global_reorder_bytes.fetch_add(n, Ordering::Relaxed);
        }
    }

    fn sub_reorder_bytes(&self, n: usize) {
        if n > 0 {
            self.global_reorder_bytes.fetch_sub(n, Ordering::Relaxed);
        }
    }

    pub fn register(&self) -> (u64, SecondaryStreamRx) {
        let uid = self.next_uid.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(16);
        self.streams.lock().unwrap().insert(uid, tx);
        (uid, rx)
    }

    pub fn unregister(&self, uid: u64) {
        self.streams.lock().unwrap().remove(&uid);
    }

    pub fn lookup(&self, uid: u64) -> Option<SecondaryStreamTx> {
        self.streams.lock().unwrap().get(&uid).cloned()
    }
}

/// RAII tracker keeping `StripeHub::global_reorder_bytes` exact across early returns/errors.
struct ReorderBudgetGuard {
    hub: Arc<StripeHub>,
    held: usize,
}

impl ReorderBudgetGuard {
    fn new(hub: Arc<StripeHub>) -> Self {
        Self { hub, held: 0 }
    }

    #[inline]
    fn sync(&mut self, current: usize) {
        if current > self.held {
            self.hub.add_reorder_bytes(current - self.held);
            self.held = current;
        } else if current < self.held {
            self.hub.sub_reorder_bytes(self.held - current);
            self.held = current;
        }
    }

    #[inline]
    fn global_bytes(&self) -> usize {
        self.hub.global_reorder_bytes()
    }
}

impl Drop for ReorderBudgetGuard {
    fn drop(&mut self) {
        if self.held > 0 {
            self.hub.sub_reorder_bytes(self.held);
            self.held = 0;
        }
    }
}

/// Background task per client QUIC connection accepting server-opened secondary stripe uni-streams.
pub async fn run_client_uni_acceptor(conn: Connection, hub: Arc<StripeHub>) {
    loop {
        match conn.accept_uni().await {
            Ok(mut recv) => {
                let hub_c = hub.clone();
                tokio::spawn(async move {
                    let mut hdr = [0u8; 9];
                    if recv.read_exact(&mut hdr).await.is_err() || hdr[0] != UNI_STRIPE_MAGIC {
                        return;
                    }
                    let uid = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
                    let Some(attach_tx) = hub_c.lookup(uid) else {
                        let _ = recv.stop(VarInt::from_u32(0));
                        return;
                    };
                    let (frame_tx, frame_rx) = mpsc::channel::<StripeFrame>(32);
                    if attach_tx.send(frame_rx).await.is_err() {
                        let _ = recv.stop(VarInt::from_u32(0));
                        return;
                    }
                    let mut rx_slab = BytesMut::with_capacity(RX_SLAB_CAP);
                    while let Ok(Some(frame)) = read_stripe_frame(&mut recv, &mut rx_slab).await {
                        if frame_tx.send(frame).await.is_err() {
                            let _ = recv.stop(VarInt::from_u32(0));
                            break;
                        }
                    }
                });
            }
            Err(_) => break,
        }
    }
}

/// Client-side bidirectional relay for an N-way multipath-striped stream.
/// Upstream (TCP -> QUIC) goes raw over primary `q_send`;
/// Downstream reads primary `q_recv` and all dynamically attached secondary uni-streams
/// independently with deadlock-free per-lane backpressure: whenever the reorder buffer
/// exceeds `REORDER_PAUSE_BYTES` (12 MiB), only fast-running lanes ahead of `next_seq`
/// are paused while the lane(s) closest to `next_seq` ALWAYS stay unpaused.
pub async fn relay_bidi_mp_client(
    tcp: tokio::net::TcpStream,
    mut q_send: SendStream,
    mut q_recv: RecvStream,
    stream_bytes: Option<Arc<AtomicUsize>>,
    uplink: Option<Arc<crate::uplink::UplinkLimiter>>,
    hub: Arc<StripeHub>,
    uid: u64,
    mut new_sec_rx: SecondaryStreamRx,
) {
    let (mut tcp_r, mut tcp_w) = tcp.into_split();
    let tx_bytes = stream_bytes.clone();
    let rx_bytes = stream_bytes;

    let t2q = async move {
        let _ = q_send.set_priority(PRIO_INTERACTIVE);
        let mut sent_bytes: usize = 0;
        let mut demoted = false;
        let mut buf = BytesMut::with_capacity(COPY_BUF_SIZE);
        loop {
            if buf.capacity() < 8192 {
                buf.reserve(COPY_BUF_SIZE);
            }
            tokio::select! {
                res = tcp_r.read_buf(&mut buf) => {
                    match res {
                        Ok(0) => {
                            let _ = q_send.finish();
                            break;
                        }
                        Ok(_) => {
                            let chunk = buf.split().freeze();
                            let len = chunk.len();
                            if let Some(lim) = &uplink {
                                if demoted {
                                    tokio::select! {
                                        _ = lim.acquire(len) => {}
                                        _ = q_send.stopped() => break,
                                    }
                                } else {
                                    lim.record_interactive(len);
                                }
                            }
                            if q_send.write_chunk(chunk).await.is_err() {
                                break;
                            }
                            if !demoted {
                                sent_bytes = sent_bytes.saturating_add(len);
                                if sent_bytes >= INTERACTIVE_BYTES_THRESHOLD {
                                    let _ = q_send.set_priority(PRIO_BULK);
                                    demoted = true;
                                }
                            }
                            if let Some(c) = &tx_bytes {
                                c.fetch_add(len, Ordering::Relaxed);
                            }
                        }
                        Err(_) => {
                            let _ = q_send.reset(VarInt::from_u32(0));
                            break;
                        }
                    }
                }
                _ = q_send.stopped() => break,
            }
        }
    };

    let (p_tx, mut p_rx) = mpsc::channel::<StripeFrame>(32);
    let primary_reader = async move {
        let mut rx_slab = BytesMut::with_capacity(RX_SLAB_CAP);
        loop {
            let res = tokio::select! {
                _ = p_tx.closed() => {
                    let _ = q_recv.stop(VarInt::from_u32(0));
                    break;
                }
                r = read_stripe_frame(&mut q_recv, &mut rx_slab) => r,
            };
            match res {
                Ok(Some(f)) => {
                    if p_tx.send(f).await.is_err() {
                        let _ = q_recv.stop(VarInt::from_u32(0));
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    eprintln!("WARN mp-stripe primary read error (uid={}): {:#}", uid, e);
                    break;
                }
            }
        }
    };

    struct SecRxLane {
        rx: mpsc::Receiver<StripeFrame>,
        last_seq: u64,
        rescuing: bool,
    }

    let hub_q2t = hub.clone();
    let q2t = async move {
        let mut reorder = ReorderBuffer::new();
        let mut budget = ReorderBudgetGuard::new(hub_q2t);
        let mut p_done = false;
        let mut new_sec_closed = false;
        let mut last_p_seq: u64 = 0;
        let mut secs: Vec<SecRxLane> = Vec::new();
        let mut rr: usize = 0;
        let mut last_advance = Instant::now();
        let mut p_rescuing = false;

        loop {
            if p_done && secs.is_empty() {
                if reorder.is_eof() {
                    let _ = tcp_w.shutdown().await;
                }
                break;
            }

            // Compute deadlock-free per-lane backpressure symmetrically across primary and
            // all secondary lanes: only pause lanes strictly ahead of `next_seq + 8` AND
            // strictly ahead of `min_live_seq`. When `next_seq` stalls for
            // `CLIENT_STALL_UNPAUSE_MS` (either secondary OR primary blackholed while the
            // surviving sibling carries rescued frames), unpause and stay in continuous
            // rescuing drain mode until backlog clears.
            let over_hi = reorder.pending_bytes() >= REORDER_PAUSE_BYTES
                || budget.global_bytes() >= GLOBAL_REORDER_PAUSE_BYTES;
            let hard_cap = MAX_REORDER_BYTES.saturating_sub(2 * 1024 * 1024);
            let global_hard_hit = budget.global_bytes() >= GLOBAL_REORDER_MAX_BYTES;
            if !over_hi || reorder.pending_bytes() >= hard_cap || global_hard_hit {
                p_rescuing = false;
                for s in &mut secs {
                    s.rescuing = false;
                }
            }
            let guard_seq = reorder.next_seq().saturating_add(8);
            let mut min_live_seq = u64::MAX;
            if !p_done {
                min_live_seq = min_live_seq.min(last_p_seq);
            }
            for s in &secs {
                min_live_seq = min_live_seq.min(s.last_seq);
            }
            let stalled_watchdog =
                last_advance.elapsed() >= Duration::from_millis(CLIENT_STALL_UNPAUSE_MS);
            let can_unpause = reorder.pending_bytes() < hard_cap && !global_hard_hit;
            let stall_unpause_p = over_hi && (p_rescuing || stalled_watchdog) && can_unpause;
            let pause_p =
                over_hi && !stall_unpause_p && last_p_seq > guard_seq && last_p_seq > min_live_seq;
            let any_sec_paused = over_hi
                && secs.iter().any(|s| {
                    let unpause_s = (s.rescuing || stalled_watchdog) && can_unpause;
                    !unpause_s && s.last_seq > guard_seq && s.last_seq > min_live_seq
                });
            let any_paused = pause_p || any_sec_paused;

            enum Event {
                Frame {
                    frame: StripeFrame,
                    lane_idx: Option<usize>,
                    is_rescue: bool,
                },
                PrimaryDone,
                StateChanged,
            }

            let poll_lanes = poll_fn(|cx| {
                // Always accept newly attached secondary uni-streams first
                if !new_sec_closed {
                    match new_sec_rx.poll_recv(cx) {
                        Poll::Ready(Some(rx)) => {
                            secs.push(SecRxLane {
                                rx,
                                last_seq: 0,
                                rescuing: false,
                            });
                            return Poll::Ready(Event::StateChanged);
                        }
                        Poll::Ready(None) => {
                            new_sec_closed = true;
                        }
                        Poll::Pending => {}
                    }
                }

                // Poll primary if active and not paused
                if !p_done && !pause_p {
                    match p_rx.poll_recv(cx) {
                        Poll::Ready(Some(f)) => {
                            let is_rescue = match &f {
                                StripeFrame::Chunk { seq, .. } => {
                                    let regressed = *seq < last_p_seq;
                                    last_p_seq = last_p_seq.max(*seq);
                                    regressed
                                }
                                StripeFrame::Eof { .. } => false,
                            };
                            return Poll::Ready(Event::Frame {
                                frame: f,
                                lane_idx: None,
                                is_rescue,
                            });
                        }
                        Poll::Ready(None) => {
                            p_done = true;
                            return Poll::Ready(Event::PrimaryDone);
                        }
                        Poll::Pending => {}
                    }
                }

                // Round-robin poll all unpaused secondary lanes
                let n = secs.len();
                if n > 0 {
                    let start = rr % n;
                    for offset in 0..n {
                        let idx = (start + offset) % n;
                        let s_seq = secs[idx].last_seq;
                        let stall_unpause_s =
                            over_hi && (secs[idx].rescuing || stalled_watchdog) && can_unpause;
                        let pause_s = over_hi
                            && !stall_unpause_s
                            && s_seq > guard_seq
                            && s_seq > min_live_seq;
                        if pause_s {
                            continue;
                        }
                        match secs[idx].rx.poll_recv(cx) {
                            Poll::Ready(Some(f)) => {
                                let is_rescue = match &f {
                                    StripeFrame::Chunk { seq, .. } => {
                                        let regressed = *seq < secs[idx].last_seq;
                                        secs[idx].last_seq = secs[idx].last_seq.max(*seq);
                                        regressed
                                    }
                                    StripeFrame::Eof { .. } => false,
                                };
                                rr = idx.wrapping_add(1);
                                return Poll::Ready(Event::Frame {
                                    frame: f,
                                    lane_idx: Some(idx),
                                    is_rescue,
                                });
                            }
                            Poll::Ready(None) => {
                                secs.swap_remove(idx);
                                return Poll::Ready(Event::StateChanged);
                            }
                            Poll::Pending => {}
                        }
                    }
                }

                Poll::Pending
            });

            let ev = if any_paused {
                let deadline = tokio::time::Instant::from_std(
                    last_advance + Duration::from_millis(CLIENT_STALL_UNPAUSE_MS),
                );
                tokio::select! {
                    e = poll_lanes => e,
                    _ = tokio::time::sleep_until(deadline) => Event::StateChanged,
                }
            } else {
                poll_lanes.await
            };

            let (frame, lane_idx, is_rescue) = match ev {
                Event::Frame {
                    frame,
                    lane_idx,
                    is_rescue,
                } => (frame, lane_idx, is_rescue),
                Event::PrimaryDone => {
                    if reorder.is_eof() {
                        let _ = tcp_w.shutdown().await;
                        break;
                    }
                    continue;
                }
                Event::StateChanged => continue,
            };

            let (ready, eof) = match reorder.push(frame) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("WARN mp-stripe reorder error (uid={}): {:#}", uid, e);
                    break;
                }
            };
            budget.sync(reorder.pending_bytes());
            if !ready.is_empty() {
                last_advance = Instant::now();
            }
            let still_over_hi = reorder.pending_bytes() >= REORDER_PAUSE_BYTES
                || budget.global_bytes() >= GLOBAL_REORDER_PAUSE_BYTES;
            match lane_idx {
                None => {
                    if is_rescue || (stall_unpause_p && !ready.is_empty()) {
                        p_rescuing = true;
                    } else if !is_rescue && ready.is_empty() && still_over_hi {
                        p_rescuing = false;
                    }
                }
                Some(idx) if idx < secs.len() => {
                    let unpause_s = over_hi && (secs[idx].rescuing || stalled_watchdog) && can_unpause;
                    if is_rescue || (unpause_s && !ready.is_empty()) {
                        secs[idx].rescuing = true;
                    } else if !is_rescue && ready.is_empty() && still_over_hi {
                        secs[idx].rescuing = false;
                    }
                }
                _ => {}
            }
            if !ready.is_empty() {
                match write_bytes_vectored(&mut tcp_w, &ready).await {
                    Ok(written) => {
                        if let Some(c) = &rx_bytes {
                            c.fetch_add(written, Ordering::Relaxed);
                        }
                    }
                    Err(_) => break,
                }
            }
            if eof {
                let _ = tcp_w.shutdown().await;
                break;
            }
        }
    };

    tokio::join!(t2q, primary_reader, q2t);
    hub.unregister(uid);
}

// ============================================================================
// Server-side Group Registry & N-Way Bandwidth-Probing Min-ETA Scheduler
// ============================================================================

#[derive(Debug, Clone, Copy)]
pub struct ServerPathSnapshot {
    pub rtt_ms: f64,
    pub min_rtt_ms: f64,
    pub rate_bps: f64,
    pub loss_rate: f64,
    /// Exact unsent bytes ahead of wire transmission: `mpsc_queued + quinn_unsent_stream_bytes`.
    pub unsent_bytes: usize,
    pub cwnd_bytes: u64,
    pub bytes_in_flight: u64,
    /// Milliseconds elapsed without any newly acknowledged downlink bytes while `bytes_in_flight > 0`.
    pub stall_ms: f64,
    /// Cumulative RACK spurious loss events observed on this path.
    pub spurious_events: u64,
}

impl ServerPathSnapshot {
    /// Effective goodput capacity (bps) derived from live BBR/measured delivery rate and loss.
    pub fn effective_bps(&self) -> f64 {
        let loss_factor = (1.0 - 2.0 * self.loss_rate).clamp(0.15, 1.0);
        (self.rate_bps * loss_factor).max(2_000_000.0)
    }

    /// Target per-lane unsent buffer ceiling (`~45ms` of wire rate, with BBR Startup cwnd slack).
    /// Prevents dumping megabytes into a single QUIC SendStream ahead of the wire.
    pub fn unsent_cap_bytes(&self) -> usize {
        let eff_bps = self.effective_bps();
        let rate_cap = ((eff_bps / 8.0) * (UNSENT_TARGET_MS / 1000.0)) as usize;
        let cwnd_slack = self
            .cwnd_bytes
            .saturating_sub(self.bytes_in_flight)
            .min(1024 * 1024) as usize;
        rate_cap
            .max(MIN_UNSENT_CAP_BYTES)
            .max(cwnd_slack)
            .min(MAX_UNSENT_CAP_BYTES)
    }

    /// Whether this lane can accept another chunk without bloating its QUIC unsent send buffer.
    pub fn has_unsent_headroom(&self) -> bool {
        self.unsent_bytes < self.unsent_cap_bytes()
    }

    /// Expected head-of-line retransmission penalty (ms) for a chunk of `chunk_len` bytes
    /// given this lane's measured packet loss rate:
    ///   P(at least 1 packet lost in chunk) = 1 - (1 - loss)^pkts
    ///   expected_retx_ms = P * rtt_ms
    pub fn expected_retx_ms(&self, chunk_len: usize) -> f64 {
        if self.loss_rate <= 0.0005 {
            return 0.0;
        }
        let pkts = ((chunk_len as f64) / 1300.0).ceil().max(1.0);
        let p_retx = 1.0 - (1.0 - self.loss_rate.clamp(0.0, 0.99)).powf(pkts);
        p_retx * self.rtt_ms.max(1.0)
    }

    /// Predicted one-way arrival time (ms) at the client for sending `chunk_len` bytes down
    /// this lane, combining OWD (~rtt/2), exact unsent-queue wire drain time, and
    /// probabilistic packet-loss retransmission latency.
    pub fn eta_ms(&self, chunk_len: usize) -> f64 {
        let eff_bps = self.effective_bps();
        let tx_ms = ((self.unsent_bytes + chunk_len) as f64 * 8.0 / eff_bps) * 1000.0;
        (self.rtt_ms.max(1.0) * 0.5) + tx_ms + self.expected_retx_ms(chunk_len)
    }
}

/// Pick the best lane index across N candidate lanes `(snapshot, has_channel_cap)`.
/// Only considers lanes with BOTH open mpsc channel capacity AND unsent-buffer headroom
/// (`unsent_bytes < unsent_cap_bytes`), choosing the minimum predicted arrival ETA.
/// Returns `None` when ALL active lanes are at their JIT unsent cap, signaling the server
/// dispatcher to pause briefly instead of stuffing megabytes into QUIC send buffers.
pub fn pick_best_stripe_lane(
    lanes: &[(ServerPathSnapshot, bool)],
    chunk_len: usize,
) -> Option<usize> {
    debug_assert!(!lanes.is_empty());
    let mut best_idx: Option<usize> = None;
    let mut best_eta = f64::INFINITY;
    for (idx, (snap, has_chan_cap)) in lanes.iter().enumerate() {
        if !*has_chan_cap || !snap.has_unsent_headroom() {
            continue;
        }
        let eta = snap.eta_ms(chunk_len);
        if eta < best_eta {
            best_eta = eta;
            best_idx = Some(idx);
        }
    }
    best_idx
}

/// 2-lane helper kept for unit tests (`Some(true)` = primary, `Some(false)` = secondary, `None` = wait).
#[cfg(test)]
pub fn pick_stripe_path(
    primary: ServerPathSnapshot,
    secondary: ServerPathSnapshot,
    primary_has_cap: bool,
    secondary_has_cap: bool,
    chunk_len: usize,
) -> Option<bool> {
    pick_best_stripe_lane(
        &[(primary, primary_has_cap), (secondary, secondary_has_cap)],
        chunk_len,
    )
    .map(|idx| idx == 0)
}

struct ServerPathInner {
    last_sample: Instant,
    prev_tx_bytes: u64,
    prev_sent_pkts: u64,
    prev_lost_pkts: u64,
    prev_acked_bytes: u64,
    last_ack_progress: Instant,
    prev_spurious_events: u64,
    last_spurious_at: Option<Instant>,
    ewma_tx_bps: f64,
    ewma_loss: f64,
    last_rtt_ms: f64,
    high_loss_strikes: u32,
    cooldown_until: Option<Instant>,
    last_high_loss_at: Option<Instant>,
    clean_pkts_since_strike: u64,
}

fn high_loss_cooldown_secs(strikes: u32) -> u64 {
    match strikes {
        0 => 0,
        1 => HIGH_LOSS_COOLDOWN_BASE_SECS,
        2 => 30,
        3 => 60,
        _ => HIGH_LOSS_COOLDOWN_MAX_SECS,
    }
}

fn should_evict_secondary_for_loss(primary_loss: f64, secondary_loss: f64) -> bool {
    secondary_loss > MAX_KEEP_LOSS_RATE
        && (secondary_loss >= primary_loss + 0.03 || secondary_loss > 0.15)
}

fn decay_idle_loss(loss: f64, dt_secs: f64) -> f64 {
    if dt_secs < 2.0 || loss <= 0.0 {
        return loss.max(0.0);
    }
    // Slow exponential idle decay (~60s half-life) when no data packets are flowing:
    // prevents a lossy lane that was just avoided for 10-15s from looking 0%-loss healthy
    // without proving itself with real clean packets, while still allowing multi-minute
    // recovery re-probing when the underlying route stabilizes.
    let decayed = loss * 0.5_f64.powf((dt_secs / 60.0).min(12.0));
    if decayed < 0.0005 {
        0.0
    } else {
        decayed
    }
}

pub struct ServerPathStats {
    inner: StdMutex<ServerPathInner>,
}

impl ServerPathStats {
    pub fn new(conn: &Connection) -> Self {
        let s = conn.stats();
        let rtt_ms = (s.path.rtt.as_secs_f64() * 1000.0).clamp(1.0, 2000.0);
        let now = Instant::now();
        Self {
            inner: StdMutex::new(ServerPathInner {
                last_sample: now,
                prev_tx_bytes: s.udp_tx.bytes,
                prev_sent_pkts: s.path.sent_packets,
                prev_lost_pkts: s.path.lost_packets,
                prev_acked_bytes: s.path.acked_bytes,
                last_ack_progress: now,
                prev_spurious_events: s.path.spurious_loss_events,
                last_spurious_at: None,
                ewma_tx_bps: 40_000_000.0,
                ewma_loss: 0.0,
                last_rtt_ms: rtt_ms,
                high_loss_strikes: 0,
                cooldown_until: None,
                last_high_loss_at: None,
                clean_pkts_since_strike: 0,
            }),
        }
    }

    /// Record a `high_loss` striping eviction on this lane and return its adaptive cooldown (secs).
    /// Concurrent evictions from multiple flows during the same loss burst share one strike.
    pub fn record_high_loss_eviction(&self) -> u64 {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        if let Some(until) = g.cooldown_until {
            if until > now {
                return until.duration_since(now).as_secs().max(1);
            }
        }
        g.high_loss_strikes = g.high_loss_strikes.saturating_add(1).min(8);
        let cd = high_loss_cooldown_secs(g.high_loss_strikes);
        g.cooldown_until = Some(now + Duration::from_secs(cd));
        g.last_high_loss_at = Some(now);
        g.clean_pkts_since_strike = 0;
        cd
    }

    pub fn in_high_loss_cooldown(&self) -> bool {
        let g = self.inner.lock().unwrap();
        g.cooldown_until.map_or(false, |until| Instant::now() < until)
    }

    /// Snapshot server-side downlink loss & rate for piggybacking on `CTRL_PONG_STATS`.
    pub fn report_for_peer(&self, conn: &Connection) -> (f64, f64) {
        let snap = self.snapshot(conn);
        (snap.loss_rate, snap.rate_bps / 1_000_000.0)
    }

    pub fn snapshot(&self, conn: &Connection) -> ServerPathSnapshot {
        self.snapshot_with_local_queued(conn, 0)
    }

    /// Snapshot live path metrics combined with ONLY the calling stream's own local
    /// `mpsc` channel backlog (`local_queued_bytes`). Keeping channel backlog per-stream
    /// prevents any slow/paused stream blocked on per-stream `MAX_STREAM_DATA` flow control
    /// from poisoning `unsent_bytes` and throttling/deadlocking unrelated streams.
    pub fn snapshot_with_local_queued(
        &self,
        conn: &Connection,
        local_queued_bytes: usize,
    ) -> ServerPathSnapshot {
        let s = conn.stats();
        let unsent_bytes = local_queued_bytes.saturating_add(s.path.unsent_stream_bytes as usize);
        let cwnd_bytes = s.path.cwnd.max(32 * 1024);
        let bytes_in_flight = s.path.bytes_in_flight;
        let bbr_bps = (s.path.bbr_bw_bytes_per_sec as f64) * 8.0;

        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        let dt = now.duration_since(g.last_sample).as_secs_f64();

        // Live silent-blackhole tracking: advance `last_ack_progress` ONLY when newly
        // acknowledged downlink bytes advance (`s.path.acked_bytes`) or when nothing is
        // in flight. Immune to uplink client heartbeats (CTRL_PING) on one-way blackholes.
        if s.path.acked_bytes > g.prev_acked_bytes || bytes_in_flight == 0 {
            g.prev_acked_bytes = s.path.acked_bytes;
            g.last_ack_progress = now;
        }
        let stall_ms = if bytes_in_flight > 0 {
            now.duration_since(g.last_ack_progress).as_secs_f64() * 1000.0
        } else {
            0.0
        };

        if dt >= STATS_REFRESH_SECS {
            let d_tx = s.udp_tx.bytes.saturating_sub(g.prev_tx_bytes);
            let d_sent = s.path.sent_packets.saturating_sub(g.prev_sent_pkts);
            let d_lost = s.path.lost_packets.saturating_sub(g.prev_lost_pkts);
            let d_spurious = s
                .path
                .spurious_loss_events
                .saturating_sub(g.prev_spurious_events);
            g.prev_tx_bytes = s.udp_tx.bytes;
            g.last_sample = now;

            if d_spurious > 0 {
                g.prev_spurious_events = s.path.spurious_loss_events;
                g.last_spurious_at = Some(now);
                // Spurious reordering losses just arrived late: strongly dampen recent
                // pre-RACK loss inflation so clean reordered lanes are not falsely evicted.
                g.ewma_loss *= 0.25;
                if g.ewma_loss < 0.0005 {
                    g.ewma_loss = 0.0;
                }
            }

            let rtt_ms = (s.path.rtt.as_secs_f64() * 1000.0).clamp(1.0, 2000.0);
            if dt >= 2.0 {
                // Stale idle path: adopt quinn's live smoothed RTT immediately so a
                // prior upload RTT spike does not linger and block striping admission.
                g.last_rtt_ms = rtt_ms;
            } else {
                g.last_rtt_ms = 0.7 * g.last_rtt_ms + 0.3 * rtt_ms;
            }

            let recent_spurious = g.last_spurious_at.map_or(false, |t| {
                now.duration_since(t) <= Duration::from_secs_f64((g.last_rtt_ms * 3.0 / 1000.0).clamp(0.8, 2.0))
            });

            // Accumulate sent/lost packets until at least MIN_LOSS_SAMPLE_PKTS (40) packets
            // have been sent so single-packet handshake/jitter blips never spike ewma_loss.
            let inst_loss = if d_sent >= MIN_LOSS_SAMPLE_PKTS {
                g.prev_sent_pkts = s.path.sent_packets;
                g.prev_lost_pkts = s.path.lost_packets;
                if d_spurious > 0 {
                    g.ewma_loss
                } else {
                    let l = (d_lost as f64 / d_sent as f64).clamp(0.0, 1.0);
                    if l > g.ewma_loss {
                        // Under active RACK spurious-reordering calibration, use a gentle
                        // attack (0.85/0.15); on clean non-reordered links use 0.65/0.35.
                        if recent_spurious {
                            g.ewma_loss = 0.85 * g.ewma_loss + 0.15 * l;
                        } else {
                            g.ewma_loss = 0.65 * g.ewma_loss + 0.35 * l;
                        }
                    } else {
                        g.ewma_loss = 0.70 * g.ewma_loss + 0.30 * l;
                    }
                    if g.high_loss_strikes > 0 {
                        if g.ewma_loss <= MAX_OPEN_LOSS_RATE && l <= MAX_OPEN_LOSS_RATE {
                            g.clean_pkts_since_strike =
                                g.clean_pkts_since_strike.saturating_add(d_sent);
                            if g.clean_pkts_since_strike >= HIGH_LOSS_CLEAN_RESET_PKTS {
                                g.high_loss_strikes = 0;
                                g.clean_pkts_since_strike = 0;
                                g.cooldown_until = None;
                            }
                        } else if l > MAX_KEEP_LOSS_RATE {
                            g.clean_pkts_since_strike = 0;
                        }
                    }
                    l
                }
            } else {
                if dt >= 2.0 && d_lost == 0 {
                    g.ewma_loss = decay_idle_loss(g.ewma_loss, dt);
                    if g.high_loss_strikes > 0
                        && g.last_high_loss_at.map_or(false, |t| {
                            now.duration_since(t)
                                >= Duration::from_secs(HIGH_LOSS_STRIKE_RESET_SECS)
                        })
                    {
                        g.high_loss_strikes = 0;
                        g.clean_pkts_since_strike = 0;
                        g.cooldown_until = None;
                    }
                }
                g.ewma_loss
            };

            let inst_bps = (d_tx as f64 * 8.0) / dt;
            let inst_goodput = inst_bps * (1.0 - inst_loss);
            let was_active = s.path.unsent_stream_bytes > 0 || bytes_in_flight > 0;
            if inst_bps >= 2_000_000.0 || (was_active && d_sent >= 10) {
                g.ewma_tx_bps = 0.65 * g.ewma_tx_bps + 0.35 * inst_goodput.max(2_000_000.0);
            } else if dt >= 5.0 {
                // Gently relax stale idle bandwidth estimate toward a neutral 40 Mbps anchor.
                g.ewma_tx_bps = 0.85 * g.ewma_tx_bps + 0.15 * 40_000_000.0;
            }
        }

        let cwnd_bps = (cwnd_bytes as f64 * 8.0) / (g.last_rtt_ms / 1000.0);
        let rate_bps = if bbr_bps >= 2_000_000.0 {
            bbr_bps
                .max(g.ewma_tx_bps * 0.85)
                .clamp(2_000_000.0, 1_000_000_000.0)
        } else {
            g.ewma_tx_bps
                .max(cwnd_bps * 0.70)
                .clamp(2_000_000.0, 1_000_000_000.0)
        };
        let min_rtt_raw = s.path.min_rtt.as_secs_f64() * 1000.0;
        let min_rtt_ms = if min_rtt_raw >= 1.0 && min_rtt_raw <= 2000.0 {
            min_rtt_raw.min(g.last_rtt_ms)
        } else {
            g.last_rtt_ms
        };
        ServerPathSnapshot {
            rtt_ms: g.last_rtt_ms,
            min_rtt_ms,
            rate_bps,
            loss_rate: g.ewma_loss,
            unsent_bytes,
            cwnd_bytes,
            bytes_in_flight,
            stall_ms,
            spurious_events: s.path.spurious_loss_events,
        }
    }
}

/// Per-stream-lane counter of frames buffered in a single stream's local `mpsc` channel
/// awaiting `write_stripe_frame`. Strictly isolated per stream (never shared across
/// sibling streams on `ServerPathStats`) so a paused/slow stream blocked on per-stream
/// `MAX_STREAM_DATA` can never poison connection-wide `unsent_bytes` for other streams.
#[derive(Default)]
struct StreamLaneQueue {
    bytes: AtomicUsize,
}

impl StreamLaneQueue {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[inline]
    fn add(&self, n: usize) {
        self.bytes.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    fn sub(&self, n: usize) {
        self.bytes.fetch_sub(n, Ordering::Relaxed);
    }

    #[inline]
    fn load(&self) -> usize {
        self.bytes.load(Ordering::Relaxed)
    }
}

/// RAII wrapper around a `StripeFrame` queued on a single stream's lane writer channel.
/// Guarantees `StreamLaneQueue` is decremented on write completion, channel send failure,
/// early writer exit (e.g. client TCP RST / STOP_SENDING), or task abort.
struct QueuedFrame {
    frame: StripeFrame,
    bytes: usize,
    queue: Arc<StreamLaneQueue>,
}

impl QueuedFrame {
    fn new(frame: StripeFrame, queue: Arc<StreamLaneQueue>) -> Self {
        let bytes = match &frame {
            StripeFrame::Chunk { data, .. } => data.len(),
            StripeFrame::Eof { .. } => 0,
        };
        if bytes > 0 {
            queue.add(bytes);
        }
        Self {
            frame,
            bytes,
            queue,
        }
    }

    fn into_frame(mut self) -> StripeFrame {
        if self.bytes > 0 {
            self.queue.sub(self.bytes);
            self.bytes = 0;
        }
        std::mem::replace(&mut self.frame, StripeFrame::Eof { seq: 0 })
    }
}

impl Drop for QueuedFrame {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.queue.sub(self.bytes);
            self.bytes = 0;
        }
    }
}

/// Bounded zero-copy ring of recently dispatched frames on a secondary lane.
/// Enables instant duplicate rescue onto the primary if the secondary is
/// evicted due to sudden `high_loss`, `stall_blackhole`, or connection closure.
struct RecentSentRing {
    frames: VecDeque<(Instant, StripeFrame, usize)>,
    total_bytes: usize,
}

impl RecentSentRing {
    fn new() -> Self {
        Self {
            frames: VecDeque::new(),
            total_bytes: 0,
        }
    }

    fn push(&mut self, frame: StripeFrame, len: usize, now: Instant, max_bytes: usize, max_age: Duration) {
        self.prune(now, max_age);
        self.frames.push_back((now, frame, len));
        self.total_bytes += len;
        let cap = max_bytes.clamp(RESCUE_MIN_BYTES, RESCUE_MAX_BYTES);
        while self.total_bytes > cap && self.frames.len() > 1 {
            if let Some((_, _, sz)) = self.frames.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(sz);
            }
        }
    }

    fn prune(&mut self, now: Instant, max_age: Duration) {
        while let Some(&(ts, _, sz)) = self.frames.front() {
            if now.saturating_duration_since(ts) > max_age {
                self.frames.pop_front();
                self.total_bytes = self.total_bytes.saturating_sub(sz);
            } else {
                break;
            }
        }
    }

    fn drain_frames(&mut self, now: Instant, max_age: Duration) -> Vec<(StripeFrame, usize)> {
        self.prune(now, max_age);
        self.total_bytes = 0;
        self.frames.drain(..).map(|(_, f, sz)| (f, sz)).collect()
    }
}

#[derive(Clone)]
pub struct GroupPeer {
    pub stable_id: usize,
    pub conn: Connection,
    pub stats: Arc<ServerPathStats>,
}

pub struct BulkActivityHandle {
    last_active_ms: Arc<AtomicU64>,
    win_start: Instant,
    win_bytes: usize,
}

impl BulkActivityHandle {
    fn new(last_active_ms: Arc<AtomicU64>) -> Self {
        Self {
            last_active_ms,
            win_start: Instant::now(),
            win_bytes: 0,
        }
    }

    /// Record newly delivered downlink bytes. Only refreshes the activity timestamp when
    /// sustained throughput crosses `BULK_WINDOW_MIN_BYTES` (64 KiB) within `BULK_WINDOW_MS`
    /// (500ms, ~1 Mbps), so idle keep-alive pings never masquerade as active bulk downloads.
    pub fn record_bytes(&mut self, len: usize) {
        let now = Instant::now();
        if now.duration_since(self.win_start) >= Duration::from_millis(BULK_WINDOW_MS) {
            self.win_start = now;
            self.win_bytes = 0;
        }
        self.win_bytes += len;
        if self.win_bytes >= BULK_WINDOW_MIN_BYTES {
            self.last_active_ms.store(mono_ms(), Ordering::Relaxed);
            self.win_start = now;
            self.win_bytes = 0;
        }
    }

    #[cfg(test)]
    fn set_last_active_ms(&self, ms: u64) {
        self.last_active_ms.store(ms, Ordering::Relaxed);
    }
}

pub struct GroupRegistry {
    groups: StdMutex<HashMap<[u8; GROUP_ID_LEN], Vec<GroupPeer>>>,
    bulk_streams: StdMutex<HashMap<[u8; GROUP_ID_LEN], Vec<Weak<AtomicU64>>>>,
}

impl GroupRegistry {
    pub fn new() -> Self {
        Self {
            groups: StdMutex::new(HashMap::new()),
            bulk_streams: StdMutex::new(HashMap::new()),
        }
    }

    /// Register a stream as a bulk transfer (>256 KiB) within its group.
    /// Counts as active only while delivering sustained downlink bytes (within `BULK_IDLE_MS`),
    /// and automatically unregisters when dropped (EOF or error).
    pub fn enter_bulk(&self, group_id: [u8; GROUP_ID_LEN]) -> BulkActivityHandle {
        let ts = Arc::new(AtomicU64::new(mono_ms()));
        {
            let mut map = self.bulk_streams.lock().unwrap();
            let list = map.entry(group_id).or_default();
            list.retain(|w| w.strong_count() > 0);
            list.push(Arc::downgrade(&ts));
        }
        BulkActivityHandle::new(ts)
    }

    /// Number of currently active bulk streams (>256 KiB and delivering bytes recently) in this group.
    pub fn active_bulk_count(&self, group_id: [u8; GROUP_ID_LEN]) -> usize {
        self.active_bulk_count_at(group_id, mono_ms())
    }

    fn active_bulk_count_at(&self, group_id: [u8; GROUP_ID_LEN], now_ms: u64) -> usize {
        let mut map = self.bulk_streams.lock().unwrap();
        let Some(list) = map.get_mut(&group_id) else {
            return 0;
        };
        list.retain(|w| w.strong_count() > 0);
        list.iter()
            .filter(|w| {
                w.upgrade().map_or(false, |a| {
                    now_ms.saturating_sub(a.load(Ordering::Relaxed)) <= BULK_IDLE_MS
                })
            })
            .count()
    }

    pub fn register_with_stats(
        &self,
        group_id: [u8; GROUP_ID_LEN],
        conn: Connection,
        stats: Arc<ServerPathStats>,
    ) -> Arc<ServerPathStats> {
        let stable_id = conn.stable_id();
        let peer = GroupPeer {
            stable_id,
            conn,
            stats: stats.clone(),
        };
        let mut map = self.groups.lock().unwrap();
        let list = map.entry(group_id).or_default();
        list.retain(|p| p.stable_id != stable_id && p.conn.close_reason().is_none());
        list.push(peer);
        stats
    }

    pub fn unregister(&self, group_id: [u8; GROUP_ID_LEN], stable_id: usize) {
        let mut map = self.groups.lock().unwrap();
        if let Some(list) = map.get_mut(&group_id) {
            list.retain(|p| p.stable_id != stable_id && p.conn.close_reason().is_none());
            if list.is_empty() {
                map.remove(&group_id);
                drop(map);
                let mut bs = self.bulk_streams.lock().unwrap();
                if let Some(streams) = bs.get_mut(&group_id) {
                    streams.retain(|w| w.strong_count() > 0);
                    if streams.is_empty() {
                        bs.remove(&group_id);
                    }
                }
            }
        }
    }

    pub fn group_lane_count(&self, group_id: [u8; GROUP_ID_LEN]) -> usize {
        let mut map = self.groups.lock().unwrap();
        let Some(list) = map.get_mut(&group_id) else {
            return 0;
        };
        list.retain(|p| p.conn.close_reason().is_none());
        list.len()
    }

    /// Return all alive sibling tunnels in the same group (excluding `my_stable_id`).
    pub fn pick_siblings(
        &self,
        group_id: [u8; GROUP_ID_LEN],
        my_stable_id: usize,
    ) -> Vec<GroupPeer> {
        let mut map = self.groups.lock().unwrap();
        let Some(list) = map.get_mut(&group_id) else {
            return Vec::new();
        };
        list.retain(|p| p.conn.close_reason().is_none());
        list.iter()
            .filter(|p| p.stable_id != my_stable_id)
            .cloned()
            .collect()
    }
}

struct SecHandle {
    peer: GroupPeer,
    queued: Arc<StreamLaneQueue>,
    tx: mpsc::Sender<QueuedFrame>,
    task: tokio::task::JoinHandle<()>,
    loss_bad_since: Option<Instant>,
    rtt_bad_since: Option<Instant>,
    recent_sent: RecentSentRing,
}

async fn open_secondary_lane(
    sib: GroupPeer,
    uid: u64,
    stream_cancelled: Arc<AtomicBool>,
) -> Option<SecHandle> {
    let mut uni = sib.conn.open_uni().await.ok()?;
    let _ = uni.set_priority(PRIO_BULK);
    let mut hdr = [0u8; 9];
    hdr[0] = UNI_STRIPE_MAGIC;
    hdr[1..9].copy_from_slice(&uid.to_be_bytes());
    if uni.write_all(&hdr).await.is_err() {
        return None;
    }
    let (s_tx, mut s_rx) = mpsc::channel::<QueuedFrame>(PATH_CHANNEL_CAP);
    let task = tokio::spawn(async move {
        let mut hdr_slab = BytesMut::with_capacity(HDR_SLAB_CAP);
        while let Some(qf) = s_rx.recv().await {
            if stream_cancelled.load(Ordering::Relaxed) {
                let _ = uni.reset(VarInt::from_u32(0));
                return;
            }
            let res = write_stripe_frame(&mut uni, &qf.frame, &mut hdr_slab).await;
            drop(qf);
            if res.is_err() {
                return;
            }
        }
        if stream_cancelled.load(Ordering::Relaxed) {
            let _ = uni.reset(VarInt::from_u32(0));
        } else {
            let _ = uni.finish();
        }
    });
    Some(SecHandle {
        peer: sib,
        queued: StreamLaneQueue::new(),
        tx: s_tx,
        task,
        loss_bad_since: None,
        rtt_bad_since: None,
        recent_sent: RecentSentRing::new(),
    })
}

async fn try_open_emergency_secondary(
    gid: [u8; GROUP_ID_LEN],
    primary_stable_id: usize,
    uid: u64,
    registry: &GroupRegistry,
    secs: &[SecHandle],
    stream_cancelled: &Arc<AtomicBool>,
) -> Option<SecHandle> {
    let mut cands: Vec<(GroupPeer, ServerPathSnapshot)> = registry
        .pick_siblings(gid, primary_stable_id)
        .into_iter()
        .filter(|sib| !secs.iter().any(|s| s.peer.stable_id == sib.stable_id))
        .filter_map(|sib| {
            let ss = sib.stats.snapshot(&sib.conn);
            if sib.conn.close_reason().is_some()
                || ss.stall_ms >= sec_stall_blackhole_ms(ss.rtt_ms)
            {
                return None;
            }
            Some((sib, ss))
        })
        .collect();
    cands.sort_by(|(_, a), (_, b)| {
        let a_bad = a.loss_rate > MAX_KEEP_LOSS_RATE;
        let b_bad = b.loss_rate > MAX_KEEP_LOSS_RATE;
        a_bad
            .cmp(&b_bad)
            .then_with(|| a.eta_ms(COPY_BUF_SIZE).total_cmp(&b.eta_ms(COPY_BUF_SIZE)))
    });
    for (sib, _) in cands {
        if let Some(h) = open_secondary_lane(sib, uid, stream_cancelled.clone()).await {
            return Some(h);
        }
    }
    None
}

fn pick_best_live_secondary(secs: &[SecHandle]) -> Option<usize> {
    let mut best: Option<(usize, f64)> = None;
    for (idx, s) in secs.iter().enumerate() {
        if s.peer.conn.close_reason().is_some() || s.tx.is_closed() {
            continue;
        }
        let ss = s
            .peer
            .stats
            .snapshot_with_local_queued(&s.peer.conn, s.queued.load());
        if ss.stall_ms >= sec_stall_blackhole_ms(ss.rtt_ms) {
            continue;
        }
        let eta = ss.eta_ms(COPY_BUF_SIZE);
        if best.map_or(true, |(_, b_eta)| eta < b_eta) {
            best = Some((idx, eta));
        }
    }
    best.map(|(idx, _)| idx)
}

async fn drain_primary_rescue_to_sec(
    p_recent_sent: &mut RecentSentRing,
    sec: &mut SecHandle,
) -> usize {
    let mut rescued = 0usize;
    let ss = sec
        .peer
        .stats
        .snapshot_with_local_queued(&sec.peer.conn, sec.queued.load());
    let target_bytes = (ss.bytes_in_flight as usize)
        .saturating_add(ss.unsent_bytes)
        .saturating_add(1024 * 1024);
    let now = Instant::now();
    for (rf, rsz) in p_recent_sent.drain_frames(now, Duration::from_secs(RESCUE_MAX_AGE_SECS)) {
        let copy = rf.clone();
        if sec.tx.send(QueuedFrame::new(rf, sec.queued.clone())).await.is_err() {
            break;
        }
        sec.recent_sent.push(
            copy,
            rsz,
            now,
            target_bytes,
            Duration::from_secs(RESCUE_MAX_AGE_SECS),
        );
        rescued += 1;
    }
    rescued
}

/// Server-side bidirectional relay with adaptive N-way bandwidth-probing Min-ETA downlink striping.
pub async fn relay_bidi_mp_server(
    tcp: tokio::net::TcpStream,
    primary_conn: Connection,
    primary_stats: Option<Arc<ServerPathStats>>,
    group_id: Option<[u8; GROUP_ID_LEN]>,
    registry: Arc<GroupRegistry>,
    uid: u64,
    q_send: SendStream,
    mut q_recv: RecvStream,
) {
    let (mut tcp_r, mut tcp_w) = tcp.into_split();

    // Upstream: QUIC -> target TCP (raw zero-overhead)
    let q2t = async move {
        let mut chunks: [Bytes; 16] = std::array::from_fn(|_| Bytes::new());
        loop {
            match q_recv.read_chunks(&mut chunks).await {
                Ok(None) => {
                    let _ = tcp_w.shutdown().await;
                    break;
                }
                Ok(Some(n)) => {
                    let res = write_bytes_vectored(&mut tcp_w, &chunks[..n]).await;
                    for c in &mut chunks[..n] {
                        *c = Bytes::new();
                    }
                    if res.is_err() {
                        let _ = q_recv.stop(VarInt::from_u32(0));
                        return;
                    }
                }
                Err(_) => {
                    let _ = tcp_w.shutdown().await;
                    break;
                }
            }
        }
    };

    // Downlink: target TCP -> primary + up to N-1 healthy sibling uni-streams once >256 KiB
    let t2q = async move {
        let p_stats = primary_stats.unwrap_or_else(|| Arc::new(ServerPathStats::new(&primary_conn)));
        let p_queued = StreamLaneQueue::new();
        let stream_cancelled = Arc::new(AtomicBool::new(false));
        let (p_tx, mut p_rx) = mpsc::channel::<QueuedFrame>(PATH_CHANNEL_CAP);
        let cancelled_p = stream_cancelled.clone();
        let primary_writer = tokio::spawn(async move {
            let mut q_send = q_send;
            let _ = q_send.set_priority(PRIO_INTERACTIVE);
            let mut sent_bytes: usize = 0;
            let mut demoted = false;
            let mut hdr_slab = BytesMut::with_capacity(HDR_SLAB_CAP);
            while let Some(qf) = p_rx.recv().await {
                let sz = qf.bytes;
                let res = write_stripe_frame(&mut q_send, &qf.frame, &mut hdr_slab).await;
                drop(qf);
                if sz > 0 && !demoted {
                    sent_bytes = sent_bytes.saturating_add(sz);
                    if sent_bytes >= INTERACTIVE_BYTES_THRESHOLD {
                        let _ = q_send.set_priority(PRIO_BULK);
                        demoted = true;
                    }
                }
                if let Err(e) = res {
                    // Explicit client stream reset/STOP_SENDING aborts the whole stream;
                    // transport ConnectionLost leaves `cancelled_p=false` so healthy
                    // secondary lanes can symmetrically rescue primary's in-flight frames.
                    let conn_lost = e
                        .downcast_ref::<quinn::WriteError>()
                        .is_some_and(|we| matches!(we, quinn::WriteError::ConnectionLost(_)));
                    if !conn_lost {
                        cancelled_p.store(true, Ordering::Relaxed);
                    }
                    return;
                }
            }
            let _ = q_send.finish();
        });

        let mut secs: Vec<SecHandle> = Vec::new();
        let mut p_recent_sent = RecentSentRing::new();
        let mut primary_blackholed = false;
        let mut last_sec_try: Option<Instant> = None;
        let mut bulk_handle: Option<BulkActivityHandle> = None;
        let mut stream_aborted = false;

        let mut buf = BytesMut::with_capacity(COPY_BUF_SIZE);
        let mut seq: u64 = 0;
        let mut total_bytes: usize = 0;

        loop {
            if buf.capacity() < 8192 {
                buf.reserve(COPY_BUF_SIZE);
            }
            match tcp_r.read_buf(&mut buf).await {
                Ok(0) => {
                    if stream_cancelled.load(Ordering::Relaxed) {
                        break;
                    }
                    let primary_closed = primary_conn.close_reason().is_some() || p_tx.is_closed();
                    if primary_blackholed || primary_closed {
                        if secs.is_empty() {
                            if let Some(gid) = group_id {
                                if let Some(h) = try_open_emergency_secondary(
                                    gid,
                                    primary_conn.stable_id(),
                                    uid,
                                    &registry,
                                    &secs,
                                    &stream_cancelled,
                                )
                                .await
                                {
                                    secs.push(h);
                                }
                            }
                        }
                        if let Some(s_idx) = pick_best_live_secondary(&secs) {
                            if !primary_blackholed {
                                let rescued = drain_primary_rescue_to_sec(
                                    &mut p_recent_sent,
                                    &mut secs[s_idx],
                                )
                                .await;
                                primary_blackholed = true;
                                eprintln!(
                                    "INFO mp-stripe eof-rescue primary (uid={} reason=primary_closed rescued={})",
                                    uid, rescued
                                );
                            }
                            let _ = secs[s_idx]
                                .tx
                                .send(QueuedFrame::new(
                                    StripeFrame::Eof { seq },
                                    secs[s_idx].queued.clone(),
                                ))
                                .await;
                        }
                        break;
                    }

                    // Send EOF on primary immediately (0ms added latency on healthy paths).
                    let _ = p_tx
                        .send(QueuedFrame::new(StripeFrame::Eof { seq }, p_queued.clone()))
                        .await;

                    // When striped secondaries are active, monitor BOTH secondaries and
                    // primary briefly so a silent blackhole on the tail of a transfer
                    // symmetrically rescues trapped frames onto the surviving lane.
                    if !secs.is_empty() && !stream_cancelled.load(Ordering::Relaxed) {
                        let eof_deadline = Instant::now() + Duration::from_secs(4);
                        while !secs.is_empty()
                            && Instant::now() < eof_deadline
                            && !stream_cancelled.load(Ordering::Relaxed)
                        {
                            let ps = p_stats
                                .snapshot_with_local_queued(&primary_conn, p_queued.load());
                            let p_closed =
                                primary_conn.close_reason().is_some() || p_tx.is_closed();
                            let p_stalled =
                                p_closed || ps.stall_ms >= sec_stall_blackhole_ms(ps.rtt_ms);
                            if !primary_blackholed && p_stalled {
                                if let Some(s_idx) = pick_best_live_secondary(&secs) {
                                    p_stats.record_high_loss_eviction();
                                    let rescued = drain_primary_rescue_to_sec(
                                        &mut p_recent_sent,
                                        &mut secs[s_idx],
                                    )
                                    .await;
                                    let _ = secs[s_idx]
                                        .tx
                                        .send(QueuedFrame::new(
                                            StripeFrame::Eof { seq },
                                            secs[s_idx].queued.clone(),
                                        ))
                                        .await;
                                    primary_blackholed = true;
                                    eprintln!(
                                        "INFO mp-stripe eof-rescue primary (uid={} reason={} rescued={})",
                                        uid,
                                        if p_closed { "primary_closed" } else { "stall_blackhole" },
                                        rescued
                                    );
                                    break;
                                }
                            }

                            let mut any_in_flight =
                                !primary_blackholed && (ps.bytes_in_flight > 0 || ps.unsent_bytes > 0);
                            let mut i = 0;
                            while i < secs.len() {
                                let ss = secs[i]
                                    .peer
                                    .stats
                                    .snapshot_with_local_queued(&secs[i].peer.conn, secs[i].queued.load());
                                let closed = secs[i].peer.conn.close_reason().is_some();
                                let stalled = ss.stall_ms >= sec_stall_blackhole_ms(ss.rtt_ms);
                                if (closed || stalled) && !primary_blackholed && !p_closed {
                                    let mut old = secs.swap_remove(i);
                                    if stalled {
                                        old.peer.stats.record_high_loss_eviction();
                                    }
                                    let mut rescued = 0usize;
                                    for (rf, _rsz) in old.recent_sent.drain_frames(
                                        Instant::now(),
                                        Duration::from_secs(RESCUE_MAX_AGE_SECS),
                                    ) {
                                        if p_tx
                                            .send(QueuedFrame::new(rf, p_queued.clone()))
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                        rescued += 1;
                                    }
                                    eprintln!(
                                        "INFO mp-stripe eof-rescue secondary (uid={} reason={} rescued={})",
                                        uid,
                                        if closed { "sibling_closed" } else { "stall_blackhole" },
                                        rescued
                                    );
                                    drop(old.tx);
                                    tokio::spawn(async move {
                                        let _ = old.task.await;
                                    });
                                } else {
                                    if ss.bytes_in_flight > 0 || ss.unsent_bytes > 0 {
                                        any_in_flight = true;
                                    }
                                    i += 1;
                                }
                            }
                            if !any_in_flight {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                    break;
                }
                Ok(_) => {
                    let chunk = buf.split().freeze();
                    let len = chunk.len();
                    total_bytes += len;

                    if let Some(ref mut bh) = bulk_handle {
                        bh.record_bytes(len);
                    } else if total_bytes >= STRIPE_ACTIVATE_BYTES {
                        if let Some(gid) = group_id {
                            bulk_handle = Some(registry.enter_bulk(gid));
                        }
                    }

                    // Dynamic multi-thread yield threshold scales with pool size:
                    // - 2-lane pool: yields at >=2 concurrent bulk streams (same as before)
                    // - 4-5 lane pool: yields at >=4 concurrent bulk streams so 1-2 background
                    //   LAN streams never kill a single-thread download's multi-lane boost,
                    //   while 4+ thread Speedtest yields to zero-overhead per-stream scheduling.
                    let group_lanes = group_id.map_or(1, |gid| registry.group_lane_count(gid).max(1));
                    let yield_at = group_lanes.clamp(2, 4);
                    let allow_stripe = primary_blackholed
                        || group_id
                            .map_or(true, |gid| registry.active_bulk_count(gid) < yield_at);

                    // Periodically admit any healthy sibling lanes not yet attached to this flow.
                    let can_try_sec = !primary_blackholed
                        && allow_stripe
                        && total_bytes >= STRIPE_ACTIVATE_BYTES
                        && secs.len() + 1 < group_lanes
                        && last_sec_try
                            .map_or(true, |t| t.elapsed().as_secs() >= SEC_RETRY_INTERVAL_SECS);
                    if can_try_sec {
                        last_sec_try = Some(Instant::now());
                        if let Some(gid) = group_id {
                            let siblings = registry.pick_siblings(gid, primary_conn.stable_id());
                            if !siblings.is_empty() {
                                let ps = p_stats.snapshot(&primary_conn);
                                let open_diff = max_sibling_rtt_diff_ms();
                                let mut cand_snaps: Vec<(GroupPeer, ServerPathSnapshot)> =
                                    Vec::with_capacity(siblings.len());
                                let mut fastest_rtt = f64::INFINITY;
                                if ps.loss_rate <= MAX_KEEP_LOSS_RATE {
                                    fastest_rtt = fastest_rtt.min(ps.rtt_ms);
                                }
                                for s in &secs {
                                    let ss = s.peer.stats.snapshot(&s.peer.conn);
                                    if ss.loss_rate <= MAX_KEEP_LOSS_RATE {
                                        fastest_rtt = fastest_rtt.min(ss.rtt_ms);
                                    }
                                }
                                for sib in siblings {
                                    if secs.iter().any(|s| s.peer.stable_id == sib.stable_id) {
                                        continue;
                                    }
                                    let ss = sib.stats.snapshot(&sib.conn);
                                    if sib.stats.in_high_loss_cooldown() {
                                        continue;
                                    }
                                    if ss.loss_rate <= MAX_OPEN_LOSS_RATE {
                                        fastest_rtt = fastest_rtt.min(ss.rtt_ms);
                                        cand_snaps.push((sib, ss));
                                    }
                                }
                                if !fastest_rtt.is_finite() {
                                    fastest_rtt = ps.rtt_ms;
                                }
                                let eff_open_diff = open_diff.max(fastest_rtt * 0.40);
                                for (sib, ss) in cand_snaps {
                                    // One-sided RTT admission: never reject a sibling that is
                                    // faster than a currently bloated primary lane.
                                    if ss.rtt_ms <= fastest_rtt + eff_open_diff {
                                        if let Some(handle) =
                                            open_secondary_lane(sib, uid, stream_cancelled.clone())
                                                .await
                                        {
                                            secs.push(handle);
                                            eprintln!(
                                                "INFO mp-stripe opened secondary (uid={} lanes={}/{} p_rtt={:.0}ms s_rtt={:.0}ms loss={:.1}%)",
                                                uid,
                                                secs.len() + 1,
                                                group_lanes,
                                                ps.rtt_ms,
                                                ss.rtt_ms,
                                                ss.loss_rate * 100.0
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }

                    let frame = StripeFrame::Chunk { seq, data: chunk };
                    seq += 1;

                    // Proactive primary-blackhole check even when single-lane (`secs.is_empty()`):
                    // emergency-open a healthy sibling and rescue trapped primary frames in ~1.2-2.5s.
                    if secs.is_empty()
                        && !primary_blackholed
                        && !stream_cancelled.load(Ordering::Relaxed)
                    {
                        let ps_chk =
                            p_stats.snapshot_with_local_queued(&primary_conn, p_queued.load());
                        let p_closed =
                            primary_conn.close_reason().is_some() || p_tx.is_closed();
                        if p_closed || ps_chk.stall_ms >= sec_stall_blackhole_ms(ps_chk.rtt_ms) {
                            if let Some(gid) = group_id {
                                if let Some(mut h) = try_open_emergency_secondary(
                                    gid,
                                    primary_conn.stable_id(),
                                    uid,
                                    &registry,
                                    &secs,
                                    &stream_cancelled,
                                )
                                .await
                                {
                                    p_stats.record_high_loss_eviction();
                                    let rescued =
                                        drain_primary_rescue_to_sec(&mut p_recent_sent, &mut h)
                                            .await;
                                    primary_blackholed = true;
                                    eprintln!(
                                        "INFO mp-stripe rescued primary onto secondary (uid={} reason={} rescued={} lanes=1/{})",
                                        uid,
                                        if p_closed { "primary_closed" } else { "stall_blackhole" },
                                        rescued,
                                        group_lanes
                                    );
                                    secs.push(h);
                                }
                            }
                        }
                    }

                    if !secs.is_empty() {
                        let mut frame_opt = Some(frame);
                        let mut primary_dead = false;
                        'dispatch: loop {
                            if stream_cancelled.load(Ordering::Relaxed) {
                                primary_dead = true;
                                break 'dispatch;
                            }
                            let ps = p_stats
                                .snapshot_with_local_queued(&primary_conn, p_queued.load());
                            let p_closed =
                                primary_conn.close_reason().is_some() || p_tx.is_closed();
                            let p_stalled =
                                p_closed || ps.stall_ms >= sec_stall_blackhole_ms(ps.rtt_ms);

                            // Symmetric primary blackhole/closure rescue onto healthy secondary:
                            if !primary_blackholed && p_stalled {
                                if let Some(s_idx) = pick_best_live_secondary(&secs) {
                                    p_stats.record_high_loss_eviction();
                                    let rescued = drain_primary_rescue_to_sec(
                                        &mut p_recent_sent,
                                        &mut secs[s_idx],
                                    )
                                    .await;
                                    primary_blackholed = true;
                                    eprintln!(
                                        "INFO mp-stripe rescued primary onto secondary (uid={} reason={} rescued={} lanes={}/{})",
                                        uid,
                                        if p_closed { "primary_closed" } else { "stall_blackhole" },
                                        rescued,
                                        secs.len(),
                                        group_lanes
                                    );
                                } else if p_closed {
                                    primary_dead = true;
                                    break 'dispatch;
                                }
                            }

                            let mut sec_snaps: Vec<ServerPathSnapshot> =
                                Vec::with_capacity(secs.len());
                            let mut fastest_rtt =
                                if !primary_blackholed && ps.loss_rate <= MAX_KEEP_LOSS_RATE {
                                    ps.rtt_ms
                                } else {
                                    f64::INFINITY
                                };
                            for s in &secs {
                                let ss = s
                                    .peer
                                    .stats
                                    .snapshot_with_local_queued(&s.peer.conn, s.queued.load());
                                if ss.loss_rate <= MAX_KEEP_LOSS_RATE {
                                    fastest_rtt = fastest_rtt.min(ss.rtt_ms);
                                }
                                sec_snaps.push(ss);
                            }
                            if !fastest_rtt.is_finite() {
                                fastest_rtt = sec_snaps
                                    .iter()
                                    .map(|s| s.rtt_ms)
                                    .fold(f64::INFINITY, f64::min)
                                    .min(ps.rtt_ms);
                            }

                            // Evict closed, multi-bulk-yielding, lossy, or severely bloated secondary lanes.
                            // Never evict the sole surviving secondary when primary is blackholed.
                            let open_diff = max_sibling_rtt_diff_ms();
                            let eff_open_diff = open_diff.max(fastest_rtt * 0.40);
                            let cur_allow_stripe = primary_blackholed
                                || group_id
                                    .map_or(true, |gid| registry.active_bulk_count(gid) < yield_at);
                            let mut i = 0;
                            while i < secs.len() {
                                let ss = sec_snaps[i];
                                let conn_closed = secs[i].peer.conn.close_reason().is_some();
                                let stall_drop = ss.stall_ms >= sec_stall_blackhole_ms(ss.rtt_ms);
                                let sole_survivor = primary_blackholed && secs.len() == 1;
                                let loss_bad = !sole_survivor
                                    && should_evict_secondary_for_loss(ps.loss_rate, ss.loss_rate);
                                let rtt_limit = sibling_rtt_evict_limit_ms(
                                    fastest_rtt,
                                    open_diff,
                                    eff_open_diff,
                                    &ss,
                                );
                                let rtt_bad = !sole_survivor && ss.rtt_ms > rtt_limit;

                                let loss_drop = if loss_bad {
                                    let since = *secs[i]
                                        .loss_bad_since
                                        .get_or_insert_with(Instant::now);
                                    since.elapsed() >= sec_loss_grace_duration(ss.rtt_ms)
                                } else {
                                    secs[i].loss_bad_since = None;
                                    false
                                };
                                let rtt_drop = if rtt_bad {
                                    let since = *secs[i]
                                        .rtt_bad_since
                                        .get_or_insert_with(Instant::now);
                                    since.elapsed() >= Duration::from_millis(SEC_RTT_GRACE_MS)
                                } else {
                                    secs[i].rtt_bad_since = None;
                                    false
                                };

                                if conn_closed
                                    || stall_drop
                                    || !cur_allow_stripe
                                    || loss_drop
                                    || rtt_drop
                                {
                                    let reason = if conn_closed {
                                        "sibling_closed"
                                    } else if stall_drop {
                                        "stall_blackhole"
                                    } else if !cur_allow_stripe {
                                        "multi_bulk_yield"
                                    } else if loss_drop {
                                        "high_loss"
                                    } else {
                                        "high_rtt"
                                    };
                                    let mut old = secs.swap_remove(i);
                                    sec_snaps.swap_remove(i);
                                    let cd_note =
                                        if reason == "high_loss" || reason == "stall_blackhole" {
                                            format!(
                                                " cd={}s",
                                                old.peer.stats.record_high_loss_eviction()
                                            )
                                        } else {
                                            String::new()
                                        };

                                    let mut rescued = 0usize;
                                    let should_rescue = match reason {
                                        "stall_blackhole" | "sibling_closed" => true,
                                        "high_loss" => {
                                            !primary_blackholed
                                                && ps.loss_rate <= MAX_KEEP_LOSS_RATE
                                        }
                                        _ => false,
                                    };
                                    if should_rescue && !primary_blackholed && !p_closed {
                                        let rescue_age = if reason == "stall_blackhole"
                                            || reason == "sibling_closed"
                                        {
                                            Duration::from_secs(RESCUE_MAX_AGE_SECS)
                                        } else {
                                            Duration::from_secs_f64(
                                                (ss.rtt_ms * 2.0 / 1000.0).clamp(0.60, 2.00),
                                            )
                                        };
                                        for (rf, _rsz) in
                                            old.recent_sent.drain_frames(Instant::now(), rescue_age)
                                        {
                                            if p_tx
                                                .send(QueuedFrame::new(rf, p_queued.clone()))
                                                .await
                                                .is_err()
                                            {
                                                primary_dead = true;
                                                break;
                                            }
                                            rescued += 1;
                                        }
                                    }
                                    let rescue_note = if rescued > 0 {
                                        format!(" rescued={}", rescued)
                                    } else {
                                        String::new()
                                    };
                                    eprintln!(
                                        "INFO mp-stripe dropped secondary (uid={} reason={} lanes={}/{} p_rtt={:.0}ms s_rtt={:.0}ms loss={:.1}% spurious={}{}{})",
                                        uid,
                                        reason,
                                        secs.len() + usize::from(!primary_blackholed),
                                        group_lanes,
                                        ps.rtt_ms,
                                        ss.rtt_ms,
                                        ss.loss_rate * 100.0,
                                        ss.spurious_events,
                                        cd_note,
                                        rescue_note
                                    );
                                    drop(old.tx);
                                    tokio::spawn(async move {
                                        let _ = old.task.await;
                                    });
                                    if primary_dead {
                                        break 'dispatch;
                                    }
                                } else {
                                    i += 1;
                                }
                            }

                            if secs.is_empty() {
                                if primary_blackholed || p_closed {
                                    primary_dead = true;
                                    break 'dispatch;
                                }
                                let f = frame_opt.take().unwrap();
                                let rescue_copy = f.clone();
                                if p_tx
                                    .send(QueuedFrame::new(f, p_queued.clone()))
                                    .await
                                    .is_err()
                                {
                                    primary_dead = true;
                                } else if group_id.is_some() {
                                    let target_bytes = (ps.bytes_in_flight as usize)
                                        .saturating_add(ps.unsent_bytes)
                                        .saturating_add(1024 * 1024);
                                    p_recent_sent.push(
                                        rescue_copy,
                                        len,
                                        Instant::now(),
                                        target_bytes,
                                        Duration::from_secs(RESCUE_MAX_AGE_SECS),
                                    );
                                }
                                break 'dispatch;
                            }

                            let mut cands: Vec<(ServerPathSnapshot, bool)> =
                                Vec::with_capacity(secs.len() + 1);
                            cands.push((ps, !primary_blackholed && !p_closed && p_tx.capacity() > 0));
                            for (idx, ss) in sec_snaps.iter().enumerate() {
                                cands.push((*ss, secs[idx].tx.capacity() > 0));
                            }
                            if let Some(chosen) = pick_best_stripe_lane(&cands, len) {
                                let f = frame_opt.take().unwrap();
                                if chosen == 0 {
                                    let rescue_copy = f.clone();
                                    if let Err(send_err) =
                                        p_tx.send(QueuedFrame::new(f, p_queued.clone())).await
                                    {
                                        if !stream_cancelled.load(Ordering::Relaxed) {
                                            if let Some(s_idx) = pick_best_live_secondary(&secs) {
                                                p_stats.record_high_loss_eviction();
                                                let rescued = drain_primary_rescue_to_sec(
                                                    &mut p_recent_sent,
                                                    &mut secs[s_idx],
                                                )
                                                .await;
                                                primary_blackholed = true;
                                                eprintln!(
                                                    "INFO mp-stripe rescued primary onto secondary (uid={} reason=primary_closed rescued={} lanes={}/{})",
                                                    uid, rescued, secs.len(), group_lanes
                                                );
                                                frame_opt = Some(send_err.0.into_frame());
                                                continue 'dispatch;
                                            }
                                        }
                                        primary_dead = true;
                                    } else if group_id.is_some() {
                                        let target_bytes = (ps.bytes_in_flight as usize)
                                            .saturating_add(ps.unsent_bytes)
                                            .saturating_add(1024 * 1024);
                                        p_recent_sent.push(
                                            rescue_copy,
                                            len,
                                            Instant::now(),
                                            target_bytes,
                                            Duration::from_secs(RESCUE_MAX_AGE_SECS),
                                        );
                                    }
                                    break 'dispatch;
                                } else {
                                    let s_idx = chosen - 1;
                                    let rescue_copy = f.clone();
                                    let sec_snap = sec_snaps[s_idx];
                                    let qf = QueuedFrame::new(f, secs[s_idx].queued.clone());
                                    if let Err(send_err) = secs[s_idx].tx.send(qf).await {
                                        let recovered = send_err.0.into_frame();
                                        let mut old = secs.swap_remove(s_idx);
                                        drop(old.tx);
                                        tokio::spawn(async move {
                                            let _ = old.task.await;
                                        });
                                        if !primary_blackholed
                                            && primary_conn.close_reason().is_none()
                                            && !p_tx.is_closed()
                                        {
                                            let rescue_age =
                                                Duration::from_secs(RESCUE_MAX_AGE_SECS);
                                            for (rf, _rsz) in old
                                                .recent_sent
                                                .drain_frames(Instant::now(), rescue_age)
                                            {
                                                if p_tx
                                                    .send(QueuedFrame::new(rf, p_queued.clone()))
                                                    .await
                                                    .is_err()
                                                {
                                                    primary_dead = true;
                                                    break;
                                                }
                                            }
                                            if !primary_dead
                                                && p_tx
                                                    .send(QueuedFrame::new(
                                                        recovered,
                                                        p_queued.clone(),
                                                    ))
                                                    .await
                                                    .is_err()
                                            {
                                                primary_dead = true;
                                            }
                                        } else if !secs.is_empty() {
                                            frame_opt = Some(recovered);
                                            continue 'dispatch;
                                        } else {
                                            primary_dead = true;
                                        }
                                        break 'dispatch;
                                    } else {
                                        let target_bytes = (sec_snap.bytes_in_flight as usize)
                                            .saturating_add(sec_snap.unsent_bytes)
                                            .saturating_add(1024 * 1024);
                                        secs[s_idx].recent_sent.push(
                                            rescue_copy,
                                            len,
                                            Instant::now(),
                                            target_bytes,
                                            Duration::from_secs(RESCUE_MAX_AGE_SECS),
                                        );
                                        break 'dispatch;
                                    }
                                }
                            } else {
                                // All active striped lanes are at their JIT unsent buffer cap (~45ms).
                                // Pause briefly so Quinn's BBR pacers drain onto the wire before
                                // committing this chunk's sequence number to a lane.
                                tokio::time::sleep(Duration::from_millis(PACING_SLEEP_MS)).await;
                            }
                        }
                        if primary_dead {
                            stream_aborted = true;
                            break;
                        }
                    } else {
                        // Single-lane bulk pacing: once past the 256 KiB interactive threshold,
                        // honor the same JIT unsent-buffer cap (~45ms..2 MiB) used by multi-lane
                        // striping so single-lane bulk flows never stuff 16 MiB into SendBuffer.
                        // Also watches for primary silent blackhole to emergency-rescue onto a
                        // healthy sibling without waiting for the 8s heartbeat timeout.
                        let mut emergency_rescued = false;
                        if total_bytes >= STRIPE_ACTIVATE_BYTES {
                            loop {
                                if stream_cancelled.load(Ordering::Relaxed) {
                                    stream_aborted = true;
                                    break;
                                }
                                let ps = p_stats.snapshot_with_local_queued(
                                    &primary_conn,
                                    p_queued.load(),
                                );
                                let p_closed =
                                    primary_conn.close_reason().is_some() || p_tx.is_closed();
                                if p_closed || ps.stall_ms >= sec_stall_blackhole_ms(ps.rtt_ms) {
                                    if let Some(gid) = group_id {
                                        if let Some(mut h) = try_open_emergency_secondary(
                                            gid,
                                            primary_conn.stable_id(),
                                            uid,
                                            &registry,
                                            &secs,
                                            &stream_cancelled,
                                        )
                                        .await
                                        {
                                            p_stats.record_high_loss_eviction();
                                            let rescued = drain_primary_rescue_to_sec(
                                                &mut p_recent_sent,
                                                &mut h,
                                            )
                                            .await;
                                            primary_blackholed = true;
                                            eprintln!(
                                                "INFO mp-stripe rescued primary onto secondary (uid={} reason={} rescued={} lanes=1/{})",
                                                uid,
                                                if p_closed { "primary_closed" } else { "stall_blackhole" },
                                                rescued,
                                                group_lanes
                                            );
                                            secs.push(h);
                                            emergency_rescued = true;
                                            break;
                                        }
                                    }
                                    if p_closed {
                                        stream_aborted = true;
                                        break;
                                    }
                                }
                                if ps.has_unsent_headroom() {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(PACING_SLEEP_MS)).await;
                            }
                            if stream_aborted {
                                break;
                            }
                        }
                        if emergency_rescued {
                            let rescue_copy = frame.clone();
                            if secs[0]
                                .tx
                                .send(QueuedFrame::new(frame, secs[0].queued.clone()))
                                .await
                                .is_err()
                            {
                                stream_aborted = true;
                                break;
                            }
                            let ss = secs[0]
                                .peer
                                .stats
                                .snapshot_with_local_queued(&secs[0].peer.conn, secs[0].queued.load());
                            let target_bytes = (ss.bytes_in_flight as usize)
                                .saturating_add(ss.unsent_bytes)
                                .saturating_add(1024 * 1024);
                            secs[0].recent_sent.push(
                                rescue_copy,
                                len,
                                Instant::now(),
                                target_bytes,
                                Duration::from_secs(RESCUE_MAX_AGE_SECS),
                            );
                        } else {
                            let rescue_copy = frame.clone();
                            let ps =
                                p_stats.snapshot_with_local_queued(&primary_conn, p_queued.load());
                            if p_tx
                                .send(QueuedFrame::new(frame, p_queued.clone()))
                                .await
                                .is_err()
                            {
                                stream_aborted = true;
                                break;
                            } else if group_id.is_some() {
                                let target_bytes = (ps.bytes_in_flight as usize)
                                    .saturating_add(ps.unsent_bytes)
                                    .saturating_add(1024 * 1024);
                                p_recent_sent.push(
                                    rescue_copy,
                                    len,
                                    Instant::now(),
                                    target_bytes,
                                    Duration::from_secs(RESCUE_MAX_AGE_SECS),
                                );
                            }
                        }
                    }
                }
                Err(_) => {
                    stream_aborted = true;
                    break;
                }
            }
        }

        if stream_aborted {
            stream_cancelled.store(true, Ordering::Relaxed);
        }
        drop(p_tx);
        for s in secs {
            drop(s.tx);
            let _ = s.task.await;
        }
        let _ = primary_writer.await;
    };

    tokio::join!(q2t, t2q);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reorder_buffer_reassembles_out_of_order_chunks_and_waits_for_eof() {
        let mut rb = ReorderBuffer::new();

        // Chunk 2 arrives first (from faster path), buffered
        let (r, eof) = rb
            .push(StripeFrame::Chunk {
                seq: 2,
                data: Bytes::from_static(b"CCC"),
            })
            .unwrap();
        assert!(r.is_empty());
        assert!(!eof);

        // Chunk 0 arrives, flushed immediately
        let (r, eof) = rb
            .push(StripeFrame::Chunk {
                seq: 0,
                data: Bytes::from_static(b"AAA"),
            })
            .unwrap();
        assert_eq!(r, vec![Bytes::from_static(b"AAA")]);
        assert!(!eof);

        // EOF(3) arrives early before chunk 1 -> must NOT signal EOF yet
        let (r, eof) = rb.push(StripeFrame::Eof { seq: 3 }).unwrap();
        assert!(r.is_empty());
        assert!(!eof);

        // Chunk 1 arrives -> flushes 1 and buffered 2, and NOW signals EOF
        let (r, eof) = rb
            .push(StripeFrame::Chunk {
                seq: 1,
                data: Bytes::from_static(b"BBB"),
            })
            .unwrap();
        assert_eq!(
            r,
            vec![Bytes::from_static(b"BBB"), Bytes::from_static(b"CCC")]
        );
        assert!(eof);
    }

    fn mk_snap(rtt_ms: f64, rate_bps: f64, loss_rate: f64, unsent_bytes: usize) -> ServerPathSnapshot {
        ServerPathSnapshot {
            rtt_ms,
            min_rtt_ms: rtt_ms,
            rate_bps,
            loss_rate,
            unsent_bytes,
            cwnd_bytes: 1024 * 1024,
            bytes_in_flight: 1024 * 1024,
            stall_ms: 0.0,
            spurious_events: 0,
        }
    }

    #[test]
    fn min_eta_tilts_chunks_proportionally_to_faster_cleaner_path() {
        // v4: 140 Mbps, 0% loss, 330ms RTT vs v6: 70 Mbps, 1% loss, 345ms RTT.
        // Simulate wire drain every 2ms tick with JIT unsent cap.
        let mut v4_unsent = 0usize;
        let mut v6_unsent = 0usize;
        let mut v4_cnt = 0usize;
        let mut v6_cnt = 0usize;
        let chunk = 64 * 1024;

        for _ in 0..200 {
            let p4 = mk_snap(330.0, 140_000_000.0, 0.0, v4_unsent);
            let p6 = mk_snap(345.0, 70_000_000.0, 0.01, v6_unsent);
            match pick_stripe_path(p4, p6, true, true, chunk) {
                Some(true) => {
                    v4_cnt += 1;
                    v4_unsent += chunk;
                }
                Some(false) => {
                    v6_cnt += 1;
                    v6_unsent += chunk;
                }
                None => {
                    // Drain 2ms of wire bytes at each lane's effective rate
                    v4_unsent = v4_unsent.saturating_sub((p4.effective_bps() / 8.0 * 0.002) as usize);
                    v6_unsent = v6_unsent.saturating_sub((p6.effective_bps() / 8.0 * 0.002) as usize);
                }
            }
        }
        assert!(
            v4_cnt > v6_cnt + 10,
            "faster cleaner path should carry significantly more chunks (v4={}, v6={})",
            v4_cnt,
            v6_cnt
        );
        assert!(
            v6_cnt >= 10,
            "cleaner secondary should still absorb proportional overflow (v6={})",
            v6_cnt
        );
    }

    #[test]
    fn jit_unsent_cap_balances_asymmetric_bandwidth_under_large_rtt_gap() {
        // S5_slow_fat: v4 100ms / 50M vs v6 300ms / 150M (200ms RTT gap, 1:3 bandwidth).
        // Under JIT unsent pacing, neither lane bloats beyond unsent_cap, and dispatched
        // chunk ratio converges closely to the true 1:3 wire capacity ratio.
        let mut v4_unsent = 0usize;
        let mut v6_unsent = 0usize;
        let mut v4_cnt = 0usize;
        let mut v6_cnt = 0usize;
        let chunk = 64 * 1024;

        for _ in 0..4000 {
            let p4 = mk_snap(100.0, 50_000_000.0, 0.0, v4_unsent);
            let p6 = mk_snap(300.0, 150_000_000.0, 0.0, v6_unsent);
            match pick_stripe_path(p4, p6, true, true, chunk) {
                Some(true) => {
                    v4_cnt += 1;
                    v4_unsent += chunk;
                }
                Some(false) => {
                    v6_cnt += 1;
                    v6_unsent += chunk;
                }
                None => {
                    // Advance 2ms of real wire drain
                    v4_unsent = v4_unsent.saturating_sub((50_000_000.0 / 8.0 * 0.002) as usize);
                    v6_unsent = v6_unsent.saturating_sub((150_000_000.0 / 8.0 * 0.002) as usize);
                }
            }
        }
        assert!(
            v6_cnt > v4_cnt * 2,
            "fat high-RTT v6 (150M) must carry ~3x chunks of thin low-RTT v4 (50M): v4={} v6={}",
            v4_cnt,
            v6_cnt
        );
        let p4_cap = mk_snap(100.0, 50_000_000.0, 0.0, 0).unsent_cap_bytes();
        assert!(
            v4_unsent <= p4_cap + chunk,
            "thin v4 unsent buffer must stay tightly bounded (got {}B, cap={}B)",
            v4_unsent,
            p4_cap
        );
    }

    #[test]
    fn nway_probing_distributes_proportionally_to_probed_bandwidth_and_penalizes_loss() {
        // 5-lane pool: 3 clean lanes at 90M/60M/30M (0% loss) + 1 clean lane at 45M (0.5% loss)
        // + 1 congested lane at 40M (6% loss) — zero hardcoded ratios, pure probed ETA!
        let rates = [
            (90_000_000.0, 0.0, 330.0),
            (60_000_000.0, 0.0, 332.0),
            (30_000_000.0, 0.0, 335.0),
            (45_000_000.0, 0.005, 340.0),
            (40_000_000.0, 0.06, 340.0),
        ];
        let mut unsent = [0usize; 5];
        let mut cnt = [0usize; 5];
        let chunk = 64 * 1024;

        for _ in 0..2500 {
            let cands: Vec<(ServerPathSnapshot, bool)> = (0..5)
                .map(|i| (mk_snap(rates[i].2, rates[i].0, rates[i].1, unsent[i]), true))
                .collect();
            if let Some(chosen) = pick_best_stripe_lane(&cands, chunk) {
                cnt[chosen] += 1;
                unsent[chosen] += chunk;
            } else {
                for i in 0..5 {
                    let drain = (cands[i].0.effective_bps() / 8.0 * 0.002) as usize;
                    unsent[i] = unsent[i].saturating_sub(drain);
                }
            }
        }

        assert!(
            cnt[0] > cnt[1] && cnt[1] > cnt[2],
            "clean lanes must receive chunks strictly ordered by probed bandwidth: {:?}",
            cnt
        );
        assert!(
            cnt[3] > cnt[4],
            "0.5% loss lane must outrank 6% loss lane: {:?}",
            cnt
        );
    }

    #[test]
    fn close_rtt_diff_scales_proportionally_under_large_gaps_and_cellular_queueing() {
        // Default 400ms admission -> 700ms eviction hysteresis
        let default_close = close_sibling_rtt_diff_ms(DEFAULT_MAX_SIBLING_RTT_DIFF_MS, 100.0);
        assert!(
            default_close >= 700.0,
            "default close diff must tolerate 400ms gap + jitter (got {:.1}ms)",
            default_close
        );
        // Clean 420ms base-RTT sibling next to 40ms primary must tolerate BBR ProbeUP queueing (~750ms)
        let mut clean_high_rtt = mk_snap(720.0, 150_000_000.0, 0.0, 0);
        clean_high_rtt.min_rtt_ms = 420.0;
        let limit = sibling_rtt_evict_limit_ms(40.0, 400.0, 400.0, &clean_high_rtt);
        assert!(
            limit > 900.0,
            "clean admitted high-RTT lane must tolerate normal BBR ProbeUP bloat (limit={:.1}ms)",
            limit
        );
        // RTT-aware loss grace spans >=2.5 RTTs on 340ms cellular links (850ms) and >=600ms floor
        assert_eq!(sec_loss_grace_duration(100.0), Duration::from_millis(600));
        assert_eq!(sec_loss_grace_duration(340.0), Duration::from_millis(850));
        assert_eq!(sec_loss_grace_duration(500.0), Duration::from_millis(1100));
    }

    #[test]
    fn backpressure_and_unsent_cap_spill_immediately_and_pause_when_all_full() {
        let fast_free = mk_snap(100.0, 150_000_000.0, 0.0, 0);
        let fast_capped = mk_snap(100.0, 150_000_000.0, 0.0, 2 * 1024 * 1024);
        let slow_free = mk_snap(300.0, 50_000_000.0, 0.0, 0);
        let slow_capped = mk_snap(300.0, 50_000_000.0, 0.0, 512 * 1024);

        // Channel full on fast -> spills to slow
        assert_eq!(pick_stripe_path(fast_free, slow_free, false, true, 65536), Some(false));
        // Unsent cap hit on fast -> spills to slow
        assert_eq!(pick_stripe_path(fast_capped, slow_free, true, true, 65536), Some(false));
        // Slow full -> stays on fast
        assert_eq!(pick_stripe_path(fast_free, slow_free, true, false, 65536), Some(true));
        // Both lanes hit unsent cap -> returns None so dispatcher paces instead of bloating QUIC
        assert_eq!(pick_stripe_path(fast_capped, slow_capped, true, true, 65536), None);
    }

    #[test]
    fn recent_sent_ring_bounds_bytes_and_prunes_stale_frames() {
        let mut ring = RecentSentRing::new();
        let t0 = Instant::now();
        let max_age = Duration::from_millis(500);
        let payload = Bytes::from(vec![0xabu8; 512 * 1024]);
        for seq in 0u64..10 {
            ring.push(
                StripeFrame::Chunk {
                    seq,
                    data: payload.clone(),
                },
                payload.len(),
                t0 + Duration::from_millis(seq * 10),
                4 * 1024 * 1024,
                max_age,
            );
        }
        assert!(ring.total_bytes <= 4 * 1024 * 1024);
        assert!(ring.total_bytes >= RESCUE_MIN_BYTES);
        // After max_age expires, drain returns empty
        let drained = ring.drain_frames(t0 + Duration::from_secs(2), max_age);
        assert!(drained.is_empty());

        // Silent blackhole threshold scales cleanly with RTT (1.2s..2.5s)
        assert_eq!(sec_stall_blackhole_ms(100.0), 1200.0);
        assert_eq!(sec_stall_blackhole_ms(350.0), 1225.0);
        assert_eq!(sec_stall_blackhole_ms(900.0), 2500.0);
    }

    #[test]
    fn group_registry_tracks_active_bulk_streams_and_ignores_idle_keepalive() {
        let reg = GroupRegistry::new();
        let gid = [7u8; GROUP_ID_LEN];
        assert_eq!(reg.active_bulk_count(gid), 0);
        let mut g1 = reg.enter_bulk(gid);
        assert_eq!(reg.active_bulk_count(gid), 1);
        {
            let _g2 = reg.enter_bulk(gid);
            assert_eq!(reg.active_bulk_count(gid), 2);
        }
        assert_eq!(reg.active_bulk_count(gid), 1);

        // Simulate idle HTTP/1.1 or HTTP/2 keep-alive socket that previously transferred >256 KiB
        // and only receives tiny 128-byte keep-alive pings: must age out after BULK_IDLE_MS
        // and NOT lock out a fresh single-thread bulk transfer.
        g1.record_bytes(128);
        let after_idle = mono_ms() + BULK_IDLE_MS + 500;
        assert_eq!(
            reg.active_bulk_count_at(gid, after_idle),
            0,
            "idle keep-alive stream with tiny pings must not count as active bulk"
        );

        // Sustained bulk traffic (>=64 KiB) immediately marks it active again
        g1.set_last_active_ms(0);
        g1.record_bytes(BULK_WINDOW_MIN_BYTES);
        assert_eq!(reg.active_bulk_count(gid), 1);
        drop(g1);
        assert_eq!(reg.active_bulk_count(gid), 0);
    }

    #[test]
    fn idle_loss_decays_proportionally_to_elapsed_time() {
        // Short 15s idle must NOT erase a 12% loss record below MAX_OPEN_LOSS_RATE
        let after_15s = decay_idle_loss(0.12, 15.0);
        assert!(
            after_15s > 0.09,
            "15s idle must retain elevated loss memory (got {:.4})",
            after_15s
        );

        // 60s idle halves the loss estimate
        let after_60s = decay_idle_loss(0.12, 60.0);
        assert!((after_60s - 0.06).abs() < 1e-6);

        // 180s (3 min) idle clears admission gate (MAX_OPEN_LOSS_RATE = 2.5%) for re-probing
        let after_180s = decay_idle_loss(0.12, 180.0);
        assert!(
            after_180s < MAX_OPEN_LOSS_RATE,
            "180s idle loss should clear admission gate (got {:.4})",
            after_180s
        );

        // Long idle (12+ minutes) resets cleanly to 0.0
        assert_eq!(decay_idle_loss(0.12, 720.0), 0.0);
    }

    #[test]
    fn high_loss_backoff_scales_and_relative_eviction_keeps_cleaner_secondary() {
        assert_eq!(high_loss_cooldown_secs(0), 0);
        assert_eq!(high_loss_cooldown_secs(1), 10);
        assert_eq!(high_loss_cooldown_secs(2), 30);
        assert_eq!(high_loss_cooldown_secs(3), 60);
        assert_eq!(high_loss_cooldown_secs(4), 120);
        assert_eq!(high_loss_cooldown_secs(8), 120);

        // Clean primary (0.5%) + lossy secondary (9%) -> evict secondary
        assert!(should_evict_secondary_for_loss(0.005, 0.09));
        // Comparable loss on both paths (primary 7%, secondary 9%) -> keep secondary
        assert!(!should_evict_secondary_for_loss(0.07, 0.09));
        // Lossy primary (20%) + cleaner secondary (9%) -> keep secondary so traffic avoids primary
        assert!(!should_evict_secondary_for_loss(0.20, 0.09));
        // Severe secondary loss (>15%) -> evict regardless to prevent reorder stalls
        assert!(should_evict_secondary_for_loss(0.20, 0.18));
    }

    #[test]
    fn reorder_budget_guard_tracks_and_releases_on_drop() {
        let hub = Arc::new(StripeHub::new());
        assert_eq!(hub.global_reorder_bytes(), 0);
        {
            let mut g1 = ReorderBudgetGuard::new(hub.clone());
            let mut g2 = ReorderBudgetGuard::new(hub.clone());
            g1.sync(4 * 1024 * 1024);
            g2.sync(6 * 1024 * 1024);
            assert_eq!(hub.global_reorder_bytes(), 10 * 1024 * 1024);
            g1.sync(1 * 1024 * 1024);
            assert_eq!(hub.global_reorder_bytes(), 7 * 1024 * 1024);
            drop(g1);
            assert_eq!(hub.global_reorder_bytes(), 6 * 1024 * 1024);
        }
        assert_eq!(hub.global_reorder_bytes(), 0);
    }

    #[test]
    fn queued_frame_raii_releases_bytes_on_early_channel_drop() {
        let queue = StreamLaneQueue::new();

        let (tx, mut rx) = mpsc::channel::<QueuedFrame>(PATH_CHANNEL_CAP);
        for seq in 0u64..4 {
            let f = StripeFrame::Chunk {
                seq,
                data: Bytes::from(vec![0x42u8; 65536]),
            };
            tx.try_send(QueuedFrame::new(f, queue.clone())).unwrap();
        }
        assert_eq!(queue.load(), 4 * 65536);

        // Simulate writer failing on first frame and returning early while 3 frames remain queued
        let first = rx.try_recv().unwrap();
        drop(first);
        assert_eq!(queue.load(), 3 * 65536);
        drop(rx);
        assert_eq!(
            queue.load(),
            0,
            "dropping channel with buffered frames must release all queued_bytes"
        );

        // Verify into_frame() transfers ownership without double-subtracting
        let qf = QueuedFrame::new(
            StripeFrame::Chunk {
                seq: 9,
                data: Bytes::from(vec![1u8; 4096]),
            },
            queue.clone(),
        );
        assert_eq!(queue.load(), 4096);
        let _recovered = qf.into_frame();
        assert_eq!(queue.load(), 0);
    }

    #[test]
    fn paused_stream_lane_queue_does_not_poison_sibling_streams() {
        // Simulate 10 paused streams each holding 5 x 64 KiB = 320 KiB in their own
        // channel/writer (blocked on per-stream MAX_STREAM_DATA). A sibling active
        // stream has its own StreamLaneQueue at 0 and must retain full unsent headroom.
        let mut paused_holders = Vec::new();
        for _ in 0..10 {
            let q = StreamLaneQueue::new();
            let mut frames = Vec::new();
            for seq in 0u64..5 {
                frames.push(QueuedFrame::new(
                    StripeFrame::Chunk {
                        seq,
                        data: Bytes::from(vec![0xABu8; 65536]),
                    },
                    q.clone(),
                ));
            }
            assert_eq!(q.load(), 5 * 65536);
            paused_holders.push((q, frames));
        }

        let active_q = StreamLaneQueue::new();
        assert_eq!(active_q.load(), 0);
        let snap = mk_snap(280.0, 60_000_000.0, 0.0, active_q.load());
        assert!(
            snap.has_unsent_headroom(),
            "paused sibling streams must not reduce active stream's unsent headroom"
        );
        drop(paused_holders);
    }

    #[tokio::test]
    async fn write_bytes_vectored_handles_partial_and_many_chunks() {
        struct ShortWriter {
            max_per_call: usize,
            out: Vec<u8>,
            calls: usize,
        }
        impl AsyncWrite for ShortWriter {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                self.calls += 1;
                let n = buf.len().min(self.max_per_call);
                self.out.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }
            fn poll_write_vectored(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                bufs: &[IoSlice<'_>],
            ) -> Poll<std::io::Result<usize>> {
                self.calls += 1;
                let mut rem = self.max_per_call;
                let mut wrote = 0usize;
                for b in bufs {
                    if rem == 0 {
                        break;
                    }
                    let take = b.len().min(rem);
                    self.out.extend_from_slice(&b[..take]);
                    wrote += take;
                    rem -= take;
                }
                Poll::Ready(Ok(wrote))
            }
            fn is_write_vectored(&self) -> bool {
                true
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        // 25 chunks (> MAX_IOV=16) with empty chunk mixed in and 7-byte partial writes
        let mut chunks = Vec::new();
        let mut expected = Vec::new();
        for i in 0u8..25 {
            if i == 10 {
                chunks.push(Bytes::new());
            } else {
                let data = vec![i; 5];
                expected.extend_from_slice(&data);
                chunks.push(Bytes::from(data));
            }
        }
        let mut w = ShortWriter {
            max_per_call: 7,
            out: Vec::new(),
            calls: 0,
        };
        let n = write_bytes_vectored(&mut w, &chunks).await.unwrap();
        assert_eq!(n, expected.len());
        assert_eq!(w.out, expected);
        // 120 bytes / 7 bytes per call = 18 calls (proving vectored batching worked)
        assert_eq!(w.calls, 18);
    }

    #[test]
    fn symmetric_primary_rescue_handles_duplicate_chunks_and_duplicate_eof() {
        let mut rb = ReorderBuffer::new();
        let now = Instant::now();
        let mut p_ring = RecentSentRing::new();

        // Simulate primary sending seq 0, 2, 4 while secondary delivered seq 1, 3.
        // Primary delivers seq 0, then blackholes before seq 2 and 4 reach client.
        let c0 = StripeFrame::Chunk { seq: 0, data: Bytes::from_static(b"P0") };
        let c2 = StripeFrame::Chunk { seq: 2, data: Bytes::from_static(b"P2") };
        let c4 = StripeFrame::Chunk { seq: 4, data: Bytes::from_static(b"P4") };
        for (f, sz) in [(c0.clone(), 2), (c2.clone(), 2), (c4.clone(), 2)] {
            p_ring.push(f, sz, now, 1024 * 1024, Duration::from_secs(RESCUE_MAX_AGE_SECS));
        }

        let (r, eof) = rb.push(c0).unwrap();
        assert_eq!(r, vec![Bytes::from_static(b"P0")]);
        assert!(!eof);
        let (r, eof) = rb.push(StripeFrame::Chunk { seq: 1, data: Bytes::from_static(b"S1") }).unwrap();
        assert_eq!(r, vec![Bytes::from_static(b"S1")]);
        assert!(!eof);
        let (r, eof) = rb.push(StripeFrame::Chunk { seq: 3, data: Bytes::from_static(b"S3") }).unwrap();
        assert!(r.is_empty());
        assert!(!eof);

        // Duplicate EOF arrived early via primary before primary died, then secondary
        // carries rescued frames (including already-delivered P0) + rescued EOF(5).
        let (r, eof) = rb.push(StripeFrame::Eof { seq: 5 }).unwrap();
        assert!(r.is_empty());
        assert!(!eof);

        let mut out = Vec::new();
        let mut reached_eof = false;
        for (rf, _) in p_ring.drain_frames(now, Duration::from_secs(RESCUE_MAX_AGE_SECS)) {
            let (ready, e) = rb.push(rf).unwrap();
            out.extend(ready);
            reached_eof |= e;
        }
        // Duplicate EOF sent on secondary must remain idempotent
        let (r_eof, e_eof) = rb.push(StripeFrame::Eof { seq: 5 }).unwrap();
        assert!(r_eof.is_empty());
        assert!(reached_eof && e_eof);
        assert_eq!(
            out,
            vec![
                Bytes::from_static(b"P2"),
                Bytes::from_static(b"S3"),
                Bytes::from_static(b"P4"),
            ]
        );
    }
}
