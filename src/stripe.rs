use anyhow::{anyhow, bail, Result};
use bytes::{Bytes, BytesMut};
use quinn::{Connection, RecvStream, SendStream, VarInt};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::proto::COPY_BUF_SIZE;

pub const CTRL_JOIN_GROUP: u8 = 0x03;
pub const STREAM_MP_TCP_V4: u8 = 0x24;
pub const STREAM_MP_TCP_V6: u8 = 0x26;
pub const UNI_STRIPE_MAGIC: u8 = 0x31;

pub const GROUP_ID_LEN: usize = 16;
const FRAME_HDR_LEN: usize = 12;
const MAX_FRAME_LEN: usize = 256 * 1024;
const REORDER_PAUSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_REORDER_BYTES: usize = 24 * 1024 * 1024;

/// Only activate secondary-path striping once a stream has delivered at least 256 KiB,
/// keeping short web/API/interactive flows 100% zero-overhead on their primary path.
const STRIPE_ACTIVATE_BYTES: usize = 256 * 1024;
const DEFAULT_MAX_SIBLING_RTT_DIFF_MS: f64 = 50.0;
const SEC_UNHEALTHY_GRACE_MS: u64 = 1500;
const MAX_SIBLING_LOSS_RATE: f64 = 0.15;
const PATH_CHANNEL_CAP: usize = 4;
const SEC_RETRY_INTERVAL_SECS: u64 = 2;
const MAX_VIRTUAL_BACKLOG_MS: u64 = 800;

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

/// Tunable RTT-gap threshold for opening secondary-path striping on a single flow.
/// Defaults to 50ms (merges paths when RTTs are close, e.g. evening peak, while
/// avoiding head-of-line reorder stalls when one path is much slower, e.g. daytime).
/// Once open, closing uses hysteresis (`max(open * 2, open + 45ms)`) sustained for
/// 1.5s to prevent flapping when RTT hovers near the threshold.
/// Override via `QUIC_PEP_STRIPE_MAX_RTT_DIFF_MS` on the server without recompiling.
fn max_sibling_rtt_diff_ms() -> f64 {
    static VAL: OnceLock<f64> = OnceLock::new();
    *VAL.get_or_init(|| {
        std::env::var("QUIC_PEP_STRIPE_MAX_RTT_DIFF_MS")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0 && *v <= 1000.0)
            .unwrap_or(DEFAULT_MAX_SIBLING_RTT_DIFF_MS)
    })
}

fn close_sibling_rtt_diff_ms(open_ms: f64) -> f64 {
    if open_ms <= 0.0 {
        0.0
    } else {
        (open_ms * 2.0).max(open_ms + 45.0)
    }
}

#[derive(Debug, Clone)]
pub enum StripeFrame {
    Chunk { seq: u64, data: Bytes },
    Eof { seq: u64 },
}

pub async fn write_stripe_frame(send: &mut SendStream, frame: &StripeFrame) -> Result<()> {
    match frame {
        StripeFrame::Chunk { seq, data } => {
            let mut hdr = [0u8; FRAME_HDR_LEN];
            hdr[0..8].copy_from_slice(&seq.to_be_bytes());
            hdr[8..12].copy_from_slice(&(data.len() as u32).to_be_bytes());
            send.write_all(&hdr).await?;
            if !data.is_empty() {
                send.write_chunk(data.clone()).await?;
            }
        }
        StripeFrame::Eof { seq } => {
            let mut hdr = [0u8; FRAME_HDR_LEN];
            hdr[0..8].copy_from_slice(&seq.to_be_bytes());
            hdr[8..12].copy_from_slice(&0u32.to_be_bytes());
            send.write_all(&hdr).await?;
        }
    }
    Ok(())
}

pub async fn read_stripe_frame(recv: &mut RecvStream) -> Result<Option<StripeFrame>> {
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
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| anyhow!("read stripe frame payload ({}B): {}", len, e))?;
    Ok(Some(StripeFrame::Chunk {
        seq,
        data: Bytes::from(buf),
    }))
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

/// Client-side hub routing incoming secondary uni-streams to the owning TCP relay task.
pub struct StripeHub {
    next_uid: AtomicU64,
    streams: StdMutex<HashMap<u64, mpsc::Sender<StripeFrame>>>,
}

impl StripeHub {
    pub fn new() -> Self {
        let seed: u64 = rand::random::<u64>() & 0x00ff_ffff_ffff_0000;
        Self {
            next_uid: AtomicU64::new(seed.max(1)),
            streams: StdMutex::new(HashMap::new()),
        }
    }

    pub fn register(&self) -> (u64, mpsc::Receiver<StripeFrame>) {
        let uid = self.next_uid.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(64);
        self.streams.lock().unwrap().insert(uid, tx);
        (uid, rx)
    }

    pub fn unregister(&self, uid: u64) {
        self.streams.lock().unwrap().remove(&uid);
    }

    pub fn lookup(&self, uid: u64) -> Option<mpsc::Sender<StripeFrame>> {
        self.streams.lock().unwrap().get(&uid).cloned()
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
                    let Some(tx) = hub_c.lookup(uid) else {
                        let _ = recv.stop(VarInt::from_u32(0));
                        return;
                    };
                    while let Ok(Some(frame)) = read_stripe_frame(&mut recv).await {
                        if tx.send(frame).await.is_err() {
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

/// Client-side bidirectional relay for a multipath-striped stream.
/// Upstream (TCP -> QUIC) goes raw over primary `q_send`;
/// Downstream reads primary `q_recv` and secondary `sec_rx` independently with per-path
/// backpressure when the reorder buffer grows past `REORDER_PAUSE_BYTES` (8 MiB), preventing
/// fast-path starvation and memory blowup without ever aborting the stream.
pub async fn relay_bidi_mp_client(
    tcp: tokio::net::TcpStream,
    mut q_send: SendStream,
    mut q_recv: RecvStream,
    stream_bytes: Option<Arc<AtomicUsize>>,
    uplink: Option<Arc<crate::uplink::UplinkLimiter>>,
    hub: Arc<StripeHub>,
    uid: u64,
    mut sec_rx: mpsc::Receiver<StripeFrame>,
) {
    let (mut tcp_r, mut tcp_w) = tcp.into_split();
    let tx_bytes = stream_bytes.clone();
    let rx_bytes = stream_bytes;

    let t2q = async move {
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
                                tokio::select! {
                                    _ = lim.acquire(len) => {}
                                    _ = q_send.stopped() => break,
                                }
                            }
                            if q_send.write_chunk(chunk).await.is_err() {
                                break;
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
        loop {
            match read_stripe_frame(&mut q_recv).await {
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

    let q2t = async move {
        let mut reorder = ReorderBuffer::new();
        let mut p_done = false;
        let mut s_done = false;
        let mut last_p_seq: u64 = 0;
        let mut last_s_seq: u64 = 0;

        loop {
            if p_done && s_done {
                break;
            }
            let over_hi = reorder.pending_bytes() >= REORDER_PAUSE_BYTES;
            let mut pause_p = over_hi && last_p_seq > reorder.next_seq().saturating_add(8);
            let mut pause_s = over_hi && last_s_seq > reorder.next_seq().saturating_add(8);
            if pause_p && pause_s {
                if last_p_seq <= last_s_seq {
                    pause_p = false;
                } else {
                    pause_s = false;
                }
            }
            if p_done && pause_s {
                pause_s = false;
            }
            if s_done && pause_p {
                pause_p = false;
            }

            let frame = tokio::select! {
                opt = p_rx.recv(), if !p_done && !pause_p => {
                    match opt {
                        Some(f) => {
                            if let StripeFrame::Chunk { seq, .. } = &f {
                                last_p_seq = last_p_seq.max(*seq);
                            }
                            f
                        }
                        None => {
                            p_done = true;
                            if reorder.is_eof() {
                                let _ = tcp_w.shutdown().await;
                                break;
                            }
                            continue;
                        }
                    }
                }
                opt = sec_rx.recv(), if !s_done && !pause_s => {
                    match opt {
                        Some(f) => {
                            if let StripeFrame::Chunk { seq, .. } = &f {
                                last_s_seq = last_s_seq.max(*seq);
                            }
                            f
                        }
                        None => {
                            s_done = true;
                            continue;
                        }
                    }
                }
            };

            let (ready, eof) = match reorder.push(frame) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("WARN mp-stripe reorder error (uid={}): {:#}", uid, e);
                    break;
                }
            };
            let mut failed = false;
            for chunk in ready {
                let len = chunk.len();
                if tcp_w.write_all(&chunk).await.is_err() {
                    failed = true;
                    break;
                }
                if let Some(c) = &rx_bytes {
                    c.fetch_add(len, Ordering::Relaxed);
                }
            }
            if failed {
                break;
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
// Server-side Group Registry & Min-ETA Downlink Striping Scheduler
// ============================================================================

#[derive(Debug, Clone, Copy)]
pub struct ServerPathSnapshot {
    pub rtt_ms: f64,
    pub rate_bps: f64,
    pub loss_rate: f64,
    pub queued_bytes: usize,
    pub backlog_ms: f64,
}

impl ServerPathSnapshot {
    pub fn effective_bps(&self) -> f64 {
        let loss_factor = (1.0 - 3.0 * self.loss_rate).clamp(0.15, 1.0);
        (self.rate_bps * loss_factor).max(5_000_000.0)
    }

    /// Predicted delivery time (ms) for sending `chunk_len` bytes down this path,
    /// combining RTT, virtual drain backlog (accounting for QUIC's internal send buffer),
    /// channel-queued bytes, BBR/measured TX rate, and real downlink loss.
    pub fn eta_ms(&self, chunk_len: usize) -> f64 {
        let eff_bps = self.effective_bps();
        let tx_ms = ((self.queued_bytes + chunk_len) as f64 * 8.0 / eff_bps) * 1000.0;
        self.rtt_ms.max(1.0) + self.backlog_ms + tx_ms
    }
}

/// Choose between primary (0) and secondary (1) path given their snapshots and channel availability.
/// Returns `true` to send on primary, `false` to send on secondary.
pub fn pick_stripe_path(
    primary: ServerPathSnapshot,
    secondary: ServerPathSnapshot,
    primary_has_cap: bool,
    secondary_has_cap: bool,
    chunk_len: usize,
) -> bool {
    if primary_has_cap && !secondary_has_cap {
        return true;
    }
    if !primary_has_cap && secondary_has_cap {
        return false;
    }
    primary.eta_ms(chunk_len) <= secondary.eta_ms(chunk_len)
}

struct ServerPathInner {
    last_sample: Instant,
    prev_tx_bytes: u64,
    prev_sent_pkts: u64,
    prev_lost_pkts: u64,
    ewma_tx_bps: f64,
    ewma_loss: f64,
    last_rtt_ms: f64,
    last_cwnd: u64,
    drain_deadline: Instant,
}

pub struct ServerPathStats {
    inner: StdMutex<ServerPathInner>,
    queued_bytes: AtomicUsize,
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
                ewma_tx_bps: 40_000_000.0,
                ewma_loss: 0.0,
                last_rtt_ms: rtt_ms,
                last_cwnd: s.path.cwnd.max(64 * 1024),
                drain_deadline: now,
            }),
            queued_bytes: AtomicUsize::new(0),
        }
    }

    pub fn add_queued(&self, n: usize) {
        self.queued_bytes.fetch_add(n, Ordering::Relaxed);
    }

    pub fn sub_queued(&self, n: usize) {
        self.queued_bytes.fetch_sub(n, Ordering::Relaxed);
    }

    /// Advance this path's virtual drain deadline when `bytes` are dispatched to it.
    /// Prevents a slightly lower-RTT path from monopolizing 100% of a flow while its
    /// internal 8 MiB QUIC send buffer absorbs chunks without blocking the mpsc channel.
    pub fn record_scheduled(&self, bytes: usize) {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        let cwnd_bps = (g.last_cwnd as f64 * 8.0) / (g.last_rtt_ms.max(1.0) / 1000.0);
        let rate_bps = g
            .ewma_tx_bps
            .max(cwnd_bps * 0.75)
            .clamp(5_000_000.0, 500_000_000.0);
        let loss_factor = (1.0 - 3.0 * g.ewma_loss).clamp(0.15, 1.0);
        let eff_bps = (rate_bps * loss_factor).max(5_000_000.0);
        let tx_dur = Duration::from_secs_f64((bytes as f64 * 8.0) / eff_bps);
        let max_deadline = now + Duration::from_millis(MAX_VIRTUAL_BACKLOG_MS);
        g.drain_deadline = (g.drain_deadline.max(now) + tx_dur).min(max_deadline);
    }

    pub fn snapshot(&self, conn: &Connection) -> ServerPathSnapshot {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        let dt = now.duration_since(g.last_sample).as_secs_f64();
        if dt >= 0.25 {
            let s = conn.stats();
            let d_tx = s.udp_tx.bytes.saturating_sub(g.prev_tx_bytes);
            let d_sent = s.path.sent_packets.saturating_sub(g.prev_sent_pkts);
            let d_lost = s.path.lost_packets.saturating_sub(g.prev_lost_pkts);
            g.prev_tx_bytes = s.udp_tx.bytes;
            g.prev_sent_pkts = s.path.sent_packets;
            g.prev_lost_pkts = s.path.lost_packets;
            g.last_sample = now;

            let rtt_ms = (s.path.rtt.as_secs_f64() * 1000.0).clamp(1.0, 2000.0);
            if dt >= 2.0 {
                // Stale idle path: adopt quinn's live smoothed RTT immediately so a
                // prior upload RTT spike does not linger and block striping's 50ms check.
                g.last_rtt_ms = rtt_ms;
            } else {
                g.last_rtt_ms = 0.7 * g.last_rtt_ms + 0.3 * rtt_ms;
            }
            g.last_cwnd = s.path.cwnd.max(32 * 1024);

            let inst_bps = (d_tx as f64 * 8.0) / dt;
            if inst_bps >= 2_000_000.0 {
                g.ewma_tx_bps = 0.65 * g.ewma_tx_bps + 0.35 * inst_bps;
            } else if dt >= 5.0 {
                // Gently relax stale idle bandwidth estimate toward a neutral 40 Mbps anchor.
                g.ewma_tx_bps = 0.85 * g.ewma_tx_bps + 0.15 * 40_000_000.0;
            }
            if d_sent >= 10 {
                let inst_loss = (d_lost as f64 / d_sent as f64).clamp(0.0, 1.0);
                g.ewma_loss = 0.70 * g.ewma_loss + 0.30 * inst_loss;
            } else if dt >= 2.0 {
                g.ewma_loss *= 0.85;
            }
        }
        let cwnd_bps = (g.last_cwnd as f64 * 8.0) / (g.last_rtt_ms / 1000.0);
        let rate_bps = g
            .ewma_tx_bps
            .max(cwnd_bps * 0.75)
            .clamp(5_000_000.0, 500_000_000.0);
        let backlog_ms = g
            .drain_deadline
            .saturating_duration_since(now)
            .as_secs_f64()
            * 1000.0;
        ServerPathSnapshot {
            rtt_ms: g.last_rtt_ms,
            rate_bps,
            loss_rate: g.ewma_loss,
            queued_bytes: self.queued_bytes.load(Ordering::Relaxed),
            backlog_ms,
        }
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
                w.upgrade()
                    .map_or(false, |a| now_ms.saturating_sub(a.load(Ordering::Relaxed)) <= BULK_IDLE_MS)
            })
            .count()
    }

    pub fn register(&self, group_id: [u8; GROUP_ID_LEN], conn: Connection) -> Arc<ServerPathStats> {
        let stable_id = conn.stable_id();
        let stats = Arc::new(ServerPathStats::new(&conn));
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

    pub fn pick_sibling(&self, group_id: [u8; GROUP_ID_LEN], my_stable_id: usize) -> Option<GroupPeer> {
        let mut map = self.groups.lock().unwrap();
        let list = map.get_mut(&group_id)?;
        list.retain(|p| p.conn.close_reason().is_none());
        list.iter()
            .find(|p| p.stable_id != my_stable_id)
            .cloned()
    }
}

/// Server-side bidirectional relay with adaptive Min-ETA downlink striping across sibling QUIC tunnels.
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
                    for c in &mut chunks[..n] {
                        if !c.is_empty() && tcp_w.write_all(c).await.is_err() {
                            let _ = q_recv.stop(VarInt::from_u32(0));
                            return;
                        }
                        *c = Bytes::new();
                    }
                }
                Err(_) => {
                    let _ = tcp_w.shutdown().await;
                    break;
                }
            }
        }
    };

    // Downlink: target TCP -> primary (+ optional secondary uni-stream once >256 KiB)
    let t2q = async move {
        let p_stats = primary_stats.unwrap_or_else(|| Arc::new(ServerPathStats::new(&primary_conn)));
        let (p_tx, mut p_rx) = mpsc::channel::<StripeFrame>(PATH_CHANNEL_CAP);
        let p_stats_w = p_stats.clone();
        let primary_writer = tokio::spawn(async move {
            let mut q_send = q_send;
            while let Some(frame) = p_rx.recv().await {
                let sz = match &frame {
                    StripeFrame::Chunk { data, .. } => data.len(),
                    StripeFrame::Eof { .. } => 0,
                };
                let res = write_stripe_frame(&mut q_send, &frame).await;
                if sz > 0 {
                    p_stats_w.sub_queued(sz);
                }
                if res.is_err() {
                    return;
                }
            }
            let _ = q_send.finish();
        });

        struct SecHandle {
            peer: GroupPeer,
            tx: mpsc::Sender<StripeFrame>,
            task: tokio::task::JoinHandle<()>,
            unhealthy_since: Option<Instant>,
        }
        let mut sec: Option<SecHandle> = None;
        let mut last_sec_try: Option<Instant> = None;
        let mut bulk_handle: Option<BulkActivityHandle> = None;

        let mut buf = BytesMut::with_capacity(COPY_BUF_SIZE);
        let mut seq: u64 = 0;
        let mut total_bytes: usize = 0;

        loop {
            if buf.capacity() < 8192 {
                buf.reserve(COPY_BUF_SIZE);
            }
            match tcp_r.read_buf(&mut buf).await {
                Ok(0) => {
                    let _ = p_tx.send(StripeFrame::Eof { seq }).await;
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

                    // Multi-thread adaptation: when >=2 bulk streams are concurrently active
                    // in this group (e.g. Speedtest / parallel downloads), dual-active per-stream
                    // scheduling already saturates both paths; skip per-stream striping to avoid
                    // cross-path reorder stalls and local burst dumps.
                    let single_bulk = group_id
                        .map_or(true, |gid| registry.active_bulk_count(gid) <= 1);

                    // Lazily open secondary uni-stream once stream crosses 256 KiB threshold
                    // and is the sole active bulk transfer, retrying every 2s if blocked.
                    let can_try_sec = sec.is_none()
                        && single_bulk
                        && total_bytes >= STRIPE_ACTIVATE_BYTES
                        && last_sec_try
                            .map_or(true, |t| t.elapsed().as_secs() >= SEC_RETRY_INTERVAL_SECS);
                    if can_try_sec {
                        last_sec_try = Some(Instant::now());
                        if let Some(gid) = group_id {
                            if let Some(sibling) =
                                registry.pick_sibling(gid, primary_conn.stable_id())
                            {
                                let ps = p_stats.snapshot(&primary_conn);
                                let ss = sibling.stats.snapshot(&sibling.conn);
                                let rtt_diff = (ps.rtt_ms - ss.rtt_ms).abs();
                                if rtt_diff <= max_sibling_rtt_diff_ms()
                                    && ss.loss_rate <= MAX_SIBLING_LOSS_RATE
                                {
                                    if let Ok(mut uni) = sibling.conn.open_uni().await {
                                        let mut hdr = [0u8; 9];
                                        hdr[0] = UNI_STRIPE_MAGIC;
                                        hdr[1..9].copy_from_slice(&uid.to_be_bytes());
                                        if uni.write_all(&hdr).await.is_ok() {
                                            let (s_tx, mut s_rx) =
                                                mpsc::channel::<StripeFrame>(PATH_CHANNEL_CAP);
                                            let s_stats_w = sibling.stats.clone();
                                            let task = tokio::spawn(async move {
                                                while let Some(frame) = s_rx.recv().await {
                                                    let sz = match &frame {
                                                        StripeFrame::Chunk { data, .. } => {
                                                            data.len()
                                                        }
                                                        StripeFrame::Eof { .. } => 0,
                                                    };
                                                    let res =
                                                        write_stripe_frame(&mut uni, &frame).await;
                                                    if sz > 0 {
                                                        s_stats_w.sub_queued(sz);
                                                    }
                                                    if res.is_err() {
                                                        return;
                                                    }
                                                }
                                                let _ = uni.finish();
                                            });
                                            sec = Some(SecHandle {
                                                peer: sibling,
                                                tx: s_tx,
                                                task,
                                                unhealthy_since: None,
                                            });
                                            eprintln!(
                                                "INFO mp-stripe opened secondary (uid={} p_rtt={:.0}ms s_rtt={:.0}ms diff={:.0}ms)",
                                                uid, ps.rtt_ms, ss.rtt_ms, rtt_diff
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }

                    let frame = StripeFrame::Chunk { seq, data: chunk };
                    seq += 1;

                    if let Some(ref mut s_handle) = sec {
                        let ps = p_stats.snapshot(&primary_conn);
                        let ss = s_handle.peer.stats.snapshot(&s_handle.peer.conn);
                        let conn_closed = s_handle.peer.conn.close_reason().is_some();
                        let close_rtt_diff = close_sibling_rtt_diff_ms(max_sibling_rtt_diff_ms());
                        let soft_unhealthy = ss.loss_rate > MAX_SIBLING_LOSS_RATE
                            || (ps.rtt_ms - ss.rtt_ms).abs() > close_rtt_diff;
                        let drop_sec = if conn_closed || !single_bulk {
                            true
                        } else if soft_unhealthy {
                            let since = *s_handle
                                .unhealthy_since
                                .get_or_insert_with(Instant::now);
                            since.elapsed() >= Duration::from_millis(SEC_UNHEALTHY_GRACE_MS)
                        } else {
                            s_handle.unhealthy_since = None;
                            false
                        };

                        if drop_sec {
                            let reason = if conn_closed {
                                "sibling_closed"
                            } else if !single_bulk {
                                "multi_bulk_yield"
                            } else {
                                "unhealthy"
                            };
                            eprintln!(
                                "INFO mp-stripe dropped secondary (uid={} reason={} p_rtt={:.0}ms s_rtt={:.0}ms loss={:.1}%)",
                                uid,
                                reason,
                                ps.rtt_ms,
                                ss.rtt_ms,
                                ss.loss_rate * 100.0
                            );
                            // Gracefully drop unhealthy secondary and finish on primary
                            if let Some(old) = sec.take() {
                                drop(old.tx);
                                tokio::spawn(async move {
                                    let _ = old.task.await;
                                });
                            }
                            p_stats.add_queued(len);
                            p_stats.record_scheduled(len);
                            if p_tx.send(frame).await.is_err() {
                                p_stats.sub_queued(len);
                                break;
                            }
                        } else {
                            let p_cap = p_tx.capacity() > 0;
                            let s_cap = s_handle.tx.capacity() > 0;
                            let use_primary = pick_stripe_path(ps, ss, p_cap, s_cap, len);
                            if use_primary {
                                p_stats.add_queued(len);
                                p_stats.record_scheduled(len);
                                if p_tx.send(frame).await.is_err() {
                                    p_stats.sub_queued(len);
                                    break;
                                }
                            } else {
                                s_handle.peer.stats.add_queued(len);
                                if let Err(send_err) = s_handle.tx.send(frame).await {
                                    // Secondary failed mid-stream: seamlessly resend chunk on primary!
                                    s_handle.peer.stats.sub_queued(len);
                                    let recovered = send_err.0;
                                    if let Some(old) = sec.take() {
                                        drop(old.tx);
                                        tokio::spawn(async move {
                                            let _ = old.task.await;
                                        });
                                    }
                                    p_stats.add_queued(len);
                                    p_stats.record_scheduled(len);
                                    if p_tx.send(recovered).await.is_err() {
                                        p_stats.sub_queued(len);
                                        break;
                                    }
                                } else {
                                    s_handle.peer.stats.record_scheduled(len);
                                }
                            }
                        }
                    } else {
                        p_stats.add_queued(len);
                        p_stats.record_scheduled(len);
                        if p_tx.send(frame).await.is_err() {
                            p_stats.sub_queued(len);
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }

        drop(p_tx);
        if let Some(s) = sec {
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

    #[test]
    fn min_eta_tilts_chunks_proportionally_to_faster_cleaner_path() {
        // v4: 140 Mbps, 0% loss, 330ms RTT vs v6: 70 Mbps, 5% loss, 345ms RTT.
        // Simulate real QUIC behavior where mpsc queued_bytes drains immediately to 0
        // and virtual backlog_ms tracks actual in-flight wire drain time.
        let mut v4_bl = 0.0f64;
        let mut v6_bl = 0.0f64;
        let mut v4_cnt = 0usize;
        let mut v6_cnt = 0usize;
        let chunk = 64 * 1024;

        for _ in 0..100 {
            let p4 = ServerPathSnapshot {
                rtt_ms: 330.0,
                rate_bps: 140_000_000.0,
                loss_rate: 0.0,
                queued_bytes: 0,
                backlog_ms: v4_bl,
            };
            let p6 = ServerPathSnapshot {
                rtt_ms: 345.0,
                rate_bps: 70_000_000.0,
                loss_rate: 0.05,
                queued_bytes: 0,
                backlog_ms: v6_bl,
            };
            if pick_stripe_path(p4, p6, true, true, chunk) {
                v4_cnt += 1;
                v4_bl += (chunk as f64 * 8.0 / p4.effective_bps()) * 1000.0;
            } else {
                v6_cnt += 1;
                v6_bl += (chunk as f64 * 8.0 / p6.effective_bps()) * 1000.0;
            }
        }
        assert!(
            v4_cnt > v6_cnt * 2,
            "faster cleaner path should carry >2x chunks (v4={}, v6={})",
            v4_cnt,
            v6_cnt
        );
        assert!(
            v6_cnt >= 15,
            "slower path should still contribute proportional share (v6={})",
            v6_cnt
        );
    }

    #[test]
    fn backpressure_immediately_spills_to_available_path() {
        let fast_full = ServerPathSnapshot {
            rtt_ms: 300.0,
            rate_bps: 150_000_000.0,
            loss_rate: 0.0,
            queued_bytes: 256 * 1024,
            backlog_ms: 0.0,
        };
        let slow_free = ServerPathSnapshot {
            rtt_ms: 340.0,
            rate_bps: 70_000_000.0,
            loss_rate: 0.02,
            queued_bytes: 0,
            backlog_ms: 0.0,
        };
        assert!(!pick_stripe_path(fast_full, slow_free, false, true, 65536));
        assert!(pick_stripe_path(fast_full, slow_free, true, false, 65536));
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
}
