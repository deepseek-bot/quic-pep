use crate::proto::PSK_LEN;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{ready, Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

pub const PEPA_MAGIC: [u8; 4] = [0x50, 0x45, 0x50, 0x41]; // "PEPA"
pub const PEPA_HDR_LEN: usize = 16;

pub const KIND_PUNCH: u8 = 0x01;
pub const KIND_PUNCH_ACK: u8 = 0x02;
pub const KIND_UP_DATA: u8 = 0x03;
pub const KIND_PROBE_ECHO: u8 = 0x04;

const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const NO_PUNCH_ACK_SEQ: u16 = u16::MAX;

thread_local! {
    static ASYM_SEND_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(2048));
}

/// Fast 32-bit keyed authentication tag over the 12-byte PEPA prefix using PSK.
/// Prevents unauthorized spoofed punches or probe amplification.
#[inline]
pub fn compute_tag(psk: &[u8; PSK_LEN], prefix: &[u8; 12]) -> [u8; 4] {
    let mut h = 0x9e37_79b9_7f4a_7c15u64;
    for chunk in psk.chunks_exact(8) {
        let w = u64::from_le_bytes(chunk.try_into().unwrap());
        h ^= w;
        h = h.rotate_left(17).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    }
    let p0 = u64::from_le_bytes(prefix[0..8].try_into().unwrap());
    let p1 = u32::from_le_bytes(prefix[8..12].try_into().unwrap()) as u64;
    h ^= p0;
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= p1.wrapping_mul(0x94d0_49bb_1331_11eb);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    (h as u32).to_le_bytes()
}

#[inline]
pub fn encode_header(psk: &[u8; PSK_LEN], kind: u8, seq: u8, sid: [u8; 6]) -> [u8; PEPA_HDR_LEN] {
    let mut hdr = [0u8; PEPA_HDR_LEN];
    hdr[0..4].copy_from_slice(&PEPA_MAGIC);
    hdr[4] = kind;
    hdr[5] = seq;
    hdr[6..12].copy_from_slice(&sid);
    let prefix: [u8; 12] = hdr[0..12].try_into().unwrap();
    let tag = compute_tag(psk, &prefix);
    hdr[12..16].copy_from_slice(&tag);
    hdr
}

#[inline]
pub fn parse_header(psk: &[u8; PSK_LEN], buf: &[u8]) -> Option<(u8, u8, [u8; 6])> {
    if buf.len() < PEPA_HDR_LEN || buf[0..4] != PEPA_MAGIC {
        return None;
    }
    let prefix: [u8; 12] = buf[0..12].try_into().unwrap();
    let expected = compute_tag(psk, &prefix);
    // Constant-time 4-byte compare
    let mut diff = 0u8;
    for i in 0..4 {
        diff |= buf[12 + i] ^ expected[i];
    }
    if diff != 0 {
        return None;
    }
    let sid: [u8; 6] = buf[6..12].try_into().unwrap();
    Some((buf[4], buf[5], sid))
}

struct ServerSession {
    virtual_addr: SocketAddr,
    real_addr: SocketAddr,
    last_seen: Instant,
}

#[derive(Default)]
struct ServerAsymTable {
    by_session: HashMap<[u8; 6], ServerSession>,
    virtual_to_real: HashMap<SocketAddr, SocketAddr>,
}

impl ServerAsymTable {
    fn register_punch(&mut self, sid: [u8; 6], src: SocketAddr, now: Instant) -> bool {
        // Opportunistic prune of stale sessions
        if self.by_session.len() > 64 {
            let mut dead_v = Vec::new();
            self.by_session.retain(|_, s| {
                let alive = now.duration_since(s.last_seen) < SESSION_IDLE_TIMEOUT;
                if !alive {
                    dead_v.push(s.virtual_addr);
                }
                alive
            });
            for v in dead_v {
                self.virtual_to_real.remove(&v);
            }
        }

        if let Some(entry) = self.by_session.get_mut(&sid) {
            let rotated = entry.real_addr != src;
            entry.real_addr = src;
            entry.last_seen = now;
            if entry.virtual_addr != src {
                self.virtual_to_real.insert(entry.virtual_addr, src);
            } else {
                self.virtual_to_real.remove(&entry.virtual_addr);
            }
            rotated
        } else {
            self.by_session.insert(
                sid,
                ServerSession {
                    virtual_addr: src,
                    real_addr: src,
                    last_seen: now,
                },
            );
            false
        }
    }

    fn lookup_virtual(&mut self, sid: &[u8; 6], now: Instant) -> Option<SocketAddr> {
        let entry = self.by_session.get_mut(sid)?;
        entry.last_seen = now;
        Some(entry.virtual_addr)
    }

    fn has_rotations(&self) -> bool {
        !self.virtual_to_real.is_empty()
    }

    fn has_native_v6_rotations(&self) -> bool {
        self.virtual_to_real.keys().any(is_native_v6)
    }

    fn map_tx_dest(&self, dst: SocketAddr) -> Option<SocketAddr> {
        if self.virtual_to_real.is_empty() {
            return None;
        }
        self.virtual_to_real.get(&dst).copied()
    }
}

#[inline]
fn is_native_v6(addr: &SocketAddr) -> bool {
    match addr {
        SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().is_none(),
        SocketAddr::V4(_) => false,
    }
}

/// Server-side transparent AsyncUdpSocket wrapper:
/// - Passes normal direct QUIC packets untouched (100% backwards compatible)
/// - Handles PEPA PUNCH (records client's punched IPv4 CGNAT addr & replies PUNCH_ACK)
/// - Handles PEPA PROBE_ECHO (echoes back for client's 6-packet Direct recovery probe)
/// - Unwraps PEPA UP_DATA arriving over IPv6 and feeds it to quinn with the punched IPv4 virtual_addr
/// - Rewrites downstream Transmit destinations when a session rotates its IPv4 NAT port (zero BBR cwnd reset!)
pub struct AsymServerSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    psk: [u8; PSK_LEN],
    table: StdMutex<ServerAsymTable>,
    has_rotated: AtomicBool,
    has_v6_rotated: AtomicBool,
}

impl fmt::Debug for AsymServerSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsymServerSocket")
            .field("inner", &self.inner)
            .finish()
    }
}

impl AsymServerSocket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, psk: [u8; PSK_LEN]) -> Self {
        Self {
            inner,
            psk,
            table: StdMutex::new(ServerAsymTable::default()),
            has_rotated: AtomicBool::new(false),
            has_v6_rotated: AtomicBool::new(false),
        }
    }

    #[inline]
    fn sync_rotation_flags(&self, table: &ServerAsymTable) {
        self.has_rotated
            .store(table.has_rotations(), Ordering::Release);
        self.has_v6_rotated
            .store(table.has_native_v6_rotations(), Ordering::Release);
    }

    fn send_ctrl(&self, dst: SocketAddr, pkt: &[u8]) {
        let tx = Transmit {
            destination: dst,
            ecn: None,
            contents: pkt,
            segment_size: None,
            src_ip: None,
        };
        let _ = self.inner.try_send(&tx);
    }
}

impl AsyncUdpSocket for AsymServerSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        // Lock-free fast path: skip Mutex entirely when no session has rotated its NAT
        // port, or when transmitting to a native IPv6 peer while only IPv4 NAT ports rotated.
        if self.has_rotated.load(Ordering::Acquire)
            && (!is_native_v6(&transmit.destination)
                || self.has_v6_rotated.load(Ordering::Acquire))
        {
            let mapped = self.table.lock().unwrap().map_tx_dest(transmit.destination);
            if let Some(real_dst) = mapped {
                let rewritten = Transmit {
                    destination: real_dst,
                    ecn: transmit.ecn,
                    contents: transmit.contents,
                    segment_size: transmit.segment_size,
                    src_ip: None,
                };
                return self.inner.try_send(&rewritten);
            }
        }
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let n = ready!(self.inner.poll_recv(cx, bufs, meta))?;
            let mut out = 0usize;
            let now = Instant::now();

            for i in 0..n {
                let len = meta[i].len.min(bufs[i].len());
                let stride = meta[i].stride;
                let src = meta[i].addr;

                if len >= PEPA_HDR_LEN {
                    if let Some((kind, seq, sid)) = parse_header(&self.psk, &bufs[i][..len]) {
                        match kind {
                            KIND_PUNCH => {
                                let rotated = {
                                    let mut tbl = self.table.lock().unwrap();
                                    let r = tbl.register_punch(sid, src, now);
                                    self.sync_rotation_flags(&tbl);
                                    r
                                };
                                let ack = encode_header(&self.psk, KIND_PUNCH_ACK, seq, sid);
                                self.send_ctrl(src, &ack);
                                if rotated {
                                    eprintln!("INFO asym-v4 NAT port rotated for sid={:02x}{:02x} -> {}", sid[0], sid[1], src);
                                } else {
                                    eprintln!("INFO asym-v4 punch registered sid={:02x}{:02x} addr={}", sid[0], sid[1], src);
                                }
                                continue;
                            }
                            KIND_PROBE_ECHO => {
                                let mut echo = [0u8; PEPA_HDR_LEN];
                                echo.copy_from_slice(&bufs[i][..PEPA_HDR_LEN]);
                                self.send_ctrl(src, &echo);
                                continue;
                            }
                            KIND_UP_DATA => {
                                let Some(virtual_addr) = self.table.lock().unwrap().lookup_virtual(&sid, now) else {
                                    continue;
                                };
                                // Strip 16-byte PEPA header in-place (handle GRO coalesced segments if any)
                                let (new_len, new_stride) = strip_pepa_in_place(&mut bufs[i][..len], stride);
                                if new_len == 0 {
                                    continue;
                                }
                                let mut m = meta[i];
                                m.addr = virtual_addr;
                                m.len = new_len;
                                m.stride = new_stride;
                                m.dst_ip = None; // critical: do not leak IPv6 dst_ip onto IPv4 virtual peer
                                if out != i {
                                    let (left, right) = bufs.split_at_mut(i);
                                    left[out][..new_len].copy_from_slice(&right[0][..new_len]);
                                }
                                meta[out] = m;
                                out += 1;
                                continue;
                            }
                            _ => {}
                        }
                    }
                }

                // Normal non-PEPA QUIC datagram: pass through untouched
                if out != i {
                    let (left, right) = bufs.split_at_mut(i);
                    left[out][..len].copy_from_slice(&right[0][..len]);
                    meta[out] = meta[i];
                }
                out += 1;
            }

            if out > 0 {
                return Poll::Ready(Ok(out));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// Strip PEPA_HDR_LEN bytes from each datagram segment in `buf` in-place.
fn strip_pepa_in_place(buf: &mut [u8], stride: usize) -> (usize, usize) {
    let len = buf.len();
    if stride > PEPA_HDR_LEN && stride < len {
        let mut write_off = 0usize;
        let mut read_off = 0usize;
        let new_stride = stride - PEPA_HDR_LEN;
        while read_off < len {
            let end = (read_off + stride).min(len);
            if end - read_off <= PEPA_HDR_LEN {
                break;
            }
            let payload_len = (end - read_off) - PEPA_HDR_LEN;
            buf.copy_within(read_off + PEPA_HDR_LEN..end, write_off);
            write_off += payload_len;
            read_off = end;
        }
        (write_off, new_stride)
    } else if len > PEPA_HDR_LEN {
        let payload_len = len - PEPA_HDR_LEN;
        buf.copy_within(PEPA_HDR_LEN..len, 0);
        (payload_len, payload_len)
    } else {
        (0, 0)
    }
}

struct V4RxState {
    cur: Arc<dyn AsyncUdpSocket>,
    pending: Option<Arc<dyn AsyncUdpSocket>>,
    prev: Option<Arc<dyn AsyncUdpSocket>>,
    waker: Option<Waker>,
}

/// Send a single authenticated `KIND_PUNCH` packet on `sock` (automatically honoring any
/// `--obfs` wrapper), awaiting socket writability once if a freshly bound non-blocking fd
/// returns `WouldBlock`.
pub async fn send_punch_async(
    sock: &Arc<dyn AsyncUdpSocket>,
    psk: &[u8; PSK_LEN],
    sid: [u8; 6],
    server_v4: SocketAddr,
    seq: u8,
) -> io::Result<()> {
    let pkt = encode_header(psk, KIND_PUNCH, seq, sid);
    let tx = Transmit {
        destination: server_v4,
        ecn: None,
        contents: &pkt,
        segment_size: None,
        src_ip: None,
    };
    match sock.try_send(&tx) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e),
    }
    let mut poller = sock.clone().create_io_poller();
    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await?;
    sock.try_send(&tx)
}

/// Client-side asymmetric AsyncUdpSocket:
/// - ALL QUIC upstream datagrams are wrapped with 16-byte PEPA UP_DATA and sent via IPv6
/// - ALL QUIC downstream datagrams arrive directly over IPv4 on the punched socket (full GRO)
/// - Supports confirmed Make-Before-Break IPv4 NAT port rotation (`stage -> PUNCH_ACK -> commit`,
///   or `abort` keeping `cur` intact if the new punch is dropped/blocked)
pub struct AsymClientSocket {
    psk: [u8; PSK_LEN],
    session_id: [u8; 6],
    server_v6: SocketAddr,
    v6_up: Arc<dyn AsyncUdpSocket>,
    v4_rx: StdMutex<V4RxState>,
    last_punch_ack_seq: AtomicU16,
    punch_ack_notify: Arc<Notify>,
}

impl fmt::Debug for AsymClientSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsymClientSocket")
            .field("server_v6", &self.server_v6)
            .finish()
    }
}

impl AsymClientSocket {
    pub fn new(
        psk: [u8; PSK_LEN],
        session_id: [u8; 6],
        server_v6: SocketAddr,
        v6_up: Arc<dyn AsyncUdpSocket>,
        initial_v4: Arc<dyn AsyncUdpSocket>,
    ) -> Self {
        Self {
            psk,
            session_id,
            server_v6,
            v6_up,
            v4_rx: StdMutex::new(V4RxState {
                cur: initial_v4,
                pending: None,
                prev: None,
                waker: None,
            }),
            last_punch_ack_seq: AtomicU16::new(NO_PUNCH_ACK_SEQ),
            punch_ack_notify: Arc::new(Notify::new()),
        }
    }

    pub fn session_id(&self) -> [u8; 6] {
        self.session_id
    }

    pub fn punch_ack_notify(&self) -> Arc<Notify> {
        self.punch_ack_notify.clone()
    }

    pub fn clear_punch_ack_seq(&self) {
        self.last_punch_ack_seq
            .store(NO_PUNCH_ACK_SEQ, Ordering::Release);
    }

    pub fn last_punch_ack_seq(&self) -> Option<u8> {
        let v = self.last_punch_ack_seq.load(Ordering::Acquire);
        (v <= u8::MAX as u16).then_some(v as u8)
    }

    /// Stage a newly bound IPv4 socket so `poll_recv` immediately receives its `KIND_PUNCH_ACK`
    /// and any early QUIC downstream packets without replacing the live `cur` NAT port yet.
    pub fn stage_rotation_v4(&self, new_v4: Arc<dyn AsyncUdpSocket>) {
        let waker = {
            let mut st = self.v4_rx.lock().unwrap();
            st.pending = Some(new_v4);
            st.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// Commit a confirmed rotation: promote `pending` -> `cur`, move old `cur` -> `prev` for drain.
    pub fn commit_rotation_v4(&self) -> bool {
        let (committed, waker) = {
            let mut st = self.v4_rx.lock().unwrap();
            if let Some(new_v4) = st.pending.take() {
                let old = std::mem::replace(&mut st.cur, new_v4);
                st.prev = Some(old);
                (true, st.waker.take())
            } else {
                (false, None)
            }
        };
        if let Some(w) = waker {
            w.wake();
        }
        committed
    }

    /// Abort an unconfirmed rotation: drop `pending` while keeping `cur` 100% untouched.
    pub fn abort_rotation_v4(&self) {
        self.v4_rx.lock().unwrap().pending = None;
    }

    pub fn clear_prev_v4(&self) {
        self.v4_rx.lock().unwrap().prev = None;
    }

    fn filter_punch_acks(
        &self,
        n: usize,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> usize {
        let mut out = 0usize;
        for i in 0..n {
            let len = meta[i].len.min(bufs[i].len());
            if len >= PEPA_HDR_LEN {
                if let Some((KIND_PUNCH_ACK, rseq, sid)) = parse_header(&self.psk, &bufs[i][..len]) {
                    if sid == self.session_id {
                        self.last_punch_ack_seq.store(rseq as u16, Ordering::Release);
                        self.punch_ack_notify.notify_waiters();
                        continue;
                    }
                }
            }
            if out != i {
                let (left, right) = bufs.split_at_mut(i);
                left[out][..len].copy_from_slice(&right[0][..len]);
                meta[out] = meta[i];
            }
            out += 1;
        }
        out
    }
}

impl AsyncUdpSocket for AsymClientSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.v6_up.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let hdr = encode_header(&self.psk, KIND_UP_DATA, 0, self.session_id);
        ASYM_SEND_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            let send_one = |seg: &[u8], buf: &mut Vec<u8>| -> io::Result<()> {
                buf.clear();
                buf.reserve(PEPA_HDR_LEN + seg.len());
                buf.extend_from_slice(&hdr);
                buf.extend_from_slice(seg);
                let tx = Transmit {
                    destination: self.server_v6,
                    ecn: None,
                    contents: buf,
                    segment_size: None,
                    src_ip: None,
                };
                self.v6_up.try_send(&tx)
            };

            if let Some(seg_size) = transmit.segment_size {
                if seg_size > 0 {
                    for chunk in transmit.contents.chunks(seg_size) {
                        send_one(chunk, &mut buf)?;
                    }
                    return Ok(());
                }
            }
            send_one(transmit.contents, &mut buf)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let (cur, pending, prev) = {
                let mut st = self.v4_rx.lock().unwrap();
                st.waker = Some(cx.waker().clone());
                (st.cur.clone(), st.pending.clone(), st.prev.clone())
            };

            match cur.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(n)) => {
                    let out = self.filter_punch_acks(n, bufs, meta);
                    if out > 0 {
                        return Poll::Ready(Ok(out));
                    }
                    continue;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }

            if let Some(pend) = pending {
                match pend.poll_recv(cx, bufs, meta) {
                    Poll::Ready(Ok(n)) => {
                        let out = self.filter_punch_acks(n, bufs, meta);
                        if out > 0 {
                            return Poll::Ready(Ok(out));
                        }
                        continue;
                    }
                    Poll::Ready(Err(_)) => {}
                    Poll::Pending => {}
                }
            }

            if let Some(p) = prev {
                match p.poll_recv(cx, bufs, meta) {
                    Poll::Ready(Ok(n)) => {
                        let out = self.filter_punch_acks(n, bufs, meta);
                        if out > 0 {
                            return Poll::Ready(Ok(out));
                        }
                        continue;
                    }
                    Poll::Ready(Err(_)) => {}
                    Poll::Pending => {}
                }
            }

            return Poll::Pending;
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.v4_rx.lock().unwrap().cur.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        self.v4_rx.lock().unwrap().cur.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// Independent 6-packet Direct IPv4 probe (crosses China Mobile's 5-packet upstream cutoff).
/// Returns true only if all 6 probes receive authenticated echoes from server_v4.
pub async fn probe_direct_v4(psk: [u8; PSK_LEN], server_v4: SocketAddr) -> bool {
    let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
        return false;
    };
    let mut sid = [0u8; 6];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut sid);
    let mut recv_buf = [0u8; 64];

    for seq in 0u8..6 {
        let pkt = encode_header(&psk, KIND_PROBE_ECHO, seq, sid);
        if sock.send_to(&pkt, server_v4).await.is_err() {
            return false;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
        let mut got = false;
        while tokio::time::Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(rem, sock.recv_from(&mut recv_buf)).await {
                Ok(Ok((n, _))) => {
                    if let Some((KIND_PROBE_ECHO, rseq, rsid)) = parse_header(&psk, &recv_buf[..n])
                    {
                        if rseq == seq && rsid == sid {
                            got = true;
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
        if !got {
            return false;
        }
        if seq < 5 {
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pepa_header_auth_and_tamper_rejection() {
        let psk = [0x5au8; PSK_LEN];
        let sid = [1, 2, 3, 4, 5, 6];
        let mut hdr = encode_header(&psk, KIND_PUNCH, 7, sid);
        assert_eq!(parse_header(&psk, &hdr), Some((KIND_PUNCH, 7, sid)));

        // Wrong PSK rejected
        let bad_psk = [0x5bu8; PSK_LEN];
        assert_eq!(parse_header(&bad_psk, &hdr), None);

        // Tampered byte rejected
        hdr[5] ^= 1;
        assert_eq!(parse_header(&psk, &hdr), None);
    }

    #[test]
    fn strip_pepa_single_and_gro_coalesced() {
        let psk = [0x11u8; PSK_LEN];
        let sid = [9, 8, 7, 6, 5, 4];
        let h = encode_header(&psk, KIND_UP_DATA, 0, sid);

        // Single datagram
        let mut single = Vec::new();
        single.extend_from_slice(&h);
        single.extend_from_slice(b"hello-quic");
        let slen = single.len();
        let (n, st) = strip_pepa_in_place(&mut single, slen);
        assert_eq!((n, st), (10, 10));
        assert_eq!(&single[..n], b"hello-quic");

        // GRO coalesced 2 segments of stride = 16 + 8 = 24
        let mut gro = Vec::new();
        gro.extend_from_slice(&h);
        gro.extend_from_slice(b"11111111");
        gro.extend_from_slice(&h);
        gro.extend_from_slice(b"22222222");
        let (n, st) = strip_pepa_in_place(&mut gro, 24);
        assert_eq!((n, st), (16, 8));
        assert_eq!(&gro[..n], b"1111111122222222");
    }

    #[test]
    fn server_table_preserves_virtual_addr_across_nat_rotation() {
        let mut t = ServerAsymTable::default();
        let now = Instant::now();
        let sid = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let a1: SocketAddr = "[::ffff:39.144.128.139]:25481".parse().unwrap();
        let a2: SocketAddr = "[::ffff:39.144.128.139]:25499".parse().unwrap();

        assert!(!t.register_punch(sid, a1, now));
        assert_eq!(t.lookup_virtual(&sid, now), Some(a1));
        assert_eq!(t.map_tx_dest(a1), None);

        // NAT port rotates to a2: virtual_addr stays a1, tx destination rewrites a1 -> a2
        assert!(t.register_punch(sid, a2, now));
        assert!(t.has_rotations());
        assert!(!t.has_native_v6_rotations());
        assert_eq!(t.lookup_virtual(&sid, now), Some(a1));
        assert_eq!(t.map_tx_dest(a1), Some(a2));

        // Rotating back to original port clears the rotation fast-path flag
        assert!(t.register_punch(sid, a1, now));
        assert!(!t.has_rotations());
        assert_eq!(t.map_tx_dest(a1), None);

        // Native IPv6 vs IPv4-mapped detection
        let native_v6: SocketAddr = "[2409:8d28::1]:443".parse().unwrap();
        assert!(is_native_v6(&native_v6));
        assert!(!is_native_v6(&a1));
        assert!(!is_native_v6(&"1.2.3.4:443".parse().unwrap()));
    }

    #[derive(Debug)]
    struct DummyUdpSocket(SocketAddr);

    #[derive(Debug)]
    struct DummyPoller;

    impl UdpPoller for DummyPoller {
        fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncUdpSocket for DummyUdpSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(DummyPoller)
        }
        fn try_send(&self, _transmit: &Transmit) -> io::Result<()> {
            Ok(())
        }
        fn poll_recv(
            &self,
            _cx: &mut Context,
            _bufs: &mut [IoSliceMut<'_>],
            _meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.0)
        }
    }

    #[test]
    fn client_rotation_abort_preserves_cur_and_commit_promotes_pending() {
        let psk = [0x33u8; PSK_LEN];
        let sid = [1, 2, 3, 4, 5, 6];
        let v6_srv: SocketAddr = "[::1]:443".parse().unwrap();
        let v6_sock: Arc<dyn AsyncUdpSocket> =
            Arc::new(DummyUdpSocket("[::1]:50000".parse().unwrap()));
        let orig_addr: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let bad_addr: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let good_addr: SocketAddr = "127.0.0.1:40003".parse().unwrap();

        let asym = AsymClientSocket::new(
            psk,
            sid,
            v6_srv,
            v6_sock,
            Arc::new(DummyUdpSocket(orig_addr)),
        );
        assert_eq!(asym.local_addr().unwrap(), orig_addr);
        assert_eq!(asym.last_punch_ack_seq(), None);

        // Stage a candidate that never gets PUNCH_ACK -> abort keeps orig_addr untouched
        asym.stage_rotation_v4(Arc::new(DummyUdpSocket(bad_addr)));
        assert_eq!(asym.local_addr().unwrap(), orig_addr);
        asym.abort_rotation_v4();
        assert_eq!(asym.local_addr().unwrap(), orig_addr);
        assert!(!asym.commit_rotation_v4());

        // Stage a candidate, simulate matching PUNCH_ACK(seq=7), commit promotes to good_addr
        asym.stage_rotation_v4(Arc::new(DummyUdpSocket(good_addr)));
        let mut ack_pkt = encode_header(&psk, KIND_PUNCH_ACK, 7, sid);
        let mut bufs = [IoSliceMut::new(&mut ack_pkt)];
        let mut metas = [RecvMeta {
            addr: "127.0.0.1:443".parse().unwrap(),
            len: PEPA_HDR_LEN,
            stride: PEPA_HDR_LEN,
            ecn: None,
            dst_ip: None,
        }];
        assert_eq!(asym.filter_punch_acks(1, &mut bufs, &mut metas), 0);
        assert_eq!(asym.last_punch_ack_seq(), Some(7));
        assert!(asym.commit_rotation_v4());
        assert_eq!(asym.local_addr().unwrap(), good_addr);

        asym.clear_punch_ack_seq();
        assert_eq!(asym.last_punch_ack_seq(), None);
        asym.clear_prev_v4();
    }
}
