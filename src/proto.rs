use anyhow::{anyhow, bail, Context, Result};
use bytes::{Bytes, BytesMut};
use quinn::congestion::BbrConfig;
use quinn::{MtuDiscoveryConfig, TransportConfig, VarInt};
use std::fs;
use std::io::IoSlice;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const ALPN_H3: &[u8] = b"h3";
pub const CTRL_MAGIC: [u8; 4] = [0x50, 0x45, 0x50, 0x01];
pub const CTRL_AUTH_OK: u8 = 0x00;
pub const CTRL_PING: u8 = 0x01;
pub const CTRL_PONG: u8 = 0x02;
pub const CTRL_PONG_STATS: u8 = 0x04;
/// Capability flag in bit 63 of `CTRL_PING` sequence number requesting `CTRL_PONG_STATS`.
/// Legacy servers echo the 8-byte seq verbatim under `CTRL_PONG`, keeping full
/// forward and backward wire compatibility with zero extra handshake RTT.
pub const PING_FLAG_WANT_STATS: u64 = 1u64 << 63;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PeerDownlinkStats {
    pub loss_rate: f64,
    #[allow(dead_code)]
    pub tx_mbps: f64,
}

pub fn encode_pong_stats(seq: u64, loss_rate: f64, tx_mbps: f64) -> [u8; 13] {
    let mut out = [0u8; 13];
    out[0] = CTRL_PONG_STATS;
    out[1..9].copy_from_slice(&seq.to_be_bytes());
    let loss_bps = (loss_rate.clamp(0.0, 1.0) * 10_000.0).round() as u16;
    let rate_x10 = (tx_mbps.clamp(0.0, 6553.5) * 10.0).round() as u16;
    out[9..11].copy_from_slice(&loss_bps.to_be_bytes());
    out[11..13].copy_from_slice(&rate_x10.to_be_bytes());
    out
}

pub fn decode_pong_stats_payload(payload: &[u8; 4]) -> PeerDownlinkStats {
    let loss_bps = u16::from_be_bytes([payload[0], payload[1]]);
    let rate_x10 = u16::from_be_bytes([payload[2], payload[3]]);
    PeerDownlinkStats {
        loss_rate: (loss_bps as f64 / 10_000.0).clamp(0.0, 1.0),
        tx_mbps: rate_x10 as f64 / 10.0,
    }
}

pub const STREAM_TCP_V4: u8 = 0x14;
pub const STREAM_TCP_V6: u8 = 0x16;

pub const PSK_LEN: usize = 32;
pub const COPY_BUF_SIZE: usize = 64 * 1024;
const READ_CHUNKS_MAX: usize = 16;

/// Tunnel-internal L4.5 QoS priorities (Quinn `SendStream::set_priority`):
/// - Control heartbeat/stats stream stays strictly above all data traffic.
/// - Newly opened TCP streams run interactive-high for their first 256 KiB (covering
///   TLS handshakes, HTTP/API calls, DNS-over-TCP, SSH, gaming, and video first frames)
///   so they preempt queued bulk download chunks inside Quinn's SendBuffer.
/// - Streams crossing 256 KiB demote to bulk priority (0) automatically.
pub const PRIO_CTRL: i32 = 100;
pub const PRIO_INTERACTIVE: i32 = 10;
pub const PRIO_BULK: i32 = 0;
pub const INTERACTIVE_BYTES_THRESHOLD: usize = 256 * 1024;

/// Prefer TLS 1.3 AES-128-GCM-SHA256 first to leverage ARMv8 hardware AES+PMULL
/// on MT7981B (10 rounds vs 14 for AES-256-GCM, avoiding software ChaCha20).
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    Arc::new(provider)
}

pub fn load_psk(path: &Path) -> Result<[u8; PSK_LEN]> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read PSK file {}", path.display()))?;
    let hex_str = raw.trim();
    if hex_str.len() != PSK_LEN * 2 {
        bail!(
            "PSK file must contain {} hex chars ({} bytes), got {}",
            PSK_LEN * 2,
            PSK_LEN,
            hex_str.len()
        );
    }
    let mut out = [0u8; PSK_LEN];
    for i in 0..PSK_LEN {
        out[i] = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16)
            .map_err(|_| anyhow!("invalid hex in PSK file at byte {}", i))?;
    }
    Ok(out)
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Server-side transport config: 1 MiB initial_window + 16 MiB send_window sustain
/// 400+ Mbps at 300ms RTT (>2x BDP per lane) while capping multi-stream userspace
/// SendBuffer peak RAM on 1 GB VPS hosts. `receive_window = 128 MiB` paired with
/// `2 MiB -> 16 MiB` monotonic per-stream receive-window auto-tuning prevents paused
/// upload streams from exhausting connection-level `MAX_DATA`.
pub fn build_transport_config() -> Arc<TransportConfig> {
    build_transport_config_inner(1372, 1024 * 1024, 16 * 1024 * 1024, 128 * 1024 * 1024)
}

/// Client-side transport config: 256 KiB initial_window + 2 MiB send_window per lane keeps
/// router RAM and WAN uplink queues shallow even across 4-6 pooled QUIC tunnels (paired with
/// dynamic delay-based `UplinkLimiter`). `receive_window = 96 MiB` paired with
/// `2 MiB -> 16 MiB` gentle monotonic per-stream auto-tuning (`+bytes_read/2`) keeps paused
/// background tabs bounded well inside 512 MB router RAM (no OOM, no `MAX_DATA` deadlock)
/// while active bulk downloads reach full 16 MiB within 5 RTTs for 400+ Mbps speed.
pub fn build_client_transport_config() -> Arc<TransportConfig> {
    build_transport_config_inner(1372, 256 * 1024, 2 * 1024 * 1024, 96 * 1024 * 1024)
}

/// Asymmetric IPv4 (IPv6-Up + 16B PEPA header, IPv4-Down) client transport config:
/// initial_mtu=1200 (+16B PEPA +48B IPv6/UDP = 1264 <= 1280 IPv6 min MTU),
/// upper_bound=1372 (hits exact 1400B 5G IPv4 PMTU on downstream with zero overhead;
/// IPv6 upstream = 1372 + 16 + 48 = 1436 <= 1440 5G IPv6 MTU).
pub fn build_asym_transport_config() -> Arc<TransportConfig> {
    build_transport_config_inner(1372, 256 * 1024, 2 * 1024 * 1024, 96 * 1024 * 1024)
}

fn build_transport_config_inner(
    mtu_upper: u16,
    initial_window: u64,
    send_window: u64,
    receive_window: u32,
) -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    let mut bbr = BbrConfig::default();
    bbr.initial_window(initial_window);
    cfg.congestion_controller_factory(Arc::new(bbr));
    // Initial per-stream receive window starts at 2 MiB and monotonically auto-scales
    // in patched quinn-proto up to 16 MiB (`<= receive_window / 8`) strictly as the
    // application reads data (`effective_stream_receive_window`): paused/background tabs
    // never monopolize RAM or connection MAX_DATA, while active bulk flows reach full
    // 16 MiB within 3 RTTs (400+ Mbps @ 300ms RTT).
    cfg.stream_receive_window(VarInt::from_u32(2 * 1024 * 1024));
    cfg.receive_window(VarInt::from_u32(receive_window));
    cfg.send_window(send_window);
    cfg.max_concurrent_bidi_streams(VarInt::from_u32(1024));
    cfg.max_concurrent_uni_streams(VarInt::from_u32(256));
    cfg.keep_alive_interval(Some(Duration::from_secs(10)));
    cfg.max_idle_timeout(Some(Duration::from_secs(25).try_into().unwrap()));
    cfg.initial_mtu(1200);
    let mut mtu_cfg = MtuDiscoveryConfig::default();
    mtu_cfg.upper_bound(mtu_upper);
    cfg.mtu_discovery_config(Some(mtu_cfg));
    Arc::new(cfg)
}

#[derive(Debug, Clone, Copy)]
pub enum RelayTarget {
    V4 {
        dst: Ipv4Addr,
        port: u16,
    },
    V6 {
        src: Ipv6Addr,
        dst: Ipv6Addr,
        port: u16,
    },
}

pub async fn write_relay_header<W: AsyncWrite + Unpin>(
    w: &mut W,
    target: RelayTarget,
) -> Result<()> {
    match target {
        RelayTarget::V4 { dst, port } => {
            let mut buf = [0u8; 7];
            buf[0] = STREAM_TCP_V4;
            buf[1..5].copy_from_slice(&dst.octets());
            buf[5..7].copy_from_slice(&port.to_be_bytes());
            w.write_all(&buf).await?;
        }
        RelayTarget::V6 { src, dst, port } => {
            let mut buf = [0u8; 35];
            buf[0] = STREAM_TCP_V6;
            buf[1..17].copy_from_slice(&src.octets());
            buf[17..33].copy_from_slice(&dst.octets());
            buf[33..35].copy_from_slice(&port.to_be_bytes());
            w.write_all(&buf).await?;
        }
    }
    Ok(())
}

pub async fn write_mp_relay_header<W: AsyncWrite + Unpin>(
    w: &mut W,
    uid: u64,
    target: RelayTarget,
) -> Result<()> {
    match target {
        RelayTarget::V4 { dst, port } => {
            let mut buf = [0u8; 15];
            buf[0] = crate::stripe::STREAM_MP_TCP_V4;
            buf[1..9].copy_from_slice(&uid.to_be_bytes());
            buf[9..13].copy_from_slice(&dst.octets());
            buf[13..15].copy_from_slice(&port.to_be_bytes());
            w.write_all(&buf).await?;
        }
        RelayTarget::V6 { src, dst, port } => {
            let mut buf = [0u8; 43];
            buf[0] = crate::stripe::STREAM_MP_TCP_V6;
            buf[1..9].copy_from_slice(&uid.to_be_bytes());
            buf[9..25].copy_from_slice(&src.octets());
            buf[25..41].copy_from_slice(&dst.octets());
            buf[41..43].copy_from_slice(&port.to_be_bytes());
            w.write_all(&buf).await?;
        }
    }
    Ok(())
}

pub async fn read_relay_header_ext<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<(RelayTarget, Option<u64>)> {
    let mut kind = [0u8; 1];
    r.read_exact(&mut kind).await?;
    match kind[0] {
        STREAM_TCP_V4 => {
            let mut buf = [0u8; 6];
            r.read_exact(&mut buf).await?;
            let dst = Ipv4Addr::from([buf[0], buf[1], buf[2], buf[3]]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok((RelayTarget::V4 { dst, port }, None))
        }
        STREAM_TCP_V6 => {
            let mut buf = [0u8; 34];
            r.read_exact(&mut buf).await?;
            let mut src_b = [0u8; 16];
            let mut dst_b = [0u8; 16];
            src_b.copy_from_slice(&buf[0..16]);
            dst_b.copy_from_slice(&buf[16..32]);
            let port = u16::from_be_bytes([buf[32], buf[33]]);
            Ok((
                RelayTarget::V6 {
                    src: Ipv6Addr::from(src_b),
                    dst: Ipv6Addr::from(dst_b),
                    port,
                },
                None,
            ))
        }
        crate::stripe::STREAM_MP_TCP_V4 => {
            let mut buf = [0u8; 14];
            r.read_exact(&mut buf).await?;
            let uid = u64::from_be_bytes(buf[0..8].try_into().unwrap());
            let dst = Ipv4Addr::from([buf[8], buf[9], buf[10], buf[11]]);
            let port = u16::from_be_bytes([buf[12], buf[13]]);
            Ok((RelayTarget::V4 { dst, port }, Some(uid)))
        }
        crate::stripe::STREAM_MP_TCP_V6 => {
            let mut buf = [0u8; 42];
            r.read_exact(&mut buf).await?;
            let uid = u64::from_be_bytes(buf[0..8].try_into().unwrap());
            let mut src_b = [0u8; 16];
            let mut dst_b = [0u8; 16];
            src_b.copy_from_slice(&buf[8..24]);
            dst_b.copy_from_slice(&buf[24..40]);
            let port = u16::from_be_bytes([buf[40], buf[41]]);
            Ok((
                RelayTarget::V6 {
                    src: Ipv6Addr::from(src_b),
                    dst: Ipv6Addr::from(dst_b),
                    port,
                },
                Some(uid),
            ))
        }
        other => bail!("unknown stream type: 0x{:02x}", other),
    }
}

/// Server-side single-lane bidirectional relay with JIT unsent-buffer pacing on bulk streams.
pub async fn relay_bidi_server_paced(
    tcp: tokio::net::TcpStream,
    q_send: quinn::SendStream,
    q_recv: quinn::RecvStream,
    conn: quinn::Connection,
) {
    relay_bidi_inner(tcp, q_send, q_recv, None, None, Some(conn)).await;
}

/// Compute server-side single-lane JIT unsent-buffer cap (`~55ms` of wire bytes + cwnd slack,
/// bounded to `256 KiB..2 MiB`). Mirrors `stripe.rs` so single-lane bulk downloads never stuff
/// 16 MiB of unsent backlog into Quinn's connection `SendBuffer`.
pub fn single_lane_unsent_cap_bytes(
    bbr_bw_bytes_per_sec: u64,
    cwnd: u64,
    bytes_in_flight: u64,
    rtt: Duration,
) -> u64 {
    let rate_bps = if bbr_bw_bytes_per_sec >= 250_000 {
        bbr_bw_bytes_per_sec as f64
    } else {
        let rtt_s = rtt.as_secs_f64().clamp(0.01, 2.0);
        (cwnd as f64 / rtt_s).max(250_000.0)
    };
    let rate_cap = (rate_bps * 0.055) as u64;
    let cwnd_slack = cwnd.saturating_sub(bytes_in_flight).min(1024 * 1024);
    rate_cap
        .max(256 * 1024)
        .max(cwnd_slack)
        .min(2 * 1024 * 1024)
}

async fn wait_for_single_lane_headroom(conn: &quinn::Connection, q_send: &mut quinn::SendStream) {
    loop {
        if conn.close_reason().is_some() {
            break;
        }
        let ps = conn.stats().path;
        let cap = single_lane_unsent_cap_bytes(
            ps.bbr_bw_bytes_per_sec,
            ps.cwnd,
            ps.bytes_in_flight,
            ps.rtt,
        );
        if ps.unsent_stream_bytes < cap {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(2)) => {}
            _ = q_send.stopped() => break,
        }
    }
}

/// Zero-overhead bidirectional relay.
/// When `stream_bytes` is provided, increments a per-stream relaxed atomic counter
/// so the 500ms telemetry task can classify busy vs idle streams with zero timers
/// and zero clock syscalls on the hot data path.
/// When `uplink` is provided (client side), applies dynamic delay-based uplink pacing
/// so bulk uploads backpressure local TCP instead of bloating WAN queues.
pub async fn relay_bidi_tracked(
    tcp: tokio::net::TcpStream,
    q_send: quinn::SendStream,
    q_recv: quinn::RecvStream,
    stream_bytes: Option<Arc<AtomicUsize>>,
    uplink: Option<Arc<crate::uplink::UplinkLimiter>>,
) {
    relay_bidi_inner(tcp, q_send, q_recv, stream_bytes, uplink, None).await;
}

async fn relay_bidi_inner(
    tcp: tokio::net::TcpStream,
    mut q_send: quinn::SendStream,
    mut q_recv: quinn::RecvStream,
    stream_bytes: Option<Arc<AtomicUsize>>,
    uplink: Option<Arc<crate::uplink::UplinkLimiter>>,
    pacing_conn: Option<quinn::Connection>,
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
                            } else if demoted {
                                if let Some(conn) = &pacing_conn {
                                    wait_for_single_lane_headroom(conn, &mut q_send).await;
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
                _ = q_send.stopped() => {
                    break;
                }
            }
        }
    };

    let q2t = async move {
        let mut chunks: [Bytes; READ_CHUNKS_MAX] = std::array::from_fn(|_| Bytes::new());
        loop {
            match q_recv.read_chunks(&mut chunks).await {
                Ok(None) => {
                    let _ = tcp_w.shutdown().await;
                    break;
                }
                Ok(Some(n)) => {
                    let mut idx = 0;
                    let mut offset = 0;
                    let mut failed = false;
                    while idx < n {
                        let mut slices: [IoSlice<'_>; READ_CHUNKS_MAX] =
                            [IoSlice::new(&[]); READ_CHUNKS_MAX];
                        let mut sc = 0;
                        for i in idx..n {
                            let s = if i == idx {
                                &chunks[i][offset..]
                            } else {
                                &chunks[i][..]
                            };
                            if !s.is_empty() {
                                slices[sc] = IoSlice::new(s);
                                sc += 1;
                            }
                        }
                        if sc == 0 {
                            break;
                        }
                        match tcp_w.write_vectored(&slices[..sc]).await {
                            Ok(0) | Err(_) => {
                                let _ = q_recv.stop(VarInt::from_u32(0));
                                failed = true;
                                break;
                            }
                            Ok(mut written) => {
                                if let Some(c) = &rx_bytes {
                                    c.fetch_add(written, Ordering::Relaxed);
                                }
                                while idx < n && written > 0 {
                                    let rem = chunks[idx].len() - offset;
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
                        }
                    }
                    for c in &mut chunks[..n] {
                        *c = Bytes::new();
                    }
                    if failed {
                        break;
                    }
                }
                Err(_) => {
                    let _ = tcp_w.shutdown().await;
                    break;
                }
            }
        }
    };

    tokio::join!(t2q, q2t);
}

pub fn parse_port_range(s: &str) -> Result<(u16, u16)> {
    if let Some((a, b)) = s.split_once('-') {
        let start: u16 = a.trim().parse().context("invalid start port")?;
        let end: u16 = b.trim().parse().context("invalid end port")?;
        if start == 0 || end < start {
            bail!("invalid port range: {}", s);
        }
        Ok((start, end))
    } else {
        let p: u16 = s.trim().parse().context("invalid port")?;
        if p == 0 {
            bail!("port cannot be 0");
        }
        Ok((p, p))
    }
}

pub fn parse_v6_prefix(s: &str) -> Result<(u128, u8)> {
    let (addr_str, len_str) = s
        .split_once('/')
        .ok_or_else(|| anyhow!("expected IPv6 CIDR like 2001:db8::/64, got {}", s))?;
    let addr: Ipv6Addr = addr_str.parse().context("invalid IPv6 prefix address")?;
    let prefix_len: u8 = len_str.parse().context("invalid IPv6 prefix length")?;
    if prefix_len > 128 {
        bail!("IPv6 prefix length > 128");
    }
    Ok((u128::from(addr), prefix_len))
}

pub fn v6_in_prefix(addr: Ipv6Addr, net: u128, prefix_len: u8) -> bool {
    if prefix_len == 0 {
        return true;
    }
    let mask = u128::MAX << (128 - prefix_len as u32);
    (u128::from(addr) & mask) == (net & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pong_stats_roundtrip_clamps_and_preserves_seq() {
        let seq = 42u64 | PING_FLAG_WANT_STATS;
        let pkt = encode_pong_stats(seq, 0.1357, 148.6);
        assert_eq!(pkt[0], CTRL_PONG_STATS);
        assert_eq!(u64::from_be_bytes(pkt[1..9].try_into().unwrap()), seq);
        let payload: [u8; 4] = pkt[9..13].try_into().unwrap();
        let dec = decode_pong_stats_payload(&payload);
        assert!((dec.loss_rate - 0.1357).abs() < 1e-4);
        assert!((dec.tx_mbps - 148.6).abs() < 0.11);

        let clamped = encode_pong_stats(1, 1.5, -5.0);
        let c_dec = decode_pong_stats_payload(&clamped[9..13].try_into().unwrap());
        assert!((c_dec.loss_rate - 1.0).abs() < 1e-6);
        assert_eq!(c_dec.tx_mbps, 0.0);
    }

    #[test]
    fn single_lane_unsent_cap_bounds_bulk_backlog_and_scales_with_rate() {
        // 100 Mbps (12.5 MB/s) steady -> ~687 KiB (55ms), well below 16 MiB send_window
        let cap_100m = single_lane_unsent_cap_bytes(
            12_500_000,
            3_750_000,
            3_750_000,
            Duration::from_millis(300),
        );
        assert!(cap_100m >= 650_000 && cap_100m <= 750_000, "got {}", cap_100m);

        // Very low rate floors at 256 KiB so BBR never goes app-limited
        let cap_low = single_lane_unsent_cap_bytes(
            500_000,
            64_000,
            64_000,
            Duration::from_millis(100),
        );
        assert_eq!(cap_low, 256 * 1024);

        // Gigabit rate clamps cleanly at 2 MiB
        let cap_1g = single_lane_unsent_cap_bytes(
            125_000_000,
            10_000_000,
            10_000_000,
            Duration::from_millis(50),
        );
        assert_eq!(cap_1g, 2 * 1024 * 1024);
    }
}
