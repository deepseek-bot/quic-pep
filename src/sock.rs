use anyhow::{Context, Result};
use socket2::{Domain, Protocol, SockAddr, Socket, TcpKeepalive, Type};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

const IP_TRANSPARENT: libc::c_int = 19;
const IPV6_TRANSPARENT: libc::c_int = 75;
const UDP_BUF_SIZE: usize = 8 * 1024 * 1024;
const TCP_BUF_SIZE: usize = 4 * 1024 * 1024;
/// LAN-facing TPROXY TCP buffer size: 512 KiB (doubled by Linux kernel to ~1 MiB)
/// sustains 800+ Mbps even at 5ms Wi-Fi jitter while preventing paused LAN clients
/// from absorbing 4-8 MiB per socket out of QUIC streams and exhausting router RAM / MAX_DATA.
const TPROXY_TCP_BUF_SIZE: usize = 512 * 1024;

fn set_sockopt_int(fd: libc::c_int, level: libc::c_int, name: libc::c_int, val: libc::c_int) -> io::Result<()> {
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            &val as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn tune_tcp(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = socket2::SockRef::from(stream);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = sock_ref.set_tcp_keepalive(&ka);
}

pub fn bind_udp_socket(addr: SocketAddr, only_v6: Option<bool>) -> Result<UdpSocket> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .context("failed to create UDP socket")?;
    if let Some(v6only) = only_v6 {
        sock.set_only_v6(v6only).context("failed to set IPV6_V6ONLY")?;
    }
    let _ = sock.set_reuse_address(true);
    if let Err(e) = sock.set_recv_buffer_size(UDP_BUF_SIZE) {
        eprintln!(
            "WARN UDP {} set_recv_buffer_size({}K) failed: {}",
            addr,
            UDP_BUF_SIZE / 1024,
            e
        );
    }
    if let Err(e) = sock.set_send_buffer_size(UDP_BUF_SIZE) {
        eprintln!(
            "WARN UDP {} set_send_buffer_size({}K) failed: {}",
            addr,
            UDP_BUF_SIZE / 1024,
            e
        );
    }
    sock.set_nonblocking(true)?;
    sock.bind(&SockAddr::from(addr))
        .with_context(|| format!("failed to bind UDP {}", addr))?;
    let actual_rx = sock.recv_buffer_size().unwrap_or(0);
    let actual_tx = sock.send_buffer_size().unwrap_or(0);
    if actual_rx < UDP_BUF_SIZE || actual_tx < UDP_BUF_SIZE {
        eprintln!(
            "WARN UDP {} buffer capped by OS (rx={}K tx={}K requested={}K)",
            addr,
            actual_rx / 1024,
            actual_tx / 1024,
            UDP_BUF_SIZE / 1024
        );
    }
    Ok(sock.into())
}

pub fn bind_tproxy_v4(addr: SocketAddrV4) -> Result<TcpListener> {
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
        .context("create IPv4 TPROXY socket")?;
    sock.set_reuse_address(true)?;
    set_sockopt_int(sock.as_raw_fd(), libc::SOL_IP, IP_TRANSPARENT, 1)
        .context("setsockopt IP_TRANSPARENT failed (need CAP_NET_ADMIN)")?;
    let _ = sock.set_recv_buffer_size(TPROXY_TCP_BUF_SIZE);
    let _ = sock.set_send_buffer_size(TPROXY_TCP_BUF_SIZE);
    sock.set_nonblocking(true)?;
    sock.bind(&SockAddr::from(addr))
        .with_context(|| format!("bind IPv4 TPROXY {}", addr))?;
    sock.listen(1024)?;
    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
}

pub fn bind_tproxy_v6(addr: SocketAddrV6) -> Result<TcpListener> {
    let sock = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))
        .context("create IPv6 TPROXY socket")?;
    sock.set_only_v6(true)?;
    sock.set_reuse_address(true)?;
    set_sockopt_int(sock.as_raw_fd(), libc::SOL_IPV6, IPV6_TRANSPARENT, 1)
        .context("setsockopt IPV6_TRANSPARENT failed (need CAP_NET_ADMIN)")?;
    let _ = sock.set_recv_buffer_size(TPROXY_TCP_BUF_SIZE);
    let _ = sock.set_send_buffer_size(TPROXY_TCP_BUF_SIZE);
    sock.set_nonblocking(true)?;
    sock.bind(&SockAddr::from(addr))
        .with_context(|| format!("bind IPv6 TPROXY {}", addr))?;
    sock.listen(1024)?;
    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
}

pub async fn connect_tcp_v4(dst: Ipv4Addr, port: u16, timeout: Duration) -> Result<TcpStream> {
    let target = SocketAddr::V4(SocketAddrV4::new(dst, port));
    let stream = tokio::time::timeout(timeout, TcpStream::connect(target))
        .await
        .context("IPv4 TCP connect timeout")??;
    tune_tcp(&stream);
    Ok(stream)
}

pub async fn connect_tcp_v6_transparent(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream> {
    let sock = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))
        .context("create outbound IPv6 socket")?;
    sock.set_only_v6(true)?;
    sock.set_reuse_address(true)?;
    set_sockopt_int(sock.as_raw_fd(), libc::SOL_IPV6, IPV6_TRANSPARENT, 1)
        .context("setsockopt IPV6_TRANSPARENT on outbound socket failed")?;
    let _ = sock.set_recv_buffer_size(TCP_BUF_SIZE);
    let _ = sock.set_send_buffer_size(TCP_BUF_SIZE);
    sock.set_nonblocking(true)?;

    let src_addr = SocketAddrV6::new(src, 0, 0, 0);
    sock.bind(&SockAddr::from(src_addr))
        .with_context(|| format!("bind transparent source IPv6 {}", src))?;

    let tokio_sock = tokio::net::TcpSocket::from_std_stream(sock.into());
    let dst_addr = SocketAddr::V6(SocketAddrV6::new(dst, port, 0, 0));
    let stream = tokio::time::timeout(timeout, tokio_sock.connect(dst_addr))
        .await
        .context("IPv6 transparent TCP connect timeout")??;
    tune_tcp(&stream);
    Ok(stream)
}
