use crate::asym::AsymServerSocket;
use crate::obfs::wrap_udp_socket;
use crate::proto::{
    build_transport_config, crypto_provider, ct_eq, encode_pong_stats, load_psk, parse_v6_prefix,
    read_relay_header_ext, relay_bidi_server_paced, v6_in_prefix, RelayTarget, ALPN_H3,
    CTRL_AUTH_OK, CTRL_MAGIC, CTRL_PING, CTRL_PONG, PING_FLAG_WANT_STATS, PRIO_CTRL,
    PRIO_INTERACTIVE, PSK_LEN,
};
use crate::sock::{bind_udp_socket, connect_tcp_v4, connect_tcp_v6_transparent};
use crate::stripe::{
    relay_bidi_mp_server, GroupRegistry, ServerPathStats, CTRL_JOIN_GROUP, GROUP_ID_LEN,
};
use anyhow::{anyhow, Context, Result};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, EndpointConfig, ServerConfig, VarInt};
use rustls::pki_types::CertificateDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::fs::{self, File};
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

#[derive(Debug)]
struct ReloadingCertResolver {
    cert_path: PathBuf,
    key_path: PathBuf,
    state: RwLock<CertState>,
}

#[derive(Debug)]
struct CertState {
    key: Arc<CertifiedKey>,
    cert_mtime: Option<SystemTime>,
    last_checked: Instant,
}

impl ReloadingCertResolver {
    fn new(cert_path: PathBuf, key_path: PathBuf) -> Result<Self> {
        let key = load_certified_key(&cert_path, &key_path)?;
        let cert_mtime = fs::metadata(&cert_path).ok().and_then(|m| m.modified().ok());
        Ok(Self {
            cert_path,
            key_path,
            state: RwLock::new(CertState {
                key,
                cert_mtime,
                last_checked: Instant::now(),
            }),
        })
    }

    fn maybe_reload(&self) -> Arc<CertifiedKey> {
        {
            let guard = self.state.read().unwrap();
            if guard.last_checked.elapsed() < Duration::from_secs(60) {
                return guard.key.clone();
            }
        }
        let mut guard = self.state.write().unwrap();
        if guard.last_checked.elapsed() < Duration::from_secs(60) {
            return guard.key.clone();
        }
        guard.last_checked = Instant::now();
        let mtime = fs::metadata(&self.cert_path).ok().and_then(|m| m.modified().ok());
        if mtime != guard.cert_mtime {
            match load_certified_key(&self.cert_path, &self.key_path) {
                Ok(new_key) => {
                    eprintln!("INFO reloaded TLS certificate from {}", self.cert_path.display());
                    guard.key = new_key;
                    guard.cert_mtime = mtime;
                }
                Err(e) => {
                    eprintln!("WARN failed to reload TLS certificate: {:#}", e);
                }
            }
        }
        guard.key.clone()
    }
}

impl ResolvesServerCert for ReloadingCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.maybe_reload())
    }
}

fn load_certified_key(cert_path: &Path, key_path: &Path) -> Result<Arc<CertifiedKey>> {
    let mut cert_reader = BufReader::new(
        File::open(cert_path).with_context(|| format!("open cert {}", cert_path.display()))?,
    );
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse PEM certificates")?;
    if certs.is_empty() {
        return Err(anyhow!("no certificates found in {}", cert_path.display()));
    }

    let mut key_reader = BufReader::new(
        File::open(key_path).with_context(|| format!("open key {}", key_path.display()))?,
    );
    let priv_key = rustls_pemfile::private_key(&mut key_reader)
        .context("parse PEM private key")?
        .ok_or_else(|| anyhow!("no private key found in {}", key_path.display()))?;

    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&priv_key)
        .map_err(|e| anyhow!("unsupported private key: {}", e))?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

pub struct ServerOpts {
    pub listen: SocketAddr,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub psk_file: PathBuf,
    pub allow_v6_prefix: String,
    pub obfs: bool,
}

pub async fn run_server(opts: ServerOpts) -> Result<()> {
    let psk = load_psk(&opts.psk_file)?;
    let (v6_net, v6_len) = parse_v6_prefix(&opts.allow_v6_prefix)?;
    let resolver = Arc::new(ReloadingCertResolver::new(opts.cert.clone(), opts.key.clone())?);

    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow!("build TLS13 server config: {}", e))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    tls_cfg.alpn_protocols = vec![ALPN_H3.to_vec()];
    tls_cfg.max_early_data_size = 0;

    let quic_tls = QuicServerConfig::try_from(tls_cfg)
        .map_err(|e| anyhow!("build QUIC server TLS config: {}", e))?;
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_tls));
    server_cfg.transport_config(build_transport_config());

    let only_v6 = if opts.listen.is_ipv6() { Some(false) } else { None };
    let udp_sock = bind_udp_socket(opts.listen, only_v6)?;
    let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let base_sock = wrap_udp_socket(udp_sock, &runtime, opts.obfs.then_some(&psk))?;
    let abstract_sock: Arc<dyn quinn::AsyncUdpSocket> =
        Arc::new(AsymServerSocket::new(base_sock, psk));
    let endpoint = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        Some(server_cfg),
        abstract_sock,
        runtime,
    )?;

    eprintln!(
        "INFO quic-pep server listening on {} allow_v6_prefix={} obfs={} asym_v4=ready mp_stripe=ready",
        opts.listen, opts.allow_v6_prefix, opts.obfs
    );

    let registry = Arc::new(GroupRegistry::new());
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(inc) = incoming else { break };
                let reg = registry.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(inc, psk, v6_net, v6_len, reg).await {
                        eprintln!("WARN connection closed with error: {:#}", e);
                    }
                });
            }
            _ = sigterm.recv() => {
                eprintln!("INFO received SIGTERM, shutting down server");
                break;
            }
            _ = tokio::signal::ctrl_c() => {
                eprintln!("INFO received SIGINT, shutting down server");
                break;
            }
        }
    }

    endpoint.close(VarInt::from_u32(0), b"");
    Ok(())
}

async fn handle_connection(
    incoming: quinn::Incoming,
    psk: [u8; PSK_LEN],
    v6_net: u128,
    v6_len: u8,
    registry: Arc<GroupRegistry>,
) -> Result<()> {
    let conn = incoming.await.context("QUIC handshake failed")?;
    let peer = conn.remote_address();

    let (mut ctrl_send, mut ctrl_recv) =
        match tokio::time::timeout(Duration::from_secs(5), conn.accept_bi()).await {
            Ok(Ok(s)) => s,
            _ => {
                conn.close(VarInt::from_u32(0), b"");
                return Ok(());
            }
        };
    let _ = ctrl_send.set_priority(PRIO_CTRL);

    let mut auth_buf = [0u8; 4 + PSK_LEN];
    match tokio::time::timeout(Duration::from_secs(3), ctrl_recv.read_exact(&mut auth_buf)).await {
        Ok(Ok(())) if auth_buf[..4] == CTRL_MAGIC && ct_eq(&auth_buf[4..], &psk) => {
            ctrl_send.write_all(&[CTRL_AUTH_OK]).await?;
            eprintln!("INFO authenticated QUIC client from {}", peer);
        }
        _ => {
            eprintln!("WARN unauthorized or probe connection from {}", peer);
            conn.close(VarInt::from_u32(0), b"");
            return Ok(());
        }
    }

    let path_stats_hb = Arc::new(ServerPathStats::new(&conn));
    let group_slot: Arc<std::sync::Mutex<Option<([u8; GROUP_ID_LEN], Arc<ServerPathStats>)>>> =
        Arc::new(std::sync::Mutex::new(None));
    let conn_hb = conn.clone();
    let reg_hb = registry.clone();
    let group_slot_hb = group_slot.clone();
    tokio::spawn(async move {
        let mut cmd = [0u8; 1];
        loop {
            match ctrl_recv.read_exact(&mut cmd).await {
                Ok(()) if cmd[0] == CTRL_PING => {
                    let mut seq_bytes = [0u8; 8];
                    if ctrl_recv.read_exact(&mut seq_bytes).await.is_err() {
                        break;
                    }
                    let seq = u64::from_be_bytes(seq_bytes);
                    if (seq & PING_FLAG_WANT_STATS) != 0 {
                        let (dl_loss, dl_mbps) = path_stats_hb.report_for_peer(&conn_hb);
                        let pong = encode_pong_stats(seq, dl_loss, dl_mbps);
                        if ctrl_send.write_all(&pong).await.is_err() {
                            break;
                        }
                    } else {
                        let mut pong = [0u8; 9];
                        pong[0] = CTRL_PONG;
                        pong[1..9].copy_from_slice(&seq_bytes);
                        if ctrl_send.write_all(&pong).await.is_err() {
                            break;
                        }
                    }
                }
                Ok(()) if cmd[0] == CTRL_JOIN_GROUP => {
                    let mut gid = [0u8; GROUP_ID_LEN];
                    if ctrl_recv.read_exact(&mut gid).await.is_err() {
                        break;
                    }
                    let stats = reg_hb.register_with_stats(
                        gid,
                        conn_hb.clone(),
                        path_stats_hb.clone(),
                    );
                    *group_slot_hb.lock().unwrap() = Some((gid, stats));
                    eprintln!(
                        "INFO mp-stripe joined group {:02x}{:02x} from {}",
                        gid[0], gid[1], peer
                    );
                }
                Ok(()) => {
                    conn_hb.close(VarInt::from_u32(0), b"");
                    break;
                }
                Err(_) => {
                    // Clean EOF (e.g. client draining old connection after make-before-break)
                    // or transport close; let existing streams finish and idle timeout clean up.
                    break;
                }
            }
        }
    });

    loop {
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                let c_ref = conn.clone();
                let reg_s = registry.clone();
                let g_snap = group_slot.lock().unwrap().clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        handle_relay_stream(send, recv, v6_net, v6_len, c_ref, g_snap, reg_s).await
                    {
                        eprintln!("WARN relay stream error: {:#}", e);
                    }
                });
            }
            Err(_) => break,
        }
    }

    if let Some((gid, _)) = group_slot.lock().unwrap().take() {
        registry.unregister(gid, conn.stable_id());
    }
    eprintln!("INFO client disconnected: {}", peer);
    Ok(())
}

async fn handle_relay_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    v6_net: u128,
    v6_len: u8,
    conn: quinn::Connection,
    group_info: Option<([u8; GROUP_ID_LEN], Arc<ServerPathStats>)>,
    registry: Arc<GroupRegistry>,
) -> Result<()> {
    let (target, mp_uid) =
        tokio::time::timeout(Duration::from_secs(5), read_relay_header_ext(&mut recv))
            .await
            .context("relay header timeout")??;
    let _ = send.set_priority(PRIO_INTERACTIVE);

    let dial_timeout = Duration::from_secs(4);
    let tcp_res = match target {
        RelayTarget::V4 { dst, port } => connect_tcp_v4(dst, port, dial_timeout)
            .await
            .with_context(|| format!("dial {}:{}", dst, port)),
        RelayTarget::V6 { src, dst, port } => {
            if !v6_in_prefix(src, v6_net, v6_len) {
                let _ = send.reset(VarInt::from_u32(1));
                let _ = recv.stop(VarInt::from_u32(1));
                return Err(anyhow!("rejected disallowed source IPv6 {}", src));
            }
            connect_tcp_v6_transparent(src, dst, port, dial_timeout)
                .await
                .with_context(|| format!("dial [{}]:{} (src {})", dst, port, src))
        }
    };

    match tcp_res {
        Ok(tcp) => {
            if let Some(uid) = mp_uid {
                let (gid, p_stats) = match group_info {
                    Some((g, s)) => (Some(g), Some(s)),
                    None => (None, None),
                };
                relay_bidi_mp_server(tcp, conn, p_stats, gid, registry, uid, send, recv).await;
            } else {
                // 0-RTT pipelining: begin bidirectional relay immediately; any pipelined
                // client bytes buffered after the header are forwarded right away.
                relay_bidi_server_paced(tcp, send, recv, conn).await;
            }
            Ok(())
        }
        Err(e) => {
            let _ = send.reset(VarInt::from_u32(1));
            let _ = recv.stop(VarInt::from_u32(1));
            Err(e)
        }
    }
}
