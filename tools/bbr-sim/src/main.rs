// Virtual-time discrete-event QUIC bottleneck simulator for quinn-proto BBR verification.
//
// Combines "academic" bottleneck/queue/fairness checks (exact drop-tail BDP buffers,
// shallow-buffer drops, BBR vs Cubic coexistence, RTT jumps, BW step-downs) with
// real-world cross-border/cellular impairments (random downlink/uplink loss, explicit
// out-of-order packet reordering, timer jitter).
use bytes::{Bytes, BytesMut};
use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

trait Flow {
    fn start(&mut self, now: Instant);
    fn drive(&mut self, now: Instant, fwd: &mut Vec<BytesMut>, rev: &mut Vec<BytesMut>) -> u64;
    fn deliver(&mut self, now: Instant, data: BytesMut, to_server: bool);
    fn next_timeout(&mut self) -> Option<Instant>;
}

macro_rules! flow {
    ($m:ident, $q:ident) => {
        mod $m {
            use super::*;
            use $q::crypto::rustls::QuicClientConfig;
            use $q::*;

            struct Node {
                ep: Endpoint,
                conn: Option<(ConnectionHandle, Connection)>,
            }

            pub struct F {
                c: Node,
                s: Node,
                cfg: Option<ClientConfig>,
                stream: [Option<StreamId>; 2],
            }

            pub fn new(bbr: bool) -> F {
                let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
                let der = cert.cert.der().clone();
                let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
                    cert.signing_key.serialize_der().into(),
                );
                let mut tc = TransportConfig::default();
                tc.stream_receive_window(VarInt::from_u32(128 << 20))
                    .receive_window(VarInt::from_u32(1 << 30))
                    .send_window(128 << 20);
                if bbr {
                    tc.congestion_controller_factory(Arc::new(congestion::BbrConfig::default()));
                }
                let tc = Arc::new(tc);
                let mut sc = ServerConfig::with_single_cert(vec![der.clone()], key).unwrap();
                sc.transport_config(tc.clone());
                let mut roots = rustls::RootCertStore::empty();
                roots.add(der).unwrap();
                let cr = rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                let mut cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(cr).unwrap()));
                cfg.transport_config(tc);
                let e = Arc::new(EndpointConfig::default());
                F {
                    c: Node {
                        ep: Endpoint::new(e.clone(), None, true, None),
                        conn: None,
                    },
                    s: Node {
                        ep: Endpoint::new(e, Some(Arc::new(sc)), true, None),
                        conn: None,
                    },
                    cfg: Some(cfg),
                    stream: [None, None],
                }
            }

            impl Flow for F {
                fn start(&mut self, now: Instant) {
                    if let Some(cfg) = self.cfg.take() {
                        let saddr: SocketAddr = "127.0.0.1:2".parse().unwrap();
                        self.c.conn = Some(self.c.ep.connect(now, cfg, saddr, "localhost").unwrap());
                    }
                }

                fn drive(
                    &mut self,
                    now: Instant,
                    fwd: &mut Vec<BytesMut>,
                    rev: &mut Vec<BytesMut>,
                ) -> u64 {
                    let mut got = 0;
                    let mut tx = Vec::with_capacity(65536);
                    let [cs, ss] = &mut self.stream;
                    for (node, client) in [(&mut self.c, true), (&mut self.s, false)] {
                        let Some((ch, conn)) = node.conn.as_mut() else {
                            continue;
                        };
                        if conn.poll_timeout().is_some_and(|t| t <= now) {
                            conn.handle_timeout(now);
                        }
                        while let Some(e) = conn.poll_endpoint_events() {
                            if let Some(e) = node.ep.handle_event(*ch, e) {
                                conn.handle_event(e);
                            }
                        }
                        while conn.poll().is_some() {}
                        if client && !conn.is_handshaking() {
                            if cs.is_none() {
                                *cs = conn.streams().open(Dir::Uni);
                            }
                            if let Some(id) = *cs {
                                let chunk = Bytes::from_static(&[0u8; 65536]);
                                while conn.send_stream(id).write_chunks(&mut [chunk.clone()]).is_ok()
                                {
                                }
                            }
                        } else if !client {
                            if let Some(id) = conn.streams().accept(Dir::Uni) {
                                *ss = Some(id);
                            }
                            if let Some(id) = *ss {
                                let mut r = conn.recv_stream(id);
                                if let Ok(mut chunks) = r.read(false) {
                                    while let Ok(Some(c)) = chunks.next(usize::MAX) {
                                        got += c.bytes.len() as u64;
                                    }
                                    let _ = chunks.finalize();
                                };
                            }
                        }
                        loop {
                            tx.clear();
                            let Some(t) = conn.poll_transmit(now, 10, &mut tx) else {
                                break;
                            };
                            for d in tx[..t.size].chunks(t.segment_size.unwrap_or(t.size)) {
                                if client {
                                    fwd.push(BytesMut::from(d));
                                } else {
                                    rev.push(BytesMut::from(d));
                                }
                            }
                        }
                    }
                    got
                }

                fn deliver(&mut self, now: Instant, data: BytesMut, to_server: bool) {
                    let (node, from): (&mut Node, SocketAddr) = if to_server {
                        (&mut self.s, "127.0.0.1:1".parse().unwrap())
                    } else {
                        (&mut self.c, "127.0.0.1:2".parse().unwrap())
                    };
                    let mut buf = Vec::new();
                    match node.ep.handle(now, from, None, None, data, &mut buf) {
                        Some(DatagramEvent::NewConnection(i)) => {
                            node.conn = Some(node.ep.accept(i, now, &mut buf, None).unwrap());
                        }
                        Some(DatagramEvent::ConnectionEvent(_, e)) => {
                            if let Some(c) = node.conn.as_mut() {
                                c.1.handle_event(e);
                            }
                        }
                        _ => {}
                    }
                }

                fn next_timeout(&mut self) -> Option<Instant> {
                    [&mut self.c, &mut self.s]
                        .into_iter()
                        .filter_map(|n| n.conn.as_mut().and_then(|c| c.1.poll_timeout()))
                        .min()
                }
            }
        }
    };
}

flow!(stock, qstock);
flow!(old, qold);
flow!(mine, qmine);
flow!(fix2, qfix2);

#[derive(Clone)]
struct SimConfig {
    flows: Vec<String>,
    starts: Vec<f64>,
    mbit: f64,
    rate2: f64,
    rate2at: f64,
    rtt: f64,
    rtt2: f64,
    rtt2at: f64,
    buf_bdp: f64,
    access_mbit: f64,
    secs: f64,
    from: f64,
    jitter_us: u64,
    loss_pct: f64,
    loss_up_pct: f64,
    reorder_pct: f64,
    reorder_ms: f64,
    seed: u64,
    timeline_step: Option<usize>,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            flows: vec!["mine".into()],
            starts: vec![0.0],
            mbit: 100.0,
            rate2: 100.0,
            rate2at: 1e9,
            rtt: 200.0,
            rtt2: 200.0,
            rtt2at: 1e9,
            buf_bdp: 1.0,
            access_mbit: 1000.0,
            secs: 60.0,
            from: 30.0,
            jitter_us: 0,
            loss_pct: 0.0,
            loss_up_pct: 0.0,
            reorder_pct: 0.0,
            reorder_ms: 0.0,
            seed: 0x2545F4914F6CDD1D,
            timeline_step: None,
        }
    }
}

struct FlowStats {
    name: String,
    mbps: f64,
    qdrop_pct: f64,
    wire_loss_pct: f64,
    got_bins: Vec<u64>,
    qdrop_bins: Vec<u64>,
}

struct SimResult {
    flows: Vec<FlowStats>,
    mean_q_ms: f64,
    p95_q_ms: f64,
}

#[inline]
fn next_rand_u64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[inline]
fn rand_prob(state: &mut u64, pct: f64) -> bool {
    if pct <= 0.0 {
        return false;
    }
    let u = (next_rand_u64(state) >> 11) as f64 / ((1u64 << 53) as f64);
    u * 100.0 < pct
}

fn make_flow(name: &str) -> Box<dyn Flow> {
    match name {
        "stock" => Box::new(stock::new(true)),
        "cubic" => Box::new(stock::new(false)),
        "old" => Box::new(old::new(true)),
        "mine" => Box::new(mine::new(true)),
        "fix2" => Box::new(fix2::new(true)),
        other => panic!("unknown flow: {other}"),
    }
}

fn run_sim(cfg: &SimConfig) -> SimResult {
    let mut flows: Vec<Box<dyn Flow>> = cfg.flows.iter().map(|x| make_flow(x)).collect();
    let nf = flows.len();
    let base_rate = cfg.mbit * 1e6 / 8.0;
    let rate2 = cfg.rate2 * 1e6 / 8.0;
    // Physical router/base-station bottleneck buffer in bytes (computed from initial BDP)
    let buf_bytes = (cfg.buf_bdp * base_rate * cfg.rtt / 1000.0).max(15000.0);
    let access = cfg.access_mbit * 1e6 / 8.0;

    let t0 = Instant::now();
    let (mut now, mut link_free) = (t0, t0);
    let mut pre: BTreeMap<(Instant, u64), (usize, BytesMut)> = BTreeMap::new();
    let mut up: BTreeMap<(Instant, u64), (usize, BytesMut)> = BTreeMap::new();
    let mut down: BTreeMap<(Instant, u64), (usize, BytesMut)> = BTreeMap::new();
    let mut seq = 0u64;
    let mut last_norm_up = t0;
    let mut last_norm_down = t0;

    let bins = cfg.secs.ceil() as usize + 1;
    let mut got = vec![vec![0u64; bins]; nf];
    let mut sent = vec![vec![0u64; bins]; nf];
    let mut qdrop = vec![vec![0u64; bins]; nf];
    let mut wloss = vec![vec![0u64; bins]; nf];
    let mut q_samples_ms: Vec<f64> = Vec::new();
    let mut rng = cfg.seed;

    let (mut fwd, mut rev) = (Vec::new(), Vec::new());
    let mut access_free = vec![t0; nf];
    let mut due = vec![false; nf];
    let mut started = vec![false; nf];
    let mut wake: Vec<Option<(Instant, Instant)>> = vec![None; nf];

    while (now - t0).as_secs_f64() < cfg.secs {
        let el = (now - t0).as_secs_f64();
        let bin = (el as usize).min(bins - 1);
        let owd = Duration::from_secs_f64(
            if el >= cfg.rtt2at { cfg.rtt2 } else { cfg.rtt } / 2000.0,
        );

        for (i, f) in flows.iter_mut().enumerate() {
            let st = *cfg.starts.get(i).unwrap_or(&0.0);
            if !started[i] && el >= st {
                f.start(now);
                started[i] = true;
                due[i] = true;
            }
            if !(due[i] || wake[i].is_some_and(|w| w.1 <= now)) {
                continue;
            }
            due[i] = false;
            wake[i] = None;
            got[i][bin] += f.drive(now, &mut fwd, &mut rev);
            for d in fwd.drain(..) {
                access_free[i] = access_free[i].max(now)
                    + Duration::from_secs_f64(d.len() as f64 / access);
                seq += 1;
                pre.insert((access_free[i], seq), (i, d));
            }
            for d in rev.drain(..) {
                if rand_prob(&mut rng, cfg.loss_up_pct) {
                    continue;
                }
                let at = (now + owd).max(last_norm_down);
                last_norm_down = at;
                seq += 1;
                down.insert((at, seq), (i, d));
            }
        }

        let mut next = [
            up.keys().next().map(|k| k.0),
            down.keys().next().map(|k| k.0),
            pre.keys().next().map(|k| k.0),
        ]
        .into_iter()
        .flatten()
        .min();

        for (i, f) in flows.iter_mut().enumerate() {
            let st = *cfg.starts.get(i).unwrap_or(&0.0);
            let t = if !started[i] {
                Some(t0 + Duration::from_secs_f64(st))
            } else {
                match f.next_timeout() {
                    None => {
                        wake[i] = None;
                        None
                    }
                    Some(t) => {
                        if wake[i].map_or(true, |w| w.0 != t) {
                            let late = if cfg.jitter_us == 0 {
                                0
                            } else {
                                next_rand_u64(&mut rng) % cfg.jitter_us
                            };
                            wake[i] = Some((t, t.max(now) + Duration::from_micros(late)));
                        }
                        wake[i].map(|w| w.1)
                    }
                }
            };
            if let Some(t) = t {
                next = Some(next.map_or(t, |x| x.min(t)));
            }
        }

        let Some(next) = next else { break };
        now = next.max(now + Duration::from_micros(1));

        // Drop-tail bottleneck serviced strictly in arrival order
        while pre.first_key_value().is_some_and(|(k, _)| k.0 <= now) {
            let ((at_q, _), (i, d)) = pre.pop_first().unwrap();
            let q_el = (at_q - t0).as_secs_f64();
            let q_bin = (q_el as usize).min(bins - 1);
            let cur_rate = if q_el >= cfg.rate2at { rate2 } else { base_rate };
            let owd = Duration::from_secs_f64(
                if q_el >= cfg.rtt2at { cfg.rtt2 } else { cfg.rtt } / 2000.0,
            );
            sent[i][q_bin] += 1;
            let start = link_free.max(at_q);
            let qd = (start - at_q).as_secs_f64();
            if qd * cur_rate > buf_bytes {
                qdrop[i][q_bin] += 1;
                continue;
            }
            if q_el >= cfg.from {
                q_samples_ms.push(qd * 1000.0);
            }
            link_free = start + Duration::from_secs_f64(d.len() as f64 / cur_rate);

            // Independent random non-congestive wire loss (post-bottleneck)
            if rand_prob(&mut rng, cfg.loss_pct) {
                wloss[i][q_bin] += 1;
                continue;
            }

            // Explicit packet reordering (delayed packets overtake/fall behind without clamping)
            let base_at = (link_free + owd).max(last_norm_up);
            let at = if cfg.reorder_ms > 0.0 && rand_prob(&mut rng, cfg.reorder_pct) {
                base_at + Duration::from_secs_f64(cfg.reorder_ms / 1000.0)
            } else {
                last_norm_up = base_at;
                base_at
            };
            seq += 1;
            up.insert((at, seq), (i, d));
        }

        while up.first_key_value().is_some_and(|(k, _)| k.0 <= now) {
            let (_, (i, d)) = up.pop_first().unwrap();
            flows[i].deliver(now, d, true);
            due[i] = true;
        }
        while down.first_key_value().is_some_and(|(k, _)| k.0 <= now) {
            let (_, (i, d)) = down.pop_first().unwrap();
            flows[i].deliver(now, d, false);
            due[i] = true;
        }
    }

    let a = cfg.from as usize;
    let b = (cfg.secs as usize).min(bins - 1);
    let dur = (b.saturating_sub(a)).max(1) as f64;

    let mut flow_stats = Vec::with_capacity(nf);
    for i in 0..nf {
        let g: u64 = got[i][a..b].iter().sum();
        let se: u64 = sent[i][a..b].iter().sum();
        let dr: u64 = qdrop[i][a..b].iter().sum();
        let wl: u64 = wloss[i][a..b].iter().sum();
        flow_stats.push(FlowStats {
            name: cfg.flows[i].clone(),
            mbps: g as f64 * 8.0 / dur / 1e6,
            qdrop_pct: 100.0 * dr as f64 / se.max(1) as f64,
            wire_loss_pct: 100.0 * wl as f64 / se.max(1) as f64,
            got_bins: got[i].clone(),
            qdrop_bins: qdrop[i].clone(),
        });
    }

    let mean_q_ms = if q_samples_ms.is_empty() {
        0.0
    } else {
        q_samples_ms.iter().sum::<f64>() / q_samples_ms.len() as f64
    };
    let p95_q_ms = if q_samples_ms.is_empty() {
        0.0
    } else {
        q_samples_ms.sort_by(|x, y| x.partial_cmp(y).unwrap());
        q_samples_ms[(q_samples_ms.len() * 95 / 100).min(q_samples_ms.len() - 1)]
    };

    SimResult {
        flows: flow_stats,
        mean_q_ms,
        p95_q_ms,
    }
}

fn format_single(r: &SimResult) -> String {
    let f = &r.flows[0];
    format!(
        "{:5.1}M (qd {:4.1}%, q {:3.0}/{:3.0}ms)",
        f.mbps, f.qdrop_pct, r.mean_q_ms, r.p95_q_ms
    )
}

fn format_pair(r: &SimResult) -> String {
    format!(
        "{:4.1}/{:4.1}M (qd {:4.1}%, q {:3.0}ms)",
        r.flows[0].mbps, r.flows[1].mbps, r.flows[0].qdrop_pct, r.mean_q_ms
    )
}

fn run_variants_par<F>(variants: &[&str], make_cfg: F) -> Vec<SimResult>
where
    F: Fn(&str) -> SimConfig + Sync,
{
    std::thread::scope(|s| {
        let handles: Vec<_> = variants
            .iter()
            .map(|&v| {
                let cfg = make_cfg(v);
                s.spawn(move || run_sim(&cfg))
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

fn run_suite() {
    let variants = ["stock", "old", "mine", "fix2"];
    println!("# bbr-sim Two-Layer Protocol Matrix (stock vs old_110 vs mine_fix1 vs fix12)");
    println!();
    println!("| Scenario | stock (upstream) | old (`1.10` +13.6%) | mine (`1.25` Fix 1) | fix2 (Fix 1+2) |");
    println!("| :--- | :--- | :--- | :--- | :--- |");

    // 1. C1: Single flow, 100M / 200ms / 1 BDP
    let rs = run_variants_par(&variants, |v| SimConfig {
        flows: vec![v.into()], secs: 40.0, from: 15.0, ..Default::default()
    });
    println!("| **C1** 100M/200ms 1 BDP | {} |", rs.iter().map(format_single).collect::<Vec<_>>().join(" | "));

    // 2. C2: Single flow, 100M / 200ms / 0.25 BDP shallow buffer
    let rs = run_variants_par(&variants, |v| SimConfig {
        flows: vec![v.into()], buf_bdp: 0.25, secs: 40.0, from: 15.0, ..Default::default()
    });
    println!("| **C2** 0.25 BDP shallow | {} |", rs.iter().map(format_single).collect::<Vec<_>>().join(" | "));

    // 3. C3: Late joiner fairness (two identical flows, start 0s & 20s)
    let rs = run_variants_par(&variants, |v| SimConfig {
        flows: vec![v.into(), v.into()],
        starts: vec![0.0, 20.0],
        secs: 80.0,
        from: 40.0,
        jitter_us: 1000,
        ..Default::default()
    });
    println!("| **C3** 2x self late-join | {} |", rs.iter().map(format_pair).collect::<Vec<_>>().join(" | "));

    // 4. C4: vs Cubic, 1 BDP
    let rs = run_variants_par(&variants, |v| SimConfig {
        flows: vec![v.into(), "cubic".into()],
        starts: vec![0.0, 0.0],
        buf_bdp: 1.0,
        secs: 120.0,
        from: 60.0,
        jitter_us: 1000,
        ..Default::default()
    });
    println!("| **C4** vs Cubic 1 BDP | {} |", rs.iter().map(format_pair).collect::<Vec<_>>().join(" | "));

    // 5. C5: vs Cubic, 2 BDP
    let rs = run_variants_par(&variants, |v| SimConfig {
        flows: vec![v.into(), "cubic".into()],
        starts: vec![0.0, 0.0],
        buf_bdp: 2.0,
        secs: 120.0,
        from: 60.0,
        jitter_us: 1000,
        ..Default::default()
    });
    println!("| **C5** vs Cubic 2 BDP | {} |", rs.iter().map(format_pair).collect::<Vec<_>>().join(" | "));

    // 6. C6: RTT jump 50 -> 200ms at t=15s (report first 10s + steady 10..25s)
    let rs = run_variants_par(&variants, |v| SimConfig {
        flows: vec![v.into()],
        rtt: 50.0,
        rtt2: 200.0,
        rtt2at: 15.0,
        buf_bdp: 4.0, // 1 BDP at 200ms
        secs: 45.0,
        from: 25.0,
        ..Default::default()
    });
    let cols: Vec<String> = rs
        .iter()
        .map(|r| {
            let first5: u64 = r.flows[0].got_bins[15..20].iter().sum();
            let next5: u64 = r.flows[0].got_bins[20..25].iter().sum();
            format!(
                "{:4.1}/{:4.1}M → {:4.1}M",
                first5 as f64 * 8.0 / 5.0 / 1e6,
                next5 as f64 * 8.0 / 5.0 / 1e6,
                r.flows[0].mbps
            )
        })
        .collect();
    println!("| **C6** RTT jump 50→200ms | {} |", cols.join(" | "));

    // 7. C7: BW step-down 100M -> 50M at t=20s
    let rs = run_variants_par(&variants, |v| SimConfig {
        flows: vec![v.into()],
        mbit: 100.0,
        rate2: 50.0,
        rate2at: 20.0,
        buf_bdp: 1.0,
        secs: 50.0,
        from: 25.0,
        ..Default::default()
    });
    println!("| **C7** BW step 100→50M | {} |", rs.iter().map(format_single).collect::<Vec<_>>().join(" | "));

    // 8. C8: 5% random non-congestive loss (100M / 200ms)
    let rs = run_variants_par(&variants, |v| SimConfig {
        flows: vec![v.into()],
        loss_pct: 5.0,
        secs: 45.0,
        from: 15.0,
        ..Default::default()
    });
    println!("| **C8** 5% random loss | {} |", rs.iter().map(format_single).collect::<Vec<_>>().join(" | "));

    // 9. C9: 10% random non-congestive loss (the (1-loss)^k collapse test!)
    let rs = run_variants_par(&variants, |v| SimConfig {
        flows: vec![v.into()],
        loss_pct: 10.0,
        secs: 60.0,
        from: 20.0,
        ..Default::default()
    });
    println!("| **C9** 10% random loss | {} |", rs.iter().map(format_single).collect::<Vec<_>>().join(" | "));

    // 10. C10: 8% loss + 10% 140ms explicit reordering (S5_hell equivalent)
    let rs = run_variants_par(&variants, |v| SimConfig {
        flows: vec![v.into()],
        loss_pct: 8.0,
        reorder_pct: 10.0,
        reorder_ms: 140.0,
        secs: 60.0,
        from: 20.0,
        ..Default::default()
    });
    println!("| **C10** 8% loss + 140ms reo | {} |", rs.iter().map(format_single).collect::<Vec<_>>().join(" | "));

    // 11. C11: Bidirectional 3% down + 5% up ACK loss + 1ms timer jitter
    let rs = run_variants_par(&variants, |v| SimConfig {
        flows: vec![v.into()],
        loss_pct: 3.0,
        loss_up_pct: 5.0,
        jitter_us: 1000,
        secs: 45.0,
        from: 15.0,
        ..Default::default()
    });
    println!("| **C11** 3% dn + 5% up loss | {} |", rs.iter().map(format_single).collect::<Vec<_>>().join(" | "));

    // 12. C12: vs Cubic, 0.25 BDP shallow buffer (loss-aware inflight_hi fairness test)
    let rs = run_variants_par(&variants, |v| SimConfig {
        flows: vec![v.into(), "cubic".into()],
        starts: vec![0.0, 0.0],
        buf_bdp: 0.25,
        secs: 120.0,
        from: 60.0,
        jitter_us: 1000,
        ..Default::default()
    });
    println!("| **C12** vs Cubic 0.25 BDP | {} |", rs.iter().map(format_pair).collect::<Vec<_>>().join(" | "));

    // 13. C13: 2x self late-join, 0.25 BDP shallow buffer (drop reduction test)
    let rs = run_variants_par(&variants, |v| SimConfig {
        flows: vec![v.into(), v.into()],
        starts: vec![0.0, 20.0],
        buf_bdp: 0.25,
        secs: 80.0,
        from: 40.0,
        jitter_us: 1000,
        ..Default::default()
    });
    println!("| **C13** 2x self 0.25 BDP | {} |", rs.iter().map(format_pair).collect::<Vec<_>>().join(" | "));
}

fn main() {
    let args: HashMap<String, String> = std::env::args()
        .skip(1)
        .filter_map(|a| a.split_once('=').map(|(k, v)| (k.into(), v.into())))
        .collect();

    if args.get("suite").is_some_and(|v| v == "all") {
        run_suite();
        return;
    }

    let s = |k: &str, d: &str| args.get(k).cloned().unwrap_or_else(|| d.into());
    let n = |k: &str, d: f64| args.get(k).map_or(d, |v| v.parse().unwrap());
    let mbit = n("mbit", 100.0);
    let rtt = n("rtt", 200.0);
    let secs = n("secs", 60.0);

    let cfg = SimConfig {
        flows: s("flows", "mine").split(',').map(String::from).collect(),
        starts: s("start", "0")
            .split(',')
            .map(|v| v.parse().unwrap())
            .collect(),
        mbit,
        rate2: n("rate2", mbit),
        rate2at: n("rate2at", 1e9),
        rtt,
        rtt2: n("rtt2", rtt),
        rtt2at: n("rtt2at", 1e9),
        buf_bdp: n("buf", 1.0),
        access_mbit: n("access", mbit * 10.0),
        secs,
        from: n("from", secs / 2.0),
        jitter_us: n("jitter_us", 0.0) as u64,
        loss_pct: n("loss_pct", 0.0),
        loss_up_pct: n("loss_up_pct", 0.0),
        reorder_pct: n("reorder_pct", 0.0),
        reorder_ms: n("reorder_ms", 0.0),
        seed: n("seed", 2685821657736338717.0) as u64,
        timeline_step: args
            .get("timeline")
            .map(|v| v.parse::<usize>().unwrap_or(2)),
    };

    let r = run_sim(&cfg);
    let mut out = String::new();
    for f in &r.flows {
        out += &format!(
            "{} {:.1} Mbit/s (qdrop {:.1}%, wloss {:.1}%) | ",
            f.name, f.mbps, f.qdrop_pct, f.wire_loss_pct
        );
    }
    println!("{out}queue mean {:.0} ms / p95 {:.0} ms", r.mean_q_ms, r.p95_q_ms);

    if let Some(step) = cfg.timeline_step {
        let b = cfg.secs as usize;
        for t in (0..b).step_by(step.max(1)) {
            let e = (t + step.max(1)).min(b);
            let row: Vec<String> = r
                .flows
                .iter()
                .map(|f| {
                    let g: u64 = f.got_bins[t..e].iter().sum();
                    let d: u64 = f.qdrop_bins[t..e].iter().sum();
                    format!(
                        "{:6.1} Mbit/s {:6} qdrops",
                        g as f64 * 8.0 / (e - t).max(1) as f64 / 1e6,
                        d
                    )
                })
                .collect();
            println!("  t={t:3}s  {}", row.join(" | "));
        }
    }
}
