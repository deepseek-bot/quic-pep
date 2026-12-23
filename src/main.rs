mod asym;
mod client;
mod obfs;
mod proto;
mod server;
mod sock;
mod stripe;
mod uplink;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliMode {
    Failover,
    DualActive,
}

#[derive(Parser)]
#[command(name = "quic-pep", about = "Transparent TCP-over-QUIC PEP relay with native IPv6 preservation")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Server {
        #[arg(long, default_value = "[::]:52816")]
        listen: SocketAddr,
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        psk_file: PathBuf,
        #[arg(long, default_value = "2001:db8::/64")]
        allow_v6_prefix: String,
        #[arg(long, default_value_t = false)]
        obfs: bool,
    },
    Client {
        #[arg(long)]
        sni: String,
        #[arg(long)]
        primary: Ipv4Addr,
        #[arg(long)]
        fallback: Ipv6Addr,
        #[arg(long, default_value = "52816")]
        ports: String,
        #[arg(long)]
        psk_file: PathBuf,
        #[arg(long, default_value = "127.0.0.1:52817")]
        tproxy_v4: SocketAddrV4,
        #[arg(long, default_value = "[::1]:52818")]
        tproxy_v6: SocketAddrV6,
        #[arg(long)]
        nft_script: Option<PathBuf>,
        #[arg(long, default_value_t = 900)]
        primary_probe_secs: u64,
        #[arg(long, default_value_t = 60)]
        backoff_init_secs: u64,
        #[arg(long, default_value_t = 3600)]
        backoff_max_secs: u64,
        #[arg(long, value_enum, default_value_t = CliMode::Failover)]
        mode: CliMode,
        #[arg(long, default_value_t = 120)]
        ramp_secs: u64,
        #[arg(long, default_value_t = 20)]
        probe_init_secs: u64,
        #[arg(long, default_value_t = 300)]
        probe_max_secs: u64,
        #[arg(long, default_value_t = false)]
        obfs: bool,
        #[arg(long, default_value_t = false)]
        asym_v4: bool,
        #[arg(long, default_value_t = false)]
        stripe: bool,
        #[arg(long, default_value_t = 1)]
        v4_conns: usize,
        #[arg(long, default_value_t = 1)]
        v6_conns: usize,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = (*proto::crypto_provider()).clone().install_default();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Server {
            listen,
            cert,
            key,
            psk_file,
            allow_v6_prefix,
            obfs,
        } => {
            server::run_server(server::ServerOpts {
                listen,
                cert,
                key,
                psk_file,
                allow_v6_prefix,
                obfs,
            })
            .await
        }
        Cmd::Client {
            sni,
            primary,
            fallback,
            ports,
            psk_file,
            tproxy_v4,
            tproxy_v6,
            nft_script,
            primary_probe_secs,
            backoff_init_secs,
            backoff_max_secs,
            mode,
            ramp_secs,
            probe_init_secs,
            probe_max_secs,
            obfs,
            asym_v4,
            stripe,
            v4_conns,
            v6_conns,
        } => {
            client::check_path_exists(&psk_file)?;
            let client_mode = match mode {
                CliMode::Failover => client::TunnelMode::Failover,
                CliMode::DualActive => client::TunnelMode::DualActive,
            };
            client::run_client(client::ClientOpts {
                sni,
                primary,
                fallback,
                ports,
                psk_file,
                tproxy_v4,
                tproxy_v6,
                nft_script,
                primary_probe_secs,
                backoff_init_secs,
                backoff_max_secs,
                mode: client_mode,
                ramp_secs,
                probe_init_secs,
                probe_max_secs,
                obfs,
                asym_v4,
                stripe,
                v4_conns: v4_conns.clamp(1, 6),
                v6_conns: v6_conns.clamp(1, 6),
            })
            .await
        }
    }
}
