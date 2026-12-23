mod cert;
mod der;
mod http;
mod tls;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use clap::Parser;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

#[derive(Parser, Debug)]
#[command(
    name = "boringcheck-backend",
    version,
    about = "CVE-2026-114015 (boringfail) checker backend"
)]
struct Args {
    #[arg(long, default_value = "0.0.0.0:8443")]
    ok_listen: SocketAddr,
    #[arg(long, default_value = "0.0.0.0:8444")]
    boringfail_listen: SocketAddr,
    #[arg(long)]
    cert_chain: Option<PathBuf>,
    #[arg(long)]
    cert_key: Option<PathBuf>,
    #[arg(long, default_value = "localhost")]
    attacker_cn: String,
    #[arg(long)]
    dev: bool,
    #[arg(long, default_value = ".")]
    out_dir: PathBuf,
    #[arg(long)]
    verbose: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building the tokio runtime failed")?
        .block_on(run(args))
}

async fn run(args: Args) -> Result<()> {
    let provider: Arc<rustls::crypto::CryptoProvider> =
        Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let (ok_chain, ok_key, genuine_chain);
    if args.dev {
        let dev = cert::generate_dev_identity()?;
        let ca_path = args.out_dir.join("dev-ca.pem");
        std::fs::write(&ca_path, &dev.ca_pem)
            .with_context(|| format!("writing {}", ca_path.display()))?;
        eprintln!(
            "dev: wrote the dev CA to {}",
            ca_path.display()
        );
        ok_chain = vec![dev.leaf.clone()];
        ok_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(dev.leaf_key_der));
        genuine_chain = vec![dev.leaf];
    } else {
        let (chain_path, key_path) = match (&args.cert_chain, &args.cert_key) {
            (Some(c), Some(k)) => (c, k),
            (None, None) => bail!("--cert-chain and --cert-key are required unless --dev is set"),
            _ => bail!("--cert-chain and --cert-key must be given together"),
        };
        let genuine = cert::load_chain_and_key(chain_path, key_path)?;
        eprintln!(
            "ok: loaded {} certificate(s) from {}",
            genuine.chain.len(),
            chain_path.display()
        );
        ok_chain = genuine.chain;
        ok_key = genuine.key;
        genuine_chain = ok_chain.clone();
    }

    let attacker = cert::generate_attacker_identity(&args.attacker_cn)
        .context("generating the malformed leaf failed")?;

    let ok_cfg = tls::ok_server_config(provider.clone(), ok_chain, ok_key)?;
    let bf_cfg = tls::boringfail_server_config(provider.clone(), &attacker, &genuine_chain)?;

    eprintln!(
        "boringfail checker: honest endpoint on {}, malformed-leaf endpoint on {}",
        args.ok_listen, args.boringfail_listen
    );

    tokio::select! {
        r = tls::serve("ok", args.ok_listen, ok_cfg, args.verbose) =>
            r.context("ok server stopped"),
        r = tls::serve("boringfail", args.boringfail_listen, bf_cfg, args.verbose) =>
            r.context("boringfail server stopped"),
        _ = tokio::signal::ctrl_c() => {
            eprintln!("shutting down");
            Ok(())
        }
    }
}
