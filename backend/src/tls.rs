use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use crate::cert::{self, AttackerIdentity};
use crate::http;

const ALPN_HTTP_1_1: &[u8] = b"http/1.1";

#[derive(Debug)]
struct StaticResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for StaticResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn finish(mut cfg: ServerConfig) -> Arc<ServerConfig> {
    cfg.alpn_protocols = vec![ALPN_HTTP_1_1.to_vec()];
    Arc::new(cfg)
}

pub fn ok_server_config(
    provider: Arc<CryptoProvider>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>> {
    Ok(finish(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("TLS protocol versions unsupported by the crypto provider")?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .context("failed building the honest TLS config")?,
    ))
}

pub fn boringfail_server_config(
    provider: Arc<CryptoProvider>,
    attacker: &AttackerIdentity,
    genuine_chain: &[CertificateDer<'static>],
) -> Result<Arc<ServerConfig>> {
    let chain = cert::build_attacker_chain(attacker, genuine_chain);
    let key_der = PrivatePkcs8KeyDer::from(attacker.key_pkcs8_der.clone());
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(key_der))
        .context("failed loading the attacker ECDSA key into rustls")?;
    let ck = CertifiedKey::new(chain, signing_key);
    Ok(finish(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("TLS protocol versions unsupported by the crypto provider")?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(StaticResolver(Arc::new(ck)))),
    ))
}

pub async fn serve(
    label: &'static str,
    addr: SocketAddr,
    cfg: Arc<ServerConfig>,
    verbose: bool,
) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    eprintln!("{label}: listening on {addr}");
    let acceptor: TlsAcceptor = TlsAcceptor::from(cfg);
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("{label}: accept error: {e}");
                continue;
            }
        };
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let _ = tcp.set_nodelay(true);
            match acceptor.accept(tcp).await {
                Ok(mut stream) => {
                    if verbose {
                        eprintln!("{label}: {peer} handshake ok");
                    }
                    if let Err(e) = http::handle_connection(&mut stream).await {
                        if verbose {
                            eprintln!("{label}: {peer} connection ended: {e}");
                        }
                    }
                }
                Err(e) => {
                    if verbose {
                        eprintln!("{label}: {peer} handshake failed: {e}");
                    }
                }
            }
        });
    }
}
