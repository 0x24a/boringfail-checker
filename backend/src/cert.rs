use std::net::IpAddr;
use std::path::Path;

use anyhow::{bail, Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use time::{Duration, OffsetDateTime};

use crate::der;

pub fn normalize_host(host: &str) -> String {
    let mut s = host.trim().to_lowercase();
    while s.ends_with('.') {
        s.pop();
    }
    s
}

pub struct GenuineIdentity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

pub fn load_chain_and_key(chain_pem: &Path, key_pem: &Path) -> Result<GenuineIdentity> {
    let chain_file = std::fs::File::open(chain_pem)
        .with_context(|| format!("cannot open certificate chain {}", chain_pem.display()))?;
    let chain = rustls_pemfile::certs(&mut std::io::BufReader::new(chain_file))
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("cannot parse certificate chain PEM")?;
    if chain.is_empty() {
        bail!("no certificates found in {}", chain_pem.display());
    }
    let key_file = std::fs::File::open(key_pem)
        .with_context(|| format!("cannot open private key {}", key_pem.display()))?;
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(key_file))
        .context("cannot parse private key PEM")?
        .with_context(|| format!("no private key found in {}", key_pem.display()))?;
    Ok(GenuineIdentity { chain, key })
}

pub struct AttackerIdentity {
    pub key_pkcs8_der: Vec<u8>,
    pub malformed_leaf: CertificateDer<'static>,
}

fn leaf_params(host: &str) -> Result<rcgen::CertificateParams> {
    let cn: String = host.chars().take(64).collect();
    let mut params = rcgen::CertificateParams::default();
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, cn.as_str());
    params.distinguished_name = dn;
    match host.parse::<IpAddr>() {
        Ok(ip) => params.subject_alt_names.push(rcgen::SanType::IpAddress(ip)),
        Err(_) => params.subject_alt_names.push(rcgen::SanType::DnsName(
            rcgen::string::Ia5String::try_from(host).context("host name is not IA5")?,
        )),
    }
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(365);
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    Ok(params)
}

pub fn generate_attacker_identity(host: &str) -> Result<AttackerIdentity> {
    let host = normalize_host(host);
    if host.is_empty() {
        bail!("empty host name for the malformed leaf");
    }
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = leaf_params(&host)?.self_signed(&key_pair)?;
    let der_bytes = cert.der().as_ref().to_vec();
    let malformed =
        CertificateDer::from(der::corrupt_validity_times(&der_bytes).context("corrupting validity")?);
    Ok(AttackerIdentity {
        key_pkcs8_der: key_pair.serialize_der(),
        malformed_leaf: malformed,
    })
}

pub fn build_attacker_chain(
    attacker: &AttackerIdentity,
    genuine: &[CertificateDer<'static>],
) -> Vec<CertificateDer<'static>> {
    let mut chain = Vec::with_capacity(genuine.len() + 1);
    chain.push(attacker.malformed_leaf.clone());
    chain.extend(genuine.iter().cloned());
    chain
}

pub struct DevIdentity {
    pub ca_pem: String,
    pub leaf: CertificateDer<'static>,
    /// PKCS#8 DER of the leaf key.
    pub leaf_key_der: Vec<u8>,
}

pub fn generate_dev_identity() -> Result<DevIdentity> {
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut ca_params = rcgen::CertificateParams::default();
    let mut ca_dn = rcgen::DistinguishedName::new();
    ca_dn.push(rcgen::DnType::CommonName, "boringfail-checker dev CA");
    ca_params.distinguished_name = ca_dn;
    let now = OffsetDateTime::now_utc();
    ca_params.not_before = now - Duration::days(1);
    ca_params.not_after = now + Duration::days(365);
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut leaf_params = rcgen::CertificateParams::default();
    let mut leaf_dn = rcgen::DistinguishedName::new();
    leaf_dn.push(rcgen::DnType::CommonName, "boringfail-checker dev leaf");
    leaf_params.distinguished_name = leaf_dn;
    leaf_params.subject_alt_names = vec![
        rcgen::SanType::DnsName(rcgen::string::Ia5String::try_from("localhost")?),
        rcgen::SanType::IpAddress(IpAddr::from([127, 0, 0, 1])),
        rcgen::SanType::IpAddress(IpAddr::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ])),
    ];
    leaf_params.not_before = now - Duration::days(1);
    leaf_params.not_after = now + Duration::days(365);
    leaf_params.is_ca = rcgen::IsCa::ExplicitNoCa;
    leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert =
        leaf_params.signed_by(&leaf_key, &rcgen::Issuer::new(ca_params, ca_key))?;

    Ok(DevIdentity {
        ca_pem: ca_cert.pem(),
        leaf: leaf_cert.der().clone(),
        leaf_key_der: leaf_key.serialize_der(),
    })
}
