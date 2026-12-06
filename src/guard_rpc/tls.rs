//! TLS policy for the guard connection, without changing other process clients.
use super::config::{FileKind, GuardClientConfig, GuardServerConfig, read_file};
use anyhow::{Context, Result, ensure};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, crypto::CryptoProvider, pki_types::pem::PemObject,
};
use std::sync::Arc;

pub(super) fn provider() -> Result<Arc<CryptoProvider>> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = [
        rustls::NamedGroup::X25519MLKEM768,
        rustls::NamedGroup::secp384r1,
    ]
    .into_iter()
    .filter_map(|name| {
        provider
            .kx_groups
            .iter()
            .find(|group| group.name() == name)
            .copied()
    })
    .collect();
    provider.cipher_suites.retain(|suite| {
        matches!(
            suite.suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        )
    });
    ensure!(
        provider
            .kx_groups
            .iter()
            .any(|group| group.name() == rustls::NamedGroup::secp384r1)
            && !provider.cipher_suites.is_empty(),
        "guard TLS requires P384 and strong AEAD support"
    );
    Ok(Arc::new(provider))
}

fn certificates(path: &std::path::Path) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let bytes = read_file(path, FileKind::Public)?;
    let certs =
        rustls::pki_types::CertificateDer::pem_slice_iter(&bytes).collect::<Result<Vec<_>, _>>()?;
    ensure!(!certs.is_empty(), "guard TLS certificate file is empty");
    Ok(certs)
}
fn private_key(path: &std::path::Path) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    rustls::pki_types::PrivateKeyDer::from_pem_slice(&read_file(path, FileKind::PrivateKey)?)
        .context("guard TLS private key missing or invalid")
}
fn roots(path: &std::path::Path) -> Result<Arc<RootCertStore>> {
    let mut store = RootCertStore::empty();
    for cert in certificates(path)? {
        store.add(cert)?;
    }
    Ok(Arc::new(store))
}

pub(super) fn client(
    config: &GuardClientConfig,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<ClientConfig>> {
    let mut tls = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots(&config.server_ca_file)?)
        .with_client_auth_cert(
            certificates(&config.certificate_file)?,
            private_key(&config.private_key_file)?,
        )?;
    tls.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(tls))
}

pub(super) fn server(
    config: &GuardServerConfig,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<ServerConfig>> {
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        roots(&config.client_ca_file)?,
        provider.clone(),
    )
    .build()?;
    let mut tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            certificates(&config.certificate_file)?,
            private_key(&config.private_key_file)?,
        )?;
    tls.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(tls))
}
