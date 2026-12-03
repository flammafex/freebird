//! TLS for Freebird's own HTTPS clients: the Origin's and the exchange followers' directory
//! reads, and the example clients.
//!
//! Every connection uses TLS 1.3, a hybrid post-quantum key exchange, and a 256-bit cipher.
//! Hybrid groups combine ML-KEM with an elliptic curve, so a connection stays confidential
//! unless both are broken. A server that offers no hybrid group is refused; there is no
//! classical fallback. See `docs/post-quantum.md`.

use anyhow::{ensure, Context, Result};
use rustls::{
    crypto::{aws_lc_rs, CryptoProvider},
    pki_types::{pem::PemObject, CertificateDer},
    ClientConfig, RootCertStore,
};
use std::sync::Arc;

/// The key-exchange groups that Freebird's clients offer, most preferred first.
pub fn key_exchange_groups() -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::SECP256R1MLKEM768,
    ]
}

fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: key_exchange_groups(),
        cipher_suites: vec![
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        ..aws_lc_rs::default_provider()
    }
}

/// Parses every certificate in a PEM bundle and requires at least one.
pub fn certificates(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let certificates = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("invalid CA certificate")?;
    ensure!(!certificates.is_empty(), "invalid CA certificate");
    Ok(certificates)
}

/// A client configuration that trusts `roots`, or the Web PKI roots when `roots` is `None`.
pub fn client_config(roots: Option<&[CertificateDer<'static>]>) -> Result<ClientConfig> {
    let mut store = RootCertStore::empty();
    match roots {
        Some(roots) => {
            for root in roots {
                store.add(root.clone()).context("invalid CA certificate")?;
            }
        }
        None => store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    Ok(ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("cannot configure TLS")?
        .with_root_certificates(store)
        .with_no_client_auth())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the cipher suites and the extensions of the ClientHello that `config` sends.
    fn client_hello(config: ClientConfig) -> (Vec<u8>, Vec<(u16, Vec<u8>)>) {
        let name = rustls::pki_types::ServerName::try_from("issuer.test").unwrap();
        let mut connection = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let mut wire = Vec::new();
        connection.write_tls(&mut wire).unwrap();
        // Record header (5 bytes), handshake header (4), legacy version (2), random (32).
        assert_eq!(wire[5], 1, "not a ClientHello");
        let body = &wire[9..];
        let mut at = 34;
        let take = |at: &mut usize, len: usize| {
            let part = body[*at..*at + len].to_vec();
            *at += len;
            part
        };
        let length = |bytes: Vec<u8>| bytes.iter().fold(0, |n, b| n << 8 | usize::from(*b));
        let session = length(take(&mut at, 1));
        take(&mut at, session);
        let suites_len = length(take(&mut at, 2));
        let suites = take(&mut at, suites_len);
        let compression = length(take(&mut at, 1));
        take(&mut at, compression);
        let extensions_len = length(take(&mut at, 2));
        let end = at + extensions_len;
        let mut extensions = Vec::new();
        assert_eq!(end, body.len());
        while at < end {
            let kind = length(take(&mut at, 2)) as u16;
            let len = length(take(&mut at, 2));
            extensions.push((kind, take(&mut at, len)));
        }
        (suites, extensions)
    }

    #[test]
    fn clients_offer_only_tls13_hybrid_groups_and_256_bit_ciphers() {
        let (suites, extensions) = client_hello(client_config(None).unwrap());
        let extension = |kind: u16| {
            extensions
                .iter()
                .find(|(found, _)| *found == kind)
                .map(|(_, data)| data.clone())
                .unwrap()
        };
        // TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256, without AES-128.
        assert_eq!(suites, [0x13, 0x02, 0x13, 0x03]);
        // supported_versions: TLS 1.3 only.
        assert_eq!(extension(0x002b), [2, 0x03, 0x04]);
        // supported_groups: X25519MLKEM768 (0x11ec), then SecP256r1MLKEM768 (0x11eb).
        assert_eq!(extension(0x000a), [0, 4, 0x11, 0xec, 0x11, 0xeb]);
        // key_share: one X25519MLKEM768 share, 1184 bytes of ML-KEM key and 32 of X25519.
        let shares = extension(0x0033);
        assert_eq!(shares[2..6], [0x11, 0xec, 0x04, 0xc0]);
        assert_eq!(shares.len(), 2 + 4 + 1216);
    }

    #[test]
    fn certificate_bundles_must_hold_a_certificate() {
        assert!(certificates(b"").is_err());
        assert!(certificates(b"not a certificate").is_err());
        assert!(
            certificates(b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")
                .is_err()
        );
    }
}
