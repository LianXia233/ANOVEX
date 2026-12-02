//! Shared rustls client configuration for DoT/DoH and proxy transports.

use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("invalid certificate file: {0}")]
    InvalidCertificate(String),
    #[error("invalid server name `{0}`")]
    InvalidServerName(String),
    #[error("TLS setup failed: {0}")]
    Setup(String),
    #[error("unsupported TLS version `{0}` (only 1.2 and 1.3 are available)")]
    UnsupportedVersion(String),
}

fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        .clone()
}

#[derive(Debug)]
struct AcceptAnyServerCert {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[derive(Debug, Clone, Default)]
pub struct TlsClientOptions {
    pub alpn: Vec<String>,
    pub insecure: bool,
    pub extra_ca_pem: Option<String>,
    pub min_version: Option<String>,
    pub max_version: Option<String>,
}

pub fn client_config(options: &TlsClientOptions) -> Result<Arc<ClientConfig>, TlsError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = &options.extra_ca_pem {
        let certs = parse_pem_certificates(pem)?;
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| TlsError::InvalidCertificate(format!("{e}")))?;
        }
    }
    let provider = provider();
    let builder = ClientConfig::builder_with_provider(provider.clone());
    let builder = match protocol_versions(options)? {
        Some(versions) => builder
            .with_protocol_versions(&versions)
            .map_err(|e| TlsError::Setup(e.to_string()))?,
        None => builder
            .with_safe_default_protocol_versions()
            .map_err(|e| TlsError::Setup(e.to_string()))?,
    };
    let mut config = if options.insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert {
                algorithms: provider.signature_verification_algorithms,
            }))
            .with_no_client_auth()
    } else {
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    if !options.alpn.is_empty() {
        config.alpn_protocols = options.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    Ok(Arc::new(config))
}

fn protocol_versions(
    options: &TlsClientOptions,
) -> Result<Option<Vec<&'static rustls::SupportedProtocolVersion>>, TlsError> {
    use rustls::version::{TLS12, TLS13};
    let min: &'static rustls::SupportedProtocolVersion = match options.min_version.as_deref() {
        None | Some("1.2") => &TLS12,
        Some("1.3") => &TLS13,
        Some(other) => return Err(TlsError::UnsupportedVersion(other.to_string())),
    };
    let max: &'static rustls::SupportedProtocolVersion = match options.max_version.as_deref() {
        None | Some("1.3") => &TLS13,
        Some("1.2") => &TLS12,
        Some(other) => return Err(TlsError::UnsupportedVersion(other.to_string())),
    };
    if min.version == TLS13.version && max.version == TLS12.version {
        return Err(TlsError::Setup(
            "min_version is greater than max_version".into(),
        ));
    }
    if min.version == max.version {
        Ok(Some(vec![min]))
    } else {
        Ok(None)
    }
}

pub fn parse_pem_certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let mut cursor = std::io::Cursor::new(pem.as_bytes());
    let certs: Result<Vec<_>, _> = rustls_pemfile::certs(&mut cursor).collect();
    certs.map_err(|e| TlsError::InvalidCertificate(e.to_string()))
}

pub fn server_name(host: &str) -> Result<ServerName<'static>, TlsError> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_string())
        .map_err(|_| TlsError::InvalidServerName(host.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_default_config() {
        let options = TlsClientOptions::default();
        let config = client_config(&options).unwrap();
        assert!(config.alpn_protocols.is_empty());
    }

    #[test]
    fn insecure_config_builds() {
        let options = TlsClientOptions {
            insecure: true,
            alpn: vec!["h2".into()],
            ..Default::default()
        };
        let config = client_config(&options).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"h2".to_vec()]);
    }

    #[test]
    fn rejects_tls10() {
        let options = TlsClientOptions {
            min_version: Some("1.0".into()),
            ..Default::default()
        };
        assert!(client_config(&options).is_err());
    }

    #[test]
    fn server_names() {
        assert!(matches!(
            server_name("1.2.3.4").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            server_name("example.com").unwrap(),
            ServerName::DnsName(_)
        ));
    }
}
