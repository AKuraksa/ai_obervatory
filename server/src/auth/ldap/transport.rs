//! Trust the configured CA (including host validation) or the exact leaf certificate.
use std::sync::Arc;
use tokio_rustls::rustls::{
    self,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{pem::PemObject, CertificateDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};

pub(super) fn client(ca: &str, pin: &str) -> Result<Arc<ClientConfig>, &'static str> {
    let provider = crate::tls::provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|_| "Nelze připravit TLS pro AD.")?;
    let config = match (ca.is_empty(), pin.is_empty()) {
        (false, true) => {
            let error = "AO_LDAP_CA musí být certifikát CA ve formátu PEM, nebo cesta k čitelnému souboru PEM.";
            let mut roots = RootCertStore::empty();
            // The dashboard stores the PEM text itself, server.env usually a path.
            let certs: Vec<_> = if ca.trim_start().starts_with("-----BEGIN") {
                CertificateDer::pem_slice_iter(ca.as_bytes()).collect()
            } else {
                CertificateDer::pem_file_iter(ca).map_err(|_| error)?.collect()
            };
            for cert in certs {
                roots.add(cert.map_err(|_| error)?).map_err(|_| error)?;
            }
            if roots.is_empty() {
                return Err(error);
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        (true, false) => {
            let bytes = proto::station::from_hex(&pin.replace(':', ""))
                .and_then(|b| b.try_into().ok())
                .ok_or("AO_LDAP_PIN musí být otisk SHA-256 certifikátu řadiče.")?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Pinned { bytes, provider }))
                .with_no_client_auth()
        }
        _ => return Err("Pro AD nastavte právě jednu z možností AO_LDAP_CA nebo AO_LDAP_PIN."),
    };
    Ok(Arc::new(config))
}

// Only the trust anchor changes. rustls still verifies possession of the private key.
#[derive(Debug)]
struct Pinned {
    bytes: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if proto::station::ct_eq(&proto::station::sha256(leaf.as_ref()), &self.bytes) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("LDAPS certificate mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}
