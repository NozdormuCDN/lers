//! Fetches the certificate chain that a TLS server presents.

use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use lers_core::HttpError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::cli_error::CliError;
use crate::remote_address::RemoteAddress;

/// Time allowed for connecting and completing the handshake.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Time allowed for sending `close_notify` afterwards.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// Certificates a server presented and whether they are trusted.
#[derive(Debug)]
pub(crate) struct PresentedChain {
    /// The server's own certificate.
    pub(crate) leaf: CertificateDer<'static>,
    /// The other certificates, in the order the server sent them.
    pub(crate) intermediates: Vec<CertificateDer<'static>>,
    /// Why the chain is not trusted for the server's name, if it is not.
    pub(crate) distrust: Option<rustls::Error>,
}

/// Completes a TLS handshake with `address` and returns the chain the server presented.
///
/// `verifier` checks the chain, but the handshake continues when the check fails, so that
/// untrusted, expired and mismatched certificates can be shown too. The server must still prove
/// that it holds the leaf's private key. No application data is sent.
pub(crate) async fn fetch_chain(
    address: &RemoteAddress,
    verifier: Arc<dyn ServerCertVerifier>,
) -> Result<PresentedChain, CliError> {
    let recorder = Arc::new(RecordingVerifier {
        inner: verifier,
        presented: Mutex::new(None),
    });
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(HttpError::from)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&recorder) as Arc<dyn ServerCertVerifier>)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let label = address.to_string();
    let handshake = async {
        let stream = TcpStream::connect(address.connect_target())
            .await
            .map_err(|source| CliError::RemoteConnect {
                address: label.clone(),
                source,
            })?;
        connector
            .connect(address.server_name(), stream)
            .await
            .map_err(|source| CliError::RemoteHandshake {
                address: label.clone(),
                source,
            })
    };
    let mut connection = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
        .await
        .map_err(|_| CliError::RemoteTimeout {
            address: label.clone(),
            timeout: HANDSHAKE_TIMEOUT,
        })??;
    // The chain is already known, so a server that does not take `close_notify` is no error.
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, connection.shutdown()).await;
    recorder.take().ok_or_else(|| CliError::RemoteHandshake {
        address: label,
        source: io::Error::other("the server presented no certificate"),
    })
}

/// Verifier that records the presented chain and the inner verifier's verdict, then lets the
/// handshake continue whatever the verdict.
#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    presented: Mutex<Option<PresentedChain>>,
}

impl RecordingVerifier {
    fn take(&self) -> Option<PresentedChain> {
        self.presented
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let distrust = self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .err();
        *self
            .presented
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(PresentedChain {
            leaf: end_entity.clone().into_owned(),
            intermediates: intermediates
                .iter()
                .map(|certificate| certificate.clone().into_owned())
                .collect(),
            distrust,
        });
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner
            .verify_tls12_signature(message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner
            .verify_tls13_signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
