use std::sync::Arc;
use std::time::Duration;

use http::{Request, Response};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;
use rustls_platform_verifier::Verifier;

use crate::core_error::CoreError;
use crate::http_transport::HttpTransport;

/// Upper bound on ACME response bodies; certificate chains are usually only a few KB.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Trust anchors for server certificates.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub enum TrustAnchors {
    /// The operating system trust store.
    #[default]
    Platform,
    /// The operating system trust store plus extra roots, such as a corporate intranet CA.
    PlatformWith(Vec<CertificateDer<'static>>),
    /// Only the given root certificates, such as Pebble's minica in a test environment.
    Only(Vec<CertificateDer<'static>>),
}

impl TrustAnchors {
    /// Builds the rustls verifier that checks server certificates against these anchors, on the
    /// aws-lc-rs provider. [`ReqwestTransport`] verifies the CA's certificate with the same
    /// verifier.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Tls`] if the platform verifier cannot be set up or a root certificate
    /// is invalid.
    pub fn verifier(&self) -> Result<Arc<dyn ServerCertVerifier>, CoreError> {
        server_cert_verifier(self, &Arc::new(aws_lc_rs::default_provider()))
    }
}

/// Options for [`ReqwestTransport`].
#[derive(Clone, Debug)]
pub struct TransportOptions {
    /// Trust anchors.
    pub trust_anchors: TrustAnchors,
    /// Timeout for a single request.
    pub timeout: Duration,
    /// `User-Agent` header value (RFC 8555 §6.1 requires clients to send one).
    pub user_agent: String,
}

impl Default for TransportOptions {
    fn default() -> Self {
        Self {
            trust_anchors: TrustAnchors::default(),
            timeout: Duration::from_secs(30),
            user_agent: concat!("lers/", env!("CARGO_PKG_VERSION")).to_owned(),
        }
    }
}

/// Default transport built on reqwest + rustls, explicitly bound to the aws-lc-rs provider.
#[derive(Clone, Debug)]
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    /// Builds a transport from the given options.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Tls`] if the trust anchors cannot be loaded or rustls rejects the
    /// configuration, and [`CoreError::Transport`] if building the reqwest client fails.
    pub fn new(options: &TransportOptions) -> Result<Self, CoreError> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let verifier = server_cert_verifier(&options.trust_anchors, &provider)?;
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .user_agent(options.user_agent.as_str())
            .timeout(options.timeout)
            .build()
            .map_err(transport_error)?;
        Ok(Self { client })
    }
}

impl HttpTransport for ReqwestTransport {
    async fn send(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, CoreError> {
        let request = reqwest::Request::try_from(request).map_err(transport_error)?;
        let mut response = self
            .client
            .execute(request)
            .await
            .map_err(transport_error)?;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(CoreError::ResponseTooLarge {
                    limit: MAX_RESPONSE_BYTES,
                });
            }
            body.extend_from_slice(&chunk);
        }
        let mut converted = Response::new(body);
        *converted.status_mut() = response.status();
        *converted.headers_mut() = response.headers().clone();
        Ok(converted)
    }
}

fn server_cert_verifier(
    anchors: &TrustAnchors,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, CoreError> {
    Ok(match anchors {
        TrustAnchors::Platform => Arc::new(Verifier::new(Arc::clone(provider))?),
        TrustAnchors::PlatformWith(roots) => Arc::new(Verifier::new_with_extra_roots(
            roots.iter().cloned(),
            Arc::clone(provider),
        )?),
        TrustAnchors::Only(roots) => {
            let mut store = RootCertStore::empty();
            for root in roots {
                store.add(root.clone())?;
            }
            WebPkiServerVerifier::builder_with_provider(Arc::new(store), Arc::clone(provider))
                .build()
                .map_err(|error| CoreError::Tls(rustls::Error::General(error.to_string())))?
        }
    })
}

fn transport_error(error: impl std::error::Error + Send + Sync + 'static) -> CoreError {
    CoreError::Transport(Box::new(error))
}
