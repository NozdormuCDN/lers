//! Optional alternate certificate chains (draft-ietf-plants-merkle-tree-certs-09 §9.1).

use http::StatusCode;
use lers_http::HttpTransport;
use lers_proto::CertificatePropertyList;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject as _;
use url::Url;
use x509_parser::certificate::X509Certificate;
use x509_parser::oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME;

use crate::acme_client::AcmeClient;
use crate::client_state::AccountBound;
use crate::core_error::CoreError;
use crate::retry_after::RetryAfter;
use crate::transport_pipeline::CERTIFICATE_ACCEPT;

/// Result of [`AcmeClient::download_optional_alternate`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum OptionalAlternate {
    /// The CA does not have the chain yet: it answered HTTP 202 (Accepted).
    Pending {
        /// When the CA expects to have the chain, if it said (`Retry-After`).
        retry_after: Option<RetryAfter>,
    },
    /// The chain.
    Ready(AlternateChain),
}

/// An optional alternate chain that certifies the same key and names as the order's certificate.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct AlternateChain {
    /// PEM certificate chain, leaf first, without certificate properties.
    pub chain_pem: String,
    /// Certificate properties that the CA sent with the chain, such as the trust anchor ID of the
    /// landmark of a landmark-relative certificate; `None` if the CA sent a plain chain.
    pub properties: Option<CertificatePropertyList>,
}

impl<T: HttpTransport> AcmeClient<AccountBound, T> {
    /// Downloads an optional alternate chain (draft-ietf-plants-merkle-tree-certs-09 §9.1), such
    /// as the landmark-relative form of a Merkle Tree Certificate, from one of the URLs in
    /// [`IssuedCertificate::optional_alternates`](crate::IssuedCertificate::optional_alternates).
    ///
    /// A CA that does not have the chain yet answers HTTP 202, and this returns
    /// [`OptionalAlternate::Pending`] with the CA's `Retry-After` estimate; ask again then. A
    /// landmark-relative certificate becomes available after the CA's next landmark. The draft
    /// asks clients not to delay deploying the order's certificate for an optional alternate, and
    /// a failure here does not affect that certificate.
    ///
    /// `certificate_pem` is the order's certificate chain, as
    /// [`IssuedCertificate::chain_pem`](crate::IssuedCertificate::chain_pem) holds it. The
    /// alternate chain is accepted only if its end-entity certificate has the same public key,
    /// subject and subject alternative names, as the two forms of a Merkle Tree Certificate do.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the request fails or the CA answers with an error,
    /// [`CoreError::Proto`] if a chain with certificate properties is malformed, and
    /// [`CoreError::AlternateRejected`] if a certificate cannot be parsed or the alternate chain
    /// certifies another key or other names.
    pub async fn download_optional_alternate(
        &self,
        url: &Url,
        certificate_pem: &str,
    ) -> Result<OptionalAlternate, CoreError> {
        let response = self.post_as_get(url, Some(CERTIFICATE_ACCEPT)).await?;
        if response.status() == StatusCode::ACCEPTED {
            return Ok(OptionalAlternate::Pending {
                retry_after: response.retry_after(),
            });
        }
        let (chain_pem, properties) = response.into_certificate_chain()?;
        check_same_key_and_names(certificate_pem, &chain_pem)?;
        Ok(OptionalAlternate::Ready(AlternateChain {
            chain_pem,
            properties,
        }))
    }
}

/// Checks that the end-entity certificates of two chains have the same public key, subject and
/// subject alternative names.
fn check_same_key_and_names(certificate_pem: &str, alternate_pem: &str) -> Result<(), CoreError> {
    let rejected = |reason| CoreError::AlternateRejected { reason };
    let certificate_der =
        end_entity(certificate_pem).ok_or(rejected("the order's certificate cannot be parsed"))?;
    let alternate_der =
        end_entity(alternate_pem).ok_or(rejected("the alternate chain has no certificate"))?;
    let (_, certificate) = x509_parser::parse_x509_certificate(&certificate_der)
        .map_err(|_| rejected("the order's certificate cannot be parsed"))?;
    let (_, alternate) = x509_parser::parse_x509_certificate(&alternate_der)
        .map_err(|_| rejected("the alternate certificate cannot be parsed"))?;
    if certificate.public_key().raw != alternate.public_key().raw {
        return Err(rejected(
            "the alternate certificate is for another public key",
        ));
    }
    if certificate.subject().as_raw() != alternate.subject().as_raw() {
        return Err(rejected("the alternate certificate has another subject"));
    }
    if subject_alt_names(&certificate) != subject_alt_names(&alternate) {
        return Err(rejected(
            "the alternate certificate has other subject alternative names",
        ));
    }
    Ok(())
}

/// Returns the first certificate of a PEM chain.
fn end_entity(chain_pem: &str) -> Option<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .next()?
        .ok()
}

/// Returns the DER value of the subject alternative name extension, if there is one.
fn subject_alt_names<'der>(certificate: &X509Certificate<'der>) -> Option<&'der [u8]> {
    certificate
        .extensions()
        .iter()
        .find(|extension| extension.oid == OID_X509_EXT_SUBJECT_ALT_NAME)
        .map(|extension| extension.value)
}
