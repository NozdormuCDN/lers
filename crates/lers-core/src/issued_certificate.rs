use std::fmt::{self, Debug, Formatter};

use lers_crypto::PrivateKeyMaterial;
#[cfg(feature = "mtc")]
use lers_proto::CertificatePropertyList;
use lers_proto::Order;
use lers_storage::{CertName, CertificateBundle, StorageError};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use url::Url;

/// A certificate issued by [`Issuer`](crate::Issuer).
///
/// `Debug` prints neither the chain nor the private key.
#[non_exhaustive]
pub struct IssuedCertificate {
    /// PEM certificate chain, leaf first: the preferred chain if one was requested and offered,
    /// otherwise the CA's default chain.
    pub chain_pem: String,
    /// Certificate properties that the CA sent with the chain in the
    /// `application/pem-certificate-chain-with-properties` format
    /// (draft-ietf-tls-trust-anchor-ids-08 §7), such as the trust anchor IDs of a Merkle Tree
    /// Certificate; `None` if the CA sent a plain chain.
    #[cfg(feature = "mtc")]
    pub properties: Option<CertificatePropertyList>,
    /// URLs of the optional alternate chains that the CA linked from its default chain
    /// (draft-ietf-plants-merkle-tree-certs-09 §9.1), such as the landmark-relative form of a
    /// Merkle Tree Certificate.
    ///
    /// [`AcmeClient::download_optional_alternate`](crate::AcmeClient::download_optional_alternate)
    /// fetches them once the CA has them. Issuance does not wait for them.
    #[cfg(feature = "mtc")]
    pub optional_alternates: Vec<Url>,
    /// Private key of the certificate.
    pub private_key: PrivateKeyMaterial,
    /// Order URL.
    pub order_url: Url,
    /// URL of the CA's default chain for the certificate.
    pub certificate_url: Url,
    /// The final, valid order object.
    pub order: Order,
}

impl IssuedCertificate {
    /// Packs the chain and the private key into a storage bundle under `name`, with the
    /// certificate properties and the URLs of the optional alternate chains if the `mtc` feature
    /// is on.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if the chain cannot be parsed.
    pub fn into_bundle(self, name: CertName) -> Result<CertificateBundle, StorageError> {
        let bundle =
            CertificateBundle::try_new(name, self.chain_pem, self.private_key.to_pkcs8_pem())?;
        #[cfg(feature = "mtc")]
        let bundle = bundle
            .with_properties(self.properties)
            .with_optional_alternates(self.optional_alternates);
        Ok(bundle)
    }
}

impl Debug for IssuedCertificate {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("IssuedCertificate");
        debug
            .field("order_url", &self.order_url.as_str())
            .field("certificate_url", &self.certificate_url.as_str());
        #[cfg(feature = "mtc")]
        debug.field("properties", &self.properties).field(
            "optional_alternates",
            &self
                .optional_alternates
                .iter()
                .map(Url::as_str)
                .collect::<Vec<_>>(),
        );
        debug
            .field("private_key", &self.private_key)
            .finish_non_exhaustive()
    }
}

/// Returns the `CommonName` of the issuer of the topmost certificate in a PEM chain, the one
/// closest to the root.
///
/// lego and Certbot identify a preferred chain this way. Returns `None` if the chain is empty or
/// a certificate cannot be parsed.
pub(crate) fn top_issuer_common_name(chain_pem: &str) -> Option<String> {
    let mut top = None;
    for certificate in CertificateDer::pem_slice_iter(chain_pem.as_bytes()) {
        top = Some(certificate.ok()?);
    }
    let top = top?;
    let (_, certificate) = x509_parser::parse_x509_certificate(&top).ok()?;
    let common_name = certificate.issuer().iter_common_name().next()?;
    common_name.as_str().ok().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

    use super::*;

    fn ca_params(common_name: &str) -> CertificateParams {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
    }

    #[test]
    fn top_issuer_is_the_issuer_of_the_last_certificate() {
        let root = Issuer::new(ca_params("Test Root"), KeyPair::generate().unwrap());
        let intermediate_key = KeyPair::generate().unwrap();
        let intermediate_params = ca_params("Test Intermediate");
        let intermediate = intermediate_params
            .signed_by(&intermediate_key, &root)
            .unwrap();
        let leaf = CertificateParams::new(vec!["example.com".to_owned()])
            .unwrap()
            .signed_by(
                &KeyPair::generate().unwrap(),
                &Issuer::new(intermediate_params, intermediate_key),
            )
            .unwrap();

        let chain = format!("{}{}", leaf.pem(), intermediate.pem());
        assert_eq!(top_issuer_common_name(&chain).as_deref(), Some("Test Root"));
        assert_eq!(
            top_issuer_common_name(&leaf.pem()).as_deref(),
            Some("Test Intermediate")
        );
        assert_eq!(top_issuer_common_name(""), None);
        assert_eq!(
            top_issuer_common_name(
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
            ),
            None
        );
    }
}
