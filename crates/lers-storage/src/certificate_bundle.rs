use std::fmt::{self, Debug, Formatter};

#[cfg(feature = "mtc")]
use lers_proto::{CertificatePath, CertificatePropertyList, PemCredentialList, ProtoError};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use secrecy::SecretString;
#[cfg(feature = "mtc")]
use url::Url;

use crate::cert_metadata::CertMetadata;
use crate::cert_name::CertName;
use crate::storage_error::StorageError;
#[cfg(feature = "mtc")]
use crate::stored_alternate::StoredAlternate;

/// A complete certificate: the certificate chain, the private key and the parsed metadata.
///
/// The metadata is always parsed from the leaf certificate of the chain, so it can never
/// disagree with the certificate itself. `Debug` does not print the private key.
///
/// With the `mtc` feature, a bundle also keeps what a CA that issues Merkle Tree Certificates
/// sends with the chain: its certificate properties (draft-ietf-tls-trust-anchor-ids-08 §7) and
/// its optional alternate chains (draft-ietf-plants-merkle-tree-certs-09 §9.1), such as the
/// landmark-relative certificate, which become available after issuance.
#[derive(Clone)]
pub struct CertificateBundle {
    name: CertName,
    chain_pem: String,
    private_key_pem: SecretString,
    metadata: CertMetadata,
    #[cfg(feature = "mtc")]
    properties: Option<CertificatePropertyList>,
    #[cfg(feature = "mtc")]
    optional_alternates: Vec<StoredAlternate>,
}

impl CertificateBundle {
    /// Creates a bundle from the full certificate chain (leaf first) and the private key.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidCertificate`] if the chain is empty, its PEM cannot be
    /// parsed or the leaf certificate is invalid, and [`StorageError::Proto`] if the leaf
    /// certificate has an invalid SAN DNS name or ARI CertID.
    pub fn try_new(
        name: CertName,
        chain_pem: String,
        private_key_pem: SecretString,
    ) -> Result<Self, StorageError> {
        let chain = parse_chain(&chain_pem)?;
        let leaf = chain
            .first()
            .ok_or_else(|| StorageError::InvalidCertificate {
                reason: "certificate chain is empty".to_owned(),
            })?;
        let metadata = CertMetadata::from_leaf_der(leaf)?;
        Ok(Self {
            name,
            chain_pem,
            private_key_pem,
            metadata,
            #[cfg(feature = "mtc")]
            properties: None,
            #[cfg(feature = "mtc")]
            optional_alternates: Vec::new(),
        })
    }

    /// Returns the certificate name.
    #[must_use]
    pub fn name(&self) -> &CertName {
        &self.name
    }

    /// Returns the PEM-encoded full certificate chain, leaf first.
    #[must_use]
    pub fn chain_pem(&self) -> &str {
        &self.chain_pem
    }

    /// Returns the private key as PKCS#8 PEM.
    #[must_use]
    pub fn private_key_pem(&self) -> &SecretString {
        &self.private_key_pem
    }

    /// Returns the metadata of the leaf certificate.
    #[must_use]
    pub fn metadata(&self) -> &CertMetadata {
        &self.metadata
    }
}

#[cfg(feature = "mtc")]
impl CertificateBundle {
    /// Sets the certificate properties that the CA sent with the chain
    /// (draft-ietf-tls-trust-anchor-ids-08 §7), such as the trust anchor ID of a Merkle Tree
    /// Certificate. An empty list counts as none.
    #[must_use]
    pub fn with_properties(mut self, properties: Option<CertificatePropertyList>) -> Self {
        self.properties = properties.filter(|properties| !properties.is_empty());
        self
    }

    /// Sets the URLs of the optional alternate chains that the CA linked from the chain
    /// (draft-ietf-plants-merkle-tree-certs-09 §9.1), none of them downloaded yet. A URL listed
    /// twice counts once.
    #[must_use]
    pub fn with_optional_alternates(mut self, urls: impl IntoIterator<Item = Url>) -> Self {
        self.optional_alternates.clear();
        for url in urls {
            if self.alternate(&url).is_none() {
                self.optional_alternates
                    .push(StoredAlternate::new(url, None));
            }
        }
        self
    }

    /// Stores the downloaded optional alternate chain from `url`: its PEM certificate chain, leaf
    /// first, and the certificate properties that came with it.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidCertificate`] if `url` is not one of the bundle's optional
    /// alternate chains, or if the chain is empty or its PEM cannot be parsed.
    pub fn set_alternate_chain(
        &mut self,
        url: &Url,
        chain_pem: &str,
        properties: Option<CertificatePropertyList>,
    ) -> Result<(), StorageError> {
        let certificates = parse_chain(chain_pem)?
            .into_iter()
            .map(|certificate| certificate.to_vec())
            .collect();
        let path = CertificatePath::new(properties.unwrap_or_default(), certificates).map_err(
            |error| StorageError::InvalidCertificate {
                reason: error.to_string(),
            },
        )?;
        let Some(index) = self.alternate(url) else {
            return Err(StorageError::InvalidCertificate {
                reason: format!("`{url}` is not an optional alternate chain of the certificate"),
            });
        };
        self.optional_alternates[index] = StoredAlternate::new(url.clone(), Some(path));
        Ok(())
    }

    /// Returns the certificate properties that the CA sent with the chain, or `None` if it sent
    /// none.
    #[must_use]
    pub fn properties(&self) -> Option<&CertificatePropertyList> {
        self.properties.as_ref()
    }

    /// Returns the optional alternate chains, in the order the CA linked them.
    #[must_use]
    pub fn optional_alternates(&self) -> &[StoredAlternate] {
        &self.optional_alternates
    }

    /// Returns every certification path of the certificate as a PEM credential list
    /// (draft-ietf-tls-trust-anchor-ids-08 §7.5): first the chain with its certificate properties,
    /// then each downloaded optional alternate chain with its own. A TLS server that supports
    /// trust anchor IDs can pick the path that a client asks for and fall back to the first one.
    ///
    /// Returns `None` if the bundle has neither certificate properties nor optional alternate
    /// chains, so that the chain alone describes it.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidCertificate`] if the chain cannot be parsed, which a bundle
    /// built by [`try_new`](Self::try_new) rules out.
    pub fn credential_list(&self) -> Result<Option<PemCredentialList>, StorageError> {
        if self.properties.is_none() && self.optional_alternates.is_empty() {
            return Ok(None);
        }
        let invalid = |error: ProtoError| StorageError::InvalidCertificate {
            reason: error.to_string(),
        };
        let main = CertificatePath::new(
            self.properties.clone().unwrap_or_default(),
            self.certificates()?,
        )
        .map_err(invalid)?;
        let mut paths = vec![main];
        paths.extend(
            self.optional_alternates
                .iter()
                .filter_map(|alternate| alternate.path().cloned()),
        );
        PemCredentialList::new(paths).map(Some).map_err(invalid)
    }

    /// Returns the DER certificates of the chain, leaf first.
    pub(crate) fn certificates(&self) -> Result<Vec<Vec<u8>>, StorageError> {
        Ok(parse_chain(&self.chain_pem)?
            .into_iter()
            .map(|certificate| certificate.to_vec())
            .collect())
    }

    /// Restores the certificate properties and optional alternate chains read back from storage.
    pub(crate) fn restore_mtc(
        mut self,
        properties: Option<CertificatePropertyList>,
        optional_alternates: Vec<StoredAlternate>,
    ) -> Self {
        self.properties = properties.filter(|properties| !properties.is_empty());
        self.optional_alternates = optional_alternates;
        self
    }

    /// Returns the index of the optional alternate chain from `url`.
    fn alternate(&self, url: &Url) -> Option<usize> {
        self.optional_alternates
            .iter()
            .position(|alternate| alternate.url() == url)
    }
}

impl Debug for CertificateBundle {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("CertificateBundle");
        debug
            .field("name", &self.name)
            .field("metadata", &self.metadata);
        #[cfg(feature = "mtc")]
        debug
            .field("properties", &self.properties)
            .field("optional_alternates", &self.optional_alternates);
        debug.finish_non_exhaustive()
    }
}

/// Parses a PEM certificate chain.
fn parse_chain(chain_pem: &str) -> Result<Vec<CertificateDer<'static>>, StorageError> {
    CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|error| StorageError::InvalidCertificate {
            reason: format!("failed to parse certificate chain PEM: {error}"),
        })
}
