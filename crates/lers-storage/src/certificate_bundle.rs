use std::fmt::{self, Debug, Formatter};

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use secrecy::SecretString;

use crate::cert_metadata::CertMetadata;
use crate::cert_name::CertName;
use crate::storage_error::StorageError;

/// A complete certificate: the certificate chain, the private key and the parsed metadata.
///
/// The metadata is always parsed from the leaf certificate of the chain, so it can never
/// disagree with the certificate itself. `Debug` does not print the private key.
#[derive(Clone)]
pub struct CertificateBundle {
    name: CertName,
    chain_pem: String,
    private_key_pem: SecretString,
    metadata: CertMetadata,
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
        let mut chain = CertificateDer::pem_slice_iter(chain_pem.as_bytes());
        let leaf = chain
            .next()
            .ok_or_else(|| StorageError::InvalidCertificate {
                reason: "certificate chain is empty".to_owned(),
            })?
            .map_err(|error| invalid_pem(&error))?;
        for certificate in chain {
            certificate.map_err(|error| invalid_pem(&error))?;
        }
        let metadata = CertMetadata::from_leaf_der(&leaf)?;
        Ok(Self {
            name,
            chain_pem,
            private_key_pem,
            metadata,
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

impl Debug for CertificateBundle {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateBundle")
            .field("name", &self.name)
            .field("metadata", &self.metadata)
            .finish_non_exhaustive()
    }
}

fn invalid_pem(error: &rustls_pki_types::pem::Error) -> StorageError {
    StorageError::InvalidCertificate {
        reason: format!("failed to parse certificate chain PEM: {error}"),
    }
}
