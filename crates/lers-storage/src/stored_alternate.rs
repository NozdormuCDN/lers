use std::fmt::{self, Debug, Formatter};

use lers_proto::CertificatePath;
use url::Url;

/// An optional alternate chain of a stored certificate (draft-ietf-plants-merkle-tree-certs-09
/// §9.1), such as the landmark-relative form of a Merkle Tree Certificate: the URL that the CA
/// linked it from and, once downloaded, the chain with its certificate properties.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredAlternate {
    url: Url,
    path: Option<CertificatePath>,
}

impl StoredAlternate {
    pub(crate) fn new(url: Url, path: Option<CertificatePath>) -> Self {
        Self { url, path }
    }

    /// Returns the URL of the chain at the CA.
    #[must_use]
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Returns the downloaded chain with its certificate properties, or `None` while it is not
    /// downloaded.
    #[must_use]
    pub fn path(&self) -> Option<&CertificatePath> {
        self.path.as_ref()
    }
}

impl Debug for StoredAlternate {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredAlternate")
            .field("url", &self.url.as_str())
            .field("path", &self.path)
            .finish()
    }
}
