use lers_crypto::{CsrBuilder, KeyAlgorithm, MustStaple, PrivateKeyMaterial};
use lers_proto::{AriCertId, SubjectId};

/// What [`Issuer`](crate::Issuer) should issue.
///
/// Like [`CsrBuilder`], a request always holds at least one identifier, and each certificate gets
/// a freshly generated [`KeyAlgorithm::CERTIFICATE_DEFAULT`] key unless told otherwise. Duplicate
/// identifiers are dropped, keeping the order of first appearance; the first identifier becomes
/// the certificate's `CommonName` when it fits.
#[derive(Debug)]
pub struct IssueRequest {
    csr: CsrBuilder,
    profile: Option<String>,
    replaces: Option<AriCertId>,
    preferred_chain: Option<String>,
}

/// The parts of a request, taken apart by the issuer.
pub(crate) struct IssueParts {
    pub(crate) csr: CsrBuilder,
    pub(crate) identifiers: Vec<SubjectId>,
    pub(crate) profile: Option<String>,
    pub(crate) replaces: Option<AriCertId>,
    pub(crate) preferred_chain: Option<String>,
}

impl IssueRequest {
    /// Creates a request for a certificate whose first identifier is `first_subject`.
    #[must_use]
    pub fn new(first_subject: SubjectId) -> Self {
        Self {
            csr: CsrBuilder::new(first_subject),
            profile: None,
            replaces: None,
            preferred_chain: None,
        }
    }

    /// Adds an identifier.
    #[must_use]
    pub fn subject(mut self, subject: SubjectId) -> Self {
        self.csr = self.csr.subject(subject);
        self
    }

    /// Adds several identifiers.
    #[must_use]
    pub fn subjects(mut self, subjects: impl IntoIterator<Item = SubjectId>) -> Self {
        self.csr = self.csr.subjects(subjects);
        self
    }

    /// Generates the certificate key with this algorithm instead of
    /// [`KeyAlgorithm::CERTIFICATE_DEFAULT`].
    #[must_use]
    pub fn key_algorithm(mut self, algorithm: KeyAlgorithm) -> Self {
        self.csr = self.csr.key_algorithm(algorithm);
        self
    }

    /// Uses an existing certificate key, for example to keep the key across renewals.
    #[must_use]
    pub fn private_key(mut self, key: PrivateKeyMaterial) -> Self {
        self.csr = self.csr.private_key(key);
        self
    }

    /// Sets whether to request OCSP Must-Staple (RFC 7633).
    #[must_use]
    pub fn must_staple(mut self, must_staple: MustStaple) -> Self {
        self.csr = self.csr.must_staple(must_staple);
        self
    }

    /// Requests a certificate profile (draft-ietf-acme-profiles).
    ///
    /// The issuer refuses a profile the CA does not advertise unless
    /// [`IssueOptions::unlisted_profile`](crate::IssueOptions::unlisted_profile) allows it.
    #[must_use]
    pub fn profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = Some(profile.into());
        self
    }

    /// Marks the order as the renewal of the certificate with this ARI CertID (RFC 9773 §5).
    ///
    /// The issuer leaves `replaces` out if the CA does not advertise ARI, and retries without it
    /// if the CA answers `alreadyReplaced`.
    #[must_use]
    pub fn replaces(mut self, certificate: AriCertId) -> Self {
        self.replaces = Some(certificate);
        self
    }

    /// Prefers the chain whose topmost certificate was issued by this `CommonName`, if the CA
    /// offers such a chain (RFC 8555 §7.4.2); otherwise the CA's default chain is kept.
    ///
    /// This matches the `--preferred-chain` option of lego and Certbot.
    #[must_use]
    pub fn preferred_chain(mut self, issuer_common_name: impl Into<String>) -> Self {
        self.preferred_chain = Some(issuer_common_name.into());
        self
    }

    /// Returns the identifiers to order, without duplicates, in order of first appearance.
    #[must_use]
    pub fn identifiers(&self) -> Vec<SubjectId> {
        let mut identifiers: Vec<SubjectId> = Vec::new();
        for subject in self.csr.pending_subjects() {
            if !identifiers.contains(subject) {
                identifiers.push(subject.clone());
            }
        }
        identifiers
    }

    pub(crate) fn into_parts(self) -> IssueParts {
        IssueParts {
            identifiers: self.identifiers(),
            csr: self.csr,
            profile: self.profile,
            replaces: self.replaces,
            preferred_chain: self.preferred_chain,
        }
    }
}
