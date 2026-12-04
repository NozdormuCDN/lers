use std::iter;

use lers_crypto::KeyAlgorithm;
use lers_proto::SubjectId;

use crate::issue_request::IssueRequest;

/// What a [`Renewer`](crate::Renewer) requests every time it issues a certificate.
///
/// An [`IssueRequest`] is used up by one issuance; a spec produces a fresh request for each one,
/// so every certificate gets a newly generated key. The first identifier becomes the
/// certificate's common name when it fits, and duplicate identifiers are dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateSpec {
    first: SubjectId,
    others: Vec<SubjectId>,
    key_algorithm: KeyAlgorithm,
    profile: Option<String>,
    preferred_chain: Option<String>,
}

impl CertificateSpec {
    /// Creates a spec whose first identifier is `first_subject`, with
    /// [`KeyAlgorithm::CERTIFICATE_DEFAULT`] keys.
    #[must_use]
    pub fn new(first_subject: SubjectId) -> Self {
        Self {
            first: first_subject,
            others: Vec::new(),
            key_algorithm: KeyAlgorithm::CERTIFICATE_DEFAULT,
            profile: None,
            preferred_chain: None,
        }
    }

    /// Adds an identifier.
    #[must_use]
    pub fn subject(mut self, subject: SubjectId) -> Self {
        self.others.push(subject);
        self
    }

    /// Adds several identifiers.
    #[must_use]
    pub fn subjects(mut self, subjects: impl IntoIterator<Item = SubjectId>) -> Self {
        self.others.extend(subjects);
        self
    }

    /// Generates certificate keys with this algorithm.
    #[must_use]
    pub fn key_algorithm(mut self, algorithm: KeyAlgorithm) -> Self {
        self.key_algorithm = algorithm;
        self
    }

    /// Requests a certificate profile; see [`IssueRequest::profile`].
    #[must_use]
    pub fn profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = Some(profile.into());
        self
    }

    /// Prefers an alternate chain; see [`IssueRequest::preferred_chain`].
    #[must_use]
    pub fn preferred_chain(mut self, issuer_common_name: impl Into<String>) -> Self {
        self.preferred_chain = Some(issuer_common_name.into());
        self
    }

    /// Returns the identifiers in the order they were added.
    pub fn identifiers(&self) -> impl Iterator<Item = &SubjectId> + use<'_> {
        iter::once(&self.first).chain(&self.others)
    }

    /// Builds a request for one issuance.
    #[must_use]
    pub fn issue_request(&self) -> IssueRequest {
        let mut request = IssueRequest::new(self.first.clone())
            .subjects(self.others.iter().cloned())
            .key_algorithm(self.key_algorithm);
        if let Some(profile) = &self.profile {
            request = request.profile(profile.clone());
        }
        if let Some(issuer) = &self.preferred_chain {
            request = request.preferred_chain(issuer.clone());
        }
        request
    }
}
