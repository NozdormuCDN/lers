use std::error::Error;
use std::fmt::{self, Display, Formatter};

use serde::{Deserialize, Serialize};

use crate::acme_error_code::AcmeErrorCode;
use crate::subject_id::SubjectId;

/// RFC 7807 problem details, the payload of every ACME server error response (RFC 8555 §6.7).
///
/// `Display` renders `subproblems` as a diagnostic tree, so the failure reason of each identifier
/// in a compound error is visible at a glance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProblemDetails {
    /// Error type; treated as `about:blank` when absent, per RFC 7807.
    #[serde(rename = "type", default = "AcmeErrorCode::about_blank")]
    pub kind: AcmeErrorCode,
    /// Short, human-readable title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Detailed human-readable explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// HTTP status code, matching that of the response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// URI that identifies this occurrence of the problem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// Subproblems broken down by identifier.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subproblems: Vec<Subproblem>,
}

/// Subproblem for a single identifier within a compound error (RFC 8555 §6.7.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Subproblem {
    /// Error type of the subproblem.
    #[serde(rename = "type", default = "AcmeErrorCode::about_blank")]
    pub kind: AcmeErrorCode,
    /// Detailed human-readable explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Identifier that the subproblem concerns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<SubjectId>,
}

impl ProblemDetails {
    /// Creates problem details with only a type and a detail.
    #[must_use]
    pub fn new(kind: AcmeErrorCode, detail: Option<String>) -> Self {
        Self {
            kind,
            title: None,
            detail,
            status: None,
            instance: None,
            subproblems: Vec::new(),
        }
    }

    /// Returns the subproblem for the given identifier.
    #[must_use]
    pub fn subproblem_for(&self, subject: &SubjectId) -> Option<&Subproblem> {
        self.subproblems
            .iter()
            .find(|subproblem| subproblem.identifier.as_ref() == Some(subject))
    }

    /// Iterates over the error types in the problem tree, root first and then each subproblem.
    pub fn kinds(&self) -> impl Iterator<Item = &AcmeErrorCode> + use<'_> {
        std::iter::once(&self.kind).chain(self.subproblems.iter().map(|sub| &sub.kind))
    }
}

impl Display for ProblemDetails {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.kind)?;
        if let Some(status) = self.status {
            write!(f, " (HTTP {status})")?;
        }
        if let Some(detail) = &self.detail {
            write!(f, ": {detail}")?;
        }
        let last = self.subproblems.len().saturating_sub(1);
        for (index, subproblem) in self.subproblems.iter().enumerate() {
            let branch = if index == last { "└─" } else { "├─" };
            write!(f, "\n{branch} ")?;
            if let Some(identifier) = &subproblem.identifier {
                write!(f, "[{}:{identifier}] ", identifier.kind())?;
            }
            write!(f, "{}", subproblem.kind)?;
            if let Some(detail) = &subproblem.detail {
                write!(f, ": {detail}")?;
            }
        }
        Ok(())
    }
}

impl Error for ProblemDetails {}
