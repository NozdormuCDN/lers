use std::fmt::Display;
use std::time::Duration;

use lers_crypto::CryptoError;
use lers_proto::{AuthorizationStatus, ChallengeType, ProblemDetails, SubjectId};
use lers_solver::SolverError;
use thiserror::Error;
use tokio::task::JoinError;
use url::Url;

use crate::core_error::CoreError;
use crate::retry_after::RetryAfter;

/// Error returned by [`Issuer`](crate::Issuer).
///
/// Variants about one authorization name its identifier, with wildcards in their `*.` form; the
/// CA's problem document, when there is one, is the error's source and is also returned by
/// [`problem`](Self::problem).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum IssueError {
    /// The CA does not advertise the requested profile, and
    /// [`IssueOptions::unlisted_profile`](crate::IssueOptions::unlisted_profile) refuses it.
    #[error("CA does not advertise profile `{profile}` (it offers: {})", list(.advertised))]
    UnlistedProfile {
        /// Requested profile.
        profile: String,
        /// Profiles listed in the CA's directory.
        advertised: Vec<String>,
    },
    /// Building the CSR or generating the certificate key failed.
    #[error("failed to build the CSR")]
    Csr(#[source] CryptoError),
    /// The blocking task that builds the CSR did not complete.
    #[error("CSR task did not complete")]
    CsrTask(#[source] JoinError),
    /// No configured solver can answer a challenge the CA offers for this identifier.
    #[error("no configured solver can validate `{subject}` (the CA offers: {})", list(.offered))]
    NoSolver {
        /// Identifier of the authorization.
        subject: SubjectId,
        /// Challenge types the CA offers for it.
        offered: Vec<ChallengeType>,
    },
    /// The solver failed to set up the challenge.
    #[error("failed to set up the {challenge} challenge for `{subject}`")]
    Solver {
        /// Identifier being validated.
        subject: SubjectId,
        /// Challenge type.
        challenge: ChallengeType,
        /// Solver error.
        #[source]
        source: Box<SolverError>,
    },
    /// The CA could not validate the identifier, so its authorization is invalid.
    #[error("CA could not validate `{subject}`{}", challenge_suffix(.challenge.as_ref()))]
    ChallengeFailed {
        /// Identifier being validated.
        subject: SubjectId,
        /// Challenge that failed, if the CA marked one.
        challenge: Option<ChallengeType>,
        /// The CA's explanation, taken from the failed challenge.
        #[source]
        problem: Option<Box<ProblemDetails>>,
    },
    /// The authorization is deactivated, expired or revoked and can no longer become valid.
    #[error("authorization for `{subject}` is {} and cannot become valid", status_name(*.status))]
    AuthorizationUnusable {
        /// Identifier of the authorization.
        subject: SubjectId,
        /// Status returned by the CA.
        status: AuthorizationStatus,
    },
    /// Fetching an authorization of the order failed, so its identifier is unknown.
    #[error("failed to fetch authorization {url}")]
    AuthorizationFetch {
        /// Authorization URL.
        url: Url,
        /// Underlying error.
        #[source]
        source: Box<CoreError>,
    },
    /// A request about one authorization failed.
    #[error("request for the authorization of `{subject}` failed")]
    Authorization {
        /// Identifier of the authorization.
        subject: SubjectId,
        /// Underlying error.
        #[source]
        source: CoreError,
    },
    /// The issuance did not finish within [`IssueOptions::timeout`](crate::IssueOptions::timeout).
    #[error("issuance did not finish within {timeout:?}")]
    Timeout {
        /// The configured timeout.
        timeout: Duration,
    },
    /// Creating, finalizing or downloading the order failed.
    #[error(transparent)]
    Core(#[from] CoreError),
}

impl IssueError {
    /// Returns the CA's problem document, if the failure came with one.
    #[must_use]
    pub fn problem(&self) -> Option<&ProblemDetails> {
        match self {
            Self::ChallengeFailed { problem, .. } => problem.as_deref(),
            Self::AuthorizationFetch { source, .. } => core_problem(source),
            Self::Authorization { source, .. } | Self::Core(source) => core_problem(source),
            _ => None,
        }
    }

    /// Returns the identifier the failure concerns, if it concerns a single one.
    #[must_use]
    pub fn subject(&self) -> Option<&SubjectId> {
        match self {
            Self::NoSolver { subject, .. }
            | Self::Solver { subject, .. }
            | Self::ChallengeFailed { subject, .. }
            | Self::AuthorizationUnusable { subject, .. }
            | Self::Authorization { subject, .. } => Some(subject),
            _ => None,
        }
    }

    /// Returns the retry time the CA suggested with its error, such as for `rateLimited`.
    #[must_use]
    pub fn retry_after(&self) -> Option<RetryAfter> {
        match self {
            Self::AuthorizationFetch { source, .. } => core_retry_after(source),
            Self::Authorization { source, .. } | Self::Core(source) => core_retry_after(source),
            _ => None,
        }
    }
}

fn core_problem(error: &CoreError) -> Option<&ProblemDetails> {
    match error {
        CoreError::OrderInvalid { problem } => problem.as_deref(),
        error => error.problem(),
    }
}

fn core_retry_after(error: &CoreError) -> Option<RetryAfter> {
    match error {
        CoreError::Acme { retry_after, .. } => *retry_after,
        _ => None,
    }
}

fn list<T: Display>(items: &[T]) -> String {
    if items.is_empty() {
        return "none".to_owned();
    }
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn challenge_suffix(challenge: Option<&ChallengeType>) -> String {
    challenge.map_or_else(String::new, |challenge| format!(" with {challenge}"))
}

/// Returns the RFC 8555 name of an authorization status.
fn status_name(status: AuthorizationStatus) -> &'static str {
    match status {
        AuthorizationStatus::Pending => "pending",
        AuthorizationStatus::Valid => "valid",
        AuthorizationStatus::Invalid => "invalid",
        AuthorizationStatus::Deactivated => "deactivated",
        AuthorizationStatus::Expired => "expired",
        AuthorizationStatus::Revoked => "revoked",
    }
}
