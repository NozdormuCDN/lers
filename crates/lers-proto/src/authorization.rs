use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::challenge::{Challenge, ChallengeType};
use crate::subject_id::SubjectId;

/// Authorization status (RFC 8555 §7.1.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthorizationStatus {
    /// Waiting for a challenge to be completed.
    Pending,
    /// The authorization is valid.
    Valid,
    /// The authorization failed.
    Invalid,
    /// The client has deactivated the authorization.
    Deactivated,
    /// The authorization has expired.
    Expired,
    /// The server has revoked the authorization.
    Revoked,
}

/// Authorization resource returned by the server (RFC 8555 §7.1.4).
///
/// In an authorization for a wildcard order, `identifier` is the base domain without the `*.`
/// prefix, and `wildcard` is `true`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Authorization {
    /// Identifier being authorized.
    pub identifier: SubjectId,
    /// Authorization status.
    pub status: AuthorizationStatus,
    /// Time at which the authorization expires.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires: Option<OffsetDateTime>,
    /// Challenges the client can choose from.
    pub challenges: Vec<Challenge>,
    /// Whether the authorization comes from a wildcard identifier.
    #[serde(default)]
    pub wildcard: bool,
}

impl Authorization {
    /// Finds the challenge of the given type.
    #[must_use]
    pub fn challenge(&self, kind: &ChallengeType) -> Option<&Challenge> {
        self.challenges
            .iter()
            .find(|challenge| &challenge.kind == kind)
    }
}
