use lers_proto::{ChallengeType, Order, SubjectId};
use url::Url;

/// Why [`Issuer`](crate::Issuer) left `replaces` out of the order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplacesOmitted {
    /// The CA's directory has no `renewalInfo` endpoint, and RFC 9773 §5 says clients SHOULD NOT
    /// send `replaces` to such a CA.
    AriUnsupported,
    /// The CA answered `alreadyReplaced` because another order already replaced the certificate,
    /// so the order was placed again without `replaces`.
    AlreadyReplaced,
}

/// Progress reported by [`Issuer::issue_with_events`](crate::Issuer::issue_with_events).
///
/// Authorizations are processed concurrently, so events for different identifiers can
/// interleave. Wildcard identifiers are reported in their `*.` form.
#[derive(Debug)]
#[non_exhaustive]
pub enum IssueEvent<'event> {
    /// The order will be placed without `replaces`.
    ReplacesOmitted {
        /// Why `replaces` was left out.
        reason: ReplacesOmitted,
    },
    /// The CA created the order.
    OrderCreated {
        /// Order URL.
        url: &'event Url,
        /// Order object returned by the CA.
        order: &'event Order,
    },
    /// The authorization was already valid, so no challenge is needed.
    AuthorizationReused {
        /// Identifier of the authorization.
        subject: &'event SubjectId,
    },
    /// The solver is setting up the challenge.
    ChallengeStarted {
        /// Identifier being validated.
        subject: &'event SubjectId,
        /// Challenge type.
        challenge: &'event ChallengeType,
    },
    /// The challenge is set up and the CA has been asked to validate it.
    ChallengeSubmitted {
        /// Identifier being validated.
        subject: &'event SubjectId,
        /// Challenge type.
        challenge: &'event ChallengeType,
    },
    /// The authorization is valid.
    AuthorizationValid {
        /// Identifier of the authorization.
        subject: &'event SubjectId,
    },
    /// A pending authorization was deactivated because the issuance failed (RFC 8555 §7.5.2).
    AuthorizationDeactivated {
        /// Identifier of the authorization.
        subject: &'event SubjectId,
    },
    /// The CSR is being submitted.
    Finalizing {
        /// Order URL.
        url: &'event Url,
    },
    /// The requested preferred chain was not offered, so the CA's default chain is kept.
    PreferredChainUnavailable {
        /// The requested issuer `CommonName`.
        issuer: &'event str,
    },
    /// The certificate was downloaded.
    CertificateIssued {
        /// Certificate URL.
        url: &'event Url,
    },
}
