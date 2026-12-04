use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use url::Url;

use crate::ari_cert_id::AriCertId;
use crate::problem_details::ProblemDetails;
use crate::subject_id::SubjectId;

/// Order status (RFC 8555 §7.1.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OrderStatus {
    /// Some authorizations are not complete yet.
    Pending,
    /// All authorizations are complete; the client can submit a CSR.
    Ready,
    /// The server is issuing the certificate.
    Processing,
    /// The certificate has been issued.
    Valid,
    /// The order failed.
    Invalid,
}

/// Order resource returned by the server (RFC 8555 §7.1.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Order {
    /// Order status.
    pub status: OrderStatus,
    /// Time at which the order expires.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires: Option<OffsetDateTime>,
    /// Identifiers that the order covers.
    pub identifiers: Vec<SubjectId>,
    /// Requested start of the certificate's validity period.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub not_before: Option<OffsetDateTime>,
    /// Requested end of the certificate's validity period.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub not_after: Option<OffsetDateTime>,
    /// Reason why the order failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ProblemDetails>,
    /// URLs of the authorizations associated with the order.
    pub authorizations: Vec<Url>,
    /// Endpoint for submitting the CSR.
    pub finalize: Url,
    /// URL for downloading the certificate once it has been issued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<Url>,
    /// Certificate profile used by the order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Old certificate that this order replaces (RFC 9773).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<AriCertId>,
}

/// `newOrder` request payload (RFC 8555 §7.4).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewOrder {
    /// Identifiers being requested.
    pub identifiers: Vec<SubjectId>,
    /// Requested start of the certificate's validity period.
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub not_before: Option<OffsetDateTime>,
    /// Requested end of the certificate's validity period.
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub not_after: Option<OffsetDateTime>,
    /// Certificate profile name (ACME Profiles extension).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Old certificate to replace (RFC 9773).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaces: Option<AriCertId>,
}

/// `finalize` request payload: a base64url-encoded DER CSR (RFC 8555 §7.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct FinalizeOrder<'csr> {
    /// DER CSR, encoded as base64url.
    pub csr: &'csr str,
}
