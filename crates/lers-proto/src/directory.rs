use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use url::Url;

/// ACME directory resource (RFC 8555 §7.1.1), including the RFC 9773 `renewalInfo` endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Directory {
    /// Endpoint for fetching a new nonce.
    pub new_nonce: Url,
    /// Endpoint for registering an account.
    pub new_account: Url,
    /// Endpoint for creating an order.
    pub new_order: Url,
    /// Pre-authorization endpoint; most CAs do not offer it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_authz: Option<Url>,
    /// Endpoint for revoking a certificate.
    pub revoke_cert: Url,
    /// Endpoint for account key rollover.
    pub key_change: Url,
    /// ARI renewal information endpoint (RFC 9773).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal_info: Option<Url>,
    /// Directory metadata.
    #[serde(default)]
    pub meta: DirectoryMeta,
}

/// The `meta` object of an ACME directory.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct DirectoryMeta {
    /// URL of the current terms of service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_of_service: Option<Url>,
    /// URL of the CA's website.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<Url>,
    /// Domain names the CA uses in CAA records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caa_identities: Vec<String>,
    /// Whether External Account Binding (EAB) is required.
    #[serde(default)]
    pub external_account_required: bool,
    /// Certificate profiles offered by the CA (draft-ietf-acme-profiles-03), mapping each profile
    /// name to a human-readable description.
    ///
    /// Clients should not request a profile that is not listed here; a CA that rejects an order
    /// because of its profile answers with [`AcmeErrorCode::InvalidProfile`].
    ///
    /// [`AcmeErrorCode::InvalidProfile`]: crate::AcmeErrorCode::InvalidProfile
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profiles: BTreeMap<String, String>,
}
