use serde::{Deserialize, Serialize};
use url::Url;

use crate::flattened_jws::FlattenedJws;
use crate::jwk::Jwk;

/// Account status (RFC 8555 §7.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountStatus {
    /// The account is usable.
    Valid,
    /// The client has deactivated the account.
    Deactivated,
    /// The server has revoked the account.
    Revoked,
}

/// Account resource returned by the server (RFC 8555 §7.1.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Account {
    /// Account status.
    pub status: AccountStatus,
    /// Contact URLs, usually with the `mailto:` scheme.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contact: Vec<Url>,
    /// Whether the terms of service have been agreed to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_of_service_agreed: Option<bool>,
    /// URL of the account's order list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orders: Option<Url>,
}

/// `newAccount` request payload (RFC 8555 §7.3).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewAccount<'jws> {
    /// Contact URLs.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contact: Vec<Url>,
    /// Whether the client agrees to the terms of service.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terms_of_service_agreed: Option<bool>,
    /// When `true`, the server only looks up an existing account and does not create a new one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub only_return_existing: Option<bool>,
    /// External Account Binding (EAB, RFC 8555 §7.3.4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_account_binding: Option<FlattenedJws<'jws>>,
}

/// `keyChange` object (RFC 8555 §7.3.5): the payload of the inner JWS of an account key
/// rollover, which the new key signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyChange<'request> {
    /// URL of the account, exactly as the CA returned it in the `Location` header.
    pub account: &'request Url,
    /// JWK of the current account key.
    pub old_key: &'request Jwk,
}
