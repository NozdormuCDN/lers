//! Derives challenge response digests from a key authorization.

use lers_proto::{Dns01TxtValue, KeyAuthorization};

use crate::acme_signer;

/// Computes the DNS-01 TXT record value: `base64url(SHA-256(key authorization))` (RFC 8555 §8.4).
#[must_use]
pub fn dns01_txt_value(key_authorization: &KeyAuthorization) -> Dns01TxtValue {
    Dns01TxtValue::from_digest(&acme_signer::sha256(key_authorization.as_str().as_bytes()))
}

/// Computes the raw 32-byte digest for the TLS-ALPN-01 `acmeIdentifier` extension (RFC 8737 §3).
#[must_use]
pub fn tls_alpn01_digest(key_authorization: &KeyAuthorization) -> [u8; 32] {
    acme_signer::sha256(key_authorization.as_str().as_bytes())
}
