use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::jwk::Jwk;
use crate::replay_nonce::ReplayNonce;

/// JWS signature algorithms allowed by ACME (RFC 8555 §6.2), including ML-DSA (RFC 9964), plus
/// HS256 for EAB.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum JwsAlgorithm {
    /// ECDSA P-256 + SHA-256.
    #[serde(rename = "ES256")]
    Es256,
    /// ECDSA P-384 + SHA-384.
    #[serde(rename = "ES384")]
    Es384,
    /// Ed25519 (RFC 8037).
    #[serde(rename = "EdDSA")]
    EdDsa,
    /// RSASSA-PKCS1-v1_5 + SHA-256.
    #[serde(rename = "RS256")]
    Rs256,
    /// ML-DSA-44 (FIPS 204, RFC 9964).
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    /// ML-DSA-65 (FIPS 204, RFC 9964).
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, RFC 9964).
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
    /// HMAC-SHA256, used only for External Account Binding (EAB).
    #[serde(rename = "HS256")]
    Hs256,
}

/// Key identification of a JWS protected header: `jwk` or `kid`, never both (RFC 8555 §6.2).
///
/// Expressing the mutual exclusion as an enum means an invalid header carrying both `jwk` and
/// `kid` cannot be constructed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum HeaderAuth<'header> {
    /// Embeds the full public key; used only for `newAccount`, for revocation requests signed
    /// with the certificate private key and for the inner JWS of an account key rollover.
    #[serde(rename = "jwk")]
    Jwk(&'header Jwk),
    /// References a known key by account URL (or by EAB key identifier).
    #[serde(rename = "kid")]
    Kid(Cow<'header, str>),
}

/// JWS protected header (RFC 8555 §6.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProtectedHeader<'header> {
    /// Signature algorithm.
    pub alg: JwsAlgorithm,
    /// Key identification, flattened into a top-level `jwk` or `kid` member.
    #[serde(flatten)]
    pub auth: HeaderAuth<'header>,
    /// Anti-replay nonce; the inner JWS of an External Account Binding or of an account key
    /// rollover carries none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<&'header ReplayNonce>,
    /// Target URL of the request.
    pub url: &'header Url,
}

/// JWS Flattened JSON Serialization (RFC 7515 §7.2.2).
///
/// All three members are `Cow`, so a retry can borrow and reuse the base64url-encoded payload
/// instead of serializing and encoding it again each time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FlattenedJws<'jws> {
    /// Protected header, encoded as base64url.
    pub protected: Cow<'jws, str>,
    /// Payload, encoded as base64url; an empty string for POST-as-GET.
    pub payload: Cow<'jws, str>,
    /// Signature, encoded as base64url.
    pub signature: Cow<'jws, str>,
}

impl FlattenedJws<'_> {
    /// Converts into a `'static` version that owns all of its data.
    #[must_use]
    pub fn into_owned(self) -> FlattenedJws<'static> {
        FlattenedJws {
            protected: Cow::Owned(self.protected.into_owned()),
            payload: Cow::Owned(self.payload.into_owned()),
            signature: Cow::Owned(self.signature.into_owned()),
        }
    }
}
