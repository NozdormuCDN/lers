use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use lers_proto::JwsAlgorithm;
use serde::{Deserialize, Serialize};

use crate::crypto_error::CryptoError;

/// Algorithms supported for account keys and certificate private keys.
///
/// There is deliberately no `Default`: the recommended algorithm differs by purpose. Use
/// [`KeyAlgorithm::ACCOUNT_DEFAULT`] for account keys and [`KeyAlgorithm::CERTIFICATE_DEFAULT`]
/// for certificate keys.
///
/// The ML-DSA algorithms need the `ml-dsa` feature. lers uses them for certificate keys only and
/// does not sign ACME requests with them, so [`KeyAlgorithm::jws_algorithm`] returns `None` for
/// them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// ECDSA P-256 (signs with ES256).
    EcP256,
    /// ECDSA P-384 (signs with ES384).
    EcP384,
    /// Ed25519 (signs with `EdDSA`).
    ///
    /// RFC 8555 §6.2 only says servers SHOULD accept it for account keys, and CA support for
    /// Ed25519 certificate keys varies.
    Ed25519,
    /// RSA, 2048 bits (signs with RS256).
    Rsa2048,
    /// RSA, 3072 bits (signs with RS256).
    Rsa3072,
    /// RSA, 4096 bits (signs with RS256).
    Rsa4096,
    /// ML-DSA-44 (FIPS 204, NIST security category 2), for certificate keys only.
    #[cfg(feature = "ml-dsa")]
    #[serde(rename = "ml-dsa-44")]
    MlDsa44,
    /// ML-DSA-65 (FIPS 204, NIST security category 3), for certificate keys only.
    #[cfg(feature = "ml-dsa")]
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, NIST security category 5), for certificate keys only.
    #[cfg(feature = "ml-dsa")]
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
}

impl KeyAlgorithm {
    /// Default algorithm for ACME account keys: ECDSA P-256.
    ///
    /// RFC 8555 §6.2 requires every ACME server to implement ES256, so this key works with any
    /// conforming CA.
    pub const ACCOUNT_DEFAULT: Self = Self::EcP256;

    /// Default algorithm for certificate private keys: ECDSA P-384.
    ///
    /// Let's Encrypt recommends that ACME clients default to 384-bit ECDSA certificate keys, and to
    /// 3072-bit keys when RSA is requested (announcement of 2026-12-03).
    pub const CERTIFICATE_DEFAULT: Self = Self::EcP384;

    /// Returns the algorithm with which a key of this algorithm signs ACME requests (JWS), or
    /// `None` if lers uses such keys for certificates only.
    #[must_use]
    pub fn jws_algorithm(self) -> Option<JwsAlgorithm> {
        match self {
            Self::EcP256 => Some(JwsAlgorithm::Es256),
            Self::EcP384 => Some(JwsAlgorithm::Es384),
            Self::Ed25519 => Some(JwsAlgorithm::EdDsa),
            Self::Rsa2048 | Self::Rsa3072 | Self::Rsa4096 => Some(JwsAlgorithm::Rs256),
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => None,
        }
    }

    /// Returns the name used on the command line and in configuration files.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::EcP256 => "ec-p256",
            Self::EcP384 => "ec-p384",
            Self::Ed25519 => "ed25519",
            Self::Rsa2048 => "rsa2048",
            Self::Rsa3072 => "rsa3072",
            Self::Rsa4096 => "rsa4096",
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44 => "ml-dsa-44",
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65 => "ml-dsa-65",
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    /// Returns every supported algorithm, grouped by key family in ascending key size.
    #[must_use]
    pub fn all() -> &'static [KeyAlgorithm] {
        &[
            Self::EcP256,
            Self::EcP384,
            Self::Ed25519,
            Self::Rsa2048,
            Self::Rsa3072,
            Self::Rsa4096,
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44,
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65,
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87,
        ]
    }
}

impl Display for KeyAlgorithm {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for KeyAlgorithm {
    type Err = CryptoError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::all()
            .iter()
            .copied()
            .find(|algorithm| algorithm.name() == input)
            .ok_or(CryptoError::UnsupportedKey {
                reason: "unknown key algorithm name",
            })
    }
}
