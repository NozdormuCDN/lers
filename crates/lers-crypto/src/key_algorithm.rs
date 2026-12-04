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

    /// Returns the signature algorithm this key uses in ACME JWS.
    #[must_use]
    pub fn jws_algorithm(self) -> JwsAlgorithm {
        match self {
            Self::EcP256 => JwsAlgorithm::Es256,
            Self::EcP384 => JwsAlgorithm::Es384,
            Self::Ed25519 => JwsAlgorithm::EdDsa,
            Self::Rsa2048 | Self::Rsa3072 | Self::Rsa4096 => JwsAlgorithm::Rs256,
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
