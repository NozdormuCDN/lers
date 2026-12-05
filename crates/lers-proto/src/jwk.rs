use serde::ser::{Serialize, SerializeMap, Serializer};

use crate::base64url;
use crate::flattened_jws::JwsAlgorithm;

/// NIST elliptic curves supported in JWKs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EcCurve {
    /// NIST P-256, used with ES256.
    P256,
    /// NIST P-384, used with ES384.
    P384,
}

impl EcCurve {
    /// Returns the value of the JWK `crv` member.
    #[must_use]
    pub fn jwk_name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
        }
    }
}

/// ML-DSA parameter sets (FIPS 204), which an `AKP` JWK names in its `alg` member (RFC 9964).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MlDsaParameterSet {
    /// ML-DSA-44, NIST security category 2.
    MlDsa44,
    /// ML-DSA-65, NIST security category 3.
    MlDsa65,
    /// ML-DSA-87, NIST security category 5.
    MlDsa87,
}

impl MlDsaParameterSet {
    /// Returns the JWS algorithm of keys of this parameter set, which is also the value of their
    /// JWK `alg` member.
    #[must_use]
    pub fn jws_algorithm(self) -> JwsAlgorithm {
        match self {
            Self::MlDsa44 => JwsAlgorithm::MlDsa44,
            Self::MlDsa65 => JwsAlgorithm::MlDsa65,
            Self::MlDsa87 => JwsAlgorithm::MlDsa87,
        }
    }
}

/// JWK form of the account public key (RFC 7517), holding only the members RFC 7638 requires.
///
/// `Serialize` emits the members strictly in lexicographic order of their names. A compact
/// serializer (no whitespace) therefore yields the exact RFC 7638 Thumbprint hash input, so the
/// JWS header and the Thumbprint share the same canonicalization logic. For an `AKP` (ML-DSA)
/// key, these members are `alg`, `kty` and `pub`: RFC 9964 requires `alg` in every `AKP` key and
/// in its Thumbprint.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Jwk(JwkKey);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum JwkKey {
    Ec {
        curve: EcCurve,
        x: String,
        y: String,
    },
    Ed25519 {
        x: String,
    },
    Rsa {
        n: String,
        e: String,
    },
    MlDsa {
        parameter_set: MlDsaParameterSet,
        public_key: String,
    },
}

impl Jwk {
    /// Creates a JWK from the X and Y coordinates of an elliptic curve public key point, given as
    /// fixed-length big-endian bytes.
    #[must_use]
    pub fn from_ec_coordinates(curve: EcCurve, x: &[u8], y: &[u8]) -> Self {
        Self(JwkKey::Ec {
            curve,
            x: base64url::encode(x),
            y: base64url::encode(y),
        })
    }

    /// Creates an `OKP` JWK from a 32-byte Ed25519 public key (RFC 8037).
    #[must_use]
    pub fn from_ed25519(public_key: &[u8]) -> Self {
        Self(JwkKey::Ed25519 {
            x: base64url::encode(public_key),
        })
    }

    /// Creates a JWK from the RSA modulus and public exponent (big-endian, no leading zeros).
    #[must_use]
    pub fn from_rsa_components(modulus: &[u8], exponent: &[u8]) -> Self {
        Self(JwkKey::Rsa {
            n: base64url::encode(modulus),
            e: base64url::encode(exponent),
        })
    }

    /// Creates an `AKP` JWK from an ML-DSA public key in its FIPS 204 encoding (RFC 9964).
    #[must_use]
    pub fn from_ml_dsa(parameter_set: MlDsaParameterSet, public_key: &[u8]) -> Self {
        Self(JwkKey::MlDsa {
            parameter_set,
            public_key: base64url::encode(public_key),
        })
    }

    /// Returns the value of the JWK `kty` member.
    #[must_use]
    pub fn key_type(&self) -> &'static str {
        match &self.0 {
            JwkKey::Ec { .. } => "EC",
            JwkKey::Ed25519 { .. } => "OKP",
            JwkKey::Rsa { .. } => "RSA",
            JwkKey::MlDsa { .. } => "AKP",
        }
    }
}

impl Serialize for Jwk {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // RFC 7638 §3.2: required members are sorted lexicographically by Unicode code point.
        let kty = self.key_type();
        match &self.0 {
            JwkKey::Ec { curve, x, y } => {
                let mut map = serializer.serialize_map(Some(4))?;
                map.serialize_entry("crv", curve.jwk_name())?;
                map.serialize_entry("kty", kty)?;
                map.serialize_entry("x", x)?;
                map.serialize_entry("y", y)?;
                map.end()
            }
            JwkKey::Ed25519 { x } => {
                let mut map = serializer.serialize_map(Some(3))?;
                map.serialize_entry("crv", "Ed25519")?;
                map.serialize_entry("kty", kty)?;
                map.serialize_entry("x", x)?;
                map.end()
            }
            JwkKey::Rsa { n, e } => {
                let mut map = serializer.serialize_map(Some(3))?;
                map.serialize_entry("e", e)?;
                map.serialize_entry("kty", kty)?;
                map.serialize_entry("n", n)?;
                map.end()
            }
            JwkKey::MlDsa {
                parameter_set,
                public_key,
            } => {
                let mut map = serializer.serialize_map(Some(3))?;
                map.serialize_entry("alg", &parameter_set.jws_algorithm())?;
                map.serialize_entry("kty", kty)?;
                map.serialize_entry("pub", public_key)?;
                map.end()
            }
        }
    }
}
