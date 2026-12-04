use std::fmt::{self, Debug, Formatter};

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::error::Unspecified;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair,
};
use rustls_pki_types::PrivatePkcs8KeyDer;
use secrecy::{ExposeSecret, SecretBox, SecretString};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::crypto_error::CryptoError;
use crate::key_algorithm::KeyAlgorithm;
#[cfg(feature = "ml-dsa")]
use crate::ml_dsa;
use crate::pem;

/// Modulus length in bytes of a 2048-bit RSA key.
const RSA_2048_MODULUS_LEN: usize = 256;
/// Modulus length in bytes of a 3072-bit RSA key.
const RSA_3072_MODULUS_LEN: usize = 384;
/// Modulus length in bytes of a 4096-bit RSA key.
const RSA_4096_MODULUS_LEN: usize = 512;
/// Why [`PrivateKeyMaterial::from_pkcs8_der`] rejects a key of an unsupported algorithm.
#[cfg(not(feature = "ml-dsa"))]
const UNSUPPORTED_ALGORITHM: &str = "not an ECDSA P-256/P-384, Ed25519 or RSA PKCS#8 private key";
/// Why [`PrivateKeyMaterial::from_pkcs8_der`] rejects a key of an unsupported algorithm.
#[cfg(feature = "ml-dsa")]
const UNSUPPORTED_ALGORITHM: &str =
    "not an ECDSA P-256/P-384, Ed25519, RSA or ML-DSA PKCS#8 private key";

/// Private key material, holding the PKCS#8 DER bytes in a [`SecretBox`].
///
/// - Zeroized on `Drop` (`ZeroizeOnDrop`).
/// - `Debug` prints only the algorithm, for example `PrivateKeyMaterial(EcP256, [REDACTED])`.
/// - Deliberately not `Clone`: copies of the key can only be exported explicitly through
///   [`PrivateKeyMaterial::to_pkcs8_pem`].
#[derive(ZeroizeOnDrop)]
pub struct PrivateKeyMaterial {
    #[zeroize(skip)]
    algorithm: KeyAlgorithm,
    pkcs8_der: SecretBox<Vec<u8>>,
}

impl PrivateKeyMaterial {
    /// Generates a new private key from the system random number source.
    ///
    /// An ML-DSA key is encoded in the seed format, which RFC 9881 §6 recommends.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::KeyGeneration`] if the underlying key generation fails.
    pub fn generate(algorithm: KeyAlgorithm) -> Result<Self, CryptoError> {
        let failed = |_| CryptoError::KeyGeneration { algorithm };
        let rng = SystemRandom::new();
        let pkcs8_der = match algorithm {
            KeyAlgorithm::EcP256 => {
                let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                    .map_err(failed)?;
                SecretBox::init_with(|| document.as_ref().to_vec())
            }
            KeyAlgorithm::EcP384 => {
                let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
                    .map_err(failed)?;
                SecretBox::init_with(|| document.as_ref().to_vec())
            }
            KeyAlgorithm::Ed25519 => {
                let document = Ed25519KeyPair::generate_pkcs8(&rng).map_err(failed)?;
                SecretBox::init_with(|| document.as_ref().to_vec())
            }
            KeyAlgorithm::Rsa2048 => generate_rsa(KeySize::Rsa2048).map_err(failed)?,
            KeyAlgorithm::Rsa3072 => generate_rsa(KeySize::Rsa3072).map_err(failed)?,
            KeyAlgorithm::Rsa4096 => generate_rsa(KeySize::Rsa4096).map_err(failed)?,
            #[cfg(feature = "ml-dsa")]
            KeyAlgorithm::MlDsa44 | KeyAlgorithm::MlDsa65 | KeyAlgorithm::MlDsa87 => {
                ml_dsa::generate(algorithm).map_err(failed)?
            }
        };
        Ok(Self {
            algorithm,
            pkcs8_der,
        })
    }

    /// Loads a private key from PKCS#8 DER bytes and detects its algorithm.
    ///
    /// With the `ml-dsa` feature, ML-DSA keys load in any of the formats of RFC 9881 §6: seed,
    /// expanded key or both. The bytes are kept as they are.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::UnsupportedKey`] if the bytes are not a PKCS#8 private key of a
    /// supported algorithm, or if an RSA key is not 2048, 3072 or 4096 bits.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, CryptoError> {
        let algorithm = detect_algorithm(der)?;
        Ok(Self {
            algorithm,
            pkcs8_der: SecretBox::init_with(|| der.to_vec()),
        })
    }

    /// Loads a private key from `-----BEGIN PRIVATE KEY-----` PEM text.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidPem`] if the PEM cannot be parsed, and
    /// [`CryptoError::UnsupportedKey`] if the key algorithm is not supported.
    pub fn from_pkcs8_pem(pem: &SecretString) -> Result<Self, CryptoError> {
        use rustls_pki_types::pem::PemObject as _;

        let key = Zeroizing::new(
            PrivatePkcs8KeyDer::from_pem_slice(pem.expose_secret().as_bytes()).map_err(|_| {
                CryptoError::InvalidPem {
                    reason: "not a PKCS#8 private key PEM",
                }
            })?,
        );
        Self::from_pkcs8_der(key.secret_pkcs8_der())
    }

    /// Returns the private key algorithm.
    #[must_use]
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    /// Exports the key as PKCS#8 PEM text, which is also protected by [`SecretString`].
    #[must_use]
    pub fn to_pkcs8_pem(&self) -> SecretString {
        pem::encode_secret("PRIVATE KEY", self.pkcs8_der())
    }

    /// Returns the PKCS#8 DER bytes; reserved for signing and certificate building in this crate.
    pub(crate) fn pkcs8_der(&self) -> &[u8] {
        self.pkcs8_der.expose_secret()
    }
}

impl Debug for PrivateKeyMaterial {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PrivateKeyMaterial")
            .field(&self.algorithm)
            .field(&format_args!("[REDACTED]"))
            .finish()
    }
}

/// Generates an RSA key of the given size and returns its PKCS#8 v1 DER encoding.
fn generate_rsa(size: KeySize) -> Result<SecretBox<Vec<u8>>, Unspecified> {
    let key_pair = RsaKeyPair::generate(size)?;
    let der: Pkcs8V1Der<'static> = key_pair.as_der()?;
    Ok(SecretBox::init_with(|| der.as_ref().to_vec()))
}

fn detect_algorithm(der: &[u8]) -> Result<KeyAlgorithm, CryptoError> {
    if EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der).is_ok() {
        return Ok(KeyAlgorithm::EcP256);
    }
    if EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, der).is_ok() {
        return Ok(KeyAlgorithm::EcP384);
    }
    if Ed25519KeyPair::from_pkcs8_maybe_unchecked(der).is_ok() {
        return Ok(KeyAlgorithm::Ed25519);
    }
    #[cfg(feature = "ml-dsa")]
    if let Some(algorithm) = ml_dsa::detect(der) {
        return Ok(algorithm);
    }
    let Ok(rsa) = RsaKeyPair::from_pkcs8(der) else {
        return Err(CryptoError::UnsupportedKey {
            reason: UNSUPPORTED_ALGORITHM,
        });
    };
    match rsa.public_modulus_len() {
        RSA_2048_MODULUS_LEN => Ok(KeyAlgorithm::Rsa2048),
        RSA_3072_MODULUS_LEN => Ok(KeyAlgorithm::Rsa3072),
        RSA_4096_MODULUS_LEN => Ok(KeyAlgorithm::Rsa4096),
        _ => Err(CryptoError::UnsupportedKey {
            reason: "RSA keys must be 2048, 3072 or 4096 bits",
        }),
    }
}
