//! ML-DSA (FIPS 204) certificate keys.
//!
//! Keys are stored as PKCS#8 in the private key formats of RFC 9881 §6. lers generates keys in
//! the seed format, which RFC 9881 recommends, and loads keys in any of the three formats.

use aws_lc_rs::error::Unspecified;
use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair,
    PqdsaSigningAlgorithm,
};
use rcgen::{
    PKCS_ML_DSA_44, PKCS_ML_DSA_65, PKCS_ML_DSA_87, PublicKeyData, SignatureAlgorithm, SigningKey,
};
use secrecy::SecretBox;

use crate::crypto_error::CryptoError;
use crate::key_algorithm::KeyAlgorithm;
use crate::private_key_material::PrivateKeyMaterial;

/// An ML-DSA parameter set.
struct ParameterSet {
    algorithm: KeyAlgorithm,
    /// The aws-lc-rs algorithm that signs with keys of this parameter set.
    signing: &'static PqdsaSigningAlgorithm,
    /// The X.509 signature algorithm that rcgen writes into a CSR signed with such a key.
    x509: &'static SignatureAlgorithm,
}

static PARAMETER_SETS: [ParameterSet; 3] = [
    ParameterSet {
        algorithm: KeyAlgorithm::MlDsa44,
        signing: &ML_DSA_44_SIGNING,
        x509: &PKCS_ML_DSA_44,
    },
    ParameterSet {
        algorithm: KeyAlgorithm::MlDsa65,
        signing: &ML_DSA_65_SIGNING,
        x509: &PKCS_ML_DSA_65,
    },
    ParameterSet {
        algorithm: KeyAlgorithm::MlDsa87,
        signing: &ML_DSA_87_SIGNING,
        x509: &PKCS_ML_DSA_87,
    },
];

fn parameter_set(algorithm: KeyAlgorithm) -> Option<&'static ParameterSet> {
    PARAMETER_SETS.iter().find(|set| set.algorithm == algorithm)
}

/// Generates an ML-DSA key and returns its PKCS#8 DER encoding, which holds only the seed.
pub(crate) fn generate(algorithm: KeyAlgorithm) -> Result<SecretBox<Vec<u8>>, Unspecified> {
    let set = parameter_set(algorithm).ok_or(Unspecified)?;
    let document = PqdsaKeyPair::generate(set.signing)?.to_pkcs8v1()?;
    Ok(SecretBox::init_with(|| document.as_ref().to_vec()))
}

/// Returns the algorithm of a PKCS#8 ML-DSA private key, or `None` if `der` is not one.
///
/// aws-lc-rs accepts the seed, expanded and both formats. It rejects the three inconsistent keys
/// of RFC 9881 Appendix C.4: a key in the both format whose seed does not produce its expanded key,
/// and two expanded keys whose parts disagree.
pub(crate) fn detect(der: &[u8]) -> Option<KeyAlgorithm> {
    PARAMETER_SETS
        .iter()
        .find(|set| PqdsaKeyPair::from_pkcs8(set.signing, der).is_ok())
        .map(|set| set.algorithm)
}

/// An ML-DSA certificate key that signs a CSR through rcgen.
///
/// rcgen 0.14 can generate ML-DSA keys but not load them: `KeyPair::from_pkcs8_der_and_sign_algo`
/// panics for the ML-DSA algorithms. So lers loads the key with aws-lc-rs and implements rcgen's
/// signing traits for it.
pub(crate) struct CsrSigner {
    key_pair: PqdsaKeyPair,
    x509: &'static SignatureAlgorithm,
}

impl CsrSigner {
    /// Loads an ML-DSA private key.
    pub(crate) fn new(key: &PrivateKeyMaterial) -> Result<Self, CryptoError> {
        let rejected = || CryptoError::UnsupportedKey {
            reason: "key does not match the declared algorithm",
        };
        let set = parameter_set(key.algorithm()).ok_or_else(rejected)?;
        let key_pair =
            PqdsaKeyPair::from_pkcs8(set.signing, key.pkcs8_der()).map_err(|_| rejected())?;
        Ok(Self {
            key_pair,
            x509: set.x509,
        })
    }
}

impl PublicKeyData for CsrSigner {
    fn der_bytes(&self) -> &[u8] {
        self.key_pair.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.x509
    }
}

impl SigningKey for CsrSigner {
    /// Signs with pure ML-DSA and the empty context string, as RFC 9881 §3 does for the
    /// signatures of certificates and CRLs.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let mut signature = vec![0; self.key_pair.algorithm().signature_len()];
        let length = self
            .key_pair
            .sign(message, &mut signature)
            .map_err(|_| rcgen::Error::RingUnspecified)?;
        signature.truncate(length);
        Ok(signature)
    }
}
