use std::borrow::Cow;
use std::fmt::{self, Debug, Formatter};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, PublicKeyComponents};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair,
    RSA_PKCS1_SHA256,
};
use aws_lc_rs::{digest, hmac};
use lers_proto::{
    ChallengeToken, Dns01TxtValue, EcCurve, FlattenedJws, HeaderAuth, Jwk, JwkThumbprint,
    JwsAlgorithm, KeyAuthorization, KeyChange, ProtectedHeader, ReplayNonce, base64url,
};
use secrecy::{ExposeSecret, SecretSlice};
use url::Url;

use crate::challenge_digest;
use crate::crypto_error::CryptoError;
use crate::key_algorithm::KeyAlgorithm;
use crate::private_key_material::PrivateKeyMaterial;

/// Prefix byte of an uncompressed elliptic curve point (SEC 1 §2.3.3).
const UNCOMPRESSED_POINT_TAG: u8 = 0x04;
/// Why [`AcmeSigner::new`] rejects a key that lers uses for certificates only.
const CERTIFICATE_KEY_ONLY: &str =
    "lers uses ML-DSA keys for certificates only and does not sign ACME requests with them";

/// Signer for an ACME account key.
///
/// The private key is parsed once at construction, and the JWK and RFC 7638 thumbprint are
/// computed up front, so signing and deriving key authorizations never parse it again.
pub struct AcmeSigner {
    key: PrivateKeyMaterial,
    jws_algorithm: JwsAlgorithm,
    key_pair: SigningKeyPair,
    jwk: Jwk,
    thumbprint: JwkThumbprint,
}

enum SigningKeyPair {
    Ecdsa(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    Rsa(RsaKeyPair),
}

impl AcmeSigner {
    /// Creates a signer from an existing private key.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::UnsupportedKey`] for an ML-DSA key, which lers uses for certificates
    /// only, and if aws-lc-rs cannot parse the key. Returns [`CryptoError::Json`] if the JWK
    /// cannot be serialized.
    pub fn new(key: PrivateKeyMaterial) -> Result<Self, CryptoError> {
        let jws_algorithm = key
            .algorithm()
            .jws_algorithm()
            .ok_or(CryptoError::UnsupportedKey {
                reason: CERTIFICATE_KEY_ONLY,
            })?;
        let (key_pair, jwk) = parse_key_pair(&key)?;
        let thumbprint = jwk_thumbprint(&jwk)?;
        Ok(Self {
            key,
            jws_algorithm,
            key_pair,
            jwk,
            thumbprint,
        })
    }

    /// Generates a new account private key and creates a signer for it.
    ///
    /// # Errors
    ///
    /// Same as [`PrivateKeyMaterial::generate`] and [`AcmeSigner::new`].
    pub fn generate(algorithm: KeyAlgorithm) -> Result<Self, CryptoError> {
        Self::new(PrivateKeyMaterial::generate(algorithm)?)
    }

    /// Returns the key algorithm.
    #[must_use]
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.key.algorithm()
    }

    /// Returns the JWS signature algorithm.
    #[must_use]
    pub fn jws_algorithm(&self) -> JwsAlgorithm {
        self.jws_algorithm
    }

    /// Returns the JWK of the account public key.
    #[must_use]
    pub fn jwk(&self) -> &Jwk {
        &self.jwk
    }

    /// Returns the RFC 7638 thumbprint of the account public key.
    #[must_use]
    pub fn thumbprint(&self) -> &JwkThumbprint {
        &self.thumbprint
    }

    /// Returns the underlying private key material, for explicit export when persisting.
    #[must_use]
    pub fn private_key(&self) -> &PrivateKeyMaterial {
        &self.key
    }

    /// Signs with an embedded `jwk`.
    ///
    /// Used for `newAccount` and for revocation signed with the certificate private key.
    /// `payload_b64` is the payload already encoded as base64url (an empty string for
    /// POST-as-GET). The result borrows it directly, so retries need not re-encode it.
    ///
    /// # Errors
    ///
    /// Returns an error if the header cannot be serialized or signing fails.
    pub fn sign_with_jwk<'payload>(
        &self,
        nonce: &ReplayNonce,
        url: &Url,
        payload_b64: &'payload str,
    ) -> Result<FlattenedJws<'payload>, CryptoError> {
        let header = ProtectedHeader {
            alg: self.jws_algorithm(),
            auth: HeaderAuth::Jwk(&self.jwk),
            nonce: Some(nonce),
            url,
        };
        self.sign_header(&header, payload_b64)
    }

    /// Signs with a `kid` (the account URL) that refers to the registered account.
    ///
    /// Used for every request except `newAccount`.
    ///
    /// # Errors
    ///
    /// Returns an error if the header cannot be serialized or signing fails.
    pub fn sign_with_kid<'payload>(
        &self,
        account_url: &Url,
        nonce: &ReplayNonce,
        url: &Url,
        payload_b64: &'payload str,
    ) -> Result<FlattenedJws<'payload>, CryptoError> {
        let header = ProtectedHeader {
            alg: self.jws_algorithm(),
            auth: HeaderAuth::Kid(Cow::Borrowed(account_url.as_str())),
            nonce: Some(nonce),
            url,
        };
        self.sign_header(&header, payload_b64)
    }

    /// Creates the inner JWS of an External Account Binding (EAB, RFC 8555 §7.3.4).
    ///
    /// The inner JWS is signed with HS256 using the HMAC key provided by the CA. Its payload is
    /// the JWK of this account's public key, and its `url` must be the `newAccount` endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::Json`] if the JWK or the header cannot be serialized.
    pub fn external_account_binding(
        &self,
        eab_key_id: &str,
        hmac_key: &SecretSlice<u8>,
        new_account_url: &Url,
    ) -> Result<FlattenedJws<'static>, CryptoError> {
        let header = ProtectedHeader {
            alg: JwsAlgorithm::Hs256,
            auth: HeaderAuth::Kid(Cow::Borrowed(eab_key_id)),
            nonce: None,
            url: new_account_url,
        };
        let protected = base64url::encode(serde_json::to_vec(&header)?);
        let payload = base64url::encode(serde_json::to_vec(&self.jwk)?);
        let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key.expose_secret());
        let tag = hmac::sign(&key, format!("{protected}.{payload}").as_bytes());
        Ok(FlattenedJws {
            protected: Cow::Owned(protected),
            payload: Cow::Owned(payload),
            signature: Cow::Owned(base64url::encode(tag.as_ref())),
        })
    }

    /// Creates the inner JWS of an account key rollover (RFC 8555 §7.3.5), signed with this key,
    /// which is to become the account key.
    ///
    /// The protected header carries this key as `jwk` and no `nonce`, and its `url` is the
    /// `keyChange` endpoint, the same as in the outer JWS that the current key signs. The payload
    /// names the account and its current key, `old_key`.
    ///
    /// # Errors
    ///
    /// Returns an error if the header or the payload cannot be serialized or signing fails.
    pub fn key_change(
        &self,
        key_change_url: &Url,
        account_url: &Url,
        old_key: &Jwk,
    ) -> Result<FlattenedJws<'static>, CryptoError> {
        let header = ProtectedHeader {
            alg: self.jws_algorithm(),
            auth: HeaderAuth::Jwk(&self.jwk),
            nonce: None,
            url: key_change_url,
        };
        let payload = base64url::encode(serde_json::to_vec(&KeyChange {
            account: account_url,
            old_key,
        })?);
        Ok(self.sign_header(&header, &payload)?.into_owned())
    }

    /// Derives the key authorization from a challenge token.
    #[must_use]
    pub fn key_authorization(&self, token: &ChallengeToken) -> KeyAuthorization {
        KeyAuthorization::new(token, &self.thumbprint)
    }

    /// Derives the DNS-01 TXT record value from a challenge token.
    #[must_use]
    pub fn dns01_txt_value(&self, token: &ChallengeToken) -> Dns01TxtValue {
        challenge_digest::dns01_txt_value(&self.key_authorization(token))
    }

    /// Derives the 32-byte TLS-ALPN-01 certificate extension digest from a challenge token.
    #[must_use]
    pub fn tls_alpn01_digest(&self, token: &ChallengeToken) -> [u8; 32] {
        challenge_digest::tls_alpn01_digest(&self.key_authorization(token))
    }

    fn sign_header<'payload>(
        &self,
        header: &ProtectedHeader<'_>,
        payload_b64: &'payload str,
    ) -> Result<FlattenedJws<'payload>, CryptoError> {
        let protected = base64url::encode(serde_json::to_vec(header)?);
        let signature = self.sign(format!("{protected}.{payload_b64}").as_bytes())?;
        Ok(FlattenedJws {
            protected: Cow::Owned(protected),
            payload: Cow::Borrowed(payload_b64),
            signature: Cow::Owned(base64url::encode(signature)),
        })
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let rng = SystemRandom::new();
        match &self.key_pair {
            SigningKeyPair::Ecdsa(key_pair) => key_pair
                .sign(&rng, message)
                .map(|signature| signature.as_ref().to_vec())
                .map_err(|_| CryptoError::Signing),
            SigningKeyPair::Ed25519(key_pair) => Ok(key_pair.sign(message).as_ref().to_vec()),
            SigningKeyPair::Rsa(key_pair) => {
                let mut signature = vec![0_u8; key_pair.public_modulus_len()];
                key_pair
                    .sign(&RSA_PKCS1_SHA256, &rng, message, &mut signature)
                    .map_err(|_| CryptoError::Signing)?;
                Ok(signature)
            }
        }
    }
}

impl Debug for AcmeSigner {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcmeSigner")
            .field("algorithm", &self.key.algorithm())
            .field("thumbprint", &self.thumbprint)
            .finish_non_exhaustive()
    }
}

/// Computes the JWK thumbprint as defined in RFC 7638.
///
/// The thumbprint is the base64url-encoded SHA-256 digest of the compact JSON with its members
/// in lexicographic order.
///
/// # Errors
///
/// Returns [`CryptoError::Json`] if the JWK cannot be serialized.
pub fn jwk_thumbprint(jwk: &Jwk) -> Result<JwkThumbprint, CryptoError> {
    let canonical = serde_json::to_vec(jwk)?;
    Ok(JwkThumbprint::from_digest(&sha256(&canonical)))
}

/// Computes a SHA-256 digest.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = digest::digest(&digest::SHA256, data);
    let mut output = [0_u8; 32];
    output.copy_from_slice(digest.as_ref());
    output
}

fn parse_key_pair(key: &PrivateKeyMaterial) -> Result<(SigningKeyPair, Jwk), CryptoError> {
    use aws_lc_rs::signature::KeyPair as _;

    let rejected = |_| CryptoError::UnsupportedKey {
        reason: "key does not match the declared algorithm",
    };
    let der = key.pkcs8_der();
    match key.algorithm() {
        KeyAlgorithm::EcP256 | KeyAlgorithm::EcP384 => {
            let (signing, curve) = if key.algorithm() == KeyAlgorithm::EcP256 {
                (&ECDSA_P256_SHA256_FIXED_SIGNING, EcCurve::P256)
            } else {
                (&ECDSA_P384_SHA384_FIXED_SIGNING, EcCurve::P384)
            };
            let key_pair = EcdsaKeyPair::from_pkcs8(signing, der).map_err(rejected)?;
            let jwk = ec_jwk(curve, key_pair.public_key().as_ref())?;
            Ok((SigningKeyPair::Ecdsa(key_pair), jwk))
        }
        KeyAlgorithm::Ed25519 => {
            let key_pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der).map_err(rejected)?;
            let jwk = Jwk::from_ed25519(key_pair.public_key().as_ref());
            Ok((SigningKeyPair::Ed25519(key_pair), jwk))
        }
        KeyAlgorithm::Rsa2048 | KeyAlgorithm::Rsa3072 | KeyAlgorithm::Rsa4096 => {
            let key_pair = RsaKeyPair::from_pkcs8(der).map_err(rejected)?;
            let components = PublicKeyComponents::<Vec<u8>>::from(key_pair.public_key());
            let jwk = Jwk::from_rsa_components(&components.n, &components.e);
            Ok((SigningKeyPair::Rsa(key_pair), jwk))
        }
        #[cfg(feature = "ml-dsa")]
        KeyAlgorithm::MlDsa44 | KeyAlgorithm::MlDsa65 | KeyAlgorithm::MlDsa87 => {
            Err(CryptoError::UnsupportedKey {
                reason: CERTIFICATE_KEY_ONLY,
            })
        }
    }
}

fn ec_jwk(curve: EcCurve, public_point: &[u8]) -> Result<Jwk, CryptoError> {
    let Some((&UNCOMPRESSED_POINT_TAG, coordinates)) = public_point.split_first() else {
        return Err(CryptoError::UnsupportedKey {
            reason: "elliptic curve public key is not an uncompressed point",
        });
    };
    let (x, y) = coordinates.split_at(coordinates.len() / 2);
    Ok(Jwk::from_ec_coordinates(curve, x, y))
}
