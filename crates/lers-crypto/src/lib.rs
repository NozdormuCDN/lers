//! `lers-crypto`: the ACME cryptography foundation, with aws-lc-rs as its only backend.
//!
//! - [`PrivateKeyMaterial`]: holds a PKCS#8 DER private key, zeroizes it on `Drop` and never
//!   prints it in `Debug`.
//! - [`AcmeSigner`]: the account key signer, which produces the JWK, the RFC 7638 thumbprint,
//!   JWS signatures, EAB signatures and the inner JWS of an account key rollover.
//! - [`CsrBuilder`]: a type-safe CSR builder.
//! - [`build_tls_alpn_01_cert`]: builds the RFC 8737 `acme-tls/1` self-signed challenge
//!   certificate.
//!
//! The `ml-dsa` feature adds ML-DSA (FIPS 204) keys: [`KeyAlgorithm`] gains `MlDsa44`, `MlDsa65`
//! and `MlDsa87`, which [`PrivateKeyMaterial`], [`CsrBuilder`] and [`AcmeSigner`] support. As
//! account keys, they sign ACME requests with the JWS algorithms of the same names and are sent
//! as `AKP` JWKs (RFC 9964).

mod acme_signer;
mod certified_key;
mod challenge_digest;
mod crypto_error;
mod csr_builder;
mod key_algorithm;
#[cfg(feature = "ml-dsa")]
mod ml_dsa;
mod pem;
mod private_key_material;
mod secure_random;
mod tls_alpn_01;

pub use acme_signer::{AcmeSigner, jwk_thumbprint};
pub use certified_key::certified_key_from_pem;
pub use challenge_digest::{dns01_txt_value, tls_alpn01_digest};
pub use crypto_error::CryptoError;
pub use csr_builder::{Csr, CsrBuilder, MustStaple};
pub use key_algorithm::KeyAlgorithm;
pub use private_key_material::PrivateKeyMaterial;
pub use secure_random::secure_random_u64;
pub use tls_alpn_01::{ACME_IDENTIFIER_OID, build_tls_alpn_01_cert};
