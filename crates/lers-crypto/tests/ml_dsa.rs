//! Tests of the ML-DSA keys of the `ml-dsa` feature, as certificate keys and as account keys.
//!
//! Account key thumbprints are checked against RFC 9964 Appendix A. The fixtures in
//! `fixtures/rfc9881` are examples from RFC 9881 Appendix C, where every private key is derived
//! from the seed 00 01 02 … 1f:
//!
//! | File | Example |
//! |---|---|
//! | `ml-dsa-{44,65,87}-seed.pem` | C.1: private keys in the seed format |
//! | `ml-dsa-44-expanded.pem`, `ml-dsa-44-both.pem` | C.1.1: the ML-DSA-44 key in the expanded and both formats |
//! | `ml-dsa-{44,65,87}-public.pem` | C.2: their public keys |
//! | `ml-dsa-44-certificate.pem` | C.3: a certificate for the ML-DSA-44 key, signed by itself |
//! | `ml-dsa-44-inconsistent-{seed,tr,t0}.pem` | C.4: the three inconsistent private keys, in order |

use std::error::Error;

use aws_lc_rs::signature::{self, PqdsaVerificationAlgorithm, UnparsedPublicKey};
use lers_crypto::{
    AcmeSigner, CryptoError, CsrBuilder, KeyAlgorithm, PrivateKeyMaterial, certified_key_from_pem,
};
use lers_proto::{ReplayNonce, SubjectId, base64url};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, SubjectPublicKeyInfoDer};
use secrecy::{ExposeSecret as _, SecretString};
use url::Url;
use x509_parser::certificate::X509Certificate;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::prelude::FromDer as _;
use x509_parser::x509::SubjectPublicKeyInfo;

type TestResult = Result<(), Box<dyn Error>>;

const ML_DSA_44_SEED: &str = include_str!("fixtures/rfc9881/ml-dsa-44-seed.pem");
const ML_DSA_44_EXPANDED: &str = include_str!("fixtures/rfc9881/ml-dsa-44-expanded.pem");
const ML_DSA_44_BOTH: &str = include_str!("fixtures/rfc9881/ml-dsa-44-both.pem");
const ML_DSA_44_CERTIFICATE: &str = include_str!("fixtures/rfc9881/ml-dsa-44-certificate.pem");
const ML_DSA_65_SEED: &str = include_str!("fixtures/rfc9881/ml-dsa-65-seed.pem");
const ML_DSA_87_SEED: &str = include_str!("fixtures/rfc9881/ml-dsa-87-seed.pem");

/// An ML-DSA parameter set and its RFC 9881 examples.
struct ParameterSet {
    algorithm: KeyAlgorithm,
    /// The OID of `id-ml-dsa-*` (RFC 9881 §2).
    oid: &'static str,
    /// The JWS algorithm of RFC 9964.
    jws: &'static str,
    verification: &'static PqdsaVerificationAlgorithm,
    /// The size of a signature in bytes (FIPS 204 Table 2).
    signature_len: usize,
    /// The private key in the seed format.
    seed_pem: &'static str,
    /// Its public key, as a `SubjectPublicKeyInfo`.
    public_pem: &'static str,
}

const ML_DSA_44: ParameterSet = ParameterSet {
    algorithm: KeyAlgorithm::MlDsa44,
    oid: "2.16.840.1.101.3.4.3.17",
    jws: "ML-DSA-44",
    verification: &signature::ML_DSA_44,
    signature_len: 2420,
    seed_pem: ML_DSA_44_SEED,
    public_pem: include_str!("fixtures/rfc9881/ml-dsa-44-public.pem"),
};

const ML_DSA_65: ParameterSet = ParameterSet {
    algorithm: KeyAlgorithm::MlDsa65,
    oid: "2.16.840.1.101.3.4.3.18",
    jws: "ML-DSA-65",
    verification: &signature::ML_DSA_65,
    signature_len: 3309,
    seed_pem: ML_DSA_65_SEED,
    public_pem: include_str!("fixtures/rfc9881/ml-dsa-65-public.pem"),
};

const ML_DSA_87: ParameterSet = ParameterSet {
    algorithm: KeyAlgorithm::MlDsa87,
    oid: "2.16.840.1.101.3.4.3.19",
    jws: "ML-DSA-87",
    verification: &signature::ML_DSA_87,
    signature_len: 4627,
    seed_pem: ML_DSA_87_SEED,
    public_pem: include_str!("fixtures/rfc9881/ml-dsa-87-public.pem"),
};

const PARAMETER_SETS: [&ParameterSet; 3] = [&ML_DSA_44, &ML_DSA_65, &ML_DSA_87];

fn load(pem: &str) -> Result<PrivateKeyMaterial, CryptoError> {
    PrivateKeyMaterial::from_pkcs8_pem(&SecretString::from(pem))
}

fn pkcs8_der(pem: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(PrivatePkcs8KeyDer::from_pem_slice(pem.as_bytes())?
        .secret_pkcs8_der()
        .to_vec())
}

fn subject() -> Result<SubjectId, Box<dyn Error>> {
    Ok(SubjectId::try_new("example.com")?)
}

/// Checks the signature of a CSR as a CA would, and returns its `SubjectPublicKeyInfo`.
fn verified_public_key(csr: &[u8], set: &ParameterSet) -> Result<Vec<u8>, Box<dyn Error>> {
    let (rest, request) = X509CertificationRequest::from_der(csr)?;
    assert!(rest.is_empty(), "the CSR must have no trailing bytes");
    // RFC 9881 §2: the algorithm identifier holds the OID and no parameters.
    assert_eq!(
        request.signature_algorithm.algorithm.to_id_string(),
        set.oid
    );
    assert!(request.signature_algorithm.parameters.is_none());
    let info = &request.certification_request_info;
    UnparsedPublicKey::new(set.verification, &info.subject_pki.subject_public_key.data)
        .verify(info.raw, &request.signature_value.data)?;
    Ok(info.subject_pki.raw.to_vec())
}

#[test]
fn new_keys_hold_only_the_seed() -> TestResult {
    for set in PARAMETER_SETS {
        let key = PrivateKeyMaterial::generate(set.algorithm)?;
        let generated = pkcs8_der(key.to_pkcs8_pem().expose_secret())?;
        let example = pkcs8_der(set.seed_pem)?;
        // Both encode a 32-byte seed in the same structure; only the seeds differ.
        assert_eq!(generated.len(), example.len(), "{}", set.algorithm);
        let seed_start = example.len() - 32;
        assert_eq!(
            generated[..seed_start],
            example[..seed_start],
            "{}",
            set.algorithm
        );
        assert_ne!(
            generated[seed_start..],
            example[seed_start..],
            "{}",
            set.algorithm
        );
    }
    Ok(())
}

#[test]
fn keys_load_in_every_rfc9881_format() -> TestResult {
    let keys = [
        (ML_DSA_44_SEED, KeyAlgorithm::MlDsa44),
        (ML_DSA_44_EXPANDED, KeyAlgorithm::MlDsa44),
        (ML_DSA_44_BOTH, KeyAlgorithm::MlDsa44),
        (ML_DSA_65_SEED, KeyAlgorithm::MlDsa65),
        (ML_DSA_87_SEED, KeyAlgorithm::MlDsa87),
    ];
    for (pem, algorithm) in keys {
        let key = load(pem)?;
        assert_eq!(key.algorithm(), algorithm);
        assert_eq!(
            pkcs8_der(key.to_pkcs8_pem().expose_secret())?,
            pkcs8_der(pem)?,
            "a loaded key must be kept as it is"
        );
    }
    Ok(())
}

#[test]
fn inconsistent_keys_are_rejected() {
    let keys = [
        include_str!("fixtures/rfc9881/ml-dsa-44-inconsistent-seed.pem"),
        include_str!("fixtures/rfc9881/ml-dsa-44-inconsistent-tr.pem"),
        include_str!("fixtures/rfc9881/ml-dsa-44-inconsistent-t0.pem"),
    ];
    for (example, pem) in keys.into_iter().enumerate() {
        let result = load(pem);
        assert!(
            matches!(result, Err(CryptoError::UnsupportedKey { .. })),
            "inconsistent key {} of RFC 9881 C.4 must be rejected: {result:?}",
            example + 1
        );
    }
}

#[test]
fn csrs_carry_the_public_key_of_the_rfc9881_examples() -> TestResult {
    let keys = [
        (ML_DSA_44_SEED, &ML_DSA_44),
        (ML_DSA_44_EXPANDED, &ML_DSA_44),
        (ML_DSA_44_BOTH, &ML_DSA_44),
        (ML_DSA_65_SEED, &ML_DSA_65),
        (ML_DSA_87_SEED, &ML_DSA_87),
    ];
    for (pem, set) in keys {
        let csr = CsrBuilder::new(subject()?)
            .private_key(load(pem)?)
            .build()?;
        let expected = SubjectPublicKeyInfoDer::from_pem_slice(set.public_pem.as_bytes())?;
        assert_eq!(
            verified_public_key(csr.der(), set)?,
            expected.as_ref(),
            "{}",
            set.algorithm
        );
    }
    Ok(())
}

#[test]
fn csrs_with_new_keys_verify() -> TestResult {
    for set in PARAMETER_SETS {
        let csr = CsrBuilder::new(subject()?)
            .key_algorithm(set.algorithm)
            .build()?;
        verified_public_key(csr.der(), set)?;
        assert_eq!(csr.private_key().algorithm(), set.algorithm);
    }
    Ok(())
}

/// The certificate of RFC 9881 C.3 is signed as RFC 9881 §3 requires: with pure ML-DSA and the
/// empty context string. aws-lc-rs verifies it, so the CSR signatures that these tests verify with
/// aws-lc-rs follow the same rules.
#[test]
fn the_rfc9881_certificate_verifies() -> TestResult {
    let der = CertificateDer::from_pem_slice(ML_DSA_44_CERTIFICATE.as_bytes())?;
    let (_, certificate) = X509Certificate::from_der(&der)?;
    UnparsedPublicKey::new(
        &signature::ML_DSA_44,
        &certificate.public_key().subject_public_key.data,
    )
    .verify(
        certificate.tbs_certificate.as_ref(),
        &certificate.signature_value.data,
    )?;
    Ok(())
}

#[test]
fn certified_key_loads_the_rfc9881_certificate() -> TestResult {
    certified_key_from_pem(ML_DSA_44_CERTIFICATE, &SecretString::from(ML_DSA_44_SEED))?;
    let mismatch =
        certified_key_from_pem(ML_DSA_44_CERTIFICATE, &SecretString::from(ML_DSA_65_SEED));
    assert!(
        matches!(mismatch, Err(CryptoError::Tls(_))),
        "a private key that does not match the certificate must be rejected"
    );
    Ok(())
}

#[test]
fn account_key_thumbprints_match_the_rfc9964_examples() -> TestResult {
    // The `kid` values of RFC 9964 Appendix A, whose keys come from a seed of 32 zero bytes.
    let examples = [
        (&ML_DSA_44, "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o"),
        (&ML_DSA_65, "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM"),
        (&ML_DSA_87, "tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU"),
    ];
    for (set, thumbprint) in examples {
        // A key in the seed format ends with its seed.
        let mut der = pkcs8_der(set.seed_pem)?;
        let seed_start = der.len() - 32;
        der[seed_start..].fill(0);
        let signer = AcmeSigner::new(PrivateKeyMaterial::from_pkcs8_der(&der)?)?;
        assert_eq!(
            signer.thumbprint().as_str(),
            thumbprint,
            "{}",
            set.algorithm
        );
    }
    Ok(())
}

#[test]
fn account_keys_sign_acme_requests_with_akp_jwks() -> TestResult {
    let nonce = ReplayNonce::try_new("oFvnlFP1wIhRlYS2jTaXbA")?;
    let url = Url::parse("https://ca.example/acme/new-acct")?;
    let payload = base64url::encode(br#"{"termsOfServiceAgreed":true}"#);
    for set in PARAMETER_SETS {
        let signer = AcmeSigner::new(load(set.seed_pem)?)?;
        let jws = signer.sign_with_jwk(&nonce, &url, &payload)?;
        let header: serde_json::Value =
            serde_json::from_slice(&base64url::decode(&jws.protected)?)?;
        assert_eq!(header["alg"], set.jws, "{}", set.algorithm);

        // The JWK carries the public key of the RFC 9881 example in its FIPS 204 encoding.
        let spki = SubjectPublicKeyInfoDer::from_pem_slice(set.public_pem.as_bytes())?;
        let (_, info) = SubjectPublicKeyInfo::from_der(spki.as_ref())?;
        let public_key = info.subject_public_key.data.as_ref();
        assert_eq!(
            header["jwk"],
            serde_json::json!({
                "alg": set.jws,
                "kty": "AKP",
                "pub": base64url::encode(public_key),
            }),
            "{}",
            set.algorithm
        );

        // Pure ML-DSA with the empty context string, as RFC 9964 requires.
        let signature = base64url::decode(&jws.signature)?;
        assert_eq!(signature.len(), set.signature_len, "{}", set.algorithm);
        let signing_input = format!("{}.{}", jws.protected, jws.payload);
        UnparsedPublicKey::new(set.verification, public_key)
            .verify(signing_input.as_bytes(), &signature)?;
    }
    Ok(())
}

#[test]
fn names_match_between_text_and_serde() -> TestResult {
    assert_eq!(KeyAlgorithm::MlDsa44.name(), "ml-dsa-44");
    assert_eq!(KeyAlgorithm::MlDsa65.name(), "ml-dsa-65");
    assert_eq!(KeyAlgorithm::MlDsa87.name(), "ml-dsa-87");
    for &algorithm in KeyAlgorithm::all() {
        let name = algorithm.name();
        assert_eq!(name.parse::<KeyAlgorithm>()?, algorithm);
        assert_eq!(serde_json::to_value(algorithm)?, name);
        assert_eq!(
            serde_json::from_value::<KeyAlgorithm>(name.into())?,
            algorithm
        );
    }
    Ok(())
}

#[test]
fn debug_output_redacts_the_key() -> TestResult {
    let key = load(ML_DSA_44_BOTH)?;
    assert_eq!(
        format!("{key:?}"),
        "PrivateKeyMaterial(MlDsa44, [REDACTED])"
    );
    Ok(())
}
