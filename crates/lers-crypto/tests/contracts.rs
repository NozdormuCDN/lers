//! Contract tests for the public API of `lers-crypto`.

use std::net::{IpAddr, Ipv4Addr};

use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
    Ed25519KeyPair, UnparsedPublicKey,
};
use lers_crypto::{
    AcmeSigner, CryptoError, CsrBuilder, KeyAlgorithm, MustStaple, PrivateKeyMaterial,
    build_tls_alpn_01_cert, certified_key_from_pem, dns01_txt_value, jwk_thumbprint,
    tls_alpn01_digest,
};
use lers_proto::{ChallengeToken, Jwk, ReplayNonce, SubjectId, base64url};
use rustls_pki_types::PrivatePkcs8KeyDer;
use secrecy::{ExposeSecret, SecretSlice, SecretString};
use url::Url;
use x509_parser::cri_attributes::ParsedCriAttribute;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer;

/// Modulus of the example RSA public key in RFC 7638 §3.1.
const RFC7638_MODULUS: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
const TEST_TOKEN: &str = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";

#[test]
fn rsa_thumbprint_matches_rfc7638_vector() {
    let modulus = base64url::decode(RFC7638_MODULUS).expect("RFC modulus must be valid base64url");
    let exponent = base64url::decode("AQAB").expect("RFC exponent must be valid base64url");
    let jwk = Jwk::from_rsa_components(&modulus, &exponent);
    let thumbprint = jwk_thumbprint(&jwk).expect("thumbprint computation must succeed");
    assert_eq!(
        thumbprint.as_str(),
        "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    );
}

#[test]
fn ed25519_thumbprint_matches_rfc8037_vector() {
    let public_key = base64url::decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
        .expect("RFC public key must be valid base64url");
    let thumbprint = jwk_thumbprint(&Jwk::from_ed25519(&public_key))
        .expect("thumbprint computation must succeed");
    assert_eq!(
        thumbprint.as_str(),
        "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
    );
}

#[test]
fn private_key_debug_never_leaks_key_bytes() {
    for &algorithm in &[
        KeyAlgorithm::EcP256,
        KeyAlgorithm::EcP384,
        KeyAlgorithm::Ed25519,
    ] {
        let key = PrivateKeyMaterial::generate(algorithm).expect("key generation must succeed");
        let pem = key.to_pkcs8_pem();
        let body: String = pem
            .expose_secret()
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();

        let compact = format!("{key:?}");
        assert_eq!(
            compact,
            format!("PrivateKeyMaterial({algorithm:?}, [REDACTED])")
        );
        let pretty = format!("{key:#?}");
        assert_eq!(
            pretty,
            format!("PrivateKeyMaterial(\n    {algorithm:?},\n    [REDACTED],\n)")
        );
        for rendered in [&compact, &pretty] {
            assert!(
                !rendered.contains(&body[body.len() - 16..]),
                "Debug output contains a private key PEM fragment: {rendered}"
            );
        }

        let signer = AcmeSigner::new(key).expect("signer construction must succeed");
        let signer_debug = format!("{signer:#?}");
        assert!(
            signer_debug.contains("thumbprint"),
            "signer Debug output should keep public diagnostic information"
        );
        assert!(
            !signer_debug.contains(&body[body.len() - 16..]),
            "signer Debug output contains a private key PEM fragment: {signer_debug}"
        );
    }
}

#[test]
fn private_key_round_trips_through_pem() {
    let signer =
        AcmeSigner::generate(KeyAlgorithm::EcP384).expect("signer generation must succeed");
    let pem = signer.private_key().to_pkcs8_pem();
    assert!(
        pem.expose_secret()
            .starts_with("-----BEGIN PRIVATE KEY-----\n")
    );
    let restored =
        PrivateKeyMaterial::from_pkcs8_pem(&pem).expect("an exported PEM must load again");
    assert_eq!(
        restored.algorithm(),
        KeyAlgorithm::EcP384,
        "the algorithm must be detected automatically"
    );
    let restored_signer =
        AcmeSigner::new(restored).expect("restored signer construction must succeed");
    assert_eq!(
        restored_signer.thumbprint(),
        signer.thumbprint(),
        "the same key must produce the same thumbprint"
    );
}

#[test]
fn every_algorithm_is_detected_after_a_pem_round_trip() {
    for &algorithm in KeyAlgorithm::all() {
        let key = PrivateKeyMaterial::generate(algorithm).expect("key generation must succeed");
        let restored = PrivateKeyMaterial::from_pkcs8_pem(&key.to_pkcs8_pem())
            .expect("an exported PEM must load again");
        assert_eq!(
            restored.algorithm(),
            algorithm,
            "the algorithm must be detected"
        );
    }
}

#[test]
fn defaults_follow_the_key_purpose() {
    assert_eq!(KeyAlgorithm::ACCOUNT_DEFAULT, KeyAlgorithm::EcP256);
    assert_eq!(KeyAlgorithm::CERTIFICATE_DEFAULT, KeyAlgorithm::EcP384);
    let subject = SubjectId::try_new("example.com").expect("test identifier must be valid");
    let csr = CsrBuilder::new(subject)
        .build()
        .expect("CSR construction must succeed");
    assert_eq!(
        csr.private_key().algorithm(),
        KeyAlgorithm::CERTIFICATE_DEFAULT
    );
}

#[test]
fn jws_signatures_verify_for_every_account_key_algorithm() {
    let account_url = Url::parse("https://ca.example/acme/acct/1").expect("test URL must be valid");
    let target = Url::parse("https://ca.example/acme/new-order").expect("test URL must be valid");
    let nonce = ReplayNonce::try_new("oFvnlFP1wIhRlYS2jTaXbA").expect("test nonce must be valid");
    let payload = base64url::encode(br#"{"identifiers":[]}"#);

    for &algorithm in KeyAlgorithm::all() {
        let signer = AcmeSigner::generate(algorithm).expect("signer generation must succeed");
        let jws = signer
            .sign_with_kid(&account_url, &nonce, &target, &payload)
            .expect("signing must succeed");

        let header: serde_json::Value = serde_json::from_slice(
            &base64url::decode(&jws.protected).expect("protected must be base64url"),
        )
        .expect("protected must be JSON");
        assert_eq!(
            header["kid"],
            account_url.as_str(),
            "{algorithm}: kid must be the account URL"
        );
        assert_eq!(header["nonce"], nonce.as_str());
        assert_eq!(header["url"], target.as_str());
        assert!(
            header.get("jwk").is_none(),
            "{algorithm}: kid and jwk must be mutually exclusive"
        );

        let signing_input = format!("{}.{}", jws.protected, jws.payload);
        let signature_bytes =
            base64url::decode(&jws.signature).expect("signature must be base64url");
        let pem = signer.private_key().to_pkcs8_pem();
        verify(algorithm, &pem, signing_input.as_bytes(), &signature_bytes);
    }
}

#[expect(
    clippy::expect_used,
    reason = "test helper: a load failure means the test fails"
)]
fn verify(algorithm: KeyAlgorithm, pem: &SecretString, message: &[u8], signature_bytes: &[u8]) {
    use aws_lc_rs::signature::KeyPair as _;
    use rustls_pki_types::pem::PemObject as _;

    let key = PrivatePkcs8KeyDer::from_pem_slice(pem.expose_secret().as_bytes())
        .expect("the exported PEM must parse");
    let der = key.secret_pkcs8_der();
    let result = match algorithm {
        KeyAlgorithm::EcP256 => {
            let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der)
                .expect("P-256 private key must load");
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, key_pair.public_key())
                .verify(message, signature_bytes)
        }
        KeyAlgorithm::EcP384 => {
            let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, der)
                .expect("P-384 private key must load");
            UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, key_pair.public_key())
                .verify(message, signature_bytes)
        }
        KeyAlgorithm::Ed25519 => {
            let key_pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der)
                .expect("Ed25519 private key must load");
            UnparsedPublicKey::new(&signature::ED25519, key_pair.public_key())
                .verify(message, signature_bytes)
        }
        #[cfg(feature = "ml-dsa")]
        KeyAlgorithm::MlDsa44 => verify_ml_dsa(
            (&signature::ML_DSA_44_SIGNING, &signature::ML_DSA_44),
            der,
            message,
            signature_bytes,
        ),
        #[cfg(feature = "ml-dsa")]
        KeyAlgorithm::MlDsa65 => verify_ml_dsa(
            (&signature::ML_DSA_65_SIGNING, &signature::ML_DSA_65),
            der,
            message,
            signature_bytes,
        ),
        #[cfg(feature = "ml-dsa")]
        KeyAlgorithm::MlDsa87 => verify_ml_dsa(
            (&signature::ML_DSA_87_SIGNING, &signature::ML_DSA_87),
            der,
            message,
            signature_bytes,
        ),
        _ => {
            let key_pair =
                aws_lc_rs::rsa::KeyPair::from_pkcs8(der).expect("RSA private key must load");
            UnparsedPublicKey::new(
                &signature::RSA_PKCS1_2048_8192_SHA256,
                key_pair.public_key(),
            )
            .verify(message, signature_bytes)
        }
    };
    assert!(
        result.is_ok(),
        "{algorithm} signature must verify with the matching public key"
    );
}

/// Verifies an ML-DSA signature with the public key of `der`, a private key of `algorithms`.
#[cfg(feature = "ml-dsa")]
#[expect(
    clippy::expect_used,
    reason = "test helper: a load failure means the test fails"
)]
fn verify_ml_dsa(
    algorithms: (
        &'static signature::PqdsaSigningAlgorithm,
        &'static signature::PqdsaVerificationAlgorithm,
    ),
    der: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), aws_lc_rs::error::Unspecified> {
    use aws_lc_rs::signature::KeyPair as _;

    let (signing, verification) = algorithms;
    let key_pair =
        signature::PqdsaKeyPair::from_pkcs8(signing, der).expect("ML-DSA private key must load");
    UnparsedPublicKey::new(verification, key_pair.public_key()).verify(message, signature_bytes)
}

#[test]
fn key_change_is_signed_by_the_new_key_without_a_nonce() {
    let old = AcmeSigner::generate(KeyAlgorithm::EcP256).expect("signer generation must succeed");
    let account_url = Url::parse("https://ca.example/acme/acct/1").expect("test URL must be valid");
    let key_change_url =
        Url::parse("https://ca.example/acme/key-change").expect("test URL must be valid");

    for &algorithm in KeyAlgorithm::all() {
        let new = AcmeSigner::generate(algorithm).expect("signer generation must succeed");
        let jws = new
            .key_change(&key_change_url, &account_url, old.jwk())
            .expect("signing must succeed");

        let header: serde_json::Value = serde_json::from_slice(
            &base64url::decode(&jws.protected).expect("protected must be base64url"),
        )
        .expect("protected must be JSON");
        assert_eq!(
            header,
            serde_json::json!({
                "alg": new.jws_algorithm(),
                "jwk": new.jwk(),
                "url": key_change_url.as_str(),
            }),
            "{algorithm}: the header must carry the new key and the outer URL, and no nonce"
        );
        let payload: serde_json::Value = serde_json::from_slice(
            &base64url::decode(&jws.payload).expect("payload must be base64url"),
        )
        .expect("payload must be JSON");
        assert_eq!(
            payload,
            serde_json::json!({ "account": account_url.as_str(), "oldKey": old.jwk() })
        );

        let signing_input = format!("{}.{}", jws.protected, jws.payload);
        let signature_bytes =
            base64url::decode(&jws.signature).expect("signature must be base64url");
        let pem = new.private_key().to_pkcs8_pem();
        verify(algorithm, &pem, signing_input.as_bytes(), &signature_bytes);
    }
}

#[test]
fn external_account_binding_is_hs256_over_account_jwk() {
    let signer =
        AcmeSigner::generate(KeyAlgorithm::EcP256).expect("signer generation must succeed");
    let new_account =
        Url::parse("https://ca.example/acme/new-acct").expect("test URL must be valid");
    let hmac_secret = b"0123456789abcdef0123456789abcdef".to_vec();
    let hmac_key = SecretSlice::from(hmac_secret.clone());
    let jws = signer
        .external_account_binding("kid-1", &hmac_key, &new_account)
        .expect("EAB signing must succeed");

    let header: serde_json::Value = serde_json::from_slice(
        &base64url::decode(&jws.protected).expect("protected must be base64url"),
    )
    .expect("protected must be JSON");
    assert_eq!(header["alg"], "HS256");
    assert_eq!(header["kid"], "kid-1");
    assert!(
        header.get("nonce").is_none(),
        "the inner EAB JWS must not carry a nonce"
    );
    let payload = base64url::decode(&jws.payload).expect("payload must be base64url");
    assert_eq!(
        payload,
        serde_json::to_vec(signer.jwk()).expect("JWK must serialize")
    );

    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &hmac_secret);
    let tag = base64url::decode(&jws.signature).expect("signature must be base64url");
    assert!(
        aws_lc_rs::hmac::verify(
            &key,
            format!("{}.{}", jws.protected, jws.payload).as_bytes(),
            &tag
        )
        .is_ok(),
        "the CA must be able to verify the EAB HMAC with the same key"
    );
}

#[test]
fn tls_alpn_01_cert_carries_critical_acme_identifier() {
    let signer =
        AcmeSigner::generate(KeyAlgorithm::EcP256).expect("signer generation must succeed");
    let token = ChallengeToken::try_new(TEST_TOKEN).expect("test token must be valid");
    let digest = signer.tls_alpn01_digest(&token);
    assert_eq!(digest, tls_alpn01_digest(&signer.key_authorization(&token)));

    let subject = SubjectId::try_new("alpn.example.com").expect("test identifier must be valid");
    let certified = build_tls_alpn_01_cert(&subject, digest)
        .expect("challenge certificate construction must succeed");
    assert_eq!(
        certified.cert.len(),
        1,
        "the challenge certificate must be a single self-signed certificate"
    );

    let (_, certificate) = x509_parser::parse_x509_certificate(certified.cert[0].as_ref())
        .expect("certificate must parse");
    let extension = certificate
        .extensions()
        .iter()
        .find(|extension| extension.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
        .expect("certificate must carry the id-pe-acmeIdentifier extension");
    assert!(
        extension.critical,
        "the acmeIdentifier extension must be critical"
    );
    let mut expected = vec![0x04, 0x20];
    expected.extend_from_slice(&digest);
    assert_eq!(
        extension.value,
        expected.as_slice(),
        "extension value must be 04 20 || 32-byte digest"
    );

    let names = certificate
        .subject_alternative_name()
        .expect("SAN extension must parse")
        .expect("certificate must carry a SAN");
    assert_eq!(
        names.value.general_names,
        vec![GeneralName::DNSName("alpn.example.com")],
        "the SAN must contain only the identifier being validated"
    );
}

#[test]
fn tls_alpn_01_rejects_wildcards() {
    let subject = SubjectId::try_new("*.example.com").expect("test identifier must be valid");
    let error = build_tls_alpn_01_cert(&subject, [0; 32]).expect_err("wildcards must be rejected");
    assert!(
        matches!(error, CryptoError::WildcardNotAllowed { .. }),
        "actual error: {error:?}"
    );
}

#[test]
fn dns01_value_is_digest_of_key_authorization() {
    let signer =
        AcmeSigner::generate(KeyAlgorithm::Ed25519).expect("signer generation must succeed");
    let token = ChallengeToken::try_new(TEST_TOKEN).expect("test token must be valid");
    let key_authorization = signer.key_authorization(&token);
    let expected = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        key_authorization.as_str().as_bytes(),
    );
    assert_eq!(
        dns01_txt_value(&key_authorization).as_str(),
        base64url::encode(expected.as_ref())
    );
    assert_eq!(
        signer.dns01_txt_value(&token),
        dns01_txt_value(&key_authorization)
    );
}

#[test]
fn csr_contains_dns_and_ip_sans_and_must_staple() {
    let csr =
        CsrBuilder::new(SubjectId::try_new("example.com").expect("test identifier must be valid"))
            .subject(SubjectId::try_new("*.example.com").expect("test identifier must be valid"))
            .subject(SubjectId::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))))
            .subject(
                SubjectId::try_new("example.com").expect("duplicate test identifier must be valid"),
            )
            .must_staple(MustStaple::Enabled)
            .key_algorithm(KeyAlgorithm::EcP384)
            .build()
            .expect("CSR construction must succeed");
    assert_eq!(csr.private_key().algorithm(), KeyAlgorithm::EcP384);

    let (_, request) =
        x509_parser::certification_request::X509CertificationRequest::from_der(csr.der())
            .expect("CSR must parse");
    let extensions = request
        .certification_request_info
        .iter_attributes()
        .find_map(|attribute| match attribute.parsed_attribute() {
            ParsedCriAttribute::ExtensionRequest(request) => Some(&request.extensions),
            _ => None,
        })
        .expect("CSR must carry an extensionRequest attribute");

    let must_staple = extensions
        .iter()
        .find(|extension| extension.oid.to_id_string() == "1.3.6.1.5.5.7.1.24")
        .expect("CSR must carry the TLS Feature extension");
    assert_eq!(must_staple.value, [0x30, 0x03, 0x02, 0x01, 0x05]);

    let names = extensions
        .iter()
        .find_map(|extension| match extension.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(names) => Some(&names.general_names),
            _ => None,
        })
        .expect("CSR must carry a SAN extension");
    assert_eq!(
        names,
        &vec![
            GeneralName::DNSName("example.com"),
            GeneralName::DNSName("*.example.com"),
            GeneralName::IPAddress(&[192, 0, 2, 7]),
        ],
        "SANs must be deduplicated and keep their order"
    );
}

#[test]
fn certified_key_from_pem_checks_key_match() {
    let key =
        PrivateKeyMaterial::generate(KeyAlgorithm::EcP256).expect("key generation must succeed");
    let key_pem = key.to_pkcs8_pem();
    let key_pair =
        rcgen::KeyPair::from_pem(key_pem.expose_secret()).expect("rcgen must load the PEM");
    let params = rcgen::CertificateParams::new(vec!["hot.example.com".to_owned()])
        .expect("certificate parameters must be valid");
    let certificate = params
        .self_signed(&key_pair)
        .expect("self-signing must succeed");

    let certified = certified_key_from_pem(&certificate.pem(), &key_pem)
        .expect("a matching certificate and private key must load");
    assert_eq!(certified.cert.len(), 1);

    let other =
        PrivateKeyMaterial::generate(KeyAlgorithm::EcP256).expect("key generation must succeed");
    assert!(
        certified_key_from_pem(&certificate.pem(), &other.to_pkcs8_pem()).is_err(),
        "a certificate and private key that do not match must be rejected"
    );
}
