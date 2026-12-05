//! Contract tests for the public API of `lers-proto`.

use std::net::{IpAddr, Ipv4Addr};

use lers_proto::{
    AcmeErrorCode, AriCertId, ChallengeToken, DnsName, Fqdn, Jwk, JwkThumbprint, JwsAlgorithm,
    KeyAuthorization, KeyChange, MlDsaParameterSet, Order, OrderStatus, ProblemDetails, ProtoError,
    SubjectId,
};
use url::Url;

#[test]
fn chinese_idn_is_normalized_to_lowercase_punycode() {
    let name = DnsName::try_new("例子.测试").expect("Chinese IDN must parse");
    assert_eq!(
        name.as_str(),
        "xn--fsqu00a.xn--0zwm56d",
        "unexpected IDNA conversion result"
    );

    let mixed =
        DnsName::try_new("WWW.中文.Example.COM.").expect("mixed case and root dot must parse");
    assert_eq!(
        mixed.as_str(),
        "www.xn--fiq228c.example.com",
        "must be normalized to lowercase ASCII without the root dot"
    );
}

#[test]
fn wildcard_is_detected_and_stripped() {
    let wildcard = DnsName::try_new("*.例子.测试").expect("wildcard IDN must parse");
    assert!(
        wildcard.is_wildcard(),
        "`*.` prefix must be recognized as a wildcard"
    );
    assert_eq!(wildcard.as_str(), "*.xn--fsqu00a.xn--0zwm56d");

    let base = wildcard.base_domain();
    assert!(
        !base.is_wildcard(),
        "base domain must not keep the wildcard"
    );
    assert_eq!(base.as_str(), "xn--fsqu00a.xn--0zwm56d");
    assert_eq!(
        wildcard
            .acme_challenge_fqdn()
            .expect("challenge record name must be valid")
            .as_str(),
        "_acme-challenge.xn--fsqu00a.xn--0zwm56d.",
        "wildcard and base domain must share one challenge record"
    );
}

#[test]
fn ip_wildcard_is_rejected_at_construction() {
    let error = SubjectId::try_new("*.192.0.2.1")
        .expect_err("IP wildcard must be rejected at construction");
    assert!(
        matches!(error, ProtoError::WildcardIp { .. }),
        "error must be WildcardIp, got {error:?}"
    );

    let ip = SubjectId::try_new("192.0.2.1").expect("bare IP must parse as an IP identifier");
    assert_eq!(ip, SubjectId::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
    assert!(!ip.is_wildcard(), "IP identifier must never be a wildcard");

    assert!(
        DnsName::try_new("192.0.2.1").is_err(),
        "IP text must not be mistaken for a DNS name"
    );
}

#[test]
fn invalid_dns_names_are_rejected() {
    for input in [
        "",
        "exa mple.com",
        "a..b",
        "-leading.example",
        "foo_bar.example",
        "*.*.example",
    ] {
        assert!(
            DnsName::try_new(input).is_err(),
            "invalid DNS name {input:?} must be rejected"
        );
    }
}

#[test]
fn subject_id_uses_acme_wire_format() {
    let subject = SubjectId::try_new("*.example.com").expect("wildcard must parse");
    let json = serde_json::to_string(&subject).expect("SubjectId must serialize");
    assert_eq!(json, r#"{"type":"dns","value":"*.example.com"}"#);

    let ip: SubjectId = serde_json::from_str(r#"{"type":"ip","value":"2001:db8::1"}"#)
        .expect("IP identifier must deserialize");
    assert_eq!(ip.kind(), "ip");

    let hostile: Result<SubjectId, _> =
        serde_json::from_str(r#"{"type":"dns","value":"*.10.0.0.1"}"#);
    assert!(
        hostile.is_err(),
        "deserialization must also reject IP wildcards"
    );
}

#[test]
fn fqdn_always_ends_with_root_dot() {
    let fqdn =
        Fqdn::try_new("_ACME-Challenge.Example.COM").expect("challenge record name must parse");
    assert_eq!(
        fqdn.as_str(),
        "_acme-challenge.example.com.",
        "must be lowercased with the root dot appended"
    );
    assert_eq!(fqdn.without_trailing_dot(), "_acme-challenge.example.com");
    assert_eq!(
        fqdn.parent().map(String::from).as_deref(),
        Some("example.com.")
    );
    assert_eq!(
        Fqdn::try_new("com.")
            .expect("top-level domain must be valid")
            .parent(),
        None
    );
    assert!(
        Fqdn::try_new("bad name.example.").is_err(),
        "spaces must be rejected"
    );
}

#[test]
fn ari_cert_id_matches_rfc9773_example() {
    // RFC 9773 §4.1 example: an AKI keyIdentifier and a serial number with a leading zero.
    let key_identifier = [
        0x69, 0x88, 0x5b, 0x6b, 0x87, 0x46, 0x40, 0x41, 0xe1, 0xb3, 0x7b, 0x84, 0x7b, 0xa0, 0xae,
        0x2c, 0xde, 0x01, 0xc8, 0xd4,
    ];
    let serial = [0x00, 0x87, 0x65, 0x43, 0x21];
    let id = AriCertId::try_new(&key_identifier, &serial).expect("RFC example must be valid");
    assert_eq!(id.as_str(), "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE");
    assert_eq!(id.key_identifier_part(), "aYhba4dGQEHhs3uEe6CuLN4ByNQ");
    assert_eq!(id.serial_part(), "AIdlQyE");

    let parsed: AriCertId = id.as_str().parse().expect("CertID text must round-trip");
    assert_eq!(parsed, id);
    for hostile in ["no-separator", ".AIdlQyE", "aYhb.", "aYhb==.AIdl", "a+b.cd"] {
        assert!(
            hostile.parse::<AriCertId>().is_err(),
            "invalid CertID {hostile:?} must be rejected"
        );
    }
}

#[test]
fn bad_nonce_problem_is_classified_with_let_chains() {
    let body = r#"{
        "type": "urn:ietf:params:acme:error:badNonce",
        "detail": "JWS has an invalid anti-replay nonce",
        "status": 400
    }"#;
    let problem: ProblemDetails = serde_json::from_str(body).expect("badNonce must deserialize");

    let retry_with_fresh_nonce = if let AcmeErrorCode::BadNonce = problem.kind
        && let Some(400) = problem.status
    {
        true
    } else {
        false
    };
    assert!(
        retry_with_fresh_nonce,
        "badNonce + 400 must be classified as retryable after re-signing"
    );
}

#[test]
fn rate_limited_problem_is_classified_with_if_let_guard() {
    let body = r#"{
        "type": "urn:ietf:params:acme:error:rateLimited",
        "detail": "too many certificates already issued",
        "status": 429
    }"#;
    let problem: ProblemDetails = serde_json::from_str(body).expect("rateLimited must deserialize");

    let verdict = match &problem.kind {
        AcmeErrorCode::RateLimited if let Some(detail) = &problem.detail => {
            format!("rate limited: {detail}")
        }
        AcmeErrorCode::BadNonce => "re-sign".to_owned(),
        other => format!("other: {other}"),
    };
    assert_eq!(
        verdict,
        "rate limited: too many certificates already issued"
    );
}

#[test]
fn compound_problem_renders_subproblem_tree() {
    let body = r#"{
        "type": "urn:ietf:params:acme:error:compound",
        "detail": "Some identifiers failed",
        "status": 403,
        "subproblems": [
            {"type": "urn:ietf:params:acme:error:caa", "detail": "CAA forbids issuance",
             "identifier": {"type": "dns", "value": "example.com"}},
            {"type": "urn:example:custom", "identifier": {"type": "ip", "value": "192.0.2.1"}}
        ]
    }"#;
    let problem: ProblemDetails =
        serde_json::from_str(body).expect("compound error must deserialize");
    let kinds: Vec<&AcmeErrorCode> = problem.kinds().collect();
    assert_eq!(
        kinds,
        [
            &AcmeErrorCode::Compound,
            &AcmeErrorCode::Caa,
            &AcmeErrorCode::Unknown("urn:example:custom".to_owned()),
        ]
    );
    let subject = SubjectId::try_new("example.com").expect("test identifier must be valid");
    assert_eq!(
        problem.subproblem_for(&subject).map(|sub| sub.kind.clone()),
        Some(AcmeErrorCode::Caa)
    );
    let rendered = problem.to_string();
    assert!(
        rendered
            .contains("├─ [dns:example.com] urn:ietf:params:acme:error:caa: CAA forbids issuance"),
        "tree diagnostic is missing the dns branch: {rendered}"
    );
    assert!(
        rendered.contains("└─ [ip:192.0.2.1] urn:example:custom"),
        "tree diagnostic is missing the ip branch: {rendered}"
    );
}

#[test]
fn missing_problem_type_defaults_to_about_blank() {
    let problem: ProblemDetails =
        serde_json::from_str(r#"{"detail":"x"}"#).expect("problem without a type must parse");
    assert_eq!(
        problem.kind,
        AcmeErrorCode::Unknown("about:blank".to_owned())
    );
}

#[test]
fn challenge_token_rejects_path_traversal() {
    assert!(ChallengeToken::try_new("../../etc/passwd-aaaaaaaaaaaa").is_err());
    assert!(
        ChallengeToken::try_new("short").is_err(),
        "token with fewer than 128 bits of entropy must be rejected"
    );
    assert!(ChallengeToken::try_new("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA").is_ok());
}

#[test]
fn key_authorization_concatenates_token_and_thumbprint() {
    let token = ChallengeToken::try_new("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA")
        .expect("test token must be valid");
    let thumbprint = JwkThumbprint::try_new("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
        .expect("test thumbprint must be valid");
    let key_authorization = KeyAuthorization::new(&token, &thumbprint);
    assert_eq!(
        key_authorization.as_str(),
        "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    );
    let reparsed: KeyAuthorization = key_authorization
        .as_str()
        .parse()
        .expect("concatenated value must round-trip");
    assert_eq!(reparsed, key_authorization);
}

#[test]
fn jwk_serializes_members_in_rfc7638_order() {
    let jwk = Jwk::from_rsa_components(&[0xd2, 0xfc], &[0x01, 0x00, 0x01]);
    let json = serde_json::to_string(&jwk).expect("JWK must serialize");
    assert_eq!(
        json, r#"{"e":"AQAB","kty":"RSA","n":"0vw"}"#,
        "members must be emitted compactly in lexicographic order"
    );
}

#[test]
fn ml_dsa_jwks_are_akp_keys_that_name_their_algorithm() {
    for (parameter_set, alg) in [
        (MlDsaParameterSet::MlDsa44, "ML-DSA-44"),
        (MlDsaParameterSet::MlDsa65, "ML-DSA-65"),
        (MlDsaParameterSet::MlDsa87, "ML-DSA-87"),
    ] {
        let jwk = Jwk::from_ml_dsa(parameter_set, &[0xd2, 0xfc]);
        assert_eq!(jwk.key_type(), "AKP");
        let json = serde_json::to_string(&jwk).expect("JWK must serialize");
        assert_eq!(
            json,
            format!(r#"{{"alg":"{alg}","kty":"AKP","pub":"0vw"}}"#),
            "RFC 9964 requires `alg`, `kty` and `pub` in the Thumbprint, in this order"
        );
        let jws_algorithm =
            serde_json::to_value(parameter_set.jws_algorithm()).expect("alg must serialize");
        assert_eq!(jws_algorithm, alg);
        let parsed: JwsAlgorithm =
            serde_json::from_value(jws_algorithm).expect("alg must deserialize");
        assert_eq!(parsed, parameter_set.jws_algorithm());
    }
}

#[test]
fn key_change_names_the_account_and_its_old_key() {
    let account = Url::parse("https://ca.example/acct/1").expect("test URL must be valid");
    let old_key = Jwk::from_rsa_components(&[0xd2, 0xfc], &[0x01, 0x00, 0x01]);
    let key_change = KeyChange {
        account: &account,
        old_key: &old_key,
    };
    let json = serde_json::to_string(&key_change).expect("keyChange must serialize");
    assert_eq!(
        json,
        r#"{"account":"https://ca.example/acct/1","oldKey":{"e":"AQAB","kty":"RSA","n":"0vw"}}"#
    );
}

#[test]
fn order_parses_ari_replaces_and_profile() {
    let body = r#"{
        "status": "pending",
        "expires": "2026-12-10T08:00:00Z",
        "identifiers": [{"type": "dns", "value": "example.com"}],
        "authorizations": ["https://ca.example/authz/1"],
        "finalize": "https://ca.example/finalize/1",
        "profile": "tlsserver",
        "replaces": "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
    }"#;
    let order: Order = serde_json::from_str(body).expect("order must deserialize");
    assert_eq!(order.status, OrderStatus::Pending);
    assert_eq!(order.profile.as_deref(), Some("tlsserver"));
    assert_eq!(
        order.replaces.map(String::from).as_deref(),
        Some("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE")
    );
}
