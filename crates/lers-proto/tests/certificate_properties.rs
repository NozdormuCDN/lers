//! Tests of the certificate properties of the `mtc` feature (draft-ietf-tls-trust-anchor-ids-08).
//!
//! The fixtures in `fixtures/trust-anchor-ids` are the PEM examples of the draft:
//!
//! | File | Example |
//! |---|---|
//! | `single-path.pem` | §7.3: an end-entity and an intermediate certificate, with the trust anchor ID 32473.1 and the patterns 2187.2.{100-200} and 32473.3.{42-}.{100-200} |
//! | `credential-list.pem` | §7.5: that path, then a second path without properties |
//!
//! The pattern tests use the test vectors of Appendix B.

use std::error::Error;
use std::num::{ParseIntError, TryFromIntError};

use lers_proto::{
    CertificatePath, CertificateProperty, CertificatePropertyList, PemCredentialList, ProtoError,
    TrustAnchorId, TrustAnchorIdPattern,
};

type TestResult = Result<(), Box<dyn Error>>;

const SINGLE_PATH: &str = include_str!("fixtures/trust-anchor-ids/single-path.pem");
const CREDENTIAL_LIST: &str = include_str!("fixtures/trust-anchor-ids/credential-list.pem");

/// Decodes hexadecimal test vectors.
fn bytes(hex: &str) -> Result<Vec<u8>, ParseIntError> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16))
        .collect()
}

fn id(hex: &str) -> Result<TrustAnchorId, Box<dyn Error>> {
    Ok(TrustAnchorId::from_binary(&bytes(hex)?)?)
}

fn pattern(hex: &str) -> Result<TrustAnchorIdPattern, Box<dyn Error>> {
    Ok(TrustAnchorIdPattern::from_bytes(&bytes(hex)?)?)
}

/// Serializes a `CertificatePropertyList` from `(type, data)` pairs, in the given order.
fn property_list(properties: &[(u16, &[u8])]) -> Result<Vec<u8>, TryFromIntError> {
    let mut body = Vec::new();
    for (kind, data) in properties {
        body.extend(kind.to_be_bytes());
        body.extend(u16::try_from(data.len())?.to_be_bytes());
        body.extend(*data);
    }
    let mut list = u16::try_from(body.len())?.to_be_bytes().to_vec();
    list.extend(body);
    Ok(list)
}

#[test]
fn trust_anchor_ids_convert_between_binary_and_text() -> TestResult {
    let example: TrustAnchorId = "32473.1".parse()?;
    assert_eq!(example.as_binary(), [0x81, 0xfd, 0x59, 0x01]);
    assert_eq!(id("81fd5901")?, example);
    assert_eq!(example.to_string(), "32473.1");
    assert_eq!(format!("{example:?}"), "TrustAnchorId(32473.1)");

    let largest: TrustAnchorId = "0.18446744073709551615".parse()?;
    assert_eq!(largest.to_string(), "0.18446744073709551615");

    // 32473.(2^64): valid, but larger than lers converts to text.
    let huge = id("81fd5982808080808080808000")?;
    assert_eq!(huge.to_string(), "#81fd5982808080808080808000");
    Ok(())
}

#[test]
fn malformed_trust_anchor_ids_are_rejected() -> TestResult {
    let invalid = |result: Result<TrustAnchorId, ProtoError>| {
        matches!(result, Err(ProtoError::InvalidTrustAnchorId { .. }))
    };
    assert!(invalid(TrustAnchorId::from_binary(&[])));
    assert!(invalid(TrustAnchorId::from_binary(&[0x01; 33])));
    assert!(TrustAnchorId::from_binary(&[0x01; 32]).is_ok());
    // Appendix B: not minimally encoded, and truncated.
    assert!(invalid(TrustAnchorId::from_binary(&bytes(
        "8081fd597b8615"
    )?)));
    assert!(invalid(TrustAnchorId::from_binary(&bytes("81fd597b8695")?)));

    let too_long = ["1"; 33].join(".");
    for text in [
        "",
        "32473.",
        ".1",
        "32473..1",
        "a.1",
        "01.1",
        "-1",
        "18446744073709551616",
        too_long.as_str(),
    ] {
        assert!(invalid(text.parse()), "{text:?}");
    }
    Ok(())
}

#[test]
fn patterns_match_the_draft_test_vectors() -> TestResult {
    let ranges = pattern("81fd5981fd597b8348861580")?;
    assert_eq!(ranges.to_string(), "32473.{123-456}.{789-}");
    for contained in [
        "81fd597b8615",
        "81fd59822c8704",
        "81fd598348868d1f",
        "81fd59834881ffffffffffffffff7f",
        "81fd59834882808080808080808000",
    ] {
        assert!(ranges.contains(&id(contained)?), "{contained}");
    }
    for outside in [
        "81fd597b",
        "81fd597b861500",
        "81fd5a7b8615",
        "81fd5983748615",
        "81fd597b853c",
    ] {
        assert!(!ranges.contains(&id(outside)?), "{outside}");
    }

    let huge = pattern("81fd5981fd598280808080808080800182808080808080808003")?;
    assert_eq!(
        huge.to_string(),
        "#81fd5981fd598280808080808080800182808080808080808003"
    );
    for contained in [
        "81fd5982808080808080808001",
        "81fd5982808080808080808002",
        "81fd5982808080808080808003",
    ] {
        assert!(huge.contains(&id(contained)?), "{contained}");
    }
    for outside in [
        "81fd5902",
        "81fd5982808080808080808000",
        "81fd5982808080808080808004",
    ] {
        assert!(!huge.contains(&id(outside)?), "{outside}");
    }

    let empty = TrustAnchorIdPattern::from_bytes(&[])?;
    assert!(!empty.contains(&"32473".parse()?));
    Ok(())
}

#[test]
fn malformed_patterns_are_rejected() -> TestResult {
    // Appendix B.1: an odd number of values, a truncated min, a truncated max and a min of
    // infinity.
    for hex in ["81fd59", "81fd", "81fd5981ffff", "8042"] {
        assert!(
            matches!(
                TrustAnchorIdPattern::from_bytes(&bytes(hex)?),
                Err(ProtoError::InvalidTrustAnchorIdPattern { .. })
            ),
            "{hex}"
        );
    }
    let too_long = [0x01_u8; 256];
    assert!(TrustAnchorIdPattern::from_bytes(&too_long).is_err());
    assert!(TrustAnchorIdPattern::from_bytes(&too_long[..254]).is_ok());
    Ok(())
}

#[test]
fn the_draft_example_path_parses_and_round_trips() -> TestResult {
    let path = CertificatePath::from_pem(SINGLE_PATH)?;
    let properties = path.properties();
    assert_eq!(properties.trust_anchor_id(), Some(&"32473.1".parse()?));
    let groups: Vec<String> = properties
        .trust_anchor_groups()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(groups, ["2187.2.{100-200}", "32473.3.{42-}.{100-200}"]);
    let types: Vec<u16> = properties
        .properties()
        .iter()
        .map(CertificateProperty::property_type)
        .collect();
    assert_eq!(types, [0, 1]);

    assert_eq!(path.certificates().len(), 2);
    assert_eq!(path.end_entity(), path.certificates()[0].as_slice());
    assert_eq!(path.end_entity().first(), Some(&0x30), "a DER SEQUENCE");
    assert_eq!(path.to_pem(), SINGLE_PATH);

    let chain = path.chain_pem();
    assert!(!chain.contains("PROPERTIES"));
    let certificates_only: String = SINGLE_PATH
        .lines()
        .skip(3)
        .flat_map(|line| [line, "\n"])
        .collect();
    assert_eq!(chain, certificates_only);
    Ok(())
}

#[test]
fn property_lists_enforce_the_draft_invariants() -> TestResult {
    let id = [0x81, 0xfd, 0x59, 0x01];
    // A `TrustAnchorIDPatternList` holding the pattern 32473.{0-}.
    let groups = [
        0x00, 0x09, 0x08, 0x81, 0xfd, 0x59, 0x81, 0xfd, 0x59, 0x00, 0x80,
    ];

    let invalid = |bytes: &[u8]| {
        matches!(
            CertificatePropertyList::from_bytes(bytes),
            Err(ProtoError::InvalidCertificateProperties { .. })
        )
    };
    assert!(
        invalid(&property_list(&[(1, &groups), (0, &id)])?),
        "unsorted"
    );
    assert!(invalid(&property_list(&[(0, &id), (0, &id)])?), "duplicate");
    assert!(
        invalid(&property_list(&[(1, &[0x00, 0x00])])?),
        "no pattern"
    );
    assert!(
        invalid(&property_list(&[(1, &groups[..5])])?),
        "truncated patterns"
    );
    assert!(invalid(&[0x00]), "truncated length");
    assert!(
        invalid(&[0x00, 0x03, 0x00, 0x00, 0x00]),
        "truncated property"
    );
    let mut trailing = property_list(&[(0, &id)])?;
    trailing.push(0x00);
    assert!(invalid(&trailing), "trailing data");
    assert!(matches!(
        CertificatePropertyList::from_bytes(&property_list(&[(0, &[])])?),
        Err(ProtoError::InvalidTrustAnchorId { .. })
    ));
    assert!(matches!(
        CertificatePropertyList::from_bytes(&property_list(&[(
            1,
            &[0x00, 0x03, 0x02, 0x80, 0x42]
        )])?),
        Err(ProtoError::InvalidTrustAnchorIdPattern { .. })
    ));

    // Unrecognized types, including the reserved type 2, are kept but not interpreted.
    let encoded = property_list(&[(0, &id), (1, &groups), (2, b"old"), (7, b"new")])?;
    let list = CertificatePropertyList::from_bytes(&encoded)?;
    assert_eq!(
        list.trust_anchor_id().map(ToString::to_string).as_deref(),
        Some("32473.1")
    );
    assert_eq!(list.trust_anchor_groups().len(), 1);
    assert_eq!(list.trust_anchor_groups()[0].to_string(), "32473.{0-}");
    assert_eq!(list.properties().len(), 4);
    assert_eq!(list.properties()[3].property_type(), 7);
    assert_eq!(list.properties()[3].data(), b"new");
    assert_eq!(list.as_bytes(), encoded);
    assert!(format!("{list:?}").contains("other_property_types: [2, 7]"));

    let empty = CertificatePropertyList::from_bytes(&[0x00, 0x00])?;
    assert!(empty.is_empty());
    assert_eq!(empty, CertificatePropertyList::default());
    assert_eq!(CertificatePropertyList::default().as_bytes(), [0x00, 0x00]);
    Ok(())
}

#[test]
fn credential_lists_hold_several_paths() -> TestResult {
    let list = PemCredentialList::from_pem(CREDENTIAL_LIST)?;
    let [first, second] = list.paths() else {
        return Err(format!("expected two paths, got {}", list.paths().len()).into());
    };
    assert_eq!(*first, CertificatePath::from_pem(SINGLE_PATH)?);
    assert!(second.properties().is_empty());
    assert_eq!(second.certificates().len(), 2);
    assert_eq!(list.to_pem(), CREDENTIAL_LIST);

    assert!(CertificatePath::from_pem(CREDENTIAL_LIST).is_err());
    assert!(PemCredentialList::new(Vec::new()).is_err());
    assert_eq!(
        PemCredentialList::new(vec![first.clone(), second.clone()])?,
        list
    );
    Ok(())
}

#[test]
fn malformed_pem_is_rejected() {
    let properties =
        "-----BEGIN CERTIFICATE PROPERTIES-----\nAAA=\n-----END CERTIFICATE PROPERTIES-----\n";
    let certificate = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
    let cases = [
        ("empty", String::new()),
        ("certificate first", format!("{certificate}{properties}")),
        ("no certificate", properties.to_owned()),
        (
            "explanatory text",
            format!("subject=example.com\n{properties}{certificate}"),
        ),
        (
            "text between blocks",
            format!("{properties}# leaf\n{certificate}"),
        ),
        (
            "mismatched END line",
            properties.replace("END CERTIFICATE PROPERTIES", "END CERTIFICATE"),
        ),
        (
            "other label",
            format!("{properties}-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----\n"),
        ),
        (
            "invalid base64",
            format!("{}{certificate}", properties.replace("AAA=", "AAA")),
        ),
        (
            "unterminated block",
            format!("{properties}-----BEGIN CERTIFICATE-----\nMAA=\n"),
        ),
        (
            "nested BEGIN line",
            format!("{properties}-----BEGIN CERTIFICATE-----\n{certificate}"),
        ),
    ];
    for (case, text) in cases {
        assert!(
            matches!(
                CertificatePath::from_pem(&text),
                Err(ProtoError::InvalidCertificatePath { .. })
            ),
            "{case}"
        );
    }
}

#[test]
fn line_endings_line_lengths_and_blank_lines_are_tolerated() -> TestResult {
    let expected = CertificatePath::from_pem(SINGLE_PATH)?;

    let crlf = SINGLE_PATH.replace('\n', "\r\n");
    assert_eq!(CertificatePath::from_pem(&crlf)?, expected);

    let spaced = format!(
        "\n{}\n\n",
        SINGLE_PATH.replace("-----\n-----BEGIN", "-----\n\n-----BEGIN")
    );
    assert_eq!(CertificatePath::from_pem(&spaced)?, expected);

    // The base64 of each block on one line instead of 64-character lines.
    let mut one_line = String::new();
    let mut base64 = String::new();
    for line in SINGLE_PATH.lines() {
        if line.starts_with("-----") {
            if !base64.is_empty() {
                one_line.push_str(&base64);
                one_line.push('\n');
                base64.clear();
            }
            one_line.push_str(line);
            one_line.push('\n');
        } else {
            base64.push_str(line);
        }
    }
    assert_eq!(CertificatePath::from_pem(&one_line)?, expected);
    Ok(())
}
