//! Contract tests for `lers-storage`.
//!
//! Covers metadata parsing, safe names, the in-memory store and the atomic 0o600 file store.

use std::net::IpAddr;

use lers_proto::{AriCertId, RenewalInfo, SubjectId};
use lers_storage::{
    AccountId, AccountStore, CertName, CertStore, CertificateBundle, MemoryStore, RenewalFailure,
    RenewalState, RenewalStateStore, StorageError, StoredAccount,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyIdMethod, KeyPair, SerialNumber,
};
use secrecy::SecretString;
use time::OffsetDateTime;
use url::Url;

/// Issuer keyIdentifier from the example in RFC 9773 §4.1.
const RFC9773_KEY_IDENTIFIER: [u8; 20] = [
    0x69, 0x88, 0x5b, 0x6b, 0x87, 0x46, 0x40, 0x41, 0xe1, 0xb3, 0x7b, 0x84, 0x7b, 0xa0, 0xae, 0x2c,
    0xde, 0x01, 0xc8, 0xd4,
];
/// 2026-01-01T00:00:00Z.
const NOT_BEFORE_UNIX: i64 = 1_767_225_600;
const NINETY_DAYS: i64 = 90 * 24 * 60 * 60;

/// Issues a leaf certificate from the test CA.
///
/// Returns the full certificate chain PEM and the leaf private key PEM.
#[expect(
    clippy::expect_used,
    reason = "test helper: all arguments are fixed, valid constants"
)]
fn issue(subjects: &[&str], serial: &[u8], not_before_unix: i64) -> (String, SecretString) {
    let ca_key = KeyPair::generate().expect("CA key generation must succeed");
    let mut ca_params =
        CertificateParams::new(Vec::<String>::new()).expect("CA parameters must be valid");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_identifier_method = KeyIdMethod::PreSpecified(RFC9773_KEY_IDENTIFIER.to_vec());
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "lers test CA");
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .expect("CA self-signing must succeed");
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = KeyPair::generate().expect("leaf key generation must succeed");
    let names: Vec<String> = subjects.iter().map(|&subject| subject.to_owned()).collect();
    let mut params = CertificateParams::new(names).expect("leaf parameters must be valid");
    params.serial_number = Some(SerialNumber::from_slice(serial));
    params.use_authority_key_identifier_extension = true;
    params.not_before =
        OffsetDateTime::from_unix_timestamp(not_before_unix).expect("timestamp must be valid");
    params.not_after = OffsetDateTime::from_unix_timestamp(not_before_unix + NINETY_DAYS)
        .expect("timestamp must be valid");
    let leaf = params
        .signed_by(&leaf_key, &issuer)
        .expect("CA must issue the leaf certificate");
    (
        format!("{}{}", leaf.pem(), ca_cert.pem()),
        SecretString::from(leaf_key.serialize_pem()),
    )
}

#[expect(
    clippy::expect_used,
    reason = "test helper: all arguments are fixed, valid constants"
)]
fn bundle(name: &str, serial: &[u8], not_before_unix: i64) -> CertificateBundle {
    let (chain_pem, private_key_pem) = issue(
        &["example.com", "*.example.com", "192.0.2.1"],
        serial,
        not_before_unix,
    );
    CertificateBundle::try_new(
        CertName::try_new(name).expect("name must be valid"),
        chain_pem,
        private_key_pem,
    )
    .expect("certificate must be valid")
}

/// New key of an unfinished key rollover, for [`account`].
const PENDING_KEY_PEM: &str =
    "-----BEGIN PRIVATE KEY-----\nUEVORElORy1TRUNSRVQ\n-----END PRIVATE KEY-----\n";

#[expect(
    clippy::expect_used,
    reason = "test helper: all arguments are fixed, valid constants"
)]
fn account() -> StoredAccount {
    StoredAccount {
        directory: Url::parse("https://acme.example/directory").expect("URL must be valid"),
        account_url: Url::parse("https://acme.example/acct/42").expect("URL must be valid"),
        contact: vec![Url::parse("mailto:ops@example.com").expect("URL must be valid")],
        private_key_pem: SecretString::from(
            "-----BEGIN PRIVATE KEY-----\nTUFURVJJQUwtU0VDUkVU\n-----END PRIVATE KEY-----\n",
        ),
        pending_private_key_pem: None,
        created_at: OffsetDateTime::from_unix_timestamp(NOT_BEFORE_UNIX)
            .expect("timestamp must be valid"),
    }
}

#[test]
fn metadata_extracts_sans_validity_and_ari_cert_id() {
    let bundle = bundle("example.com", &[0x87, 0x65, 0x43, 0x21], NOT_BEFORE_UNIX);
    let metadata = bundle.metadata();

    let expected: Vec<SubjectId> = ["example.com", "*.example.com"]
        .into_iter()
        .map(|name| SubjectId::try_new(name).expect("identifier must be valid"))
        .chain([SubjectId::from(IpAddr::from([192, 0, 2, 1]))])
        .collect();
    assert_eq!(
        metadata.subjects, expected,
        "SANs must be parsed in certificate order"
    );
    assert_eq!(metadata.not_before.unix_timestamp(), NOT_BEFORE_UNIX);
    assert_eq!(metadata.lifetime().whole_days(), 90);
    assert_eq!(
        metadata.serial_hex, "0087654321",
        "serial number must keep the DER leading zero"
    );
    assert_eq!(
        metadata.ari_cert_id.as_ref().map(AriCertId::as_str),
        Some("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"),
        "ARI CertID must match the RFC 9773 §4.1 example"
    );
    assert!(
        metadata.issuer.contains("lers test CA"),
        "{}",
        metadata.issuer
    );
}

#[test]
fn bundle_rejects_empty_or_garbage_chain() {
    let name = CertName::try_new("example.com").expect("name must be valid");
    let key = SecretString::from("unused");
    for chain in ["", "not a certificate"] {
        let error = CertificateBundle::try_new(name.clone(), chain.to_owned(), key.clone())
            .expect_err("a chain without certificates must be rejected");
        assert!(
            matches!(error, StorageError::InvalidCertificate { .. }),
            "{error}"
        );
    }
}

#[test]
fn names_are_safe_path_components() {
    for hostile in [
        "", ".", "..", ".hidden", "../etc", "a/b", "a\\b", "例子", "a b",
    ] {
        assert!(
            CertName::try_new(hostile).is_err(),
            "{hostile:?} must not be accepted as a certificate name"
        );
        assert!(
            AccountId::try_new(hostile).is_err(),
            "{hostile:?} must not be accepted as an account ID"
        );
    }
    assert!(
        CertName::try_new(&"a".repeat(256)).is_err(),
        "names longer than NAME_MAX must be rejected"
    );

    let derived = |subject: &str| {
        CertName::from_subject(&SubjectId::try_new(subject).expect("identifier must be valid"))
            .to_string()
    };
    assert_eq!(derived("*.例子.测试"), "_.xn--fsqu00a.xn--0zwm56d");
    assert_eq!(derived("2001:db8::1"), "2001-db8--1");
    assert_eq!(derived("192.0.2.1"), "192.0.2.1");
}

#[test]
fn debug_output_never_contains_private_keys() {
    let bundle = bundle("example.com", &[0x01], NOT_BEFORE_UNIX);
    let account = StoredAccount {
        pending_private_key_pem: Some(SecretString::from(PENDING_KEY_PEM)),
        ..account()
    };
    for debug in [
        format!("{bundle:?}"),
        format!("{account:?}"),
        format!("{account:#?}"),
    ] {
        assert!(
            !debug.contains("PRIVATE KEY"),
            "Debug leaked the private key: {debug}"
        );
        assert!(
            !debug.contains("TUFURVJJQUwtU0VDUkVU"),
            "Debug leaked the private key: {debug}"
        );
        assert!(
            !debug.contains("UEVORElORy1TRUNSRVQ"),
            "Debug leaked the pending private key: {debug}"
        );
    }
}

/// A renewal state with every field set.
#[expect(
    clippy::expect_used,
    reason = "test helper: all arguments are fixed, valid constants"
)]
fn renewal_state() -> RenewalState {
    let at = |unix| OffsetDateTime::from_unix_timestamp(unix).expect("timestamp must be valid");
    let renewal_info: RenewalInfo = serde_json::from_str(
        r#"{"suggestedWindow":{"start":"2026-03-01T00:00:00Z","end":"2026-03-02T00:00:00Z"},
            "explanationURL":"https://acme.example/docs/ari"}"#,
    )
    .expect("renewal info must be valid");
    let mut state = RenewalState::default();
    state.serial_hex = Some("01".to_owned());
    state.entropy = 42;
    state.renewal_info = Some(renewal_info);
    state.next_renewal_info_fetch = Some(at(NOT_BEFORE_UNIX + 21_600));
    state.renewal_info_failures = 1;
    state.failures = 2;
    state.retry_at = Some(at(NOT_BEFORE_UNIX + 600));
    state.retry_at_from_ca = true;
    state.last_failure = Some(RenewalFailure::new(
        at(NOT_BEFORE_UNIX),
        "rate limited".to_owned(),
    ));
    state
}

#[tokio::test]
async fn memory_store_round_trips() {
    let store = MemoryStore::new();
    let id = AccountId::try_new("default").expect("ID must be valid");
    assert!(
        store
            .load_account(&id)
            .await
            .expect("loading must succeed")
            .is_none()
    );
    store
        .save_account(&id, &account())
        .await
        .expect("saving the account must succeed");
    let loaded = store
        .load_account(&id)
        .await
        .expect("loading must succeed")
        .expect("account must exist");
    assert_eq!(loaded.account_url.as_str(), "https://acme.example/acct/42");

    let bundle = bundle("example.com", &[0x01], NOT_BEFORE_UNIX);
    store
        .save_certificate(&bundle)
        .await
        .expect("saving the certificate must succeed");
    let names = store
        .list_certificates()
        .await
        .expect("listing certificates must succeed");
    assert_eq!(names, [bundle.name().clone()]);
    let loaded = store
        .load_certificate(bundle.name())
        .await
        .expect("loading must succeed")
        .expect("certificate must exist");
    assert_eq!(loaded.metadata(), bundle.metadata());

    assert!(
        store
            .load_renewal_state(bundle.name())
            .await
            .expect("loading must succeed")
            .is_none()
    );
    let state = renewal_state();
    store
        .save_renewal_state(bundle.name(), &state)
        .await
        .expect("saving the renewal state must succeed");
    assert_eq!(
        store
            .load_renewal_state(bundle.name())
            .await
            .expect("loading must succeed"),
        Some(state)
    );
}

#[cfg(unix)]
mod fs_store {
    use std::collections::BTreeSet;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::time::SystemTime;

    use lers_storage::{
        AccountId, AccountStore, CertName, CertStore, FsStore, RenewalState, RenewalStateStore,
        StorageError, StoredAccount,
    };
    use secrecy::{ExposeSecret, SecretString};

    use super::{NINETY_DAYS, NOT_BEFORE_UNIX, PENDING_KEY_PEM, account, bundle, renewal_state};

    #[expect(
        clippy::expect_used,
        reason = "test helper: the path comes from a file this test just wrote"
    )]
    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path)
            .expect("file must exist")
            .permissions()
            .mode()
            & 0o777
    }

    #[expect(
        clippy::expect_used,
        reason = "test helper: the path comes from a directory this test just wrote"
    )]
    fn entries(path: &Path) -> BTreeSet<String> {
        fs::read_dir(path)
            .expect("directory must exist")
            .map(|entry| {
                entry
                    .expect("directory entry must be readable")
                    .file_name()
                    .into_string()
                    .expect("file name must be UTF-8")
            })
            .collect()
    }

    #[tokio::test]
    async fn private_key_files_are_created_with_mode_0600() {
        let root = tempfile::tempdir().expect("temporary directory must be created");
        let store = FsStore::new(root.path());
        let bundle = bundle("example.com", &[0x01], NOT_BEFORE_UNIX);
        store
            .save_certificate(&bundle)
            .await
            .expect("saving the certificate must succeed");
        let id = AccountId::try_new("default").expect("ID must be valid");
        store
            .save_account(&id, &account())
            .await
            .expect("saving the account must succeed");

        let certificate = store.certificate_path(bundle.name());
        assert_eq!(
            store.private_key_path(bundle.name()),
            certificate.join("privkey.pem")
        );
        assert_eq!(
            store.chain_path(bundle.name()),
            certificate.join("fullchain.pem")
        );
        assert_eq!(
            mode_of(&store.private_key_path(bundle.name())),
            0o600,
            "certificate private key must be 0o600"
        );
        assert_eq!(
            mode_of(&store.chain_path(bundle.name())) & !0o644,
            0,
            "certificate chain must be at most 0o644"
        );
        assert_eq!(
            fs::read_to_string(store.chain_path(bundle.name()))
                .expect("the chain must be readable"),
            bundle.chain_pem()
        );
        let account_dir = store.account_path(&id);
        assert_eq!(
            mode_of(&account_dir.join("account.key")),
            0o600,
            "account private key must be 0o600"
        );
        assert_eq!(mode_of(&account_dir.join("account.json")), 0o600);
        assert_eq!(
            mode_of(&root.path().join("accounts")) & 0o077,
            0,
            "other users must not be able to access the accounts directory"
        );

        assert_eq!(
            entries(&certificate),
            BTreeSet::from(["fullchain.pem".to_owned(), "privkey.pem".to_owned()]),
            "no temporary files may remain in the version directory"
        );
        assert_eq!(
            entries(&root.path().join("certificates/example.com")),
            BTreeSet::from(["current".to_owned(), "versions".to_owned()]),
            "no temporary symlink may remain after switching current"
        );
    }

    #[tokio::test]
    async fn round_trip_aligns_file_times_with_not_before() {
        let root = tempfile::tempdir().expect("temporary directory must be created");
        let store = FsStore::new(root.path());
        let bundle = bundle("example.com", &[0x87, 0x65, 0x43, 0x21], NOT_BEFORE_UNIX);
        store
            .save_certificate(&bundle)
            .await
            .expect("saving the certificate must succeed");

        let loaded = store
            .load_certificate(bundle.name())
            .await
            .expect("loading must succeed")
            .expect("certificate must exist");
        assert_eq!(loaded.chain_pem(), bundle.chain_pem());
        assert_eq!(
            loaded.private_key_pem().expose_secret(),
            bundle.private_key_pem().expose_secret()
        );
        assert_eq!(loaded.metadata(), bundle.metadata());

        let not_before = SystemTime::from(bundle.metadata().not_before);
        for file in ["fullchain.pem", "privkey.pem"] {
            let modified = fs::metadata(store.certificate_path(bundle.name()).join(file))
                .and_then(|metadata| metadata.modified())
                .expect("modification time must be readable");
            assert_eq!(
                modified, not_before,
                "{file} modification time must match notBefore"
            );
        }

        let id = AccountId::try_new("tenant-a").expect("ID must be valid");
        store
            .save_account(&id, &account())
            .await
            .expect("saving the account must succeed");
        let loaded = store
            .load_account(&id)
            .await
            .expect("loading must succeed")
            .expect("account must exist");
        assert_eq!(loaded.account_url, account().account_url);
        assert_eq!(loaded.contact, account().contact);
        assert_eq!(
            loaded.private_key_pem.expose_secret(),
            account().private_key_pem.expose_secret()
        );
        assert_eq!(loaded.created_at, account().created_at);
    }

    #[tokio::test]
    async fn pending_rollover_keys_are_kept_privately_until_cleared() {
        let root = tempfile::tempdir().expect("temporary directory must be created");
        let store = FsStore::new(root.path());
        let id = AccountId::try_new("default").expect("ID must be valid");
        let rolling_over = StoredAccount {
            pending_private_key_pem: Some(SecretString::from(PENDING_KEY_PEM)),
            ..account()
        };
        store
            .save_account(&id, &rolling_over)
            .await
            .expect("saving the account must succeed");
        let loaded = store
            .load_account(&id)
            .await
            .expect("loading must succeed")
            .expect("account must exist");
        assert_eq!(
            loaded
                .pending_private_key_pem
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some(PENDING_KEY_PEM)
        );
        assert_eq!(
            mode_of(&store.account_path(&id).join("pending-account.key")),
            0o600,
            "the pending account key must be 0o600"
        );

        store
            .save_account(&id, &account())
            .await
            .expect("saving the account must succeed");
        let loaded = store
            .load_account(&id)
            .await
            .expect("loading must succeed")
            .expect("account must exist");
        assert!(loaded.pending_private_key_pem.is_none());
        assert_eq!(
            entries(&store.account_path(&id)),
            BTreeSet::from(["account.json".to_owned(), "account.key".to_owned()]),
            "a cleared pending key must not be left in the current version"
        );
    }

    #[tokio::test]
    async fn renewals_switch_current_and_prune_old_versions() {
        let root = tempfile::tempdir().expect("temporary directory must be created");
        let store = FsStore::new(root.path());
        for (round, serial) in [0x11_u8, 0x22, 0x33].into_iter().enumerate() {
            let offset = i64::try_from(round).expect("round index must be small") * NINETY_DAYS;
            let renewed = bundle("example.com", &[serial], NOT_BEFORE_UNIX + offset);
            store
                .save_certificate(&renewed)
                .await
                .expect("saving the renewed certificate must succeed");
            let loaded = store
                .load_certificate(renewed.name())
                .await
                .expect("loading must succeed")
                .expect("certificate must exist");
            assert_eq!(
                loaded.metadata().serial_hex,
                format!("{serial:02x}"),
                "the latest version must be loaded"
            );
        }
        assert_eq!(
            entries(&root.path().join("certificates/example.com/versions")).len(),
            2,
            "only the current version and one older version for rollback must remain"
        );
    }

    #[tokio::test]
    async fn lists_only_published_certificates() {
        let root = tempfile::tempdir().expect("temporary directory must be created");
        let store = FsStore::new(root.path());
        assert_eq!(
            store
                .list_certificates()
                .await
                .expect("a missing root directory must yield an empty list"),
            Vec::<CertName>::new()
        );

        for name in ["b.example", "a.example"] {
            store
                .save_certificate(&bundle(name, &[0x01], NOT_BEFORE_UNIX))
                .await
                .expect("saving the certificate must succeed");
        }
        fs::create_dir_all(root.path().join("certificates/half-written/versions"))
            .expect("simulated leftover directory without current must be created");
        fs::create_dir_all(root.path().join("certificates/.hidden"))
            .expect("hidden directory must be created");

        let names = store
            .list_certificates()
            .await
            .expect("listing certificates must succeed");
        let expected: Vec<CertName> = ["a.example", "b.example"]
            .into_iter()
            .map(|name| CertName::try_new(name).expect("name must be valid"))
            .collect();
        assert_eq!(names, expected);
        assert!(
            store
                .load_certificate(&CertName::try_new("half-written").expect("name must be valid"))
                .await
                .expect("loading must succeed")
                .is_none(),
            "a directory without current must be treated as missing"
        );
    }

    #[tokio::test]
    async fn renewal_state_is_kept_privately_beside_the_versions() {
        let root = tempfile::tempdir().expect("temporary directory must be created");
        let store = FsStore::new(root.path());
        let name = CertName::try_new("example.com").expect("name must be valid");
        assert_eq!(
            store
                .load_renewal_state(&name)
                .await
                .expect("a missing state must not be an error"),
            None
        );

        // A state can exist before the first certificate, for example after a failed issuance.
        let mut state = renewal_state();
        store
            .save_renewal_state(&name, &state)
            .await
            .expect("saving the renewal state must succeed");
        let path = root.path().join("certificates/example.com/renewal.json");
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(
            store
                .list_certificates()
                .await
                .expect("listing certificates must succeed"),
            Vec::<CertName>::new(),
            "a renewal state alone does not make a certificate"
        );

        store
            .save_certificate(&bundle("example.com", &[0x01], NOT_BEFORE_UNIX))
            .await
            .expect("saving the certificate must succeed");
        state.failures = 0;
        store
            .save_renewal_state(&name, &state)
            .await
            .expect("replacing the renewal state must succeed");
        assert_eq!(
            entries(&root.path().join("certificates/example.com")),
            BTreeSet::from(["current", "renewal.json", "versions"].map(str::to_owned)),
            "no temporary files are left behind"
        );
        assert_eq!(
            store
                .load_renewal_state(&name)
                .await
                .expect("loading must succeed"),
            Some(state)
        );

        fs::write(&path, b"{\"failures\": -1}").expect("the state file must be writable");
        let error = store.load_renewal_state(&name).await;
        assert!(
            matches!(&error, Err(StorageError::Corrupted { path: reported, .. }) if *reported == path),
            "{error:?}"
        );

        fs::write(&path, b"{}").expect("the state file must be writable");
        assert_eq!(
            store
                .load_renewal_state(&name)
                .await
                .expect("missing fields take their defaults"),
            Some(RenewalState::default())
        );
    }
}
