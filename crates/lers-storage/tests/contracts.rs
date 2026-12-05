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
    pub(super) fn mode_of(path: &Path) -> u32 {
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
    pub(super) fn entries(path: &Path) -> BTreeSet<String> {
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
    async fn the_lock_keeps_out_other_holders_until_it_is_dropped() {
        let root = tempfile::tempdir().expect("temporary directory must be created");
        let path = root.path().join("store");
        let store = FsStore::new(&path);
        let lock = store
            .try_lock()
            .await
            .expect("the first holder must get the lock");
        assert_eq!(
            mode_of(&path.join("lock")),
            0o600,
            "only the owner may open the lock file"
        );

        let other = FsStore::new(&path);
        match other.try_lock().await {
            Err(error @ StorageError::Locked { .. }) => assert_eq!(
                error.to_string(),
                format!(
                    "storage directory `{}` is in use by another process",
                    path.display()
                )
            ),
            result => panic!("a second holder must be refused: {result:?}"),
        }
        drop(lock);
        let _lock = other
            .try_lock()
            .await
            .expect("the lock must be free once it is dropped");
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

/// Certificate properties and optional alternate chains of Merkle Tree Certificates.
#[cfg(feature = "mtc")]
mod merkle_tree_certificates {
    use lers_proto::{CertificatePropertyList, PemCredentialList};
    use lers_storage::{
        AlternateDownload, CertStore, CertificateBundle, MemoryStore, RenewalState,
        RenewalStateStore, StorageError,
    };
    use time::OffsetDateTime;
    use url::Url;

    use super::{NOT_BEFORE_UNIX, bundle, issue};

    /// Trust anchor ID 32473.100, the ID of a Merkle Tree CA, in binary.
    const CA_ID: &[u8] = &[0x81, 0xfd, 0x59, 0x64];
    /// Trust anchor ID 32473.100.1.8.42 of landmark 42 of log 8, in binary.
    const LANDMARK_ID: &[u8] = &[0x81, 0xfd, 0x59, 0x64, 0x01, 0x08, 0x2a];

    /// Returns a certificate property list with only a `trust_anchor_id` property.
    #[expect(
        clippy::expect_used,
        reason = "test helper: all arguments are fixed, valid constants"
    )]
    fn properties(trust_anchor_id: &[u8]) -> CertificatePropertyList {
        let length = u16::try_from(trust_anchor_id.len()).expect("the ID is short");
        let mut list = (length + 4).to_be_bytes().to_vec();
        list.extend([0, 0]);
        list.extend(length.to_be_bytes());
        list.extend_from_slice(trust_anchor_id);
        CertificatePropertyList::from_bytes(&list).expect("the list is well formed")
    }

    #[expect(
        clippy::expect_used,
        reason = "test helper: all arguments are fixed, valid constants"
    )]
    fn url(path: &str) -> Url {
        Url::parse("https://acme.example/cert/7/")
            .and_then(|base| base.join(path))
            .expect("URL must be valid")
    }

    /// Returns the standalone certificate of a Merkle Tree CA with two optional alternate chains,
    /// the landmark-relative certificate downloaded and another chain not downloaded yet.
    #[expect(
        clippy::expect_used,
        reason = "test helper: all arguments are fixed, valid constants"
    )]
    fn standalone() -> (CertificateBundle, String) {
        let (landmark_relative, _) = issue(&["example.com"], &[0x02], NOT_BEFORE_UNIX);
        let mut bundle = bundle("example.com", &[0x01], NOT_BEFORE_UNIX)
            .with_properties(Some(properties(CA_ID)))
            .with_optional_alternates([url("other"), url("landmark"), url("other")]);
        bundle
            .set_alternate_chain(
                &url("landmark"),
                &landmark_relative,
                Some(properties(LANDMARK_ID)),
            )
            .expect("the chain must be stored");
        (bundle, landmark_relative)
    }

    #[tokio::test]
    async fn bundles_keep_properties_and_optional_alternates() {
        let (mut bundle, landmark_relative) = standalone();
        assert_eq!(bundle.properties(), Some(&properties(CA_ID)));
        let alternates = bundle.optional_alternates();
        assert_eq!(
            alternates
                .iter()
                .map(|alternate| alternate.url().as_str())
                .collect::<Vec<_>>(),
            [
                "https://acme.example/cert/7/other",
                "https://acme.example/cert/7/landmark"
            ],
            "a URL linked twice counts once"
        );
        assert!(alternates[0].path().is_none(), "{alternates:?}");
        let path = alternates[1].path().expect("the chain is downloaded");
        assert_eq!(path.chain_pem(), landmark_relative);
        assert_eq!(path.properties(), &properties(LANDMARK_ID));

        let list = bundle
            .credential_list()
            .expect("the chain is valid")
            .expect("the bundle has properties");
        let paths = list.paths();
        assert_eq!(
            paths.len(),
            2,
            "the chain, then the downloaded alternate chain"
        );
        assert_eq!(paths[0].chain_pem(), bundle.chain_pem());
        assert_eq!(paths[0].properties(), &properties(CA_ID));
        assert_eq!(&paths[1], path);

        let unknown = bundle.set_alternate_chain(&url("unknown"), &landmark_relative, None);
        assert!(
            matches!(&unknown, Err(StorageError::InvalidCertificate { reason }) if reason.contains("unknown")),
            "{unknown:?}"
        );
        let garbage = bundle.set_alternate_chain(&url("other"), "not a certificate", None);
        assert!(
            matches!(garbage, Err(StorageError::InvalidCertificate { .. })),
            "{garbage:?}"
        );
        assert!(bundle.optional_alternates()[0].path().is_none());

        let store = MemoryStore::new();
        store
            .save_certificate(&bundle)
            .await
            .expect("saving the certificate must succeed");
        let loaded = store
            .load_certificate(bundle.name())
            .await
            .expect("loading must succeed")
            .expect("certificate must exist");
        assert_eq!(loaded.properties(), bundle.properties());
        assert_eq!(loaded.optional_alternates(), bundle.optional_alternates());

        let plain = super::bundle("example.org", &[0x03], NOT_BEFORE_UNIX)
            .with_properties(Some(CertificatePropertyList::default()));
        assert_eq!(plain.properties(), None, "an empty list counts as none");
        assert_eq!(plain.credential_list().expect("the chain is valid"), None);
    }

    #[tokio::test]
    async fn renewal_states_keep_alternate_downloads() {
        let store = MemoryStore::new();
        let name = bundle("example.com", &[0x01], NOT_BEFORE_UNIX)
            .name()
            .clone();
        let next_attempt = OffsetDateTime::from_unix_timestamp(NOT_BEFORE_UNIX + 3600)
            .expect("timestamp must be valid");
        let mut state = RenewalState::default();
        state.alternate_downloads = vec![AlternateDownload::new(url("landmark"), next_attempt, 2)];
        store
            .save_renewal_state(&name, &state)
            .await
            .expect("saving the renewal state must succeed");
        assert_eq!(
            store
                .load_renewal_state(&name)
                .await
                .expect("loading must succeed"),
            Some(state.clone())
        );
        let json = serde_json::to_value(&state).expect("the state serializes");
        assert_eq!(
            json["alternate_downloads"],
            serde_json::json!([{
                "url": "https://acme.example/cert/7/landmark",
                "next_attempt": "2026-01-01T01:00:00Z",
                "failures": 2,
            }])
        );
        let json = serde_json::to_value(RenewalState::default()).expect("the state serializes");
        assert!(json.get("alternate_downloads").is_none(), "{json}");
    }

    #[cfg(unix)]
    mod fs_store {
        use std::collections::BTreeSet;
        use std::fs;
        use std::path::Path;

        use lers_storage::{CertStore, FsStore, StorageError};
        use serde_json::{Value, json};

        use super::super::fs_store::{entries, mode_of};
        use super::{CA_ID, LANDMARK_ID, PemCredentialList, properties, standalone};

        #[expect(
            clippy::expect_used,
            reason = "test helper: the file comes from a store this test just wrote"
        )]
        fn read_json(path: &Path) -> Value {
            serde_json::from_slice(&fs::read(path).expect("the file must be readable"))
                .expect("the file must be JSON")
        }

        #[tokio::test]
        async fn a_credential_list_is_saved_beside_the_chain() {
            let root = tempfile::tempdir().expect("temporary directory must be created");
            let store = FsStore::new(root.path());
            let (bundle, landmark_relative) = standalone();
            store
                .save_certificate(&bundle)
                .await
                .expect("saving the certificate must succeed");

            let name = bundle.name();
            let version = store.certificate_path(name);
            assert_eq!(
                entries(&version),
                BTreeSet::from(
                    [
                        "alternates.json",
                        "credentials.pem",
                        "fullchain.pem",
                        "privkey.pem"
                    ]
                    .map(str::to_owned)
                )
            );
            let credentials = store.credentials_path(name);
            assert_eq!(credentials, version.join("credentials.pem"));
            assert_eq!(mode_of(&credentials), 0o644);
            assert_eq!(mode_of(&version.join("alternates.json")), 0o644);
            assert_eq!(
                fs::read_to_string(store.chain_path(name)).expect("the chain must be readable"),
                bundle.chain_pem(),
                "fullchain.pem keeps the chain without properties"
            );
            let list = PemCredentialList::from_pem(
                &fs::read_to_string(&credentials).expect("the list must be readable"),
            )
            .expect("the list must parse");
            let paths = list.paths();
            assert_eq!(paths.len(), 2);
            assert_eq!(paths[0].chain_pem(), bundle.chain_pem());
            assert_eq!(paths[0].properties(), &properties(CA_ID));
            assert_eq!(paths[1].chain_pem(), landmark_relative);
            assert_eq!(paths[1].properties(), &properties(LANDMARK_ID));
            assert_eq!(
                read_json(&version.join("alternates.json")),
                json!({
                    "optional_alternates": [
                        { "url": "https://acme.example/cert/7/other", "downloaded": false },
                        { "url": "https://acme.example/cert/7/landmark", "downloaded": true },
                    ]
                })
            );

            let loaded = store
                .load_certificate(name)
                .await
                .expect("loading must succeed")
                .expect("certificate must exist");
            assert_eq!(loaded.properties(), bundle.properties());
            assert_eq!(loaded.optional_alternates(), bundle.optional_alternates());

            // A certificate without properties or optional alternate chains needs neither file.
            store
                .save_certificate(&super::super::bundle(
                    "example.com",
                    &[0x05],
                    super::NOT_BEFORE_UNIX,
                ))
                .await
                .expect("saving the certificate must succeed");
            assert_eq!(
                entries(&store.certificate_path(name)),
                BTreeSet::from(["fullchain.pem", "privkey.pem"].map(str::to_owned))
            );
            let loaded = store
                .load_certificate(name)
                .await
                .expect("loading must succeed")
                .expect("certificate must exist");
            assert_eq!(loaded.properties(), None);
            assert!(loaded.optional_alternates().is_empty(), "{loaded:?}");
        }

        #[tokio::test]
        async fn inconsistent_files_are_corrupted() {
            let root = tempfile::tempdir().expect("temporary directory must be created");
            let store = FsStore::new(root.path());
            let (bundle, landmark_relative) = standalone();
            store
                .save_certificate(&bundle)
                .await
                .expect("saving the certificate must succeed");
            let version = store.certificate_path(bundle.name());
            let credentials = version.join("credentials.pem");
            let alternates = version.join("alternates.json");
            let original = fs::read(&credentials).expect("the list must be readable");
            let mark = |other: bool, landmark: bool| {
                json!({
                    "optional_alternates": [
                        { "url": "https://acme.example/cert/7/other", "downloaded": other },
                        { "url": "https://acme.example/cert/7/landmark", "downloaded": landmark },
                    ]
                })
                .to_string()
            };

            let cases: [(&Path, Vec<u8>, &Path, &str); 4] = [
                (&alternates, mark(false, false).into_bytes(), &credentials, "more paths"),
                (&alternates, mark(true, true).into_bytes(), &credentials, "lacks"),
                (&alternates, b"[".to_vec(), &alternates, "EOF"),
                (
                    &credentials,
                    format!("-----BEGIN CERTIFICATE PROPERTIES-----\nAAA=\n-----END CERTIFICATE PROPERTIES-----\n{landmark_relative}")
                        .into_bytes(),
                    &credentials,
                    "fullchain.pem",
                ),
            ];
            for (tampered, contents, reported, reason) in cases {
                let saved = fs::read(tampered).expect("the file must be readable");
                fs::write(tampered, contents).expect("the file must be writable");
                let error = store.load_certificate(bundle.name()).await;
                assert!(
                    matches!(
                        &error,
                        Err(StorageError::Corrupted { path, reason: message })
                            if path.file_name() == reported.file_name()
                                && message.contains(reason)
                    ),
                    "{reason}: {error:?}"
                );
                fs::write(tampered, saved).expect("the file must be writable");
            }

            fs::remove_file(&credentials).expect("the list must be removable");
            let error = store.load_certificate(bundle.name()).await;
            assert!(
                matches!(
                    &error,
                    Err(StorageError::Corrupted { path, .. })
                        if path.file_name() == alternates.file_name()
                ),
                "{error:?}"
            );
            fs::write(&credentials, original).expect("the list must be writable");
            store
                .load_certificate(bundle.name())
                .await
                .expect("the restored files are consistent");
        }
    }
}
