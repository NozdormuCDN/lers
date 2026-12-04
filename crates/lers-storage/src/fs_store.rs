use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::task;
use url::Url;

use crate::account_id::AccountId;
use crate::account_store::AccountStore;
use crate::cert_name::CertName;
use crate::cert_store::CertStore;
use crate::certificate_bundle::CertificateBundle;
use crate::renewal_state::RenewalState;
use crate::renewal_state_store::RenewalStateStore;
use crate::storage_error::StorageError;
use crate::stored_account::StoredAccount;
use crate::versioned_dir::{self, StagedFile, VersionedDir, Visibility};

const ACCOUNTS: &str = "accounts";
const CERTIFICATES: &str = "certificates";
const ACCOUNT_FILE: &str = "account.json";
const ACCOUNT_KEY_FILE: &str = "account.key";
const PENDING_ACCOUNT_KEY_FILE: &str = "pending-account.key";
const CHAIN_FILE: &str = "fullchain.pem";
const PRIVATE_KEY_FILE: &str = "privkey.pem";
const RENEWAL_STATE_FILE: &str = "renewal.json";

/// File system store.
///
/// ```text
/// <root>/
/// ├── accounts/<account>/current -> versions/<version>/    dir 0o700
/// │                                 ├── account.json           0o600
/// │                                 ├── account.key            0o600
/// │                                 └── pending-account.key    0o600, during a key rollover
/// └── certificates/<cert>/                                 dir 0o755
///     ├── current -> versions/<version>/
///     │              ├── fullchain.pem                         0o644
///     │              └── privkey.pem                           0o600
///     └── renewal.json                                         0o600
/// ```
///
/// Every save of an account or certificate writes a new versioned directory. Each file is first
/// written to a temporary file in the same directory (with its permissions set at `open(2)`
/// time), then gets its timestamps aligned, is flushed with `sync_all`, and is moved into place
/// with an atomic `rename`. Finally the `current` symlink is switched atomically. The
/// modification time of certificate files is aligned with the certificate's notBefore.
///
/// The [`RenewalState`] of a certificate is replaced in place with the same temporary file and
/// `rename` steps. It is private because failure messages can quote output of DNS hooks. Blocking
/// I/O runs in `spawn_blocking`.
#[derive(Clone, Debug)]
pub struct FsStore {
    root: PathBuf,
}

impl FsStore {
    /// Creates a store rooted at `root`; the directory is created on the first save.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Returns the root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the current version directory of a certificate (`certificates/<name>/current`).
    ///
    /// Programs such as nginx can be configured to use it directly.
    #[must_use]
    pub fn certificate_path(&self, name: &CertName) -> PathBuf {
        self.certificate_dir(name).current_link()
    }

    /// Returns the certificate chain file of the current version
    /// (`certificates/<name>/current/fullchain.pem`): the leaf first, then the intermediates.
    #[must_use]
    pub fn chain_path(&self, name: &CertName) -> PathBuf {
        self.certificate_path(name).join(CHAIN_FILE)
    }

    /// Returns the private key file of the current version
    /// (`certificates/<name>/current/privkey.pem`), in PKCS#8 PEM.
    #[must_use]
    pub fn private_key_path(&self, name: &CertName) -> PathBuf {
        self.certificate_path(name).join(PRIVATE_KEY_FILE)
    }

    /// Returns the current version directory of an account (`accounts/<id>/current`).
    #[must_use]
    pub fn account_path(&self, id: &AccountId) -> PathBuf {
        self.account_dir(id).current_link()
    }

    fn certificate_base(&self, name: &CertName) -> PathBuf {
        self.root.join(CERTIFICATES).join(name.as_str())
    }

    fn certificate_dir(&self, name: &CertName) -> VersionedDir {
        VersionedDir::new(self.certificate_base(name), Visibility::Shared)
    }

    fn account_dir(&self, id: &AccountId) -> VersionedDir {
        VersionedDir::new(
            self.root.join(ACCOUNTS).join(id.as_str()),
            Visibility::Private,
        )
    }
}

/// Contents of `account.json`; the private key is stored separately in `account.key`, and the
/// new key of an unfinished key rollover in `pending-account.key`.
#[derive(Serialize, Deserialize)]
struct AccountRecord {
    directory: Url,
    account_url: Url,
    contact: Vec<Url>,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
}

impl AccountStore for FsStore {
    async fn load_account(&self, id: &AccountId) -> Result<Option<StoredAccount>, StorageError> {
        let directory = self.account_dir(id);
        blocking(move || {
            let Some(version) = directory.current()? else {
                return Ok(None);
            };
            let record_path = version.join(ACCOUNT_FILE);
            let record: AccountRecord = serde_json::from_slice(&versioned_dir::read_bytes(
                &record_path,
            )?)
            .map_err(|error| StorageError::Corrupted {
                path: record_path.clone(),
                reason: error.to_string(),
            })?;
            let private_key_pem = versioned_dir::read_secret(&version.join(ACCOUNT_KEY_FILE))?;
            let pending_private_key_pem =
                match versioned_dir::read_secret(&version.join(PENDING_ACCOUNT_KEY_FILE)) {
                    Ok(key) => Some(key),
                    Err(StorageError::Io { source, .. })
                        if source.kind() == ErrorKind::NotFound =>
                    {
                        None
                    }
                    Err(error) => return Err(error),
                };
            Ok(Some(StoredAccount {
                directory: record.directory,
                account_url: record.account_url,
                contact: record.contact,
                private_key_pem,
                pending_private_key_pem,
                created_at: record.created_at,
            }))
        })
        .await
    }

    async fn save_account(
        &self,
        id: &AccountId,
        account: &StoredAccount,
    ) -> Result<(), StorageError> {
        let record = serde_json::to_vec_pretty(&AccountRecord {
            directory: account.directory.clone(),
            account_url: account.account_url.clone(),
            contact: account.contact.clone(),
            created_at: account.created_at,
        })
        .map_err(StorageError::Encode)?;
        let private_key_pem = account.private_key_pem.clone();
        let pending_private_key_pem = account.pending_private_key_pem.clone();
        let modified = SystemTime::from(account.created_at);
        let root = self.root.clone();
        let directory = self.account_dir(id);
        blocking(move || {
            versioned_dir::create_dir_all(&root, Visibility::Shared)?;
            let mut files = vec![
                StagedFile {
                    name: ACCOUNT_FILE,
                    contents: &record,
                    visibility: Visibility::Private,
                },
                StagedFile {
                    name: ACCOUNT_KEY_FILE,
                    contents: private_key_pem.expose_secret().as_bytes(),
                    visibility: Visibility::Private,
                },
            ];
            if let Some(pending) = &pending_private_key_pem {
                files.push(StagedFile {
                    name: PENDING_ACCOUNT_KEY_FILE,
                    contents: pending.expose_secret().as_bytes(),
                    visibility: Visibility::Private,
                });
            }
            directory.publish(&files, modified)
        })
        .await
    }
}

impl CertStore for FsStore {
    async fn load_certificate(
        &self,
        name: &CertName,
    ) -> Result<Option<CertificateBundle>, StorageError> {
        let directory = self.certificate_dir(name);
        let name = name.clone();
        blocking(move || {
            let Some(version) = directory.current()? else {
                return Ok(None);
            };
            let chain_pem = versioned_dir::read_string(&version.join(CHAIN_FILE))?;
            let private_key_pem = versioned_dir::read_secret(&version.join(PRIVATE_KEY_FILE))?;
            CertificateBundle::try_new(name, chain_pem, private_key_pem).map(Some)
        })
        .await
    }

    async fn save_certificate(&self, bundle: &CertificateBundle) -> Result<(), StorageError> {
        let chain_pem = bundle.chain_pem().to_owned();
        let private_key_pem = bundle.private_key_pem().clone();
        let modified = SystemTime::from(bundle.metadata().not_before);
        let root = self.root.clone();
        let directory = self.certificate_dir(bundle.name());
        blocking(move || {
            versioned_dir::create_dir_all(&root, Visibility::Shared)?;
            directory.publish(
                &[
                    StagedFile {
                        name: PRIVATE_KEY_FILE,
                        contents: private_key_pem.expose_secret().as_bytes(),
                        visibility: Visibility::Private,
                    },
                    StagedFile {
                        name: CHAIN_FILE,
                        contents: chain_pem.as_bytes(),
                        visibility: Visibility::Shared,
                    },
                ],
                modified,
            )
        })
        .await
    }

    async fn list_certificates(&self) -> Result<Vec<CertName>, StorageError> {
        let root = self.root.join(CERTIFICATES);
        blocking(move || {
            let entries = match fs::read_dir(&root) {
                Ok(entries) => entries,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
                Err(error) => return Err(versioned_dir::io_error(&root, error)),
            };
            let mut names = Vec::new();
            for entry in entries {
                let entry = entry.map_err(|error| versioned_dir::io_error(&root, error))?;
                if let Some(name) = entry.file_name().to_str()
                    && let Ok(name) = CertName::try_new(name)
                    && VersionedDir::new(entry.path(), Visibility::Shared)
                        .current()?
                        .is_some()
                {
                    names.push(name);
                }
            }
            names.sort();
            Ok(names)
        })
        .await
    }
}

impl RenewalStateStore for FsStore {
    async fn load_renewal_state(
        &self,
        name: &CertName,
    ) -> Result<Option<RenewalState>, StorageError> {
        let path = self.certificate_base(name).join(RENEWAL_STATE_FILE);
        blocking(move || {
            let bytes = match versioned_dir::read_bytes(&path) {
                Ok(bytes) => bytes,
                Err(StorageError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
                    return Ok(None);
                }
                Err(error) => return Err(error),
            };
            serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|error| StorageError::Corrupted {
                    path,
                    reason: error.to_string(),
                })
        })
        .await
    }

    async fn save_renewal_state(
        &self,
        name: &CertName,
        state: &RenewalState,
    ) -> Result<(), StorageError> {
        let contents = serde_json::to_vec_pretty(state).map_err(StorageError::Encode)?;
        let directory = self.certificate_base(name);
        blocking(move || {
            versioned_dir::create_dir_all(&directory, Visibility::Shared)?;
            versioned_dir::replace_file(
                &directory,
                &StagedFile {
                    name: RENEWAL_STATE_FILE,
                    contents: &contents,
                    visibility: Visibility::Private,
                },
                SystemTime::now(),
            )
        })
        .await
    }
}

async fn blocking<T, F>(operation: F) -> Result<T, StorageError>
where
    F: FnOnce() -> Result<T, StorageError> + Send + 'static,
    T: Send + 'static,
{
    task::spawn_blocking(operation)
        .await
        .map_err(|_| StorageError::TaskFailed)?
}
