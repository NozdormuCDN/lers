use std::fs::{self, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[cfg(feature = "mtc")]
use lers_proto::PemCredentialList;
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
use crate::storage_lock::StorageLock;
use crate::stored_account::StoredAccount;
#[cfg(feature = "mtc")]
use crate::stored_alternate::StoredAlternate;
use crate::versioned_dir::{self, StagedFile, VersionedDir, Visibility};

const ACCOUNTS: &str = "accounts";
const CERTIFICATES: &str = "certificates";
const ACCOUNT_FILE: &str = "account.json";
const ACCOUNT_KEY_FILE: &str = "account.key";
const PENDING_ACCOUNT_KEY_FILE: &str = "pending-account.key";
const CHAIN_FILE: &str = "fullchain.pem";
const PRIVATE_KEY_FILE: &str = "privkey.pem";
const RENEWAL_STATE_FILE: &str = "renewal.json";
const LOCK_FILE: &str = "lock";
#[cfg(feature = "mtc")]
const CREDENTIALS_FILE: &str = "credentials.pem";
#[cfg(feature = "mtc")]
const ALTERNATES_FILE: &str = "alternates.json";

/// File system store.
///
/// ```text
/// <root>/
/// ├── accounts/<account>/current -> versions/<version>/    dir 0o700
/// │                                 ├── account.json           0o600
/// │                                 ├── account.key            0o600
/// │                                 └── pending-account.key    0o600, during a key rollover
/// ├── certificates/<cert>/                                 dir 0o755
/// │   ├── current -> versions/<version>/
/// │   │              ├── fullchain.pem                         0o644
/// │   │              ├── privkey.pem                           0o600
/// │   │              ├── credentials.pem                       0o644, with the `mtc` feature
/// │   │              └── alternates.json                       0o644, with the `mtc` feature
/// │   └── renewal.json                                         0o600
/// └── lock                                                     0o600, see `try_lock`
/// ```
///
/// With the `mtc` feature, a certificate that came with certificate properties or optional
/// alternate chains, as Merkle Tree Certificates do, also has `credentials.pem`, a PEM credential
/// list (draft-ietf-tls-trust-anchor-ids-08 §7.5) of the chain with its properties followed by
/// each downloaded optional alternate chain with its own, and, if the CA linked optional
/// alternate chains, `alternates.json`, which lists their URLs and which of them are downloaded.
/// Builds without the feature ignore both files.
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
///
/// Processes that change the same directory take its lock first; see
/// [`try_lock`](Self::try_lock).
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

    /// Returns the PEM credential list of the current version
    /// (`certificates/<name>/current/credentials.pem`): every certification path of the
    /// certificate with its certificate properties, the chain first. The file exists only if the
    /// certificate came with certificate properties or optional alternate chains; see
    /// [`CertificateBundle::credential_list`].
    #[cfg(feature = "mtc")]
    #[must_use]
    pub fn credentials_path(&self, name: &CertName) -> PathBuf {
        self.certificate_path(name).join(CREDENTIALS_FILE)
    }

    /// Returns the current version directory of an account (`accounts/<id>/current`).
    #[must_use]
    pub fn account_path(&self, id: &AccountId) -> PathBuf {
        self.account_dir(id).current_link()
    }

    /// Takes the exclusive lock on the storage directory without waiting, creating the directory
    /// and its lock file (`lock`) if needed.
    ///
    /// Processes that change the same directory, such as the `lers` commands and the daemon,
    /// take the lock first, so that they never change it at the same time. Reading needs no
    /// lock, because every change becomes visible atomically. The lock lasts until the returned
    /// [`StorageLock`] is dropped or the process ends, even if it crashes.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Locked`] if another holder has the lock, and
    /// [`StorageError::Io`] if the lock file cannot be created or locked.
    pub async fn try_lock(&self) -> Result<StorageLock, StorageError> {
        let root = self.root.clone();
        blocking(move || {
            versioned_dir::create_dir_all(&root, Visibility::Shared)?;
            let path = root.join(LOCK_FILE);
            let file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(Visibility::Private.file_mode())
                .open(&path)
                .map_err(|error| versioned_dir::io_error(&path, error))?;
            match file.try_lock() {
                Ok(()) => Ok(StorageLock::new(file)),
                Err(TryLockError::WouldBlock) => Err(StorageError::Locked { path: root }),
                Err(TryLockError::Error(error)) => Err(versioned_dir::io_error(&path, error)),
            }
        })
        .await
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

/// Contents of `alternates.json`: the optional alternate chains of a certificate, in the order
/// the CA linked them. The downloaded ones follow the chain in `credentials.pem`, in this order.
#[cfg(feature = "mtc")]
#[derive(Serialize, Deserialize)]
struct AlternatesRecord {
    optional_alternates: Vec<AlternateRecord>,
}

#[cfg(feature = "mtc")]
#[derive(Serialize, Deserialize)]
struct AlternateRecord {
    url: Url,
    downloaded: bool,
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
            let pending_private_key_pem = optional(versioned_dir::read_secret(
                &version.join(PENDING_ACCOUNT_KEY_FILE),
            ))?;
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
            let bundle = CertificateBundle::try_new(name, chain_pem, private_key_pem)?;
            #[cfg(feature = "mtc")]
            let bundle = load_alternates(&version, bundle)?;
            Ok(Some(bundle))
        })
        .await
    }

    async fn save_certificate(&self, bundle: &CertificateBundle) -> Result<(), StorageError> {
        let chain_pem = bundle.chain_pem().to_owned();
        let private_key_pem = bundle.private_key_pem().clone();
        #[cfg(feature = "mtc")]
        let alternate_files = AlternateFiles::new(bundle)?;
        let modified = SystemTime::from(bundle.metadata().not_before);
        let root = self.root.clone();
        let directory = self.certificate_dir(bundle.name());
        blocking(move || {
            versioned_dir::create_dir_all(&root, Visibility::Shared)?;
            let files = [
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
            ];
            #[cfg(feature = "mtc")]
            let files: Vec<StagedFile<'_>> =
                files.into_iter().chain(alternate_files.staged()).collect();
            directory.publish(&files, modified)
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
            let Some(bytes) = optional(versioned_dir::read_bytes(&path))? else {
                return Ok(None);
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

/// Contents of `credentials.pem` and `alternates.json` for a certificate, `None` for a file that
/// the certificate does not need.
#[cfg(feature = "mtc")]
struct AlternateFiles {
    credentials: Option<Vec<u8>>,
    alternates: Option<Vec<u8>>,
}

#[cfg(feature = "mtc")]
impl AlternateFiles {
    fn new(bundle: &CertificateBundle) -> Result<Self, StorageError> {
        let credentials = bundle
            .credential_list()?
            .map(|list| list.to_pem().into_bytes());
        let alternates = bundle.optional_alternates();
        if alternates.is_empty() {
            return Ok(Self {
                credentials,
                alternates: None,
            });
        }
        let record = AlternatesRecord {
            optional_alternates: alternates
                .iter()
                .map(|alternate| AlternateRecord {
                    url: alternate.url().clone(),
                    downloaded: alternate.path().is_some(),
                })
                .collect(),
        };
        Ok(Self {
            credentials,
            alternates: Some(serde_json::to_vec_pretty(&record).map_err(StorageError::Encode)?),
        })
    }

    /// Returns the files to write.
    fn staged(&self) -> impl Iterator<Item = StagedFile<'_>> {
        [
            (CREDENTIALS_FILE, &self.credentials),
            (ALTERNATES_FILE, &self.alternates),
        ]
        .into_iter()
        .filter_map(|(name, contents)| {
            Some(StagedFile {
                name,
                contents: contents.as_deref()?,
                visibility: Visibility::Shared,
            })
        })
    }
}

/// Reads `credentials.pem` and `alternates.json` of a certificate version into `bundle`, checking
/// that they agree with each other and with `fullchain.pem`.
#[cfg(feature = "mtc")]
fn load_alternates(
    version: &Path,
    bundle: CertificateBundle,
) -> Result<CertificateBundle, StorageError> {
    let credentials_path = version.join(CREDENTIALS_FILE);
    let alternates_path = version.join(ALTERNATES_FILE);
    let corrupted = |path: &Path, reason: &str| StorageError::Corrupted {
        path: path.to_owned(),
        reason: reason.to_owned(),
    };
    let alternates = match optional(versioned_dir::read_bytes(&alternates_path))? {
        Some(bytes) => {
            serde_json::from_slice::<AlternatesRecord>(&bytes)
                .map_err(|error| corrupted(&alternates_path, &error.to_string()))?
                .optional_alternates
        }
        None => Vec::new(),
    };
    let Some(credentials) = optional(versioned_dir::read_string(&credentials_path))? else {
        if alternates.is_empty() {
            return Ok(bundle);
        }
        return Err(corrupted(
            &alternates_path,
            "the certificate has optional alternate chains, but no credentials.pem",
        ));
    };
    let list = PemCredentialList::from_pem(&credentials)
        .map_err(|error| corrupted(&credentials_path, &error.to_string()))?;
    let mut paths = list.paths().iter();
    let Some(main) = paths.next() else {
        return Err(corrupted(&credentials_path, "the file holds no path"));
    };
    if main.certificates() != bundle.certificates()? {
        return Err(corrupted(
            &credentials_path,
            "the first path is not the chain in fullchain.pem",
        ));
    }
    let mut restored = Vec::with_capacity(alternates.len());
    for alternate in alternates {
        let path = if alternate.downloaded {
            let path = paths.next().ok_or_else(|| {
                corrupted(
                    &credentials_path,
                    "the file lacks a downloaded optional alternate chain",
                )
            })?;
            Some(path.clone())
        } else {
            None
        };
        restored.push(StoredAlternate::new(alternate.url, path));
    }
    if paths.next().is_some() {
        return Err(corrupted(
            &credentials_path,
            "the file holds more paths than there are downloaded optional alternate chains",
        ));
    }
    Ok(bundle.restore_mtc(Some(main.properties().clone()), restored))
}

/// Turns a missing file into `None`.
fn optional<T>(read: Result<T, StorageError>) -> Result<Option<T>, StorageError> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(StorageError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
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
