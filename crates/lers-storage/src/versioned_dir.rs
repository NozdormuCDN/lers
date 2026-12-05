use std::fs::{self, DirBuilder, File, FileTimes, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use secrecy::SecretString;
use secrecy::zeroize::Zeroize;

use crate::storage_error::StorageError;

const CURRENT: &str = "current";
const VERSIONS: &str = "versions";
/// Number of versions to keep (the current one plus one older version to roll back to).
const KEEP_VERSIONS: usize = 2;
const MAX_NAME_ATTEMPTS: u32 = 16;

static NEXT_SUFFIX: AtomicU64 = AtomicU64::new(0);

/// Visibility of files and directories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Visibility {
    /// Readable and writable only by the owner: files `0o600`, directories `0o700`.
    Private,
    /// Readable by other users: files `0o644`, directories `0o755`.
    Shared,
}

impl Visibility {
    pub(crate) fn file_mode(self) -> u32 {
        match self {
            Self::Private => 0o600,
            Self::Shared => 0o644,
        }
    }

    fn dir_mode(self) -> u32 {
        match self {
            Self::Private => 0o700,
            Self::Shared => 0o755,
        }
    }
}

/// A single file waiting to be published.
pub(crate) struct StagedFile<'contents> {
    pub(crate) name: &'static str,
    pub(crate) contents: &'contents [u8],
    pub(crate) visibility: Visibility,
}

/// A versioned directory whose `current` symlink is switched atomically on every publish.
///
/// Each publish writes a brand-new `versions/<version>/`. Readers resolve `current` once and
/// then read every file from that same version directory, so they never see a mix such as "new
/// private key + old certificate". A crash in the middle of a publish leaves at most one
/// unreferenced version directory behind.
#[derive(Clone, Debug)]
pub(crate) struct VersionedDir {
    base: PathBuf,
    visibility: Visibility,
}

impl VersionedDir {
    pub(crate) fn new(base: PathBuf, visibility: Visibility) -> Self {
        Self { base, visibility }
    }

    /// Returns the path of the `current` symlink.
    pub(crate) fn current_link(&self) -> PathBuf {
        self.base.join(CURRENT)
    }

    /// Resolves `current` to the current version directory, or `None` if never published.
    pub(crate) fn current(&self) -> Result<Option<PathBuf>, StorageError> {
        let link = self.current_link();
        match fs::read_link(&link) {
            Ok(target) => Ok(Some(self.base.join(target))),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(io_error(&link, error)),
        }
    }

    /// Publishes a set of files with their access and modification times set to `modified`.
    pub(crate) fn publish(
        &self,
        files: &[StagedFile<'_>],
        modified: SystemTime,
    ) -> Result<(), StorageError> {
        let versions = self.base.join(VERSIONS);
        create_dir_all(&versions, self.visibility)?;
        let (version, directory) = create_unique_dir(&versions, self.visibility)?;
        let staged = RemoveOnDrop::directory(directory.clone());
        for file in files {
            write_file(&directory, file, modified)?;
        }
        sync_dir(&directory)?;
        self.switch_current(&version)?;
        staged.disarm();
        sync_dir(&self.base)?;
        self.prune(&version);
        Ok(())
    }

    fn switch_current(&self, version: &str) -> Result<(), StorageError> {
        let temp = self.base.join(unique_name(".current"));
        unix::fs::symlink(Path::new(VERSIONS).join(version), &temp)
            .map_err(|error| io_error(&temp, error))?;
        let staged = RemoveOnDrop::file(temp.clone());
        let link = self.current_link();
        // rename(2) atomically replaces the symlink itself.
        fs::rename(&temp, &link).map_err(|error| io_error(&link, error))?;
        staged.disarm();
        Ok(())
    }

    /// Keeps only the latest few versions; failures do not affect the completed publish.
    fn prune(&self, current: &str) {
        let versions = self.base.join(VERSIONS);
        let Ok(entries) = fs::read_dir(&versions) else {
            return;
        };
        let mut names: Vec<String> = entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| !name.starts_with('.'))
            .collect();
        names.sort_unstable();
        let excess = names.len().saturating_sub(KEEP_VERSIONS);
        for name in names.into_iter().take(excess) {
            if name != current {
                let _ = fs::remove_dir_all(versions.join(name));
            }
        }
    }
}

/// Creates a directory recursively, giving each new level the permissions of `visibility`.
pub(crate) fn create_dir_all(path: &Path, visibility: Visibility) -> Result<(), StorageError> {
    DirBuilder::new()
        .recursive(true)
        .mode(visibility.dir_mode())
        .create(path)
        .map_err(|error| io_error(path, error))
}

/// Reads a text file.
pub(crate) fn read_string(path: &Path) -> Result<String, StorageError> {
    let bytes = read_bytes(path)?;
    String::from_utf8(bytes).map_err(|_| StorageError::Corrupted {
        path: path.to_owned(),
        reason: "not valid UTF-8".to_owned(),
    })
}

/// Reads a secret file.
///
/// The buffer is allocated once at the file size, so growing it never leaves copies on the
/// heap, and it is wiped on the failure path as well.
pub(crate) fn read_secret(path: &Path) -> Result<SecretString, StorageError> {
    let bytes = read_bytes(path)?;
    String::from_utf8(bytes)
        .map(SecretString::from)
        .map_err(|error| {
            error.into_bytes().zeroize();
            StorageError::Corrupted {
                path: path.to_owned(),
                reason: "not valid UTF-8".to_owned(),
            }
        })
}

/// Reads a whole file into a buffer preallocated to the file size.
pub(crate) fn read_bytes(path: &Path) -> Result<Vec<u8>, StorageError> {
    let mut file = File::open(path).map_err(|error| io_error(path, error))?;
    let length = file
        .metadata()
        .map_err(|error| io_error(path, error))?
        .len();
    let mut buffer = Vec::with_capacity(usize::try_from(length).unwrap_or_default());
    file.read_to_end(&mut buffer)
        .map_err(|error| io_error(path, error))?;
    Ok(buffer)
}

/// Replaces a single file in `directory` atomically, with its access and modification times set
/// to `modified`: the contents go to a temporary file first, which is flushed and renamed over the
/// old file, and then the directory is synced.
pub(crate) fn replace_file(
    directory: &Path,
    file: &StagedFile<'_>,
    modified: SystemTime,
) -> Result<(), StorageError> {
    write_file(directory, file, modified)?;
    sync_dir(directory)
}

pub(crate) fn io_error(path: &Path, source: io::Error) -> StorageError {
    StorageError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Writes a file via a temporary file in the same directory, `sync_all` and an atomic `rename`.
///
/// Permissions are fixed at `open(2)` time, so there is no race window.
fn write_file(
    directory: &Path,
    file: &StagedFile<'_>,
    modified: SystemTime,
) -> Result<(), StorageError> {
    let temp = directory.join(unique_name(&format!(".{}", file.name)));
    let mut handle = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(file.visibility.file_mode())
        .open(&temp)
        .map_err(|error| io_error(&temp, error))?;
    let staged = RemoveOnDrop::file(temp.clone());
    handle
        .write_all(file.contents)
        .map_err(|error| io_error(&temp, error))?;
    // Writing updates the modification time, so align the timestamps last.
    handle
        .set_times(
            FileTimes::new()
                .set_accessed(modified)
                .set_modified(modified),
        )
        .map_err(|error| io_error(&temp, error))?;
    handle.sync_all().map_err(|error| io_error(&temp, error))?;
    drop(handle);
    let path = directory.join(file.name);
    fs::rename(&temp, &path).map_err(|error| io_error(&path, error))?;
    staged.disarm();
    Ok(())
}

fn create_unique_dir(
    parent: &Path,
    visibility: Visibility,
) -> Result<(String, PathBuf), StorageError> {
    // Version names start with a nanosecond timestamp, so lexicographic order is chronological
    // order, which makes old versions easy to clean up.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    for _ in 0..MAX_NAME_ATTEMPTS {
        let suffix = NEXT_SUFFIX.fetch_add(1, Ordering::Relaxed);
        let name = format!("{nanos:020}-{suffix:06}");
        let path = parent.join(&name);
        match DirBuilder::new().mode(visibility.dir_mode()).create(&path) {
            Ok(()) => return Ok((name, path)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(io_error(&path, error)),
        }
    }
    Err(io_error(
        parent,
        io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to generate a unique version directory name",
        ),
    ))
}

fn unique_name(prefix: &str) -> String {
    let suffix = NEXT_SUFFIX.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}.{}.{suffix}.tmp", process::id())
}

fn sync_dir(path: &Path) -> Result<(), StorageError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| io_error(path, error))
}

/// Guard that deletes a half-finished entry on the failure path.
///
/// Call [`disarm`](Self::disarm) after success to keep the entry.
struct RemoveOnDrop {
    path: Option<PathBuf>,
    kind: EntryKind,
}

#[derive(Clone, Copy)]
enum EntryKind {
    File,
    Directory,
}

impl RemoveOnDrop {
    fn file(path: PathBuf) -> Self {
        Self {
            path: Some(path),
            kind: EntryKind::File,
        }
    }

    fn directory(path: PathBuf) -> Self {
        Self {
            path: Some(path),
            kind: EntryKind::Directory,
        }
    }

    fn disarm(mut self) {
        self.path = None;
    }
}

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = match self.kind {
                EntryKind::File => fs::remove_file(&path),
                EntryKind::Directory => fs::remove_dir_all(&path),
            };
        }
    }
}
