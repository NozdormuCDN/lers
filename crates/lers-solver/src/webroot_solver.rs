use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use lers_proto::ChallengeType;
use tokio::sync::watch;

use crate::challenge_context::ChallengeContext;
use crate::challenge_lease::ChallengeLease;
use crate::challenge_solver::ChallengeSolver;
use crate::cleanup_action::{Cleanup, CleanupAction};
use crate::cleanup_reaper::CleanupReaper;
use crate::solver_error::SolverError;

/// Directories below the webroot that hold the challenge files (RFC 8555 §8.3).
const CHALLENGE_DIRECTORIES: [&str; 2] = [".well-known", "acme-challenge"];
/// Mode of the challenge directories this solver creates.
const DIRECTORY_MODE: u32 = 0o755;
/// Mode of the challenge files.
const FILE_MODE: u32 = 0o644;

/// HTTP-01 solver that writes key authorizations as files under a web server's document root.
///
/// For the token `T` it writes `<webroot>/.well-known/acme-challenge/T`, which the web server must
/// serve at `http://<identifier>/.well-known/acme-challenge/T` (RFC 8555 §8.3). The webroot must
/// exist; the two directories below it are created when missing and left in place afterwards. Each
/// file is written under a temporary name and renamed into place, so the web server never reads a
/// partial file, and it is removed on cleanup.
///
/// On Unix, the directories this solver creates get mode 0o755 and the files 0o644 whatever the
/// umask, because web servers usually run as another user and the key authorization is public
/// anyway.
#[derive(Clone, Debug)]
pub struct WebrootSolver {
    webroot: PathBuf,
    reaper: CleanupReaper,
}

impl WebrootSolver {
    /// Creates a solver that writes below `webroot`.
    #[must_use]
    pub fn new(webroot: impl Into<PathBuf>, reaper: CleanupReaper) -> Self {
        Self {
            webroot: webroot.into(),
            reaper,
        }
    }
}

impl ChallengeSolver for WebrootSolver {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::Http01
    }

    async fn present(&self, challenge: &ChallengeContext) -> Result<ChallengeLease, SolverError> {
        let subject = challenge.subject();
        if subject.is_wildcard() {
            return Err(SolverError::UnsupportedSubject {
                challenge: "http-01",
                subject: subject.to_string(),
            });
        }
        // Tokens use the base64url alphabet only, so they cannot leave the directory, and no
        // token starts with the dot of the temporary name.
        let token = challenge.token().as_str();
        let directory = CHALLENGE_DIRECTORIES
            .iter()
            .fold(self.webroot.clone(), |path, name| path.join(name));
        let file = ChallengeFile {
            path: directory.join(token),
            temporary: directory.join(format!(".{token}.tmp")),
        };

        // The lease is armed before the filesystem is touched. If `present` is cancelled, the
        // cleanup first waits for the write to finish, so the file cannot appear after it was
        // removed.
        let (written, write_finished) = watch::channel(false);
        let lease = ChallengeLease::new(
            CleanupAction::new(FileCleanup {
                file: file.clone(),
                write_finished,
            }),
            self.reaper.clone(),
        );
        let webroot = self.webroot.clone();
        let contents = challenge.key_authorization().as_str().to_owned();
        let target = file.clone();
        let write = tokio::task::spawn_blocking(move || {
            let result = target.write(&webroot, contents.as_bytes());
            written.send_replace(true);
            result
        });
        match write.await {
            Ok(result) => result.map(|()| lease),
            Err(error) => Err(webroot_io(&file.path, io::Error::other(error))),
        }
    }
}

/// Final and temporary path of one challenge file.
#[derive(Clone, Debug)]
struct ChallengeFile {
    path: PathBuf,
    temporary: PathBuf,
}

impl ChallengeFile {
    fn write(&self, webroot: &Path, contents: &[u8]) -> Result<(), SolverError> {
        let mut directory = webroot.to_path_buf();
        for name in CHALLENGE_DIRECTORIES {
            directory.push(name);
            create_public_directory(&directory).map_err(|source| webroot_io(&directory, source))?;
        }
        write_public_file(&self.temporary, contents)
            .map_err(|source| webroot_io(&self.temporary, source))?;
        fs::rename(&self.temporary, &self.path).map_err(|source| webroot_io(&self.path, source))
    }

    /// Removes the file and any temporary file left by an interrupted write.
    fn remove(&self) -> Result<(), SolverError> {
        for path in [&self.path, &self.temporary] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(source) => return Err(webroot_io(path, source)),
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct FileCleanup {
    file: ChallengeFile,
    /// Becomes `true` once the write task has finished.
    write_finished: watch::Receiver<bool>,
}

impl Cleanup for FileCleanup {
    async fn cleanup(mut self) -> Result<(), SolverError> {
        // An error means the write task is gone, so it has stopped writing as well.
        let _ = self.write_finished.wait_for(|finished| *finished).await;
        let file = self.file.clone();
        tokio::task::spawn_blocking(move || file.remove())
            .await
            .map_err(|error| webroot_io(&self.file.path, io::Error::other(error)))?
    }
}

/// Creates a directory that the web server can traverse. An existing directory is left as it is.
fn create_public_directory(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(DIRECTORY_MODE);
    match builder.create(path) {
        // The umask may have narrowed the mode.
        Ok(()) => set_public_mode(path, DIRECTORY_MODE),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

/// Writes a new file that the web server can read.
fn write_public_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut file = match create_new(path) {
        // Left over from an interrupted attempt; `create_new` would not follow it if it were a
        // planted link, and removing it removes the link itself.
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            fs::remove_file(path)?;
            create_new(path)?
        }
        result => result?,
    };
    file.write_all(contents)?;
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
    Ok(())
}

fn create_new(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(FILE_MODE);
    options.open(path)
}

#[cfg(unix)]
fn set_public_mode(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_public_mode(_path: &Path, _mode: u32) -> io::Result<()> {
    Ok(())
}

fn webroot_io(path: &Path, source: io::Error) -> SolverError {
    SolverError::WebrootIo {
        path: path.to_path_buf(),
        source,
    }
}
