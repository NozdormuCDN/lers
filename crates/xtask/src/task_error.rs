//! Why a task failed.

use std::error::Error;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::ExitStatus;

/// Why a task failed.
#[derive(Debug)]
pub(crate) enum TaskError {
    /// A command could not be started, for example because its program is not installed.
    Spawn {
        /// The command line, as echoed before it ran.
        command: String,
        /// Why it could not be started.
        source: io::Error,
    },
    /// A command ran and exited unsuccessfully.
    Failed {
        /// The command line, as echoed before it ran.
        command: String,
        /// How it exited.
        status: ExitStatus,
    },
    /// A file or directory could not be read or written.
    Io {
        /// The file or directory.
        path: PathBuf,
        /// What went wrong.
        source: io::Error,
    },
    /// Pebble did not serve its ACME directory in time.
    PebbleNotReady {
        /// The directory URL that was polled.
        url: &'static str,
        /// How long the task waited, in seconds.
        seconds: u32,
    },
    /// The root certificate copied out of the Pebble container is empty.
    EmptyRoot(PathBuf),
    /// A manifest that should declare `provider-*` features declares none.
    NoProviderFeatures(PathBuf),
    /// The kind name of a new DNS provider is not words of lowercase ASCII letters and digits
    /// joined by `_` that start with a letter, or it is too long.
    InvalidKind(String),
    /// lers-dns has a provider of the kind already.
    ProviderExists {
        /// The feature of the provider.
        feature: String,
        /// The manifest that declares it.
        path: PathBuf,
    },
    /// The output of a task could not be written.
    Output(io::Error),
    /// A feature of a manifest that should turn on a list of features misses some of them.
    IncompleteFeature {
        /// The manifest.
        path: PathBuf,
        /// The feature.
        feature: &'static str,
        /// The features that it should turn on but does not.
        missing: Vec<String>,
    },
}

impl fmt::Display for TaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn { command, .. } => write!(f, "could not run `{command}`"),
            Self::Failed { command, status } => write!(f, "`{command}` failed ({status})"),
            Self::Io { path, .. } => write!(f, "could not access {}", path.display()),
            Self::PebbleNotReady { url, seconds } => {
                write!(f, "Pebble did not serve {url} within {seconds} seconds")
            }
            Self::EmptyRoot(path) => write!(f, "{} is empty", path.display()),
            Self::NoProviderFeatures(path) => {
                write!(f, "found no `provider-*` features in {}", path.display())
            }
            Self::InvalidKind(kind) => write!(
                f,
                "`{kind}` is not a kind name: use at most 32 lowercase ASCII letters, digits and \
                 single `_` between them, starting with a letter"
            ),
            Self::ProviderExists { feature, path } => {
                write!(f, "{} declares `{feature}` already", path.display())
            }
            Self::Output(_) => write!(f, "could not write the output"),
            Self::IncompleteFeature {
                path,
                feature,
                missing,
            } => write!(
                f,
                "the `{feature}` feature in {} does not turn on {}",
                path.display(),
                missing.join(", ")
            ),
        }
    }
}

impl Error for TaskError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Spawn { source, .. } | Self::Io { source, .. } | Self::Output(source) => {
                Some(source)
            }
            Self::Failed { .. }
            | Self::PebbleNotReady { .. }
            | Self::EmptyRoot(_)
            | Self::NoProviderFeatures(_)
            | Self::InvalidKind(_)
            | Self::ProviderExists { .. }
            | Self::IncompleteFeature { .. } => None,
        }
    }
}
