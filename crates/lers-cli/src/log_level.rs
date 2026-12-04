use clap::ValueEnum;
use tracing::Level;

/// Log level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum LogLevel {
    /// Errors only.
    Error,
    /// Errors and warnings.
    Warn,
    /// Regular operational messages.
    Info,
    /// Debugging details.
    Debug,
    /// Everything, in full detail.
    Trace,
}

impl LogLevel {
    /// Converts to the matching `tracing` level.
    pub(crate) fn as_tracing(self) -> Level {
        match self {
            Self::Error => Level::ERROR,
            Self::Warn => Level::WARN,
            Self::Info => Level::INFO,
            Self::Debug => Level::DEBUG,
            Self::Trace => Level::TRACE,
        }
    }
}
