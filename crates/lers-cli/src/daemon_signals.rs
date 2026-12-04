use std::io;

use tokio::signal::unix::{self, Signal, SignalKind};

/// Signals the daemon handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DaemonSignal {
    /// SIGINT / SIGTERM: clean up, then exit.
    Shutdown,
    /// SIGHUP: reload the configuration.
    Reload,
}

/// Installed signal handlers.
#[derive(Debug)]
pub(crate) struct DaemonSignals {
    interrupt: Signal,
    terminate: Signal,
    hangup: Signal,
}

impl DaemonSignals {
    /// Installs handlers for SIGINT, SIGTERM and SIGHUP.
    pub(crate) fn install() -> io::Result<Self> {
        Ok(Self {
            interrupt: unix::signal(SignalKind::interrupt())?,
            terminate: unix::signal(SignalKind::terminate())?,
            hangup: unix::signal(SignalKind::hangup())?,
        })
    }

    /// Waits for the next signal. Cancel-safe: dropping an unfinished wait does not lose a signal.
    pub(crate) async fn recv(&mut self) -> DaemonSignal {
        tokio::select! {
            _ = self.interrupt.recv() => DaemonSignal::Shutdown,
            _ = self.terminate.recv() => DaemonSignal::Shutdown,
            _ = self.hangup.recv() => DaemonSignal::Reload,
        }
    }
}
