use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use lers_crypto::CryptoError;
use lers_dns::DnsError;
use lers_proto::ProtoError;
use thiserror::Error;

/// Errors raised while setting up or cleaning up challenges.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SolverError {
    /// The challenge type cannot validate this identifier.
    ///
    /// For example, DNS-01 cannot validate IP addresses (RFC 8738 §7).
    #[error("challenge type `{challenge}` cannot validate identifier `{subject}`")]
    UnsupportedSubject {
        /// Challenge type name.
        challenge: &'static str,
        /// Text form of the identifier.
        subject: String,
    },
    /// A cleanup action timed out.
    #[error("cleanup action {action} did not finish within {timeout:?}")]
    CleanupTimeout {
        /// Description of the cleanup action.
        action: String,
        /// Timeout duration.
        timeout: Duration,
    },
    /// The cleanup task was dropped before it completed.
    ///
    /// This usually means the Tokio runtime is shutting down.
    #[error("cleanup task was dropped before completion (the Tokio runtime may be shutting down)")]
    CleanupAbandoned,
    /// The challenge response table lock is poisoned.
    ///
    /// Further reads and writes are refused to avoid observing inconsistent data.
    #[error("challenge response table lock is poisoned, refusing further reads and writes")]
    PoisonedTable,
    /// A standalone challenge server could not listen on its address.
    #[error("failed to listen on {address}")]
    Bind {
        /// Address the server tried to listen on.
        address: SocketAddr,
        /// Underlying error, for example that the address is in use or that the port needs
        /// privileges.
        #[source]
        source: io::Error,
    },
    /// A challenge file or directory under the webroot could not be written or removed.
    #[error("webroot I/O failed for {}", path.display())]
    WebrootIo {
        /// The file or directory.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: io::Error,
    },
    /// A DNS-01 record did not reach every authoritative name server of its zone in time.
    #[error(
        "TXT record `{record}` did not reach every authoritative name server within {timeout:?}: \
         {reason}"
    )]
    PropagationTimeout {
        /// Name of the record.
        record: String,
        /// How long the solver waited: the DNS provider's propagation timeout.
        timeout: Duration,
        /// Outcome of the last check: the name server that does not serve the record yet, or why
        /// the check failed.
        reason: String,
    },
    /// DNS provider error.
    #[error(transparent)]
    Dns(#[from] DnsError),
    /// Failed to generate the challenge certificate.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// rustls configuration error.
    #[error(transparent)]
    Tls(#[from] rustls::Error),
    /// A protocol primitive is invalid.
    #[error(transparent)]
    Proto(#[from] ProtoError),
}
