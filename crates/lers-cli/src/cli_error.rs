use std::io;
use std::path::PathBuf;
use std::time::Duration;

use lers_core::{CoreError, HttpError, IssueError, RenewError};
use lers_crypto::CryptoError;
use lers_dns::DnsError;
use lers_proto::{ChallengeType, ProtoError};
use lers_solver::SolverError;
use lers_storage::{AccountId, CertName, StorageError};
use miette::Diagnostic;
use thiserror::Error;
use url::Url;

use crate::challenge_kind::ChallengeMismatch;

/// Command-line errors. Every variant has a stable diagnostic code that scripts can match on.
#[derive(Debug, Error, Diagnostic)]
pub(crate) enum CliError {
    /// Reading a file failed.
    #[error("failed to read `{}`", .path.display())]
    #[diagnostic(code(lers::io::read))]
    ReadFile {
        /// File path.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: io::Error,
    },

    /// The PEM file contains no certificate.
    #[error("no PEM certificate found in `{}`", .path.display())]
    #[diagnostic(code(lers::pem::empty))]
    NoCertificate {
        /// File path.
        path: PathBuf,
    },

    /// PEM parsing failed.
    #[error("`{}` is not a valid PEM file: {message}", .path.display())]
    #[diagnostic(code(lers::pem::invalid))]
    InvalidPem {
        /// File path.
        path: PathBuf,
        /// Reason given by the parser.
        message: String,
    },

    /// The EAB HMAC key cannot be decoded.
    #[error("EAB HMAC key in `{}` is not valid base64url", .path.display())]
    #[diagnostic(
        code(lers::eab::invalid),
        help("save the CA-provided HMAC key in the file as is, ideally with mode 0600")
    )]
    InvalidEabKey {
        /// File path.
        path: PathBuf,
        /// Decoding error.
        #[source]
        source: ProtoError,
    },

    /// Syntax or type error in the configuration. Only the location and the reason are reported,
    /// never the original text, so that credentials are not printed to the terminal.
    #[error("line {line}, column {column} of configuration file `{}`: {message}", .path.display())]
    #[diagnostic(
        code(lers::config::syntax),
        help("check field names and values against examples/lers.example.toml")
    )]
    ConfigSyntax {
        /// File path.
        path: PathBuf,
        /// Line number, starting at 1.
        line: usize,
        /// Column number, starting at 1.
        column: usize,
        /// Reason given by the parser.
        message: String,
    },

    /// Invalid cross-references or combination of values in the configuration.
    #[error("invalid configuration file `{}`: {reason}", .path.display())]
    #[diagnostic(code(lers::config::invalid))]
    ConfigInvalid {
        /// File path.
        path: PathBuf,
        /// Reason.
        reason: String,
    },

    /// Building a DNS provider failed.
    #[error("failed to build DNS provider `{name}`")]
    #[diagnostic(code(lers::dns::provider))]
    DnsProvider {
        /// Provider name.
        name: String,
        /// Underlying error.
        #[source]
        source: DnsError,
        /// Hint for an unknown provider kind; the causes explain any other error.
        #[help]
        help: Option<&'static str>,
    },

    /// `lers dns info` was given a name that is neither a provider kind nor an alias of one.
    #[error("unknown DNS provider kind `{kind}`")]
    #[diagnostic(
        code(lers::dns::unknown),
        help("run `lers dns list` to see the available provider kinds and their aliases")
    )]
    UnknownDnsProvider {
        /// The name that was given.
        kind: String,
    },

    /// The resolver that finds where dns-01 records go cannot be set up.
    #[error("cannot set up the DNS resolver for dns-01")]
    #[diagnostic(
        code(lers::dns::resolver),
        help(
            "name the recursive resolvers: `--dns-resolver` on the command line, `dns_resolvers` \
             in the configuration file"
        )
    )]
    DnsResolver(#[source] DnsError),

    /// The challenge type does not fit the certificate subjects or an option.
    #[error(transparent)]
    #[diagnostic(code(lers::challenge::mismatch))]
    ChallengeMismatch(#[from] ChallengeMismatch),

    /// The account does not exist.
    #[error("account `{account}` does not exist")]
    #[diagnostic(
        code(lers::account::missing),
        help("register it first with `lers account register --account <NAME>`")
    )]
    AccountNotFound {
        /// Account name.
        account: AccountId,
    },

    /// Neither key of an interrupted key rollover restores the account.
    #[error("cannot tell which key account `{account}` has after an interrupted key rollover")]
    #[diagnostic(
        code(lers::account::rollover),
        help("both keys stay saved, and the next command that uses the account tries them again")
    )]
    KeyRolloverUnresolved {
        /// Account name.
        account: AccountId,
        /// Why the current key failed to restore the account.
        #[source]
        source: Box<CoreError>,
    },

    /// The account already exists.
    #[error("account `{account}` already exists")]
    #[diagnostic(
        code(lers::account::exists),
        help("use another `--account` name; `lers account info` shows the existing one")
    )]
    AccountExists {
        /// Account name.
        account: AccountId,
    },

    /// The certificate does not exist.
    #[error("certificate `{name}` does not exist")]
    #[diagnostic(
        code(lers::cert::missing),
        help("run `lers cert inspect` to list the saved certificates")
    )]
    CertificateNotFound {
        /// Certificate name.
        name: CertName,
    },

    /// No certificate subject was given.
    #[error("at least one `--domain` is required")]
    #[diagnostic(code(lers::cert::subjects))]
    NoSubjects,

    /// A certificate with this name is already stored.
    #[error("certificate `{name}` already exists")]
    #[diagnostic(
        code(lers::cert::exists),
        help("`lers cert inspect` shows it; add `--force` to issue a replacement anyway")
    )]
    CertificateExists {
        /// Certificate name.
        name: CertName,
    },

    /// A standalone challenge server could not start.
    #[error("failed to start the {challenge} challenge server")]
    #[diagnostic(
        code(lers::challenge::server),
        help(
            "listening on ports below 1024 usually needs root or CAP_NET_BIND_SERVICE, and the \
             default address [::] needs IPv6; HTTP-01 through a webroot and DNS-01 need no \
             listener"
        )
    )]
    ChallengeServer {
        /// Challenge type the server answers.
        challenge: ChallengeType,
        /// Underlying error.
        #[source]
        source: SolverError,
    },

    /// The webroot given for HTTP-01 is not a directory.
    #[error("webroot `{}` is not a directory", .path.display())]
    #[diagnostic(
        code(lers::challenge::webroot),
        help("pass the document root that the web server serves for these domains")
    )]
    WebrootNotFound {
        /// The given path.
        path: PathBuf,
    },

    /// A signal interrupted the issuance.
    #[error("interrupted before the certificate was issued")]
    #[diagnostic(code(lers::interrupted))]
    Interrupted,

    /// Issuing a certificate failed.
    #[error("failed to issue certificate `{name}`")]
    #[diagnostic(code(lers::issue))]
    Issue {
        /// Certificate name.
        name: CertName,
        /// Underlying error, which carries the CA's problem document when there is one.
        #[source]
        source: Box<IssueError>,
    },

    /// A stored certificate's subjects do not fit the challenge options of `lers cert renew`.
    #[error("certificate `{name}` cannot be renewed with these challenge options")]
    #[diagnostic(
        code(lers::renew::challenge),
        help("renew it on its own with `--name` and the challenge options it needs")
    )]
    RenewChallenge {
        /// Certificate name.
        name: CertName,
        /// How the subjects and the options disagree.
        #[source]
        source: ChallengeMismatch,
    },

    /// Renewing a certificate failed.
    #[error("failed to renew certificate `{name}`")]
    #[diagnostic(code(lers::renew))]
    Renew {
        /// Certificate name.
        name: CertName,
        /// Underlying error, which carries the CA's problem document when there is one.
        #[source]
        source: Box<RenewError>,
    },

    /// A stored certificate names no subject that could be requested again.
    #[error("certificate `{name}` has no subject alternative names to request again")]
    #[diagnostic(
        code(lers::renew::subjects),
        help("issue a replacement with `lers cert issue --force` and the domains it needs")
    )]
    NothingToRenew {
        /// Certificate name.
        name: CertName,
    },

    /// Several certificates could not be renewed; each error is reported on its own.
    #[error("{failed} of {checked} certificates could not be renewed")]
    #[diagnostic(code(lers::renew::several))]
    Renewals {
        /// Number of certificates that could not be renewed.
        failed: usize,
        /// Number of certificates checked.
        checked: usize,
        /// The errors, most of them about one certificate each.
        #[related]
        errors: Vec<CliError>,
    },

    /// Connecting to a TLS server failed.
    #[error("failed to connect to {address}")]
    #[diagnostic(code(lers::remote::connect))]
    RemoteConnect {
        /// `HOST:PORT` of the server.
        address: String,
        /// Underlying error.
        #[source]
        source: io::Error,
    },

    /// The TLS handshake with a server failed.
    #[error("TLS handshake with {address} failed")]
    #[diagnostic(code(lers::remote::handshake))]
    RemoteHandshake {
        /// `HOST:PORT` of the server.
        address: String,
        /// Underlying error.
        #[source]
        source: io::Error,
    },

    /// A TLS server did not complete the handshake in time.
    #[error("{address} did not complete the TLS handshake within {timeout:?}")]
    #[diagnostic(code(lers::remote::timeout))]
    RemoteTimeout {
        /// `HOST:PORT` of the server.
        address: String,
        /// The time allowed.
        timeout: Duration,
    },

    /// The CA requires agreement to its terms of service.
    #[error("the CA requires agreement to its terms of service: {terms}")]
    #[diagnostic(
        code(lers::account::terms),
        help("read the terms, then add `--accept-tos`")
    )]
    TermsNotAccepted {
        /// URL of the terms.
        terms: Url,
    },

    /// A tenant's account cannot be registered before the tenant agrees to the CA's terms of
    /// service.
    #[error("tenant `{tenant}` has not agreed to the CA's terms of service: {terms}")]
    #[diagnostic(
        code(lers::daemon::terms),
        help("read the terms, then set `terms_of_service = \"agreed\"` in the tenant")
    )]
    TenantTermsNotAgreed {
        /// Tenant name.
        tenant: AccountId,
        /// URL of the terms.
        terms: Url,
    },

    /// The saved account of a tenant belongs to another CA than the one the tenant names.
    #[error("account `{account}` belongs to {saved}, but its tenant names {configured}")]
    #[diagnostic(
        code(lers::daemon::directory),
        help(
            "an account belongs to one CA: set the tenant's `directory` back, or rename the \
             tenant to register a new account"
        )
    )]
    AccountDirectoryMismatch {
        /// Account name, which is also the tenant name.
        account: AccountId,
        /// URL of the directory the account was registered with.
        saved: String,
        /// URL of the directory in the configuration.
        configured: String,
    },

    /// An irreversible action was not confirmed.
    #[error("{action} cannot be undone and needs explicit confirmation")]
    #[diagnostic(code(lers::confirm), help("add `--yes` after double-checking"))]
    ConfirmationRequired {
        /// The action, phrased to start the message (for example "revoking the certificate").
        action: &'static str,
    },

    /// Installing the signal handlers failed.
    #[error("failed to install signal handlers")]
    #[diagnostic(code(lers::daemon::signal))]
    Signal(#[source] io::Error),

    /// Writing the output failed.
    #[error("failed to write output")]
    #[diagnostic(code(lers::io::output))]
    Output(#[from] io::Error),

    /// ACME protocol error, or an HTTP transport error during an ACME request.
    #[error(transparent)]
    #[diagnostic(code(lers::acme))]
    Core(#[from] CoreError),

    /// Setting up the HTTP transport or a TLS client failed.
    #[error(transparent)]
    #[diagnostic(code(lers::http))]
    Http(#[from] HttpError),

    /// The proxy setting cannot be used.
    #[error("invalid proxy setting: {reason}")]
    #[diagnostic(
        code(lers::proxy::invalid),
        help(
            "give an http:// or https:// URL such as http://proxy.example:3128, and the user name \
             and password file apart from it: `--proxy-user` and `--proxy-password-file`, or \
             `username` and `password_file` in `[daemon.proxy]`"
        )
    )]
    InvalidProxy {
        /// What is wrong with the setting.
        reason: &'static str,
    },

    /// Another process is changing the storage directory.
    #[error("storage directory `{}` is in use by another lers process", .path.display())]
    #[diagnostic(
        code(lers::storage::locked),
        help(
            "try again once the other process has finished, such as another `lers` command or a \
             round of `lers daemon`"
        )
    )]
    StorageLocked {
        /// The storage directory.
        path: PathBuf,
    },

    /// Storage error.
    #[error(transparent)]
    #[diagnostic(code(lers::storage))]
    Storage(#[from] StorageError),

    /// Cryptography error.
    #[error(transparent)]
    #[diagnostic(code(lers::crypto))]
    Crypto(#[from] CryptoError),
}

impl CliError {
    /// Wraps the error that building the DNS provider `name` returned.
    pub(crate) fn dns_provider(name: String, source: DnsError) -> Self {
        let help = matches!(source, DnsError::UnknownProvider { .. })
            .then_some("run `lers dns list` to see the available provider kinds");
        Self::DnsProvider { name, source, help }
    }
}
