//! Challenge options shared by `lers cert issue` and `lers cert renew`.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use clap::Args;
use lers_dns::{DynDnsProvider, ProviderConfig, ProviderOptions, ProviderRegistry};
use lers_proto::{ChallengeType, SubjectId};
use zeroize::Zeroizing;

use crate::challenge_kind::{ChallengeKind, ChallengeMismatch};
use crate::challenge_setup::{self, ChallengeMethod, DEFAULT_ALPN_LISTEN, DEFAULT_HTTP_LISTEN};
use crate::cli_error::CliError;
use crate::lers_config::{self, ConfigIssue};
use crate::resolver_address::ResolverAddress;

/// How the CA's challenges are answered.
#[derive(Debug, Args)]
pub(crate) struct ChallengeArgs {
    /// Challenge type
    #[arg(long, value_enum, default_value_t = ChallengeKind::Http01)]
    challenge: ChallengeKind,
    /// For http-01, the address of the built-in HTTP server (default: port 80 on every address)
    ///
    /// The default, `[::]:80`, listens on IPv6 and, where the system allows dual-stack sockets, on
    /// IPv4 too.
    #[arg(long, value_name = "ADDRESS", conflicts_with = "webroot")]
    http_listen: Option<SocketAddr>,
    /// For http-01, write the challenge files under this document root of a running web server
    /// instead of listening
    ///
    /// The web server must serve `<DIR>/.well-known/acme-challenge/` at
    /// `http://<DOMAIN>/.well-known/acme-challenge/`.
    #[arg(long, value_name = "DIR")]
    webroot: Option<PathBuf>,
    /// For tls-alpn-01, the address of the built-in TLS listener (default: port 443 on every
    /// address)
    ///
    /// The default, `[::]:443`, listens on IPv6 and, where the system allows dual-stack sockets,
    /// on IPv4 too.
    #[arg(long, value_name = "ADDRESS")]
    alpn_listen: Option<SocketAddr>,
    /// For dns-01, the DNS provider kind; see `lers dns list`
    #[arg(long, value_name = "KIND", required_if_eq("challenge", "dns"))]
    dns_provider: Option<String>,
    /// DNS provider configuration file (TOML)
    ///
    /// The whole file is the provider's configuration table. A setting can be kept in a separate
    /// file: `<key>_file = "<path>"` sets `<key>` to the content of that file.
    #[arg(long, value_name = "FILE", requires = "dns_provider")]
    dns_config: Option<PathBuf>,
    /// For dns-01, a recursive DNS resolver to ask instead of the system's; repeat the option for
    /// more
    ///
    /// An IP address with an optional port (default 53), such as `192.0.2.53` or
    /// `[2001:db8::53]:53`. lers asks it for the CNAME records of `_acme-challenge` names, to
    /// publish each TXT record at the end of its CNAME chain, and for the zone and the
    /// authoritative name servers of the record.
    #[arg(long = "dns-resolver", value_name = "ADDRESS")]
    dns_resolvers: Vec<ResolverAddress>,
    /// For dns-01, ask the CA to validate as soon as the DNS provider has published the record
    ///
    /// By default, lers first waits until every authoritative name server of the zone serves the
    /// record, for at most the provider's propagation timeout. It asks the name servers directly,
    /// on port 53.
    #[arg(long)]
    dns_skip_propagation_check: bool,
}

impl ChallengeArgs {
    /// Checks that no option configures another challenge type than the selected one.
    pub(crate) fn check_options(&self) -> Result<(), ChallengeMismatch> {
        let options = [
            (
                "--http-listen",
                ChallengeKind::Http01,
                self.http_listen.is_some(),
            ),
            ("--webroot", ChallengeKind::Http01, self.webroot.is_some()),
            (
                "--alpn-listen",
                ChallengeKind::TlsAlpn01,
                self.alpn_listen.is_some(),
            ),
            (
                "--dns-provider",
                ChallengeKind::Dns01,
                self.dns_provider.is_some(),
            ),
            (
                "--dns-resolver",
                ChallengeKind::Dns01,
                !self.dns_resolvers.is_empty(),
            ),
            (
                "--dns-skip-propagation-check",
                ChallengeKind::Dns01,
                self.dns_skip_propagation_check,
            ),
        ];
        for (option, applies_to, given) in options {
            self.challenge.check_option(option, applies_to, given)?;
        }
        Ok(())
    }

    /// Checks that every subject can be validated with the selected challenge type.
    pub(crate) fn check_subjects<'s>(
        &self,
        subjects: impl IntoIterator<Item = &'s SubjectId>,
    ) -> Result<(), ChallengeMismatch> {
        self.challenge.check_subjects(subjects)
    }

    /// Builds the challenge method: checks that the webroot exists, or builds the DNS provider
    /// from its configuration file and `options`, and the zone locator.
    pub(crate) fn method(&self, options: &ProviderOptions) -> Result<ChallengeMethod, CliError> {
        Ok(match self.challenge {
            ChallengeKind::Http01 => match &self.webroot {
                // Checked here rather than when the first challenge is written, which is after
                // the order was placed.
                Some(path) if !path.is_dir() => {
                    return Err(CliError::WebrootNotFound { path: path.clone() });
                }
                Some(path) => ChallengeMethod::Webroot(path.clone()),
                None => {
                    ChallengeMethod::HttpListen(self.http_listen.unwrap_or(DEFAULT_HTTP_LISTEN))
                }
            },
            ChallengeKind::TlsAlpn01 => {
                ChallengeMethod::AlpnListen(self.alpn_listen.unwrap_or(DEFAULT_ALPN_LISTEN))
            }
            ChallengeKind::Dns01 => {
                let kind =
                    self.dns_provider
                        .as_deref()
                        .ok_or(ChallengeMismatch::MissingOption {
                            option: "--dns-provider",
                            challenge: ChallengeType::Dns01,
                        })?;
                ChallengeMethod::Dns {
                    provider: dns_provider(kind, self.dns_config.as_deref(), options)?,
                    zone_locator: challenge_setup::zone_locator(&self.dns_resolvers)?,
                    check_propagation: !self.dns_skip_propagation_check,
                }
            }
        })
    }
}

/// Builds a DNS provider from its configuration file, or from an empty configuration.
fn dns_provider(
    kind: &str,
    config: Option<&Path>,
    options: &ProviderOptions,
) -> Result<DynDnsProvider, CliError> {
    let config = match config {
        Some(path) => read_provider_config(path)?,
        None => ProviderConfig::default(),
    };
    let registry = ProviderRegistry::with_builtin_providers();
    lers_config::build_dns_provider(&registry, kind, config, options)
        .map_err(|source| CliError::dns_provider(kind.to_owned(), source))
}

/// Reads a DNS provider configuration file. The content may contain credentials, so the buffer is
/// zeroized on drop.
fn read_provider_config(path: &Path) -> Result<ProviderConfig, CliError> {
    let text = Zeroizing::new(
        fs::read_to_string(path).map_err(|source| CliError::ReadFile {
            path: path.to_owned(),
            source,
        })?,
    );
    toml::from_str(&text).map_err(|error| ConfigIssue::syntax(&text, &error).at(path))
}
