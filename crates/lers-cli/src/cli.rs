use std::io::{self, IsTerminal, Write};

use clap::{Parser, Subcommand};

use crate::account_command::AccountCommand;
use crate::cert_command::CertCommand;
use crate::cli_error::CliError;
use crate::daemon_command::DaemonArgs;
use crate::dns_command::DnsCommand;
use crate::log_level::LogLevel;

/// Certificate lifecycle engine based on ACME (RFC 8555)
///
/// Every setting comes from command-line arguments and explicitly named files; no environment
/// variables are read.
#[derive(Debug, Parser)]
#[command(name = "lers", version, propagate_version = true)]
pub(crate) struct Cli {
    /// Log level; logs are written to standard error
    #[arg(long, global = true, value_enum, value_name = "LEVEL", default_value_t = LogLevel::Info)]
    log_level: LogLevel,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Issue, renew, revoke and inspect certificates
    #[command(subcommand)]
    Cert(CertCommand),
    /// Register, query and deactivate ACME accounts
    #[command(subcommand)]
    Account(AccountCommand),
    /// Inspect DNS providers
    #[command(subcommand)]
    Dns(DnsCommand),
    /// Run as a daemon from a configuration file: issue, renew and deploy its certificates
    Daemon(DaemonArgs),
}

impl Cli {
    /// Installs the global tracing subscriber, which writes to standard error.
    pub(crate) fn init_tracing(&self) {
        tracing_subscriber::fmt()
            .with_max_level(self.log_level.as_tracing())
            .with_writer(io::stderr)
            .with_ansi(io::stderr().is_terminal())
            .with_target(false)
            .init();
    }

    /// Runs the subcommand and writes its results to `out`.
    pub(crate) async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        match self.command {
            Command::Cert(command) => command.run(out).await,
            Command::Account(command) => command.run(out).await,
            Command::Dns(command) => command.run(out),
            Command::Daemon(args) => args.run(out).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;
    use clap::error::ErrorKind;

    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("lers").chain(args.iter().copied()))
    }

    #[test]
    fn command_tree_passes_clap_debug_assertions() {
        Cli::command().debug_assert();
    }

    #[test]
    fn issue_accepts_repeated_typed_domains() {
        let cli = parse(&[
            "cert",
            "issue",
            "-d",
            "example.com",
            "-d",
            "*.example.com",
            "--challenge",
            "dns",
            "--dns-provider",
            "exec",
            "--key-type",
            "ec-p384",
            "--profile",
            "tlsserver",
        ]);
        assert!(cli.is_ok(), "{cli:?}");
    }

    #[test]
    fn issue_rejects_malformed_domains_at_parse_time() {
        let error = parse(&["cert", "issue", "-d", "exa mple.com"]).err();
        assert_eq!(
            error.map(|error| error.kind()),
            Some(ErrorKind::ValueValidation)
        );
    }

    #[test]
    fn dns_resolvers_are_ip_addresses_with_an_optional_port() {
        let issue = ["cert", "issue", "-d", "example.com", "--challenge", "dns"];
        let cli = parse(
            &[
                issue.as_slice(),
                &[
                    "--dns-provider",
                    "exec",
                    "--dns-resolver",
                    "192.0.2.53",
                    "--dns-resolver",
                    "[2001:db8::53]:5353",
                    "--dns-skip-propagation-check",
                ],
            ]
            .concat(),
        );
        assert!(cli.is_ok(), "{cli:?}");
        let error = parse(
            &[
                issue.as_slice(),
                &[
                    "--dns-provider",
                    "exec",
                    "--dns-resolver",
                    "dns.example.com",
                ],
            ]
            .concat(),
        )
        .err();
        assert_eq!(
            error.map(|error| error.kind()),
            Some(ErrorKind::ValueValidation)
        );
    }

    #[test]
    fn dns_challenge_requires_a_provider() {
        let error = parse(&["cert", "issue", "-d", "example.com", "--challenge", "dns"]).err();
        assert_eq!(
            error.map(|error| error.kind()),
            Some(ErrorKind::MissingRequiredArgument)
        );
    }

    #[test]
    fn account_update_replaces_or_removes_the_contact_explicitly() {
        let parse_command = |command: &str| parse(&command.split_whitespace().collect::<Vec<_>>());
        for command in [
            "account update -m ops@example.com --email mailto:pki@example.com",
            "account update --no-email -a corp",
            "account key-rollover --key-type ec-p384 --ca-bundle ca.pem",
        ] {
            let cli = parse_command(command);
            assert!(cli.is_ok(), "{command}: {cli:?}");
        }
        let kinds = [
            "account update",
            "account update -m ops@example.com --no-email",
        ]
        .map(|command| parse_command(command).err().map(|error| error.kind()));
        assert_eq!(
            kinds,
            [
                Some(ErrorKind::MissingRequiredArgument),
                Some(ErrorKind::ArgumentConflict)
            ]
        );
    }

    #[test]
    fn inspect_asks_a_ca_only_about_a_file_or_a_remote_certificate() {
        let parse_command = |command: &str| parse(&command.split_whitespace().collect::<Vec<_>>());
        for command in [
            "cert inspect --file chain.pem --server pebble",
            "cert inspect --remote example.com -s letsencrypt",
            "cert inspect --file chain.pem -s pebble --ca-bundle ca.pem",
            "cert inspect --remote example.com --ca-bundle ca.pem",
        ] {
            let cli = parse_command(command);
            assert!(cli.is_ok(), "{command}: {cli:?}");
        }
        for command in [
            "cert inspect --server pebble",
            "cert inspect -n example.com --server pebble",
            "cert inspect --file chain.pem --ca-bundle ca.pem",
        ] {
            let error = parse_command(command).err();
            assert_eq!(
                error.map(|error| error.kind()),
                Some(ErrorKind::MissingRequiredArgument),
                "{command}"
            );
        }
    }

    #[test]
    fn renew_accepts_the_challenge_options_and_rejects_contradictions() {
        let cli = parse(&[
            "cert",
            "renew",
            "--days",
            "30",
            "--no-ari",
            "--challenge",
            "dns",
            "--dns-provider",
            "exec",
            "--key-type",
            "ec-p256",
            "--force",
        ]);
        assert!(cli.is_ok(), "{cli:?}");
        let error = parse(&["cert", "renew", "--force", "--dry-run"]).err();
        assert_eq!(
            error.map(|error| error.kind()),
            Some(ErrorKind::ArgumentConflict)
        );
        let error = parse(&["cert", "renew", "--days", "0"]).err();
        assert_eq!(
            error.map(|error| error.kind()),
            Some(ErrorKind::ValueValidation)
        );
        let error = parse(&["cert", "renew", "--challenge", "dns"]).err();
        assert_eq!(
            error.map(|error| error.kind()),
            Some(ErrorKind::MissingRequiredArgument)
        );
    }

    #[test]
    fn eab_flags_must_be_given_together() {
        let error = parse(&["account", "register", "--eab-kid", "kid-1"]).err();
        assert_eq!(
            error.map(|error| error.kind()),
            Some(ErrorKind::MissingRequiredArgument)
        );
        let cli = parse(&[
            "account",
            "register",
            "--eab-kid",
            "kid-1",
            "--eab-hmac-key-file",
            "eab.key",
            "--server",
            "letsencrypt-staging",
            "-m",
            "ops@example.com",
            "--accept-tos",
        ]);
        assert!(cli.is_ok(), "{cli:?}");
    }

    #[test]
    fn server_must_be_an_alias_or_https_url() {
        let error = parse(&["account", "register", "--server", "http://ca.example/dir"]).err();
        assert_eq!(
            error.map(|error| error.kind()),
            Some(ErrorKind::ValueValidation)
        );
    }

    #[test]
    fn hostile_account_names_are_rejected() {
        let error = parse(&["account", "info", "--account", "../etc"]).err();
        assert_eq!(
            error.map(|error| error.kind()),
            Some(ErrorKind::ValueValidation)
        );
    }
}
