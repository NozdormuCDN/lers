//! Development checks for the lers workspace, run as `cargo xtask <task>`.
//!
//! Each check runs the commands of a CI job from the workspace root and echoes every command
//! before it runs, so a local run reproduces CI step by step. The tests run with cargo-nextest,
//! configured in `.config/nextest.toml`. `cargo xtask ci` runs every check that needs no Docker.
//! `cargo xtask new-provider` starts a new DNS provider of lers-dns.

mod checks;
mod dns_manifest;
mod new_provider;
mod pebble;
mod step;
mod task_error;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::new_provider::Archetype;
use crate::step::report;
use crate::task_error::TaskError;

/// Run the development checks of the lers workspace as CI runs them, or start a DNS provider
#[derive(Debug, Parser)]
#[command(name = "cargo xtask", bin_name = "cargo xtask")]
struct Cli {
    #[command(subcommand)]
    task: Task,
}

/// The tasks: one for each CI job, `ci` for all of them that need no Docker, and `new-provider`.
#[derive(Debug, Subcommand)]
enum Task {
    /// Format the workspace with rustfmt
    Fmt {
        /// Only check that the workspace is formatted
        #[arg(long)]
        check: bool,
    },
    /// Run clippy on every target of the workspace with all features
    Lint,
    /// Run clippy on each package with each feature selection that CI checks, and the lers-dns
    /// tests with each provider alone
    CheckFeatures,
    /// Run the tests with cargo-nextest, then the doctests and the smoke tests of the binary
    Test {
        /// Arguments for `cargo nextest run`, such as `--profile ci` or a test filter
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        nextest_args: Vec<String>,
    },
    /// Build the API documentation, failing on any rustdoc warning
    Doc,
    /// Check the dependency graph with cargo-deny
    Deny,
    /// Run fmt --check, lint, check-features, test --profile ci, doc and deny, in this order
    Ci,
    /// Start Pebble in Docker, run the end-to-end tests against it and stop it again
    ///
    /// With Docker Desktop, set `LERS_PEBBLE_HOST_IP` to the address of `host.docker.internal`,
    /// usually 192.168.65.254, so that Pebble reaches this machine's validation servers.
    Pebble {
        /// Arguments for `cargo nextest run`, such as `--profile ci` or a test filter
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        nextest_args: Vec<String>,
    },
    /// Start a new DNS provider of lers-dns, with its contract tests
    ///
    /// Writes `crates/lers-dns/src/<KIND>_dns_provider.rs` and `crates/lers-dns/tests/<KIND>.rs`,
    /// which work against a made-up JSON API until the real one replaces it, and prints the lines
    /// that compile and register the provider.
    NewProvider {
        /// Kind name of the provider: words of lowercase ASCII letters and digits joined by `_`,
        /// starting with a letter, such as `hetzner` or `example_vendor`
        kind: String,
        /// The record engine that the provider drives, which follows from how its API stores TXT
        /// records
        #[arg(long, value_enum)]
        archetype: Archetype,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.task {
        Task::Fmt { check } => checks::fmt(check),
        Task::Lint => checks::lint(),
        Task::CheckFeatures => checks::check_features(),
        Task::Test { nextest_args } => checks::test(&nextest_args),
        Task::Doc => checks::doc(),
        Task::Deny => checks::deny(),
        Task::Ci => checks::ci(),
        Task::Pebble { nextest_args } => pebble::run(&nextest_args),
        Task::NewProvider { kind, archetype } => new_provider::run(&kind, archetype),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            report(format_args!("error: {}", chain(&error)));
            ExitCode::FAILURE
        }
    }
}

/// Formats an error with its chain of sources, separated by colons.
fn chain(error: &TaskError) -> String {
    let mut message = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}
