//! `lers`: command line and daemon for the ACME certificate lifecycle.
//!
//! Every setting comes from command-line arguments and explicitly named files; the program reads
//! no environment variables.

#[cfg(not(unix))]
compile_error!(
    "lers-cli currently supports only Unix: file storage relies on POSIX permission bits and \
     atomic rename"
);

mod account_args;
mod account_command;
mod ca_directory;
mod cert_command;
mod cert_issue;
mod cert_renew;
mod challenge_args;
mod challenge_kind;
mod challenge_servers;
mod challenge_setup;
mod cli;
mod cli_error;
mod config_subject;
mod contact;
mod daemon;
mod daemon_command;
mod daemon_event;
mod daemon_signals;
mod deploy_hook;
mod dns_command;
mod key_type;
mod lers_config;
mod log_level;
#[cfg(feature = "mtc")]
mod mtc_report;
mod proxy_args;
mod remote_address;
mod remote_certificate;
mod renewal_log;
mod report;
mod resolver_address;
mod revoke_reason;
mod storage_args;
mod trust_args;

use std::io;

use clap::Parser;
use mimalloc::MiMalloc;

use crate::cli::Cli;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[tokio::main]
async fn main() -> miette::Result<()> {
    let cli = Cli::parse();
    cli.init_tracing();
    cli.run(&mut io::stdout()).await?;
    Ok(())
}
