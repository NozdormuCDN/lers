use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use lers_proto::{Dns01TxtValue, Fqdn};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use tokio::process::Command;
use tokio::time;

use crate::concurrency_policy::ConcurrencyPolicy;
use crate::dns_error::DnsError;
use crate::dns_provider::DnsProvider;
use crate::field_spec::FieldSpec;
use crate::propagation::Propagation;
use crate::provider_options::ProviderOptions;
use crate::provider_registry::ConfigurableProvider;

/// Default `PATH` for the child process.
///
/// The child environment is cleared, so no variables are inherited from the parent process.
const DEFAULT_CHILD_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
/// Default timeout for a single invocation, in seconds.
const DEFAULT_TIMEOUT_SECS: NonZeroU64 = NonZeroU64::new(60).unwrap();
/// Maximum number of stderr characters kept in error messages.
const MAX_STDERR_CHARS: usize = 1024;

/// Configuration for the external script DNS provider.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecDnsConfig {
    /// Program to run; an absolute path is recommended.
    pub command: PathBuf,
    /// Fixed arguments placed before the action arguments.
    #[serde(default)]
    pub args: Vec<String>,
    /// Timeout for a single invocation, in seconds; the type guarantees it is never zero.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: NonZeroU64,
    /// Extra environment variables injected into the child process, usually API credentials.
    ///
    /// Values are protected by [`SecretString`]. In a [`ProviderConfig`](crate::ProviderConfig),
    /// `<NAME>_file` can name a file that holds the value of `<NAME>`; see
    /// [`ProviderConfig::resolve_file_references`](crate::ProviderConfig::resolve_file_references).
    #[serde(default)]
    pub env: BTreeMap<String, SecretString>,
    /// `PATH` for the child process.
    #[serde(default = "default_child_path")]
    pub path: String,
    /// Concurrency policy the script requires.
    #[serde(default)]
    pub concurrency: ConcurrencyPolicy,
    /// Maximum time, in seconds, to wait until every authoritative name server of the zone serves
    /// the record: the provider's [`Propagation::timeout`](crate::Propagation::timeout); 120 if
    /// unset.
    #[serde(default)]
    pub propagation_timeout_secs: Option<u64>,
}

fn default_timeout_secs() -> NonZeroU64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_child_path() -> String {
    DEFAULT_CHILD_PATH.to_owned()
}

/// Provider that publishes and cleans up TXT records through an external program.
///
/// The calling convention is `<command> <args...> present|cleanup <fqdn> <value>`, with the
/// `LERS_ACTION`, `LERS_FQDN` and `LERS_TXT_VALUE` environment variables set as well. The child
/// environment is cleared first and only `PATH` plus the variables declared in the config are
/// injected, so credentials never appear in command-line arguments. The child process is killed
/// when it times out.
#[derive(Clone, Debug)]
pub struct ExecDnsProvider {
    config: ExecDnsConfig,
}

#[derive(Clone, Copy)]
enum HookAction {
    Present,
    Cleanup,
}

impl HookAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Cleanup => "cleanup",
        }
    }
}

impl ExecDnsProvider {
    /// Creates a provider from an explicit config.
    #[must_use]
    pub fn new(config: ExecDnsConfig) -> Self {
        Self { config }
    }

    async fn run(
        &self,
        action: HookAction,
        fqdn: &Fqdn,
        value: &Dns01TxtValue,
    ) -> Result<(), DnsError> {
        let mut command = Command::new(&self.config.command);
        command
            .args(&self.config.args)
            .arg(action.as_str())
            .arg(fqdn.as_str())
            .arg(value.as_str())
            .env_clear()
            .env("PATH", &self.config.path)
            .env("LERS_ACTION", action.as_str())
            .env("LERS_FQDN", fqdn.as_str())
            .env("LERS_TXT_VALUE", value.as_str())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (name, secret) in &self.config.env {
            command.env(name, secret.expose_secret());
        }

        let child = command.spawn().map_err(|source| DnsError::Process {
            provider: Self::KIND.to_owned(),
            source,
        })?;
        let timeout = Duration::from_secs(self.config.timeout_secs.get());
        let output = time::timeout(timeout, child.wait_with_output())
            .await
            .map_err(|_| DnsError::Timeout {
                provider: Self::KIND.to_owned(),
                timeout,
            })?
            .map_err(|source| DnsError::Process {
                provider: Self::KIND.to_owned(),
                source,
            })?;
        let status = output.status;
        if status.success() {
            return Ok(());
        }
        let action = action.as_str();
        let stderr = String::from_utf8_lossy_owned(output.stderr);
        let stderr: String = stderr.trim().chars().take(MAX_STDERR_CHARS).collect();
        let message = if stderr.is_empty() {
            format!("{action} failed ({status})")
        } else {
            format!("{action} failed ({status}): {stderr}")
        };
        Err(DnsError::Provider {
            provider: Self::KIND.to_owned(),
            message,
        })
    }
}

impl DnsProvider for ExecDnsProvider {
    fn name(&self) -> &str {
        Self::KIND
    }

    fn concurrency_policy(&self) -> ConcurrencyPolicy {
        self.config.concurrency
    }

    fn propagation(&self) -> Propagation {
        let defaults = Propagation::default();
        Propagation {
            timeout: self
                .config
                .propagation_timeout_secs
                .map_or(defaults.timeout, Duration::from_secs),
            ..defaults
        }
    }

    async fn present(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), DnsError> {
        self.run(HookAction::Present, fqdn, value).await
    }

    async fn cleanup(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), DnsError> {
        self.run(HookAction::Cleanup, fqdn, value).await
    }
}

impl ConfigurableProvider for ExecDnsProvider {
    const KIND: &'static str = "exec";
    const DESCRIPTION: &'static str =
        "Runs an external script (controlled env + timeout) to publish and clean up TXT records";
    const FIELDS: &'static [FieldSpec] = &[
        FieldSpec::required("command", "Program to run; an absolute path is recommended"),
        FieldSpec::optional("args", "Fixed arguments placed before the action arguments"),
        FieldSpec::optional("timeout_secs", "Timeout for a single run, in seconds")
            .with_default("60"),
        FieldSpec::optional(
            "env",
            "Table of extra environment variables for the program, usually API credentials",
        )
        .secret(),
        FieldSpec::optional("path", "PATH of the program").with_default(DEFAULT_CHILD_PATH),
        FieldSpec::optional(
            "concurrency",
            "Concurrency policy that the program requires: parallel, keyed-by-zone or \
             global-serial",
        )
        .with_default("parallel"),
        FieldSpec::optional(
            "propagation_timeout_secs",
            "Maximum time, in seconds, to wait until every authoritative name server of the \
             zone serves the record",
        )
        .with_default("120"),
    ];
    type Config = ExecDnsConfig;

    fn from_config(config: Self::Config, _: &ProviderOptions) -> Result<Self, DnsError> {
        Ok(Self::new(config))
    }
}
