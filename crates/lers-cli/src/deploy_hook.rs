//! Deploy hooks: programs the daemon runs after it saved a new version of a certificate.

use std::collections::BTreeMap;
use std::io;
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use lers_proto::SubjectId;
use lers_storage::{AccountId, CertificateBundle, FsStore};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use thiserror::Error;
use tokio::process::Command;

use crate::report;

/// Default `PATH` of a deploy hook. Its environment is cleared, so nothing else is inherited.
const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
/// Default timeout of a deploy hook, in seconds.
const DEFAULT_TIMEOUT_SECS: NonZeroU64 = NonZeroU64::new(60).unwrap();
/// Maximum number of characters of standard error kept in error messages.
const MAX_STDERR_CHARS: usize = 1024;

/// `[[deploy_hook]]`: a program that runs after a certificate was renewed and saved, for example
/// to reload the web server that uses it. With the `mtc` feature, it also runs after an optional
/// alternate chain of the certificate, such as the landmark-relative form of a Merkle Tree
/// Certificate, was downloaded and saved with it as a new version.
///
/// It runs as `<command> <args...>`, with standard input and output closed, in an empty
/// environment that holds only `PATH`, the variables declared in `env` and these, which describe
/// the new version of the certificate:
///
/// - `LERS_TENANT`, `LERS_CERT_NAME`: the tenant and the certificate name;
/// - `LERS_CERT_DIR`, `LERS_FULLCHAIN_PATH`, `LERS_PRIVKEY_PATH`: the current version directory
///   and its chain and private key files;
/// - `LERS_SUBJECTS`: the subjects, separated by spaces;
/// - `LERS_SERIAL`, `LERS_NOT_AFTER`: the serial number in hex and the expiry time (RFC 3339);
/// - `LERS_CREDENTIALS_PATH`: with the `mtc` feature, the PEM credential list of the current
///   version (draft-ietf-tls-trust-anchor-ids-08 §7.5), which holds every certification path of
///   the certificate with its certificate properties; set only if the certificate has one.
///
/// A hook that runs longer than its timeout is killed.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeployHook {
    /// Name that certificates refer to.
    pub(crate) name: String,
    /// Program to run; an absolute path is recommended.
    pub(crate) command: PathBuf,
    /// Arguments.
    #[serde(default)]
    pub(crate) args: Vec<String>,
    /// Timeout, in seconds.
    #[serde(default = "default_timeout_secs")]
    pub(crate) timeout_secs: NonZeroU64,
    /// Extra environment variables, for example credentials; the values are kept as
    /// [`SecretString`].
    #[serde(default)]
    pub(crate) env: BTreeMap<String, SecretString>,
    /// `PATH` of the program.
    #[serde(default = "default_path")]
    pub(crate) path: String,
}

/// The certificate a deploy hook deploys.
#[derive(Debug)]
pub(crate) struct Deployment<'a> {
    /// Tenant of the certificate.
    pub(crate) tenant: &'a AccountId,
    /// Store the certificate was saved to.
    pub(crate) store: &'a FsStore,
    /// The new version of the certificate.
    pub(crate) bundle: &'a CertificateBundle,
}

/// A deploy hook failed.
#[derive(Debug, Error)]
pub(crate) enum DeployHookError {
    /// The program could not be started or waited for.
    #[error("failed to run deploy hook `{hook}` ({})", .command.display())]
    Run {
        /// Hook name.
        hook: String,
        /// The program.
        command: PathBuf,
        /// Underlying error.
        #[source]
        source: io::Error,
    },
    /// The program ran longer than its timeout and was killed.
    #[error("deploy hook `{hook}` did not finish within {timeout:?} and was killed")]
    Timeout {
        /// Hook name.
        hook: String,
        /// The timeout.
        timeout: Duration,
    },
    /// The program exited unsuccessfully.
    #[error("deploy hook `{hook}` failed ({status}){}", stderr_suffix(.stderr))]
    Failed {
        /// Hook name.
        hook: String,
        /// Exit status.
        status: ExitStatus,
        /// The start of standard error.
        stderr: String,
    },
}

impl DeployHook {
    /// Runs the hook for a new version of a certificate.
    pub(crate) async fn run(&self, deployment: &Deployment<'_>) -> Result<(), DeployHookError> {
        let Deployment {
            tenant,
            store,
            bundle,
        } = deployment;
        let name = bundle.name();
        let metadata = bundle.metadata();
        let subjects = metadata
            .subjects
            .iter()
            .map(SubjectId::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        let mut command = Command::new(&self.command);
        command.args(&self.args).env_clear().env("PATH", &self.path);
        for (variable, value) in &self.env {
            command.env(variable, value.expose_secret());
        }
        command
            .env("LERS_TENANT", tenant.as_str())
            .env("LERS_CERT_NAME", name.as_str())
            .env("LERS_CERT_DIR", store.certificate_path(name))
            .env("LERS_FULLCHAIN_PATH", store.chain_path(name))
            .env("LERS_PRIVKEY_PATH", store.private_key_path(name))
            .env("LERS_SUBJECTS", subjects)
            .env("LERS_SERIAL", &metadata.serial_hex)
            .env("LERS_NOT_AFTER", report::rfc3339(metadata.not_after));
        // `FsStore` writes the file exactly when the certificate has a credential list.
        #[cfg(feature = "mtc")]
        if matches!(bundle.credential_list(), Ok(Some(_))) {
            command.env("LERS_CREDENTIALS_PATH", store.credentials_path(name));
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let run_error = |source| DeployHookError::Run {
            hook: self.name.clone(),
            command: self.command.clone(),
            source,
        };
        let child = command.spawn().map_err(run_error)?;
        let timeout = Duration::from_secs(self.timeout_secs.get());
        let output = tokio::time::timeout(timeout, child.wait_with_output())
            .await
            .map_err(|_| DeployHookError::Timeout {
                hook: self.name.clone(),
                timeout,
            })?
            .map_err(run_error)?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(DeployHookError::Failed {
            hook: self.name.clone(),
            status: output.status,
            stderr: stderr.trim().chars().take(MAX_STDERR_CHARS).collect(),
        })
    }
}

fn stderr_suffix(stderr: &str) -> String {
    if stderr.is_empty() {
        String::new()
    } else {
        format!(": {stderr}")
    }
}

fn default_timeout_secs() -> NonZeroU64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_path() -> String {
    DEFAULT_PATH.to_owned()
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fs;

    #[cfg(feature = "mtc")]
    use lers_proto::CertificatePropertyList;
    use lers_storage::CertName;
    use rcgen::{CertificateParams, KeyPair};
    use tempfile::TempDir;
    use time::OffsetDateTime;

    use super::*;

    fn hook(script: &str, env: &[(&str, &str)], timeout_secs: u64) -> DeployHook {
        DeployHook {
            name: "test".to_owned(),
            command: PathBuf::from("/bin/sh"),
            args: vec!["-c".to_owned(), script.to_owned()],
            timeout_secs: NonZeroU64::new(timeout_secs).unwrap_or(DEFAULT_TIMEOUT_SECS),
            env: env
                .iter()
                .map(|(name, value)| ((*name).to_owned(), SecretString::from(*value)))
                .collect(),
            path: DEFAULT_PATH.to_owned(),
        }
    }

    fn bundle() -> Result<CertificateBundle, Box<dyn Error>> {
        let mut params =
            CertificateParams::new(vec!["example.com".to_owned(), "192.0.2.1".to_owned()])?;
        params.not_before = OffsetDateTime::UNIX_EPOCH;
        params.not_after = OffsetDateTime::UNIX_EPOCH + time::Duration::days(90);
        let key = KeyPair::generate()?;
        let certificate = params.self_signed(&key)?;
        Ok(CertificateBundle::try_new(
            CertName::try_new("example.com")?,
            certificate.pem(),
            SecretString::from(key.serialize_pem()),
        )?)
    }

    #[tokio::test]
    async fn hooks_see_the_new_certificate_and_only_their_own_environment()
    -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let output = dir.path().join("env.txt");
        let hook = hook(
            "env | sort > \"$OUTPUT\"",
            &[("OUTPUT", output.to_str().ok_or("path is not UTF-8")?)],
            10,
        );
        let store = FsStore::new(dir.path().join("store"));
        let tenant = AccountId::try_new("corp")?;
        let bundle = bundle()?;
        hook.run(&Deployment {
            tenant: &tenant,
            store: &store,
            bundle: &bundle,
        })
        .await?;
        let env = fs::read_to_string(&output)?;
        let current = store.certificate_path(bundle.name());
        for expected in [
            "LERS_TENANT=corp".to_owned(),
            "LERS_CERT_NAME=example.com".to_owned(),
            format!("LERS_CERT_DIR={}", current.display()),
            format!(
                "LERS_FULLCHAIN_PATH={}",
                current.join("fullchain.pem").display()
            ),
            format!(
                "LERS_PRIVKEY_PATH={}",
                current.join("privkey.pem").display()
            ),
            "LERS_SUBJECTS=example.com 192.0.2.1".to_owned(),
            format!("LERS_SERIAL={}", bundle.metadata().serial_hex),
            "LERS_NOT_AFTER=1970-04-01T00:00:00Z".to_owned(),
            format!("PATH={DEFAULT_PATH}"),
        ] {
            assert!(
                env.lines().any(|line| line == expected),
                "{expected}: {env}"
            );
        }
        let names: Vec<&str> = env
            .lines()
            .filter_map(|line| line.split_once('=').map(|(name, _)| name))
            .filter(|name| !name.starts_with("LERS_") && !["PATH", "OUTPUT"].contains(name))
            .collect();
        // Shells may define a few variables of their own, but nothing comes from the daemon.
        assert!(
            names
                .iter()
                .all(|name| ["PWD", "SHLVL", "_"].contains(name)),
            "{names:?}"
        );
        assert!(!env.contains("LERS_CREDENTIALS_PATH="), "{env}");
        Ok(())
    }

    #[cfg(feature = "mtc")]
    #[tokio::test]
    async fn hooks_see_the_credential_list_of_certificates_that_have_one()
    -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let output = dir.path().join("credentials.txt");
        let hook = hook(
            "printf '%s' \"${LERS_CREDENTIALS_PATH-unset}\" > \"$OUTPUT\"",
            &[("OUTPUT", output.to_str().ok_or("path is not UTF-8")?)],
            10,
        );
        let store = FsStore::new(dir.path().join("store"));
        let tenant = AccountId::try_new("corp")?;
        // A `trust_anchor_id` property of 32473.100, the CA ID of a Merkle Tree Certificate.
        let properties = CertificatePropertyList::from_bytes(&[
            0x00, 0x08, 0x00, 0x00, 0x00, 0x04, 0x81, 0xfd, 0x59, 0x64,
        ])?;
        let plain = bundle()?;
        let with_properties = bundle()?.with_properties(Some(properties));
        let credentials = store.credentials_path(with_properties.name());
        for (bundle, expected) in [
            (&plain, "unset"),
            (
                &with_properties,
                credentials.to_str().ok_or("path is not UTF-8")?,
            ),
        ] {
            hook.run(&Deployment {
                tenant: &tenant,
                store: &store,
                bundle,
            })
            .await?;
            assert_eq!(fs::read_to_string(&output)?, expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn failures_and_timeouts_are_reported() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let store = FsStore::new(dir.path());
        let tenant = AccountId::try_new("corp")?;
        let bundle = bundle()?;
        let deployment = Deployment {
            tenant: &tenant,
            store: &store,
            bundle: &bundle,
        };

        let error = hook("echo 'reload failed' >&2; exit 3", &[], 10)
            .run(&deployment)
            .await
            .err()
            .ok_or("the hook should fail")?;
        assert!(
            matches!(&error, DeployHookError::Failed { stderr, .. } if stderr == "reload failed"),
            "{error:?}"
        );
        assert!(error.to_string().ends_with(": reload failed"), "{error}");

        let error = hook("sleep 30", &[], 1)
            .run(&deployment)
            .await
            .err()
            .ok_or("the hook should time out")?;
        assert!(
            matches!(error, DeployHookError::Timeout { .. }),
            "{error:?}"
        );

        let mut missing = hook("", &[], 10);
        missing.command = dir.path().join("missing");
        let error = missing
            .run(&deployment)
            .await
            .err()
            .ok_or("a missing program cannot run")?;
        assert!(matches!(error, DeployHookError::Run { .. }), "{error:?}");
        Ok(())
    }
}
