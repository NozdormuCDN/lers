//! End-to-end tests of the `lers` binary against a real Pebble instance, ignored by default.
//!
//! They need the setup of `crates/lers-core/tests/pebble.rs`: Pebble from
//! `docker-compose.pebble.yml`, with its minica root copied to `crates/lers-core/tests/fixtures`.
//! Pebble validates against the standalone servers that `lers cert issue` and `lers daemon` start
//! on Pebble's validation ports 5002 and 5001. It reaches this host at the compose network's gateway,
//! 10.30.50.1, on Linux; with Docker Desktop, set `LERS_PEBBLE_HOST_IP` to the address of
//! `host.docker.internal` instead, usually 192.168.65.254.

mod common;

use std::env::{self, VarError};
use std::error::Error;
use std::fs::{self, File};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use lers_crypto::{KeyAlgorithm, PrivateKeyMaterial};
use lers_storage::{AccountId, AccountStore, FsStore, StoredAccount};
use secrecy::ExposeSecret;
use tempfile::TempDir;

use crate::common::{Run, TestResult, lers, path_str};

/// Pebble's root certificate, which also issued the certificate of its ACME server.
const MINICA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../lers-core/tests/fixtures/pebble.minica.pem"
);
/// Environment variable that overrides the address at which Pebble reaches this host.
const HOST_IP_VARIABLE: &str = "LERS_PEBBLE_HOST_IP";
/// Gateway of the compose network, at which containers reach the host on Linux.
const DEFAULT_HOST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 30, 50, 1));
/// How long to wait for the daemon to get something done.
const DAEMON_TIMEOUT: Duration = Duration::from_secs(120);
/// How often to look at the daemon's progress.
const POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Serializes the tests, which all answer Pebble's validation requests on the same ports, when
/// they run as threads of one process, as `cargo test` runs them. cargo-nextest runs each test in
/// its own process and serializes them with the `pebble` test group of `.config/nextest.toml`.
static VALIDATION_PORTS: Mutex<()> = Mutex::new(());

/// Returns the address at which Pebble reaches servers on this host.
#[expect(
    clippy::disallowed_methods,
    reason = "the ban covers library code; this test-only knob selects the Docker environment"
)]
fn host_ip() -> Result<IpAddr, Box<dyn Error>> {
    match env::var(HOST_IP_VARIABLE) {
        Ok(address) => Ok(address
            .parse()
            .map_err(|error| format!("{HOST_IP_VARIABLE}={address}: {error}"))?),
        Err(VarError::NotPresent) => Ok(DEFAULT_HOST_IP),
        Err(error) => Err(format!("{HOST_IP_VARIABLE}: {error}").into()),
    }
}

/// Returns the value of the line with this label in a certificate summary, such as
/// `Serial number`.
fn field<'summary>(summary: &'summary str, label: &str) -> Option<&'summary str> {
    summary
        .lines()
        .find_map(|line| line.trim_start().strip_prefix(label))
        .map(str::trim)
}

/// Returns the value of the `Serial number` line of a certificate summary.
fn serial(summary: &str) -> Option<&str> {
    field(summary, "Serial number")
}

#[test]
#[ignore = "requires Pebble: docker compose -f docker-compose.pebble.yml up -d"]
fn pebble_issues_renews_and_inspects_with_the_cli() -> TestResult {
    let _ports = VALIDATION_PORTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let dir = TempDir::new()?;
    let storage = path_str(dir.path())?;
    let run = lers(&[
        "account",
        "register",
        "--server",
        "pebble",
        "--accept-tos",
        "--ca-bundle",
        MINICA,
        "--storage",
        storage,
    ]);
    assert!(run.success, "{}", run.stderr);

    // An IP address needs no DNS record; the certificate is named after it.
    let host = host_ip()?.to_string();
    let run = lers(&[
        "cert",
        "issue",
        "-d",
        &host,
        "--http-listen",
        "[::]:5002",
        "--ca-bundle",
        MINICA,
        "--storage",
        storage,
    ]);
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout.contains(&format!("Certificate `{host}` issued")),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains(&format!("  Subjects       {host}\n")),
        "{}",
        run.stdout
    );
    let first_serial = serial(&run.stdout).ok_or("no serial number")?.to_owned();

    let alpn = [
        "cert",
        "issue",
        "-d",
        &host,
        "--challenge",
        "alpn",
        "--alpn-listen",
        "0.0.0.0:5001",
        "--ca-bundle",
        MINICA,
        "--storage",
        storage,
    ];
    let run = lers(&alpn);
    assert!(
        !run.success,
        "an existing certificate must not be replaced unasked"
    );
    assert!(run.stderr.contains("already exists"), "{}", run.stderr);
    let run = lers(&[&alpn[..], &["--force"]].concat());
    assert!(run.success, "{}", run.stderr);
    let second_serial = serial(&run.stdout).ok_or("no serial number")?.to_owned();
    assert_ne!(first_serial, second_serial);

    let run = lers(&["cert", "inspect", "-n", &host, "--storage", storage]);
    assert!(run.success, "{}", run.stderr);
    assert_eq!(serial(&run.stdout), Some(second_serial.as_str()));
    let third_serial = renew_with_the_cli(&host, storage, &run.stdout)?;
    assert_ne!(second_serial, third_serial);
    let run = lers(&["cert", "inspect", "-n", &host, "--storage", storage]);
    assert!(run.success, "{}", run.stderr);
    assert_eq!(serial(&run.stdout), Some(third_serial.as_str()));

    inspect_the_ari_window_of_a_file(
        &dir.path()
            .join("certificates")
            .join(&host)
            .join("current")
            .join("fullchain.pem"),
    )?;

    let run = lers(&[
        "cert",
        "inspect",
        "--remote",
        "localhost:14000",
        "--ca-bundle",
        MINICA,
    ]);
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout.contains("  Trusted        yes ("),
        "{}",
        run.stdout
    );
    Ok(())
}

/// Renews the certificate named `host`, whose `cert inspect` summary is `summary`: `cert renew`
/// leaves it alone while the CA's ARI window says it is not due, and `--force` replaces it,
/// naming it in the order. Returns the serial number of the new certificate.
fn renew_with_the_cli(host: &str, storage: &str, summary: &str) -> Result<String, Box<dyn Error>> {
    let ari_id = field(summary, "ARI ID").ok_or("no ARI ID")?;
    let renew = [
        "cert",
        "renew",
        "--http-listen",
        "[::]:5002",
        "--ca-bundle",
        MINICA,
        "--storage",
        storage,
    ];
    let run = lers(&[&renew[..], &["--dry-run"]].concat());
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout.starts_with(&format!("{host}  renew after ")),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains(" (CA's ARI suggested window)"),
        "{}",
        run.stdout
    );
    let run = lers(&renew);
    assert!(run.success, "{}", run.stderr);
    assert!(!run.stdout.contains("renewed"), "{}", run.stdout);

    let run = lers(&[&renew[..], &["--force"]].concat());
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout
            .contains(&format!("Certificate `{host}` renewed")),
        "{}",
        run.stdout
    );
    assert!(
        run.stderr.contains(ari_id),
        "the order must name the certificate it replaces: {}",
        run.stderr
    );
    assert!(
        field(&run.stdout, "Renewal")
            .is_some_and(|renewal| renewal.ends_with(" (CA's ARI suggested window)")),
        "the new certificate's ARI window is fetched right away: {}",
        run.stdout
    );
    Ok(serial(&run.stdout).ok_or("no serial number")?.to_owned())
}

/// Inspects the certificate file `chain`, fetching its ARI window from Pebble without an account.
fn inspect_the_ari_window_of_a_file(chain: &Path) -> TestResult {
    let run = lers(&[
        "cert",
        "inspect",
        "--file",
        path_str(chain)?,
        "--server",
        "pebble",
        "--ca-bundle",
        MINICA,
    ]);
    assert!(run.success, "{}", run.stderr);
    assert!(
        field(&run.stdout, "ARI window").is_some_and(|window| window.contains(" to ")),
        "{}",
        run.stdout
    );
    assert!(
        field(&run.stdout, "Renewal")
            .is_some_and(|renewal| renewal.ends_with(" (CA's ARI suggested window)")),
        "{}",
        run.stdout
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires Pebble: docker compose -f docker-compose.pebble.yml up -d"]
async fn pebble_updates_the_contact_and_rolls_over_the_key_with_the_cli() -> TestResult {
    let dir = TempDir::new()?;
    let storage = path_str(dir.path())?;
    let account = |args: &[&str]| {
        lers(
            &[
                &["account"],
                args,
                &["--ca-bundle", MINICA, "--storage", storage],
            ]
            .concat(),
        )
    };
    let account_key = |summary: &str| field(summary, "Account key").map(str::to_owned);
    let contact = "mailto:pki@example.com, mailto:security@example.org";
    let run = account(&[
        "register",
        "--server",
        "pebble",
        "--accept-tos",
        "-m",
        "ops@example.com",
    ]);
    assert!(run.success, "{}", run.stderr);
    let run = account(&[
        "update",
        "-m",
        "pki@example.com",
        "-m",
        "security@example.org",
    ]);
    assert!(run.success, "{}", run.stderr);
    assert_eq!(field(&run.stdout, "Contact"), Some(contact));

    let run = account(&["info"]);
    assert!(run.success, "{}", run.stderr);
    let old_key = account_key(&run.stdout).ok_or("no account key")?;
    let store = FsStore::new(dir.path());
    let id = AccountId::try_new("default")?;
    let before = store.load_account(&id).await?.ok_or("no saved account")?;
    let run = account(&["key-rollover", "--key-type", "ec-p384"]);
    assert!(run.success, "{}", run.stderr);
    let after = store.load_account(&id).await?.ok_or("no saved account")?;
    assert!(after.pending_private_key_pem.is_none());
    let run = account(&["info"]);
    assert!(run.success, "{}", run.stderr);
    let new_key = account_key(&run.stdout).ok_or("no account key")?;
    assert_ne!(new_key, old_key);
    assert!(new_key.starts_with("ec-p384 "), "{new_key}");
    assert_eq!(field(&run.stdout, "Contact"), Some(contact));

    // An interrupted rollover leaves a pending key, which the next command keeps if the CA
    // switched to it, and drops if the CA never saw it.
    let unknown = PrivateKeyMaterial::generate(KeyAlgorithm::EcP256)?.to_pkcs8_pem();
    let interrupted = [
        (
            StoredAccount {
                pending_private_key_pem: Some(after.private_key_pem.clone()),
                ..before
            },
            "key rollover took effect",
        ),
        (
            StoredAccount {
                pending_private_key_pem: Some(unknown),
                ..after.clone()
            },
            "key rollover did not take effect",
        ),
    ];
    for (saved, log) in interrupted {
        store.save_account(&id, &saved).await?;
        let run = account(&["info"]);
        assert!(run.success, "{}", run.stderr);
        assert!(run.stderr.contains(log), "{}", run.stderr);
        assert_eq!(account_key(&run.stdout).as_ref(), Some(&new_key));
        let resolved = store.load_account(&id).await?.ok_or("no saved account")?;
        assert_eq!(
            resolved.private_key_pem.expose_secret(),
            after.private_key_pem.expose_secret()
        );
        assert!(resolved.pending_private_key_pem.is_none());
    }

    let run = account(&["update", "--no-email"]);
    assert!(run.success, "{}", run.stderr);
    assert_eq!(field(&run.stdout, "Contact"), Some("-"));
    let run = account(&["deactivate", "--yes"]);
    assert!(run.success, "{}", run.stderr);
    Ok(())
}

/// Pebble verifies the ML-DSA signatures of an account's requests, finds the thumbprint of its
/// `AKP` JWK in the HTTP-01 key authorization, issues a certificate for an ML-DSA key, and
/// accepts a rollover whose inner JWS the new ML-DSA key signs.
#[cfg(feature = "ml-dsa")]
#[tokio::test]
#[ignore = "requires Pebble: docker compose -f docker-compose.pebble.yml up -d"]
async fn pebble_accepts_ml_dsa_account_and_certificate_keys_with_the_cli() -> TestResult {
    use lers_storage::{CertName, CertStore as _};

    let dir = TempDir::new()?;
    let storage = path_str(dir.path())?;
    let account = |args: &[&str]| {
        lers(
            &[
                &["account"],
                args,
                &["--ca-bundle", MINICA, "--storage", storage],
            ]
            .concat(),
        )
    };
    let run = account(&[
        "register",
        "--server",
        "pebble",
        "--accept-tos",
        "--key-type",
        "ml-dsa-65",
    ]);
    assert!(run.success, "{}", run.stderr);
    let run = account(&["info"]);
    assert!(run.success, "{}", run.stderr);
    assert!(
        field(&run.stdout, "Account key").is_some_and(|key| key.starts_with("ml-dsa-65 ")),
        "{}",
        run.stdout
    );

    let host = host_ip()?.to_string();
    {
        let _ports = VALIDATION_PORTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let run = lers(&[
            "cert",
            "issue",
            "-d",
            &host,
            "--key-type",
            "ml-dsa-44",
            "--http-listen",
            "[::]:5002",
            "--ca-bundle",
            MINICA,
            "--storage",
            storage,
        ]);
        assert!(run.success, "{}", run.stderr);
    }
    let bundle = FsStore::new(dir.path())
        .load_certificate(&CertName::try_new(&host)?)
        .await?
        .ok_or("no saved certificate")?;
    let key = PrivateKeyMaterial::from_pkcs8_pem(bundle.private_key_pem())?;
    assert_eq!(key.algorithm(), KeyAlgorithm::MlDsa44);

    let run = account(&["key-rollover", "--key-type", "ml-dsa-87"]);
    assert!(run.success, "{}", run.stderr);
    let run = account(&["info"]);
    assert!(run.success, "{}", run.stderr);
    assert!(
        field(&run.stdout, "Account key").is_some_and(|key| key.starts_with("ml-dsa-87 ")),
        "{}",
        run.stdout
    );

    let run = lers(&[
        "cert",
        "revoke",
        "-n",
        &host,
        "--yes",
        "--ca-bundle",
        MINICA,
        "--storage",
        storage,
    ]);
    assert!(run.success, "{}", run.stderr);
    Ok(())
}

#[test]
#[ignore = "requires Pebble: docker compose -f docker-compose.pebble.yml up -d"]
fn pebble_daemon_registers_issues_deploys_and_resumes() -> TestResult {
    let _ports = VALIDATION_PORTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let dir = TempDir::new()?;
    let storage = dir.path().join("storage");
    let deployed = dir.path().join("deployed");
    let config = dir.path().join("lers.toml");
    fs::write(
        &config,
        format!(
            r#"[daemon]
storage = "{storage}"
http_listen = "[::]:5002"

[[deploy_hook]]
name = "record"
command = "/bin/sh"
args = ["-c", 'printf "%s %s" "$LERS_CERT_NAME" "$LERS_SERIAL" > "$DEPLOYED"']
env = {{ DEPLOYED = "{deployed}" }}

[[tenant]]
name = "corp"
directory = "pebble"
ca_bundle = "{MINICA}"
contact = ["mailto:ops@example.com"]
terms_of_service = "agreed"

[[tenant.certificate]]
name = "daemon"
subjects = ["{host}"]
challenge = "http-01"
deploy_hook = "record"
"#,
            storage = path_str(&storage)?,
            deployed = path_str(&deployed)?,
            host = host_ip()?,
        ),
    )?;

    // The first run registers the account, issues the certificate and deploys it.
    let mut daemon = DaemonProcess::spawn(&config, dir.path().join("first.log"))?;
    daemon.wait_for("the deploy hook to run", |_| {
        fs::read_to_string(&deployed).is_ok_and(|deployment| !deployment.is_empty())
    })?;
    let log = daemon.stop()?;
    for expected in [
        "account registered and saved",
        "trigger=\"certificate missing\"",
        "certificate renewed and saved",
        "fetched the CA's ARI suggested window",
    ] {
        assert!(log.contains(expected), "{expected}: {log}");
    }
    let deployment = fs::read_to_string(&deployed)?;
    let (name, deployed_serial) = deployment
        .split_once(' ')
        .ok_or("the deploy hook should record the name and the serial number")?;
    assert_eq!(name, "daemon");
    let run = lers(&[
        "cert",
        "inspect",
        "-n",
        "daemon",
        "--storage",
        path_str(&storage)?,
    ]);
    assert!(run.success, "{}", run.stderr);
    assert_eq!(serial(&run.stdout), Some(deployed_serial), "{}", run.stdout);

    // After a restart, the daemon restores the account and keeps the valid certificate.
    let mut daemon = DaemonProcess::spawn(&config, dir.path().join("second.log"))?;
    daemon.wait_for("the renewal to be scheduled", |log| {
        log.contains("renewal scheduled")
    })?;
    let log = daemon.stop()?;
    assert!(log.contains("account restored"), "{log}");
    assert!(log.contains("CA's ARI suggested window"), "{log}");
    assert!(!log.contains("renewing the certificate"), "{log}");
    assert_eq!(
        fs::read_to_string(&deployed)?,
        deployment,
        "the deploy hook runs only for new certificates"
    );
    Ok(())
}

#[test]
#[ignore = "requires Pebble: docker compose -f docker-compose.pebble.yml up -d"]
fn pebble_daemon_follows_key_rollovers_and_contact_changes() -> TestResult {
    let dir = TempDir::new()?;
    let storage = dir.path().join("storage");
    let config = dir.path().join("lers.toml");
    // Without certificates, each round of the daemon only connects the account.
    let write_config = |contact: &str| -> TestResult {
        fs::write(
            &config,
            format!(
                r#"[daemon]
storage = "{storage}"
check_interval_secs = 1

[[tenant]]
name = "corp"
directory = "pebble"
ca_bundle = "{MINICA}"
contact = ["{contact}"]
terms_of_service = "agreed"
"#,
                storage = path_str(&storage)?,
            ),
        )?;
        Ok(())
    };
    let account = |args: &[&str]| -> Result<Run, Box<dyn Error>> {
        Ok(lers_when_unlocked(
            &[
                &["account"],
                args,
                &[
                    "-a",
                    "corp",
                    "--ca-bundle",
                    MINICA,
                    "--storage",
                    path_str(&storage)?,
                ],
            ]
            .concat(),
        ))
    };
    write_config("mailto:ops@example.com")?;
    let mut daemon = DaemonProcess::spawn(&config, dir.path().join("first.log"))?;
    daemon.wait_for("the account to be registered", |log| {
        log.contains("account registered and saved")
    })?;
    daemon.stop()?;

    // After a restart, the account gets the contact of the configuration.
    write_config("mailto:security@example.com")?;
    let mut daemon = DaemonProcess::spawn(&config, dir.path().join("second.log"))?;
    daemon.wait_for("the contact to be updated", |log| {
        log.contains("updated the account's contact from the configuration")
    })?;

    // A key rollover takes effect in the next round of the running daemon, without a reload.
    let run = account(&["key-rollover"])?;
    assert!(run.success, "{}", run.stderr);
    daemon.wait_for("the daemon to connect with the new key", |log| {
        log.split_once("the saved account changed")
            .is_some_and(|(_, after)| after.contains("account restored"))
    })?;
    let log = daemon.stop()?;
    assert!(!log.contains("cannot"), "{log}");

    let run = account(&["info"])?;
    assert!(run.success, "{}", run.stderr);
    assert_eq!(
        field(&run.stdout, "Contact"),
        Some("mailto:security@example.com"),
        "{}",
        run.stdout
    );
    Ok(())
}

/// Runs `lers` like [`lers`], and again while a round of a running daemon holds the storage
/// lock.
fn lers_when_unlocked(args: &[&str]) -> Run {
    let mut run = lers(args);
    for _ in 0..50 {
        if run.success || !run.stderr.contains("lers::storage::locked") {
            break;
        }
        thread::sleep(POLL_INTERVAL);
        run = lers(args);
    }
    run
}

/// A running `lers daemon`, whose standard error goes to a log file. Dropping it kills the
/// daemon, so that a failed test does not leave it running.
struct DaemonProcess {
    child: Child,
    log: PathBuf,
}

impl DaemonProcess {
    /// Starts `lers daemon` with an empty environment.
    fn spawn(config: &Path, log: PathBuf) -> Result<Self, Box<dyn Error>> {
        let child = Command::new(env!("CARGO_BIN_EXE_lers"))
            .args(["daemon", "--config", path_str(config)?])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(File::create(&log)?)
            .spawn()?;
        Ok(Self { child, log })
    }

    /// Waits until `done` holds for the log, and fails if the daemon exits first or the wait
    /// times out.
    fn wait_for(&mut self, what: &str, done: impl Fn(&str) -> bool) -> TestResult {
        let deadline = Instant::now() + DAEMON_TIMEOUT;
        loop {
            let log = fs::read_to_string(&self.log)?;
            if done(&log) {
                return Ok(());
            }
            if let Some(status) = self.child.try_wait()? {
                return Err(format!("the daemon exited ({status}) before {what}:\n{log}").into());
            }
            if Instant::now() > deadline {
                return Err(format!("timed out waiting for {what}:\n{log}").into());
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    /// Sends SIGTERM, waits for the daemon to exit successfully and returns its log.
    fn stop(&mut self) -> Result<String, Box<dyn Error>> {
        let killed = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()?;
        if !killed.success() {
            return Err(format!("kill -TERM failed ({killed})").into());
        }
        let deadline = Instant::now() + DAEMON_TIMEOUT;
        let status = loop {
            if let Some(status) = self.child.try_wait()? {
                break status;
            }
            if Instant::now() > deadline {
                return Err("the daemon did not stop".into());
            }
            thread::sleep(POLL_INTERVAL);
        };
        let log = fs::read_to_string(&self.log)?;
        if status.success() {
            Ok(log)
        } else {
            Err(format!("the daemon failed ({status}):\n{log}").into())
        }
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            // Errors are moot here: the test has failed already.
            self.child.kill().ok();
            self.child.wait().ok();
        }
    }
}
