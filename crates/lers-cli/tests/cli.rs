//! Runs `lers` as a child process to test the command line end to end. The child's environment is
//! cleared, which also proves that the program does not depend on any environment variable.

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use lers_crypto::{KeyAlgorithm, PrivateKeyMaterial};
use lers_storage::{
    AccountId, AccountStore, CertName, CertStore, CertificateBundle, FsStore, StoredAccount,
};
use rcgen::{CertificateParams, KeyPair};
use secrecy::SecretString;
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use url::Url;

type TestResult = Result<(), Box<dyn Error>>;

const EXAMPLE_CONFIG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/lers.example.toml"
);

/// Runs `lers` and returns its exit status and output.
#[expect(
    clippy::expect_used,
    reason = "failing to start the program under test fails the test"
)]
fn lers(args: &[&str]) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_lers"))
        .args(args)
        .env_clear()
        .output()
        .expect("failed to start lers");
    Run::from(output)
}

struct Run {
    success: bool,
    stdout: String,
    stderr: String,
}

impl From<Output> for Run {
    fn from(output: Output) -> Self {
        Self {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

fn path_str(path: &Path) -> Result<&str, Box<dyn Error>> {
    path.to_str()
        .ok_or_else(|| "temporary path is not UTF-8".into())
}

/// Generates a self-signed certificate chain PEM and a private key PEM, valid for
/// `[now - age, now - age + lifetime]`.
fn certificate(
    subjects: &[&str],
    age: Duration,
    lifetime: Duration,
) -> Result<(String, SecretString), Box<dyn Error>> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(
        subjects
            .iter()
            .map(|subject| (*subject).to_owned())
            .collect::<Vec<_>>(),
    )?;
    let not_before = OffsetDateTime::now_utc() - age;
    params.not_before = not_before;
    params.not_after = not_before + lifetime;
    let chain = params.self_signed(&key)?.pem();
    Ok((chain, SecretString::from(key.serialize_pem())))
}

async fn save_certificate(
    store: &FsStore,
    name: &str,
    subjects: &[&str],
    age: Duration,
    lifetime: Duration,
) -> TestResult {
    let (chain, key) = certificate(subjects, age, lifetime)?;
    let bundle = CertificateBundle::try_new(CertName::try_new(name)?, chain, key)?;
    store.save_certificate(&bundle).await?;
    Ok(())
}

async fn save_account(store: &FsStore) -> TestResult {
    let key = PrivateKeyMaterial::generate(KeyAlgorithm::EcP256)?;
    let account = StoredAccount {
        directory: Url::parse("https://ca.test/directory")?,
        account_url: Url::parse("https://ca.test/acct/1")?,
        contact: Vec::new(),
        private_key_pem: key.to_pkcs8_pem(),
        created_at: OffsetDateTime::now_utc(),
    };
    store
        .save_account(&AccountId::try_new("default")?, &account)
        .await?;
    Ok(())
}

#[test]
fn help_lists_every_command() {
    let run = lers(&["--help"]);
    assert!(run.success, "{}", run.stderr);
    for command in ["cert", "account", "dns", "daemon"] {
        assert!(run.stdout.contains(command), "{}", run.stdout);
    }
    let run = lers(&["daemon", "--help"]);
    assert!(run.success, "{}", run.stderr);
    assert!(run.stdout.contains("--config"), "{}", run.stdout);
    assert!(run.stdout.contains("--check"), "{}", run.stdout);
}

#[test]
fn dns_list_shows_builtin_providers() {
    let run = lers(&["dns", "list"]);
    assert!(run.success, "{}", run.stderr);
    let kinds: Vec<&str> = run
        .stdout
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert_eq!(kinds, ["exec", "memory"]);
}

#[test]
fn daemon_check_accepts_the_example_config() {
    let run = lers(&["daemon", "--check", "-c", EXAMPLE_CONFIG]);
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout.contains(
            "Configuration is valid (tenants: 2, certificates: 3, DNS provider instances: 1)"
        ),
        "{}",
        run.stdout
    );
    assert!(
        !run.stdout.contains("replace-me"),
        "summary must not print credentials"
    );
}

#[test]
fn daemon_check_points_at_the_offending_line_without_echoing_it() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("lers.toml");
    fs::write(
        &path,
        "[daemon]\nstorage = \"/var/lib/lers\"\napi_token = \"hunter2\"\n",
    )?;
    let run = lers(&["daemon", "--check", "-c", path_str(&path)?]);
    assert!(!run.success);
    assert!(run.stderr.contains("line 3, column"), "{}", run.stderr);
    assert!(run.stderr.contains("api_token"), "{}", run.stderr);
    assert!(
        !run.stderr.contains("hunter2"),
        "error message must not echo the configuration text"
    );
    Ok(())
}

#[test]
fn inspect_reads_a_pem_file_offline() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("fullchain.pem");
    let (chain, _) = certificate(
        &["example.com", "www.example.com"],
        Duration::days(10),
        Duration::days(90),
    )?;
    fs::write(&path, chain)?;
    let run = lers(&["cert", "inspect", "--file", path_str(&path)?]);
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout.contains("example.com, www.example.com"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains("(79 days left)") || run.stdout.contains("(80 days left)"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout
            .lines()
            .any(|line| line.contains("renew after ") && line.ends_with(" (local threshold)")),
        "{}",
        run.stdout
    );
    Ok(())
}

#[tokio::test]
async fn inspect_and_renew_read_the_store() -> TestResult {
    let dir = TempDir::new()?;
    let store = FsStore::new(dir.path());
    let storage = path_str(dir.path())?;
    save_certificate(
        &store,
        "fresh.example.com",
        &["fresh.example.com"],
        Duration::days(1),
        Duration::days(90),
    )
    .await?;

    let run = lers(&["cert", "inspect", "--storage", storage]);
    assert!(run.success, "{}", run.stderr);
    assert!(run.stdout.contains("fresh.example.com"), "{}", run.stdout);

    let run = lers(&["cert", "renew", "--storage", storage]);
    assert!(run.success, "{}", run.stderr);
    assert!(run.stdout.contains("renew after "), "{}", run.stdout);

    save_certificate(
        &store,
        "stale.example.com",
        &["stale.example.com"],
        Duration::days(85),
        Duration::days(90),
    )
    .await?;
    let run = lers(&["cert", "renew", "--storage", storage, "--days", "30"]);
    assert!(
        !run.success,
        "must not pretend renewal succeeded while a certificate is due"
    );
    assert!(
        run.stdout
            .contains("stale.example.com  renew now (local threshold)"),
        "{}",
        run.stdout
    );
    assert!(
        run.stderr
            .contains("renewal issuance is not implemented yet"),
        "{}",
        run.stderr
    );
    Ok(())
}

#[tokio::test]
async fn issue_validates_inputs_before_reporting_not_implemented() -> TestResult {
    let dir = TempDir::new()?;
    let storage = path_str(dir.path())?;

    let run = lers(&["cert", "issue", "-d", "*.example.com", "--storage", storage]);
    assert!(!run.success);
    assert!(
        run.stderr.contains("can only be validated with dns-01"),
        "{}",
        run.stderr
    );

    let run = lers(&["cert", "issue", "-d", "example.com", "--storage", storage]);
    assert!(!run.success);
    assert!(
        run.stderr.contains("account `default` does not exist"),
        "{}",
        run.stderr
    );

    save_account(&FsStore::new(dir.path())).await?;
    let run = lers(&[
        "cert",
        "issue",
        "-d",
        "example.com",
        "-d",
        "*.example.com",
        "--challenge",
        "dns",
        "--dns-provider",
        "memory",
        "--storage",
        storage,
    ]);
    assert!(!run.success);
    assert!(run.stdout.contains("Issuance plan"), "{}", run.stdout);
    assert!(
        run.stdout.contains("dns-01 (DNS provider memory)"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.lines().any(|line| {
            line.trim_start().starts_with("Key algorithm") && line.ends_with(" ec-p384")
        }),
        "certificate keys must default to P-384: {}",
        run.stdout
    );
    assert!(
        run.stderr
            .contains("the full issuance flow is not implemented yet"),
        "{}",
        run.stderr
    );
    assert!(
        run.stderr.contains("planned for a future release"),
        "{}",
        run.stderr
    );
    Ok(())
}

#[test]
fn destructive_commands_require_confirmation() -> TestResult {
    let dir = TempDir::new()?;
    let storage = path_str(dir.path())?;
    for args in [
        vec!["account", "deactivate", "--storage", storage],
        vec!["cert", "revoke", "-n", "example.com", "--storage", storage],
    ] {
        let run = lers(&args);
        assert!(!run.success);
        assert!(run.stderr.contains("--yes"), "{}", run.stderr);
    }
    Ok(())
}
