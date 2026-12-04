//! Runs `lers` as a child process to test the command line end to end, without a CA.

mod common;

use std::error::Error;
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;

use lers_crypto::{KeyAlgorithm, PrivateKeyMaterial};
use lers_storage::{
    AccountId, AccountStore, CertName, CertStore, CertificateBundle, FsStore, StoredAccount,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use secrecy::SecretString;
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio_rustls::TlsAcceptor;
use url::Url;

use crate::common::{Run, TestResult, lers, path_str};

const EXAMPLE_CONFIG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/lers.example.toml"
);

/// Runs `lers` on a blocking thread, so that servers on the test's runtime keep running.
async fn lers_async(args: &[&str]) -> Result<Run, Box<dyn Error>> {
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    Ok(tokio::task::spawn_blocking(move || {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        lers(&args)
    })
    .await?)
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

/// Serves `chain` to every TLS client on a local port and returns the port's address.
async fn serve_tls(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<SocketAddr, Box<dyn Error>> {
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(stream).await;
            });
        }
    });
    Ok(address)
}

async fn save_account(store: &FsStore) -> TestResult {
    let key = PrivateKeyMaterial::generate(KeyAlgorithm::EcP256)?;
    let account = StoredAccount {
        directory: Url::parse("https://ca.test/directory")?,
        account_url: Url::parse("https://ca.test/acct/1")?,
        contact: Vec::new(),
        private_key_pem: key.to_pkcs8_pem(),
        pending_private_key_pem: None,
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
    assert_eq!(
        kinds,
        [
            "alidns",
            "cloudflare",
            "dnspod",
            "exec",
            "memory",
            "route53"
        ]
    );
}

#[test]
fn daemon_check_accepts_the_example_config() {
    let run = lers(&["daemon", "--check", "-c", EXAMPLE_CONFIG]);
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout.contains(
            "Configuration is valid (tenants: 2, certificates: 4, DNS provider instances: 2, \
             deploy hooks: 1)"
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

    // A self-signed certificate has no ARI ID, so the CA is not even contacted.
    let run = lers(&[
        "cert",
        "inspect",
        "--file",
        path_str(&path)?,
        "--server",
        "https://ca.test/directory",
    ]);
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout.contains(
            "  ARI window     unavailable: the certificate has no authority key identifier"
        ),
        "{}",
        run.stdout
    );

    // A CA bundle that cannot be read is an error, not an unavailable window.
    let missing = dir.path().join("missing.pem");
    let run = lers(&[
        "cert",
        "inspect",
        "--file",
        path_str(&path)?,
        "--server",
        "https://ca.test/directory",
        "--ca-bundle",
        path_str(&missing)?,
    ]);
    assert!(!run.success, "{}", run.stdout);
    assert!(run.stderr.contains("missing.pem"), "{}", run.stderr);
    Ok(())
}

#[tokio::test]
async fn inspect_and_renew_read_the_store() -> TestResult {
    let dir = TempDir::new()?;
    let store = FsStore::new(dir.path());
    let storage = path_str(dir.path())?;

    let run = lers(&["cert", "renew", "--storage", storage]);
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout.contains("No certificates in storage directory"),
        "{}",
        run.stdout
    );

    save_certificate(
        &store,
        "fresh.example.com",
        &["fresh.example.com"],
        Duration::days(1),
        Duration::days(90),
    )
    .await?;
    save_certificate(
        &store,
        "stale.example.com",
        &["stale.example.com"],
        Duration::days(85),
        Duration::days(90),
    )
    .await?;
    let run = lers(&["cert", "inspect", "--storage", storage]);
    assert!(run.success, "{}", run.stderr);
    let renewals: Vec<&str> = run
        .stdout
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("Renewal"))
        .map(str::trim)
        .collect();
    assert_eq!(renewals.len(), 2, "{}", run.stdout);
    assert!(
        renewals[0].starts_with("renew after ") && renewals[0].ends_with(" (local threshold)"),
        "fresh.example.com: {}",
        run.stdout
    );
    assert_eq!(
        renewals[1], "renew now (local threshold)",
        "stale.example.com: {}",
        run.stdout
    );

    // Options that contradict each other are rejected before anything else.
    let run = lers(&[
        "cert",
        "renew",
        "--challenge",
        "alpn",
        "--webroot",
        storage,
        "--storage",
        storage,
    ]);
    assert!(!run.success);
    assert!(
        run.stderr.contains("`--webroot` applies only to http-01"),
        "{}",
        run.stderr
    );

    // Renewal asks the account's CA, even for a dry run: its ARI window decides.
    let run = lers(&["cert", "renew", "--dry-run", "--storage", storage]);
    assert!(!run.success);
    assert!(
        run.stderr.contains("account `default` does not exist"),
        "{}",
        run.stderr
    );
    save_account(&store).await?;
    let run = lers(&["cert", "renew", "--dry-run", "--storage", storage]);
    assert!(!run.success);
    assert!(run.stderr.contains("ca.test"), "{}", run.stderr);
    Ok(())
}

#[test]
fn issue_and_renew_help_list_the_challenge_options() {
    let challenge_options = [
        "--http-listen",
        "--webroot",
        "--alpn-listen",
        "--dns-provider",
        "--preferred-chain",
        "--force",
    ];
    let run = lers(&["cert", "issue", "--help"]);
    assert!(run.success, "{}", run.stderr);
    for option in challenge_options {
        assert!(run.stdout.contains(option), "{}", run.stdout);
    }
    assert!(
        run.stdout.contains("[default: ec-p384]"),
        "certificate keys must default to P-384: {}",
        run.stdout
    );

    let run = lers(&["cert", "renew", "--help"]);
    assert!(run.success, "{}", run.stderr);
    for option in
        challenge_options
            .into_iter()
            .chain(["--dry-run", "--no-ari", "--days", "--key-type"])
    {
        assert!(run.stdout.contains(option), "{}", run.stdout);
    }
    assert!(
        !run.stdout.contains("[default: ec-p384]"),
        "renewed keys keep the current algorithm: {}",
        run.stdout
    );
}

#[tokio::test]
async fn issue_checks_its_inputs_before_contacting_the_ca() -> TestResult {
    let dir = TempDir::new()?;
    let store = FsStore::new(dir.path());
    let storage = path_str(dir.path())?;

    let run = lers(&["cert", "issue", "-d", "*.example.com", "--storage", storage]);
    assert!(!run.success);
    assert!(
        run.stderr.contains("can only be validated with dns-01"),
        "{}",
        run.stderr
    );

    let run = lers(&[
        "cert",
        "issue",
        "-d",
        "example.com",
        "--challenge",
        "alpn",
        "--webroot",
        storage,
        "--storage",
        storage,
    ]);
    assert!(!run.success);
    assert!(
        run.stderr.contains("`--webroot` applies only to http-01"),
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

    save_account(&store).await?;
    // The port is taken, so the server cannot start; the CA at ca.test is never contacted.
    let taken = TcpListener::bind("127.0.0.1:0")?;
    let address = taken.local_addr()?.to_string();
    let run = lers(&[
        "cert",
        "issue",
        "-d",
        "example.com",
        "--http-listen",
        &address,
        "--storage",
        storage,
    ]);
    assert!(!run.success);
    assert!(
        run.stderr
            .contains("failed to start the http-01 challenge server"),
        "{}",
        run.stderr
    );
    assert!(
        run.stderr
            .contains(&format!("failed to listen on {address}")),
        "{}",
        run.stderr
    );

    // DNS-01 needs no listener, so this one gets as far as the unreachable CA.
    let run = lers(&[
        "cert",
        "issue",
        "-d",
        "dns.example.com",
        "--challenge",
        "dns",
        "--dns-provider",
        "memory",
        "--storage",
        storage,
    ]);
    assert!(!run.success);
    assert!(run.stderr.contains("ca.test"), "{}", run.stderr);

    save_certificate(
        &store,
        "example.com",
        &["example.com"],
        Duration::days(1),
        Duration::days(90),
    )
    .await?;
    let run = lers(&["cert", "issue", "-d", "example.com", "--storage", storage]);
    assert!(!run.success);
    assert!(
        run.stderr
            .contains("certificate `example.com` already exists"),
        "{}",
        run.stderr
    );
    assert!(run.stderr.contains("--force"), "{}", run.stderr);
    Ok(())
}

#[tokio::test]
async fn issue_reads_dns_provider_settings_from_files() -> TestResult {
    let dir = TempDir::new()?;
    let store = FsStore::new(dir.path());
    let storage = path_str(dir.path())?;
    save_account(&store).await?;
    let token = dir.path().join("token");
    let dns_config = dir.path().join("dns.toml");
    fs::write(
        &dns_config,
        format!(
            "command = \"/bin/true\"\n[env]\nAPI_TOKEN_file = {}\n",
            toml::Value::String(path_str(&token)?.to_owned())
        ),
    )?;
    let args = [
        "cert",
        "issue",
        "-d",
        "dns.example.com",
        "--challenge",
        "dns",
        "--dns-provider",
        "exec",
        "--dns-config",
        path_str(&dns_config)?,
        "--storage",
        storage,
    ];

    // A credential file that cannot be read stops the command before the CA is contacted.
    let run = lers(&args);
    assert!(!run.success);
    assert!(run.stderr.contains("API_TOKEN_file"), "{}", run.stderr);
    assert!(
        run.stderr.contains("No such file or directory"),
        "{}",
        run.stderr
    );
    assert!(!run.stderr.contains("ca.test"), "{}", run.stderr);

    // With the file in place, the provider builds and the command gets as far as the
    // unreachable CA.
    fs::write(&token, "s3cr3t-token\n")?;
    let run = lers(&args);
    assert!(!run.success);
    assert!(run.stderr.contains("ca.test"), "{}", run.stderr);
    assert!(!run.stderr.contains("s3cr3t-token"), "{}", run.stderr);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn inspect_shows_the_chain_a_tls_server_presents() -> TestResult {
    let root_key = KeyPair::generate()?;
    let mut root_params = CertificateParams::new(Vec::<String>::new())?;
    root_params
        .distinguished_name
        .push(DnType::CommonName, "lers test root");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root = root_params.self_signed(&root_key)?;
    let leaf_key = KeyPair::generate()?;
    let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".to_owned()])?;
    // The authority key identifier makes up the certificate's ARI ID.
    leaf_params.use_authority_key_identifier_extension = true;
    let leaf = leaf_params.signed_by(&leaf_key, &Issuer::new(root_params, root_key))?;
    let address = serve_tls(
        vec![leaf.der().clone(), root.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
    .await?;
    let remote = address.to_string();

    let run = lers_async(&["cert", "inspect", "--remote", &remote]).await?;
    assert!(run.success, "{}", run.stderr);
    for line in [
        remote.as_str(),
        "  Subjects       127.0.0.1",
        "  Chain          2 certificates",
    ] {
        assert!(run.stdout.contains(line), "{}", run.stdout);
    }
    assert!(
        run.stdout.contains("  Trusted        no: "),
        "the system trust store does not know the test root: {}",
        run.stdout
    );

    let dir = TempDir::new()?;
    let bundle = dir.path().join("root.pem");
    fs::write(&bundle, root.pem())?;
    let run = lers_async(&[
        "cert",
        "inspect",
        "--remote",
        &remote,
        "--ca-bundle",
        path_str(&bundle)?,
    ])
    .await?;
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout.contains("  Trusted        yes ("),
        "{}",
        run.stdout
    );

    let closed = TcpListener::bind("127.0.0.1:0")?.local_addr()?.to_string();
    // A CA that cannot be reached is reported in the output; the chain is still shown.
    let run = lers_async(&[
        "cert",
        "inspect",
        "--remote",
        &remote,
        "--server",
        &format!("https://{closed}/dir"),
        "--ca-bundle",
        path_str(&bundle)?,
    ])
    .await?;
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout.contains("  ARI window     unavailable: "),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains("  Trusted        yes ("),
        "{}",
        run.stdout
    );

    let run = lers_async(&["cert", "inspect", "--remote", &closed]).await?;
    assert!(!run.success);
    assert!(
        run.stderr
            .contains(&format!("failed to connect to {closed}")),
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
