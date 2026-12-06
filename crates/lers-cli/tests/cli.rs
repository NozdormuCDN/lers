//! Runs `lers` as a child process to test the command line end to end, without a CA.

mod common;

use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, mpsc};
use std::thread;

use lers_crypto::{KeyAlgorithm, PrivateKeyMaterial};
use lers_dns::ProviderRegistry;
use lers_proto::RenewalInfo;
use lers_storage::{
    AccountId, AccountStore, CertName, CertStore, CertificateBundle, FsStore, RenewalFailure,
    RenewalState, RenewalStateStore, StoredAccount,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use secrecy::SecretString;
use tempfile::TempDir;
use time::format_description::well_known::Rfc3339;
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

/// Starts a proxy on a thread that refuses every request. Returns the proxy's URL and a receiver
/// of the head of each request it gets.
fn refusing_proxy() -> Result<(String, mpsc::Receiver<String>), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}", listener.local_addr()?);
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                return;
            };
            let mut head = Vec::new();
            let mut buffer = [0; 1024];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => head.extend_from_slice(&buffer[..read]),
                }
            }
            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
            if sender
                .send(String::from_utf8_lossy(&head).into_owned())
                .is_err()
            {
                return;
            }
        }
    });
    Ok((url, receiver))
}

/// Formats a time as `cert inspect` shows it.
fn rfc3339(at: OffsetDateTime) -> Result<String, Box<dyn Error>> {
    Ok(at.replace_nanosecond(0)?.format(&Rfc3339)?)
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
    let builtin: Vec<&str> = ProviderRegistry::with_builtin_providers()
        .providers()
        .map(|meta| meta.kind)
        .collect();
    assert_eq!(kinds, builtin);
}

#[test]
fn dns_info_shows_the_settings_of_a_kind_or_an_alias() {
    for meta in ProviderRegistry::with_builtin_providers().providers() {
        for name in std::iter::once(meta.kind).chain(meta.aliases.iter().copied()) {
            let run = lers(&["dns", "info", name]);
            assert!(run.success, "{}", run.stderr);
            assert!(
                run.stdout.starts_with(&format!("Kind: {}\n", meta.kind)),
                "{}",
                run.stdout
            );
            for field in meta.fields {
                let line = format!("\n  {} (", field.name());
                assert!(run.stdout.contains(&line), "{}", run.stdout);
            }
        }
    }

    let run = lers(&["dns", "info", "nope"]);
    assert!(!run.success);
    assert!(run.stdout.is_empty(), "{}", run.stdout);
    assert!(run.stderr.contains("lers::dns::unknown"), "{}", run.stderr);
    assert!(run.stderr.contains("lers dns list"), "{}", run.stderr);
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
        "--dns-resolver",
        "--dns-skip-propagation-check",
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

#[test]
fn dns_options_apply_only_to_dns01() -> TestResult {
    let dir = TempDir::new()?;
    let storage = path_str(dir.path())?;
    for option in [
        ["--dns-resolver", "192.0.2.53"].as_slice(),
        &["--dns-skip-propagation-check"],
    ] {
        let run = lers(
            &[
                ["cert", "issue", "-d", "example.com", "--storage", storage].as_slice(),
                option,
            ]
            .concat(),
        );
        assert!(!run.success);
        assert!(
            run.stderr
                .contains(&format!("`{}` applies only to dns-01", option[0])),
            "{}",
            run.stderr
        );
    }
    Ok(())
}

#[tokio::test]
async fn commands_that_change_the_storage_refuse_to_run_while_it_is_locked() -> TestResult {
    let dir = TempDir::new()?;
    let storage = path_str(dir.path())?;
    let lock = FsStore::new(dir.path()).try_lock().await?;
    for args in [
        ["cert", "renew", "--storage", storage].as_slice(),
        &["account", "info", "--storage", storage],
    ] {
        let run = lers(args);
        assert!(!run.success, "{args:?}");
        assert!(
            run.stderr.contains("lers::storage::locked"),
            "{}",
            run.stderr
        );
        assert!(run.stderr.contains("try again once"), "{}", run.stderr);
    }
    // Reading needs no lock.
    let run = lers(&["cert", "inspect", "--storage", storage]);
    assert!(run.success, "{}", run.stderr);

    drop(lock);
    let run = lers(&["cert", "renew", "--storage", storage]);
    assert!(run.success, "{}", run.stderr);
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
fn commands_send_their_requests_through_the_proxy() -> TestResult {
    let dir = TempDir::new()?;
    let password = dir.path().join("proxy-password");
    fs::write(&password, "s3cret\n")?;
    let (proxy, requests) = refusing_proxy()?;

    let run = lers(&[
        "account",
        "register",
        "--server",
        "https://acme.example/directory",
        "--accept-tos",
        "--storage",
        path_str(&dir.path().join("storage"))?,
        "--proxy",
        &proxy,
        "--proxy-user",
        "lers",
        "--proxy-password-file",
        path_str(&password)?,
    ]);

    assert!(!run.success, "{}", run.stdout);
    let head = requests
        .recv_timeout(std::time::Duration::from_secs(10))?
        .to_ascii_lowercase();
    assert!(
        head.starts_with("connect acme.example:443 http/1.1\r\n"),
        "{head}"
    );
    // `lers:s3cret` in base64.
    assert!(
        head.contains("\r\nproxy-authorization: basic bgvyczpzm2nyzxq=\r\n"),
        "{head}"
    );
    Ok(())
}

#[test]
fn unusable_proxy_settings_are_rejected() -> TestResult {
    let dir = TempDir::new()?;
    let storage = path_str(dir.path())?;
    let register = |proxy: &[&str]| {
        let mut args = vec![
            "account",
            "register",
            "--server",
            "https://acme.example/directory",
            "--storage",
            storage,
        ];
        args.extend_from_slice(proxy);
        lers(&args)
    };

    let run = register(&["--proxy", "socks5://proxy.example:1080"]);
    assert!(!run.success);
    assert!(
        run.stderr.contains("lers::proxy::invalid"),
        "{}",
        run.stderr
    );
    assert!(
        run.stderr.contains("the scheme must be http or https"),
        "{}",
        run.stderr
    );

    let run = register(&["--proxy", "http://lers:s3cret@proxy.example:3128"]);
    assert!(!run.success);
    assert!(
        run.stderr.contains("the URL must not contain credentials"),
        "{}",
        run.stderr
    );
    assert!(!run.stderr.contains("s3cret"), "{}", run.stderr);

    let run = register(&[
        "--proxy",
        "http://proxy.example:3128",
        "--proxy-user",
        "lers",
    ]);
    assert!(!run.success);
    assert!(
        run.stderr.contains("--proxy-password-file"),
        "{}",
        run.stderr
    );

    let run = lers(&[
        "cert",
        "inspect",
        "--file",
        storage,
        "--proxy",
        "http://proxy.example:3128",
    ]);
    assert!(!run.success);
    assert!(run.stderr.contains("--server"), "{}", run.stderr);
    Ok(())
}

/// The serial number of a stored certificate, which its renewal state names.
async fn serial(store: &FsStore, name: &CertName) -> Result<String, Box<dyn Error>> {
    Ok(store
        .load_certificate(name)
        .await?
        .ok_or("the certificate is saved")?
        .metadata()
        .serial_hex
        .clone())
}

/// The renewal decision in the output of `cert inspect`.
fn renewal(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|line| line.trim_start().strip_prefix("Renewal "))
        .map(|line| line.trim().to_owned())
        .unwrap_or_default()
}

#[tokio::test]
async fn inspect_shows_the_saved_renewal_state() -> TestResult {
    let dir = TempDir::new()?;
    let store = FsStore::new(dir.path());
    let storage = path_str(dir.path())?;
    save_certificate(
        &store,
        "web",
        &["web.example"],
        Duration::days(10),
        Duration::days(90),
    )
    .await?;
    let name = CertName::try_new("web")?;

    let run = lers(&["cert", "inspect", "-n", "web", "--storage", storage]);
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout.contains("  ARI window     none saved\n"),
        "{}",
        run.stdout
    );
    assert!(
        renewal(&run.stdout).ends_with("(local threshold)"),
        "{}",
        run.stdout
    );

    // The window that `cert renew` saved decides; with no randomness, at its start.
    let now = OffsetDateTime::now_utc();
    let (start, end) = (now + Duration::days(20), now + Duration::days(22));
    let renewal_info: RenewalInfo = toml::from_str(&format!(
        "explanationURL = \"https://ca.example/ari-incident\"\n\
         [suggestedWindow]\nstart = \"{}\"\nend = \"{}\"\n",
        rfc3339(start)?,
        rfc3339(end)?
    ))?;
    let next_fetch = now + Duration::hours(6);
    let failed_at = now - Duration::hours(1);
    let mut state = RenewalState::default();
    state.serial_hex = Some(serial(&store, &name).await?);
    state.renewal_info = Some(renewal_info);
    state.next_renewal_info_fetch = Some(next_fetch);
    state.renewal_info_failures = 1;
    state.last_failure = Some(RenewalFailure::new(
        failed_at,
        "the CA refused the order".to_owned(),
    ));
    store.save_renewal_state(&name, &state).await?;

    let run = lers(&["cert", "inspect", "-n", "web", "--storage", storage]);
    assert!(run.success, "{}", run.stderr);
    assert_eq!(
        renewal(&run.stdout),
        format!(
            "renew after {} (CA's ARI suggested window)",
            rfc3339(start)?
        ),
        "{}",
        run.stdout
    );
    for line in [
        format!(
            "  ARI window     {} to {}\n",
            rfc3339(start)?,
            rfc3339(end)?
        ),
        "  ARI details    https://ca.example/ari-incident\n".to_owned(),
        format!(
            "  ARI next fetch {} (after 1 failed fetch)\n",
            rfc3339(next_fetch)?
        ),
        format!(
            "  Last failure   {}: the CA refused the order\n",
            rfc3339(failed_at)?
        ),
    ] {
        assert!(run.stdout.contains(&line), "{line}{}", run.stdout);
    }

    // A state saved for an earlier certificate does not apply.
    state.serial_hex = Some("01".to_owned());
    store.save_renewal_state(&name, &state).await?;
    let run = lers(&["cert", "inspect", "-n", "web", "--storage", storage]);
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout.contains("  ARI window     none saved\n"),
        "{}",
        run.stdout
    );
    assert!(!run.stdout.contains("Last failure"), "{}", run.stdout);
    Ok(())
}

#[tokio::test]
async fn inspect_shows_that_failures_delay_a_due_renewal() -> TestResult {
    let dir = TempDir::new()?;
    let store = FsStore::new(dir.path());
    let storage = path_str(dir.path())?;
    save_certificate(
        &store,
        "stale",
        &["stale.example"],
        Duration::days(85),
        Duration::days(90),
    )
    .await?;
    let name = CertName::try_new("stale")?;
    let retry_at = OffsetDateTime::now_utc() + Duration::hours(2);
    let mut state = RenewalState::default();
    state.serial_hex = Some(serial(&store, &name).await?);
    state.failures = 2;
    state.retry_at = Some(retry_at);
    store.save_renewal_state(&name, &state).await?;

    let run = lers(&["cert", "inspect", "-n", "stale", "--storage", storage]);

    assert!(run.success, "{}", run.stderr);
    assert_eq!(
        renewal(&run.stdout),
        format!(
            "due; next attempt after {} (2 failed attempts)",
            rfc3339(retry_at)?
        ),
        "{}",
        run.stdout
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

/// Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs-09).
#[cfg(feature = "mtc")]
mod merkle_tree_certificates {
    use lers_proto::{CertificatePath, CertificatePropertyList};
    use rcgen::PublicKeyData;

    use super::*;

    /// Trust anchor ID 32473.100, the CA ID, in binary.
    const CA_ID: &[u8] = &[0x81, 0xfd, 0x59, 0x64];
    /// Trust anchor ID 32473.100.1.8.42 of landmark 42 of log 8 (§8.2), in binary.
    const LANDMARK_ID: &[u8] = &[0x81, 0xfd, 0x59, 0x64, 0x01, 0x08, 0x2a];
    /// Cosigner ID 32473.100.0.8, the log ID of log 8 (§5.2), in binary.
    const LOG_ID: &[u8] = &[0x81, 0xfd, 0x59, 0x64, 0x00, 0x08];
    /// Trust anchor ID pattern 32473.100.2.{0-}.{0-} of the landmark groups that contain the
    /// standalone certificates (§8.2.1).
    const STANDALONE_GROUP: &[u8] = &[
        0x81, 0xfd, 0x59, 0x81, 0xfd, 0x59, 0x64, 0x64, 0x02, 0x02, 0x00, 0x80, 0x00, 0x80,
    ];
    /// Trust anchor ID pattern 32473.100.2.8.{42-} of the landmark groups that contain landmark
    /// 42 of log 8.
    const LANDMARK_GROUP: &[u8] = &[
        0x81, 0xfd, 0x59, 0x81, 0xfd, 0x59, 0x64, 0x64, 0x02, 0x02, 0x08, 0x08, 0x2a, 0x80,
    ];
    /// DER contents of the serial number of entry 1234 of log 8, (8 << 48) | 1234 (§6.2).
    const SERIAL: &[u8] = &[0x08, 0x00, 0x00, 0x00, 0x00, 0x04, 0xd2];
    /// `id-alg-mtcProof` (1.3.6.1.5.5.7.6.67).
    const ID_ALG_MTC_PROOF: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43];
    /// `id-rdna-trustAnchorID` (1.3.6.1.5.5.7.25.3).
    const ID_RDNA_TRUST_ANCHOR_ID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03];
    /// `id-ce-subjectAltName` (2.5.29.17).
    const ID_CE_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

    // DER tags (X.690).
    const BOOLEAN: u8 = 0x01;
    const INTEGER: u8 = 0x02;
    const BIT_STRING: u8 = 0x03;
    const OCTET_STRING: u8 = 0x04;
    const OBJECT_IDENTIFIER: u8 = 0x06;
    const RELATIVE_OID: u8 = 0x0d;
    const UTC_TIME: u8 = 0x17;
    const SEQUENCE: u8 = 0x30;
    const SET: u8 = 0x31;
    /// `[2] IMPLICIT`: the `dNSName` choice of `GeneralName`.
    const DNS_NAME: u8 = 0x82;
    /// `[0] EXPLICIT`: the version of a `TBSCertificate`.
    const VERSION: u8 = 0xa0;
    /// `[3] EXPLICIT`: the extensions of a `TBSCertificate`.
    const EXTENSIONS: u8 = 0xa3;

    #[tokio::test]
    async fn inspect_describes_both_forms() -> TestResult {
        let dir = TempDir::new()?;
        let store = FsStore::new(dir.path());
        let key = KeyPair::generate()?;
        let spki = key.subject_public_key_info();
        let standalone = path(
            properties(CA_ID, STANDALONE_GROUP)?,
            mtc_certificate(&spki, &proof(&[(LOG_ID, b"log signature")])?)?,
        )?;
        let landmark_relative = path(
            properties(LANDMARK_ID, LANDMARK_GROUP)?,
            mtc_certificate(&spki, &proof(&[])?)?,
        )?;
        let name = CertName::try_new("example.com")?;
        let landmark_url = Url::parse("https://ca.test/cert/1/landmark")?;
        let mut bundle = CertificateBundle::try_new(
            name.clone(),
            standalone.chain_pem(),
            SecretString::from(key.serialize_pem()),
        )?
        .with_properties(Some(standalone.properties().clone()))
        .with_optional_alternates([
            landmark_url.clone(),
            Url::parse("https://ca.test/cert/1/other")?,
        ]);
        bundle.set_alternate_chain(
            &landmark_url,
            &landmark_relative.chain_pem(),
            Some(landmark_relative.properties().clone()),
        )?;
        store.save_certificate(&bundle).await?;

        let storage = path_str(dir.path())?;
        let run = lers(&["cert", "inspect", "-n", "example.com", "--storage", storage]);
        assert!(run.success, "{}", run.stderr);
        let lines: Vec<&str> = run
            .stdout
            .lines()
            .skip_while(|line| !line.starts_with("  MTC"))
            .collect();
        assert_eq!(
            lines,
            [
                "  MTC CA         32473.100".to_owned(),
                "  MTC log entry  index 1234 of log 8".to_owned(),
                "  MTC subtree    [1024, 2048)".to_owned(),
                "  MTC cosigners  32473.100.0.8".to_owned(),
                "  Trust anchor   32473.100 (standalone)".to_owned(),
                "  Anchor groups  32473.100.2.{0-}.{0-}".to_owned(),
                "  Alternate      https://ca.test/cert/1/landmark: downloaded, trust anchor \
                 32473.100.1.8.42 (landmark 42 of log 8)"
                    .to_owned(),
                "  Alternate      https://ca.test/cert/1/other: not downloaded yet".to_owned(),
                format!(
                    "  Credentials    {}",
                    store.credentials_path(&name).display()
                ),
            ],
            "{}",
            run.stdout
        );

        // A chain file shows the leaf alone. The landmark-relative certificate needs no
        // cosignatures.
        let file = dir.path().join("landmark-relative.pem");
        fs::write(&file, landmark_relative.chain_pem())?;
        let run = lers(&["cert", "inspect", "--file", path_str(&file)?]);
        assert!(run.success, "{}", run.stderr);
        assert!(
            run.stdout.contains("  MTC cosigners  -\n"),
            "{}",
            run.stdout
        );
        assert!(!run.stdout.contains("Trust anchor"), "{}", run.stdout);

        // A malformed proof does not hide the rest of the certificate.
        let malformed = path(
            CertificatePropertyList::default(),
            mtc_certificate(&spki, b"placeholder")?,
        )?;
        fs::write(&file, malformed.chain_pem())?;
        let run = lers(&["cert", "inspect", "--file", path_str(&file)?]);
        assert!(run.success, "{}", run.stderr);
        for expected in [
            "  MTC log entry  index 1234 of log 8",
            "  MTC proof      invalid Merkle Tree Certificate proof: the extensions are truncated",
        ] {
            assert!(
                run.stdout.lines().any(|line| line == expected),
                "{expected}: {}",
                run.stdout
            );
        }
        Ok(())
    }

    /// Returns a certification path of one certificate.
    fn path(
        properties: CertificatePropertyList,
        certificate: Vec<u8>,
    ) -> Result<CertificatePath, Box<dyn Error>> {
        Ok(CertificatePath::new(properties, vec![certificate])?)
    }

    /// Encodes a certificate property list (draft-ietf-tls-trust-anchor-ids-08 §7) with a
    /// `trust_anchor_id` property and a `trust_anchor_groups` property of one pattern.
    fn properties(
        trust_anchor_id: &[u8],
        group: &[u8],
    ) -> Result<CertificatePropertyList, Box<dyn Error>> {
        let mut groups = u16::try_from(group.len() + 1)?.to_be_bytes().to_vec();
        groups.push(u8::try_from(group.len())?);
        groups.extend_from_slice(group);
        let mut properties = Vec::new();
        for (property_type, data) in [(0_u16, trust_anchor_id), (1, groups.as_slice())] {
            properties.extend(property_type.to_be_bytes());
            properties.extend(u16::try_from(data.len())?.to_be_bytes());
            properties.extend_from_slice(data);
        }
        let mut list = u16::try_from(properties.len())?.to_be_bytes().to_vec();
        list.extend(properties);
        Ok(CertificatePropertyList::from_bytes(&list)?)
    }

    /// Encodes an `MTCProof` (§6.2) of the subtree [1024, 2048), with an inclusion proof of two
    /// hashes and `cosignatures`.
    fn proof(cosignatures: &[(&[u8], &[u8])]) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut signatures = Vec::new();
        for (cosigner_id, signature) in cosignatures {
            signatures.push(u8::try_from(cosigner_id.len())?);
            signatures.extend_from_slice(cosigner_id);
            signatures.extend(u16::try_from(signature.len())?.to_be_bytes());
            signatures.extend_from_slice(signature);
        }
        let inclusion_proof = [0x11; 64];
        // No extensions.
        let mut proof = vec![0, 0];
        proof.extend(&1024_u64.to_be_bytes()[2..]);
        proof.extend(&2048_u64.to_be_bytes()[2..]);
        proof.extend(u16::try_from(inclusion_proof.len())?.to_be_bytes());
        proof.extend(inclusion_proof);
        proof.extend(&u32::try_from(signatures.len())?.to_be_bytes()[1..]);
        proof.extend(signatures);
        Ok(proof)
    }

    /// Encodes a Merkle Tree Certificate (§6.2) for example.com of entry 1234 of log 8 of the CA
    /// 32473.100, with `proof` as its signature value.
    fn mtc_certificate(spki: &[u8], proof: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
        let algorithm = tlv(SEQUENCE, &tlv(OBJECT_IDENTIFIER, ID_ALG_MTC_PROOF)?)?;
        let attribute = [
            tlv(OBJECT_IDENTIFIER, ID_RDNA_TRUST_ANCHOR_ID)?,
            tlv(RELATIVE_OID, CA_ID)?,
        ]
        .concat();
        let validity = [
            tlv(UTC_TIME, b"260101000000Z")?,
            tlv(UTC_TIME, b"491231235959Z")?,
        ]
        .concat();
        let names = tlv(SEQUENCE, &tlv(DNS_NAME, b"example.com")?)?;
        let extension = [
            tlv(OBJECT_IDENTIFIER, ID_CE_SUBJECT_ALT_NAME)?,
            tlv(BOOLEAN, &[0xff])?,
            tlv(OCTET_STRING, &names)?,
        ]
        .concat();
        let tbs = [
            tlv(VERSION, &tlv(INTEGER, &[2])?)?,
            tlv(INTEGER, SERIAL)?,
            algorithm.clone(),
            tlv(SEQUENCE, &tlv(SET, &tlv(SEQUENCE, &attribute)?)?)?,
            tlv(SEQUENCE, &validity)?,
            tlv(SEQUENCE, &[])?,
            spki.to_vec(),
            tlv(EXTENSIONS, &tlv(SEQUENCE, &tlv(SEQUENCE, &extension)?)?)?,
        ]
        .concat();
        // The signature value is a BIT STRING without unused bits.
        let signature = [[0].as_slice(), proof].concat();
        tlv(
            SEQUENCE,
            &[
                tlv(SEQUENCE, &tbs)?,
                algorithm,
                tlv(BIT_STRING, &signature)?,
            ]
            .concat(),
        )
    }

    /// Encodes a DER value of up to 65535 bytes.
    fn tlv(tag: u8, contents: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
        let len = u16::try_from(contents.len())?;
        let mut encoded = vec![tag];
        match u8::try_from(len) {
            Ok(short @ 0..=0x7f) => encoded.push(short),
            Ok(long) => encoded.extend([0x81, long]),
            Err(_) => {
                encoded.push(0x82);
                encoded.extend(len.to_be_bytes());
            }
        }
        encoded.extend_from_slice(contents);
        Ok(encoded)
    }
}
