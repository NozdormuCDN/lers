//! `lers-dns` contract tests: registry construction, the memory provider and the exec provider.

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU64;
use std::path::Path;
use std::slice;
use std::time::{Duration, Instant};

use lers_dns::{
    ConcurrencyPolicy, DnsError, DnsProvider, DynDnsProvider, ExecDnsConfig, ExecDnsProvider,
    MemoryDnsProvider, ProviderConfig, ProviderOptions, ProviderRegistry, ZoneLocator,
};
use lers_proto::{Dns01TxtValue, DnsName, Fqdn};
use secrecy::{ExposeSecret, SecretString};

/// Cleanup moves handles into background tasks, so they must satisfy these bounds.
const _: () = {
    const fn assert_handle<T: Clone + Send + Sync + 'static>() {}
    assert_handle::<DynDnsProvider>();
    assert_handle::<MemoryDnsProvider>();
};

const TEN_SECONDS: NonZeroU64 = NonZeroU64::new(10).unwrap();

/// Checks the calling convention and environment isolation.
///
/// The action argument, the `LERS_*` variables, the explicit `PATH` and the credentials must all
/// be present, while `CARGO_MANIFEST_DIR` from the parent process (always set by `cargo test`)
/// must not leak in.
#[cfg(unix)]
const ENV_CHECK_SCRIPT: &str = r#"
fail() { echo "$1" >&2; exit 1; }
[ "$1" = present ] || fail "action=$1"
[ "$LERS_ACTION" = "$1" ] || fail "LERS_ACTION=$LERS_ACTION"
[ "$LERS_FQDN" = "$2" ] || fail "LERS_FQDN=$LERS_FQDN"
[ "$LERS_TXT_VALUE" = "$3" ] || fail "LERS_TXT_VALUE=$LERS_TXT_VALUE"
[ "$PATH" = /usr/bin:/bin ] || fail "PATH=$PATH"
[ "$LERS_TEST_TOKEN" = s3cr3t-token ] || fail "explicitly injected credential is missing"
[ -z "${CARGO_MANIFEST_DIR:-}" ] || fail "parent process environment variable leaked"
"#;

#[expect(
    clippy::expect_used,
    reason = "test helper: inputs are fixed, valid constants"
)]
fn challenge_fqdn(domain: &str) -> Fqdn {
    DnsName::try_new(domain)
        .expect("test domain must be valid")
        .acme_challenge_fqdn()
        .expect("challenge FQDN must be valid")
}

fn txt_value(byte: u8) -> Dns01TxtValue {
    Dns01TxtValue::from_digest(&[byte; 32])
}

/// Quotes a path as a TOML string.
fn toml_string(path: &Path) -> String {
    toml::Value::String(path.display().to_string()).to_string()
}

fn sh_config(script: &str, timeout_secs: NonZeroU64) -> ExecDnsConfig {
    ExecDnsConfig {
        command: "/bin/sh".into(),
        args: vec!["-c".to_owned(), script.to_owned(), "lers-hook".to_owned()],
        timeout_secs,
        env: BTreeMap::from([(
            "LERS_TEST_TOKEN".to_owned(),
            SecretString::from("s3cr3t-token"),
        )]),
        path: "/usr/bin:/bin".to_owned(),
        concurrency: ConcurrencyPolicy::default(),
        propagation_timeout_secs: None,
    }
}

#[tokio::test]
async fn registry_builds_builtin_providers_from_toml() {
    let registry = ProviderRegistry::with_builtin_providers();
    let kinds: Vec<&str> = registry.providers().map(|info| info.kind).collect();
    let expected = [
        #[cfg(feature = "provider-alidns")]
        "alidns",
        #[cfg(feature = "provider-cloudflare")]
        "cloudflare",
        #[cfg(feature = "provider-dnspod")]
        "dnspod",
        "exec",
        "memory",
        #[cfg(feature = "provider-route53")]
        "route53",
    ];
    assert_eq!(
        kinds, expected,
        "built-in providers are listed in name order"
    );

    let config: ProviderConfig =
        toml::from_str(r#"concurrency = "keyed-by-zone""#).expect("TOML must be valid");
    let provider = registry
        .build("memory", &config, &ProviderOptions::default())
        .expect("memory provider must build from TOML");
    assert_eq!(provider.name(), "memory");
    assert_eq!(
        provider.concurrency_policy(),
        ConcurrencyPolicy::KeyedByZone
    );

    let fqdn = challenge_fqdn("example.com");
    let value = txt_value(1);
    provider
        .present(&fqdn, &value)
        .await
        .expect("publishing must succeed");
    provider
        .cleanup(&fqdn, &value)
        .await
        .expect("cleanup must succeed");
}

#[test]
fn registry_rejects_unknown_kind_and_invalid_config() {
    let registry = ProviderRegistry::with_builtin_providers();

    let error = registry
        .build(
            "no-such-provider",
            &ProviderConfig::default(),
            &ProviderOptions::default(),
        )
        .expect_err("an unregistered kind must be rejected");
    assert!(
        matches!(&error, DnsError::UnknownProvider { kind } if kind == "no-such-provider"),
        "{error}"
    );

    let cases = [
        (
            "memory",
            "unexpected = true",
            "unknown field `unexpected`, expected `concurrency`",
        ),
        (
            "exec",
            "command = \"/bin/true\"\ntimeout_secs = 0",
            "`timeout_secs`: invalid value: integer `0`, expected a nonzero u64",
        ),
        (
            "exec",
            "command = \"/bin/true\"\n[env]\nAPI_TOKEN = 5",
            "`env.API_TOKEN`: invalid type: integer `5`, expected a string",
        ),
        (
            "exec",
            "command = \"/bin/true\"\nconcurrency = \"s3cr3t\"",
            "`concurrency`: unknown variant, expected one of `parallel`, `keyed-by-zone`, \
             `global-serial`",
        ),
    ];
    for (kind, text, message) in cases {
        let config: ProviderConfig = toml::from_str(text).expect("TOML must be valid");
        let error = registry
            .build(kind, &config, &ProviderOptions::default())
            .expect_err("an invalid configuration must be rejected");
        assert!(
            matches!(&error, DnsError::InvalidConfig { kind: rejected, source }
                if rejected == kind && source.to_string() == message),
            "{text}: {error:?}"
        );
    }
}

#[test]
fn registry_reads_no_file_references_until_they_are_resolved() {
    let dir = tempfile::tempdir().expect("a temporary directory must be created");
    let path = dir.path().join("concurrency");
    fs::write(&path, "keyed-by-zone\n").expect("the setting file must be written");
    let mut config: ProviderConfig =
        toml::from_str(&format!("concurrency_file = {}", toml_string(&path)))
            .expect("TOML must be valid");
    let registry = ProviderRegistry::with_builtin_providers();

    let error = registry
        .build("memory", &config, &ProviderOptions::default())
        .expect_err("the registry must not read the file");
    assert!(
        matches!(&error, DnsError::InvalidConfig { source, .. }
            if source.to_string().starts_with("unknown field `concurrency_file`")),
        "{error:?}"
    );

    config
        .resolve_file_references()
        .expect("the file reference must resolve");
    let provider = registry
        .build("memory", &config, &ProviderOptions::default())
        .expect("the setting from the file must be valid");
    assert_eq!(
        provider.concurrency_policy(),
        ConcurrencyPolicy::KeyedByZone
    );
}

/// Credentials can stay out of the configuration: the hook gets the token from a file reference.
#[cfg(unix)]
#[tokio::test]
async fn exec_provider_receives_credentials_from_files() {
    let dir = tempfile::tempdir().expect("a temporary directory must be created");
    let script = dir.path().join("hook.sh");
    fs::write(&script, ENV_CHECK_SCRIPT).expect("the hook must be written");
    let token = dir.path().join("token");
    fs::write(&token, "s3cr3t-token\n").expect("the token file must be written");
    let mut config: ProviderConfig = toml::from_str(&format!(
        "command = \"/bin/sh\"\nargs = [{}]\npath = \"/usr/bin:/bin\"\n\
         [env]\nLERS_TEST_TOKEN_file = {}\n",
        toml_string(&script),
        toml_string(&token)
    ))
    .expect("TOML must be valid");
    config
        .resolve_file_references()
        .expect("the token file must be readable");
    let debug = format!("{config:?}");
    assert!(!debug.contains("s3cr3t-token"), "{debug}");

    let provider = ProviderRegistry::with_builtin_providers()
        .build("exec", &config, &ProviderOptions::default())
        .expect("the exec provider must build");
    provider
        .present(&challenge_fqdn("example.com"), &txt_value(7))
        .await
        .expect("the hook must receive the token from the file");
}

#[tokio::test]
async fn memory_provider_tracks_live_records() {
    let memory = MemoryDnsProvider::new();
    let provider = DynDnsProvider::new(memory.clone());
    let fqdn = challenge_fqdn("例子.测试");
    let (first, second) = (txt_value(1), txt_value(2));

    provider
        .present(&fqdn, &first)
        .await
        .expect("publishing the first value must succeed");
    provider
        .present(&fqdn, &second)
        .await
        .expect("publishing the second value must succeed");
    assert_eq!(
        memory.txt_values(&fqdn).await,
        [first.clone(), second.clone()],
        "one FQDN can hold several TXT values (e.g. bare domain and wildcard issued together)"
    );

    provider
        .cleanup(&fqdn, &first)
        .await
        .expect("cleaning up the first value must succeed");
    assert_eq!(memory.txt_values(&fqdn).await, slice::from_ref(&second));

    provider
        .cleanup(&fqdn, &second)
        .await
        .expect("cleaning up the second value must succeed");
    assert!(
        memory.is_empty().await,
        "no records should remain after full cleanup"
    );
    provider
        .cleanup(&fqdn, &second)
        .await
        .expect("repeated cleanup must be idempotent");
}

#[test]
fn exec_config_deserializes_with_safe_defaults() {
    let config: ExecDnsConfig = toml::from_str(
        r#"
command = "/usr/local/bin/dns-hook"

[env]
CF_API_TOKEN = "token-value"
"#,
    )
    .expect("TOML must be valid");
    assert_eq!(config.timeout_secs.get(), 60);
    assert_eq!(config.path, "/usr/local/bin:/usr/bin:/bin");
    assert_eq!(config.args, Vec::<String>::new());
    assert_eq!(config.concurrency, ConcurrencyPolicy::Parallel);
    assert_eq!(config.env["CF_API_TOKEN"].expose_secret(), "token-value");
}

#[test]
fn exec_config_debug_redacts_credentials() {
    let debug = format!("{:?}", sh_config("true", TEN_SECONDS));
    assert!(
        !debug.contains("s3cr3t-token"),
        "Debug output leaked the credential: {debug}"
    );
    assert!(
        debug.contains("LERS_TEST_TOKEN"),
        "variable names should remain visible: {debug}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn exec_provider_runs_hook_with_isolated_environment() {
    let provider = ExecDnsProvider::new(sh_config(ENV_CHECK_SCRIPT, TEN_SECONDS));
    provider
        .present(&challenge_fqdn("example.com"), &txt_value(7))
        .await
        .expect("the script must see only the explicitly injected environment and succeed");
}

#[cfg(unix)]
#[tokio::test]
async fn exec_provider_reports_stderr_on_failure() {
    let provider =
        ExecDnsProvider::new(sh_config("echo 'zone not found' >&2; exit 3", TEN_SECONDS));
    let error = provider
        .cleanup(&challenge_fqdn("example.com"), &txt_value(7))
        .await
        .expect_err("a non-zero exit status must be an error");
    assert!(
        matches!(
            &error,
            DnsError::Provider { message, .. }
                if message.contains("cleanup") && message.contains("zone not found")
        ),
        "{error}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn exec_provider_kills_hook_after_timeout() {
    let provider = ExecDnsProvider::new(sh_config("sleep 30", NonZeroU64::MIN));
    let started = Instant::now();
    let error = provider
        .present(&challenge_fqdn("example.com"), &txt_value(7))
        .await
        .expect_err("a timeout must be an error");
    assert!(
        matches!(&error, DnsError::Timeout { timeout, .. } if *timeout == Duration::from_secs(1)),
        "{error}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "should return right after the timeout instead of waiting for the script to finish"
    );
}

#[tokio::test]
async fn zone_locator_builds_with_explicit_nameservers() {
    let locator = ZoneLocator::with_nameservers(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 53))])
        .expect("an explicit resolver must build without any network access");
    assert_eq!(format!("{locator:?}"), "ZoneLocator { .. }");
}
