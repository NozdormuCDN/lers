//! The contract that every cloud provider keeps, as tests that run against the scripted API of
//! each provider.
//!
//! The test file of a provider describes the API of the provider with an implementation of
//! [`CloudApi`], and runs every contract test with [`contract_tests!`].

use std::error::Error;
use std::fs;
use std::io;
use std::iter;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use http::{Method, StatusCode};
use lers_dns::{
    DnsError, DnsProvider, FieldSpec, ProviderConfig, ProviderMeta, ProviderOptions,
    ProviderRegistry,
};
use lers_http::Proxy;
use lers_proto::Dns01TxtValue;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::Instant;

use super::{ScriptedTransport, TestResult, challenge_name, error_chain, values};

/// An answer of the API that reports an error.
#[derive(Clone, Debug)]
pub(crate) struct ErrorReply {
    /// HTTP status of the answer.
    pub(crate) status: StatusCode,
    /// Body of the answer.
    pub(crate) body: String,
    /// Message of the [`DnsError::Api`] that the provider makes of the answer: the code and the
    /// message of the API.
    pub(crate) message: &'static str,
}

/// The API of a cloud provider, as the contract tests script it.
///
/// The scripts are for a provider without a configured zone that publishes the values of
/// `_acme-challenge.example.com` in the zone `example.com`.
pub(crate) trait CloudApi {
    /// Kind of the provider.
    const KIND: &'static str;
    /// Host name of the API.
    const HOST: &'static str;
    /// Every required setting, in the order of the provider's settings, with a value that the
    /// provider accepts.
    const SETTINGS: &'static [(&'static str, &'static str)];

    /// The provider, with a scripted transport.
    type Provider: DnsProvider;

    /// Builds the provider from `settings`, in TOML, with `transport`.
    fn provider(
        settings: &str,
        transport: &ScriptedTransport,
    ) -> Result<Self::Provider, Box<dyn Error>>;

    /// The method and URI of the first request of a zone lookup.
    fn first_request() -> (Method, String);

    /// Scripts the requests that find the zone `example.com`.
    fn expect_zone(transport: &ScriptedTransport);

    /// Scripts the requests that publish `value`, when the record name holds `published`.
    fn expect_present(
        transport: &ScriptedTransport,
        published: &[&Dns01TxtValue],
        value: &Dns01TxtValue,
    );

    /// Scripts the requests that remove `value`, which presenting published, when the record
    /// name holds `published`, `value` among them.
    fn expect_cleanup(
        transport: &ScriptedTransport,
        published: &[&Dns01TxtValue],
        value: &Dns01TxtValue,
    );

    /// Scripts the requests of a cleanup of `value`, which presenting published, that finds it
    /// deleted already.
    fn expect_cleanup_of_deleted(transport: &ScriptedTransport, value: &Dns01TxtValue);

    /// Scripts the requests of a cleanup of `value` that knows nothing of it and finds no record
    /// that holds it.
    fn expect_cleanup_of_unknown(transport: &ScriptedTransport, value: &Dns01TxtValue);

    /// An answer that rejects the credentials.
    fn unauthorized() -> ErrorReply;

    /// An answer that asks the client to send fewer requests.
    fn rate_limited() -> ErrorReply;

    /// An answer of a server that cannot handle the request for the time being.
    fn unavailable() -> ErrorReply;
}

/// Runs every contract test against the provider whose API `$api` describes.
macro_rules! contract_tests {
    ($api:ident) => {
        /// The contract that every cloud provider keeps.
        mod contract {
            use super::$api;
            use crate::support::{TestResult, contract};

            #[test]
            fn settings_build_the_provider() -> TestResult {
                contract::settings_build_the_provider::<$api>()
            }

            #[tokio::test]
            async fn requests_go_through_the_proxy() -> TestResult {
                contract::requests_go_through_the_proxy::<$api>().await
            }

            #[tokio::test]
            async fn two_values_of_one_name_coexist() -> TestResult {
                contract::two_values_of_one_name_coexist::<$api>().await
            }

            #[tokio::test]
            async fn cleanup_succeeds_again_when_the_record_is_gone() -> TestResult {
                contract::cleanup_succeeds_again_when_the_record_is_gone::<$api>().await
            }

            #[tokio::test(start_paused = true)]
            async fn failures_are_retried_or_reported_by_kind() -> TestResult {
                contract::failures_are_retried_or_reported_by_kind::<$api>().await
            }
        }
    };
}

pub(crate) use contract_tests;

/// The registry builds the provider by its kind and by each alias, with every secret setting
/// read from a file, and needs every required setting. The debug output of the provider shows no
/// secret.
pub(crate) fn settings_build_the_provider<A: CloudApi>() -> TestResult {
    let registry = ProviderRegistry::with_builtin_providers();
    let meta = meta::<A>()?;
    let required: Vec<&str> = meta
        .fields
        .iter()
        .filter(|field| field.is_required())
        .map(FieldSpec::name)
        .collect();
    let keys: Vec<&str> = A::SETTINGS.iter().map(|&(key, _)| key).collect();
    assert_eq!(keys, required, "the contract sets the required settings");

    let secrets = secret_settings::<A>(&meta);
    let directory = tempfile::tempdir()?;
    let mut table = toml::Table::new();
    for &(key, value) in A::SETTINGS {
        if secrets.contains(&(key, value)) {
            let path = directory.path().join(key);
            // A line break at the end of the file is not part of the setting.
            fs::write(&path, format!("{value}\n"))?;
            let path = path.to_str().ok_or("the temporary path is not UTF-8")?;
            table.insert(format!("{key}_file"), path.into());
        } else {
            table.insert(key.to_owned(), value.into());
        }
    }
    let config = |table: toml::Table| -> Result<ProviderConfig, Box<dyn Error>> {
        let mut config: ProviderConfig = toml::Value::Table(table).try_into()?;
        config.resolve_file_references()?;
        Ok(config)
    };

    let complete = config(table.clone())?;
    for kind in iter::once(A::KIND).chain(meta.aliases.iter().copied()) {
        let provider = registry.build(kind, &complete, &ProviderOptions::default())?;
        assert_eq!(provider.name(), A::KIND);
        let debug = format!("{provider:?}");
        for (key, value) in &secrets {
            assert!(!debug.contains(value), "`{kind}` shows `{key}`: {debug}");
        }
    }
    for key in required {
        let mut incomplete = table.clone();
        incomplete.remove(key);
        incomplete.remove(&format!("{key}_file"));
        let built = registry.build(A::KIND, &config(incomplete)?, &ProviderOptions::default());
        let Err(error) = built else {
            return Err(format!("`{key}` must be required").into());
        };
        assert!(
            matches!(error, DnsError::InvalidConfig { .. }),
            "{key}: {error:?}"
        );
        assert!(error_chain(&error).contains(key), "{key}: {error}");
    }
    Ok(())
}

/// The provider sends its API requests through the proxy of its provider options.
pub(crate) async fn requests_go_through_the_proxy<A: CloudApi>() -> TestResult {
    let (url, lines) = refusing_proxy().await?;
    let options = ProviderOptions {
        proxy: Some(Proxy::new(url.parse()?)?),
    };
    let config: ProviderConfig = toml::from_str(&settings::<A>()?)?;
    let provider = ProviderRegistry::with_builtin_providers().build(A::KIND, &config, &options)?;
    let (value, _) = values();

    let result = provider.present(&challenge_name()?, &value).await;

    assert!(
        matches!(result, Err(DnsError::Transport { .. })),
        "{result:?}"
    );
    let lines = lines.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let connect = format!("CONNECT {}:443 HTTP/1.1", A::HOST);
    assert!(lines.contains(&connect), "{lines:?}");
    Ok(())
}

/// Two values of one record name, such as those of a domain and its wildcard, are presented at
/// once and coexist; cleaning up one leaves the other.
pub(crate) async fn two_values_of_one_name_coexist<A: CloudApi>() -> TestResult {
    let (first, second) = values();
    let name = challenge_name()?;
    let transport = ScriptedTransport::default();
    A::expect_zone(&transport);
    A::expect_present(&transport, &[], &first);
    A::expect_present(&transport, &[&first], &second);
    A::expect_cleanup(&transport, &[&first, &second], &first);
    A::expect_cleanup(&transport, &[&second], &second);
    let provider = scripted::<A>(&transport)?;

    let (presented_first, presented_second) = tokio::join!(
        provider.present(&name, &first),
        provider.present(&name, &second)
    );
    presented_first?;
    presented_second?;
    provider.cleanup(&name, &first).await?;
    provider.cleanup(&name, &second).await?;

    assert_eq!(transport.remaining(), 0);
    Ok(())
}

/// Cleanup succeeds when the record is gone already, and again after that, because it runs again
/// after an attempt that failed or was cancelled.
pub(crate) async fn cleanup_succeeds_again_when_the_record_is_gone<A: CloudApi>() -> TestResult {
    let (value, _) = values();
    let name = challenge_name()?;
    let transport = ScriptedTransport::default();
    A::expect_zone(&transport);
    A::expect_present(&transport, &[], &value);
    A::expect_cleanup_of_deleted(&transport, &value);
    A::expect_cleanup_of_unknown(&transport, &value);
    let provider = scripted::<A>(&transport)?;

    provider.present(&name, &value).await?;
    provider.cleanup(&name, &value).await?;
    provider.cleanup(&name, &value).await?;

    assert_eq!(transport.remaining(), 0);
    Ok(())
}

/// A request is made at most three times: rate limits, unavailable servers and broken
/// connections are retried after 1 s and then 2 s, rejected credentials are not. An error
/// reports the code and message of the API, and no secret.
pub(crate) async fn failures_are_retried_or_reported_by_kind<A: CloudApi>() -> TestResult {
    let (value, _) = values();
    let name = challenge_name()?;
    let secrets = secret_settings::<A>(&meta::<A>()?);
    let (method, uri) = A::first_request();

    let unauthorized = A::unauthorized();
    let transport = ScriptedTransport::default();
    transport.expect(
        method.clone(),
        &uri,
        unauthorized.status,
        unauthorized.body.clone(),
    );
    let error = present_error(&scripted::<A>(&transport)?).await?;
    assert_reported::<A>(&error, &unauthorized, &secrets);
    assert_eq!(transport.remaining(), 0, "rejected credentials are final");

    let rate_limited = A::rate_limited();
    let transport = ScriptedTransport::default();
    transport
        .expect(method.clone(), &uri, rate_limited.status, rate_limited.body)
        .fail(method.clone(), &uri);
    A::expect_zone(&transport);
    A::expect_present(&transport, &[], &value);
    let started = Instant::now();
    scripted::<A>(&transport)?.present(&name, &value).await?;
    assert_eq!(transport.remaining(), 0);
    assert_eq!(
        started.elapsed(),
        Duration::from_secs(3),
        "waits 1 s, then 2 s"
    );

    let unavailable = A::unavailable();
    let transport = ScriptedTransport::default();
    for _ in 0..3 {
        transport.expect(
            method.clone(),
            &uri,
            unavailable.status,
            unavailable.body.clone(),
        );
    }
    let error = present_error(&scripted::<A>(&transport)?).await?;
    assert_reported::<A>(&error, &unavailable, &secrets);
    assert_eq!(transport.remaining(), 0);
    Ok(())
}

/// The required settings of the provider, in TOML.
fn settings<A: CloudApi>() -> Result<String, toml::ser::Error> {
    let table: toml::Table = A::SETTINGS
        .iter()
        .map(|&(key, value)| (key.to_owned(), value.into()))
        .collect();
    toml::to_string(&table)
}

/// Builds the provider from its required settings, with `transport`.
fn scripted<A: CloudApi>(transport: &ScriptedTransport) -> Result<A::Provider, Box<dyn Error>> {
    A::provider(&settings::<A>()?, transport)
}

/// What the registry knows of the provider.
fn meta<A: CloudApi>() -> Result<ProviderMeta, String> {
    ProviderRegistry::with_builtin_providers()
        .meta(A::KIND)
        .ok_or_else(|| format!("`{}` is not registered", A::KIND))
}

/// The required settings of the provider that hold secrets, such as tokens.
fn secret_settings<A: CloudApi>(meta: &ProviderMeta) -> Vec<(&'static str, &'static str)> {
    A::SETTINGS
        .iter()
        .copied()
        .filter(|&(key, _)| {
            meta.fields
                .iter()
                .any(|field| field.name() == key && field.is_secret())
        })
        .collect()
}

/// Presents a value with `provider`, which must fail, and returns the error.
async fn present_error(provider: &impl DnsProvider) -> Result<DnsError, Box<dyn Error>> {
    let (value, _) = values();
    match provider.present(&challenge_name()?, &value).await {
        Ok(()) => Err("presenting must fail".into()),
        Err(error) => Ok(error),
    }
}

/// Checks that `error` is what the provider makes of `reply`, and shows none of `secrets`.
fn assert_reported<A: CloudApi>(error: &DnsError, reply: &ErrorReply, secrets: &[(&str, &str)]) {
    assert!(
        matches!(error, DnsError::Api { provider, status, message }
            if provider == A::KIND
                && *status == reply.status.as_u16()
                && message == reply.message),
        "{error:?}"
    );
    let text = error_chain(error);
    for (key, value) in secrets {
        assert!(!text.contains(value), "the error shows `{key}`: {text}");
    }
}

/// The first lines of the requests that a proxy received.
type RequestLines = Arc<Mutex<Vec<String>>>;

/// Starts a proxy that refuses every request and records its first line, such as
/// `CONNECT api.cloudflare.com:443 HTTP/1.1`. Returns the proxy's URL and the lines.
async fn refusing_proxy() -> io::Result<(String, RequestLines)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let lines = RequestLines::default();
    let recorded = Arc::clone(&lines);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let recorded = Arc::clone(&recorded);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buffer = [0; 1024];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => head.extend_from_slice(&buffer[..read]),
                    }
                }
                if let Some(line) = String::from_utf8_lossy(&head).lines().next() {
                    recorded
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(line.to_owned());
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    Ok((url, lines))
}
