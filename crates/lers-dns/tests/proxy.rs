//! Every cloud provider that a `ProviderRegistry` builds sends its API requests through the proxy
//! of its `ProviderOptions`. The test covers each registered provider that calls an API, a new
//! one included, with nothing but its required settings.

use std::error::Error;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use lers_dns::{DnsError, ProviderConfig, ProviderMeta, ProviderOptions, ProviderRegistry};
use lers_http::Proxy;
use lers_proto::{Dns01TxtValue, Fqdn};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn Error>>;

/// The kinds of the built-in providers that call no API, and so never use the proxy.
const LOCAL_KINDS: [&str; 2] = ["exec", "memory"];

/// The value of every required setting, which every cloud provider accepts.
const PLACEHOLDER: &str = "LersProxyTest1";

/// The API hosts of the built-in cloud providers.
const HOSTS: [(&str, &str); 4] = [
    ("alidns", "alidns.aliyuncs.com"),
    ("cloudflare", "api.cloudflare.com"),
    ("dnspod", "dnspod.tencentcloudapi.com"),
    ("route53", "route53.amazonaws.com"),
];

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

/// The required settings of the provider that `meta` describes, each set to [`PLACEHOLDER`].
fn required_settings(meta: &ProviderMeta) -> Result<ProviderConfig, Box<dyn Error>> {
    let table: toml::Table = meta
        .fields
        .iter()
        .filter(|field| field.is_required())
        .map(|field| (field.name().to_owned(), PLACEHOLDER.into()))
        .collect();
    Ok(toml::Value::Table(table).try_into()?)
}

#[tokio::test]
async fn every_cloud_provider_sends_its_api_requests_through_the_proxy() -> TestResult {
    let registry = ProviderRegistry::with_builtin_providers();
    let name = Fqdn::try_new("_acme-challenge.example.com")?;
    let value = Dns01TxtValue::from_digest(&[1; 32]);

    // Each provider gets a proxy of its own, so that every request line is known to be its.
    let mut attempts = JoinSet::new();
    for meta in registry.providers() {
        if LOCAL_KINDS.contains(&meta.kind) {
            continue;
        }
        let (url, lines) = refusing_proxy().await?;
        let options = ProviderOptions {
            proxy: Some(Proxy::new(url.parse()?)?),
        };
        let provider = registry.build(meta.kind, &required_settings(&meta)?, &options)?;
        let (name, value) = (name.clone(), value.clone());
        attempts.spawn(async move { (meta.kind, provider.present(&name, &value).await, lines) });
    }

    let mut checked = 0;
    while let Some(attempt) = attempts.join_next().await {
        let (kind, result, lines) = attempt?;
        assert!(
            matches!(result, Err(DnsError::Transport { .. })),
            "{kind}: {result:?}"
        );
        let lines = lines.lock().unwrap_or_else(PoisonError::into_inner).clone();
        assert!(
            !lines.is_empty()
                && lines
                    .iter()
                    .all(|line| line.starts_with("CONNECT ") && line.ends_with(":443 HTTP/1.1")),
            "{kind}: {lines:?}"
        );
        if let Some((_, host)) = HOSTS.iter().find(|(known, _)| *known == kind) {
            let connect = format!("CONNECT {host}:443 HTTP/1.1");
            assert!(lines.contains(&connect), "{kind}: {lines:?}");
        }
        checked += 1;
    }
    assert!(checked > 0, "no cloud provider is registered");
    Ok(())
}
