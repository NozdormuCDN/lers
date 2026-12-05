//! The cloud providers send their API requests through the proxy of their `ProviderOptions`.

use std::error::Error;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use lers_dns::{DnsError, ProviderConfig, ProviderOptions, ProviderRegistry};
use lers_http::Proxy;
use lers_proto::{Dns01TxtValue, Fqdn};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn Error>>;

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

#[tokio::test]
async fn cloud_providers_send_their_api_requests_through_the_proxy() -> TestResult {
    let (url, lines) = refusing_proxy().await?;
    let options = ProviderOptions {
        proxy: Some(Proxy::new(url.parse()?)?),
    };
    let registry = ProviderRegistry::with_builtin_providers();
    let name = Fqdn::try_new("_acme-challenge.example.com")?;
    let value = Dns01TxtValue::from_digest(&[1; 32]);
    let providers = [
        ("cloudflare", "api_token = \"token\"", "api.cloudflare.com"),
        (
            "alidns",
            "access_key_id = \"id\"\naccess_key_secret = \"secret\"",
            "alidns.aliyuncs.com",
        ),
        (
            "dnspod",
            "secret_id = \"id\"\nsecret_key = \"secret\"",
            "dnspod.tencentcloudapi.com",
        ),
        (
            "route53",
            "access_key_id = \"id\"\nsecret_access_key = \"secret\"",
            "route53.amazonaws.com",
        ),
    ];

    let mut attempts = JoinSet::new();
    for (kind, settings, _) in providers {
        let config: ProviderConfig = toml::from_str(settings)?;
        let provider = registry.build(kind, &config, &options)?;
        let (name, value) = (name.clone(), value.clone());
        attempts.spawn(async move { (kind, provider.present(&name, &value).await) });
    }
    while let Some(attempt) = attempts.join_next().await {
        let (kind, result) = attempt?;
        assert!(
            matches!(result, Err(DnsError::Transport { .. })),
            "{kind}: {result:?}"
        );
    }

    let lines = lines.lock().expect("request lines").clone();
    for (kind, _, host) in providers {
        let connect = format!("CONNECT {host}:443 HTTP/1.1");
        assert!(lines.contains(&connect), "{kind}: {lines:?}");
    }
    Ok(())
}
