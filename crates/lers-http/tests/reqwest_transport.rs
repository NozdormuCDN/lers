//! `ReqwestTransport` against a local HTTP/1.1 server.

use std::error::Error;
use std::io;

use http::{Method, Request, StatusCode};
use lers_http::{
    HttpError, HttpTransport, Proxy, ReqwestTransport, TransportOptions, TrustAnchors,
};
use secrecy::SecretString;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

type TestResult = Result<(), Box<dyn Error>>;

/// Size limit of response bodies.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Accepts one connection, reads the request head and answers with `response`.
///
/// Returns the server's URL and the task, which yields the request head.
async fn serve_once(response: Vec<u8>) -> io::Result<(String, JoinHandle<io::Result<String>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/", listener.local_addr()?);
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut head = Vec::new();
        let mut buffer = [0; 1024];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            head.extend_from_slice(&buffer[..read]);
        }
        // A client that rejects the response hangs up before reading all of it, so the write
        // may fail.
        let _ = stream.write_all(&response).await;
        Ok(String::from_utf8_lossy(&head).into_owned())
    });
    Ok((url, task))
}

/// An HTTP/1.1 response whose body is `length` bytes.
fn response_with_body(length: usize) -> Vec<u8> {
    let mut response =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n")
            .into_bytes();
    response.resize(response.len() + length, b'x');
    response
}

#[tokio::test]
async fn returns_the_status_headers_and_body() -> TestResult {
    let (url, server) = serve_once(
        b"HTTP/1.1 201 Created\r\nContent-Length: 5\r\nX-Answer: yes\r\nConnection: close\r\n\r\nhello"
            .to_vec(),
    )
    .await?;
    let transport = ReqwestTransport::new(&TransportOptions {
        user_agent: "lers-test/1".to_owned(),
        ..TransportOptions::default()
    })?;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&url)
        .body(b"ping".to_vec())?;
    let response = transport.send(request).await?;

    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(response.headers()["x-answer"], "yes");
    assert_eq!(response.body(), b"hello");
    let head = server.await??.to_ascii_lowercase();
    assert!(head.starts_with("post / http/1.1\r\n"), "{head}");
    assert!(head.contains("\r\nuser-agent: lers-test/1\r\n"), "{head}");
    Ok(())
}

#[tokio::test]
async fn accepts_a_body_up_to_the_limit_and_rejects_a_larger_one() -> TestResult {
    let transport = ReqwestTransport::new(&TransportOptions::default())?;

    let (url, server) = serve_once(response_with_body(MAX_RESPONSE_BYTES)).await?;
    let response = transport.send(Request::get(&url).body(Vec::new())?).await?;
    assert_eq!(response.body().len(), MAX_RESPONSE_BYTES);
    server.await??;

    let (url, server) = serve_once(response_with_body(MAX_RESPONSE_BYTES + 1)).await?;
    let result = transport.send(Request::get(&url).body(Vec::new())?).await;
    assert!(
        matches!(
            result,
            Err(HttpError::ResponseTooLarge {
                limit: MAX_RESPONSE_BYTES
            })
        ),
        "{result:?}"
    );
    server.await??;
    Ok(())
}

#[tokio::test]
async fn a_refused_connection_is_a_transport_error() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/", listener.local_addr()?);
    drop(listener);
    let transport = ReqwestTransport::new(&TransportOptions::default())?;

    let result = transport.send(Request::get(&url).body(Vec::new())?).await;

    assert!(matches!(result, Err(HttpError::Transport(_))), "{result:?}");
    Ok(())
}

/// A proxy at `url` that authenticates as `lers` with the password `s3cret`.
fn proxy_with_credentials(url: &str) -> Result<Proxy, Box<dyn Error>> {
    Ok(Proxy::new(url.parse()?)?.with_basic_auth("lers", SecretString::from("s3cret"))?)
}

/// `Proxy-Authorization` header of the user `lers` with the password `s3cret`, in lowercase.
const PROXY_AUTHORIZATION: &str = "\r\nproxy-authorization: basic bgvyczpzm2nyzxq=\r\n";

#[tokio::test]
async fn forwards_http_requests_through_the_proxy_with_its_credentials() -> TestResult {
    let (proxy_url, proxy) = serve_once(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_vec(),
    )
    .await?;
    let transport = ReqwestTransport::new(&TransportOptions {
        proxy: Some(proxy_with_credentials(&proxy_url)?),
        ..TransportOptions::default()
    })?;

    let request = Request::get("http://acme.example/directory").body(Vec::new())?;
    let response = transport.send(request).await?;

    assert_eq!(response.body(), b"hello");
    let head = proxy.await??.to_ascii_lowercase();
    assert!(
        head.starts_with("get http://acme.example/directory http/1.1\r\n"),
        "{head}"
    );
    assert!(head.contains(PROXY_AUTHORIZATION), "{head}");
    Ok(())
}

#[tokio::test]
async fn tunnels_https_requests_through_the_proxy() -> TestResult {
    let (proxy_url, proxy) = serve_once(
        b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n".to_vec(),
    )
    .await?;
    let transport = ReqwestTransport::new(&TransportOptions {
        proxy: Some(proxy_with_credentials(&proxy_url)?),
        ..TransportOptions::default()
    })?;

    let request = Request::get("https://acme.example/directory").body(Vec::new())?;
    let result = transport.send(request).await;

    assert!(matches!(result, Err(HttpError::Transport(_))), "{result:?}");
    let head = proxy.await??.to_ascii_lowercase();
    assert!(
        head.starts_with("connect acme.example:443 http/1.1\r\n"),
        "{head}"
    );
    assert!(head.contains(PROXY_AUTHORIZATION), "{head}");
    Ok(())
}

#[test]
fn unusable_proxy_settings_are_rejected() -> TestResult {
    for url in [
        "socks5://proxy.example:1080",
        "http://lers:s3cret@proxy.example:3128",
        "http://proxy.example:3128/path",
        "http://proxy.example:3128/?query",
        "http://proxy.example:3128/#fragment",
    ] {
        let result = Proxy::new(url.parse()?);
        assert!(
            matches!(result, Err(HttpError::InvalidProxy { .. })),
            "{url}: {result:?}"
        );
    }
    let proxy = Proxy::new("https://proxy.example:8443".parse()?)?;
    assert_eq!(proxy.url().as_str(), "https://proxy.example:8443/");
    assert_eq!(proxy.username(), None);

    for (username, password) in [
        ("le:rs", "s3cret"),
        ("le\nrs", "s3cret"),
        ("lers", "s3cret\n"),
    ] {
        let result = proxy
            .clone()
            .with_basic_auth(username, SecretString::from(password));
        assert!(
            matches!(result, Err(HttpError::InvalidProxy { .. })),
            "{username:?}: {result:?}"
        );
    }
    Ok(())
}

#[test]
fn debug_output_never_shows_the_proxy_password() -> TestResult {
    let proxy = proxy_with_credentials("http://proxy.example:3128")?;
    let options = TransportOptions {
        proxy: Some(proxy.clone()),
        ..TransportOptions::default()
    };
    let transport = ReqwestTransport::new(&options)?;

    let proxy = format!("{proxy:?}");
    assert!(proxy.contains("http://proxy.example:3128/"), "{proxy}");
    assert!(proxy.contains("lers"), "{proxy}");
    for output in [proxy, format!("{options:?}"), format!("{transport:?}")] {
        assert!(!output.contains("s3cret"), "{output}");
        assert!(!output.contains("bGVyczpzM2NyZXQ="), "{output}");
    }
    Ok(())
}

#[test]
fn an_empty_trust_store_is_rejected() {
    let result = ReqwestTransport::new(&TransportOptions {
        trust_anchors: TrustAnchors::Only(Vec::new()),
        ..TransportOptions::default()
    });

    assert!(matches!(result, Err(HttpError::Tls(_))), "{result:?}");
}
