//! Standalone challenge servers over real sockets, and the webroot solver over a real directory.

use std::error::Error;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use lers_proto::{ACME_TLS_ALPN_PROTOCOL, ChallengeToken, JwkThumbprint, SubjectId};
use lers_solver::{
    AcmeResolvesServerCert, ChallengeContext, ChallengeSolver, CleanupReaper, Http01Responder,
    Http01Server, Http01Solver, ReaperOptions, SolverError, TlsAlpn01Server, TlsAlpn01Solver,
    WebrootSolver,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{self, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

type TestResult = Result<(), Box<dyn Error>>;

const TOKEN: &str = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
const ACME_IDENTIFIER_OID: &str = "1.3.6.1.5.5.7.1.31";
/// Loopback with a port chosen by the system.
const LOCALHOST: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

#[expect(
    clippy::expect_used,
    reason = "test helper: inputs are fixed, valid constants"
)]
fn challenge_for(subject: &str) -> ChallengeContext {
    ChallengeContext::new(
        SubjectId::try_new(subject).expect("test identifier must be valid"),
        ChallengeToken::try_new(TOKEN).expect("test token must be valid"),
        &JwkThumbprint::from_digest(&[7; 32]),
    )
}

fn challenge_path() -> String {
    format!("/.well-known/acme-challenge/{TOKEN}")
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Sends one request over a new connection and reads the response until the server closes it.
async fn exchange(
    address: SocketAddr,
    method: &str,
    path: &str,
) -> Result<HttpResponse, Box<dyn Error>> {
    let mut stream = TcpStream::connect(address).await?;
    let request =
        format!("{method} {path} HTTP/1.1\r\nHost: www.example.com\r\nContent-Length: 0\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;

    let end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("the response head is incomplete")?;
    let head = std::str::from_utf8(&raw[..end])?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .ok_or("the status line is missing")?
        .parse()?;
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    Ok(HttpResponse {
        status,
        headers,
        body: raw[end + 4..].to_vec(),
    })
}

#[tokio::test]
async fn http01_server_answers_only_for_leased_tokens() -> TestResult {
    let responder = Http01Responder::new();
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let server = Http01Server::bind(LOCALHOST, responder.clone()).await?;
    let address = server.local_addr();
    let path = challenge_path();
    assert_eq!(exchange(address, "GET", &path).await?.status, 404);

    let challenge = challenge_for("www.example.com");
    let lease = Http01Solver::new(&responder, reaper)
        .present(&challenge)
        .await?;
    let key_authorization = challenge.key_authorization().as_str();
    let get = exchange(address, "GET", &path).await?;
    assert_eq!(get.status, 200);
    assert_eq!(get.header("content-type"), Some("text/plain"));
    assert_eq!(get.body, key_authorization.as_bytes());

    let head = exchange(address, "HEAD", &path).await?;
    assert_eq!(head.status, 200);
    assert_eq!(
        head.header("content-length"),
        Some(key_authorization.len().to_string().as_str())
    );
    assert_eq!(head.body, Vec::<u8>::new());

    let post = exchange(address, "POST", &path).await?;
    assert_eq!(post.status, 405);
    assert_eq!(post.header("allow"), Some("GET, HEAD"));

    for other in [
        "/".to_owned(),
        "/.well-known/acme-challenge/".to_owned(),
        format!("{path}x"),
    ] {
        assert_eq!(
            exchange(address, "GET", &other).await?.status,
            404,
            "{other}"
        );
    }

    lease.release().await?;
    assert_eq!(exchange(address, "GET", &path).await?.status, 404);
    server.shutdown().await;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn http01_server_drops_clients_that_send_no_request() -> TestResult {
    let server = Http01Server::bind(LOCALHOST, Http01Responder::new()).await?;
    let mut client = TcpStream::connect(server.local_addr()).await?;
    let started = Instant::now();
    // Only the time at which the server closes the connection matters, not how it closes it.
    let _ = client.read_to_end(&mut Vec::new()).await;
    let waited = started.elapsed();
    assert!(
        (Duration::from_secs(10)..Duration::from_secs(30)).contains(&waited),
        "the header read timeout should close the connection, not the connection timeout: \
         {waited:?}"
    );
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn binding_an_address_in_use_names_the_address() -> TestResult {
    let server = Http01Server::bind(LOCALHOST, Http01Responder::new()).await?;
    let address = server.local_addr();
    let result =
        TlsAlpn01Server::bind(address, Arc::new(AcmeResolvesServerCert::standalone())).await;
    assert!(
        matches!(
            &result,
            Err(SolverError::Bind { address: failed, source })
                if *failed == address && source.kind() == io::ErrorKind::AddrInUse
        ),
        "{result:?}"
    );
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn shutdown_releases_the_address() -> TestResult {
    let server = Http01Server::bind(LOCALHOST, Http01Responder::new()).await?;
    let address = server.local_addr();
    server.shutdown().await;
    let rebound = Http01Server::bind(address, Http01Responder::new()).await?;
    assert_eq!(rebound.local_addr(), address);
    rebound.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn tls_alpn01_server_serves_challenge_certificates_only_to_validators() -> TestResult {
    let resolver = Arc::new(AcmeResolvesServerCert::standalone());
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let server = TlsAlpn01Server::bind(LOCALHOST, Arc::clone(&resolver)).await?;
    let address = server.local_addr();
    let challenge = challenge_for("www.example.com");
    let lease = TlsAlpn01Solver::new(&resolver, reaper)
        .present(&challenge)
        .await?;

    let validator = tls_handshake(address, "www.example.com", &[ACME_TLS_ALPN_PROTOCOL]).await?;
    assert_eq!(validator.alpn.as_deref(), Some(ACME_TLS_ALPN_PROTOCOL));
    let (_, certificate) = x509_parser::parse_x509_certificate(&validator.leaf)?;
    let extension = certificate
        .extensions()
        .iter()
        .find(|extension| extension.oid.to_id_string() == ACME_IDENTIFIER_OID)
        .ok_or("the challenge certificate must carry the acmeIdentifier extension")?;
    assert_eq!(
        extension.value,
        [&[0x04, 0x20][..], &challenge.tls_alpn01_digest()].concat()
    );

    assert!(
        tls_handshake(address, "other.example.com", &[ACME_TLS_ALPN_PROTOCOL])
            .await
            .is_err(),
        "names without a challenge get no certificate"
    );
    assert!(
        tls_handshake(address, "www.example.com", &[b"h2"])
            .await
            .is_err(),
        "clients that do not offer acme-tls/1 get no certificate"
    );

    lease.release().await?;
    assert!(
        tls_handshake(address, "www.example.com", &[ACME_TLS_ALPN_PROTOCOL])
            .await
            .is_err(),
        "validators get no certificate after cleanup"
    );
    server.shutdown().await;
    Ok(())
}

struct TlsOutcome {
    leaf: Vec<u8>,
    alpn: Option<Vec<u8>>,
}

/// Completes a TLS handshake over TCP and returns the leaf certificate and the negotiated ALPN.
async fn tls_handshake(
    address: SocketAddr,
    server_name: &str,
    alpn: &[&[u8]],
) -> Result<TlsOutcome, Box<dyn Error>> {
    let provider = Arc::new(crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate(provider)))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let stream = TcpStream::connect(address).await?;
    let connection = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(server_name.to_owned())?, stream)
        .await?;
    let (_, session) = connection.get_ref();
    let leaf = session
        .peer_certificates()
        .and_then(<[CertificateDer<'_>]>::first)
        .ok_or("the server sent no certificate")?
        .to_vec();
    Ok(TlsOutcome {
        leaf,
        alpn: session.alpn_protocol().map(<[u8]>::to_vec),
    })
}

/// Verifier that accepts any certificate and signature: these tests only check which certificate
/// the listener sends. `contracts.rs` checks that the challenge certificate's key signs the
/// handshake.
#[derive(Debug)]
struct AcceptAnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Returns the sorted names in a directory.
fn entries(directory: &Path) -> io::Result<Vec<String>> {
    let mut names = fs::read_dir(directory)?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort();
    Ok(names)
}

#[cfg(unix)]
fn mode(path: &Path) -> io::Result<u32> {
    use std::os::unix::fs::PermissionsExt;
    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}

#[tokio::test]
async fn webroot_solver_writes_public_files_and_removes_them() -> TestResult {
    let webroot = tempfile::tempdir()?;
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let challenge = challenge_for("www.example.com");
    let lease = WebrootSolver::new(webroot.path(), reaper)
        .present(&challenge)
        .await?;

    let well_known = webroot.path().join(".well-known");
    let directory = well_known.join("acme-challenge");
    let file = directory.join(TOKEN);
    assert_eq!(
        fs::read_to_string(&file)?,
        challenge.key_authorization().as_str()
    );
    assert_eq!(
        entries(&directory)?,
        [TOKEN],
        "no temporary file may be left behind"
    );
    #[cfg(unix)]
    {
        assert_eq!(mode(&file)?, 0o644);
        assert_eq!(mode(&directory)?, 0o755);
        assert_eq!(mode(&well_known)?, 0o755);
    }

    lease.release().await?;
    assert!(!file.exists());
    assert!(
        directory.is_dir(),
        "the directories stay for later challenges"
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn webroot_solver_leaves_existing_directories_alone() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let webroot = tempfile::tempdir()?;
    let directory = webroot.path().join(".well-known").join("acme-challenge");
    fs::create_dir_all(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o750))?;
    // Left over from an interrupted attempt.
    fs::write(directory.join(format!(".{TOKEN}.tmp")), "stale")?;

    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let challenge = challenge_for("www.example.com");
    let lease = WebrootSolver::new(webroot.path(), reaper)
        .present(&challenge)
        .await?;
    assert_eq!(mode(&directory)?, 0o750);
    assert_eq!(
        fs::read_to_string(directory.join(TOKEN))?,
        challenge.key_authorization().as_str()
    );
    assert_eq!(entries(&directory)?, [TOKEN]);

    lease.release().await?;
    assert_eq!(entries(&directory)?, Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn webroot_solver_needs_an_existing_webroot() -> TestResult {
    let parent = tempfile::tempdir()?;
    let webroot = parent.path().join("missing");
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let result = WebrootSolver::new(&webroot, reaper.clone())
        .present(&challenge_for("www.example.com"))
        .await;
    reaper.flush().await;
    let Err(SolverError::WebrootIo { path, source }) = result else {
        return Err(format!("expected a webroot error, got {result:?}").into());
    };
    assert_eq!(path, webroot.join(".well-known"));
    assert_eq!(source.kind(), io::ErrorKind::NotFound);
    assert!(!webroot.exists(), "the webroot itself is never created");
    Ok(())
}

#[tokio::test]
async fn webroot_solver_rejects_wildcards() -> TestResult {
    let webroot = tempfile::tempdir()?;
    let solver = WebrootSolver::new(
        webroot.path(),
        CleanupReaper::spawn(ReaperOptions::default()),
    );
    let result = solver.present(&challenge_for("*.example.com")).await;
    assert!(
        matches!(
            result,
            Err(SolverError::UnsupportedSubject {
                challenge: "http-01",
                ..
            })
        ),
        "{result:?}"
    );
    assert_eq!(
        entries(webroot.path())?,
        Vec::<String>::new(),
        "nothing is written"
    );
    Ok(())
}

#[tokio::test]
async fn cancelling_a_webroot_present_still_removes_the_file() -> TestResult {
    let webroot = tempfile::tempdir()?;
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let solver = WebrootSolver::new(webroot.path(), reaper.clone());
    let challenge = challenge_for("www.example.com");
    // A zero timeout polls `present` once, which starts the write, and then drops it.
    let outcome = tokio::time::timeout(Duration::ZERO, solver.present(&challenge)).await;
    drop(outcome);
    reaper.flush().await;
    assert_eq!(
        entries(&webroot.path().join(".well-known").join("acme-challenge"))?,
        Vec::<String>::new()
    );
    Ok(())
}
