//! `lers-solver` contract tests: cancellation-safe cleanup, concurrency policies and TLS-ALPN-01
//! multiplexing.

use std::error::Error;
use std::future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use lers_dns::{
    DnsError, DnsProvider, DynDnsProvider, MemoryDnsProvider, Propagation, ZoneLocator,
};
use lers_proto::{
    ACME_TLS_ALPN_PROTOCOL, ChallengeToken, ChallengeType, Dns01TxtValue, DnsName, Fqdn,
    JwkThumbprint, SubjectId,
};
use lers_solver::{
    AcmeResolvesServerCert, ChallengeContext, ChallengeSolver, CleanupReaper, ConcurrencyLimiter,
    ConcurrencyPolicy, Dns01Solver, DynChallengeSolver, Http01Responder, Http01Solver,
    ReaperOptions, SolverError, TlsAlpn01Solver, alpn_server_config, with_challenge,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{self, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, Connection, DigitallySignedStruct,
    ServerConfig, ServerConnection, SignatureScheme,
};
use tokio::net::UdpSocket;
use tokio::time;
use x509_parser::extensions::GeneralName;

const SHORT: Duration = Duration::from_millis(50);
const TOKEN: &str = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
const ACME_IDENTIFIER_OID: &str = "1.3.6.1.5.5.7.1.31";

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

#[expect(
    clippy::expect_used,
    reason = "test helper: inputs are fixed, valid constants"
)]
fn record_for(domain: &str) -> Fqdn {
    DnsName::try_new(domain)
        .expect("test domain must be valid")
        .acme_challenge_fqdn()
        .expect("challenge FQDN must be valid")
}

fn memory_solver(memory: &MemoryDnsProvider, reaper: &CleanupReaper) -> Dns01Solver {
    Dns01Solver::new(DynDnsProvider::new(memory.clone()), reaper.clone())
}

#[tokio::test]
async fn select_cancellation_hands_cleanup_to_reaper() {
    let memory = MemoryDnsProvider::new();
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let solver = memory_solver(&memory, &reaper);
    let challenge = challenge_for("www.example.com");
    let record = record_for("www.example.com");
    let entered = AtomicBool::new(false);

    let validation = with_challenge(&solver, &challenge, async |ctx: &ChallengeContext| {
        assert_eq!(
            memory.txt_values(&record).await,
            [ctx.dns01_txt_value()],
            "the `_acme-challenge` TXT record must be live inside the scope"
        );
        entered.store(true, Ordering::SeqCst);
        // Simulate a CA validation result that never arrives.
        future::pending::<()>().await;
    });
    tokio::select! {
        outcome = validation => panic!("the stalled validation must not complete: {outcome:?}"),
        () = time::sleep(SHORT) => {}
    }

    assert!(
        entered.load(Ordering::SeqCst),
        "the scope must start before cancellation"
    );
    reaper.flush().await;
    assert!(
        memory.txt_values(&record).await.is_empty(),
        "CleanupReaper must remove the `_acme-challenge` TXT record after cancellation"
    );
    assert!(memory.is_empty().await, "no records should remain");
}

#[tokio::test]
async fn timeout_cancellation_cleans_up() {
    let memory = MemoryDnsProvider::new();
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let solver = memory_solver(&memory, &reaper);
    let challenge = challenge_for("*.example.com");

    let outcome = time::timeout(
        SHORT,
        with_challenge(&solver, &challenge, async |_: &ChallengeContext| {
            future::pending::<()>().await;
        }),
    )
    .await;
    assert!(
        outcome.is_err(),
        "the outer timeout must fire while the scope is pending"
    );

    reaper.flush().await;
    assert!(
        memory.is_empty().await,
        "the wildcard TXT record must also be removed after the timeout"
    );
}

#[tokio::test]
async fn completed_scope_releases_before_returning() {
    let memory = MemoryDnsProvider::new();
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let solver = memory_solver(&memory, &reaper);
    let challenge = challenge_for("example.com");

    let seen = with_challenge(&solver, &challenge, async |ctx: &ChallengeContext| {
        memory.txt_values(&record_for("example.com")).await == [ctx.dns01_txt_value()]
    })
    .await
    .expect("setup must succeed");

    assert!(
        seen,
        "the record must already be published while the scope runs"
    );
    assert!(
        memory.is_empty().await,
        "cleanup must finish before release returns, without a flush"
    );
}

#[tokio::test]
async fn erased_solvers_delegate_and_keep_cleanup_on_drop() {
    let memory = MemoryDnsProvider::new();
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let dns = DynChallengeSolver::new(memory_solver(&memory, &reaper));
    let http = DynChallengeSolver::new(Http01Solver::new(&Http01Responder::new(), reaper.clone()));
    assert_eq!(dns.challenge_type(), ChallengeType::Dns01);
    assert_eq!(http.challenge_type(), ChallengeType::Http01);
    assert!(format!("{dns:?}").contains("Dns01Solver"), "{dns:?}");

    let challenge = challenge_for("www.example.com");
    let lease = dns.present(&challenge).await.expect("setup must succeed");
    assert_eq!(
        memory.txt_values(&record_for("www.example.com")).await,
        [challenge.dns01_txt_value()]
    );
    drop(lease);
    reaper.flush().await;
    assert!(
        memory.is_empty().await,
        "dropping a lease from an erased solver must still hand cleanup to the reaper"
    );
}

/// Provider whose `present` never returns after writing the record.
///
/// This simulates an API call that took effect but whose response was lost.
#[derive(Debug)]
struct StalledProvider {
    records: MemoryDnsProvider,
    written: Arc<AtomicBool>,
}

impl DnsProvider for StalledProvider {
    fn name(&self) -> &'static str {
        "stalled"
    }

    async fn present(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), DnsError> {
        self.records.present(fqdn, value).await?;
        self.written.store(true, Ordering::SeqCst);
        future::pending().await
    }

    async fn cleanup(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), DnsError> {
        self.records.cleanup(fqdn, value).await
    }
}

#[tokio::test]
async fn cancellation_inside_present_still_cleans_up() {
    let memory = MemoryDnsProvider::new();
    let written = Arc::new(AtomicBool::new(false));
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let provider = StalledProvider {
        records: memory.clone(),
        written: Arc::clone(&written),
    };
    let solver = Dns01Solver::new(DynDnsProvider::new(provider), reaper.clone());

    let outcome = time::timeout(SHORT, solver.present(&challenge_for("example.com"))).await;
    assert!(
        outcome.is_err(),
        "present must time out while the provider hangs"
    );
    assert!(
        written.load(Ordering::SeqCst),
        "the record must be written before cancellation"
    );

    reaper.flush().await;
    assert!(
        memory.is_empty().await,
        "the lease is created before the provider call, so cancellation still cleans up"
    );
}

/// Memory provider that declares a short propagation timeout.
#[derive(Debug)]
struct QuickPropagation {
    records: MemoryDnsProvider,
}

impl DnsProvider for QuickPropagation {
    fn name(&self) -> &'static str {
        "quick"
    }

    fn propagation(&self) -> Propagation {
        Propagation {
            timeout: Duration::from_millis(300),
            polling_interval: Duration::from_millis(50),
            ttl: 60,
        }
    }

    async fn present(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), DnsError> {
        self.records.present(fqdn, value).await
    }

    async fn cleanup(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), DnsError> {
        self.records.cleanup(fqdn, value).await
    }
}

/// Starts a DNS server on 127.0.0.1 that answers CNAME queries with NXDOMAIN, so that names have
/// no CNAME, and refuses every other query.
async fn refusing_dns_server() -> Result<SocketAddr, Box<dyn Error>> {
    const CNAME: u16 = 5;
    const NXDOMAIN: u8 = 3;
    const REFUSED: u8 = 5;
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = socket.local_addr()?;
    tokio::spawn(async move {
        let mut message = [0; 1024];
        while let Ok((length, peer)) = socket.recv_from(&mut message).await {
            let Some(query_type) = query_type(&message[..length]) else {
                continue;
            };
            // Turn the query into its response: set QR and the response code.
            message[2] |= 0x80;
            let code = if query_type == CNAME {
                NXDOMAIN
            } else {
                REFUSED
            };
            message[3] = (message[3] & 0xf0) | code;
            if socket.send_to(&message[..length], peer).await.is_err() {
                return;
            }
        }
    });
    Ok(address)
}

/// The type of the first question of a DNS query.
fn query_type(message: &[u8]) -> Option<u16> {
    // The question follows the 12-byte header: a name made of length-prefixed labels, a zero
    // length, then the type.
    let mut position = 12;
    loop {
        let length = usize::from(*message.get(position)?);
        position += 1;
        if length == 0 {
            let bytes = message.get(position..position + 2)?;
            return Some(u16::from_be_bytes([bytes[0], bytes[1]]));
        }
        position += length;
    }
}

#[tokio::test]
async fn records_that_do_not_propagate_fail_the_setup_and_are_cleaned_up()
-> Result<(), Box<dyn Error>> {
    let resolver = refusing_dns_server().await?;
    let memory = MemoryDnsProvider::new();
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let provider = QuickPropagation {
        records: memory.clone(),
    };
    let solver = Dns01Solver::new(DynDnsProvider::new(provider), reaper.clone())
        .with_propagation_check(Arc::new(ZoneLocator::with_nameservers(&[resolver])?));

    let error = solver
        .present(&challenge_for("www.example.com"))
        .await
        .expect_err("the zone of the record cannot be found");
    assert!(
        matches!(&error, SolverError::PropagationTimeout { record, timeout, reason }
            if record == "_acme-challenge.www.example.com."
                && *timeout == Duration::from_millis(300)
                && reason.starts_with("failed to resolve `_acme-challenge.www.example.com.`")),
        "{error}"
    );
    reaper.flush().await;
    assert!(
        memory.is_empty().await,
        "a record that did not propagate must be cleaned up"
    );
    Ok(())
}

#[tokio::test]
async fn global_serial_permit_lives_until_cleanup() {
    let memory = MemoryDnsProvider::with_concurrency_policy(ConcurrencyPolicy::GlobalSerial);
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let solver = memory_solver(&memory, &reaper);

    let first = solver
        .present(&challenge_for("a.example.com"))
        .await
        .expect("first challenge setup must succeed");
    let blocked = time::timeout(SHORT, solver.present(&challenge_for("b.example.com"))).await;
    assert!(
        blocked.is_err(),
        "global serial: the second challenge must wait until the first lease is released"
    );

    first.release().await.expect("release must succeed");
    let second = time::timeout(
        Duration::from_secs(5),
        solver.present(&challenge_for("b.example.com")),
    )
    .await
    .expect("the permit must be granted right after release")
    .expect("second challenge setup must succeed");
    second.release().await.expect("release must succeed");
    assert!(memory.is_empty().await);
}

#[tokio::test]
async fn keyed_limiter_only_serializes_the_same_zone() {
    let limiter = ConcurrencyLimiter::new();
    let zone_a = Fqdn::try_new("a.example.").expect("FQDN must be valid");
    let zone_b = Fqdn::try_new("b.example.").expect("FQDN must be valid");

    let held = limiter
        .acquire(ConcurrencyPolicy::KeyedByZone, Some(&zone_a))
        .await;
    assert!(held.is_exclusive());

    let other_zone = time::timeout(
        SHORT,
        limiter.acquire(ConcurrencyPolicy::KeyedByZone, Some(&zone_b)),
    )
    .await
    .expect("different zones must not block each other");
    let same_zone = time::timeout(
        SHORT,
        limiter.acquire(ConcurrencyPolicy::KeyedByZone, Some(&zone_a)),
    )
    .await;
    assert!(same_zone.is_err(), "the same zone must be serialized");

    let unknown_zone = time::timeout(SHORT, limiter.acquire(ConcurrencyPolicy::KeyedByZone, None))
        .await
        .expect("an unknown zone must fall back to the global lock, which is free right now");
    let global = time::timeout(
        SHORT,
        limiter.acquire(ConcurrencyPolicy::GlobalSerial, None),
    )
    .await;
    assert!(
        global.is_err(),
        "the unknown-zone permit must hold the global lock"
    );

    let parallel = time::timeout(
        SHORT,
        limiter.acquire(ConcurrencyPolicy::Parallel, Some(&zone_a)),
    )
    .await
    .expect("the parallel policy must never block");
    assert!(!parallel.is_exclusive());

    drop((held, other_zone, unknown_zone, parallel));
    let again = time::timeout(
        SHORT,
        limiter.acquire(ConcurrencyPolicy::KeyedByZone, Some(&zone_a)),
    )
    .await
    .expect("the same zone must be acquirable again after release");
    assert!(again.is_exclusive());
}

#[tokio::test]
async fn solvers_reject_identifiers_their_challenge_cannot_validate() {
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let dns = memory_solver(&MemoryDnsProvider::new(), &reaper);
    let error = dns
        .present(&challenge_for("192.0.2.1"))
        .await
        .expect_err("DNS-01 must reject IP addresses");
    assert!(
        matches!(
            &error,
            SolverError::UnsupportedSubject {
                challenge: "dns-01",
                ..
            }
        ),
        "{error}"
    );

    let http = Http01Solver::new(&Http01Responder::new(), reaper.clone());
    let error = http
        .present(&challenge_for("*.example.com"))
        .await
        .expect_err("HTTP-01 must reject wildcards");
    assert!(
        matches!(
            &error,
            SolverError::UnsupportedSubject {
                challenge: "http-01",
                ..
            }
        ),
        "{error}"
    );

    let tls = TlsAlpn01Solver::new(&AcmeResolvesServerCert::standalone(), reaper);
    tls.present(&challenge_for("*.example.com"))
        .await
        .expect_err("TLS-ALPN-01 must reject wildcards");
}

#[tokio::test]
async fn http01_responder_serves_key_authorization_while_leased() {
    let responder = Http01Responder::new();
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let solver = Http01Solver::new(&responder, reaper);
    let challenge = challenge_for("example.com");
    let path = format!("/.well-known/acme-challenge/{TOKEN}");

    let lease = solver
        .present(&challenge)
        .await
        .expect("setup must succeed");
    assert_eq!(
        responder.respond(&path).as_ref(),
        Some(challenge.key_authorization())
    );
    assert_eq!(
        responder.respond("/.well-known/acme-challenge/unknown"),
        None
    );
    assert_eq!(
        responder.respond(&format!("/{TOKEN}")),
        None,
        "the path prefix must match"
    );

    lease.release().await.expect("release must succeed");
    assert_eq!(
        responder.respond(&path),
        None,
        "must stop responding after release"
    );
}

#[tokio::test]
async fn alpn_multiplexer_serves_challenge_cert_only_to_acme_validators() {
    let fallback = lers_crypto::build_tls_alpn_01_cert(
        &SubjectId::try_new("fallback.example").expect("identifier must be valid"),
        [0; 32],
    )
    .expect("application certificate must build");
    let resolver = Arc::new(AcmeResolvesServerCert::new(Arc::new(FixedCert(Arc::new(
        fallback,
    )))));
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let solver = TlsAlpn01Solver::new(&resolver, reaper);
    let server_config = Arc::new(
        alpn_server_config(Arc::clone(&resolver), &[b"h2", b"http/1.1"])
            .expect("server config must build"),
    );
    let challenge = challenge_for("www.example.com");
    let lease = solver
        .present(&challenge)
        .await
        .expect("setup must succeed");

    let validator = handshake(&server_config, "www.example.com", &[ACME_TLS_ALPN_PROTOCOL])
        .expect("validator handshake must succeed");
    assert_eq!(validator.alpn.as_deref(), Some(ACME_TLS_ALPN_PROTOCOL));
    let (_, certificate) = x509_parser::parse_x509_certificate(&validator.leaf)
        .expect("challenge certificate must parse");
    let extension = certificate
        .extensions()
        .iter()
        .find(|extension| extension.oid.to_id_string() == ACME_IDENTIFIER_OID)
        .expect("challenge certificate must carry the acmeIdentifier extension");
    assert!(
        extension.critical,
        "the acmeIdentifier extension must be critical"
    );
    assert_eq!(
        extension.value,
        [&[0x04, 0x20][..], &challenge.tls_alpn01_digest()].concat()
    );
    assert_eq!(dns_sans(&validator.leaf), ["www.example.com"]);

    let browser = handshake(&server_config, "www.example.com", &[b"h2"])
        .expect("ordinary client handshake must succeed");
    assert_eq!(browser.alpn.as_deref(), Some(&b"h2"[..]));
    assert_eq!(
        dns_sans(&browser.leaf),
        ["fallback.example"],
        "ordinary handshakes must go to the application resolver"
    );

    let mixed = handshake(
        &server_config,
        "www.example.com",
        &[b"h2", ACME_TLS_ALPN_PROTOCOL],
    )
    .expect("a client offering several protocols must complete the handshake");
    assert_eq!(
        dns_sans(&mixed.leaf),
        ["fallback.example"],
        "no challenge certificate unless ALPN offers only acme-tls/1"
    );

    lease.release().await.expect("release must succeed");
    assert!(
        handshake(&server_config, "www.example.com", &[ACME_TLS_ALPN_PROTOCOL]).is_err(),
        "validators must get no certificate after cleanup"
    );
}

#[tokio::test]
async fn alpn_challenge_for_ip_uses_reverse_dns_sni() {
    let resolver = Arc::new(AcmeResolvesServerCert::standalone());
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let solver = TlsAlpn01Solver::new(&resolver, reaper);
    let server_config =
        Arc::new(alpn_server_config(Arc::clone(&resolver), &[]).expect("server config must build"));
    let lease = solver
        .present(&challenge_for("192.0.2.1"))
        .await
        .expect("setup must succeed");

    let validator = handshake(
        &server_config,
        "1.2.0.192.in-addr.arpa",
        &[ACME_TLS_ALPN_PROTOCOL],
    )
    .expect("RFC 8738 §6: validators use the reverse DNS name as SNI");
    let (_, certificate) = x509_parser::parse_x509_certificate(&validator.leaf)
        .expect("challenge certificate must parse");
    let names = certificate
        .subject_alternative_name()
        .expect("SAN extension must parse")
        .expect("SAN extension must be present")
        .value
        .general_names
        .clone();
    assert_eq!(names, [GeneralName::IPAddress(&[192, 0, 2, 1])]);
    lease.release().await.expect("release must succeed");
}

#[derive(Debug)]
struct FixedCert(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCert {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// Test verifier that skips certificate chain validation but still verifies handshake signatures.
///
/// The test client only cares which certificate the server sends. webpki rejects certificates
/// with an unknown critical extension (acmeIdentifier), so signatures are verified directly
/// against the certificate's SPKI with the crypto provider's signature algorithms, which proves
/// that the server holds the challenge certificate's private key.
#[derive(Debug)]
struct AcceptAnyServerCert(Arc<CryptoProvider>);

impl AcceptAnyServerCert {
    fn verify_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let (_, certificate) = x509_parser::parse_x509_certificate(cert)
            .map_err(|error| rustls::Error::General(error.to_string()))?;
        let public_key = certificate.public_key().subject_public_key.data.as_ref();
        let verified = self
            .0
            .signature_verification_algorithms
            .mapping
            .iter()
            .filter(|(scheme, _)| *scheme == dss.scheme)
            .flat_map(|(_, algorithms)| algorithms.iter())
            .any(|algorithm| {
                algorithm
                    .verify_signature(public_key, message, dss.signature())
                    .is_ok()
            });
        if verified {
            Ok(HandshakeSignatureValid::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::BadSignature,
            ))
        }
    }
}

impl ServerCertVerifier for AcceptAnyServerCert {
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
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

struct HandshakeOutcome {
    leaf: Vec<u8>,
    alpn: Option<Vec<u8>>,
}

/// Runs an in-memory TLS handshake and returns the server leaf certificate and negotiated ALPN.
fn handshake(
    server_config: &Arc<ServerConfig>,
    server_name: &str,
    alpn: &[&[u8]],
) -> Result<HandshakeOutcome, Box<dyn Error>> {
    let provider = Arc::new(crypto::aws_lc_rs::default_provider());
    let mut client_config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert(provider)))
        .with_no_client_auth();
    client_config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();

    let server_name = ServerName::try_from(server_name.to_owned())?;
    let mut client = Connection::from(ClientConnection::new(Arc::new(client_config), server_name)?);
    let mut server = Connection::from(ServerConnection::new(Arc::clone(server_config))?);
    for _ in 0..16 {
        if !client.is_handshaking() && !server.is_handshaking() {
            let leaf = client
                .peer_certificates()
                .and_then(<[CertificateDer<'_>]>::first)
                .ok_or("server sent no certificate")?
                .to_vec();
            let alpn = client.alpn_protocol().map(<[u8]>::to_vec);
            return Ok(HandshakeOutcome { leaf, alpn });
        }
        transfer(&mut client, &mut server)?;
        transfer(&mut server, &mut client)?;
    }
    Err("handshake did not complete within 16 rounds".into())
}

fn transfer(from: &mut Connection, to: &mut Connection) -> Result<(), Box<dyn Error>> {
    let mut buffer = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut buffer)?;
    }
    let mut pending = buffer.as_slice();
    while !pending.is_empty() {
        to.read_tls(&mut pending)?;
        to.process_new_packets()?;
    }
    Ok(())
}

#[expect(
    clippy::expect_used,
    reason = "test helper: the certificate comes from a test handshake"
)]
fn dns_sans(der: &[u8]) -> Vec<String> {
    let (_, certificate) =
        x509_parser::parse_x509_certificate(der).expect("certificate must parse");
    certificate
        .subject_alternative_name()
        .expect("SAN extension must parse")
        .expect("SAN extension must be present")
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(name) => Some((*name).to_owned()),
            _ => None,
        })
        .collect()
}
