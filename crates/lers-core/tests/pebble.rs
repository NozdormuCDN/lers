//! End-to-end tests against a real Pebble instance, ignored by default. `cargo xtask pebble`
//! starts Pebble, runs these tests and those of the CLI and stops Pebble again. By hand:
//!
//! ```text
//! docker compose -f docker-compose.pebble.yml up -d
//! docker compose -f docker-compose.pebble.yml cp \
//!     pebble:/test/certs/pebble.minica.pem crates/lers-core/tests/fixtures/pebble.minica.pem
//! cargo nextest run -p lers-core -p lers-cli --test pebble --run-ignored only
//! ```
//!
//! cargo-nextest runs the tests one at a time, as the `pebble` test group of
//! `.config/nextest.toml` requires.
//!
//! Pebble starts with `PEBBLE_WFE_NONCEREJECT=15` and rejects 15% of nonces at random, so these
//! tests also exercise the `badNonce` re-signing path. Certificates are issued with [`Issuer`],
//! which honors Pebble's `Retry-After` values of 3 seconds for authorizations and 5 seconds for
//! orders. DNS-01 records are published through the pebble-challtestsrv management interface.
//! HTTP-01 and TLS-ALPN-01 are answered by the standalone servers of `lers-solver`, listening on
//! Pebble's validation ports 5002 and 5001 of this host.
//!
//! Pebble reaches this host at the compose network's gateway, 10.30.50.1, on Linux. With Docker
//! Desktop, set `LERS_PEBBLE_HOST_IP` to the address of `host.docker.internal` instead, usually
//! 192.168.65.254. Docker Desktop's forwarding occasionally loses one of the connections Pebble
//! opens to this host, and the test fails once Pebble's 15-second validation timeout expires.

use std::env::{self, VarError};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use http::Request;
use http::header::CONTENT_TYPE;
use lers_core::{
    AccountBound, AcmeClient, BoxError, CertWatch, CoreError, HttpTransport, IssueEvent,
    IssueOptions, IssueRequest, IssuedCertificate, Issuer, JwsIdentity, NewAccountOptions,
    ReplacesOmitted, ReqwestTransport, RetryEvent, RetryPolicy, RetryVerdict, SignedRequest,
    SolverSet, TermsOfService, TransportOptions, TrustAnchors,
};
use lers_crypto::{AcmeSigner, KeyAlgorithm, PrivateKeyMaterial};
use lers_dns::{ConcurrencyPolicy, DnsError, DnsProvider, DynDnsProvider};
use lers_proto::{AccountStatus, AcmeErrorCode, Dns01TxtValue, Fqdn, RevocationReason, SubjectId};
use lers_solver::{
    AcmeResolvesServerCert, CleanupReaper, Dns01Solver, Http01Responder, Http01Server,
    Http01Solver, ReaperOptions, TlsAlpn01Server, TlsAlpn01Solver,
};
use lers_storage::{CertName, CertificateBundle};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde_json::json;
use url::Url;

type TestResult = Result<(), BoxError>;

const DIRECTORY: &str = "https://localhost:14000/dir";
const CHALLTESTSRV: &str = "http://localhost:8055";
const MINICA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/pebble.minica.pem"
);
/// Maximum number of requests sent while waiting for Pebble to reject a nonce. At a 15% rejection
/// rate, all of them pass on the first try with a probability below 10^-28.
const MAX_NONCE_PROBES: u32 = 400;
/// Pebble's HTTP-01 validation port (`httpPort` in its configuration).
const HTTP01_PORT: u16 = 5002;
/// Pebble's TLS-ALPN-01 validation port (`tlsPort` in its configuration).
const TLS_ALPN01_PORT: u16 = 5001;
/// Environment variable that overrides the address at which Pebble reaches this host.
const HOST_IP_VARIABLE: &str = "LERS_PEBBLE_HOST_IP";
/// Gateway of the compose network, at which containers reach the host on Linux.
const DEFAULT_HOST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 30, 50, 1));

/// Transport that trusts only the Pebble minica root certificate.
fn transport() -> Result<ReqwestTransport, BoxError> {
    let roots = CertificateDer::pem_file_iter(MINICA)
        .map_err(|error| {
            format!(
                "cannot read {MINICA} (copy out the minica root certificate as described in \
                 docker-compose.pebble.yml): {error}"
            )
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ReqwestTransport::new(&TransportOptions {
        trust_anchors: TrustAnchors::Only(roots),
        ..TransportOptions::default()
    })?)
}

async fn register(key_pem: &secrecy::SecretString) -> Result<AcmeClient<AccountBound>, BoxError> {
    let directory = Url::parse(DIRECTORY)?;
    let client = AcmeClient::connect(transport()?, &directory, RetryPolicy::default()).await?;
    let options = NewAccountOptions {
        contact: vec![Url::parse("mailto:ops@example.com")?],
        terms_of_service: TermsOfService::Agreed,
        external_account: None,
    };
    let signer = AcmeSigner::new(PrivateKeyMaterial::from_pkcs8_pem(key_pem)?)?;
    Ok(client.register_account(signer, &options).await?)
}

/// Manages DNS records through the pebble-challtestsrv management interface.
struct ChallTestSrv {
    transport: ReqwestTransport,
}

impl ChallTestSrv {
    async fn call(&self, endpoint: &str, body: serde_json::Value) -> Result<(), DnsError> {
        let failure = |message: String| DnsError::Provider {
            provider: "challtestsrv".to_owned(),
            message,
        };
        let request = Request::post(format!("{CHALLTESTSRV}/{endpoint}"))
            .header(CONTENT_TYPE, "application/json")
            .body(body.to_string().into_bytes())
            .map_err(|error| failure(error.to_string()))?;
        let response = self
            .transport
            .send(request)
            .await
            .map_err(|error| failure(error.to_string()))?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(failure(format!(
                "{endpoint} returned {}",
                response.status()
            )))
        }
    }

    /// Makes Pebble resolve `fqdn` to `address`.
    async fn add_a(&self, fqdn: &str, address: IpAddr) -> Result<(), DnsError> {
        self.call(
            "add-a",
            json!({ "host": fqdn, "addresses": [address.to_string()] }),
        )
        .await
    }

    async fn clear_a(&self, fqdn: &str) -> Result<(), DnsError> {
        self.call("clear-a", json!({ "host": fqdn })).await
    }
}

impl DnsProvider for ChallTestSrv {
    fn name(&self) -> &'static str {
        "challtestsrv"
    }

    /// `clear-txt` removes every value of a name, and the apex domain and its wildcard share one
    /// `_acme-challenge` name, so one cleanup would remove the other's record.
    fn concurrency_policy(&self) -> ConcurrencyPolicy {
        ConcurrencyPolicy::GlobalSerial
    }

    async fn present(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), DnsError> {
        self.call(
            "set-txt",
            json!({ "host": fqdn.as_str(), "value": value.as_str() }),
        )
        .await
    }

    async fn cleanup(&self, fqdn: &Fqdn, _value: &Dns01TxtValue) -> Result<(), DnsError> {
        self.call("clear-txt", json!({ "host": fqdn.as_str() }))
            .await
    }
}

/// Builds an issuer that polls quickly; Pebble's `Retry-After` values still apply.
fn issuer(account: AcmeClient<AccountBound>, solvers: SolverSet) -> Issuer {
    Issuer::new(account, solvers).with_options(IssueOptions {
        timeout: Duration::from_mins(2),
        poll_interval: Duration::from_millis(250),
        max_poll_interval: Duration::from_secs(1),
        ..IssueOptions::default()
    })
}

/// Returns solvers that validate every identifier with DNS-01 through pebble-challtestsrv.
fn dns01_solvers(reaper: &CleanupReaper) -> Result<SolverSet, BoxError> {
    Ok(SolverSet::new().with_solver(Dns01Solver::new(
        DynDnsProvider::new(ChallTestSrv {
            transport: transport()?,
        }),
        reaper.clone(),
    )))
}

/// Returns the address at which Pebble reaches servers on this host.
#[expect(
    clippy::disallowed_methods,
    reason = "the ban covers library code; this test-only knob selects the Docker environment"
)]
fn host_ip() -> Result<IpAddr, BoxError> {
    match env::var(HOST_IP_VARIABLE) {
        Ok(address) => Ok(address
            .parse()
            .map_err(|error| format!("{HOST_IP_VARIABLE}={address}: {error}"))?),
        Err(VarError::NotPresent) => Ok(DEFAULT_HOST_IP),
        Err(error) => Err(format!("{HOST_IP_VARIABLE}: {error}").into()),
    }
}

/// Issues a certificate for a fresh domain name and for this host's address, so that Pebble
/// validates both against servers listening on this host. The address exercises IP identifiers
/// (RFC 8738).
async fn issue_on_this_host(
    solvers: SolverSet,
) -> Result<(Vec<SubjectId>, IssuedCertificate), BoxError> {
    let host = host_ip()?;
    let domain = unique_domain()?;
    let fqdn = format!("{domain}.");
    let dns = ChallTestSrv {
        transport: transport()?,
    };
    dns.add_a(&fqdn, host).await?;
    let subjects = vec![
        SubjectId::try_new(&domain)?,
        SubjectId::try_new(&host.to_string())?,
    ];
    let account_key = PrivateKeyMaterial::generate(KeyAlgorithm::EcP256)?.to_pkcs8_pem();
    let issued = issuer(register(&account_key).await?, solvers)
        .issue(IssueRequest::new(SubjectId::try_new(&domain)?).subjects(subjects.clone()))
        .await;
    dns.clear_a(&fqdn).await?;
    Ok((subjects, issued?))
}

/// Checks that a certificate covers exactly `subjects`.
fn assert_covers(certificate: IssuedCertificate, subjects: &[SubjectId]) -> TestResult {
    let first = subjects.first().ok_or("at least one subject is needed")?;
    let bundle = certificate.into_bundle(CertName::from_subject(first))?;
    let mut expected = subjects.to_vec();
    expected.sort_by_key(ToString::to_string);
    assert_eq!(sorted_subjects(&bundle), expected);
    Ok(())
}

/// Returns a fresh domain name, so tests never share authorizations or orders.
fn unique_domain() -> Result<String, BoxError> {
    Ok(format!(
        "lers-{:016x}.example.test",
        lers_crypto::secure_random_u64()?
    ))
}

/// Returns the subjects of a bundle's certificate, sorted.
fn sorted_subjects(bundle: &CertificateBundle) -> Vec<SubjectId> {
    let mut subjects = bundle.metadata().subjects.clone();
    subjects.sort_by_key(ToString::to_string);
    subjects
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires Pebble: docker compose -f docker-compose.pebble.yml up -d"]
async fn pebble_issues_publishes_revokes_and_deactivates() -> TestResult {
    let account_key = PrivateKeyMaterial::generate(KeyAlgorithm::EcP256)?.to_pkcs8_pem();
    let account = register(&account_key).await?;
    let restored = AcmeClient::connect(
        transport()?,
        &Url::parse(DIRECTORY)?,
        RetryPolicy::default(),
    )
    .await?
    .restore_account(
        AcmeSigner::new(PrivateKeyMaterial::from_pkcs8_pem(&account_key)?)?,
        account.account_url().clone(),
    )
    .await?;
    assert_eq!(restored.account().status, AccountStatus::Valid);

    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let domain = unique_domain()?;
    let apex = SubjectId::try_new(&domain)?;
    let wildcard = SubjectId::try_new(&format!("*.{domain}"))?;
    // Pebble picks a random profile for orders without one, so request it explicitly.
    let certificate = issuer(account.clone(), dns01_solvers(&reaper)?)
        .issue(
            IssueRequest::new(apex.clone())
                .subject(wildcard.clone())
                .key_algorithm(KeyAlgorithm::EcP384)
                .profile("shortlived"),
        )
        .await?;
    reaper.flush().await;
    assert_eq!(certificate.order.profile.as_deref(), Some("shortlived"));
    let bundle = certificate.into_bundle(CertName::from_subject(&apex))?;
    let mut expected = vec![apex, wildcard];
    expected.sort_by_key(ToString::to_string);
    assert_eq!(sorted_subjects(&bundle), expected);
    // RFC 5280 validity periods include both notBefore and notAfter, so Pebble's six-day profile
    // ends one second short of six days after notBefore.
    assert_eq!(
        bundle.metadata().lifetime() + time::Duration::SECOND,
        time::Duration::days(6)
    );

    let watch = CertWatch::new();
    let subscriber = watch.subscribe();
    watch.publish_pem(bundle.chain_pem(), bundle.private_key_pem())?;
    assert!(
        subscriber.current().is_some(),
        "the issued certificate should be publishable for hot reload"
    );

    let cert_id = bundle
        .metadata()
        .ari_cert_id
        .clone()
        .ok_or("Pebble-issued certificates should have an AKI to compute the ARI CertID")?;
    let renewal = account.fetch_renewal_info(&cert_id).await?;
    let window = renewal.renewal_info.suggested_window;
    assert!(window.start <= window.end, "{window:?}");

    let leaf = CertificateDer::pem_slice_iter(bundle.chain_pem().as_bytes())
        .next()
        .ok_or("certificate chain is empty")??;
    account
        .revoke(leaf.as_ref(), Some(RevocationReason::Superseded))
        .await?;
    let revoked_again = account.revoke(leaf.as_ref(), None).await;
    assert!(
        revoked_again
            .as_ref()
            .err()
            .and_then(|error| error.problem())
            .is_some_and(|problem| problem.kind == AcmeErrorCode::AlreadyRevoked),
        "{revoked_again:?}"
    );

    let deactivated = account.deactivate_account().await?;
    assert_eq!(deactivated.status, AccountStatus::Deactivated);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires Pebble: docker compose -f docker-compose.pebble.yml up -d"]
async fn pebble_rolls_over_the_account_key_and_updates_the_contact() -> TestResult {
    let signer = |pem| -> Result<AcmeSigner, BoxError> {
        Ok(AcmeSigner::new(PrivateKeyMaterial::from_pkcs8_pem(pem)?)?)
    };
    let old_key = PrivateKeyMaterial::generate(KeyAlgorithm::EcP256)?.to_pkcs8_pem();
    let mut account = register(&old_key).await?;
    let contact = [Url::parse("mailto:pki@example.com")?];
    assert_eq!(account.update_contact(&contact).await?.contact, contact);

    let account_url = account.account_url().clone();
    let new_key = PrivateKeyMaterial::generate(KeyAlgorithm::EcP384)?.to_pkcs8_pem();
    let account = account.rollover_key(signer(&new_key)?).await?;

    let client = AcmeClient::connect(
        transport()?,
        &Url::parse(DIRECTORY)?,
        RetryPolicy::default(),
    )
    .await?;
    let stale = client
        .restore_account(signer(&old_key)?, account_url.clone())
        .await;
    assert!(
        matches!(stale, Err(CoreError::Acme { .. })),
        "the old key must stop working: {stale:?}"
    );
    let restored = client
        .restore_account(signer(&new_key)?, account_url)
        .await?;
    assert_eq!(restored.account().contact, contact);

    // The client the rollover returned signs with the new key.
    let deactivated = account.deactivate_account().await?;
    assert_eq!(deactivated.status, AccountStatus::Deactivated);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires Pebble: docker compose -f docker-compose.pebble.yml up -d"]
async fn pebble_renewals_name_the_replaced_certificate() -> TestResult {
    let account_key = PrivateKeyMaterial::generate(KeyAlgorithm::EcP256)?.to_pkcs8_pem();
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let issuer = issuer(register(&account_key).await?, dns01_solvers(&reaper)?);
    let apex = SubjectId::try_new(&unique_domain()?)?;
    let request = || IssueRequest::new(apex.clone()).profile("default");

    let original = issuer
        .issue(request())
        .await?
        .into_bundle(CertName::from_subject(&apex))?;
    assert_eq!(
        original.metadata().lifetime() + time::Duration::SECOND,
        time::Duration::days(90)
    );
    let cert_id = original
        .metadata()
        .ari_cert_id
        .clone()
        .ok_or("Pebble-issued certificates should have an AKI to compute the ARI CertID")?;

    let renewed = issuer.issue(request().replaces(cert_id.clone())).await?;
    assert_eq!(renewed.order.replaces.as_ref(), Some(&cert_id));

    // Pebble marked the original as replaced once the renewal was issued, so it answers a second
    // replacement with `alreadyReplaced` and the issuer orders again without `replaces`.
    let omitted = Mutex::new(Vec::new());
    let reissued = issuer
        .issue_with_events(
            request().replaces(cert_id),
            async |event: &IssueEvent<'_>| {
                if let IssueEvent::ReplacesOmitted { reason } = event {
                    omitted
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(*reason);
                }
            },
        )
        .await?;
    reaper.flush().await;
    assert_eq!(reissued.order.replaces, None);
    assert_eq!(
        omitted.into_inner().unwrap_or_else(PoisonError::into_inner),
        [ReplacesOmitted::AlreadyReplaced]
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires Pebble: docker compose -f docker-compose.pebble.yml up -d"]
async fn pebble_validates_http01_against_the_standalone_server() -> TestResult {
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let responder = Http01Responder::new();
    let server = Http01Server::bind(
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, HTTP01_PORT)),
        responder.clone(),
    )
    .await?;
    let issued = issue_on_this_host(
        SolverSet::new().with_solver(Http01Solver::new(&responder, reaper.clone())),
    )
    .await;
    server.shutdown().await;
    reaper.flush().await;
    let (subjects, certificate) = issued?;
    assert_covers(certificate, &subjects)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires Pebble: docker compose -f docker-compose.pebble.yml up -d"]
async fn pebble_validates_tls_alpn01_against_the_standalone_listener() -> TestResult {
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let resolver = Arc::new(AcmeResolvesServerCert::standalone());
    let listener = TlsAlpn01Server::bind(
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, TLS_ALPN01_PORT)),
        Arc::clone(&resolver),
    )
    .await?;
    let issued = issue_on_this_host(
        SolverSet::new().with_solver(TlsAlpn01Solver::new(&resolver, reaper.clone())),
    )
    .await;
    listener.shutdown().await;
    reaper.flush().await;
    let (subjects, certificate) = issued?;
    assert_covers(certificate, &subjects)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires Pebble: docker compose -f docker-compose.pebble.yml up -d"]
async fn pebble_nonce_rejections_are_retried_transparently() -> TestResult {
    let account_key = PrivateKeyMaterial::generate(KeyAlgorithm::EcP256)?.to_pkcs8_pem();
    let account = register(&account_key).await?;
    let retries = Arc::new(AtomicU32::new(0));
    let request = SignedRequest::post_as_get(
        account.account_url(),
        account.signer(),
        JwsIdentity::Kid(account.account_url()),
    );
    // Pebble rejects each nonce independently, so any fixed number of requests can pass without a
    // single rejection. Send requests until one is retried instead.
    for _ in 0..MAX_NONCE_PROBES {
        let response = account
            .pipeline()
            .post_with_retry_hook(&request, async |event: &RetryEvent<'_>| {
                assert_eq!(event.problem.kind, AcmeErrorCode::BadNonce);
                retries.fetch_add(1, Ordering::Relaxed);
                RetryVerdict::Retry
            })
            .await?;
        assert!(response.status().is_success());
        if retries.load(Ordering::Relaxed) > 0 {
            return Ok(());
        }
    }
    Err(format!(
        "Pebble rejected none of {MAX_NONCE_PROBES} nonces, so badNonce re-signing was never \
         exercised; is PEBBLE_WFE_NONCEREJECT set?"
    )
    .into())
}
