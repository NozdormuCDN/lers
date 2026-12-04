//! End-to-end tests against a real Pebble instance, ignored by default.
//!
//! ```text
//! docker compose -f docker-compose.pebble.yml up -d
//! docker compose -f docker-compose.pebble.yml cp \
//!     pebble:/test/certs/pebble.minica.pem crates/lers-core/tests/fixtures/pebble.minica.pem
//! cargo test -p lers-core --test pebble -- --ignored
//! ```
//!
//! Pebble starts with `PEBBLE_WFE_NONCEREJECT=15` and rejects 15% of nonces at random, so these
//! tests also exercise the `badNonce` re-signing path. DNS-01 records are published through the
//! pebble-challtestsrv management interface.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use http::Request;
use http::header::CONTENT_TYPE;
use lers_core::{
    AccountBound, AcmeClient, BoxError, CertWatch, HttpTransport, JwsIdentity, NewAccountOptions,
    OrderFlow, Pending, PendingProgress, ProcessingProgress, ReqwestTransport, RetryEvent,
    RetryPolicy, RetryVerdict, SignedRequest, TermsOfService, TransportOptions, TrustAnchors,
};
use lers_crypto::{AcmeSigner, CsrBuilder, KeyAlgorithm, PrivateKeyMaterial};
use lers_dns::{DnsError, DnsProvider, DynDnsProvider};
use lers_proto::{
    AccountStatus, AcmeErrorCode, Authorization, AuthorizationStatus, ChallengeType, Dns01TxtValue,
    Fqdn, NewOrder, RevocationReason, SubjectId,
};
use lers_solver::{CleanupReaper, Dns01Solver, ReaperOptions};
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
const POLL_INTERVAL: Duration = Duration::from_millis(250);
const POLL_ATTEMPTS: u32 = 120;
/// Maximum number of requests sent while waiting for Pebble to reject a nonce. At a 15% rejection
/// rate, all of them pass on the first try with a probability below 10^-28.
const MAX_NONCE_PROBES: u32 = 400;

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

/// Publishes and cleans up TXT records through the pebble-challtestsrv management interface.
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
}

impl DnsProvider for ChallTestSrv {
    fn name(&self) -> &'static str {
        "challtestsrv"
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

/// Polls until the authorization matching `target` (same identifier and wildcard flag) is valid.
async fn wait_for_authorization(order: &OrderFlow<Pending>, target: &Authorization) -> TestResult {
    for _ in 0..POLL_ATTEMPTS {
        let current = order
            .authorizations()
            .await?
            .into_iter()
            .find(|authorization| {
                authorization.identifier == target.identifier
                    && authorization.wildcard == target.wildcard
            })
            .ok_or("authorization not found in the order")?;
        match current.status {
            AuthorizationStatus::Valid => return Ok(()),
            AuthorizationStatus::Pending => tokio::time::sleep(POLL_INTERVAL).await,
            status => return Err(format!("authorization failed ({status:?}): {current:?}").into()),
        }
    }
    Err("timed out awaiting the authorization".into())
}

/// Completes an order with DNS-01 and returns the issued certificate chain and private key.
async fn issue(
    account: &AcmeClient<AccountBound>,
    subjects: &[SubjectId],
) -> Result<CertificateBundle, BoxError> {
    let order = account
        .new_order(&NewOrder {
            identifiers: subjects.to_vec(),
            ..NewOrder::default()
        })
        .await?;

    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let solver = Dns01Solver::new(
        DynDnsProvider::new(ChallTestSrv {
            transport: transport()?,
        }),
        reaper.clone(),
    );
    for authorization in order.authorizations().await? {
        let (challenge_url, context) =
            order.challenge_context(&authorization, &ChallengeType::Dns01)?;
        // The apex domain and the wildcard share one `_acme-challenge` record name, so they are
        // validated one at a time: each lease is released once its authorization is valid.
        lers_solver::with_challenge(&solver, &context, async |_| -> TestResult {
            order.respond_to_challenge(&challenge_url).await?;
            wait_for_authorization(&order, &authorization).await
        })
        .await??;
    }
    reaper.flush().await;

    let order = match order.refresh().await? {
        PendingProgress::Ready(order) => order,
        PendingProgress::Pending(order) => {
            return Err(format!(
                "order is still pending after all authorizations became valid: {:?}",
                order.order()
            )
            .into());
        }
    };
    let csr = CsrBuilder::new(subjects[0].clone())
        .subject(subjects[1].clone())
        .key_algorithm(KeyAlgorithm::EcP384)
        .build()?;
    let mut progress = order.finalize(&csr).await?;
    let mut attempts = 0;
    let order = loop {
        match progress {
            ProcessingProgress::Valid(order) => break order,
            ProcessingProgress::Processing(order) if attempts < POLL_ATTEMPTS => {
                attempts += 1;
                tokio::time::sleep(POLL_INTERVAL).await;
                progress = order.refresh().await?;
            }
            ProcessingProgress::Processing(_) => return Err("timed out awaiting issuance".into()),
        }
    };
    let chain = order.download_certificate().await?;

    Ok(CertificateBundle::try_new(
        CertName::from_subject(&subjects[0]),
        chain,
        csr.private_key().to_pkcs8_pem(),
    )?)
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

    let name = format!(
        "lers-{:016x}.example.test",
        lers_crypto::secure_random_u64()?
    );
    let subjects = vec![
        SubjectId::try_new(&name)?,
        SubjectId::try_new(&format!("*.{name}"))?,
    ];
    let bundle = issue(&account, &subjects).await?;
    let mut issued = bundle.metadata().subjects.clone();
    issued.sort_by_key(ToString::to_string);
    let mut expected = subjects.clone();
    expected.sort_by_key(ToString::to_string);
    assert_eq!(issued, expected);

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
