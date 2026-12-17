//! Tests for the renewer against an in-memory ACME server that signs real certificates.
//!
//! Every authorization is valid from the start, so each order goes straight to finalization; the
//! issuer's challenge handling is covered by `issuer.rs`. The server signs the CSR of each order,
//! so every renewal stores a certificate that matches its key, with a new serial number and ARI
//! CertID.

use std::collections::VecDeque;
use std::future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use http::header::{CONTENT_TYPE, HeaderName, LOCATION, RETRY_AFTER};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use lers_core::{
    AcmeClient, AriUsage, BoxError, CertificateSpec, CheckOutcome, HttpError, HttpTransport,
    IssueEvent, Issuer, ManagedCertificate, NewAccountOptions, PlannedAction, RenewError,
    RenewalEvent, RenewalPolicy, RenewalReason, Renewer, RetryPolicy, SolverSet,
};
use lers_crypto::{AcmeSigner, KeyAlgorithm};
use lers_proto::{SubjectId, base64url};
use lers_storage::{CertName, CertStore, CertificateBundle, MemoryStore, RenewalStateStore};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType, IsCa, KeyPair,
    SerialNumber,
};
use rustls_pki_types::CertificateSigningRequestDer;
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use url::Url;

type TestResult = Result<(), BoxError>;

const BASE: &str = "https://ca.test";
const REPLAY_NONCE: HeaderName = HeaderName::from_static("replay-nonce");
const NAME: &str = "example.com";

// ---------------------------------------------------------------------------
// Mock CA
// ---------------------------------------------------------------------------

tokio::task_local! {
    static TEST_NOW: OffsetDateTime;
}

fn ca_now() -> OffsetDateTime {
    TEST_NOW
        .try_with(|now| *now)
        .unwrap_or_else(|_| OffsetDateTime::now_utc())
}

/// How the CA answers ARI requests.
#[derive(Clone, Copy, Debug)]
enum Ari {
    /// A window from `start` to `end` after the time of the request, with an optional
    /// `Retry-After` in seconds.
    Window {
        start: Duration,
        end: Duration,
        retry_after: Option<u64>,
    },
    /// An error with this status.
    Error(StatusCode),
}

/// A newOrder request the CA refuses.
#[derive(Clone, Copy, Debug)]
struct Rejection {
    status: StatusCode,
    kind: &'static str,
    retry_after: Option<u64>,
}

#[derive(Debug)]
struct MockOrder {
    identifiers: Vec<Value>,
    certificate: Option<String>,
    /// The landmark-relative form of the certificate, when the CA issues Merkle Tree
    /// Certificates.
    #[cfg(feature = "mtc")]
    landmark_relative: Option<String>,
}

/// A request the CA received, with the decoded JWS payload of a POST.
#[derive(Clone, Debug)]
struct Logged {
    method: Method,
    path: String,
    payload: Option<Value>,
}

struct CaState {
    root: rcgen::Issuer<'static, KeyPair>,
    root_pem: String,
    ari: Ari,
    rejections: VecDeque<Rejection>,
    orders: Vec<MockOrder>,
    log: Vec<Logged>,
    /// Answers to requests for landmark-relative certificates, in order, when the CA issues
    /// Merkle Tree Certificates.
    #[cfg(feature = "mtc")]
    landmarks: Option<VecDeque<merkle_tree_certificates::Landmark>>,
}

/// In-memory ACME server that accepts every order and signs its CSR.
#[derive(Clone)]
struct MockCa(Arc<Mutex<CaState>>);

impl MockCa {
    fn new(ari: Ari) -> Result<Self, BoxError> {
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params
            .distinguished_name
            .push(DnType::CommonName, "Mock Renewal CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate()?;
        let root_pem = params.self_signed(&key)?.pem();
        Ok(Self(Arc::new(Mutex::new(CaState {
            root: rcgen::Issuer::new(params, key),
            root_pem,
            ari,
            rejections: VecDeque::new(),
            orders: Vec::new(),
            log: Vec::new(),
            #[cfg(feature = "mtc")]
            landmarks: None,
        }))))
    }

    fn state(&self) -> MutexGuard<'_, CaState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Refuses the next newOrder request.
    fn reject_next_order(&self, rejection: Rejection) {
        self.state().rejections.push_back(rejection);
    }

    fn set_ari(&self, ari: Ari) {
        self.state().ari = ari;
    }

    fn requests(&self, method: &Method, prefix: &str) -> Vec<Logged> {
        self.state()
            .log
            .iter()
            .filter(|logged| logged.method == method && logged.path.starts_with(prefix))
            .cloned()
            .collect()
    }

    fn new_orders(&self) -> Vec<Value> {
        self.requests(&Method::POST, "/new-order")
            .into_iter()
            .filter_map(|logged| logged.payload)
            .collect()
    }

    fn renewal_info_requests(&self) -> usize {
        self.requests(&Method::GET, "/renewal-info/").len()
    }

    fn answer(&self, request: &Request<Vec<u8>>) -> Response<Vec<u8>> {
        let mut state = self.state();
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let payload = decode_payload(request.body());
        state.log.push(Logged {
            method: method.clone(),
            path: path.clone(),
            payload: payload.clone(),
        });
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method, segments.as_slice()) {
            (Method::GET, ["directory"]) => reply(StatusCode::OK).json(&directory()),
            (Method::HEAD, ["new-nonce"]) => reply(StatusCode::OK).empty(),
            (Method::POST, ["new-account"]) => reply(StatusCode::CREATED)
                .header(LOCATION, &format!("{BASE}/acct/1"))
                .json(&json!({ "status": "valid" })),
            (Method::POST, ["new-order"]) => state.new_order(payload.as_ref()),
            (Method::POST, ["authz", order, index]) => state.authorization(order, index),
            (Method::POST, ["order", order]) => state.order(order),
            (Method::POST, ["order", order, "finalize"]) => state.finalize(order, payload.as_ref()),
            (Method::POST, ["cert", order]) => state.certificate(order),
            #[cfg(feature = "mtc")]
            (Method::POST, ["cert", order, "landmark"]) => state.landmark(order),
            (Method::GET, ["renewal-info", _]) => state.renewal_info(),
            _ => problem(StatusCode::NOT_FOUND, "malformed", "no such resource", None),
        }
    }
}

impl CaState {
    fn new_order(&mut self, payload: Option<&Value>) -> Response<Vec<u8>> {
        if let Some(rejection) = self.rejections.pop_front() {
            return problem(
                rejection.status,
                rejection.kind,
                "the CA refused the order",
                rejection.retry_after,
            );
        }
        let Some(identifiers) = payload.and_then(|payload| payload["identifiers"].as_array())
        else {
            return problem(StatusCode::BAD_REQUEST, "malformed", "no identifiers", None);
        };
        self.orders.push(MockOrder {
            identifiers: identifiers.clone(),
            certificate: None,
            #[cfg(feature = "mtc")]
            landmark_relative: None,
        });
        let id = self.orders.len() - 1;
        reply(StatusCode::CREATED)
            .header(LOCATION, &format!("{BASE}/order/{id}"))
            .json(&self.order_json(id))
    }

    fn mock_order(&self, id: &str) -> Option<(usize, &MockOrder)> {
        let id: usize = id.parse().ok()?;
        self.orders.get(id).map(|order| (id, order))
    }

    fn authorization(&self, order: &str, index: &str) -> Response<Vec<u8>> {
        let identifier = self
            .mock_order(order)
            .and_then(|(_, order)| order.identifiers.get(index.parse::<usize>().ok()?).cloned());
        match identifier {
            Some(identifier) => reply(StatusCode::OK).json(&json!({
                "identifier": identifier,
                "status": "valid",
                "expires": "2027-01-01T00:00:00Z",
                "challenges": [],
            })),
            None => problem(
                StatusCode::NOT_FOUND,
                "malformed",
                "no such authorization",
                None,
            ),
        }
    }

    fn order(&self, order: &str) -> Response<Vec<u8>> {
        match self.mock_order(order) {
            Some((id, _)) => reply(StatusCode::OK).json(&self.order_json(id)),
            None => problem(StatusCode::NOT_FOUND, "malformed", "no such order", None),
        }
    }

    fn finalize(&mut self, order: &str, payload: Option<&Value>) -> Response<Vec<u8>> {
        let Some((id, _)) = self.mock_order(order) else {
            return problem(StatusCode::NOT_FOUND, "malformed", "no such order", None);
        };
        let csr = payload.and_then(|payload| payload["csr"].as_str());
        match csr.map(|csr| self.sign(csr, id, 0)) {
            Some(Ok(chain)) => {
                #[cfg(feature = "mtc")]
                if self.landmarks.is_some() {
                    let landmark_relative = csr.and_then(|csr| self.sign(csr, id, 1000).ok());
                    self.orders[id].landmark_relative = landmark_relative;
                }
                self.orders[id].certificate = Some(chain);
                reply(StatusCode::OK).json(&self.order_json(id))
            }
            _ => problem(
                StatusCode::BAD_REQUEST,
                "badCSR",
                "cannot sign the CSR",
                None,
            ),
        }
    }

    fn certificate(&self, order: &str) -> Response<Vec<u8>> {
        match self
            .mock_order(order)
            .and_then(|(id, order)| Some((id, order.certificate.as_deref()?)))
        {
            #[cfg(feature = "mtc")]
            Some((id, chain)) if self.landmarks.is_some() => {
                merkle_tree_certificates::standalone(id, chain)
            }
            Some((_, chain)) => reply(StatusCode::OK).body(
                "application/pem-certificate-chain",
                chain.as_bytes().to_vec(),
            ),
            None => problem(StatusCode::NOT_FOUND, "malformed", "no certificate", None),
        }
    }

    fn renewal_info(&self) -> Response<Vec<u8>> {
        match self.ari {
            Ari::Window {
                start,
                end,
                retry_after,
            } => {
                let now = ca_now();
                let (Ok(start), Ok(end)) =
                    ((now + start).format(&Rfc3339), (now + end).format(&Rfc3339))
                else {
                    return problem(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "serverInternal",
                        "",
                        None,
                    );
                };
                let mut response = reply(StatusCode::OK);
                if let Some(seconds) = retry_after {
                    response = response.header(RETRY_AFTER, &seconds.to_string());
                }
                response.json(&json!({ "suggestedWindow": { "start": start, "end": end } }))
            }
            Ari::Error(status) => problem(status, "malformed", "unknown certificate", None),
        }
    }

    /// Signs the CSR of an order, valid for 90 days from a minute ago, with an AKI so that the
    /// certificate has an ARI CertID. The serial number is the order's number plus one plus
    /// `serial_offset`.
    fn sign(&self, csr: &str, order: usize, serial_offset: u64) -> Result<String, BoxError> {
        let der = base64url::decode(csr)?;
        let mut csr =
            CertificateSigningRequestParams::from_der(&CertificateSigningRequestDer::from(der))?;
        let now = ca_now();
        csr.params.not_before = now - Duration::minutes(1);
        csr.params.not_after = now + Duration::days(90);
        csr.params.serial_number = Some(SerialNumber::from(
            u64::try_from(order)? + 1 + serial_offset,
        ));
        csr.params.use_authority_key_identifier_extension = true;
        let leaf = csr.signed_by(&self.root)?;
        Ok(format!("{}{}", leaf.pem(), self.root_pem))
    }

    fn order_json(&self, id: usize) -> Value {
        let order = &self.orders[id];
        let mut json = json!({
            "status": if order.certificate.is_some() { "valid" } else { "ready" },
            "identifiers": order.identifiers,
            "authorizations": (0..order.identifiers.len())
                .map(|index| format!("{BASE}/authz/{id}/{index}"))
                .collect::<Vec<_>>(),
            "finalize": format!("{BASE}/order/{id}/finalize"),
        });
        if order.certificate.is_some() {
            json["certificate"] = json!(format!("{BASE}/cert/{id}"));
        }
        json
    }
}

fn directory() -> Value {
    json!({
        "newNonce": format!("{BASE}/new-nonce"),
        "newAccount": format!("{BASE}/new-account"),
        "newOrder": format!("{BASE}/new-order"),
        "revokeCert": format!("{BASE}/revoke-cert"),
        "keyChange": format!("{BASE}/key-change"),
        "renewalInfo": format!("{BASE}/renewal-info"),
    })
}

/// Decodes the JSON payload of a JWS request body; `None` for POST-as-GET and other requests.
fn decode_payload(body: &[u8]) -> Option<Value> {
    let jws: Value = serde_json::from_slice(body).ok()?;
    let payload = base64url::decode(jws["payload"].as_str()?).ok()?;
    serde_json::from_slice(&payload).ok()
}

impl HttpTransport for MockCa {
    fn send(
        &self,
        request: Request<Vec<u8>>,
    ) -> impl Future<Output = Result<Response<Vec<u8>>, HttpError>> + Send {
        future::ready(Ok(self.answer(&request)))
    }
}

/// Response builder that always adds a fresh nonce.
struct Reply(Response<Vec<u8>>);

fn reply(status: StatusCode) -> Reply {
    let mut response = Response::new(Vec::new());
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(REPLAY_NONCE, HeaderValue::from_static("nonce"));
    Reply(response)
}

impl Reply {
    fn header(mut self, name: HeaderName, value: &str) -> Self {
        if let Ok(value) = HeaderValue::from_str(value) {
            self.0.headers_mut().append(name, value);
        }
        self
    }

    fn body(mut self, content_type: &'static str, body: Vec<u8>) -> Response<Vec<u8>> {
        self.0
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        *self.0.body_mut() = body;
        self.0
    }

    fn json(self, body: &Value) -> Response<Vec<u8>> {
        self.body("application/json", body.to_string().into_bytes())
    }

    fn empty(self) -> Response<Vec<u8>> {
        self.0
    }
}

fn problem(
    status: StatusCode,
    kind: &str,
    detail: &str,
    retry_after: Option<u64>,
) -> Response<Vec<u8>> {
    let body = json!({
        "type": format!("urn:ietf:params:acme:error:{kind}"),
        "detail": detail,
        "status": status.as_u16(),
    });
    let mut response = reply(status);
    if let Some(seconds) = retry_after {
        response = response.header(RETRY_AFTER, &seconds.to_string());
    }
    response.body("application/problem+json", body.to_string().into_bytes())
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// Shared, ordered log of strings.
#[derive(Clone, Debug, Default)]
struct Journal(Arc<Mutex<Vec<String>>>);

impl Journal {
    fn push(&self, entry: String) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(entry);
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// Renders a renewal event as a short string; issuance progress is left out.
fn describe(event: &RenewalEvent<'_>) -> Option<String> {
    Some(match event {
        RenewalEvent::Published { .. } => "published".to_owned(),
        RenewalEvent::PublishFailed { .. } => "publish failed".to_owned(),
        RenewalEvent::StateUnreadable { .. } => "state unreadable".to_owned(),
        RenewalEvent::StateNotSaved { .. } => "state not saved".to_owned(),
        RenewalEvent::RenewBeforeIgnored {
            renew_before,
            lifetime,
        } => format!("renew before {renew_before} ignored for a lifetime of {lifetime}"),
        RenewalEvent::RenewalInfoFetched { .. } => "renewal info fetched".to_owned(),
        RenewalEvent::RenewalInfoInvalid { .. } => "renewal info invalid".to_owned(),
        RenewalEvent::RenewalInfoFailed { .. } => "renewal info failed".to_owned(),
        RenewalEvent::Renewing { trigger, replaces } => format!(
            "renewing {trigger:?}{}",
            if replaces.is_some() {
                " with replaces"
            } else {
                ""
            }
        ),
        RenewalEvent::Issue(IssueEvent::CertificateIssued { .. }) => "issued".to_owned(),
        RenewalEvent::Issue(_) => return None,
        RenewalEvent::Renewed { .. } => "renewed".to_owned(),
        RenewalEvent::DeployFailed { error } => format!("deploy failed: {error}"),
        #[cfg(feature = "mtc")]
        RenewalEvent::AlternateDownloaded { .. } => "alternate downloaded".to_owned(),
        #[cfg(feature = "mtc")]
        RenewalEvent::AlternatePending { .. } => "alternate pending".to_owned(),
        #[cfg(feature = "mtc")]
        RenewalEvent::AlternateFailed { error, .. } => format!("alternate failed: {error}"),
        #[cfg(feature = "mtc")]
        RenewalEvent::AlternateNotSaved { error, .. } => format!("alternate not saved: {error}"),
        _ => format!("{event:?}"),
    })
}

struct Harness {
    store: MemoryStore,
    renewer: Renewer<MemoryStore>,
    certificate: ManagedCertificate<MockCa>,
    events: Journal,
    deployed: Journal,
}

impl Harness {
    async fn new(ca: MockCa, policy: RenewalPolicy) -> Result<Self, BoxError> {
        let directory = Url::parse(&format!("{BASE}/directory"))?;
        let account = AcmeClient::connect(ca.clone(), &directory, RetryPolicy::default())
            .await?
            .register_account(
                AcmeSigner::generate(KeyAlgorithm::EcP256)?,
                &NewAccountOptions::default(),
            )
            .await?;
        let store = MemoryStore::new();
        let certificate = ManagedCertificate::new(
            CertName::try_new(NAME)?,
            CertificateSpec::new(SubjectId::try_new(NAME)?),
            Issuer::new(account, SolverSet::new()),
        );
        Ok(Self {
            renewer: Renewer::new(store.clone(), policy),
            store,
            certificate,
            events: Journal::default(),
            deployed: Journal::default(),
        })
    }

    async fn check_at(&mut self, now: OffsetDateTime) -> lers_core::Checked {
        // Recreate the renewer to exercise persisted state rather than process-local timers.
        self.renewer = Renewer::new(self.store.clone(), *self.renewer.policy()).with_clock(ca_now);
        TEST_NOW.scope(now, self.check()).await
    }

    async fn check(&mut self) -> lers_core::Checked {
        let events = self.events.clone();
        let deployed = self.deployed.clone();
        self.renewer
            .check(
                &mut self.certificate,
                async |bundle: &CertificateBundle| -> Result<(), BoxError> {
                    deployed.push(bundle.metadata().serial_hex.clone());
                    Ok(())
                },
                async |event: &RenewalEvent<'_>| {
                    if let Some(entry) = describe(event) {
                        events.push(entry);
                    }
                },
            )
            .await
    }

    async fn stored(&self) -> Result<CertificateBundle, BoxError> {
        Ok(self
            .store
            .load_certificate(self.certificate.name())
            .await?
            .ok_or("no certificate is stored")?)
    }

    async fn state(&self) -> Result<lers_storage::RenewalState, BoxError> {
        Ok(self
            .store
            .load_renewal_state(self.certificate.name())
            .await?
            .ok_or("no renewal state is stored")?)
    }
}

/// Asserts that `time` lies within a minute after `now + delay`.
fn assert_about(time: OffsetDateTime, now: OffsetDateTime, delay: Duration) {
    let expected = now + delay;
    assert!(
        expected <= time && time <= expected + Duration::minutes(1),
        "{time} is not within a minute after {expected}"
    );
}

fn future_window() -> Ari {
    Ari::Window {
        start: Duration::days(30),
        end: Duration::days(31),
        retry_after: Some(21_600),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn renewal_clock_preserves_retry_after_and_deploys_once() -> TestResult {
    let start = OffsetDateTime::from_unix_timestamp(1_800_000_000)?;
    let ca = MockCa::new(Ari::Window {
        start: Duration::minutes(30),
        end: Duration::minutes(31),
        retry_after: Some(21_600),
    })?;
    let mut harness = Harness::new(ca.clone(), RenewalPolicy::default()).await?;
    let first = harness.check_at(start).await;
    let CheckOutcome::Renewed { metadata: old } = first.outcome else {
        panic!("expected issuance")
    };
    let due = first.next_check;
    assert!((start + Duration::minutes(30)..start + Duration::minutes(31)).contains(&due));
    let before = harness.check_at(due - Duration::nanoseconds(1)).await;
    assert!(
        matches!(before.outcome, CheckOutcome::Scheduled { at, reason: RenewalReason::AriWindow } if at == due)
    );
    ca.reject_next_order(Rejection {
        status: StatusCode::TOO_MANY_REQUESTS,
        kind: "rateLimited",
        retry_after: Some(7200),
    });
    let failed = harness.check_at(due).await;
    assert!(matches!(failed.outcome, CheckOutcome::Failed { .. }));
    let retry = due + Duration::hours(2);
    assert_eq!(failed.next_check, retry);
    assert_eq!(harness.state().await?.retry_at, Some(retry));
    let waiting = harness.check_at(retry - Duration::nanoseconds(1)).await;
    assert!(matches!(waiting.outcome, CheckOutcome::BackingOff { until } if until == retry));
    assert_eq!(harness.stored().await?.metadata(), &old);
    assert_eq!(ca.new_orders().len(), 2);
    assert_eq!(ca.renewal_info_requests(), 1);
    let renewed = harness.check_at(retry).await;
    let CheckOutcome::Renewed { metadata: new } = renewed.outcome else {
        panic!("expected renewal")
    };
    assert_ne!(new.serial_hex, old.serial_hex);
    for _ in 0..2 {
        let repeat = harness.check_at(retry).await;
        assert!(matches!(repeat.outcome, CheckOutcome::Scheduled { .. }));
        assert_eq!(repeat.next_check, renewed.next_check);
    }
    assert_eq!(ca.new_orders().len(), 3);
    assert_eq!(ca.renewal_info_requests(), 2);
    assert_eq!(harness.deployed.take(), [old.serial_hex, new.serial_hex]);
    assert_eq!(harness.state().await?.failures, 0);
    assert_eq!(harness.state().await?.retry_at, None);
    Ok(())
}

#[tokio::test]
async fn renewal_clock_expiry_skips_old_ari_and_repeated_deployment() -> TestResult {
    let start = OffsetDateTime::from_unix_timestamp(1_800_000_000)?;
    let ca = MockCa::new(future_window())?;
    let mut harness = Harness::new(ca.clone(), RenewalPolicy::default()).await?;
    let first = harness.check_at(start).await;
    let CheckOutcome::Renewed { metadata: old } = first.outcome else {
        panic!("expected issuance")
    };
    assert_eq!(first.next_check, start + Duration::hours(6));
    harness.events.take();
    let renewed = harness.check_at(old.not_after).await;
    let CheckOutcome::Renewed { metadata: new } = renewed.outcome else {
        panic!("expected renewal")
    };
    assert!(
        harness
            .events
            .take()
            .iter()
            .any(|e| e.starts_with("renewing Due(Expired)"))
    );
    assert_eq!(new.not_after, old.not_after + Duration::days(90));
    let repeat = harness.check_at(old.not_after).await;
    assert!(matches!(repeat.outcome, CheckOutcome::Scheduled { .. }));
    assert_eq!(ca.new_orders().len(), 2);
    assert_eq!(ca.renewal_info_requests(), 2);
    assert_eq!(harness.deployed.take(), [old.serial_hex, new.serial_hex]);
    Ok(())
}

#[tokio::test]
async fn issues_a_missing_certificate_then_waits_for_the_ari_window() -> TestResult {
    let ca = MockCa::new(future_window())?;
    let mut harness = Harness::new(ca.clone(), RenewalPolicy::default()).await?;
    let subscriber = harness.certificate.subscribe();
    let now = OffsetDateTime::now_utc();

    let checked = harness.check().await;
    let CheckOutcome::Renewed { metadata } = &checked.outcome else {
        panic!("the missing certificate should be issued: {checked:?}");
    };
    assert_eq!(metadata.subjects, [SubjectId::try_new(NAME)?]);
    assert_eq!(harness.stored().await?.metadata(), metadata);
    assert!(
        subscriber.current().is_some(),
        "the new certificate is published"
    );
    assert_eq!(
        harness.deployed.take(),
        std::slice::from_ref(&metadata.serial_hex)
    );
    assert_eq!(
        harness.events.take(),
        [
            "renewing Missing",
            "issued",
            "renewed",
            "published",
            "renewal info fetched"
        ]
    );
    assert!(
        ca.new_orders()[0].get("replaces").is_none(),
        "a first certificate replaces nothing"
    );

    // ARI is fetched right after issuance and again after Retry-After, six hours later.
    let state = harness.state().await?;
    assert_eq!(state.serial_hex.as_ref(), Some(&metadata.serial_hex));
    assert_eq!(state.failures, 0);
    let next_fetch = state
        .next_renewal_info_fetch
        .ok_or("the next ARI fetch is scheduled")?;
    assert_about(next_fetch, now, Duration::hours(6));
    assert_eq!(checked.next_check, next_fetch);

    let checked = harness.check().await;
    let CheckOutcome::Scheduled { at, reason } = checked.outcome else {
        panic!("the certificate is not due yet: {checked:?}");
    };
    assert_eq!(reason, RenewalReason::AriWindow);
    assert!(
        now + Duration::days(30) <= at && at <= now + Duration::days(31) + Duration::minutes(1)
    );
    assert_eq!(checked.next_check, next_fetch);
    assert_eq!(ca.renewal_info_requests(), 1, "ARI waits for Retry-After");
    assert_eq!(ca.new_orders().len(), 1);
    assert!(harness.events.take().is_empty(), "nothing new happened");

    // The renewal time picked inside the window stays the same across checks.
    let plan = harness
        .renewer
        .plan(&mut harness.certificate, async |_: &RenewalEvent<'_>| {})
        .await?;
    assert_eq!(
        plan.action(),
        PlannedAction::RenewAt {
            at,
            reason: RenewalReason::AriWindow
        }
    );
    Ok(())
}

#[tokio::test]
async fn due_certificates_are_renewed_with_replaces() -> TestResult {
    let ca = MockCa::new(Ari::Window {
        start: Duration::days(-2),
        end: Duration::days(-1),
        retry_after: Some(21_600),
    })?;
    let mut harness = Harness::new(ca.clone(), RenewalPolicy::default()).await?;
    let checked = harness.check().await;
    assert!(
        matches!(checked.outcome, CheckOutcome::Renewed { .. }),
        "{checked:?}"
    );
    let first = harness.stored().await?;
    assert!(
        checked.next_check <= OffsetDateTime::now_utc(),
        "the CA's window has passed, so the new certificate is due at once"
    );
    harness.events.take();

    let checked = harness.check().await;
    let CheckOutcome::Renewed { metadata } = &checked.outcome else {
        panic!("the certificate is due: {checked:?}");
    };
    assert_ne!(metadata.serial_hex, first.metadata().serial_hex);
    let replaced = first
        .metadata()
        .ari_cert_id
        .as_ref()
        .ok_or("the certificate has an ARI CertID")?;
    assert_eq!(
        ca.new_orders()[1]["replaces"].as_str(),
        Some(replaced.as_str())
    );
    let events = harness.events.take();
    assert_eq!(
        events.first().map(String::as_str),
        Some("renewing Due(AriWindow) with replaces")
    );
    let state = harness.state().await?;
    assert_eq!(state.serial_hex.as_ref(), Some(&metadata.serial_hex));
    Ok(())
}

#[tokio::test]
async fn certificates_lacking_a_requested_subject_are_renewed_at_once() -> TestResult {
    let ca = MockCa::new(future_window())?;
    let mut harness = Harness::new(ca.clone(), RenewalPolicy::default()).await?;
    let checked = harness.check().await;
    assert!(
        matches!(checked.outcome, CheckOutcome::Renewed { .. }),
        "{checked:?}"
    );

    // The configuration asks for one more identifier.
    let www = SubjectId::try_new("www.example.com")?;
    let mut extended = ManagedCertificate::new(
        CertName::try_new(NAME)?,
        CertificateSpec::new(SubjectId::try_new(NAME)?).subject(www.clone()),
        Issuer::new(
            harness.certificate.issuer().client().clone(),
            SolverSet::new(),
        ),
    );
    let plan = harness
        .renewer
        .plan(&mut extended, async |_: &RenewalEvent<'_>| {})
        .await?;
    assert_eq!(
        plan.action(),
        PlannedAction::RenewNow {
            reason: RenewalReason::SubjectsChanged
        }
    );
    let checked = harness
        .renewer
        .check(
            &mut extended,
            async |_: &CertificateBundle| -> Result<(), BoxError> { Ok(()) },
            async |_: &RenewalEvent<'_>| {},
        )
        .await;
    let CheckOutcome::Renewed { metadata } = &checked.outcome else {
        panic!("the certificate lacks a subject: {checked:?}");
    };
    assert!(metadata.subjects.contains(&www), "{metadata:?}");

    // An identifier that is no longer requested waits for the next regular renewal.
    let plan = harness
        .renewer
        .plan(&mut harness.certificate, async |_: &RenewalEvent<'_>| {})
        .await?;
    assert!(
        matches!(
            plan.action(),
            PlannedAction::RenewAt {
                reason: RenewalReason::AriWindow,
                ..
            }
        ),
        "{plan:?}"
    );
    assert_eq!(ca.new_orders().len(), 2);
    Ok(())
}

#[tokio::test]
async fn failures_back_off_and_follow_the_ca_retry_after() -> TestResult {
    let ca = MockCa::new(future_window())?;
    let mut harness = Harness::new(ca.clone(), RenewalPolicy::default()).await?;
    ca.reject_next_order(Rejection {
        status: StatusCode::TOO_MANY_REQUESTS,
        kind: "rateLimited",
        retry_after: Some(7_200),
    });
    let now = OffsetDateTime::now_utc();

    let checked = harness.check().await;
    assert!(
        matches!(
            checked.outcome,
            CheckOutcome::Failed {
                error: RenewError::Issue(_)
            }
        ),
        "{checked:?}"
    );
    assert_about(checked.next_check, now, Duration::hours(2));
    let state = harness.state().await?;
    assert_eq!((state.failures, state.retry_at_from_ca), (1, true));
    assert_eq!(state.retry_at, Some(checked.next_check));
    let message = &state
        .last_failure
        .as_ref()
        .ok_or("the failure is recorded")?
        .message;
    assert!(message.contains("the CA refused the order"), "{message}");

    // Until then, checks wait without contacting the CA, and the CA's delay cannot be lifted.
    let checked = harness.check().await;
    let CheckOutcome::BackingOff { until } = checked.outcome else {
        panic!("the renewer backs off: {checked:?}");
    };
    assert_eq!(Some(until), state.retry_at);
    assert_eq!(ca.new_orders().len(), 1);
    assert!(
        !harness
            .renewer
            .clear_backoff(harness.certificate.name())
            .await?
    );

    // Renewing explicitly ignores the backoff; another failure doubles the local delay.
    ca.reject_next_order(Rejection {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        kind: "serverInternal",
        retry_after: None,
    });
    let noop = async |_: &RenewalEvent<'_>| {};
    let no_deploy = async |_: &CertificateBundle| -> Result<(), BoxError> { Ok(()) };
    let plan = harness.renewer.plan(&mut harness.certificate, noop).await?;
    assert_eq!(plan.action(), PlannedAction::BackingOff { until });
    let now = OffsetDateTime::now_utc();
    let renewed = harness
        .renewer
        .renew(&mut harness.certificate, plan, no_deploy, noop)
        .await;
    assert!(matches!(renewed, Err(RenewError::Issue(_))), "{renewed:?}");
    let state = harness.state().await?;
    assert_eq!((state.failures, state.retry_at_from_ca), (2, false));
    let retry_at = state.retry_at.ok_or("the next attempt is delayed")?;
    assert!(
        now + Duration::minutes(10) <= retry_at && retry_at <= now + Duration::minutes(12),
        "{retry_at}"
    );

    // The local delay can be lifted, for example after the configuration was fixed.
    assert!(
        harness
            .renewer
            .clear_backoff(harness.certificate.name())
            .await?
    );
    let plan = harness.renewer.plan(&mut harness.certificate, noop).await?;
    assert_eq!(plan.action(), PlannedAction::Issue);
    assert_eq!(plan.state().failures, 2, "the failures still count");
    harness
        .renewer
        .renew(&mut harness.certificate, plan, no_deploy, noop)
        .await?;
    let state = harness.state().await?;
    assert_eq!(
        (state.failures, state.retry_at, state.last_failure),
        (0, None, None)
    );
    Ok(())
}

#[tokio::test]
async fn certificates_unknown_to_the_ca_are_renewed_without_replaces() -> TestResult {
    let ca = MockCa::new(Ari::Error(StatusCode::NOT_FOUND))?;
    let mut harness = Harness::new(ca.clone(), RenewalPolicy::default()).await?;

    // A certificate from elsewhere, 80 days into its 90 days, is due by the local threshold.
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(vec![NAME.to_owned()])?;
    params.not_before = OffsetDateTime::now_utc() - Duration::days(80);
    params.not_after = params.not_before + Duration::days(90);
    params.use_authority_key_identifier_extension = true;
    let foreign = MockCa::new(future_window())?;
    let chain = params.signed_by(&key, &foreign.state().root)?.pem();
    let bundle =
        CertificateBundle::try_new(CertName::try_new(NAME)?, chain, key.serialize_pem().into())?;
    assert!(bundle.metadata().ari_cert_id.is_some());
    harness.store.save_certificate(&bundle).await?;

    let now = OffsetDateTime::now_utc();
    let checked = harness.check().await;
    assert!(
        matches!(checked.outcome, CheckOutcome::Renewed { .. }),
        "{checked:?}"
    );
    assert_eq!(
        harness.events.take()[..3],
        [
            "published",
            "renewal info failed",
            "renewing Due(Threshold)"
        ]
    );
    assert!(ca.new_orders()[0].get("replaces").is_none());
    // The new certificate is unknown to this CA as well: the next fetch waits six hours.
    let state = harness.state().await?;
    let next_fetch = state
        .next_renewal_info_fetch
        .ok_or("the next ARI fetch is scheduled")?;
    assert_about(next_fetch, now, Duration::hours(6));
    Ok(())
}

#[tokio::test]
async fn invalid_windows_and_ignored_ari_fall_back_to_the_threshold() -> TestResult {
    let ca = MockCa::new(Ari::Window {
        start: Duration::days(1),
        end: Duration::days(1),
        retry_after: Some(60),
    })?;
    let mut harness = Harness::new(ca.clone(), RenewalPolicy::default()).await?;
    harness.check().await;
    let events = harness.events.take();
    assert_eq!(
        events.last().map(String::as_str),
        Some("renewal info invalid")
    );
    let plan = harness
        .renewer
        .plan(&mut harness.certificate, async |_: &RenewalEvent<'_>| {})
        .await?;
    assert!(
        matches!(
            plan.action(),
            PlannedAction::RenewAt {
                reason: RenewalReason::Threshold,
                ..
            }
        ),
        "{plan:?}"
    );
    assert_eq!(plan.state().renewal_info, None);

    let ca = MockCa::new(future_window())?;
    let mut harness = Harness::new(
        ca.clone(),
        RenewalPolicy {
            ari: AriUsage::Ignore,
            ..RenewalPolicy::default()
        },
    )
    .await?;
    harness.check().await;
    ca.set_ari(future_window());
    let checked = harness.check().await;
    assert!(
        matches!(
            checked.outcome,
            CheckOutcome::Scheduled {
                reason: RenewalReason::Threshold,
                ..
            }
        ),
        "{checked:?}"
    );
    assert_eq!(ca.renewal_info_requests(), 0);
    Ok(())
}

#[tokio::test]
async fn lead_times_not_shorter_than_the_lifetime_give_way_to_the_percentage() -> TestResult {
    let ca = MockCa::new(future_window())?;
    let policy = RenewalPolicy {
        renew_before: Some(Duration::days(365)),
        ari: AriUsage::Ignore,
        ..RenewalPolicy::default()
    };
    let mut harness = Harness::new(ca, policy).await?;
    harness.check().await;
    harness.events.take();

    // The lead time would make the new certificate due at once; the percentage applies instead.
    let checked = harness.check().await;
    let metadata = harness.stored().await?.metadata().clone();
    let CheckOutcome::Scheduled { at, reason } = checked.outcome else {
        panic!("the certificate should not be due: {checked:?}");
    };
    assert_eq!(reason, RenewalReason::Threshold);
    assert_eq!(at, metadata.not_after - metadata.lifetime() * 33 / 100);
    assert_eq!(
        harness.events.take(),
        [format!(
            "renew before 365d ignored for a lifetime of {}",
            metadata.lifetime()
        )]
    );
    Ok(())
}

#[tokio::test]
async fn a_failed_deploy_hook_keeps_the_new_certificate() -> TestResult {
    let ca = MockCa::new(future_window())?;
    let mut harness = Harness::new(ca, RenewalPolicy::default()).await?;
    let events = Journal::default();
    let checked = harness
        .renewer
        .check(
            &mut harness.certificate,
            async |_: &CertificateBundle| -> Result<(), BoxError> {
                Err("the web server did not reload".into())
            },
            async |event: &RenewalEvent<'_>| {
                if let Some(entry) = describe(event) {
                    events.push(entry);
                }
            },
        )
        .await;
    assert!(
        matches!(checked.outcome, CheckOutcome::Renewed { .. }),
        "{checked:?}"
    );
    assert!(
        events
            .take()
            .contains(&"deploy failed: the web server did not reload".to_owned())
    );
    harness.stored().await?;
    assert!(matches!(
        harness.check().await.outcome,
        CheckOutcome::Scheduled { .. }
    ));
    Ok(())
}

/// Merkle Tree Certificates: the CA issues the standalone certificate and links the
/// landmark-relative one as an optional alternate chain, which it has ready only after its next
/// landmark (draft-ietf-plants-merkle-tree-certs-09 §9.2). Both forms are ordinary certificates
/// signed by the mock CA here; the renewer does not look inside them.
#[cfg(feature = "mtc")]
mod merkle_tree_certificates {
    use http::header::LINK;
    use lers_proto::{CertificatePath, CertificatePropertyList};
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject as _;

    use super::*;

    /// Media type of a certificate chain with certificate properties
    /// (draft-ietf-tls-trust-anchor-ids-08 §7.3).
    const WITH_PROPERTIES: &str = "application/pem-certificate-chain-with-properties";
    /// Trust anchor ID 32473.100, the CA ID, in binary: that of the standalone certificate.
    const CA_ID: &[u8] = &[0x81, 0xfd, 0x59, 0x64];
    /// Trust anchor ID 32473.100.1.8.42 of landmark 42 of log 8, in binary: that of the
    /// landmark-relative certificate.
    const LANDMARK_ID: &[u8] = &[0x81, 0xfd, 0x59, 0x64, 0x01, 0x08, 0x2a];

    /// An answer to a request for a landmark-relative certificate.
    #[derive(Clone, Copy, Debug)]
    pub(super) enum Landmark {
        /// HTTP 202 (Accepted), with `Retry-After: seconds` if given: the CA has not reached the
        /// landmark yet.
        NotYet(Option<u64>),
        /// The certificate, with its certificate properties.
        Ready,
        /// A certificate for another key.
        OtherKey,
        /// A `serverInternal` problem with this status.
        Failure(StatusCode),
    }

    impl MockCa {
        /// Makes the CA issue Merkle Tree Certificates and answer requests for landmark-relative
        /// certificates with `landmarks`, in order, and with HTTP 404 once they run out.
        fn mtc(self, landmarks: impl IntoIterator<Item = Landmark>) -> Self {
            self.state().landmarks = Some(landmarks.into_iter().collect());
            self
        }
    }

    impl CaState {
        /// Answers a request for the landmark-relative certificate of an order with the next
        /// answer.
        pub(super) fn landmark(&mut self, order: &str) -> Response<Vec<u8>> {
            let answer = self.landmarks.as_mut().and_then(VecDeque::pop_front);
            let landmark_relative = self
                .mock_order(order)
                .and_then(|(_, order)| order.landmark_relative.clone());
            let chain = match (answer, landmark_relative) {
                (Some(Landmark::NotYet(retry_after)), _) => {
                    let mut response = reply(StatusCode::ACCEPTED);
                    if let Some(seconds) = retry_after {
                        response = response.header(RETRY_AFTER, &seconds.to_string());
                    }
                    return response.empty();
                }
                (Some(Landmark::Failure(status)), _) => {
                    return problem(status, "serverInternal", "the landmark is not ready", None);
                }
                (Some(Landmark::Ready), Some(chain)) => Ok(chain),
                (Some(Landmark::OtherKey), _) => self.other_key(),
                _ => return problem(StatusCode::NOT_FOUND, "malformed", "no such resource", None),
            };
            match chain.and_then(|chain| with_properties(&chain, LANDMARK_ID)) {
                Ok(path) => reply(StatusCode::OK).body(WITH_PROPERTIES, path.to_pem().into_bytes()),
                Err(_) => problem(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "serverInternal",
                    "",
                    None,
                ),
            }
        }

        /// Returns a certificate for the name of the test, but for a key of its own.
        fn other_key(&self) -> Result<String, BoxError> {
            let key = KeyPair::generate()?;
            let leaf =
                CertificateParams::new(vec![NAME.to_owned()])?.signed_by(&key, &self.root)?;
            Ok(format!("{}{}", leaf.pem(), self.root_pem))
        }
    }

    /// Answers the download of the standalone certificate of an order: the chain with the CA ID
    /// as its trust anchor ID, linking the landmark-relative certificate (§9.1).
    pub(super) fn standalone(order: usize, chain: &str) -> Response<Vec<u8>> {
        match with_properties(chain, CA_ID) {
            Ok(path) => reply(StatusCode::OK)
                .header(
                    LINK,
                    &format!("</cert/{order}/landmark>;rel=\"acme-optional-alternate\""),
                )
                .body(WITH_PROPERTIES, path.to_pem().into_bytes()),
            Err(_) => problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "serverInternal",
                "",
                None,
            ),
        }
    }

    /// Returns a PEM chain as a path whose certificate properties hold only `trust_anchor_id`.
    fn with_properties(chain: &str, trust_anchor_id: &[u8]) -> Result<CertificatePath, BoxError> {
        let length = u16::try_from(trust_anchor_id.len())?;
        let mut list = (length + 4).to_be_bytes().to_vec();
        list.extend([0, 0]);
        list.extend(length.to_be_bytes());
        list.extend_from_slice(trust_anchor_id);
        let certificates = CertificateDer::pem_slice_iter(chain.as_bytes())
            .map(|certificate| certificate.map(|certificate| certificate.to_vec()))
            .collect::<Result<_, _>>()?;
        Ok(CertificatePath::new(
            CertificatePropertyList::from_bytes(&list)?,
            certificates,
        )?)
    }

    /// Makes every scheduled download of an optional alternate chain due.
    async fn make_downloads_due(harness: &Harness) -> TestResult {
        let mut state = harness.state().await?;
        for download in &mut state.alternate_downloads {
            download.next_attempt = OffsetDateTime::now_utc() - Duration::minutes(1);
        }
        harness
            .store
            .save_renewal_state(harness.certificate.name(), &state)
            .await?;
        Ok(())
    }

    fn landmark_url() -> Result<Url, BoxError> {
        Ok(Url::parse(&format!("{BASE}/cert/0/landmark"))?)
    }

    fn trust_anchor_id(properties: Option<&CertificatePropertyList>) -> Option<String> {
        properties?.trust_anchor_id().map(ToString::to_string)
    }

    #[tokio::test]
    async fn landmark_relative_certificates_are_downloaded_once_the_ca_has_them() -> TestResult {
        let ca = MockCa::new(future_window())?.mtc([Landmark::NotYet(Some(3600)), Landmark::Ready]);
        let mut harness = Harness::new(ca.clone(), RenewalPolicy::default()).await?;
        let subscriber = harness.certificate.subscribe();
        let now = OffsetDateTime::now_utc();

        // Issuance does not wait for the landmark-relative certificate, but asks for it at once
        // to learn when the CA expects to have it.
        let checked = harness.check().await;
        assert!(
            matches!(checked.outcome, CheckOutcome::Renewed { .. }),
            "{checked:?}"
        );
        assert_eq!(
            harness.events.take(),
            [
                "renewing Missing",
                "issued",
                "renewed",
                "published",
                "renewal info fetched",
                "alternate pending"
            ]
        );
        let standalone = harness.stored().await?;
        assert_eq!(
            trust_anchor_id(standalone.properties()).as_deref(),
            Some("32473.100")
        );
        let [alternate] = standalone.optional_alternates() else {
            panic!("the CA links one optional alternate chain: {standalone:?}");
        };
        assert_eq!(alternate.url(), &landmark_url()?);
        assert!(alternate.path().is_none(), "{alternate:?}");
        let state = harness.state().await?;
        let [download] = state.alternate_downloads.as_slice() else {
            panic!("the download is scheduled: {state:?}");
        };
        assert_eq!((&download.url, download.failures), (&landmark_url()?, 0));
        assert_about(download.next_attempt, now, Duration::hours(1));
        assert_eq!(
            checked.next_check, download.next_attempt,
            "the landmark is due before the next ARI fetch"
        );
        assert_eq!(harness.deployed.take().len(), 1);
        let served = subscriber.current().ok_or("the certificate is published")?;

        // Until then, checks do not ask again.
        let checked = harness.check().await;
        assert!(
            matches!(checked.outcome, CheckOutcome::Scheduled { .. }),
            "{checked:?}"
        );
        assert_eq!(checked.next_check, download.next_attempt);
        assert_eq!(ca.requests(&Method::POST, "/cert/0/landmark").len(), 1);
        assert_eq!(harness.events.take(), Vec::<String>::new());

        // Once the CA has reached the landmark, the next check downloads the certificate, saves it
        // beside the standalone one and deploys them again.
        make_downloads_due(&harness).await?;
        let checked = harness.check().await;
        assert!(
            matches!(checked.outcome, CheckOutcome::Scheduled { .. }),
            "{checked:?}"
        );
        assert_eq!(harness.events.take(), ["alternate downloaded"]);
        let stored = harness.stored().await?;
        assert_eq!(stored.metadata(), standalone.metadata());
        let path = stored.optional_alternates()[0]
            .path()
            .ok_or("the landmark-relative certificate is downloaded")?;
        assert_eq!(
            trust_anchor_id(Some(path.properties())).as_deref(),
            Some("32473.100.1.8.42")
        );
        let list = stored
            .credential_list()?
            .ok_or("the certificate has properties")?;
        assert_eq!(list.paths().len(), 2);
        assert_eq!(
            harness.deployed.take(),
            std::slice::from_ref(&standalone.metadata().serial_hex)
        );
        assert!(
            Arc::ptr_eq(
                &served,
                &subscriber.current().ok_or("the certificate is published")?
            ),
            "the watch keeps serving the standalone certificate"
        );
        let state = harness.state().await?;
        assert_eq!(state.alternate_downloads, []);
        assert_eq!(Some(checked.next_check), state.next_renewal_info_fetch);

        harness.check().await;
        assert_eq!(
            ca.requests(&Method::POST, "/cert/0/landmark").len(),
            2,
            "a downloaded chain is not asked for again"
        );
        Ok(())
    }

    #[tokio::test]
    async fn failed_downloads_back_off() -> TestResult {
        let ca = MockCa::new(future_window())?.mtc([
            Landmark::Failure(StatusCode::SERVICE_UNAVAILABLE),
            Landmark::Failure(StatusCode::NOT_FOUND),
            Landmark::OtherKey,
            Landmark::NotYet(None),
            Landmark::Ready,
        ]);
        let mut harness = Harness::new(ca.clone(), RenewalPolicy::default()).await?;
        let mut schedule = Vec::new();
        for _ in 0..4 {
            let now = OffsetDateTime::now_utc();
            harness.check().await;
            let events = harness.events.take();
            let state = harness.state().await?;
            let [download] = state.alternate_downloads.as_slice() else {
                panic!("the next download is scheduled: {state:?}");
            };
            schedule.push((
                events.last().cloned().unwrap_or_default(),
                download.failures,
                download.next_attempt - now,
            ));
            make_downloads_due(&harness).await?;
        }
        let delays: Vec<(&str, u32, bool)> = schedule
            .iter()
            .zip([
                Duration::minutes(1),
                Duration::hours(6),
                Duration::hours(6),
                Duration::minutes(15),
            ])
            .map(|((event, failures, delay), expected)| {
                let within = expected <= *delay && *delay <= expected + Duration::minutes(1);
                (
                    event.split(':').next().unwrap_or_default(),
                    *failures,
                    within,
                )
            })
            .collect();
        assert_eq!(
            delays,
            [
                ("alternate failed", 1, true),
                ("alternate failed", 2, true),
                ("alternate failed", 3, true),
                ("alternate pending", 0, true),
            ],
            "{schedule:?}"
        );
        assert!(
            schedule[2]
                .0
                .contains("the alternate certificate is for another public key"),
            "{schedule:?}"
        );

        harness.check().await;
        assert_eq!(harness.events.take(), ["alternate downloaded"]);
        assert_eq!(harness.state().await?.alternate_downloads, []);
        Ok(())
    }

    #[tokio::test]
    async fn nothing_is_downloaded_for_expired_certificates_or_plain_chains() -> TestResult {
        // A CA without Merkle Tree Certificates links no optional alternate chains.
        let ca = MockCa::new(future_window())?;
        let mut harness = Harness::new(ca.clone(), RenewalPolicy::default()).await?;
        harness.check().await;
        let stored = harness.stored().await?;
        assert_eq!(stored.properties(), None);
        assert_eq!(stored.optional_alternates(), []);
        assert_eq!(harness.state().await?.alternate_downloads, []);

        // An expired certificate is replaced, not completed.
        let ca = MockCa::new(future_window())?.mtc([Landmark::Ready]);
        let harness = Harness::new(ca.clone(), RenewalPolicy::default()).await?;
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![NAME.to_owned()])?;
        params.not_before = OffsetDateTime::now_utc() - Duration::days(10);
        params.not_after = params.not_before + Duration::days(7);
        let chain = params.signed_by(&key, &ca.state().root)?.pem();
        let expired = CertificateBundle::try_new(
            CertName::try_new(NAME)?,
            chain,
            key.serialize_pem().into(),
        )?
        .with_optional_alternates([landmark_url()?]);
        harness.store.save_certificate(&expired).await?;
        let mut certificate = harness.certificate;
        let plan = harness
            .renewer
            .plan(&mut certificate, async |_: &RenewalEvent<'_>| {})
            .await?;
        let next_download = harness
            .renewer
            .download_alternates(
                &certificate,
                plan,
                async |_: &CertificateBundle| -> Result<(), BoxError> { Ok(()) },
                async |_: &RenewalEvent<'_>| {},
            )
            .await;
        assert_eq!(next_download, None);
        assert_eq!(ca.requests(&Method::POST, "/cert/0/landmark").len(), 0);
        Ok(())
    }
}
