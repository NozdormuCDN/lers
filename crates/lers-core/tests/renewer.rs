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
    AcmeClient, AriUsage, BoxError, CertificateSpec, CheckOutcome, CoreError, HttpTransport,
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
        match csr.map(|csr| self.sign(csr, id)) {
            Some(Ok(chain)) => {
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
            .and_then(|(_, order)| order.certificate.as_deref())
        {
            Some(chain) => reply(StatusCode::OK).body(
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
                let now = OffsetDateTime::now_utc();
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

    /// Signs the CSR, valid for 90 days from a minute ago, with an AKI so that the certificate
    /// has an ARI CertID.
    fn sign(&self, csr: &str, order: usize) -> Result<String, BoxError> {
        let der = base64url::decode(csr)?;
        let mut csr =
            CertificateSigningRequestParams::from_der(&CertificateSigningRequestDer::from(der))?;
        let now = OffsetDateTime::now_utc();
        csr.params.not_before = now - Duration::minutes(1);
        csr.params.not_after = now + Duration::days(90);
        csr.params.serial_number = Some(SerialNumber::from(u64::try_from(order)? + 1));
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
    ) -> impl Future<Output = Result<Response<Vec<u8>>, CoreError>> + Send {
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
