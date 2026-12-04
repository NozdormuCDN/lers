//! Tests for the issuance engine against a stateful in-memory ACME server.
//!
//! The issuer works on authorizations concurrently, so [`MockCa`] answers each request by method
//! and URL from its current state instead of following a fixed script. Most tests run on Tokio's
//! paused clock, so polling delays take no real time while their virtual length is still checked.

use std::collections::BTreeMap;
use std::future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use http::header::{CONTENT_TYPE, HeaderName, LINK, LOCATION, RETRY_AFTER};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use lers_core::{
    AcmeClient, BoxError, HttpError, HttpTransport, IssueError, IssueEvent, IssueOptions,
    IssueRequest, Issuer, NewAccountOptions, RetryPolicy, SolverSet, UnlistedProfile,
};
use lers_crypto::{AcmeSigner, KeyAlgorithm};
use lers_proto::{AcmeErrorCode, AriCertId, ChallengeType, SubjectId, base64url};
use lers_solver::{
    ChallengeContext, ChallengeLease, ChallengeSolver, Cleanup, CleanupAction, CleanupReaper,
    ReaperOptions, SolverError,
};
use lers_storage::CertName;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use serde_json::{Value, json};
use tokio::time::Instant;
use url::Url;

type TestResult = Result<(), BoxError>;

const BASE: &str = "https://ca.test";
const REPLAY_NONCE: HeaderName = HeaderName::from_static("replay-nonce");
const TOKEN: &str = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";

// ---------------------------------------------------------------------------
// Mock CA
// ---------------------------------------------------------------------------

/// How a pending authorization reacts once its challenge has been answered.
#[derive(Clone, Copy, Debug)]
enum Validation {
    /// Becomes valid on the given poll.
    ValidAfter(u32),
    /// Becomes invalid on the given poll, with an `incorrectResponse` problem.
    InvalidAfter(u32),
    /// Stays pending.
    Never,
}

#[derive(Debug)]
struct MockAuthorization {
    identifier: Value,
    wildcard: bool,
    status: &'static str,
    offered: Vec<ChallengeType>,
    answered: Option<ChallengeType>,
    challenge_status: &'static str,
    validation: Validation,
    polls: u32,
    retry_after: Option<u64>,
}

/// A request the CA received, with the decoded JWS payload of a POST (`None` for POST-as-GET).
#[derive(Clone, Debug)]
struct Logged {
    method: Method,
    path: String,
    payload: Option<Value>,
}

#[derive(Debug)]
struct CaState {
    directory: Value,
    authorizations: BTreeMap<&'static str, MockAuthorization>,
    profile: Option<String>,
    replaces: Option<String>,
    finalized: bool,
    processing_responses: u32,
    processing_retry_after: Option<u64>,
    reject_replaces_once: bool,
    default_chain: String,
    alternate_chain: String,
    log: Vec<Logged>,
}

/// In-memory ACME server: one account, one order and its authorizations.
#[derive(Clone, Debug)]
struct MockCa(Arc<Mutex<CaState>>);

impl MockCa {
    fn new(chains: &Chains) -> Self {
        Self(Arc::new(Mutex::new(CaState {
            directory: directory(&[], true),
            authorizations: BTreeMap::new(),
            profile: None,
            replaces: None,
            finalized: false,
            processing_responses: 0,
            processing_retry_after: None,
            reject_replaces_once: false,
            default_chain: chains.default.clone(),
            alternate_chain: chains.alternate.clone(),
            log: Vec::new(),
        })))
    }

    fn state(&self) -> MutexGuard<'_, CaState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn directory(self, profiles: &[&str], ari: bool) -> Self {
        self.state().directory = directory(profiles, ari);
        self
    }

    /// Adds an authorization to the order; a `*.` identifier becomes a wildcard authorization.
    fn authorization(
        self,
        id: &'static str,
        identifier: &str,
        status: &'static str,
        offered: &[ChallengeType],
        validation: Validation,
    ) -> Self {
        let (value, wildcard) = match identifier.strip_prefix("*.") {
            Some(base) => (base, true),
            None => (identifier, false),
        };
        self.state().authorizations.insert(
            id,
            MockAuthorization {
                identifier: json!({ "type": "dns", "value": value }),
                wildcard,
                status,
                offered: offered.to_vec(),
                answered: None,
                challenge_status: "pending",
                validation,
                polls: 0,
                retry_after: None,
            },
        );
        self
    }

    /// Sends `Retry-After: seconds` with every response for the authorization.
    fn authorization_retry_after(self, id: &'static str, seconds: u64) -> Self {
        if let Some(authorization) = self.state().authorizations.get_mut(id) {
            authorization.retry_after = Some(seconds);
        }
        self
    }

    /// Reports `processing`, with an optional `Retry-After`, in this many order responses after
    /// the CSR is submitted.
    fn processing(self, responses: u32, retry_after: Option<u64>) -> Self {
        let mut state = self.state();
        state.processing_responses = responses;
        state.processing_retry_after = retry_after;
        drop(state);
        self
    }

    /// Answers the first newOrder carrying `replaces` with `alreadyReplaced`.
    fn reject_replaces_once(self) -> Self {
        self.state().reject_replaces_once = true;
        self
    }

    fn requests(&self, method: &Method, path: &str) -> Vec<Logged> {
        self.state()
            .log
            .iter()
            .filter(|logged| logged.method == method && logged.path == path)
            .cloned()
            .collect()
    }

    fn new_orders(&self) -> Vec<Value> {
        self.requests(&Method::POST, "/new-order")
            .into_iter()
            .filter_map(|logged| logged.payload)
            .collect()
    }

    /// Returns the authorizations deactivated by the client, by id.
    fn deactivated(&self) -> Vec<&'static str> {
        let state = self.state();
        state
            .authorizations
            .iter()
            .filter(|(_, authorization)| authorization.status == "deactivated")
            .map(|(id, _)| *id)
            .collect()
    }

    fn answer(&self, request: &Request<Vec<u8>>) -> Response<Vec<u8>> {
        let mut state = self.state();
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let payload = match (&method, decode_payload(request.body())) {
            (&Method::POST, Some(Payload::Json(payload))) => Some(payload),
            (&Method::POST, None) => {
                return problem(StatusCode::BAD_REQUEST, "malformed", "bad JWS");
            }
            _ => None,
        };
        state.log.push(Logged {
            method: method.clone(),
            path: path.clone(),
            payload: payload.clone(),
        });
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method, segments.as_slice()) {
            (Method::GET, ["directory"]) => reply(StatusCode::OK).json(&state.directory),
            (Method::HEAD, ["new-nonce"]) => reply(StatusCode::OK).empty(),
            (Method::POST, ["new-account"]) => reply(StatusCode::CREATED)
                .header(LOCATION, &format!("{BASE}/acct/1"))
                .json(&json!({ "status": "valid", "orders": format!("{BASE}/acct/1/orders") })),
            (Method::POST, ["new-order"]) => state.new_order(payload.as_ref()),
            (Method::POST, ["order", "1"]) => state.poll_order(),
            (Method::POST, ["order", "1", "finalize"]) => state.finalize(payload.as_ref()),
            (Method::POST, ["authz", id]) => match payload {
                Some(update) if update["status"] == "deactivated" => state.deactivate(id),
                _ => state.poll_authorization(id),
            },
            (Method::POST, ["chall", id, kind]) => state.answer_challenge(id, kind),
            (Method::POST, ["cert", "1"]) => reply(StatusCode::OK)
                .header(LINK, &format!("<{BASE}/directory>;rel=\"index\""))
                .header(LINK, "</cert/1/alt>;rel=\"alternate\"")
                .pem(&state.default_chain),
            (Method::POST, ["cert", "1", "alt"]) => {
                reply(StatusCode::OK).pem(&state.alternate_chain)
            }
            _ => problem(StatusCode::NOT_FOUND, "malformed", "no such resource"),
        }
    }
}

impl CaState {
    fn new_order(&mut self, payload: Option<&Value>) -> Response<Vec<u8>> {
        let Some(payload) = payload else {
            return problem(StatusCode::BAD_REQUEST, "malformed", "missing payload");
        };
        if self.reject_replaces_once && payload.get("replaces").is_some() {
            self.reject_replaces_once = false;
            return problem(StatusCode::CONFLICT, "alreadyReplaced", "already replaced");
        }
        self.profile = payload["profile"].as_str().map(str::to_owned);
        self.replaces = payload["replaces"].as_str().map(str::to_owned);
        reply(StatusCode::CREATED)
            .header(LOCATION, &format!("{BASE}/order/1"))
            .json(&self.order_json())
    }

    fn poll_order(&mut self) -> Response<Vec<u8>> {
        let mut response = reply(StatusCode::OK);
        if self.finalized && self.processing_responses > 0 {
            self.processing_responses -= 1;
            if let Some(seconds) = self.processing_retry_after {
                response = response.header(RETRY_AFTER, &seconds.to_string());
            }
            return response.json(&self.order_json_with("processing"));
        }
        response.json(&self.order_json())
    }

    fn finalize(&mut self, payload: Option<&Value>) -> Response<Vec<u8>> {
        let has_csr = payload
            .and_then(|payload| payload["csr"].as_str())
            .is_some_and(|csr| base64url::decode(csr).is_ok_and(|der| !der.is_empty()));
        if !has_csr || self.order_status() != "ready" {
            return problem(StatusCode::FORBIDDEN, "orderNotReady", "not ready");
        }
        self.finalized = true;
        self.poll_order()
    }

    fn poll_authorization(&mut self, id: &str) -> Response<Vec<u8>> {
        let Some(authorization) = self.authorizations.get_mut(id) else {
            return problem(StatusCode::NOT_FOUND, "malformed", "no such authorization");
        };
        if authorization.answered.is_some() && authorization.status == "pending" {
            authorization.polls += 1;
            match authorization.validation {
                Validation::ValidAfter(polls) if authorization.polls >= polls => {
                    authorization.status = "valid";
                    authorization.challenge_status = "valid";
                }
                Validation::InvalidAfter(polls) if authorization.polls >= polls => {
                    authorization.status = "invalid";
                    authorization.challenge_status = "invalid";
                }
                _ => {}
            }
        }
        let mut response = reply(StatusCode::OK);
        if let Some(seconds) = authorization.retry_after {
            response = response.header(RETRY_AFTER, &seconds.to_string());
        }
        response.json(&authorization_json(id, authorization))
    }

    fn deactivate(&mut self, id: &str) -> Response<Vec<u8>> {
        match self.authorizations.get_mut(id) {
            Some(authorization) if matches!(authorization.status, "pending" | "valid") => {
                authorization.status = "deactivated";
                reply(StatusCode::OK).json(&authorization_json(id, authorization))
            }
            _ => problem(StatusCode::FORBIDDEN, "malformed", "cannot deactivate"),
        }
    }

    fn answer_challenge(&mut self, id: &str, kind: &str) -> Response<Vec<u8>> {
        let kind = ChallengeType::from(kind.to_owned());
        match self.authorizations.get_mut(id) {
            Some(authorization) if authorization.offered.contains(&kind) => {
                authorization.answered = Some(kind.clone());
                authorization.challenge_status = "processing";
                reply(StatusCode::OK).json(&challenge_json(id, &kind, "processing"))
            }
            _ => problem(StatusCode::NOT_FOUND, "malformed", "no such challenge"),
        }
    }

    fn order_status(&self) -> &'static str {
        let statuses: Vec<&str> = self.authorizations.values().map(|a| a.status).collect();
        if statuses
            .iter()
            .any(|status| matches!(*status, "invalid" | "deactivated"))
        {
            "invalid"
        } else if self.finalized {
            "valid"
        } else if statuses.iter().all(|status| *status == "valid") {
            "ready"
        } else {
            "pending"
        }
    }

    fn order_json(&self) -> Value {
        self.order_json_with(self.order_status())
    }

    fn order_json_with(&self, status: &str) -> Value {
        let mut order = json!({
            "status": status,
            "identifiers": self.authorizations.values().map(|a| {
                let value = a.identifier["value"].as_str().unwrap_or_default();
                let value = if a.wildcard { format!("*.{value}") } else { value.to_owned() };
                json!({ "type": "dns", "value": value })
            }).collect::<Vec<_>>(),
            "authorizations": self.authorizations.keys().map(|id| format!("{BASE}/authz/{id}")).collect::<Vec<_>>(),
            "finalize": format!("{BASE}/order/1/finalize"),
        });
        if status == "valid" {
            order["certificate"] = json!(format!("{BASE}/cert/1"));
        }
        if let Some(profile) = &self.profile {
            order["profile"] = json!(profile);
        }
        if let Some(replaces) = &self.replaces {
            order["replaces"] = json!(replaces);
        }
        order
    }
}

fn authorization_json(id: &str, authorization: &MockAuthorization) -> Value {
    let challenges: Vec<Value> = authorization
        .offered
        .iter()
        .map(|kind| {
            let status = if authorization.answered.as_ref() == Some(kind) {
                authorization.challenge_status
            } else if authorization.status == "valid" {
                "valid"
            } else {
                "pending"
            };
            challenge_json(id, kind, status)
        })
        .collect();
    json!({
        "identifier": authorization.identifier,
        "status": authorization.status,
        "expires": "2026-12-11T00:00:00Z",
        "challenges": challenges,
        "wildcard": authorization.wildcard,
    })
}

fn challenge_json(id: &str, kind: &ChallengeType, status: &str) -> Value {
    let mut challenge = json!({
        "type": kind.as_str(),
        "url": format!("{BASE}/chall/{id}/{kind}"),
        "status": status,
        "token": TOKEN,
    });
    if status == "invalid" {
        challenge["error"] = json!({
            "type": "urn:ietf:params:acme:error:incorrectResponse",
            "detail": "key authorization mismatch",
        });
    }
    challenge
}

fn directory(profiles: &[&str], ari: bool) -> Value {
    let profiles: serde_json::Map<String, Value> = profiles
        .iter()
        .map(|name| ((*name).to_owned(), json!(format!("The {name} profile"))))
        .collect();
    let mut directory = json!({
        "newNonce": format!("{BASE}/new-nonce"),
        "newAccount": format!("{BASE}/new-account"),
        "newOrder": format!("{BASE}/new-order"),
        "revokeCert": format!("{BASE}/revoke-cert"),
        "keyChange": format!("{BASE}/key-change"),
        "meta": { "profiles": profiles },
    });
    if ari {
        directory["renewalInfo"] = json!(format!("{BASE}/renewal-info"));
    }
    directory
}

/// Payload of a JWS request body.
enum Payload {
    /// Empty payload: a POST-as-GET request (RFC 8555 §6.3).
    Empty,
    /// JSON payload.
    Json(Value),
}

/// Decodes the payload of a JWS request body, or returns `None` if the body is not a JWS with an
/// empty or JSON payload.
fn decode_payload(body: &[u8]) -> Option<Payload> {
    let jws: Value = serde_json::from_slice(body).ok()?;
    let payload = base64url::decode(jws["payload"].as_str()?).ok()?;
    if payload.is_empty() {
        return Some(Payload::Empty);
    }
    serde_json::from_slice(&payload).ok().map(Payload::Json)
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

    fn pem(self, chain: &str) -> Response<Vec<u8>> {
        self.body(
            "application/pem-certificate-chain",
            chain.as_bytes().to_vec(),
        )
    }

    fn empty(self) -> Response<Vec<u8>> {
        self.0
    }
}

fn problem(status: StatusCode, kind: &str, detail: &str) -> Response<Vec<u8>> {
    let body = json!({
        "type": format!("urn:ietf:params:acme:error:{kind}"),
        "detail": detail,
        "status": status.as_u16(),
    });
    reply(status).body("application/problem+json", body.to_string().into_bytes())
}

// ---------------------------------------------------------------------------
// Certificate chains
// ---------------------------------------------------------------------------

/// The same leaf certificate under an intermediate cross-signed by two roots.
struct Chains {
    /// Chain whose topmost certificate was issued by "Mock Root A".
    default: String,
    /// Chain whose topmost certificate was issued by "Mock Root B".
    alternate: String,
}

impl Chains {
    fn generate() -> Result<Self, BoxError> {
        let root_a = rcgen::Issuer::new(ca_params("Mock Root A")?, KeyPair::generate()?);
        let root_b = rcgen::Issuer::new(ca_params("Mock Root B")?, KeyPair::generate()?);
        let intermediate_params = ca_params("Mock Intermediate")?;
        let intermediate_key = KeyPair::generate()?;
        let by_a = intermediate_params.signed_by(&intermediate_key, &root_a)?;
        let by_b = intermediate_params.signed_by(&intermediate_key, &root_b)?;
        let intermediate = rcgen::Issuer::new(intermediate_params, intermediate_key);
        let leaf = CertificateParams::new(vec!["example.com".to_owned()])?
            .signed_by(&KeyPair::generate()?, &intermediate)?;
        Ok(Self {
            default: format!("{}{}", leaf.pem(), by_a.pem()),
            alternate: format!("{}{}", leaf.pem(), by_b.pem()),
        })
    }
}

fn ca_params(common_name: &str) -> Result<CertificateParams, rcgen::Error> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    Ok(params)
}

// ---------------------------------------------------------------------------
// Recording solver, events and harness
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

    fn entries(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn sorted(&self) -> Vec<String> {
        let mut entries = self.entries();
        entries.sort();
        entries
    }
}

/// Solver that records `present` and cleanup calls instead of touching anything.
struct RecordingSolver {
    kind: ChallengeType,
    reaper: CleanupReaper,
    journal: Journal,
}

impl ChallengeSolver for RecordingSolver {
    fn challenge_type(&self) -> ChallengeType {
        self.kind.clone()
    }

    fn present(
        &self,
        challenge: &ChallengeContext,
    ) -> impl Future<Output = Result<ChallengeLease, SolverError>> + Send {
        let subject = challenge.subject().to_string();
        self.journal.push(format!("present {subject}"));
        let cleanup = JournalCleanup {
            journal: self.journal.clone(),
            subject,
        };
        future::ready(Ok(ChallengeLease::new(
            CleanupAction::new(cleanup),
            self.reaper.clone(),
        )))
    }
}

#[derive(Debug)]
struct JournalCleanup {
    journal: Journal,
    subject: String,
}

impl Cleanup for JournalCleanup {
    fn cleanup(self) -> impl Future<Output = Result<(), SolverError>> + Send {
        self.journal.push(format!("cleanup {}", self.subject));
        future::ready(Ok(()))
    }
}

/// Renders an event as a short string.
fn describe(event: &IssueEvent<'_>) -> String {
    match event {
        IssueEvent::ReplacesOmitted { reason } => format!("replaces omitted {reason:?}"),
        IssueEvent::OrderCreated { .. } => "order created".to_owned(),
        IssueEvent::AuthorizationReused { subject } => format!("reused {subject}"),
        IssueEvent::ChallengeStarted { subject, challenge } => {
            format!("started {subject} {challenge}")
        }
        IssueEvent::ChallengeSubmitted { subject, challenge } => {
            format!("submitted {subject} {challenge}")
        }
        IssueEvent::AuthorizationValid { subject } => format!("valid {subject}"),
        IssueEvent::AuthorizationDeactivated { subject } => format!("deactivated {subject}"),
        IssueEvent::Finalizing { .. } => "finalizing".to_owned(),
        IssueEvent::PreferredChainUnavailable { issuer } => {
            format!("preferred chain unavailable {issuer}")
        }
        IssueEvent::CertificateIssued { .. } => "issued".to_owned(),
        _ => format!("{event:?}"),
    }
}

struct Harness {
    ca: MockCa,
    journal: Journal,
    reaper: CleanupReaper,
    issuer: Issuer<MockCa>,
}

impl Harness {
    async fn new(
        ca: MockCa,
        kinds: &[ChallengeType],
        options: IssueOptions,
    ) -> Result<Self, BoxError> {
        let directory = Url::parse(&format!("{BASE}/directory"))?;
        let account = AcmeClient::connect(ca.clone(), &directory, RetryPolicy::default())
            .await?
            .register_account(
                AcmeSigner::generate(KeyAlgorithm::EcP256)?,
                &NewAccountOptions::default(),
            )
            .await?;
        let reaper = CleanupReaper::spawn(ReaperOptions::default());
        let journal = Journal::default();
        let solvers = kinds.iter().fold(SolverSet::new(), |solvers, kind| {
            solvers.with_solver(RecordingSolver {
                kind: kind.clone(),
                reaper: reaper.clone(),
                journal: journal.clone(),
            })
        });
        Ok(Self {
            issuer: Issuer::new(account, solvers).with_options(options),
            ca,
            journal,
            reaper,
        })
    }

    /// Issues `request`, returning the result and the events in the order they were reported.
    async fn issue(
        &self,
        request: IssueRequest,
    ) -> (
        Result<lers_core::IssuedCertificate, IssueError>,
        Vec<String>,
    ) {
        let events = Journal::default();
        let result = self
            .issuer
            .issue_with_events(request, async |event: &IssueEvent<'_>| {
                events.push(describe(event));
            })
            .await;
        (result, events.entries())
    }
}

fn subject(name: &str) -> Result<SubjectId, BoxError> {
    Ok(SubjectId::try_new(name)?)
}

fn request(names: &[&str]) -> Result<IssueRequest, BoxError> {
    let (first, rest) = names.split_first().ok_or("at least one name is needed")?;
    let mut request = IssueRequest::new(subject(first)?);
    for name in rest {
        request = request.subject(subject(name)?);
    }
    Ok(request)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn reuses_valid_authorizations_and_honors_retry_after() -> TestResult {
    let chains = Chains::generate()?;
    let ca = MockCa::new(&chains)
        .authorization(
            "apex",
            "example.com",
            "valid",
            &[ChallengeType::Http01],
            Validation::Never,
        )
        .authorization(
            "www",
            "www.example.com",
            "pending",
            &[ChallengeType::Dns01, ChallengeType::Http01],
            Validation::ValidAfter(2),
        )
        .authorization_retry_after("www", 2)
        .processing(1, Some(3));
    let harness = Harness::new(ca, &[ChallengeType::Http01], IssueOptions::default()).await?;

    let started = Instant::now();
    let (result, events) = harness
        .issue(request(&["example.com", "www.example.com", "example.com"])?)
        .await;
    let issued = result?;
    let elapsed = started.elapsed();

    // 1 s before the first poll, the authorization's Retry-After of 2 s before the second, and
    // the finalized order's Retry-After of 3 s.
    assert!(
        (Duration::from_secs(6)..Duration::from_secs(7)).contains(&elapsed),
        "{elapsed:?}"
    );
    assert_eq!(
        harness.journal.entries(),
        ["present www.example.com", "cleanup www.example.com"],
        "only the pending authorization needs a challenge, released before issue returns"
    );
    assert_eq!(
        events,
        [
            "order created",
            "reused example.com",
            "started www.example.com http-01",
            "submitted www.example.com http-01",
            "valid www.example.com",
            "finalizing",
            "issued",
        ]
    );
    let orders = harness.ca.new_orders();
    assert_eq!(orders.len(), 1);
    assert_eq!(
        orders[0]["identifiers"],
        json!([
            { "type": "dns", "value": "example.com" },
            { "type": "dns", "value": "www.example.com" }
        ]),
        "duplicate identifiers must be dropped"
    );
    assert!(orders[0].get("profile").is_none() && orders[0].get("replaces").is_none());
    assert_eq!(
        harness
            .ca
            .requests(&Method::POST, "/chall/www/http-01")
            .len(),
        1
    );
    assert_eq!(harness.ca.deactivated(), Vec::<&str>::new());

    assert_eq!(issued.chain_pem, chains.default);
    assert_eq!(issued.order_url.as_str(), "https://ca.test/order/1");
    assert_eq!(issued.certificate_url.as_str(), "https://ca.test/cert/1");
    let bundle = issued.into_bundle(CertName::from_subject(&subject("example.com")?))?;
    assert_eq!(bundle.metadata().subjects, [subject("example.com")?]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_failed_challenge_stops_the_others_and_deactivates_pending_authorizations() -> TestResult
{
    let ca = MockCa::new(&Chains::generate()?)
        .authorization(
            "bad",
            "bad.example.com",
            "pending",
            &[ChallengeType::Http01],
            Validation::InvalidAfter(1),
        )
        .authorization(
            "done",
            "done.example.com",
            "valid",
            &[ChallengeType::Http01],
            Validation::Never,
        )
        .authorization(
            "slow",
            "slow.example.com",
            "pending",
            &[ChallengeType::Http01],
            Validation::Never,
        );
    let harness = Harness::new(ca, &[ChallengeType::Http01], IssueOptions::default()).await?;

    let (result, events) = harness
        .issue(request(&[
            "bad.example.com",
            "done.example.com",
            "slow.example.com",
        ])?)
        .await;
    let error = result.expect_err("an invalid authorization must fail the issuance");

    assert!(
        matches!(
            &error,
            IssueError::ChallengeFailed {
                subject,
                challenge: Some(ChallengeType::Http01),
                problem: Some(_),
            } if subject.to_string() == "bad.example.com"
        ),
        "{error:?}"
    );
    assert_eq!(
        error.problem().map(|problem| &problem.kind),
        Some(&AcmeErrorCode::IncorrectResponse)
    );
    assert_eq!(error.subject(), Some(&subject("bad.example.com")?));
    assert_eq!(
        harness.journal.sorted(),
        [
            "cleanup bad.example.com",
            "cleanup slow.example.com",
            "present bad.example.com",
            "present slow.example.com",
        ],
        "both leases must be released before issue returns, without the reaper"
    );
    assert_eq!(
        harness.ca.deactivated(),
        ["slow"],
        "only the authorization left pending is deactivated"
    );
    assert!(events.contains(&"deactivated slow.example.com".to_owned()));
    assert!(
        harness
            .ca
            .requests(&Method::POST, "/order/1/finalize")
            .is_empty()
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn the_deadline_stops_polling_and_cleans_up() -> TestResult {
    let ca = MockCa::new(&Chains::generate()?).authorization(
        "stuck",
        "stuck.example.com",
        "pending",
        &[ChallengeType::Http01],
        Validation::Never,
    );
    let options = IssueOptions {
        timeout: Duration::from_secs(30),
        ..IssueOptions::default()
    };
    let harness = Harness::new(ca, &[ChallengeType::Http01], options).await?;

    let started = Instant::now();
    let (result, _) = harness.issue(request(&["stuck.example.com"])?).await;
    let error = result.expect_err("a stuck authorization must time out");

    assert!(
        matches!(error, IssueError::Timeout { timeout } if timeout == Duration::from_secs(30)),
        "{error:?}"
    );
    // Polls at 1, 3, 7, 15 and 25 s; the next one would land after the deadline.
    assert_eq!(started.elapsed(), Duration::from_secs(25));
    assert_eq!(
        harness.journal.entries(),
        ["present stuck.example.com", "cleanup stuck.example.com"]
    );
    assert_eq!(harness.ca.deactivated(), ["stuck"]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn dropping_the_issue_future_hands_cleanup_to_the_reaper() -> TestResult {
    let ca = MockCa::new(&Chains::generate()?).authorization(
        "stuck",
        "stuck.example.com",
        "pending",
        &[ChallengeType::Http01],
        Validation::Never,
    );
    let harness = Harness::new(ca, &[ChallengeType::Http01], IssueOptions::default()).await?;

    // Boxed rather than pinned on the stack, so that `drop` below drops the future itself.
    let mut issue = Box::pin(harness.issuer.issue(request(&["stuck.example.com"])?));
    // Drive the issuance until the challenge is live, then drop it mid-validation.
    loop {
        tokio::select! {
            result = issue.as_mut() => return Err(format!("issuance must not finish: {result:?}").into()),
            () = tokio::time::sleep(Duration::from_millis(100)) => {
                if !harness.journal.entries().is_empty() {
                    break;
                }
            }
        }
    }
    drop(issue);
    harness.reaper.flush().await;

    assert_eq!(
        harness.journal.entries(),
        ["present stuck.example.com", "cleanup stuck.example.com"]
    );
    assert_eq!(
        harness.ca.deactivated(),
        Vec::<&str>::new(),
        "a dropped future cannot send requests"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn issuances_run_on_spawned_tasks() -> TestResult {
    // Applications run issuances on their own tasks, so the futures must be `Send`, both without
    // an event hook and with one that owns its state, as `issue_with_events` documents.
    let chains = Chains::generate()?;
    let ca = || {
        MockCa::new(&chains).authorization(
            "www",
            "www.example.com",
            "pending",
            &[ChallengeType::Http01],
            Validation::ValidAfter(1),
        )
    };
    let plain = Harness::new(ca(), &[ChallengeType::Http01], IssueOptions::default()).await?;
    let hooked = Harness::new(ca(), &[ChallengeType::Http01], IssueOptions::default()).await?;
    let plain_request = request(&["www.example.com"])?;
    let hooked_request = request(&["www.example.com"])?;
    let events = Journal::default();
    let hook_events = events.clone();

    let plain = tokio::spawn(async move { plain.issuer.issue(plain_request).await });
    let hooked = tokio::spawn(async move {
        hooked
            .issuer
            .issue_with_events(hooked_request, async move |event: &IssueEvent<'_>| {
                hook_events.push(describe(event));
            })
            .await
    });

    assert_eq!(plain.await??.chain_pem, chains.default);
    assert_eq!(hooked.await??.chain_pem, chains.default);
    assert_eq!(events.entries().last().map(String::as_str), Some("issued"));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn wildcards_are_only_validated_with_dns01() -> TestResult {
    let chains = Chains::generate()?;
    let wildcard_ca = || {
        MockCa::new(&chains).authorization(
            "wild",
            "*.example.com",
            "pending",
            &[ChallengeType::Dns01],
            Validation::ValidAfter(1),
        )
    };

    let http_only = Harness::new(
        wildcard_ca(),
        &[ChallengeType::Http01],
        IssueOptions::default(),
    )
    .await?;
    let (result, _) = http_only.issue(request(&["*.example.com"])?).await;
    let error = result.expect_err("HTTP-01 cannot validate a wildcard");
    assert!(
        matches!(
            &error,
            IssueError::NoSolver { subject, offered }
                if subject.to_string() == "*.example.com" && offered == &[ChallengeType::Dns01]
        ),
        "{error:?}"
    );
    assert_eq!(http_only.journal.entries(), Vec::<String>::new());
    assert_eq!(http_only.ca.deactivated(), ["wild"]);

    let with_dns = Harness::new(
        wildcard_ca(),
        &[ChallengeType::Http01, ChallengeType::Dns01],
        IssueOptions::default(),
    )
    .await?;
    let (result, events) = with_dns.issue(request(&["*.example.com"])?).await;
    result?;
    assert_eq!(
        with_dns.journal.entries(),
        ["present *.example.com", "cleanup *.example.com"]
    );
    assert!(events.contains(&"started *.example.com dns-01".to_owned()));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn unadvertised_profiles_are_refused_unless_allowed() -> TestResult {
    let chains = Chains::generate()?;
    let ca = || {
        MockCa::new(&chains)
            .directory(&["classic", "shortlived"], true)
            .authorization(
                "apex",
                "example.com",
                "valid",
                &[ChallengeType::Http01],
                Validation::Never,
            )
    };

    let refusing = Harness::new(ca(), &[ChallengeType::Http01], IssueOptions::default()).await?;
    let (result, _) = refusing
        .issue(request(&["example.com"])?.profile("tlsserver"))
        .await;
    let error = result.expect_err("an unadvertised profile must be refused");
    assert!(
        matches!(
            &error,
            IssueError::UnlistedProfile { profile, advertised }
                if profile == "tlsserver" && advertised == &["classic", "shortlived"]
        ),
        "{error:?}"
    );
    assert!(
        refusing.ca.new_orders().is_empty(),
        "no order may be placed"
    );

    let advertised = Harness::new(ca(), &[ChallengeType::Http01], IssueOptions::default()).await?;
    let (result, _) = advertised
        .issue(request(&["example.com"])?.profile("shortlived"))
        .await;
    assert_eq!(result?.order.profile.as_deref(), Some("shortlived"));
    assert_eq!(advertised.ca.new_orders()[0]["profile"], "shortlived");

    let allowing = IssueOptions {
        unlisted_profile: UnlistedProfile::Request,
        ..IssueOptions::default()
    };
    let agreed = Harness::new(ca(), &[ChallengeType::Http01], allowing).await?;
    let (result, _) = agreed
        .issue(request(&["example.com"])?.profile("tlsserver"))
        .await;
    result?;
    assert_eq!(agreed.ca.new_orders()[0]["profile"], "tlsserver");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn replaces_is_sent_only_when_the_ca_can_use_it() -> TestResult {
    let chains = Chains::generate()?;
    let cert_id = AriCertId::try_new(&[1, 2, 3], &[4, 5])?;
    let ca = |ari| {
        MockCa::new(&chains).directory(&[], ari).authorization(
            "apex",
            "example.com",
            "valid",
            &[ChallengeType::Http01],
            Validation::Never,
        )
    };
    let renewal = || -> Result<IssueRequest, BoxError> {
        Ok(request(&["example.com"])?.replaces(cert_id.clone()))
    };

    let accepted =
        Harness::new(ca(true), &[ChallengeType::Http01], IssueOptions::default()).await?;
    let (result, _) = accepted.issue(renewal()?).await;
    assert_eq!(result?.order.replaces.as_ref(), Some(&cert_id));
    assert_eq!(accepted.ca.new_orders()[0]["replaces"], cert_id.as_str());

    let without_ari =
        Harness::new(ca(false), &[ChallengeType::Http01], IssueOptions::default()).await?;
    let (result, events) = without_ari.issue(renewal()?).await;
    result?;
    assert!(without_ari.ca.new_orders()[0].get("replaces").is_none());
    assert_eq!(events[0], "replaces omitted AriUnsupported");

    let replaced = Harness::new(
        ca(true).reject_replaces_once(),
        &[ChallengeType::Http01],
        IssueOptions::default(),
    )
    .await?;
    let (result, events) = replaced.issue(renewal()?).await;
    result?;
    let orders = replaced.ca.new_orders();
    assert_eq!(orders.len(), 2);
    assert_eq!(orders[0]["replaces"], cert_id.as_str());
    assert!(orders[1].get("replaces").is_none());
    assert_eq!(events[0], "replaces omitted AlreadyReplaced");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn preferred_chains_are_matched_by_the_top_issuer() -> TestResult {
    let chains = Chains::generate()?;
    let ca = || {
        MockCa::new(&chains).authorization(
            "apex",
            "example.com",
            "valid",
            &[ChallengeType::Http01],
            Validation::Never,
        )
    };

    let alternate = Harness::new(ca(), &[ChallengeType::Http01], IssueOptions::default()).await?;
    let (result, _) = alternate
        .issue(request(&["example.com"])?.preferred_chain("Mock Root B"))
        .await;
    assert_eq!(result?.chain_pem, chains.alternate);

    let default = Harness::new(ca(), &[ChallengeType::Http01], IssueOptions::default()).await?;
    let (result, _) = default
        .issue(request(&["example.com"])?.preferred_chain("Mock Root A"))
        .await;
    assert_eq!(result?.chain_pem, chains.default);
    assert!(
        default.ca.requests(&Method::POST, "/cert/1/alt").is_empty(),
        "the default chain already matches, so no alternate is downloaded"
    );

    let unknown = Harness::new(ca(), &[ChallengeType::Http01], IssueOptions::default()).await?;
    let (result, events) = unknown
        .issue(request(&["example.com"])?.preferred_chain("Nobody"))
        .await;
    assert_eq!(result?.chain_pem, chains.default);
    assert!(events.contains(&"preferred chain unavailable Nobody".to_owned()));
    Ok(())
}
