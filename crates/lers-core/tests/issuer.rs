//! Tests for the issuance engine against a stateful in-memory ACME server.
//!
//! The issuer works on authorizations concurrently, so [`MockCa`] answers each request by method
//! and URL from its current state instead of following a fixed script. Most tests run on Tokio's
//! paused clock, so polling delays take no real time while their virtual length is still checked.
//! With the `mtc` feature, the server can also act as a Merkle Tree Certificates CA.

use std::collections::BTreeMap;
use std::future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use http::header::{ACCEPT, CONTENT_TYPE, HeaderName, LINK, LOCATION, RETRY_AFTER};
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
/// `Accept` header of certificate downloads, which also ask for certificate properties with the
/// `mtc` feature (draft-ietf-tls-trust-anchor-ids-08 §7.4).
const CERTIFICATE_ACCEPT: &str = if cfg!(feature = "mtc") {
    "application/pem-certificate-chain-with-properties, application/pem-certificate-chain;q=0.5"
} else {
    "application/pem-certificate-chain"
};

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

/// A request the CA received: its `Accept` header and the decoded JWS payload of a POST (`None`
/// for POST-as-GET).
#[derive(Clone, Debug)]
struct Logged {
    method: Method,
    path: String,
    accept: Option<String>,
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
    #[cfg(feature = "mtc")]
    mtc: Option<merkle_tree_certificates::MtcResources>,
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
            #[cfg(feature = "mtc")]
            mtc: None,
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
            accept: request
                .headers()
                .get(ACCEPT)
                .and_then(|accept| accept.to_str().ok())
                .map(str::to_owned),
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
            (Method::POST, ["cert", "1"]) => {
                #[cfg(feature = "mtc")]
                if let Some(mtc) = &state.mtc {
                    return mtc.certificate(request);
                }
                reply(StatusCode::OK)
                    .header(LINK, &format!("<{BASE}/directory>;rel=\"index\""))
                    .header(LINK, "</cert/1/alt>;rel=\"alternate\"")
                    .pem(&state.default_chain)
            }
            (Method::POST, ["cert", "1", "alt"]) => {
                reply(StatusCode::OK).pem(&state.alternate_chain)
            }
            #[cfg(feature = "mtc")]
            (Method::POST, ["cert", "1", "landmark"]) => state.landmark(),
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
async fn each_challenge_kind_releases_its_lease_before_issuance_returns() -> TestResult {
    let chains = Chains::generate()?;
    for kind in [
        ChallengeType::Http01,
        ChallengeType::TlsAlpn01,
        ChallengeType::Dns01,
    ] {
        let kinds = std::slice::from_ref(&kind);
        let ca = MockCa::new(&chains).authorization(
            "www",
            "www.example.com",
            "pending",
            kinds,
            Validation::ValidAfter(1),
        );
        let harness = Harness::new(ca, kinds, IssueOptions::default()).await?;
        let (result, events) = harness.issue(request(&["www.example.com"])?).await;
        result?;
        assert_eq!(
            harness.journal.entries(),
            ["present www.example.com", "cleanup www.example.com"],
            "{kind}"
        );
        assert!(events.contains(&format!("submitted www.example.com {kind}")));
    }
    Ok(())
}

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
    assert_eq!(
        harness.ca.requests(&Method::POST, "/cert/1")[0]
            .accept
            .as_deref(),
        Some(CERTIFICATE_ACCEPT)
    );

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

// ---------------------------------------------------------------------------
// Merkle Tree Certificates
// ---------------------------------------------------------------------------

/// The mock CA as a Merkle Tree Certificates CA (draft-ietf-plants-merkle-tree-certs-09): it
/// serves a standalone certificate with certificate properties and links the landmark-relative
/// form of the certificate as an optional alternate chain.
///
/// The certificates follow the example of §8.2.1: CA 32473.100 issues them in entry 1234 of its
/// log 8, and landmark 42 covers that entry.
#[cfg(feature = "mtc")]
mod merkle_tree_certificates {
    use std::collections::VecDeque;

    use lers_core::{CoreError, IssuedCertificate, OptionalAlternate, RetryAfter};
    use lers_proto::{CertificatePath, CertificatePropertyList};
    use rcgen::PublicKeyData as _;

    use super::*;

    /// Media type of a certificate chain with certificate properties
    /// (draft-ietf-tls-trust-anchor-ids-08 §7.3).
    const WITH_PROPERTIES: &str = "application/pem-certificate-chain-with-properties";

    /// Trust anchor ID 32473.100, the CA ID, in binary.
    const CA_ID: &[u8] = &[0x81, 0xfd, 0x59, 0x64];
    /// Trust anchor ID 32473.100.1.8.42 of landmark 42 of log 8 (§8.2), in binary.
    const LANDMARK_ID: &[u8] = &[0x81, 0xfd, 0x59, 0x64, 0x01, 0x08, 0x2a];

    /// Properties and proof of one form of a Merkle Tree Certificate.
    struct Form {
        /// The `trust_anchor_id` property.
        trust_anchor_id: &'static [u8],
        /// The pattern of the `trust_anchor_groups` property.
        group: &'static [u8],
        /// A placeholder for the `MTCProof`, which lers does not verify.
        proof: &'static [u8],
    }

    /// A standalone certificate: identified by the CA ID and contained in the landmark groups
    /// 32473.100.2.{0-}.{0-} (§8.2.1).
    const STANDALONE: Form = Form {
        trust_anchor_id: CA_ID,
        group: &[
            0x81, 0xfd, 0x59, 0x81, 0xfd, 0x59, 0x64, 0x64, 0x02, 0x02, 0x00, 0x80, 0x00, 0x80,
        ],
        proof: b"standalone proof",
    };

    /// A landmark-relative certificate: identified by its landmark and contained in the landmark
    /// groups 32473.100.2.8.{42-} (§8.2.1).
    const LANDMARK_RELATIVE: Form = Form {
        trust_anchor_id: LANDMARK_ID,
        group: &[
            0x81, 0xfd, 0x59, 0x81, 0xfd, 0x59, 0x64, 0x64, 0x02, 0x02, 0x08, 0x08, 0x2a, 0x80,
        ],
        proof: b"landmark-relative proof",
    };

    /// DER contents of the serial number of entry 1234 of log 8, (8 << 48) | 1234 (§6.2).
    const SERIAL: &[u8] = &[0x08, 0x00, 0x00, 0x00, 0x00, 0x04, 0xd2];
    /// `id-alg-mtcProof` (1.3.6.1.5.5.7.6.67), the signature algorithm of both forms (§6.2).
    const ID_ALG_MTC_PROOF: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43];
    /// `id-rdna-trustAnchorID` (1.3.6.1.5.5.7.25.3), the attribute of a name that is a trust
    /// anchor ID (draft-ietf-tls-trust-anchor-ids-08 §4.1).
    const ID_RDNA_TRUST_ANCHOR_ID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03];
    /// `id-ce-subjectAltName` (2.5.29.17).
    const ID_CE_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

    // DER tags (X.690).
    const BOOLEAN: u8 = 0x01;
    const INTEGER: u8 = 0x02;
    const BIT_STRING: u8 = 0x03;
    const OCTET_STRING: u8 = 0x04;
    const OBJECT_IDENTIFIER: u8 = 0x06;
    const RELATIVE_OID: u8 = 0x0d;
    const UTC_TIME: u8 = 0x17;
    const SEQUENCE: u8 = 0x30;
    const SET: u8 = 0x31;
    /// `[2] IMPLICIT`: the `dNSName` choice of `GeneralName`.
    const DNS_NAME: u8 = 0x82;
    /// `[0] EXPLICIT`: the version of a `TBSCertificate`.
    const VERSION: u8 = 0xa0;
    /// `[3] EXPLICIT`: the extensions of a `TBSCertificate`.
    const EXTENSIONS: u8 = 0xa3;

    /// The certificate resources of the order.
    #[derive(Debug)]
    pub(super) struct MtcResources {
        /// The standalone certificate, with its certificate properties.
        standalone: CertificatePath,
        /// Answers to requests for the landmark-relative certificate, in order.
        landmark: VecDeque<Landmark>,
    }

    /// An answer to a request for the landmark-relative certificate.
    #[derive(Debug)]
    enum Landmark {
        /// HTTP 202 (Accepted), with `Retry-After: seconds` if given: the CA has not reached the
        /// landmark yet.
        NotYet(Option<u64>),
        /// The certificate, with its certificate properties.
        Ready(CertificatePath),
        /// A `serverInternal` problem with this status.
        Failure(StatusCode),
    }

    impl MockCa {
        /// Makes the CA issue `standalone` and answer requests for the landmark-relative
        /// certificate with `landmark`, in order, and with HTTP 404 once they run out.
        fn mtc(
            self,
            standalone: CertificatePath,
            landmark: impl IntoIterator<Item = Landmark>,
        ) -> Self {
            self.state().mtc = Some(MtcResources {
                standalone,
                landmark: landmark.into_iter().collect(),
            });
            self
        }
    }

    impl MtcResources {
        /// Answers a certificate download with the standalone certificate, with its certificate
        /// properties if the request asks for them, and links the landmark-relative certificate
        /// as an optional alternate chain (§9.1).
        pub(super) fn certificate(&self, request: &Request<Vec<u8>>) -> Response<Vec<u8>> {
            let response = reply(StatusCode::OK)
                .header(LINK, &format!("<{BASE}/directory>;rel=\"index\""))
                .header(LINK, "</cert/1/landmark>;rel=\"acme-optional-alternate\"");
            if accepts_properties(request) {
                response.body(WITH_PROPERTIES, self.standalone.to_pem().into_bytes())
            } else {
                response.pem(&self.standalone.chain_pem())
            }
        }
    }

    impl CaState {
        /// Answers a request for the landmark-relative certificate with the next answer.
        pub(super) fn landmark(&mut self) -> Response<Vec<u8>> {
            match self.mtc.as_mut().and_then(|mtc| mtc.landmark.pop_front()) {
                Some(Landmark::NotYet(retry_after)) => {
                    let mut response = reply(StatusCode::ACCEPTED);
                    if let Some(seconds) = retry_after {
                        response = response.header(RETRY_AFTER, &seconds.to_string());
                    }
                    response.empty()
                }
                Some(Landmark::Ready(path)) => {
                    reply(StatusCode::OK).body(WITH_PROPERTIES, path.to_pem().into_bytes())
                }
                Some(Landmark::Failure(status)) => {
                    problem(status, "serverInternal", "the landmark is not available")
                }
                None => problem(StatusCode::NOT_FOUND, "malformed", "no such resource"),
            }
        }
    }

    /// Returns whether the `Accept` header of a request lists certificate chains with
    /// certificate properties.
    fn accepts_properties(request: &Request<Vec<u8>>) -> bool {
        request
            .headers()
            .get(ACCEPT)
            .and_then(|accept| accept.to_str().ok())
            .is_some_and(|accept| {
                accept
                    .split(',')
                    .any(|range| range.split(';').next().map(str::trim) == Some(WITH_PROPERTIES))
            })
    }

    /// Returns one form of a Merkle Tree Certificate for `spki` and `dns_name`, with the
    /// certificate properties of the form.
    fn mtc_path(form: &Form, spki: &[u8], dns_name: &str) -> Result<CertificatePath, BoxError> {
        let properties = property_list(form.trust_anchor_id, form.group)?;
        let certificate = mtc_certificate(spki, dns_name, form.proof)?;
        Ok(CertificatePath::new(
            CertificatePropertyList::from_bytes(&properties)?,
            vec![certificate],
        )?)
    }

    /// Encodes a certificate property list (draft-ietf-tls-trust-anchor-ids-08 §7) with a
    /// `trust_anchor_id` property and a `trust_anchor_groups` property of one pattern.
    fn property_list(trust_anchor_id: &[u8], group: &[u8]) -> Result<Vec<u8>, BoxError> {
        let mut groups = u16::try_from(group.len() + 1)?.to_be_bytes().to_vec();
        groups.push(u8::try_from(group.len())?);
        groups.extend_from_slice(group);
        let mut properties = Vec::new();
        for (property_type, data) in [(0_u16, trust_anchor_id), (1, groups.as_slice())] {
            properties.extend(property_type.to_be_bytes());
            properties.extend(u16::try_from(data.len())?.to_be_bytes());
            properties.extend_from_slice(data);
        }
        let mut list = u16::try_from(properties.len())?.to_be_bytes().to_vec();
        list.extend(properties);
        Ok(list)
    }

    /// Encodes a Merkle Tree Certificate (§6.2) with `proof` as its signature value. Its issuer
    /// is the CA ID as a distinguished name, its subject is empty, and a critical
    /// `subjectAltName` extension holds `dns_name`.
    fn mtc_certificate(spki: &[u8], dns_name: &str, proof: &[u8]) -> Result<Vec<u8>, BoxError> {
        let algorithm = tlv(SEQUENCE, &tlv(OBJECT_IDENTIFIER, ID_ALG_MTC_PROOF)?)?;
        let attribute = [
            tlv(OBJECT_IDENTIFIER, ID_RDNA_TRUST_ANCHOR_ID)?,
            tlv(RELATIVE_OID, CA_ID)?,
        ]
        .concat();
        let validity = [
            tlv(UTC_TIME, b"261205000000Z")?,
            tlv(UTC_TIME, b"261212000000Z")?,
        ]
        .concat();
        let names = tlv(SEQUENCE, &tlv(DNS_NAME, dns_name.as_bytes())?)?;
        let extension = [
            tlv(OBJECT_IDENTIFIER, ID_CE_SUBJECT_ALT_NAME)?,
            tlv(BOOLEAN, &[0xff])?,
            tlv(OCTET_STRING, &names)?,
        ]
        .concat();
        let tbs = [
            tlv(VERSION, &tlv(INTEGER, &[2])?)?,
            tlv(INTEGER, SERIAL)?,
            algorithm.clone(),
            tlv(SEQUENCE, &tlv(SET, &tlv(SEQUENCE, &attribute)?)?)?,
            tlv(SEQUENCE, &validity)?,
            tlv(SEQUENCE, &[])?,
            spki.to_vec(),
            tlv(EXTENSIONS, &tlv(SEQUENCE, &tlv(SEQUENCE, &extension)?)?)?,
        ]
        .concat();
        // The signature value is a BIT STRING without unused bits.
        let signature = [[0].as_slice(), proof].concat();
        tlv(
            SEQUENCE,
            &[
                tlv(SEQUENCE, &tbs)?,
                algorithm,
                tlv(BIT_STRING, &signature)?,
            ]
            .concat(),
        )
    }

    /// Encodes a DER value of up to 65535 bytes.
    fn tlv(tag: u8, contents: &[u8]) -> Result<Vec<u8>, BoxError> {
        let len = u16::try_from(contents.len())?;
        let mut encoded = vec![tag];
        match u8::try_from(len) {
            Ok(short @ 0..=0x7f) => encoded.push(short),
            Ok(long) => encoded.extend([0x81, long]),
            Err(_) => {
                encoded.push(0x82);
                encoded.extend(len.to_be_bytes());
            }
        }
        encoded.extend_from_slice(contents);
        Ok(encoded)
    }

    /// Issues a certificate for example.com from a CA that issues `standalone` and answers
    /// requests for the landmark-relative certificate with `landmark`.
    async fn issue_from_mtc_ca(
        standalone: &CertificatePath,
        landmark: impl IntoIterator<Item = Landmark>,
    ) -> Result<(Harness, IssuedCertificate), BoxError> {
        let ca = MockCa::new(&Chains::generate()?)
            .authorization(
                "apex",
                "example.com",
                "valid",
                &[ChallengeType::Http01],
                Validation::Never,
            )
            .mtc(standalone.clone(), landmark);
        let harness = Harness::new(ca, &[ChallengeType::Http01], IssueOptions::default()).await?;
        let (result, _) = harness.issue(request(&["example.com"])?).await;
        Ok((harness, result?))
    }

    #[tokio::test(start_paused = true)]
    async fn downloads_keep_certificate_properties_and_optional_alternates() -> TestResult {
        let spki = KeyPair::generate()?.subject_public_key_info();
        let standalone = mtc_path(&STANDALONE, &spki, "example.com")?;
        // Downloading the landmark-relative certificate would fail, but issuance does not try.
        let (harness, issued) = issue_from_mtc_ca(
            &standalone,
            [Landmark::Failure(StatusCode::INTERNAL_SERVER_ERROR)],
        )
        .await?;

        assert_eq!(issued.chain_pem, standalone.chain_pem());
        let properties = issued
            .properties
            .as_ref()
            .ok_or("the CA sent certificate properties")?;
        assert_eq!(properties, standalone.properties());
        assert_eq!(
            properties.trust_anchor_id().map(ToString::to_string),
            Some("32473.100".to_owned())
        );
        assert_eq!(
            properties
                .trust_anchor_groups()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["32473.100.2.{0-}.{0-}"]
        );
        assert_eq!(
            issued.optional_alternates,
            [Url::parse(&format!("{BASE}/cert/1/landmark"))?]
        );
        assert!(
            harness
                .ca
                .requests(&Method::POST, "/cert/1/landmark")
                .is_empty(),
            "issuance must not wait for an optional alternate chain"
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn optional_alternates_are_pending_until_the_ca_has_them() -> TestResult {
        let spki = KeyPair::generate()?.subject_public_key_info();
        let standalone = mtc_path(&STANDALONE, &spki, "example.com")?;
        let landmark_relative = mtc_path(&LANDMARK_RELATIVE, &spki, "example.com")?;
        let (harness, issued) = issue_from_mtc_ca(
            &standalone,
            [
                Landmark::NotYet(Some(3600)),
                Landmark::NotYet(None),
                Landmark::Ready(landmark_relative.clone()),
            ],
        )
        .await?;
        let url = issued
            .optional_alternates
            .first()
            .ok_or("the CA links an optional alternate chain")?;
        let client = harness.issuer.client();

        let pending = client
            .download_optional_alternate(url, &issued.chain_pem)
            .await?;
        assert!(
            matches!(
                pending,
                OptionalAlternate::Pending {
                    retry_after: Some(RetryAfter::Delay(delay)),
                } if delay == Duration::from_secs(3600)
            ),
            "{pending:?}"
        );
        let pending = client
            .download_optional_alternate(url, &issued.chain_pem)
            .await?;
        assert!(
            matches!(pending, OptionalAlternate::Pending { retry_after: None }),
            "{pending:?}"
        );
        let OptionalAlternate::Ready(chain) = client
            .download_optional_alternate(url, &issued.chain_pem)
            .await?
        else {
            return Err("the third answer is the landmark-relative certificate".into());
        };

        assert_eq!(chain.chain_pem, landmark_relative.chain_pem());
        let properties = chain
            .properties
            .as_ref()
            .ok_or("the CA sent certificate properties")?;
        assert_eq!(
            properties.trust_anchor_id().map(ToString::to_string),
            Some("32473.100.1.8.42".to_owned())
        );
        assert_eq!(
            properties
                .trust_anchor_groups()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["32473.100.2.8.{42-}"]
        );
        let requests = harness.ca.requests(&Method::POST, "/cert/1/landmark");
        assert_eq!(requests.len(), 3);
        assert!(
            requests
                .iter()
                .all(|logged| logged.accept.as_deref() == Some(CERTIFICATE_ACCEPT)),
            "{requests:?}"
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn optional_alternate_errors_go_to_the_caller() -> TestResult {
        let spki = KeyPair::generate()?.subject_public_key_info();
        let standalone = mtc_path(&STANDALONE, &spki, "example.com")?;
        let (harness, issued) = issue_from_mtc_ca(
            &standalone,
            [
                Landmark::Failure(StatusCode::INTERNAL_SERVER_ERROR),
                Landmark::Ready(mtc_path(&LANDMARK_RELATIVE, &spki, "example.com")?),
            ],
        )
        .await?;
        let url = issued
            .optional_alternates
            .first()
            .ok_or("the CA links an optional alternate chain")?;
        let client = harness.issuer.client();

        let error = client
            .download_optional_alternate(url, &issued.chain_pem)
            .await
            .expect_err("the CA fails");
        assert!(
            matches!(error, CoreError::Acme { status: 500, .. }),
            "{error:?}"
        );
        let ready = client
            .download_optional_alternate(url, &issued.chain_pem)
            .await?;
        assert!(matches!(ready, OptionalAlternate::Ready(_)), "{ready:?}");
        let error = client
            .download_optional_alternate(url, &issued.chain_pem)
            .await
            .expect_err("the CA no longer has the chain");
        assert!(
            matches!(error, CoreError::Acme { status: 404, .. }),
            "{error:?}"
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn optional_alternates_must_certify_the_same_key_and_names() -> TestResult {
        let spki = KeyPair::generate()?.subject_public_key_info();
        let other_spki = KeyPair::generate()?.subject_public_key_info();
        let standalone = mtc_path(&STANDALONE, &spki, "example.com")?;
        let (harness, issued) = issue_from_mtc_ca(
            &standalone,
            [
                Landmark::Ready(mtc_path(&LANDMARK_RELATIVE, &other_spki, "example.com")?),
                Landmark::Ready(mtc_path(&LANDMARK_RELATIVE, &spki, "example.org")?),
                Landmark::Ready(mtc_path(&LANDMARK_RELATIVE, &spki, "example.com")?),
            ],
        )
        .await?;
        let url = issued
            .optional_alternates
            .first()
            .ok_or("the CA links an optional alternate chain")?;
        let client = harness.issuer.client();

        for (certificate_pem, expected) in [
            (
                issued.chain_pem.as_str(),
                "the alternate certificate is for another public key",
            ),
            (
                issued.chain_pem.as_str(),
                "the alternate certificate has other subject alternative names",
            ),
            (
                "not a certificate",
                "the order's certificate cannot be parsed",
            ),
        ] {
            let error = client
                .download_optional_alternate(url, certificate_pem)
                .await
                .expect_err(expected);
            assert!(
                matches!(error, CoreError::AlternateRejected { reason } if reason == expected),
                "{error:?}"
            );
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn cas_that_ignore_certificate_properties_send_plain_chains() -> TestResult {
        let chains = Chains::generate()?;
        let ca = MockCa::new(&chains).authorization(
            "apex",
            "example.com",
            "valid",
            &[ChallengeType::Http01],
            Validation::Never,
        );
        let harness = Harness::new(ca, &[ChallengeType::Http01], IssueOptions::default()).await?;

        let (result, _) = harness.issue(request(&["example.com"])?).await;
        let issued = result?;

        assert_eq!(issued.chain_pem, chains.default);
        assert!(issued.properties.is_none(), "{:?}", issued.properties);
        assert_eq!(issued.optional_alternates, Vec::<Url>::new());
        Ok(())
    }
}
