//! Contract tests for lers-core: nonce pool, `Retry-After`, backoff, `badNonce` re-signing, the
//! typestate order flow, certificate hot reload and renewal decisions.
//!
//! All network traffic is replayed from a script by [`ScriptedTransport`].

use std::collections::VecDeque;
use std::future;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use http::header::{ACCEPT, CONTENT_TYPE, HeaderName, HeaderValue, LOCATION, RETRY_AFTER};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use lers_core::{
    AccountBound, AcmeClient, AriUsage, BoxError, CertWatch, CoreError, ExternalAccountKey,
    HttpError, HttpTransport, JwsIdentity, NewAccountOptions, NoncePool, PendingProgress,
    ProcessingProgress, RenewalDecision, RenewalPolicy, RenewalReason, RetryAfter, RetryEvent,
    RetryPolicy, RetryVerdict, SignedRequest, TermsOfService, Unregistered,
};
use lers_crypto::{AcmeSigner, Csr, CsrBuilder, KeyAlgorithm};
use lers_proto::{
    AccountStatus, AcmeErrorCode, AriCertId, ChallengeType, NewOrder, RenewalInfo, ReplayNonce,
    RevocationReason, SubjectId, base64url,
};
use lers_solver::AcmeResolvesServerCert;
use lers_storage::CertMetadata;
use rcgen::KeyPair;
use secrecy::{SecretSlice, SecretString};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::mpsc;
use url::Url;

type TestResult = Result<(), BoxError>;

const REPLAY_NONCE: HeaderName = HeaderName::from_static("replay-nonce");
/// `Accept` header of certificate downloads, which also ask for certificate properties with the
/// `mtc` feature (draft-ietf-tls-trust-anchor-ids-08 §7.4).
const CERTIFICATE_ACCEPT: &str = if cfg!(feature = "mtc") {
    "application/pem-certificate-chain-with-properties, application/pem-certificate-chain;q=0.5"
} else {
    "application/pem-certificate-chain"
};
const DIRECTORY_URL: &str = "https://ca.test/directory";
const NEW_NONCE: &str = "https://ca.test/acme/new-nonce";
const NEW_ACCOUNT: &str = "https://ca.test/acme/new-account";
const NEW_ORDER: &str = "https://ca.test/acme/new-order";
const REVOKE_CERT: &str = "https://ca.test/acme/revoke-cert";
const KEY_CHANGE: &str = "https://ca.test/acme/key-change";
const RENEWAL_INFO: &str = "https://ca.test/acme/renewal-info/";
const ACCOUNT_URL: &str = "https://ca.test/acme/acct/1";
const ORDER_URL: &str = "https://ca.test/acme/order/1";
const FINALIZE_URL: &str = "https://ca.test/acme/order/1/finalize";
const CERTIFICATE_URL: &str = "https://ca.test/acme/cert/1";
const AUTHZ_APEX: &str = "https://ca.test/acme/authz/apex";
const AUTHZ_WILDCARD: &str = "https://ca.test/acme/authz/wildcard";
const CHALLENGE_HTTP: &str = "https://ca.test/acme/chall/http";
const CHALLENGE_DNS: &str = "https://ca.test/acme/chall/dns";
const TOKEN_HTTP: &str = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
const TOKEN_DNS: &str = "WQ4JEH1VBkxRsbbcbrrVRlx16yclVRqd8qL7yO0hqzE";
const PEM_CHAIN: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
const BAD_NONCE: &str = "urn:ietf:params:acme:error:badNonce";

// ---------------------------------------------------------------------------
// Scripted transport
// ---------------------------------------------------------------------------

/// A recorded request.
#[derive(Clone, Debug)]
struct Recorded {
    method: Method,
    uri: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

/// One scripted step: the expected method and URL, plus the response to return.
#[derive(Debug)]
struct Step {
    method: Method,
    url: &'static str,
    response: Response<Vec<u8>>,
}

#[derive(Debug, Default)]
struct Script {
    steps: VecDeque<Step>,
    recorded: Vec<Recorded>,
}

/// Transport that replays scripted responses in order and records the requests.
///
/// Clones share the same script, so the test keeps one clone for assertions.
#[derive(Clone, Debug, Default)]
struct ScriptedTransport {
    script: Arc<Mutex<Script>>,
}

impl ScriptedTransport {
    #[expect(clippy::expect_used, reason = "poisoning means another thread failed")]
    fn script(&self) -> MutexGuard<'_, Script> {
        self.script.lock().expect("script lock is not poisoned")
    }

    fn expect(&self, method: Method, url: &'static str, response: Response<Vec<u8>>) -> &Self {
        self.script().steps.push_back(Step {
            method,
            url,
            response,
        });
        self
    }

    fn recorded(&self) -> Vec<Recorded> {
        self.script().recorded.clone()
    }

    fn posts(&self) -> Vec<Recorded> {
        self.recorded()
            .into_iter()
            .filter(|request| request.method == Method::POST)
            .collect()
    }

    fn remaining(&self) -> usize {
        self.script().steps.len()
    }

    fn answer(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, HttpError> {
        let (parts, body) = request.into_parts();
        let uri = parts.uri.to_string();
        let mut script = self.script();
        script.recorded.push(Recorded {
            method: parts.method.clone(),
            uri: uri.clone(),
            headers: parts.headers,
            body,
        });
        let Some(step) = script.steps.pop_front() else {
            return Err(HttpError::Transport(
                format!("script exhausted: {} {uri}", parts.method).into(),
            ));
        };
        if step.method != parts.method || step.url != uri {
            return Err(HttpError::Transport(
                format!(
                    "expected {} {}, got {} {uri}",
                    step.method, step.url, parts.method
                )
                .into(),
            ));
        }
        Ok(step.response)
    }
}

impl HttpTransport for ScriptedTransport {
    fn send(
        &self,
        request: Request<Vec<u8>>,
    ) -> impl Future<Output = Result<Response<Vec<u8>>, HttpError>> + Send {
        future::ready(self.answer(request))
    }
}

/// Response builder; header values are static strings, so there are no build errors to handle.
struct Reply(Response<Vec<u8>>);

impl Reply {
    fn new(status: StatusCode) -> Self {
        let mut response = Response::new(Vec::new());
        *response.status_mut() = status;
        Self(response)
    }

    fn header(mut self, name: HeaderName, value: &'static str) -> Self {
        self.0
            .headers_mut()
            .append(name, HeaderValue::from_static(value));
        self
    }

    fn nonce(self, nonce: &'static str) -> Self {
        self.header(REPLAY_NONCE, nonce)
    }

    fn body(self, content_type: &'static str, body: Vec<u8>) -> Response<Vec<u8>> {
        let mut response = self.header(CONTENT_TYPE, content_type).0;
        *response.body_mut() = body;
        response
    }

    fn json(self, body: &Value) -> Response<Vec<u8>> {
        self.body("application/json", body.to_string().into_bytes())
    }

    fn problem(self, kind: &str, detail: &str) -> Response<Vec<u8>> {
        let body = json!({ "type": kind, "detail": detail });
        self.body("application/problem+json", body.to_string().into_bytes())
    }

    fn empty(self) -> Response<Vec<u8>> {
        self.0
    }
}

/// A decoded JWS.
struct SentJws {
    header: Value,
    payload_b64: String,
    payload: Vec<u8>,
    signature: String,
}

impl SentJws {
    #[expect(clippy::expect_used, reason = "a parse failure should fail the test")]
    fn decode(request: &Recorded) -> Self {
        let jws: Value = serde_json::from_slice(&request.body).expect("body must be JWS JSON");
        let field = |name: &str| jws[name].as_str().expect("member is a string").to_owned();
        let header = base64url::decode(&field("protected")).expect("protected must be base64url");
        let payload_b64 = field("payload");
        Self {
            header: serde_json::from_slice(&header).expect("protected must be JSON"),
            payload: base64url::decode(&payload_b64).expect("payload must be base64url"),
            payload_b64,
            signature: field("signature"),
        }
    }

    #[expect(clippy::expect_used, reason = "a parse failure should fail the test")]
    fn payload_json(&self) -> Value {
        serde_json::from_slice(&self.payload).expect("payload must be JSON")
    }
}

fn fast_retry(max_retries: u32) -> RetryPolicy {
    RetryPolicy {
        max_retries,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(2),
    }
}

fn directory_json(external_account_required: bool) -> Value {
    json!({
        "newNonce": NEW_NONCE,
        "newAccount": NEW_ACCOUNT,
        "newOrder": NEW_ORDER,
        "revokeCert": REVOKE_CERT,
        "keyChange": KEY_CHANGE,
        "renewalInfo": RENEWAL_INFO,
        "meta": { "externalAccountRequired": external_account_required }
    })
}

fn account_json(status: &str) -> Value {
    json!({
        "status": status,
        "contact": ["mailto:ops@example.com"],
        "orders": "https://ca.test/acme/acct/1/orders"
    })
}

fn order_json(status: &str, certificate: Option<&str>) -> Value {
    let mut order = json!({
        "status": status,
        "expires": "2026-12-11T00:00:00Z",
        "identifiers": [
            { "type": "dns", "value": "example.com" },
            { "type": "dns", "value": "*.example.com" }
        ],
        "authorizations": [AUTHZ_APEX, AUTHZ_WILDCARD],
        "finalize": FINALIZE_URL
    });
    if let Some(certificate) = certificate {
        order["certificate"] = json!(certificate);
    }
    order
}

async fn connect(
    transport: &ScriptedTransport,
    retry_policy: RetryPolicy,
) -> Result<AcmeClient<Unregistered, ScriptedTransport>, CoreError> {
    let directory_url = Url::parse(DIRECTORY_URL)
        .map_err(|error| CoreError::Http(HttpError::Transport(error.into())))?;
    AcmeClient::connect(transport.clone(), &directory_url, retry_policy).await
}

/// Replays the directory and newAccount, returning a client bound to the account.
async fn bound_client(
    transport: &ScriptedTransport,
) -> Result<AcmeClient<AccountBound, ScriptedTransport>, BoxError> {
    transport
        .expect(
            Method::GET,
            DIRECTORY_URL,
            Reply::new(StatusCode::OK)
                .nonce("nonce-0")
                .json(&directory_json(false)),
        )
        .expect(
            Method::POST,
            NEW_ACCOUNT,
            Reply::new(StatusCode::CREATED)
                .nonce("nonce-1")
                .header(LOCATION, ACCOUNT_URL)
                .json(&account_json("valid")),
        );
    let client = connect(transport, RetryPolicy::default()).await?;
    let signer = AcmeSigner::generate(KeyAlgorithm::EcP256)?;
    Ok(client
        .register_account(signer, &NewAccountOptions::default())
        .await?)
}

fn nonce(value: &str) -> Result<ReplayNonce, BoxError> {
    Ok(ReplayNonce::try_new(value)?)
}

// ---------------------------------------------------------------------------
// NoncePool / Retry-After / RetryPolicy
// ---------------------------------------------------------------------------

#[test]
fn nonce_pool_overflow_drops_the_oldest_head_and_keeps_the_newest_tail() -> TestResult {
    let capacity = NonZeroUsize::new(3).ok_or("capacity must be non-zero")?;
    let mut pool = NoncePool::new(capacity);
    for value in ["n1", "n2", "n3", "n4", "n5"] {
        pool.push(nonce(value)?);
    }
    assert_eq!(pool.len(), 3);
    let kept: Vec<&str> = pool.iter().map(ReplayNonce::as_str).collect();
    assert_eq!(kept, ["n3", "n4", "n5"], "overflow drops the oldest head");
    assert_eq!(pool.pop().as_ref().map(ReplayNonce::as_str), Some("n5"));
    assert_eq!(pool.pop().as_ref().map(ReplayNonce::as_str), Some("n4"));
    assert_eq!(pool.pop().as_ref().map(ReplayNonce::as_str), Some("n3"));
    assert!(pool.pop().is_none(), "a drained pool returns None");
    assert!(pool.is_empty());
    Ok(())
}

#[test]
fn retry_after_accepts_seconds_and_http_dates() -> TestResult {
    assert_eq!(
        "120".parse::<RetryAfter>()?,
        RetryAfter::Delay(Duration::from_secs(120))
    );
    let at = OffsetDateTime::from_unix_timestamp(1_445_412_480)?;
    let parsed: RetryAfter = "Wed, 21 Oct 2015 07:28:00 GMT".parse()?;
    assert_eq!(parsed, RetryAfter::At(at));
    assert_eq!(
        parsed.delay_from(at - time::Duration::seconds(30)),
        Duration::from_secs(30)
    );
    assert_eq!(
        parsed.delay_from(at + time::Duration::hours(1)),
        Duration::ZERO
    );
    let error = "soon".parse::<RetryAfter>();
    assert!(
        matches!(error, Err(CoreError::InvalidHeader { header: "Retry-After", ref value }) if value == "soon"),
        "{error:?}"
    );
    Ok(())
}

#[test]
fn backoff_stays_between_half_and_full_capped_delay() {
    let policy = RetryPolicy::default();
    for (retry, cap) in [
        (0, Duration::from_millis(200)),
        (1, Duration::from_millis(400)),
        (3, Duration::from_millis(1600)),
        (10, Duration::from_secs(5)),
        (u32::MAX, Duration::from_secs(5)),
    ] {
        for entropy in [0, 1, 12_345_678_901, u64::MAX] {
            let delay = policy.backoff(retry, entropy);
            assert!(
                delay >= cap / 2 && delay <= cap,
                "retry={retry} entropy={entropy} delay={delay:?} cap={cap:?}"
            );
        }
    }
    assert_eq!(policy.backoff(0, 0), Duration::from_millis(100));
    let jittered = policy.jittered_backoff(2);
    assert!(jittered >= Duration::from_millis(400) && jittered <= Duration::from_millis(800));
}

// ---------------------------------------------------------------------------
// Transport pipeline
// ---------------------------------------------------------------------------

#[tokio::test]
async fn bad_nonce_is_resigned_with_the_fresh_nonce_and_reported_to_the_hook() -> TestResult {
    let transport = ScriptedTransport::default();
    transport
        .expect(
            Method::GET,
            DIRECTORY_URL,
            Reply::new(StatusCode::OK).json(&directory_json(false)),
        )
        .expect(
            Method::HEAD,
            NEW_NONCE,
            Reply::new(StatusCode::OK).nonce("nonce-a").empty(),
        )
        .expect(
            Method::POST,
            NEW_ACCOUNT,
            Reply::new(StatusCode::BAD_REQUEST)
                .nonce("nonce-b")
                .problem(BAD_NONCE, "JWS has an invalid anti-replay nonce"),
        )
        .expect(
            Method::POST,
            NEW_ACCOUNT,
            Reply::new(StatusCode::CREATED)
                .nonce("nonce-c")
                .header(LOCATION, ACCOUNT_URL)
                .json(&account_json("valid")),
        );
    let client = connect(&transport, fast_retry(2)).await?;
    let signer = AcmeSigner::generate(KeyAlgorithm::EcP256)?;
    let url = Url::parse(NEW_ACCOUNT)?;
    let request = SignedRequest::json(
        &url,
        &signer,
        JwsIdentity::Jwk,
        &json!({ "termsOfServiceAgreed": true }),
    )?;

    let events = Mutex::new(Vec::new());
    let response = client
        .pipeline()
        .post_with_retry_hook(&request, async |event: &RetryEvent<'_>| {
            events.lock().expect("event lock is not poisoned").push((
                event.retry,
                event.problem.kind.clone(),
                event.url.as_str().to_owned(),
                event.delay,
            ));
            RetryVerdict::Retry
        })
        .await?;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(response.location()?.as_str(), ACCOUNT_URL);

    let events = events.into_inner().expect("event lock is not poisoned");
    assert_eq!(events.len(), 1, "retries exactly once");
    let (retry, kind, event_url, delay) = &events[0];
    assert_eq!(*retry, 1);
    assert_eq!(*kind, AcmeErrorCode::BadNonce);
    assert_eq!(event_url, NEW_ACCOUNT);
    assert!(*delay <= Duration::from_millis(1), "{delay:?}");

    let posts = transport.posts();
    assert_eq!(posts.len(), 2);
    let first = SentJws::decode(&posts[0]);
    let second = SentJws::decode(&posts[1]);
    assert_eq!(
        first.header["nonce"], "nonce-a",
        "the first request uses the nonce from HEAD newNonce"
    );
    assert_eq!(
        second.header["nonce"], "nonce-b",
        "re-signing uses the fresh nonce from the badNonce response"
    );
    assert_eq!(
        first.payload_b64, second.payload_b64,
        "the payload is encoded once and reused"
    );
    assert_ne!(
        first.signature, second.signature,
        "a changed nonce requires a new signature"
    );
    assert_eq!(transport.remaining(), 0);
    Ok(())
}

#[tokio::test]
async fn retry_hook_can_abort_without_sending_more_requests() -> TestResult {
    let transport = ScriptedTransport::default();
    transport
        .expect(
            Method::GET,
            DIRECTORY_URL,
            Reply::new(StatusCode::OK)
                .nonce("nonce-a")
                .json(&directory_json(false)),
        )
        .expect(
            Method::POST,
            NEW_ACCOUNT,
            Reply::new(StatusCode::BAD_REQUEST)
                .nonce("nonce-b")
                .problem(BAD_NONCE, "stale"),
        );
    let client = connect(&transport, fast_retry(5)).await?;
    let signer = AcmeSigner::generate(KeyAlgorithm::EcP256)?;
    let url = Url::parse(NEW_ACCOUNT)?;
    let request = SignedRequest::post_as_get(&url, &signer, JwsIdentity::Jwk);
    let result = client
        .pipeline()
        .post_with_retry_hook(&request, async |_: &RetryEvent<'_>| RetryVerdict::Abort)
        .await;
    assert!(matches!(result, Err(CoreError::RetryAborted)), "{result:?}");
    assert_eq!(transport.recorded().len(), 2, "no requests after aborting");
    Ok(())
}

#[tokio::test]
async fn bad_nonce_retries_are_bounded_by_the_policy() -> TestResult {
    let transport = ScriptedTransport::default();
    transport
        .expect(
            Method::GET,
            DIRECTORY_URL,
            Reply::new(StatusCode::OK)
                .nonce("nonce-a")
                .json(&directory_json(false)),
        )
        .expect(
            Method::POST,
            NEW_ACCOUNT,
            Reply::new(StatusCode::BAD_REQUEST)
                .nonce("nonce-b")
                .problem(BAD_NONCE, "stale"),
        )
        .expect(
            Method::POST,
            NEW_ACCOUNT,
            Reply::new(StatusCode::BAD_REQUEST)
                .nonce("nonce-c")
                .problem(BAD_NONCE, "stale again"),
        );
    let client = connect(&transport, fast_retry(1)).await?;
    let signer = AcmeSigner::generate(KeyAlgorithm::EcP256)?;
    let result = client
        .register_account(signer, &NewAccountOptions::default())
        .await;
    let Err(CoreError::Acme {
        status, problem, ..
    }) = result
    else {
        panic!("the last badNonce should be returned once retries are exhausted: {result:?}");
    };
    assert_eq!(status, 400);
    assert_eq!(problem.kind, AcmeErrorCode::BadNonce);
    assert_eq!(transport.remaining(), 0);
    Ok(())
}

#[tokio::test]
async fn problem_documents_are_classified_with_retry_after() -> TestResult {
    let transport = ScriptedTransport::default();
    transport
        .expect(
            Method::GET,
            DIRECTORY_URL,
            Reply::new(StatusCode::OK)
                .nonce("nonce-a")
                .json(&directory_json(false)),
        )
        .expect(
            Method::POST,
            NEW_ACCOUNT,
            Reply::new(StatusCode::TOO_MANY_REQUESTS)
                .nonce("nonce-b")
                .header(RETRY_AFTER, "3600")
                .problem(
                    "urn:ietf:params:acme:error:rateLimited",
                    "too many new accounts",
                ),
        );
    let client = connect(&transport, fast_retry(3)).await?;
    let signer = AcmeSigner::generate(KeyAlgorithm::EcP256)?;
    let Err(error) = client
        .register_account(signer, &NewAccountOptions::default())
        .await
    else {
        panic!("rateLimited should return an error");
    };
    assert_eq!(
        error.problem().map(|problem| &problem.kind),
        Some(&AcmeErrorCode::RateLimited)
    );
    let CoreError::Acme {
        status,
        retry_after,
        ..
    } = error
    else {
        panic!("the error should be classified as ACME problem details: {error:?}");
    };
    assert_eq!(status, 429);
    assert_eq!(
        retry_after,
        Some(RetryAfter::Delay(Duration::from_secs(3600)))
    );
    assert_eq!(transport.posts().len(), 1, "rateLimited is not retried");
    Ok(())
}

#[tokio::test]
async fn unexpected_responses_keep_a_lossy_truncated_diagnostic() -> TestResult {
    let mut body = b"\xff\xfe".to_vec();
    body.extend(std::iter::repeat_n(b'x', 4096));
    let transport = ScriptedTransport::default();
    transport.expect(
        Method::GET,
        DIRECTORY_URL,
        Reply::new(StatusCode::SERVICE_UNAVAILABLE).body("text/html", body),
    );
    let Err(CoreError::UnexpectedResponse { status, body }) =
        connect(&transport, RetryPolicy::default()).await
    else {
        panic!("a non-JSON error response should keep the diagnostic text");
    };
    assert_eq!(status, 503);
    assert!(
        body.starts_with("\u{fffd}\u{fffd}x"),
        "invalid UTF-8 is replaced"
    );
    assert_eq!(
        body.chars().count(),
        2048 + 1,
        "truncated to 2048 characters plus an ellipsis"
    );
    assert!(body.ends_with('…'));
    Ok(())
}

// ---------------------------------------------------------------------------
// Accounts and typestate orders
// ---------------------------------------------------------------------------

#[tokio::test]
async fn external_account_binding_is_enforced_before_any_request() -> TestResult {
    let transport = ScriptedTransport::default();
    transport.expect(
        Method::GET,
        DIRECTORY_URL,
        Reply::new(StatusCode::OK)
            .nonce("nonce-a")
            .json(&directory_json(true)),
    );
    let client = connect(&transport, RetryPolicy::default()).await?;
    let result = client
        .register_account(
            AcmeSigner::generate(KeyAlgorithm::EcP256)?,
            &NewAccountOptions::default(),
        )
        .await;
    assert!(
        matches!(result, Err(CoreError::ExternalAccountRequired)),
        "{result:?}"
    );
    assert_eq!(
        transport.recorded().len(),
        1,
        "newAccount must not be sent without EAB"
    );
    Ok(())
}

#[tokio::test]
async fn external_account_binding_is_embedded_in_new_account() -> TestResult {
    let transport = ScriptedTransport::default();
    transport
        .expect(
            Method::GET,
            DIRECTORY_URL,
            Reply::new(StatusCode::OK)
                .nonce("nonce-a")
                .json(&directory_json(true)),
        )
        .expect(
            Method::POST,
            NEW_ACCOUNT,
            Reply::new(StatusCode::CREATED)
                .nonce("nonce-b")
                .header(LOCATION, ACCOUNT_URL)
                .json(&account_json("valid")),
        );
    let client = connect(&transport, RetryPolicy::default()).await?;
    let options = NewAccountOptions {
        terms_of_service: TermsOfService::Agreed,
        external_account: Some(ExternalAccountKey {
            key_id: "kid-1".to_owned(),
            hmac_key: SecretSlice::from(vec![7_u8; 32]),
        }),
        ..NewAccountOptions::default()
    };
    let client = client
        .register_account(AcmeSigner::generate(KeyAlgorithm::EcP256)?, &options)
        .await?;
    assert_eq!(client.account_url().as_str(), ACCOUNT_URL);

    let posts = transport.posts();
    let outer = SentJws::decode(&posts[0]);
    let payload = outer.payload_json();
    assert_eq!(payload["termsOfServiceAgreed"], true);
    let binding = &payload["externalAccountBinding"];
    let protected = base64url::decode(binding["protected"].as_str().ok_or("protected")?)?;
    let protected: Value = serde_json::from_slice(&protected)?;
    assert_eq!(protected["alg"], "HS256");
    assert_eq!(protected["kid"], "kid-1");
    assert_eq!(protected["url"], NEW_ACCOUNT);
    let inner = base64url::decode(binding["payload"].as_str().ok_or("payload")?)?;
    let inner: Value = serde_json::from_slice(&inner)?;
    assert_eq!(inner, outer.header["jwk"], "EAB payload is the account JWK");
    Ok(())
}

/// Scripts a full issuance for replay: directory → newAccount → newOrder → two authorizations
/// → challenge → Ready → finalize → Valid → certificate chain download.
///
/// Every response carries the next nonce.
fn script_full_issuance(transport: &ScriptedTransport) {
    let apex = json!({
        "identifier": { "type": "dns", "value": "example.com" },
        "status": "pending",
        "challenges": [
            { "type": "http-01", "url": CHALLENGE_HTTP, "status": "pending", "token": TOKEN_HTTP },
            { "type": "dns-01", "url": CHALLENGE_DNS, "status": "pending", "token": TOKEN_DNS }
        ]
    });
    let wildcard = json!({
        "identifier": { "type": "dns", "value": "example.com" },
        "status": "pending",
        "wildcard": true,
        "challenges": [
            { "type": "dns-01", "url": CHALLENGE_DNS, "status": "pending", "token": TOKEN_DNS }
        ]
    });
    let processing_challenge = json!({
        "type": "http-01", "url": CHALLENGE_HTTP, "status": "processing", "token": TOKEN_HTTP
    });
    transport
        .expect(
            Method::GET,
            DIRECTORY_URL,
            Reply::new(StatusCode::OK)
                .nonce("nonce-0")
                .json(&directory_json(false)),
        )
        .expect(
            Method::POST,
            NEW_ACCOUNT,
            Reply::new(StatusCode::CREATED)
                .nonce("nonce-1")
                .header(LOCATION, ACCOUNT_URL)
                .json(&account_json("valid")),
        )
        .expect(
            Method::POST,
            NEW_ORDER,
            Reply::new(StatusCode::CREATED)
                .nonce("nonce-2")
                .header(LOCATION, ORDER_URL)
                .json(&order_json("pending", None)),
        )
        .expect(
            Method::POST,
            AUTHZ_APEX,
            Reply::new(StatusCode::OK).nonce("nonce-3").json(&apex),
        )
        .expect(
            Method::POST,
            AUTHZ_WILDCARD,
            Reply::new(StatusCode::OK).nonce("nonce-4").json(&wildcard),
        )
        .expect(
            Method::POST,
            CHALLENGE_HTTP,
            Reply::new(StatusCode::OK)
                .nonce("nonce-5")
                .json(&processing_challenge),
        )
        .expect(
            Method::POST,
            ORDER_URL,
            Reply::new(StatusCode::OK)
                .nonce("nonce-6")
                .json(&order_json("ready", None)),
        )
        .expect(
            Method::POST,
            FINALIZE_URL,
            Reply::new(StatusCode::OK)
                .nonce("nonce-7")
                .json(&order_json("processing", None)),
        )
        .expect(
            Method::POST,
            ORDER_URL,
            Reply::new(StatusCode::OK)
                .nonce("nonce-8")
                .json(&order_json("valid", Some(CERTIFICATE_URL))),
        )
        .expect(
            Method::POST,
            CERTIFICATE_URL,
            Reply::new(StatusCode::OK)
                .nonce("nonce-9")
                .body("application/pem-certificate-chain", PEM_CHAIN.into()),
        );
}

/// Runs the whole typestate flow and returns the certificate chain.
///
/// It runs inside `tokio::spawn`, which proves that the client and order futures are
/// `Send + 'static`.
async fn run_full_issuance(transport: ScriptedTransport, csr: Csr) -> Result<String, BoxError> {
    let directory_url = Url::parse(DIRECTORY_URL)?;
    let client = AcmeClient::connect(transport, &directory_url, RetryPolicy::default()).await?;
    let options = NewAccountOptions {
        contact: vec![Url::parse("mailto:ops@example.com")?],
        terms_of_service: TermsOfService::Agreed,
        external_account: None,
    };
    let client = client
        .register_account(AcmeSigner::generate(KeyAlgorithm::EcP256)?, &options)
        .await?;
    assert_eq!(client.account_url().as_str(), ACCOUNT_URL);
    let thumbprint = client.signer().thumbprint().as_str().to_owned();

    let request = NewOrder {
        identifiers: vec![
            SubjectId::try_new("example.com")?,
            SubjectId::try_new("*.example.com")?,
        ],
        ..NewOrder::default()
    };
    let order = client.new_order(&request).await?;
    assert_eq!(order.url().as_str(), ORDER_URL);
    let authorizations = order.authorizations().await?;
    assert_eq!(authorizations.len(), 2);

    let (challenge_url, context) =
        order.challenge_context(&authorizations[0], &ChallengeType::Http01)?;
    assert_eq!(challenge_url.as_str(), CHALLENGE_HTTP);
    assert_eq!(context.subject().to_string(), "example.com");
    assert_eq!(
        context.key_authorization().as_str(),
        format!("{TOKEN_HTTP}.{thumbprint}")
    );
    let (_, wildcard) = order.challenge_context(&authorizations[1], &ChallengeType::Dns01)?;
    assert_eq!(
        wildcard.subject().to_string(),
        "*.example.com",
        "the wildcard authorization is restored to its `*.` form"
    );
    let missing = order.challenge_context(&authorizations[1], &ChallengeType::Http01);
    assert!(
        matches!(&missing, Err(CoreError::ChallengeUnavailable { kind }) if kind == "http-01"),
        "{missing:?}"
    );

    order.respond_to_challenge(&challenge_url).await?;
    let PendingProgress::Ready(order) = order.refresh().await? else {
        panic!("the order should move to Ready once all authorizations are valid");
    };
    let ProcessingProgress::Processing(order) = order.finalize(&csr).await? else {
        panic!("the order should move to Processing after the CSR is submitted");
    };
    let ProcessingProgress::Valid(order) = order.refresh().await? else {
        panic!("the order should move to Valid once issuance completes");
    };
    assert_eq!(
        order.certificate_url().map(Url::as_str),
        Some(CERTIFICATE_URL)
    );
    Ok(order.download_certificate().await?)
}

#[tokio::test]
async fn typestate_order_flow_reaches_valid_and_downloads_the_chain() -> TestResult {
    let transport = ScriptedTransport::default();
    script_full_issuance(&transport);
    let csr = CsrBuilder::new(SubjectId::try_new("example.com")?)
        .subject(SubjectId::try_new("*.example.com")?)
        .build()?;
    let csr_b64 = csr.to_base64url();
    let chain = tokio::spawn(run_full_issuance(transport.clone(), csr)).await??;
    assert_eq!(chain, PEM_CHAIN);
    assert_eq!(transport.remaining(), 0);

    let posts = transport.posts();
    assert_eq!(posts.len(), 9);
    let decoded: Vec<SentJws> = posts.iter().map(SentJws::decode).collect();
    for (index, (post, jws)) in posts.iter().zip(&decoded).enumerate() {
        assert_eq!(
            jws.header["nonce"],
            format!("nonce-{index}"),
            "each request uses the nonce from the previous response"
        );
        assert_eq!(
            jws.header["url"],
            post.uri.as_str(),
            "the JWS url matches the request URL"
        );
        assert_eq!(post.headers[CONTENT_TYPE], "application/jose+json");
    }
    assert!(
        decoded[0].header.get("jwk").is_some(),
        "newAccount embeds the JWK"
    );
    assert!(decoded[0].header.get("kid").is_none());
    for jws in &decoded[1..] {
        assert_eq!(jws.header["kid"], ACCOUNT_URL, "kid is used after binding");
        assert!(jws.header.get("jwk").is_none());
    }
    assert_eq!(
        decoded[0].payload_json(),
        json!({ "contact": ["mailto:ops@example.com"], "termsOfServiceAgreed": true })
    );
    assert_eq!(
        decoded[1].payload_json()["identifiers"],
        json!([
            { "type": "dns", "value": "example.com" },
            { "type": "dns", "value": "*.example.com" }
        ])
    );
    assert_eq!(
        decoded[2].payload, b"",
        "fetching an authorization uses POST-as-GET"
    );
    assert_eq!(
        decoded[4].payload, b"{}",
        "responding to a challenge sends an empty object"
    );
    assert_eq!(decoded[6].payload_json(), json!({ "csr": csr_b64 }));
    assert_eq!(decoded[8].payload, b"");
    assert_eq!(posts[8].headers[ACCEPT], CERTIFICATE_ACCEPT);
    Ok(())
}

#[tokio::test]
async fn invalid_orders_are_rejected_at_creation() -> TestResult {
    let transport = ScriptedTransport::default();
    let client = bound_client(&transport).await?;
    let mut order = order_json("invalid", None);
    order["error"] = json!({
        "type": "urn:ietf:params:acme:error:rejectedIdentifier",
        "detail": "policy forbids issuing for name"
    });
    transport.expect(
        Method::POST,
        NEW_ORDER,
        Reply::new(StatusCode::CREATED)
            .nonce("nonce-2")
            .header(LOCATION, ORDER_URL)
            .json(&order),
    );
    let request = NewOrder {
        identifiers: vec![SubjectId::try_new("example.com")?],
        ..NewOrder::default()
    };
    let Err(CoreError::OrderInvalid { problem }) = client.new_order(&request).await else {
        panic!("an invalid order should return OrderInvalid");
    };
    assert_eq!(
        problem.map(|problem| problem.kind),
        Some(AcmeErrorCode::RejectedIdentifier)
    );
    Ok(())
}

#[tokio::test]
async fn renewal_info_is_fetched_unsigned_and_without_an_account() -> TestResult {
    let transport = ScriptedTransport::default();
    transport.expect(
        Method::GET,
        DIRECTORY_URL,
        Reply::new(StatusCode::OK).json(&directory_json(false)),
    );
    let client = connect(&transport, RetryPolicy::default()).await?;
    transport.expect(
        Method::GET,
        "https://ca.test/acme/renewal-info/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE",
        Reply::new(StatusCode::OK)
            .header(RETRY_AFTER, "21600")
            .json(&json!({
                "suggestedWindow": {
                    "start": "2025-01-02T04:00:00Z",
                    "end": "2025-01-03T04:00:00Z"
                },
                "explanationURL": "https://ca.test/docs/ari"
            })),
    );
    let cert_id: AriCertId = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE".parse()?;
    let response = client.fetch_renewal_info(&cert_id).await?;
    assert_eq!(
        response.retry_after,
        Some(RetryAfter::Delay(Duration::from_secs(21_600)))
    );
    let window = response.renewal_info.suggested_window;
    assert_eq!(
        window.start,
        OffsetDateTime::parse("2025-01-02T04:00:00Z", &Rfc3339)?
    );
    assert_eq!(
        window.end,
        OffsetDateTime::parse("2025-01-03T04:00:00Z", &Rfc3339)?
    );
    let recorded = transport.recorded();
    assert_eq!(recorded.len(), 2, "the directory, then ARI");
    assert!(
        recorded
            .iter()
            .all(|request| request.method == Method::GET && request.body.is_empty()),
        "ARI uses an unsigned GET and needs no nonce"
    );
    Ok(())
}

#[tokio::test]
async fn renewal_info_requires_the_directory_endpoint() -> TestResult {
    let transport = ScriptedTransport::default();
    let mut directory = directory_json(false);
    if let Some(map) = directory.as_object_mut() {
        map.remove("renewalInfo");
    }
    transport
        .expect(
            Method::GET,
            DIRECTORY_URL,
            Reply::new(StatusCode::OK).nonce("nonce-0").json(&directory),
        )
        .expect(
            Method::POST,
            NEW_ACCOUNT,
            Reply::new(StatusCode::OK)
                .nonce("nonce-1")
                .header(LOCATION, ACCOUNT_URL)
                .json(&account_json("valid")),
        );
    let client = connect(&transport, RetryPolicy::default())
        .await?
        .register_account(
            AcmeSigner::generate(KeyAlgorithm::EcP256)?,
            &NewAccountOptions::default(),
        )
        .await?;
    let cert_id: AriCertId = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE".parse()?;
    let result = client.fetch_renewal_info(&cert_id).await;
    assert!(
        matches!(
            result,
            Err(CoreError::UnsupportedEndpoint {
                endpoint: "renewalInfo"
            })
        ),
        "{result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn revoke_and_deactivate_send_the_expected_payloads() -> TestResult {
    let transport = ScriptedTransport::default();
    let client = bound_client(&transport).await?;
    transport
        .expect(
            Method::POST,
            REVOKE_CERT,
            Reply::new(StatusCode::OK).nonce("nonce-2").empty(),
        )
        .expect(
            Method::POST,
            ACCOUNT_URL,
            Reply::new(StatusCode::OK)
                .nonce("nonce-3")
                .json(&account_json("deactivated")),
        );
    let der = [0x30_u8, 0x03, 0x02, 0x01, 0x01];
    client
        .revoke(&der, Some(RevocationReason::Superseded))
        .await?;
    let account = client.deactivate_account().await?;
    assert_eq!(account.status, AccountStatus::Deactivated);

    let posts = transport.posts();
    let revoke = SentJws::decode(&posts[1]).payload_json();
    assert_eq!(
        revoke,
        json!({ "certificate": base64url::encode(der), "reason": 4 })
    );
    let deactivate = SentJws::decode(&posts[2]).payload_json();
    assert_eq!(deactivate, json!({ "status": "deactivated" }));
    Ok(())
}

#[tokio::test]
async fn key_rollover_nests_a_jws_of_the_new_key_in_one_of_the_old_key() -> TestResult {
    let transport = ScriptedTransport::default();
    let client = bound_client(&transport).await?;
    let old_key = serde_json::to_value(client.signer().jwk())?;
    transport
        .expect(
            Method::POST,
            KEY_CHANGE,
            Reply::new(StatusCode::OK)
                .nonce("nonce-2")
                .json(&account_json("valid")),
        )
        .expect(
            Method::POST,
            ACCOUNT_URL,
            Reply::new(StatusCode::OK)
                .nonce("nonce-3")
                .json(&account_json("valid")),
        );
    let new_signer = AcmeSigner::generate(KeyAlgorithm::EcP384)?;
    let new_key = serde_json::to_value(new_signer.jwk())?;
    let mut client = client.rollover_key(new_signer).await?;
    assert_eq!(serde_json::to_value(client.signer().jwk())?, new_key);
    assert_eq!(client.account_url().as_str(), ACCOUNT_URL);
    client.update_contact(&[]).await?;

    let posts = transport.posts();
    let outer = SentJws::decode(&posts[1]);
    assert_eq!(
        outer.header["alg"], "ES256",
        "the old key signs the outer JWS"
    );
    assert_eq!(outer.header["kid"], ACCOUNT_URL);
    assert_eq!(outer.header["url"], KEY_CHANGE);
    let inner = outer.payload_json();
    let inner_header = base64url::decode(inner["protected"].as_str().ok_or("protected")?)?;
    let inner_header: Value = serde_json::from_slice(&inner_header)?;
    assert_eq!(
        inner_header,
        json!({ "alg": "ES384", "jwk": new_key, "url": KEY_CHANGE }),
        "the new key signs the inner JWS, which has the outer URL and no nonce"
    );
    let inner_payload = base64url::decode(inner["payload"].as_str().ok_or("payload")?)?;
    let inner_payload: Value = serde_json::from_slice(&inner_payload)?;
    assert_eq!(
        inner_payload,
        json!({ "account": ACCOUNT_URL, "oldKey": old_key })
    );
    let after = SentJws::decode(&posts[2]);
    assert_eq!(
        after.header["alg"], "ES384",
        "later requests use the new key"
    );
    assert_eq!(after.header["kid"], ACCOUNT_URL);
    Ok(())
}

#[tokio::test]
async fn contact_updates_replace_the_list_and_the_account_object() -> TestResult {
    let transport = ScriptedTransport::default();
    let mut client = bound_client(&transport).await?;
    transport
        .expect(
            Method::POST,
            ACCOUNT_URL,
            Reply::new(StatusCode::OK).nonce("nonce-2").json(&json!({
                "status": "valid",
                "contact": ["mailto:pki@example.com", "mailto:ops@example.org"]
            })),
        )
        .expect(
            Method::POST,
            ACCOUNT_URL,
            Reply::new(StatusCode::OK)
                .nonce("nonce-3")
                .json(&json!({ "status": "valid" })),
        );
    let contact = [
        Url::parse("mailto:pki@example.com")?,
        Url::parse("mailto:ops@example.org")?,
    ];
    let account = client.update_contact(&contact).await?;
    assert_eq!(account.contact, contact);
    assert_eq!(client.account().contact, contact);
    client.update_contact(&[]).await?;
    assert_eq!(client.account().contact, Vec::<Url>::new());

    let posts = transport.posts();
    assert_eq!(
        SentJws::decode(&posts[1]).payload_json(),
        json!({ "contact": ["mailto:pki@example.com", "mailto:ops@example.org"] })
    );
    assert_eq!(
        SentJws::decode(&posts[2]).payload_json(),
        json!({ "contact": [] }),
        "an empty list removes every contact"
    );
    Ok(())
}

#[test]
fn connect_future_is_send_and_does_not_borrow_the_directory_url() -> TestResult {
    fn assert_send_static<F: Future + Send + 'static>(_: &F) {}

    let future = {
        let directory_url = Url::parse(DIRECTORY_URL)?;
        AcmeClient::connect(
            ScriptedTransport::default(),
            &directory_url,
            RetryPolicy::default(),
        )
    };
    // `directory_url` is already out of scope: precise capturing with `use<T>` guarantees that
    // the future holds only the transport.
    assert_send_static(&future);
    Ok(())
}

// ---------------------------------------------------------------------------
// Certificate hot reload
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cert_watch_hot_swaps_certificates_for_subscribers() -> TestResult {
    let watch = CertWatch::new();
    let subscriber = watch.subscribe();
    assert!(subscriber.current().is_none());
    assert_eq!(watch.subscriber_count(), 1);

    // The subscriber can serve directly as the fallback resolver of the tls-alpn-01 multiplexer.
    let resolver = Arc::new(AcmeResolvesServerCert::new(Arc::new(watch.subscribe())));
    lers_solver::alpn_server_config(resolver, &[b"h2", b"http/1.1"])?;

    let first = Arc::new(lers_crypto::build_tls_alpn_01_cert(
        &SubjectId::try_new("first.example.com")?,
        [1; 32],
    )?);
    watch.publish(Arc::clone(&first));
    assert!(
        subscriber
            .current()
            .is_some_and(|current| Arc::ptr_eq(&current, &first))
    );

    let (updates, mut received) = mpsc::unbounded_channel();
    let listener = tokio::spawn(subscriber.clone().on_update(async move |certified_key| {
        let _ = updates.send(certified_key);
    }));

    let second = Arc::new(lers_crypto::build_tls_alpn_01_cert(
        &SubjectId::try_new("second.example.com")?,
        [2; 32],
    )?);
    watch.publish(Arc::clone(&second));
    let update = received.recv().await.ok_or("an update should arrive")?;
    assert!(Arc::ptr_eq(&update, &second));
    assert!(
        subscriber
            .current()
            .is_some_and(|current| Arc::ptr_eq(&current, &second))
    );

    drop(watch);
    listener.await?;
    Ok(())
}

#[test]
fn publish_pem_rejects_a_mismatched_private_key() -> TestResult {
    let key = KeyPair::generate()?;
    let other = KeyPair::generate()?;
    let params = rcgen::CertificateParams::new(vec!["example.com".to_owned()])?;
    let chain = params.self_signed(&key)?.pem();

    let watch = CertWatch::new();
    let subscriber = watch.subscribe();
    let mismatched = watch.publish_pem(&chain, &SecretString::from(other.serialize_pem()));
    assert!(
        matches!(mismatched, Err(CoreError::Crypto(_))),
        "{mismatched:?}"
    );
    assert!(subscriber.current().is_none(), "failure publishes nothing");

    watch.publish_pem(&chain, &SecretString::from(key.serialize_pem()))?;
    assert!(subscriber.current().is_some());
    Ok(())
}

// ---------------------------------------------------------------------------
// Renewal decisions
// ---------------------------------------------------------------------------

const DAY: time::Duration = time::Duration::DAY;

fn issued_at() -> Result<OffsetDateTime, BoxError> {
    Ok(OffsetDateTime::parse("2026-01-01T00:00:00Z", &Rfc3339)?)
}

fn metadata(
    not_before: OffsetDateTime,
    lifetime: time::Duration,
) -> Result<CertMetadata, BoxError> {
    Ok(serde_json::from_value(json!({
        "subjects": [{ "type": "dns", "value": "example.com" }],
        "not_before": not_before.format(&Rfc3339)?,
        "not_after": (not_before + lifetime).format(&Rfc3339)?,
        "serial_hex": "01",
        "ari_cert_id": null,
        "issuer": "CN=Test CA"
    }))?)
}

fn window(start: OffsetDateTime, end: OffsetDateTime) -> Result<RenewalInfo, BoxError> {
    Ok(serde_json::from_value(json!({
        "suggestedWindow": { "start": start.format(&Rfc3339)?, "end": end.format(&Rfc3339)? }
    }))?)
}

#[test]
fn renewal_threshold_defaults_to_a_third_of_the_lifetime() -> TestResult {
    let start = issued_at()?;
    let cert = metadata(start, 90 * DAY)?;
    let policy = RenewalPolicy::default();
    let renew_at = start + 90 * DAY - (90 * DAY) * 33 / 100;
    assert_eq!(
        policy.decide(&cert, None, start + 30 * DAY, 0),
        RenewalDecision::RenewAt {
            at: renew_at,
            reason: RenewalReason::Threshold
        }
    );
    assert_eq!(
        policy.decide(&cert, None, start + 61 * DAY, 0),
        RenewalDecision::RenewNow {
            reason: RenewalReason::Threshold
        }
    );
    assert_eq!(
        policy.decide(&cert, None, start + 90 * DAY, 0),
        RenewalDecision::RenewNow {
            reason: RenewalReason::Expired
        }
    );

    let explicit = RenewalPolicy {
        renew_before: Some(10 * DAY),
        ..RenewalPolicy::default()
    };
    assert_eq!(
        explicit.decide(&cert, None, start + 70 * DAY, 0),
        RenewalDecision::RenewAt {
            at: start + 80 * DAY,
            reason: RenewalReason::Threshold
        }
    );
    Ok(())
}

#[test]
fn lead_times_not_shorter_than_the_lifetime_are_ignored() -> TestResult {
    let start = issued_at()?;
    let cert = metadata(start, 6 * DAY)?;
    let by_percentage = RenewalDecision::RenewAt {
        at: start + 6 * DAY - (6 * DAY) * 33 / 100,
        reason: RenewalReason::Threshold,
    };
    for renew_before in [6 * DAY, 30 * DAY] {
        let policy = RenewalPolicy {
            renew_before: Some(renew_before),
            ..RenewalPolicy::default()
        };
        assert!(policy.ignores_renew_before(&cert), "{renew_before}");
        assert_eq!(policy.decide(&cert, None, start, 0), by_percentage);
    }

    let shorter = RenewalPolicy {
        renew_before: Some(5 * DAY),
        ..RenewalPolicy::default()
    };
    assert!(!shorter.ignores_renew_before(&cert));
    assert_eq!(
        shorter.decide(&cert, None, start, 0),
        RenewalDecision::RenewAt {
            at: start + DAY,
            reason: RenewalReason::Threshold
        }
    );
    assert!(!RenewalPolicy::default().ignores_renew_before(&cert));
    Ok(())
}

#[test]
fn renewal_prefers_a_point_inside_the_ari_window() -> TestResult {
    let start = issued_at()?;
    let cert = metadata(start, 90 * DAY)?;
    let policy = RenewalPolicy::default();
    let now = start + 30 * DAY;
    let ari = window(start + 50 * DAY, start + 52 * DAY)?;
    let span: time::Duration = 2 * DAY;
    let half = u64::try_from(span.whole_nanoseconds() / 2)?;

    assert_eq!(
        policy.decide(&cert, Some(&ari), now, 0),
        RenewalDecision::RenewAt {
            at: start + 50 * DAY,
            reason: RenewalReason::AriWindow
        }
    );
    assert_eq!(
        policy.decide(&cert, Some(&ari), now, half),
        RenewalDecision::RenewAt {
            at: start + 51 * DAY,
            reason: RenewalReason::AriWindow
        }
    );
    let RenewalDecision::RenewAt { at, .. } = policy.decide(&cert, Some(&ari), now, u64::MAX)
    else {
        panic!("a window in the future should schedule a renewal");
    };
    assert!(at >= start + 50 * DAY && at < start + 52 * DAY);

    let opened = window(start + 10 * DAY, start + 12 * DAY)?;
    assert_eq!(
        policy.decide(&cert, Some(&opened), now, 7),
        RenewalDecision::RenewNow {
            reason: RenewalReason::AriWindow
        }
    );

    let ignore = RenewalPolicy {
        ari: AriUsage::Ignore,
        ..RenewalPolicy::default()
    };
    assert!(matches!(
        ignore.decide(&cert, Some(&opened), now, 7),
        RenewalDecision::RenewAt {
            reason: RenewalReason::Threshold,
            ..
        }
    ));

    // RFC 9773 §4.2: a window whose end equals or precedes its start is invalid.
    for (start, end) in [
        (start + 52 * DAY, start + 50 * DAY),
        (start + 50 * DAY, start + 50 * DAY),
    ] {
        let invalid = window(start, end)?;
        assert!(
            matches!(
                policy.decide(&cert, Some(&invalid), now, 7),
                RenewalDecision::RenewAt {
                    reason: RenewalReason::Threshold,
                    ..
                }
            ),
            "a window that does not end after it starts is ignored"
        );
    }
    Ok(())
}
