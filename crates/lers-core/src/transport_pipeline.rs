use std::sync::Mutex;
use std::time::Duration;

use http::header::{ACCEPT, CONTENT_TYPE, HeaderName, LOCATION, RETRY_AFTER};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use lers_crypto::AcmeSigner;
use lers_http::{HttpError, HttpTransport};
use lers_proto::{AcmeErrorCode, Directory, FlattenedJws, ProblemDetails, ReplayNonce, base64url};
#[cfg(feature = "mtc")]
use lers_proto::{CertificatePath, CertificatePropertyList};
use serde::Serialize;
use serde::de::DeserializeOwned;
use url::Url;

use crate::core_error::CoreError;
use crate::nonce_pool::NoncePool;
use crate::retry_after::RetryAfter;
use crate::retry_policy::RetryPolicy;

const REPLAY_NONCE: HeaderName = HeaderName::from_static("replay-nonce");
const JOSE_JSON: &str = "application/jose+json";
/// `Accept` header of certificate downloads: the media type of a certificate chain (RFC 8555
/// §7.4.2).
#[cfg(not(feature = "mtc"))]
pub(crate) const CERTIFICATE_ACCEPT: &str = "application/pem-certificate-chain";
/// `Accept` header of certificate downloads: a certificate chain with its certificate properties,
/// which draft-ietf-plants-merkle-tree-certs-09 §9.2 asks clients that support Merkle Tree
/// Certificates to request, or else a plain certificate chain (RFC 8555 §7.4.2).
#[cfg(feature = "mtc")]
pub(crate) const CERTIFICATE_ACCEPT: &str =
    "application/pem-certificate-chain-with-properties, application/pem-certificate-chain;q=0.5";
/// Media type of a certificate chain with its certificate properties
/// (draft-ietf-tls-trust-anchor-ids-08 §7.3).
#[cfg(feature = "mtc")]
const PEM_CERTIFICATE_CHAIN_WITH_PROPERTIES: &str =
    "application/pem-certificate-chain-with-properties";
/// Number of characters of an unexpected response body kept in the error message.
const MAX_DIAGNOSTIC_CHARS: usize = 2048;

/// Identity field of a JWS (RFC 8555 §6.2).
#[derive(Clone, Copy, Debug)]
pub enum JwsIdentity<'request> {
    /// Embedded public key: for newAccount and revocation with the certificate's private key.
    Jwk,
    /// Account URL: for all other requests.
    Kid(&'request Url),
}

/// A POST request that needs to be signed.
///
/// The payload is serialized only once, at construction; re-signing after `badNonce` only
/// swaps the nonce and signs again.
#[derive(Debug)]
pub struct SignedRequest<'request> {
    url: &'request Url,
    signer: &'request AcmeSigner,
    identity: JwsIdentity<'request>,
    payload_b64: String,
    accept: Option<&'static str>,
}

impl<'request> SignedRequest<'request> {
    /// Creates a request that carries a JSON payload.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Encode`] if the payload cannot be serialized.
    pub fn json<P: Serialize>(
        url: &'request Url,
        signer: &'request AcmeSigner,
        identity: JwsIdentity<'request>,
        payload: &P,
    ) -> Result<Self, CoreError> {
        let payload = serde_json::to_vec(payload).map_err(CoreError::Encode)?;
        Ok(Self {
            url,
            signer,
            identity,
            payload_b64: base64url::encode(payload),
            accept: None,
        })
    }

    /// Creates a POST-as-GET request (RFC 8555 §6.3), whose payload is the empty string.
    #[must_use]
    pub fn post_as_get(
        url: &'request Url,
        signer: &'request AcmeSigner,
        identity: JwsIdentity<'request>,
    ) -> Self {
        Self {
            url,
            signer,
            identity,
            payload_b64: String::new(),
            accept: None,
        }
    }

    /// Sets the `Accept` header.
    #[must_use]
    pub fn accept(mut self, media_type: &'static str) -> Self {
        self.accept = Some(media_type);
        self
    }

    /// Returns the request URL.
    #[must_use]
    pub fn url(&self) -> &Url {
        self.url
    }

    fn sign(&self, nonce: &ReplayNonce) -> Result<FlattenedJws<'_>, CoreError> {
        let jws = match self.identity {
            JwsIdentity::Jwk => self
                .signer
                .sign_with_jwk(nonce, self.url, &self.payload_b64),
            JwsIdentity::Kid(account_url) => {
                self.signer
                    .sign_with_kid(account_url, nonce, self.url, &self.payload_b64)
            }
        }?;
        Ok(jws)
    }
}

/// A successful ACME response.
#[derive(Clone, Debug)]
pub struct AcmeResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl AcmeResponse {
    /// Returns the HTTP status code.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// Returns the response headers.
    #[must_use]
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns the response body.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Parses the `Location` header, i.e. the URL of a newly created account or order.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::MissingHeader`] if the header is missing or not an absolute URL.
    pub fn location(&self) -> Result<Url, CoreError> {
        self.headers
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| Url::parse(value).ok())
            .ok_or(CoreError::MissingHeader { header: "Location" })
    }

    /// Parses the `Retry-After` header, returning `None` if it is missing or unparsable.
    #[must_use]
    pub fn retry_after(&self) -> Option<RetryAfter> {
        retry_after(&self.headers)
    }

    /// Deserializes the response body from JSON.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Decode`] if deserialization fails.
    pub fn json<T: DeserializeOwned>(&self, expected: &'static str) -> Result<T, CoreError> {
        serde_json::from_slice(&self.body).map_err(|source| CoreError::Decode { expected, source })
    }

    /// Returns the response body as a PEM certificate chain.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidCertificateChain`] if the body is not valid UTF-8.
    pub fn into_pem_chain(self) -> Result<String, CoreError> {
        String::from_utf8(self.body).map_err(|_| CoreError::InvalidCertificateChain)
    }

    /// Returns the response body as a PEM certificate chain, together with the certificate
    /// properties that came with it.
    ///
    /// A body of the `application/pem-certificate-chain-with-properties` type is parsed, and its
    /// certificates are returned as a plain chain; any other body is returned as it is, without
    /// properties.
    #[cfg(feature = "mtc")]
    pub(crate) fn into_certificate_chain(
        self,
    ) -> Result<(String, Option<CertificatePropertyList>), CoreError> {
        let with_properties = media_type(&self.headers).is_some_and(|media_type| {
            media_type.eq_ignore_ascii_case(PEM_CERTIFICATE_CHAIN_WITH_PROPERTIES)
        });
        let text = self.into_pem_chain()?;
        if !with_properties {
            return Ok((text, None));
        }
        let path = CertificatePath::from_pem(&text)?;
        Ok((path.chain_pem(), Some(path.properties().clone())))
    }
}

/// Event passed to the retry hook.
#[derive(Debug)]
#[non_exhaustive]
pub struct RetryEvent<'event> {
    /// Request URL.
    pub url: &'event Url,
    /// Number of the upcoming retry, starting at 1.
    pub retry: u32,
    /// Problem details that triggered the retry.
    pub problem: &'event ProblemDetails,
    /// Delay before the retry.
    pub delay: Duration,
}

/// Verdict returned by the retry hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryVerdict {
    /// Keep retrying according to the policy.
    Retry,
    /// Give up and return [`CoreError::RetryAborted`].
    Abort,
}

/// JWS transport pipeline.
///
/// Handles signing, nonce management, `Retry-After` parsing and `badNonce` re-signing with
/// backoff.
#[derive(Debug)]
pub struct TransportPipeline<T> {
    transport: T,
    directory: Directory,
    nonces: Mutex<NoncePool>,
    retry_policy: RetryPolicy,
}

impl<T: HttpTransport> TransportPipeline<T> {
    /// Fetches the CA directory and creates the pipeline.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the directory cannot be fetched or parsed.
    pub async fn connect(
        transport: T,
        directory_url: &Url,
        retry_policy: RetryPolicy,
    ) -> Result<Self, CoreError> {
        let response = transport
            .send(build_request(
                Method::GET,
                directory_url,
                Vec::new(),
                None,
                None,
            )?)
            .await?;
        let response = classify(response)?;
        let pipeline = Self {
            directory: response.json("CA directory")?,
            transport,
            nonces: Mutex::new(NoncePool::default()),
            retry_policy,
        };
        pipeline.remember_nonce(response.headers());
        Ok(pipeline)
    }

    /// Returns the CA directory.
    #[must_use]
    pub fn directory(&self) -> &Directory {
        &self.directory
    }

    /// Returns the retry policy.
    #[must_use]
    pub fn retry_policy(&self) -> RetryPolicy {
        self.retry_policy
    }

    /// Sends an unsigned GET, used for public resources such as ARI.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the transport fails or the CA returns an error.
    pub async fn get(&self, url: &Url) -> Result<AcmeResponse, CoreError> {
        let response = self
            .transport
            .send(build_request(Method::GET, url, Vec::new(), None, None)?)
            .await?;
        self.remember_nonce(response.headers());
        classify(response)
    }

    /// Sends a signed POST.
    ///
    /// On `badNonce`, backs off according to the retry policy and re-signs with a fresh nonce.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the transport fails, retries are exhausted or the CA returns any
    /// other error.
    pub async fn post(&self, request: &SignedRequest<'_>) -> Result<AcmeResponse, CoreError> {
        self.post_with_retry_hook(request, async |_: &RetryEvent<'_>| RetryVerdict::Retry)
            .await
    }

    /// Like [`post`](Self::post), but consults `hook` before each retry.
    ///
    /// The hook can be used for logging, metrics or aborting.
    ///
    /// # Errors
    ///
    /// Same as [`post`](Self::post); returns [`CoreError::RetryAborted`] if `hook` returns
    /// [`RetryVerdict::Abort`].
    pub async fn post_with_retry_hook<F>(
        &self,
        request: &SignedRequest<'_>,
        hook: F,
    ) -> Result<AcmeResponse, CoreError>
    where
        F: AsyncFn(&RetryEvent<'_>) -> RetryVerdict,
    {
        let mut retry = 0;
        loop {
            let nonce = self.take_nonce().await?;
            let body = serde_json::to_vec(&request.sign(&nonce)?).map_err(CoreError::Encode)?;
            let response = self
                .transport
                .send(build_request(
                    Method::POST,
                    request.url,
                    body,
                    Some(JOSE_JSON),
                    request.accept,
                )?)
                .await?;
            self.remember_nonce(response.headers());
            match classify(response) {
                Ok(response) => return Ok(response),
                Err(ref error)
                    if let CoreError::Acme { problem, .. } = error
                        && problem.kind == AcmeErrorCode::BadNonce
                        && retry < self.retry_policy.max_retries =>
                {
                    let delay = self.retry_policy.jittered_backoff(retry);
                    retry += 1;
                    let event = RetryEvent {
                        url: request.url,
                        retry,
                        problem,
                        delay,
                    };
                    if hook(&event).await == RetryVerdict::Abort {
                        return Err(CoreError::RetryAborted);
                    }
                    tokio::time::sleep(delay).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn take_nonce(&self) -> Result<ReplayNonce, CoreError> {
        if let Some(nonce) = self.with_pool(NoncePool::pop).flatten() {
            return Ok(nonce);
        }
        let response = self
            .transport
            .send(build_request(
                Method::HEAD,
                &self.directory.new_nonce,
                Vec::new(),
                None,
                None,
            )?)
            .await?;
        let response = classify(response)?;
        replay_nonce(response.headers()).ok_or(CoreError::MissingHeader {
            header: "Replay-Nonce",
        })
    }

    fn remember_nonce(&self, headers: &HeaderMap) {
        if let Some(nonce) = replay_nonce(headers) {
            self.with_pool(|pool| pool.push(nonce));
        }
    }

    /// Leaves the pool untouched if its lock is poisoned.
    ///
    /// Taking a nonce then falls back to requesting a fresh one from the CA, and newly received
    /// nonces are discarded.
    fn with_pool<R>(&self, operation: impl FnOnce(&mut NoncePool) -> R) -> Option<R> {
        let mut pool = self.nonces.lock().ok()?;
        Some(operation(&mut pool))
    }
}

fn build_request(
    method: Method,
    url: &Url,
    body: Vec<u8>,
    content_type: Option<&'static str>,
    accept: Option<&'static str>,
) -> Result<Request<Vec<u8>>, CoreError> {
    let mut builder = Request::builder().method(method).uri(url.as_str());
    if let Some(content_type) = content_type {
        builder = builder.header(CONTENT_TYPE, content_type);
    }
    if let Some(accept) = accept {
        builder = builder.header(ACCEPT, accept);
    }
    builder
        .body(body)
        .map_err(|error| CoreError::Http(HttpError::Transport(Box::new(error))))
}

/// Classifies an HTTP response as a success, RFC 7807 problem details or another error.
fn classify(response: Response<Vec<u8>>) -> Result<AcmeResponse, CoreError> {
    let (parts, body) = response.into_parts();
    if parts.status.is_success() {
        return Ok(AcmeResponse {
            status: parts.status,
            headers: parts.headers,
            body,
        });
    }
    let status = parts.status.as_u16();
    if is_problem_json(&parts.headers)
        && let Ok(problem) = serde_json::from_slice::<ProblemDetails>(&body)
    {
        return Err(CoreError::Acme {
            status,
            problem: Box::new(problem),
            retry_after: retry_after(&parts.headers),
        });
    }
    Err(CoreError::UnexpectedResponse {
        status,
        body: diagnostic_text(body),
    })
}

fn is_problem_json(headers: &HeaderMap) -> bool {
    media_type(headers).is_some_and(|media_type| {
        media_type.eq_ignore_ascii_case("application/problem+json")
            || media_type.eq_ignore_ascii_case("application/json")
    })
}

/// Returns the media type of the `Content-Type` header, without its parameters.
fn media_type(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(CONTENT_TYPE)?.to_str().ok()?;
    let media_type = value
        .split_once(';')
        .map_or(value, |(media_type, _)| media_type);
    Some(media_type.trim())
}

/// Lossily decodes an unexpected response body as UTF-8 and truncates it, for diagnostics only.
fn diagnostic_text(body: Vec<u8>) -> String {
    let text = String::from_utf8_lossy_owned(body);
    match text.char_indices().nth(MAX_DIAGNOSTIC_CHARS) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text,
    }
}

fn replay_nonce(headers: &HeaderMap) -> Option<ReplayNonce> {
    let value = headers.get(REPLAY_NONCE)?.to_str().ok()?;
    ReplayNonce::try_new(value).ok()
}

fn retry_after(headers: &HeaderMap) -> Option<RetryAfter> {
    headers.get(RETRY_AFTER)?.to_str().ok()?.parse().ok()
}
