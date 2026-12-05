use std::fmt::{self, Debug, Formatter};
use std::marker::PhantomData;

use lers_crypto::Csr;
use lers_http::{HttpTransport, ReqwestTransport};
#[cfg(feature = "mtc")]
use lers_proto::CertificatePropertyList;
use lers_proto::{
    Authorization, AuthorizationStatus, Challenge, ChallengeType, FinalizeOrder, Order,
    OrderStatus, ProtoError, SubjectId,
};
use lers_solver::ChallengeContext;
use serde::Serialize;
use url::Url;

use crate::acme_client::AcmeClient;
use crate::client_state::AccountBound;
use crate::core_error::CoreError;
use crate::link_header;
use crate::order_state::{OrderState, Pending, Processing, Ready, Valid};
use crate::retry_after::RetryAfter;
use crate::transport_pipeline::CERTIFICATE_ACCEPT;

/// Link relation of an alternate certificate chain (RFC 8555 §7.4.2).
const ALTERNATE: &str = "alternate";
/// Link relation of an optional alternate certificate chain (draft-ietf-plants-merkle-tree-certs-09
/// §9.1).
#[cfg(feature = "mtc")]
const OPTIONAL_ALTERNATE: &str = "acme-optional-alternate";

/// Typestate order: `Pending` → `Ready` → `Processing` → `Valid`.
///
/// Each state exposes only the operations that are valid in it, and transitions consume the old
/// value. For example, a CSR cannot be submitted for an order that is not ready yet:
///
/// ```compile_fail,E0599
/// # async fn demo(order: lers_core::OrderFlow<lers_core::Pending>, csr: lers_crypto::Csr) {
/// let _ = order.finalize(&csr).await;
/// # }
/// ```
pub struct OrderFlow<S: OrderState, T: HttpTransport = ReqwestTransport> {
    client: AcmeClient<AccountBound, T>,
    url: Url,
    order: Order,
    retry_after: Option<RetryAfter>,
    state: PhantomData<fn() -> S>,
}

/// Result of refreshing a `Pending` order.
#[derive(Debug)]
pub enum PendingProgress<T: HttpTransport = ReqwestTransport> {
    /// Some authorizations are not complete yet.
    Pending(OrderFlow<Pending, T>),
    /// All authorizations are valid and the CSR can be submitted.
    Ready(OrderFlow<Ready, T>),
}

/// Result of submitting the CSR or refreshing a `Processing` order.
#[derive(Debug)]
pub enum ProcessingProgress<T: HttpTransport = ReqwestTransport> {
    /// The CA is still issuing the certificate.
    Processing(OrderFlow<Processing, T>),
    /// The certificate has been issued.
    Valid(OrderFlow<Valid, T>),
}

/// A downloaded certificate chain and the alternate chains the CA links to.
#[derive(Debug)]
pub(crate) struct CertificateChain {
    /// PEM certificate chain, leaf first.
    pub(crate) pem: String,
    /// Certificate properties that the CA sent with the chain.
    #[cfg(feature = "mtc")]
    pub(crate) properties: Option<CertificatePropertyList>,
    /// URLs of alternate chains for the same certificate (RFC 8555 §7.4.2).
    pub(crate) alternates: Vec<Url>,
    /// URLs of optional alternate chains (draft-ietf-plants-merkle-tree-certs-09 §9.1).
    #[cfg(feature = "mtc")]
    pub(crate) optional_alternates: Vec<Url>,
}

impl<S: OrderState, T: HttpTransport> OrderFlow<S, T> {
    pub(crate) fn new(client: AcmeClient<AccountBound, T>, url: Url, order: Order) -> Self {
        Self {
            client,
            url,
            order,
            retry_after: None,
            state: PhantomData,
        }
    }

    /// Returns the order URL.
    #[must_use]
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Returns the most recently fetched order object.
    #[must_use]
    pub fn order(&self) -> &Order {
        &self.order
    }

    /// Returns the `Retry-After` value the CA sent with the most recent order object, if any.
    ///
    /// RFC 8555 §7.4 asks clients to wait at least this long before polling the order again.
    #[must_use]
    pub fn retry_after(&self) -> Option<RetryAfter> {
        self.retry_after
    }

    fn transition<N: OrderState>(
        self,
        order: Order,
        retry_after: Option<RetryAfter>,
    ) -> OrderFlow<N, T> {
        OrderFlow {
            client: self.client,
            url: self.url,
            order,
            retry_after,
            state: PhantomData,
        }
    }

    async fn fetch(&self) -> Result<(Order, Option<RetryAfter>), CoreError> {
        let response = self.client.post_as_get(&self.url, None).await?;
        Ok((response.json("order object")?, response.retry_after()))
    }

    /// Maps the order status returned by the CA to `Processing` or `Valid`.
    fn converge_processing(
        self,
        order: Order,
        retry_after: Option<RetryAfter>,
    ) -> Result<ProcessingProgress<T>, CoreError> {
        match order.status {
            OrderStatus::Processing => Ok(ProcessingProgress::Processing(
                self.transition(order, retry_after),
            )),
            OrderStatus::Valid if order.certificate.is_some() => Ok(ProcessingProgress::Valid(
                self.transition(order, retry_after),
            )),
            OrderStatus::Valid => Err(CoreError::MissingField {
                field: "certificate",
            }),
            OrderStatus::Invalid => Err(CoreError::OrderInvalid {
                problem: order.error.map(Box::new),
            }),
            status => Err(CoreError::UnexpectedOrderStatus { status }),
        }
    }
}

impl<T: HttpTransport> OrderFlow<Pending, T> {
    /// Fetches all authorizations of the order.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if fetching any authorization fails.
    pub async fn authorizations(&self) -> Result<Vec<Authorization>, CoreError> {
        let mut authorizations = Vec::with_capacity(self.order.authorizations.len());
        for url in &self.order.authorizations {
            let (authorization, _) = self.fetch_authorization(url).await?;
            authorizations.push(authorization);
        }
        Ok(authorizations)
    }

    /// Fetches one authorization together with the CA's `Retry-After` value, if any.
    pub(crate) async fn fetch_authorization(
        &self,
        url: &Url,
    ) -> Result<(Authorization, Option<RetryAfter>), CoreError> {
        let response = self.client.post_as_get(url, None).await?;
        Ok((
            response.json("authorization object")?,
            response.retry_after(),
        ))
    }

    /// Deactivates an authorization the client no longer intends to complete (RFC 8555 §7.5.2).
    pub(crate) async fn deactivate_authorization(
        &self,
        url: &Url,
    ) -> Result<Authorization, CoreError> {
        let payload = AuthorizationUpdate {
            status: AuthorizationStatus::Deactivated,
        };
        self.client
            .post_json(url, &payload)
            .await?
            .json("authorization object")
    }

    /// Returns the challenge URL and a solver context for the challenge of the given type.
    ///
    /// Wildcard authorizations are turned back into `*.` identifiers, leaving it to the solver
    /// to decide whether it supports them.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ChallengeUnavailable`] if the authorization has no challenge of this
    /// type or the challenge lacks a token.
    pub fn challenge_context(
        &self,
        authorization: &Authorization,
        kind: &ChallengeType,
    ) -> Result<(Url, ChallengeContext), CoreError> {
        let challenge =
            authorization
                .challenge(kind)
                .ok_or_else(|| CoreError::ChallengeUnavailable {
                    kind: kind.as_str().to_owned(),
                })?;
        Ok((
            challenge.url.clone(),
            self.solver_context(authorization, challenge)?,
        ))
    }

    /// Builds the solver context for one challenge of `authorization`.
    pub(crate) fn solver_context(
        &self,
        authorization: &Authorization,
        challenge: &Challenge,
    ) -> Result<ChallengeContext, CoreError> {
        let token = challenge
            .token
            .clone()
            .ok_or_else(|| CoreError::ChallengeUnavailable {
                kind: challenge.kind.as_str().to_owned(),
            })?;
        Ok(ChallengeContext::new(
            requested_subject(authorization)?,
            token,
            self.client.signer().thumbprint(),
        ))
    }

    /// Tells the CA to start validating the challenge (RFC 8555 §7.5.1).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the CA rejects the request.
    pub async fn respond_to_challenge(&self, challenge_url: &Url) -> Result<Challenge, CoreError> {
        self.client
            .post_json(challenge_url, &serde_json::Map::new())
            .await?
            .json("challenge object")
    }

    /// Refreshes the order and transitions according to its status.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::OrderInvalid`] if the order has become invalid.
    pub async fn refresh(self) -> Result<PendingProgress<T>, CoreError> {
        let (order, retry_after) = self.fetch().await?;
        match order.status {
            OrderStatus::Pending => Ok(PendingProgress::Pending(
                self.transition(order, retry_after),
            )),
            OrderStatus::Ready => Ok(PendingProgress::Ready(self.transition(order, retry_after))),
            OrderStatus::Invalid => Err(CoreError::OrderInvalid {
                problem: order.error.map(Box::new),
            }),
            status => Err(CoreError::UnexpectedOrderStatus { status }),
        }
    }
}

impl<T: HttpTransport> OrderFlow<Ready, T> {
    /// Submits the CSR to finalize the order (RFC 8555 §7.4).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the CA rejects the CSR or the order becomes invalid.
    pub async fn finalize(self, csr: &Csr) -> Result<ProcessingProgress<T>, CoreError> {
        let csr = csr.to_base64url();
        let response = self
            .client
            .post_json(&self.order.finalize, &FinalizeOrder { csr: &csr })
            .await?;
        let retry_after = response.retry_after();
        let order = response.json("order object")?;
        self.converge_processing(order, retry_after)
    }
}

impl<T: HttpTransport> OrderFlow<Processing, T> {
    /// Refreshes the order and transitions according to its status.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::OrderInvalid`] if the order has become invalid.
    pub async fn refresh(self) -> Result<ProcessingProgress<T>, CoreError> {
        let (order, retry_after) = self.fetch().await?;
        self.converge_processing(order, retry_after)
    }
}

impl<T: HttpTransport> OrderFlow<Valid, T> {
    /// Returns the certificate download URL.
    #[must_use]
    pub fn certificate_url(&self) -> Option<&Url> {
        self.order.certificate.as_ref()
    }

    /// Downloads the PEM certificate chain (RFC 8555 §7.4.2).
    ///
    /// With the `mtc` feature, a chain that the CA sends with certificate properties is returned
    /// without them.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the download fails or the certificate chain is not UTF-8 text, and
    /// with the `mtc` feature also if a chain with certificate properties is malformed.
    pub async fn download_certificate(&self) -> Result<String, CoreError> {
        let Some(url) = &self.order.certificate else {
            return Err(CoreError::MissingField {
                field: "certificate",
            });
        };
        Ok(self.download_chain(url).await?.pem)
    }

    /// Downloads the PEM certificate chain at `url` together with the URLs of the alternate chains
    /// the CA links to with `Link: <…>;rel="alternate"` (RFC 8555 §7.4.2) and, with the `mtc`
    /// feature, the chain's certificate properties and the URLs of the optional alternate chains
    /// (`rel="acme-optional-alternate"`).
    pub(crate) async fn download_chain(&self, url: &Url) -> Result<CertificateChain, CoreError> {
        let response = self
            .client
            .post_as_get(url, Some(CERTIFICATE_ACCEPT))
            .await?;
        let alternates = link_header::targets(response.headers(), ALTERNATE, url);
        #[cfg(feature = "mtc")]
        let optional_alternates = link_header::targets(response.headers(), OPTIONAL_ALTERNATE, url);
        #[cfg(feature = "mtc")]
        let (pem, properties) = response.into_certificate_chain()?;
        #[cfg(not(feature = "mtc"))]
        let pem = response.into_pem_chain()?;
        Ok(CertificateChain {
            pem,
            #[cfg(feature = "mtc")]
            properties,
            alternates,
            #[cfg(feature = "mtc")]
            optional_alternates,
        })
    }
}

impl<S: OrderState, T: HttpTransport> Debug for OrderFlow<S, T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("OrderFlow")
            .field("state", &S::STATUS)
            .field("url", &self.url.as_str())
            .field("status", &self.order.status)
            .field("retry_after", &self.retry_after)
            .finish_non_exhaustive()
    }
}

/// Returns the identifier as it was requested: wildcard authorizations carry the base domain and
/// `wildcard: true` (RFC 8555 §7.1.4), so the `*.` prefix is restored.
pub(crate) fn requested_subject(authorization: &Authorization) -> Result<SubjectId, ProtoError> {
    match authorization.identifier.as_dns() {
        Some(name) if authorization.wildcard => SubjectId::try_new(&format!("*.{name}")),
        _ => Ok(authorization.identifier.clone()),
    }
}

/// Authorization deactivation request (RFC 8555 §7.5.2).
#[derive(Serialize)]
struct AuthorizationUpdate {
    status: AuthorizationStatus,
}
