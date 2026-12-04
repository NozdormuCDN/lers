use std::fmt::{self, Debug, Formatter};
use std::marker::PhantomData;

use lers_crypto::Csr;
use lers_proto::{
    Authorization, Challenge, ChallengeType, FinalizeOrder, Order, OrderStatus, SubjectId,
};
use lers_solver::ChallengeContext;
use url::Url;

use crate::acme_client::AcmeClient;
use crate::client_state::AccountBound;
use crate::core_error::CoreError;
use crate::http_transport::HttpTransport;
use crate::order_state::{OrderState, Pending, Processing, Ready, Valid};
use crate::reqwest_transport::ReqwestTransport;
use crate::transport_pipeline::PEM_CERTIFICATE_CHAIN;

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

impl<S: OrderState, T: HttpTransport> OrderFlow<S, T> {
    pub(crate) fn new(client: AcmeClient<AccountBound, T>, url: Url, order: Order) -> Self {
        Self {
            client,
            url,
            order,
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

    fn transition<N: OrderState>(self, order: Order) -> OrderFlow<N, T> {
        OrderFlow::new(self.client, self.url, order)
    }

    async fn fetch(&self) -> Result<Order, CoreError> {
        self.client
            .post_as_get(&self.url, None)
            .await?
            .json("order object")
    }

    /// Maps the order status returned by the CA to `Processing` or `Valid`.
    fn converge_processing(self, order: Order) -> Result<ProcessingProgress<T>, CoreError> {
        match order.status {
            OrderStatus::Processing => Ok(ProcessingProgress::Processing(self.transition(order))),
            OrderStatus::Valid if order.certificate.is_some() => {
                Ok(ProcessingProgress::Valid(self.transition(order)))
            }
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
            authorizations.push(
                self.client
                    .post_as_get(url, None)
                    .await?
                    .json("authorization object")?,
            );
        }
        Ok(authorizations)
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
        let unavailable = || CoreError::ChallengeUnavailable {
            kind: kind.as_str().to_owned(),
        };
        let challenge = authorization.challenge(kind).ok_or_else(unavailable)?;
        let token = challenge.token.clone().ok_or_else(unavailable)?;
        let subject = match authorization.identifier.as_dns() {
            Some(name) if authorization.wildcard => SubjectId::try_new(&format!("*.{name}"))?,
            _ => authorization.identifier.clone(),
        };
        let context = ChallengeContext::new(subject, token, self.client.signer().thumbprint());
        Ok((challenge.url.clone(), context))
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
        let order = self.fetch().await?;
        match order.status {
            OrderStatus::Pending => Ok(PendingProgress::Pending(self.transition(order))),
            OrderStatus::Ready => Ok(PendingProgress::Ready(self.transition(order))),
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
        let order = self
            .client
            .post_json(&self.order.finalize, &FinalizeOrder { csr: &csr })
            .await?
            .json("order object")?;
        self.converge_processing(order)
    }
}

impl<T: HttpTransport> OrderFlow<Processing, T> {
    /// Refreshes the order and transitions according to its status.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::OrderInvalid`] if the order has become invalid.
    pub async fn refresh(self) -> Result<ProcessingProgress<T>, CoreError> {
        let order = self.fetch().await?;
        self.converge_processing(order)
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
    /// # Errors
    ///
    /// Returns [`CoreError`] if the download fails or the certificate chain is not UTF-8 text.
    pub async fn download_certificate(&self) -> Result<String, CoreError> {
        let Some(url) = &self.order.certificate else {
            return Err(CoreError::MissingField {
                field: "certificate",
            });
        };
        self.client
            .post_as_get(url, Some(PEM_CERTIFICATE_CHAIN))
            .await?
            .into_pem_chain()
    }
}

impl<S: OrderState, T: HttpTransport> Debug for OrderFlow<S, T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("OrderFlow")
            .field("state", &S::STATUS)
            .field("url", &self.url.as_str())
            .field("status", &self.order.status)
            .finish_non_exhaustive()
    }
}
