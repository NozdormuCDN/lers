use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use lers_crypto::AcmeSigner;
use lers_proto::{
    Account, AccountStatus, AriCertId, Directory, NewAccount, NewOrder, Order, OrderStatus,
    RenewalInfo, RevocationReason, RevokeCertificate, base64url,
};
use secrecy::SecretSlice;
use serde::Serialize;
use url::Url;

use crate::client_state::{AccountBound, ClientState, Unregistered};
use crate::core_error::CoreError;
use crate::http_transport::HttpTransport;
use crate::order_flow::OrderFlow;
use crate::order_state::Pending;
use crate::reqwest_transport::ReqwestTransport;
use crate::retry_after::RetryAfter;
use crate::retry_policy::RetryPolicy;
use crate::transport_pipeline::{AcmeResponse, JwsIdentity, SignedRequest, TransportPipeline};

/// Whether the CA's terms of service are agreed to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TermsOfService {
    /// Not agreed: the request omits `termsOfServiceAgreed`.
    #[default]
    NotAgreed,
    /// Agreed.
    Agreed,
}

/// External Account Binding (EAB, RFC 8555 §7.3.4) credentials.
#[derive(Debug)]
pub struct ExternalAccountKey {
    /// EAB key ID assigned by the CA.
    pub key_id: String,
    /// HMAC key as decoded raw bytes.
    pub hmac_key: SecretSlice<u8>,
}

/// Options for registering an account.
#[derive(Debug, Default)]
pub struct NewAccountOptions {
    /// Contact URLs, such as `mailto:ops@example.com`.
    pub contact: Vec<Url>,
    /// Whether the terms of service are agreed to.
    pub terms_of_service: TermsOfService,
    /// EAB credentials; required if the CA demands them.
    pub external_account: Option<ExternalAccountKey>,
}

/// Result of an ARI query.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RenewalInfoResponse {
    /// Renewal window suggested by the CA.
    pub renewal_info: RenewalInfo,
    /// When the CA suggests querying again (RFC 9773 §4.3).
    pub retry_after: Option<RetryAfter>,
}

/// Typestate ACME client.
///
/// - `AcmeClient<Unregistered>`: can only read the directory, query ARI and register or restore
///   accounts;
/// - `AcmeClient<AccountBound>`: can also place orders, revoke certificates, update the contact,
///   roll over the key and deactivate the account.
///
/// One `Unregistered` client can bind any number of accounts, which share the connection pool
/// and the nonce pool, so it suits multi-tenant use.
///
/// Placing an order without a bound account is rejected at compile time:
///
/// ```compile_fail,E0599
/// # async fn demo(
/// #     client: lers_core::AcmeClient<lers_core::Unregistered>,
/// #     order: lers_proto::NewOrder,
/// # ) {
/// let _ = client.new_order(&order).await;
/// # }
/// ```
///
/// Deactivating the account consumes the client, so it cannot be used afterwards:
///
/// ```compile_fail,E0382
/// # async fn demo(client: lers_core::AcmeClient<lers_core::AccountBound>) {
/// let _ = client.deactivate_account().await;
/// let _ = client.account_url();
/// # }
/// ```
pub struct AcmeClient<S: ClientState, T: HttpTransport = ReqwestTransport> {
    pipeline: Arc<TransportPipeline<T>>,
    state: S,
}

impl<S: ClientState, T: HttpTransport> AcmeClient<S, T> {
    /// Returns the CA directory.
    #[must_use]
    pub fn directory(&self) -> &Directory {
        self.pipeline.directory()
    }

    /// Returns the underlying transport pipeline, which can be used to send custom requests.
    #[must_use]
    pub fn pipeline(&self) -> &TransportPipeline<T> {
        &self.pipeline
    }

    /// Fetches the ARI renewal window (RFC 9773).
    ///
    /// The request is an unauthenticated GET (RFC 9773 §4.1), so a client without an account can
    /// fetch the window too, for example to inspect a certificate that another client manages.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::UnsupportedEndpoint`] if the CA does not support ARI.
    pub async fn fetch_renewal_info(
        &self,
        cert_id: &AriCertId,
    ) -> Result<RenewalInfoResponse, CoreError> {
        let unsupported = || CoreError::UnsupportedEndpoint {
            endpoint: "renewalInfo",
        };
        let mut url = self
            .directory()
            .renewal_info
            .clone()
            .ok_or_else(unsupported)?;
        url.path_segments_mut()
            .map_err(|()| unsupported())?
            .pop_if_empty()
            .push(cert_id.as_str());
        let response = self.pipeline.get(&url).await?;
        Ok(RenewalInfoResponse {
            renewal_info: response.json("ARI renewal info")?,
            retry_after: response.retry_after(),
        })
    }
}

impl<T: HttpTransport> AcmeClient<Unregistered, T> {
    /// Fetches the CA directory and creates a client.
    ///
    /// The returned future captures only the transport `T` (`use<T>`) and does not borrow
    /// `directory_url`, so it can be passed straight to `spawn`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the directory cannot be fetched or parsed.
    pub fn connect(
        transport: T,
        directory_url: &Url,
        retry_policy: RetryPolicy,
    ) -> impl Future<Output = Result<Self, CoreError>> + Send + use<T> {
        let directory_url = directory_url.clone();
        async move {
            let pipeline =
                TransportPipeline::connect(transport, &directory_url, retry_policy).await?;
            Ok(Self {
                pipeline: Arc::new(pipeline),
                state: Unregistered::new(),
            })
        }
    }

    /// Registers a new account.
    ///
    /// If the key is already registered, the CA returns the existing account (RFC 8555 §7.3.1).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ExternalAccountRequired`] without sending a request if the CA
    /// requires EAB but none is provided; see [`CoreError`] for other failures.
    pub async fn register_account(
        &self,
        signer: AcmeSigner,
        options: &NewAccountOptions,
    ) -> Result<AcmeClient<AccountBound, T>, CoreError> {
        let directory = self.pipeline.directory();
        let external_account_binding = match &options.external_account {
            Some(key) => Some(signer.external_account_binding(
                &key.key_id,
                &key.hmac_key,
                &directory.new_account,
            )?),
            None if directory.meta.external_account_required => {
                return Err(CoreError::ExternalAccountRequired);
            }
            None => None,
        };
        let payload = NewAccount {
            contact: options.contact.clone(),
            terms_of_service_agreed: (options.terms_of_service == TermsOfService::Agreed)
                .then_some(true),
            only_return_existing: None,
            external_account_binding,
        };
        let request =
            SignedRequest::json(&directory.new_account, &signer, JwsIdentity::Jwk, &payload)?;
        let response = self.pipeline.post(&request).await?;
        let account_url = response.location()?;
        let account = response.json("account object")?;
        Ok(self.bind(signer, account_url, account))
    }

    /// Restores an account from a saved key and account URL.
    ///
    /// Fetches the account object from the CA to confirm that the binding is valid.
    ///
    /// # Errors
    ///
    /// Returns the CA's error if the account does not exist or the key does not match.
    pub async fn restore_account(
        &self,
        signer: AcmeSigner,
        account_url: Url,
    ) -> Result<AcmeClient<AccountBound, T>, CoreError> {
        let request =
            SignedRequest::post_as_get(&account_url, &signer, JwsIdentity::Kid(&account_url));
        let account = self.pipeline.post(&request).await?.json("account object")?;
        Ok(self.bind(signer, account_url, account))
    }

    fn bind(
        &self,
        signer: AcmeSigner,
        account_url: Url,
        account: Account,
    ) -> AcmeClient<AccountBound, T> {
        AcmeClient {
            pipeline: Arc::clone(&self.pipeline),
            state: AccountBound {
                signer: Arc::new(signer),
                account_url,
                account,
            },
        }
    }
}

impl<T: HttpTransport> AcmeClient<AccountBound, T> {
    /// Returns the account URL (the JWS `kid`).
    #[must_use]
    pub fn account_url(&self) -> &Url {
        &self.state.account_url
    }

    /// Returns the account object fetched when the account was bound.
    #[must_use]
    pub fn account(&self) -> &Account {
        &self.state.account
    }

    /// Returns the account signer.
    #[must_use]
    pub fn signer(&self) -> &AcmeSigner {
        &self.state.signer
    }

    /// Creates an order (RFC 8555 §7.4).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the CA rejects the request or returns an invalid order.
    pub async fn new_order(&self, request: &NewOrder) -> Result<OrderFlow<Pending, T>, CoreError> {
        let response = self.post_json(&self.directory().new_order, request).await?;
        let url = response.location()?;
        let order: Order = response.json("order object")?;
        if order.status == OrderStatus::Invalid {
            return Err(CoreError::OrderInvalid {
                problem: order.error.map(Box::new),
            });
        }
        Ok(OrderFlow::new(self.clone(), url, order))
    }

    /// Revokes a certificate (RFC 8555 §7.6), signing with the account key.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the CA rejects the request.
    pub async fn revoke(
        &self,
        certificate_der: &[u8],
        reason: Option<RevocationReason>,
    ) -> Result<(), CoreError> {
        let certificate = base64url::encode(certificate_der);
        let payload = RevokeCertificate {
            certificate: &certificate,
            reason,
        };
        self.post_json(&self.directory().revoke_cert, &payload)
            .await?;
        Ok(())
    }

    /// Replaces the account's contact URLs (RFC 8555 §7.3.2); an empty list removes them all.
    ///
    /// Returns the account object the CA sends back, which [`account`](Self::account) returns
    /// from then on.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the CA rejects the update, for example with `invalidContact` or
    /// `unsupportedContact`.
    pub async fn update_contact(&mut self, contact: &[Url]) -> Result<&Account, CoreError> {
        let payload = AccountUpdate {
            contact: Some(contact),
            status: None,
        };
        let account = self
            .post_json(&self.state.account_url, &payload)
            .await?
            .json("account object")?;
        self.state.account = account;
        Ok(&self.state.account)
    }

    /// Replaces the account key with the key of `new_signer` (RFC 8555 §7.3.5).
    ///
    /// The request is signed by the current key and carries a JWS signed by the new key, so the
    /// holders of both keys agree to the change. The client is consumed because the current key
    /// stops working once the CA accepts the change; the returned client signs with the new key.
    /// Orders and authorizations are not affected.
    ///
    /// When the CA answers with an error, it keeps the current key. When its answer is lost, for
    /// example because the connection broke, the CA may have changed the key anyway, so keep the
    /// new key until restoring the account with one of the keys shows which one the CA accepts.
    /// To keep using the current key after a failure, clone the client first.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the request fails, for example with HTTP 409 (Conflict) when
    /// another account already uses the new key.
    pub async fn rollover_key(self, new_signer: AcmeSigner) -> Result<Self, CoreError> {
        let key_change = self.directory().key_change.clone();
        let inner = new_signer.key_change(&key_change, self.account_url(), self.signer().jwk())?;
        self.post_json(&key_change, &inner).await?;
        Ok(Self {
            pipeline: self.pipeline,
            state: AccountBound {
                signer: Arc::new(new_signer),
                ..self.state
            },
        })
    }

    /// Deactivates the account (RFC 8555 §7.3.6).
    ///
    /// The client is consumed and cannot be used afterwards.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the CA rejects the request.
    pub async fn deactivate_account(self) -> Result<Account, CoreError> {
        let payload = AccountUpdate {
            contact: None,
            status: Some(AccountStatus::Deactivated),
        };
        self.post_json(&self.state.account_url, &payload)
            .await?
            .json("account object")
    }

    pub(crate) async fn post_json<P: Serialize + Sync>(
        &self,
        url: &Url,
        payload: &P,
    ) -> Result<AcmeResponse, CoreError> {
        let request = SignedRequest::json(
            url,
            &self.state.signer,
            JwsIdentity::Kid(&self.state.account_url),
            payload,
        )?;
        self.pipeline.post(&request).await
    }

    pub(crate) async fn post_as_get(
        &self,
        url: &Url,
        accept: Option<&'static str>,
    ) -> Result<AcmeResponse, CoreError> {
        let mut request = SignedRequest::post_as_get(
            url,
            &self.state.signer,
            JwsIdentity::Kid(&self.state.account_url),
        );
        if let Some(accept) = accept {
            request = request.accept(accept);
        }
        self.pipeline.post(&request).await
    }
}

impl<S: ClientState + Clone, T: HttpTransport> Clone for AcmeClient<S, T> {
    fn clone(&self) -> Self {
        Self {
            pipeline: Arc::clone(&self.pipeline),
            state: self.state.clone(),
        }
    }
}

impl<S: ClientState + Debug, T: HttpTransport> Debug for AcmeClient<S, T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcmeClient")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// Account update request (RFC 8555 §7.3.2, §7.3.6); members left `None` are not sent.
#[derive(Serialize)]
struct AccountUpdate<'request> {
    #[serde(skip_serializing_if = "Option::is_none")]
    contact: Option<&'request [Url]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<AccountStatus>,
}
