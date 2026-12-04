//! `lers-core`: typestate ACME client, JWS transport pipeline and certificate hot reload.
//!
//! - [`AcmeClient`]: the account state machine, `Unregistered` → `AccountBound`;
//! - [`OrderFlow`]: the order state machine, `Pending` → `Ready` → `Processing` → `Valid`;
//! - [`TransportPipeline`]: JWS signing, a bounded [`NoncePool`], [`RetryAfter`] parsing and
//!   `badNonce` re-signing with backoff, plus an `AsyncFn` retry hook;
//! - [`CertWatch`] / [`CertSubscriber`]: certificate hot reload built on `tokio::sync::watch`;
//! - [`RenewalPolicy`]: renewal decisions that combine the ARI window with a local threshold.
//!
//! This crate never reads process environment variables; all configuration is passed in
//! explicitly.

mod acme_client;
mod cert_watch;
mod client_state;
mod core_error;
mod http_transport;
mod nonce_pool;
mod order_flow;
mod order_state;
mod renewal_policy;
mod reqwest_transport;
mod retry_after;
mod retry_policy;
mod sealed;
mod transport_pipeline;

pub use acme_client::{
    AcmeClient, ExternalAccountKey, NewAccountOptions, RenewalInfoResponse, TermsOfService,
};
pub use cert_watch::{CertSubscriber, CertWatch};
pub use client_state::{AccountBound, ClientState, Unregistered};
pub use core_error::{BoxError, CoreError};
pub use http_transport::HttpTransport;
pub use nonce_pool::NoncePool;
pub use order_flow::{OrderFlow, PendingProgress, ProcessingProgress};
pub use order_state::{OrderState, Pending, Processing, Ready, Valid};
pub use renewal_policy::{AriUsage, RenewalDecision, RenewalPolicy, RenewalReason};
pub use reqwest_transport::{ReqwestTransport, TransportOptions, TrustAnchors};
pub use retry_after::RetryAfter;
pub use retry_policy::RetryPolicy;
pub use transport_pipeline::{
    AcmeResponse, JwsIdentity, RetryEvent, RetryVerdict, SignedRequest, TransportPipeline,
};
