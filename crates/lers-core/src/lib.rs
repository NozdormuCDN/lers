//! `lers-core`: typestate ACME client, JWS transport pipeline and certificate hot reload.
//!
//! - [`AcmeClient`]: the account state machine, `Unregistered` → `AccountBound`;
//! - [`OrderFlow`]: the order state machine, `Pending` → `Ready` → `Processing` → `Valid`;
//! - [`Issuer`]: the issuance engine, which drives an order from creation to the downloaded
//!   certificate with the challenge solvers of a [`SolverSet`];
//! - [`TransportPipeline`]: JWS signing, a bounded [`NoncePool`], [`RetryAfter`] parsing and
//!   `badNonce` re-signing with backoff, plus an `AsyncFn` retry hook;
//! - [`CertWatch`] / [`CertSubscriber`]: certificate hot reload built on `tokio::sync::watch`;
//! - [`RenewalPolicy`]: renewal decisions that combine the ARI window with a local threshold;
//! - [`Renewer`]: keeps [`ManagedCertificate`]s valid: polls ARI, renews due certificates with
//!   their issuer, backs off after failures, publishes to `CertWatch` and calls a deploy hook.
//!
//! This crate never reads process environment variables; all configuration is passed in
//! explicitly.

mod acme_client;
mod cert_watch;
mod certificate_spec;
mod client_state;
mod core_error;
mod http_transport;
mod issue_error;
mod issue_event;
mod issue_options;
mod issue_request;
mod issued_certificate;
mod issuer;
mod link_header;
mod managed_certificate;
mod nonce_pool;
mod order_flow;
mod order_state;
mod renew_error;
mod renewal_event;
mod renewal_policy;
mod renewal_timing;
mod renewer;
mod reqwest_transport;
mod retry_after;
mod retry_policy;
mod sealed;
mod solver_set;
mod transport_pipeline;

pub use acme_client::{
    AcmeClient, ExternalAccountKey, NewAccountOptions, RenewalInfoResponse, TermsOfService,
};
pub use cert_watch::{CertSubscriber, CertWatch};
pub use certificate_spec::CertificateSpec;
pub use client_state::{AccountBound, ClientState, Unregistered};
pub use core_error::{BoxError, CoreError};
pub use http_transport::HttpTransport;
pub use issue_error::IssueError;
pub use issue_event::{IssueEvent, ReplacesOmitted};
pub use issue_options::{IssueOptions, UnlistedProfile};
pub use issue_request::IssueRequest;
pub use issued_certificate::IssuedCertificate;
pub use issuer::Issuer;
pub use managed_certificate::ManagedCertificate;
pub use nonce_pool::NoncePool;
pub use order_flow::{OrderFlow, PendingProgress, ProcessingProgress};
pub use order_state::{OrderState, Pending, Processing, Ready, Valid};
pub use renew_error::RenewError;
pub use renewal_event::{RenewalEvent, RenewalTrigger};
pub use renewal_policy::{AriUsage, RenewalDecision, RenewalPolicy, RenewalReason};
pub use renewer::{CheckOutcome, Checked, PlannedAction, RenewalPlan, Renewer};
pub use reqwest_transport::{ReqwestTransport, TransportOptions, TrustAnchors};
pub use retry_after::RetryAfter;
pub use retry_policy::RetryPolicy;
pub use solver_set::SolverSet;
pub use transport_pipeline::{
    AcmeResponse, JwsIdentity, RetryEvent, RetryVerdict, SignedRequest, TransportPipeline,
};
