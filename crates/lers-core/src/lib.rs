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
//! With the `mtc` feature, certificate downloads ask for the
//! `application/pem-certificate-chain-with-properties` format and keep the certificate properties
//! that come with the chain (draft-ietf-tls-trust-anchor-ids-08). [`IssuedCertificate`] then also
//! lists the optional alternate chains that the CA links from the certificate, such as the
//! landmark-relative form of a Merkle Tree Certificate (draft-ietf-plants-merkle-tree-certs-09),
//! and `AcmeClient::download_optional_alternate` fetches them. The `Renewer` keeps both in
//! storage and downloads each optional alternate chain once the CA has it, while `CertWatch`
//! keeps serving the chain the order returned.
//!
//! This crate never reads process environment variables; all configuration is passed in
//! explicitly.

mod acme_client;
mod cert_watch;
mod certificate_spec;
mod client_state;
mod core_error;
mod issue_error;
mod issue_event;
mod issue_options;
mod issue_request;
mod issued_certificate;
mod issuer;
mod link_header;
mod managed_certificate;
mod nonce_pool;
#[cfg(feature = "mtc")]
mod optional_alternate;
mod order_flow;
mod order_state;
mod renew_error;
mod renewal_event;
mod renewal_policy;
mod renewal_timing;
mod renewer;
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
pub use issue_error::IssueError;
pub use issue_event::{IssueEvent, ReplacesOmitted};
pub use issue_options::{IssueOptions, UnlistedProfile};
pub use issue_request::IssueRequest;
pub use issued_certificate::IssuedCertificate;
pub use issuer::Issuer;
pub use lers_http::{
    HttpError, HttpTransport, Proxy, ReqwestTransport, TransportOptions, TrustAnchors,
};
pub use managed_certificate::ManagedCertificate;
pub use nonce_pool::NoncePool;
#[cfg(feature = "mtc")]
pub use optional_alternate::{AlternateChain, OptionalAlternate};
pub use order_flow::{OrderFlow, PendingProgress, ProcessingProgress};
pub use order_state::{OrderState, Pending, Processing, Ready, Valid};
pub use renew_error::RenewError;
pub use renewal_event::{RenewalEvent, RenewalTrigger};
pub use renewal_policy::{AriUsage, RenewalDecision, RenewalPolicy, RenewalReason};
pub use renewer::{CheckOutcome, Checked, PlannedAction, RenewalPlan, Renewer};
pub use retry_after::RetryAfter;
pub use retry_policy::RetryPolicy;
pub use solver_set::SolverSet;
pub use transport_pipeline::{
    AcmeResponse, JwsIdentity, RetryEvent, RetryVerdict, SignedRequest, TransportPipeline,
};
