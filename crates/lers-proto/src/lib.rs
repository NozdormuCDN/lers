//! `lers-proto`: zero-cost, strongly typed protocol primitives and the ACME protocol data model.
//!
//! This crate follows the "Parse, Don't Validate" principle: every identifier, token, and digest
//! is validated at construction, so downstream code always receives valid values and never has to
//! re-check them where they are used. The data model covers:
//!
//! - RFC 8555: the ACME directory, accounts, orders, authorizations, challenges, and the JWS
//!   envelope;
//! - RFC 8737: the `acme-tls/1` ALPN protocol ID for TLS-ALPN-01;
//! - RFC 8738: IP address identifiers;
//! - RFC 9773: ACME Renewal Information (ARI);
//! - RFC 7807: the problem details error model.

pub mod base64url;

mod account;
mod acme_error_code;
mod ari_cert_id;
mod authorization;
mod challenge;
mod challenge_token;
mod directory;
mod dns01_txt_value;
mod dns_name;
mod flattened_jws;
mod fqdn;
mod jwk;
mod jwk_thumbprint;
mod key_authorization;
mod order;
mod problem_details;
mod proto_error;
mod renewal_info;
mod replay_nonce;
mod revocation;
mod subject_id;

pub use account::{Account, AccountStatus, KeyChange, NewAccount};
pub use acme_error_code::AcmeErrorCode;
pub use ari_cert_id::AriCertId;
pub use authorization::{Authorization, AuthorizationStatus};
pub use challenge::{ACME_TLS_ALPN_PROTOCOL, Challenge, ChallengeStatus, ChallengeType};
pub use challenge_token::ChallengeToken;
pub use directory::{Directory, DirectoryMeta};
pub use dns_name::DnsName;
pub use dns01_txt_value::Dns01TxtValue;
pub use flattened_jws::{FlattenedJws, HeaderAuth, JwsAlgorithm, ProtectedHeader};
pub use fqdn::Fqdn;
pub use jwk::{EcCurve, Jwk};
pub use jwk_thumbprint::JwkThumbprint;
pub use key_authorization::KeyAuthorization;
pub use order::{FinalizeOrder, NewOrder, Order, OrderStatus};
pub use problem_details::{ProblemDetails, Subproblem};
pub use proto_error::ProtoError;
pub use renewal_info::{RenewalInfo, SuggestedWindow};
pub use replay_nonce::ReplayNonce;
pub use revocation::{RevocationReason, RevokeCertificate};
pub use subject_id::SubjectId;
