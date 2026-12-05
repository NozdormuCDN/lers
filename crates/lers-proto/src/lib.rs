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
//! - RFC 9964: the JWS algorithms and `AKP` JWKs of ML-DSA account keys;
//! - RFC 7807: the problem details error model.
//!
//! The `mtc` feature adds the certificate properties of draft-ietf-tls-trust-anchor-ids-08 and
//! its `application/pem-certificate-chain-with-properties` format, in which CAs deliver Merkle
//! Tree Certificates (draft-ietf-plants-merkle-tree-certs-09): `TrustAnchorId`,
//! `TrustAnchorIdPattern`, `CertificatePropertyList`, `CertificatePath` and
//! `PemCredentialList`. `MtcProof` parses the proof that a Merkle Tree Certificate carries as its
//! signature value.

pub mod base64url;

mod account;
mod acme_error_code;
mod ari_cert_id;
mod authorization;
#[cfg(feature = "mtc")]
mod base128;
#[cfg(feature = "mtc")]
mod certificate_path;
#[cfg(feature = "mtc")]
mod certificate_property_list;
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
#[cfg(feature = "mtc")]
mod mtc_proof;
mod order;
mod problem_details;
mod proto_error;
mod renewal_info;
mod replay_nonce;
mod revocation;
mod subject_id;
#[cfg(feature = "mtc")]
mod tls_reader;
#[cfg(feature = "mtc")]
mod trust_anchor_id;
#[cfg(feature = "mtc")]
mod trust_anchor_id_pattern;

pub use account::{Account, AccountStatus, KeyChange, NewAccount};
pub use acme_error_code::AcmeErrorCode;
pub use ari_cert_id::AriCertId;
pub use authorization::{Authorization, AuthorizationStatus};
#[cfg(feature = "mtc")]
pub use certificate_path::{CertificatePath, PemCredentialList};
#[cfg(feature = "mtc")]
pub use certificate_property_list::{CertificateProperty, CertificatePropertyList};
pub use challenge::{ACME_TLS_ALPN_PROTOCOL, Challenge, ChallengeStatus, ChallengeType};
pub use challenge_token::ChallengeToken;
pub use directory::{Directory, DirectoryMeta};
pub use dns_name::DnsName;
pub use dns01_txt_value::Dns01TxtValue;
pub use flattened_jws::{FlattenedJws, HeaderAuth, JwsAlgorithm, ProtectedHeader};
pub use fqdn::Fqdn;
pub use jwk::{EcCurve, Jwk, MlDsaParameterSet};
pub use jwk_thumbprint::JwkThumbprint;
pub use key_authorization::KeyAuthorization;
#[cfg(feature = "mtc")]
pub use mtc_proof::{Cosignature, MtcProof};
pub use order::{FinalizeOrder, NewOrder, Order, OrderStatus};
pub use problem_details::{ProblemDetails, Subproblem};
pub use proto_error::ProtoError;
pub use renewal_info::{RenewalInfo, SuggestedWindow};
pub use replay_nonce::ReplayNonce;
pub use revocation::{RevocationReason, RevokeCertificate};
pub use subject_id::SubjectId;
#[cfg(feature = "mtc")]
pub use trust_anchor_id::TrustAnchorId;
#[cfg(feature = "mtc")]
pub use trust_anchor_id_pattern::TrustAnchorIdPattern;
