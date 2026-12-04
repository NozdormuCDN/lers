//! `lers-storage`: storage abstraction for accounts and certificates.
//!
//! - [`AccountStore`] / [`CertStore`] / [`RenewalStateStore`]: asynchronous storage contracts.
//! - [`CertificateBundle`]: a certificate chain, its private key ([`secrecy::SecretString`]) and
//!   the [`CertMetadata`] parsed from the leaf certificate (validity period, ARI CertID, SANs).
//! - [`RenewalState`]: what a renewer remembers about a certificate between checks, such as the
//!   CA's ARI window and consecutive failures.
//! - [`MemoryStore`]: in-process storage.
//! - [`FsStore`] (Unix): file storage with versioned directories and atomic switching; private
//!   key files are `0o600` from the moment they are created.

mod account_id;
mod account_store;
mod cert_metadata;
mod cert_name;
mod cert_store;
mod certificate_bundle;
#[cfg(unix)]
mod fs_store;
mod memory_store;
mod renewal_state;
mod renewal_state_store;
mod safe_name;
mod storage_error;
mod stored_account;
#[cfg(unix)]
mod versioned_dir;

pub use account_id::AccountId;
pub use account_store::AccountStore;
pub use cert_metadata::CertMetadata;
pub use cert_name::CertName;
pub use cert_store::CertStore;
pub use certificate_bundle::CertificateBundle;
#[cfg(unix)]
pub use fs_store::FsStore;
pub use memory_store::MemoryStore;
pub use renewal_state::{RenewalFailure, RenewalState};
pub use renewal_state_store::RenewalStateStore;
pub use storage_error::StorageError;
pub use stored_account::StoredAccount;
