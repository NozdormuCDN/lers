//! `lers-dns`: a multi-tenant, stateless DNS-01 provider contract.
//!
//! - [`DnsProvider`]: the native async trait for integrators; it takes a strongly typed
//!   [`Fqdn`](lers_proto::Fqdn) and [`Dns01TxtValue`](lers_proto::Dns01TxtValue).
//! - [`DynDnsProvider`]: a dynamic-dispatch handle erased through a private blanket impl, so a
//!   single process can hold hundreds of instances of the same vendor, each with its own
//!   credentials.
//! - [`ProviderRegistry`]: builds instances by name from a [`ProviderConfig`], a tree of settings
//!   read from TOML, JSON or another format, whose strings are zeroized on drop, and from the
//!   [`ProviderOptions`] that all instances share, such as a proxy for cloud APIs. Cargo features
//!   control which built-in providers are compiled in.
//! - [`ZoneLocator`]: hickory-based CNAME following and zone discovery; it also asks the
//!   authoritative name servers of a zone whether they serve a TXT record yet.
//!
//! This crate never reads process environment variables: every instance receives its credentials
//! through an explicit `Config` struct.

#[cfg(feature = "provider-alidns")]
mod acs3_signer;
#[cfg(feature = "provider-alidns")]
mod alibaba_dns_provider;
#[cfg(any(
    feature = "provider-cloudflare",
    feature = "provider-alidns",
    feature = "provider-dnspod",
    feature = "provider-route53"
))]
mod cloud_api;
#[cfg(feature = "provider-cloudflare")]
mod cloudflare_dns_provider;
mod concurrency_policy;
mod config_deserializer;
mod config_error;
#[cfg(any(
    feature = "provider-cloudflare",
    feature = "provider-alidns",
    feature = "provider-dnspod"
))]
mod created_records;
mod dns_error;
mod dns_provider;
#[cfg(feature = "provider-dnspod")]
mod dnspod_dns_provider;
mod dyn_dns_provider;
#[cfg(feature = "provider-exec")]
mod exec_dns_provider;
#[cfg(feature = "provider-memory")]
mod memory_dns_provider;
mod propagation;
mod provider_config;
mod provider_options;
mod provider_registry;
#[cfg(any(
    feature = "provider-alidns",
    feature = "provider-dnspod",
    feature = "provider-route53"
))]
mod request_signing;
#[cfg(feature = "provider-route53")]
mod route53_dns_provider;
#[cfg(feature = "provider-route53")]
mod sigv4_signer;
#[cfg(feature = "provider-dnspod")]
mod tc3_signer;
mod txt_record_status;
mod zone_locator;

#[cfg(feature = "provider-alidns")]
pub use alibaba_dns_provider::{AlibabaDnsConfig, AlibabaDnsProvider};
#[cfg(feature = "provider-cloudflare")]
pub use cloudflare_dns_provider::{CloudflareDnsConfig, CloudflareDnsProvider};
pub use concurrency_policy::ConcurrencyPolicy;
pub use config_error::ConfigError;
pub use dns_error::DnsError;
pub use dns_provider::DnsProvider;
#[cfg(feature = "provider-dnspod")]
pub use dnspod_dns_provider::{DnspodDnsConfig, DnspodDnsProvider};
pub use dyn_dns_provider::DynDnsProvider;
#[cfg(feature = "provider-exec")]
pub use exec_dns_provider::{ExecDnsConfig, ExecDnsProvider};
#[cfg(feature = "provider-memory")]
pub use memory_dns_provider::{MemoryDnsConfig, MemoryDnsProvider};
pub use propagation::Propagation;
pub use provider_config::ProviderConfig;
pub use provider_options::ProviderOptions;
pub use provider_registry::{ConfigurableProvider, ProviderInfo, ProviderRegistry};
#[cfg(feature = "provider-route53")]
pub use route53_dns_provider::{Route53DnsConfig, Route53DnsProvider};
pub use txt_record_status::TxtRecordStatus;
pub use zone_locator::ZoneLocator;
