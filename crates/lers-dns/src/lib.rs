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

#[cfg(feature = "_signer-acs3")]
mod acs3_signer;
#[cfg(feature = "_signer-bearer")]
mod bearer_signer;
#[cfg(feature = "_cloud-api")]
mod cloud_api;
#[cfg(feature = "_cloud-api")]
mod cloud_settings;
#[cfg(feature = "_engine")]
mod cloud_vendor;
mod concurrency_policy;
mod config_deserializer;
mod config_error;
#[cfg(feature = "_engine-crud")]
mod created_records;
#[cfg(feature = "_engine-crud")]
mod crud_provider;
mod dns_error;
mod dns_provider;
#[cfg(feature = "provider-alidns")]
mod dns_provider_alibaba;
#[cfg(feature = "provider-cloudflare")]
mod dns_provider_cloudflare;
#[cfg(feature = "provider-dnspod")]
mod dns_provider_dnspod;
#[cfg(feature = "provider-exec")]
mod dns_provider_exec;
#[cfg(feature = "provider-memory")]
mod dns_provider_memory;
#[cfg(feature = "provider-route53")]
mod dns_provider_route53;
mod dyn_dns_provider;
mod field_spec;
#[cfg(feature = "_engine-rrset")]
mod keyed_mutex;
mod plugin_registration;
mod propagation;
mod provider_config;
mod provider_meta;
mod provider_options;
mod provider_registry;
mod record_name_style;
#[cfg(feature = "_signing")]
mod request_signing;
#[cfg(feature = "_engine-rrset")]
mod rrset_provider;
#[cfg(feature = "_signer-sigv4")]
mod sigv4_signer;
#[cfg(feature = "_signer-tc3")]
mod tc3_signer;
mod txt_record_status;
#[cfg(feature = "_cloud-api")]
mod vendor_error;
#[cfg(feature = "_engine")]
mod zone_cache;
mod zone_locator;

pub use concurrency_policy::ConcurrencyPolicy;
pub use config_error::ConfigError;
#[cfg(feature = "_engine-crud")]
pub use crud_provider::CrudProvider;
pub use dns_error::DnsError;
pub use dns_provider::DnsProvider;
pub use dyn_dns_provider::DynDnsProvider;
pub use field_spec::FieldSpec;
pub use propagation::Propagation;
pub use provider_config::ProviderConfig;
pub use provider_meta::ProviderMeta;
pub use provider_options::ProviderOptions;
pub use provider_registry::{ConfigurableProvider, ProviderRegistry};
pub use record_name_style::RecordNameStyle;
#[cfg(feature = "_engine-rrset")]
pub use rrset_provider::RrsetProvider;
pub use txt_record_status::TxtRecordStatus;
pub use zone_locator::ZoneLocator;

// The built-in providers: the feature that compiles each one, its module, its provider type and
// its `Config` type. Each line re-exports both types and registers the provider in
// `ProviderRegistry::with_builtin_providers`; see `plugin_registration`.
plugin_registration::register_plugins! {
    "provider-alidns" => dns_provider_alibaba::{AlibabaDnsProvider, AlibabaDnsConfig},
    "provider-cloudflare" => dns_provider_cloudflare::{CloudflareDnsProvider, CloudflareDnsConfig},
    "provider-dnspod" => dns_provider_dnspod::{DnspodDnsProvider, DnspodDnsConfig},
    "provider-exec" => dns_provider_exec::{ExecDnsProvider, ExecDnsConfig},
    "provider-memory" => dns_provider_memory::{MemoryDnsProvider, MemoryDnsConfig},
    "provider-route53" => dns_provider_route53::{Route53DnsProvider, Route53DnsConfig},
}
