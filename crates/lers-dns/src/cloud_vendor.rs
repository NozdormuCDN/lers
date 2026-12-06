//! What the record engines need from the vendor of every cloud DNS API they drive.
//!
//! The traits and types here are `pub` only because the public provider types, such as
//! `CloudflareDnsProvider`, are aliases of an engine type over a vendor: they are reachable through
//! those aliases, but the crate does not export them by name, so other crates can neither name nor
//! implement them.

use std::fmt::Debug;
use std::time::Duration;

use lers_http::{HttpTransport, ReqwestTransport};
use lers_proto::Fqdn;
use serde::de::DeserializeOwned;

use crate::cloud_api::default_transport;
use crate::config_error::ConfigError;
use crate::dns_error::DnsError;
use crate::field_spec::FieldSpec;
use crate::propagation::Propagation;
use crate::provider_options::ProviderOptions;
use crate::record_name_style::RecordNameStyle;
use crate::vendor_error::VendorError;

/// The requests of one cloud DNS API that every record engine needs: how to find the zone of a
/// record. A vendor holds the configuration and the transport, and an engine holds the vendor.
pub trait CloudVendor: Send + Sync {
    /// Provider kind name, used in logs and error messages.
    const KIND: &'static str;
    /// How the API writes the name of a record.
    const RECORD_NAME_STYLE: RecordNameStyle;
    /// The vendor's handle of a zone, such as its ID.
    type Zone: Clone + Send + Sync;

    /// Returns the TTL of the records and how long to wait for them.
    fn propagation(&self) -> Propagation;

    /// Finds the zone that holds the record name `fqdn`. `candidates` are the names that can be
    /// the apex of that zone, most specific first; the zone is the first of them that the
    /// account has. Returns `None` if the account has none of them.
    fn find_zone(
        &self,
        fqdn: &Fqdn,
        candidates: &[Fqdn],
    ) -> impl Future<Output = Result<Option<ZoneMatch<Self::Zone>>, VendorError>> + Send;
}

/// A vendor whose engine a [`ProviderRegistry`](crate::ProviderRegistry) builds from
/// configuration.
///
/// The engine over such a vendor is the provider: it is a
/// [`ConfigurableProvider`](crate::ConfigurableProvider) whose kind, description and settings
/// are the vendor's, and its `new` and `with_transport` functions build it from a
/// [`Config`](Self::Config). The public name of the provider is an alias of that engine type,
/// such as `pub type CloudflareDnsProvider<T = ReqwestTransport> = CrudProvider<Cloudflare<T>>`.
pub trait ConfigurableVendor: CloudVendor + Sized {
    /// One-sentence description shown by `lers dns list`.
    const DESCRIPTION: &'static str;
    /// Other kind names that configurations can use for the provider.
    const ALIASES: &'static [&'static str] = &[];
    /// The settings of [`Config`](Self::Config), in the order of its fields, as `lers dns info`
    /// shows them.
    const FIELDS: &'static [FieldSpec];
    /// The configuration of an instance, deserialized from a
    /// [`ProviderConfig`](crate::ProviderConfig). It keeps credentials in
    /// [`SecretString`](secrecy::SecretString) fields, so that its `Debug` output hides them.
    type Config: DeserializeOwned + Debug + Send + Sync;
    /// The transport that sends the requests of the vendor.
    type Transport: HttpTransport;

    /// Checks `config` and creates a vendor that sends its requests through `transport`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Invalid`] if a setting cannot be used in a request.
    fn new(config: Self::Config, transport: Self::Transport) -> Result<Self, ConfigError>;

    /// Returns the configuration.
    fn config(&self) -> &Self::Config;

    /// Returns the timeout of a single API request that `config` sets.
    fn request_timeout(config: &Self::Config) -> Duration;
}

/// The zone that holds a record name.
#[derive(Clone, Debug)]
pub struct ZoneMatch<Z> {
    /// Apex of the zone, if known; a vendor whose records are named relative to the zone must
    /// know it.
    pub(crate) apex: Option<Fqdn>,
    /// The vendor's handle of the zone.
    pub(crate) zone: Z,
}

impl<Z> ZoneMatch<Z> {
    /// Returns the name of the record `fqdn` in this zone, as the API of `V` writes it.
    pub(crate) fn record_name<V: CloudVendor>(&self, fqdn: &Fqdn) -> Result<String, VendorError> {
        V::RECORD_NAME_STYLE
            .record_name(fqdn, self.apex.as_ref())
            .ok_or_else(|| {
                VendorError::provider(
                    V::KIND,
                    match &self.apex {
                        Some(apex) => format!("`{fqdn}` is not in the zone `{apex}`"),
                        None => format!("the apex of the zone that holds `{fqdn}` is unknown"),
                    },
                )
            })
    }
}

/// Checks `config` and creates a vendor of the kind `V::KIND` that sends its requests through
/// `transport`.
pub(crate) fn build<V: ConfigurableVendor>(
    config: V::Config,
    transport: V::Transport,
) -> Result<V, DnsError> {
    V::new(config, transport).map_err(|source| DnsError::InvalidConfig {
        kind: V::KIND.to_owned(),
        source: Box::new(source),
    })
}

/// Checks `config` and creates a vendor of the kind `V::KIND` that connects with a
/// [`ReqwestTransport`], through the proxy of `options` if it names one.
pub(crate) fn connect<V: ConfigurableVendor<Transport = ReqwestTransport>>(
    config: V::Config,
    options: &ProviderOptions,
) -> Result<V, DnsError> {
    let transport = default_transport(V::KIND, V::request_timeout(&config), options)?;
    build(config, transport)
}

/// Returns the propagation settings of a provider whose records have the TTL `ttl`, and whose
/// configuration may set the propagation timeout in seconds.
pub(crate) fn propagation(ttl: u32, timeout_secs: Option<u64>) -> Propagation {
    let defaults = Propagation::default();
    Propagation {
        timeout: timeout_secs.map_or(defaults.timeout, Duration::from_secs),
        ttl,
        ..defaults
    }
}
