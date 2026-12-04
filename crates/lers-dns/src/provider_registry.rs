use std::collections::BTreeMap;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::dns_error::DnsError;
use crate::dns_provider::DnsProvider;
use crate::dyn_dns_provider::DynDnsProvider;

/// DNS provider that [`ProviderRegistry`] can build by name from configuration.
#[diagnostic::on_unimplemented(
    message = "`{Self}` 没有实现 `ConfigurableProvider`，不能注册到 `ProviderRegistry` / `{Self}` cannot be built from configuration",
    note = "声明 `KIND`、`DESCRIPTION` 与可反序列化的 `Config` 类型，并实现 `from_config` / declare `KIND`, `DESCRIPTION`, a deserializable `Config` and implement `from_config`"
)]
pub trait ConfigurableProvider: DnsProvider + Sized + 'static {
    /// Kind name that config files use to refer to this provider, e.g. `exec`.
    const KIND: &'static str;
    /// One-sentence description shown by `lers dns list`.
    const DESCRIPTION: &'static str;
    /// Explicit config struct for this provider.
    type Config: DeserializeOwned;

    /// Builds an instance from its config.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::InvalidConfig`] or [`DnsError::Provider`] if a config value is invalid.
    fn from_config(config: Self::Config) -> Result<Self, DnsError>;
}

/// Description of one provider kind in the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderInfo {
    /// Provider kind name.
    pub kind: &'static str,
    /// One-sentence description.
    pub description: &'static str,
}

#[derive(Clone, Copy, Debug)]
struct ProviderFactory {
    description: &'static str,
    build: fn(serde_json::Value) -> Result<DynDnsProvider, DnsError>,
}

/// Registry that builds DNS provider instances by name and config.
///
/// The registry holds no credentials itself, and one provider kind can be built any number of
/// times with different configs, which makes it a natural fit for multi-tenant setups.
#[derive(Clone, Debug, Default)]
pub struct ProviderRegistry {
    factories: BTreeMap<&'static str, ProviderFactory>,
}

impl ProviderRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a registry with every built-in provider compiled into this build.
    #[must_use]
    pub fn with_builtin_providers() -> Self {
        let registry = Self::new();
        #[cfg(feature = "provider-memory")]
        let registry = registry.register::<crate::memory_dns_provider::MemoryDnsProvider>();
        #[cfg(feature = "provider-exec")]
        let registry = registry.register::<crate::exec_dns_provider::ExecDnsProvider>();
        registry
    }

    /// Registers a provider kind; registering the same kind again replaces the previous factory.
    #[must_use]
    pub fn register<P: ConfigurableProvider>(mut self) -> Self {
        self.factories.insert(
            P::KIND,
            ProviderFactory {
                description: P::DESCRIPTION,
                build: build_provider::<P>,
            },
        );
        self
    }

    /// Returns `true` if `kind` is registered.
    #[must_use]
    pub fn contains(&self, kind: &str) -> bool {
        self.factories.contains_key(kind)
    }

    /// Iterates over the registered providers in name order.
    pub fn providers(&self) -> impl Iterator<Item = ProviderInfo> + use<'_> {
        self.factories.iter().map(|(&kind, factory)| ProviderInfo {
            kind,
            description: factory.description,
        })
    }

    /// Builds an instance from any serializable config value.
    ///
    /// The value can be a `serde_json::Value`, a `toml::Table` or a struct.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::UnknownProvider`] if `kind` is not registered, and
    /// [`DnsError::InvalidConfig`] if the config cannot be deserialized into the provider's
    /// `Config`.
    pub fn build(&self, kind: &str, config: impl Serialize) -> Result<DynDnsProvider, DnsError> {
        let Some(factory) = self.factories.get(kind) else {
            return Err(DnsError::UnknownProvider {
                kind: kind.to_owned(),
            });
        };
        let value = serde_json::to_value(config).map_err(|source| DnsError::InvalidConfig {
            kind: kind.to_owned(),
            source,
        })?;
        (factory.build)(value)
    }
}

fn build_provider<P: ConfigurableProvider>(
    config: serde_json::Value,
) -> Result<DynDnsProvider, DnsError> {
    let config: P::Config =
        serde_json::from_value(config).map_err(|source| DnsError::InvalidConfig {
            kind: P::KIND.to_owned(),
            source,
        })?;
    Ok(DynDnsProvider::new(P::from_config(config)?))
}
