use std::collections::BTreeMap;

use serde::de::DeserializeOwned;

use crate::dns_error::DnsError;
use crate::dns_provider::DnsProvider;
use crate::dyn_dns_provider::DynDnsProvider;
use crate::field_spec::FieldSpec;
use crate::provider_config::ProviderConfig;
use crate::provider_meta::ProviderMeta;
use crate::provider_options::ProviderOptions;

/// DNS provider that [`ProviderRegistry`] can build by name from configuration.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be built from configuration by a `ProviderRegistry`",
    note = "declare `KIND`, `DESCRIPTION` and a deserializable `Config`, and implement `from_config`"
)]
pub trait ConfigurableProvider: DnsProvider + Sized + 'static {
    /// Kind name that config files use to refer to this provider, e.g. `exec`.
    const KIND: &'static str;
    /// One-sentence description shown by `lers dns list`.
    const DESCRIPTION: &'static str;
    /// Other kind names that configurations can use for this provider, such as the names that
    /// other ACME clients use for it. A kind name takes precedence over an alias of the same name.
    const ALIASES: &'static [&'static str] = &[];
    /// The settings of [`Config`](Self::Config), in the order of its fields, as `lers dns info`
    /// shows them; empty if the provider does not describe them.
    const FIELDS: &'static [FieldSpec] = &[];
    /// Explicit config struct for this provider, deserialized from a [`ProviderConfig`].
    ///
    /// Keep credentials in [`SecretString`](secrecy::SecretString) fields. No field name may end
    /// in `_file`: such keys are file references (see
    /// [`ProviderConfig::resolve_file_references`]).
    type Config: DeserializeOwned;

    /// Builds an instance from its config and the options that all instances share, such as the
    /// proxy of a provider that calls a cloud API.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::InvalidConfig`] or [`DnsError::Provider`] if a config value is invalid.
    fn from_config(config: Self::Config, options: &ProviderOptions) -> Result<Self, DnsError>;
}

#[derive(Clone, Copy, Debug)]
struct ProviderFactory {
    meta: ProviderMeta,
    build: fn(&ProviderConfig, &ProviderOptions) -> Result<DynDnsProvider, DnsError>,
}

/// Registry that builds DNS provider instances by name and config.
///
/// The registry holds no credentials itself, and one provider kind can be built any number of
/// times with different configs, which makes it a natural fit for multi-tenant setups.
#[derive(Clone, Debug, Default)]
pub struct ProviderRegistry {
    factories: BTreeMap<&'static str, ProviderFactory>,
    /// The kind of each alias.
    aliases: BTreeMap<&'static str, &'static str>,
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
        crate::register_builtin_providers(Self::new())
    }

    /// Registers a provider kind and its aliases; registering the same kind again replaces the
    /// previous provider and its aliases.
    #[must_use]
    pub fn register<P: ConfigurableProvider>(mut self) -> Self {
        self.aliases.retain(|_, kind| *kind != P::KIND);
        for &alias in P::ALIASES {
            self.aliases.insert(alias, P::KIND);
        }
        self.factories.insert(
            P::KIND,
            ProviderFactory {
                meta: ProviderMeta::of::<P>(),
                build: build_provider::<P>,
            },
        );
        self
    }

    /// Returns `true` if `kind` is a registered kind or an alias of one.
    #[must_use]
    pub fn contains(&self, kind: &str) -> bool {
        self.factory(kind).is_some()
    }

    /// Returns the description of the provider that `kind`, a kind name or an alias, refers to.
    #[must_use]
    pub fn meta(&self, kind: &str) -> Option<ProviderMeta> {
        self.factory(kind).map(|factory| factory.meta)
    }

    /// Iterates over the registered providers in kind name order.
    pub fn providers(&self) -> impl Iterator<Item = ProviderMeta> + use<'_> {
        self.factories.values().map(|factory| factory.meta)
    }

    /// Builds an instance of `kind`, a kind name or an alias, from its configuration and the
    /// options that all instances share.
    ///
    /// The configuration is deserialized straight into the provider's `Config` type, which keeps
    /// its own copy of each credential. File references are left as they are: this method never
    /// reads files. For a configuration from a trusted source, call
    /// [`ProviderConfig::resolve_file_references`] first.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::UnknownProvider`] if `kind` is neither a registered kind nor an alias
    /// of one, and [`DnsError::InvalidConfig`] if the configuration does not fit the provider's
    /// `Config`. The provider's [`from_config`](ConfigurableProvider::from_config) may return
    /// other errors.
    pub fn build(
        &self,
        kind: &str,
        config: &ProviderConfig,
        options: &ProviderOptions,
    ) -> Result<DynDnsProvider, DnsError> {
        let Some(factory) = self.factory(kind) else {
            return Err(DnsError::UnknownProvider {
                kind: kind.to_owned(),
            });
        };
        (factory.build)(config, options)
    }

    /// Returns the factory of `kind`, a kind name or an alias.
    fn factory(&self, kind: &str) -> Option<&ProviderFactory> {
        self.factories.get(kind).or_else(|| {
            self.aliases
                .get(kind)
                .and_then(|kind| self.factories.get(kind))
        })
    }
}

fn build_provider<P: ConfigurableProvider>(
    config: &ProviderConfig,
    options: &ProviderOptions,
) -> Result<DynDnsProvider, DnsError> {
    let config: P::Config = config.parse().map_err(|source| DnsError::InvalidConfig {
        kind: P::KIND.to_owned(),
        source: Box::new(source),
    })?;
    Ok(DynDnsProvider::new(P::from_config(config, options)?))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::future;

    use lers_proto::{Dns01TxtValue, Fqdn};
    use serde::Deserialize;

    use super::*;

    /// Configuration without settings.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NoSettings {}

    /// Declares a provider that publishes nothing.
    macro_rules! test_provider {
        ($name:ident, $kind:literal, $description:literal, [$($alias:literal),*]) => {
            struct $name;

            impl DnsProvider for $name {
                fn name(&self) -> &str {
                    $description
                }

                fn present(
                    &self,
                    _: &Fqdn,
                    _: &Dns01TxtValue,
                ) -> impl Future<Output = Result<(), DnsError>> + Send {
                    future::ready(Ok(()))
                }

                fn cleanup(
                    &self,
                    _: &Fqdn,
                    _: &Dns01TxtValue,
                ) -> impl Future<Output = Result<(), DnsError>> + Send {
                    future::ready(Ok(()))
                }
            }

            impl ConfigurableProvider for $name {
                const KIND: &'static str = $kind;
                const DESCRIPTION: &'static str = $description;
                const ALIASES: &'static [&'static str] = &[$($alias),*];
                type Config = NoSettings;

                fn from_config(_: NoSettings, _: &ProviderOptions) -> Result<Self, DnsError> {
                    Ok(Self)
                }
            }
        };
    }

    test_provider!(First, "first", "first provider", ["one", "uno"]);
    test_provider!(Replacement, "first", "replacement of the first", ["un"]);
    test_provider!(Uno, "uno", "provider whose kind is an alias", []);

    fn build(registry: &ProviderRegistry, kind: &str) -> Result<DynDnsProvider, DnsError> {
        registry.build(
            kind,
            &ProviderConfig::default(),
            &ProviderOptions::default(),
        )
    }

    #[test]
    fn aliases_refer_to_their_kind() {
        let registry = ProviderRegistry::new().register::<First>();
        for kind in ["first", "one", "uno"] {
            assert!(registry.contains(kind), "{kind}");
            assert_eq!(registry.meta(kind).map(|meta| meta.kind), Some("first"));
            let provider =
                build(&registry, kind).expect("an alias builds the provider of its kind");
            assert_eq!(provider.name(), "first provider");
        }
        let kinds: Vec<&str> = registry.providers().map(|meta| meta.kind).collect();
        assert_eq!(kinds, ["first"], "aliases are not listed as kinds");

        assert!(!registry.contains("two"));
        assert_eq!(registry.meta("two"), None);
        let error = build(&registry, "two").expect_err("an unknown name is rejected");
        assert!(
            matches!(&error, DnsError::UnknownProvider { kind } if kind == "two"),
            "{error}"
        );
    }

    #[test]
    fn registering_a_kind_again_replaces_its_aliases() {
        let registry = ProviderRegistry::new()
            .register::<First>()
            .register::<Replacement>();
        assert!(!registry.contains("one") && !registry.contains("uno"));
        let provider = build(&registry, "un").expect("the new alias builds the replacement");
        assert_eq!(provider.name(), "replacement of the first");
    }

    #[test]
    fn kind_names_take_precedence_over_aliases() {
        let registry = ProviderRegistry::new()
            .register::<First>()
            .register::<Uno>();
        assert_eq!(registry.meta("uno").map(|meta| meta.kind), Some("uno"));
        assert_eq!(registry.meta("one").map(|meta| meta.kind), Some("first"));
    }

    #[test]
    fn builtin_kinds_and_aliases_are_distinct_names() {
        let registry = ProviderRegistry::with_builtin_providers();
        let mut names = BTreeSet::new();
        for meta in registry.providers() {
            for name in std::iter::once(meta.kind).chain(meta.aliases.iter().copied()) {
                assert!(names.insert(name), "`{name}` names two providers");
                assert_eq!(registry.meta(name), Some(meta), "{name}");
            }
        }
    }
}
