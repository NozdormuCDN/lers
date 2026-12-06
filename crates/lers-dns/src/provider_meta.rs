use crate::field_spec::FieldSpec;
use crate::provider_registry::ConfigurableProvider;

/// What a [`ProviderRegistry`](crate::ProviderRegistry) knows about one provider kind, from the
/// provider's [`ConfigurableProvider`] implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProviderMeta {
    /// Kind name that configurations use for the provider, such as `cloudflare`.
    pub kind: &'static str,
    /// Other names that configurations can use for the kind, such as the names that other ACME
    /// clients use for it.
    pub aliases: &'static [&'static str],
    /// One-sentence description.
    pub description: &'static str,
    /// The settings of the provider's configuration, in the order of its `Config` type; empty if
    /// the provider does not describe them.
    pub fields: &'static [FieldSpec],
}

impl ProviderMeta {
    /// Returns the description of the provider `P`.
    pub(crate) const fn of<P: ConfigurableProvider>() -> Self {
        Self {
            kind: P::KIND,
            aliases: P::ALIASES,
            description: P::DESCRIPTION,
            fields: P::FIELDS,
        }
    }
}
