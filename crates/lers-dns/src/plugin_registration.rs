/// Declares the built-in providers, one line each:
///
/// ```text
/// "provider-cloudflare" => dns_provider_cloudflare::{CloudflareDnsProvider, CloudflareDnsConfig},
/// ```
///
/// Each line names the Cargo feature that compiles the provider, the module that defines it, its
/// [`ConfigurableProvider`](crate::ConfigurableProvider) type and its `Config` type. With the
/// feature on, the line re-exports both types from the crate root and registers the provider in
/// [`ProviderRegistry::with_builtin_providers`](crate::ProviderRegistry::with_builtin_providers),
/// and the tests check that the provider's
/// [`FIELDS`](crate::ConfigurableProvider::FIELDS) describe its `Config` type.
///
/// The modules stay plain `mod` items next to the invocation, because rustfmt does not format
/// modules declared inside a macro.
macro_rules! register_plugins {
    ($($feature:literal => $module:ident::{$provider:ident, $config:ident}),+ $(,)?) => {
        $(
            #[cfg(feature = $feature)]
            pub use $module::{$config, $provider};
        )+

        /// Registers every built-in provider compiled into this build.
        pub(crate) fn register_builtin_providers(
            registry: $crate::ProviderRegistry,
        ) -> $crate::ProviderRegistry {
            $(
                #[cfg(feature = $feature)]
                let registry = registry.register::<$provider>();
            )+
            registry
        }

        #[cfg(test)]
        #[test]
        fn builtin_providers_describe_their_settings() {
            $(
                #[cfg(feature = $feature)]
                $crate::field_spec::assert_describes_config::<$config>(
                    <$provider as $crate::ConfigurableProvider>::KIND,
                    <$provider as $crate::ConfigurableProvider>::FIELDS,
                );
            )+
        }
    };
}

pub(crate) use register_plugins;
