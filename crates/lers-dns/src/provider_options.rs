#[cfg(any(
    feature = "provider-cloudflare",
    feature = "provider-alidns",
    feature = "provider-dnspod",
    feature = "provider-route53"
))]
use lers_http::Proxy;

/// Settings that all the providers built by a [`ProviderRegistry`](crate::ProviderRegistry)
/// share, unlike the configuration of each instance.
#[derive(Clone, Debug, Default)]
pub struct ProviderOptions {
    /// Proxy for the API requests of the providers that call a cloud API, such as Cloudflare;
    /// without one, they connect directly. Present with any of the cloud provider features.
    #[cfg(any(
        feature = "provider-cloudflare",
        feature = "provider-alidns",
        feature = "provider-dnspod",
        feature = "provider-route53"
    ))]
    pub proxy: Option<Proxy>,
}
