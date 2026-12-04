use lers_proto::{Dns01TxtValue, Fqdn};

use crate::concurrency_policy::ConcurrencyPolicy;
use crate::dns_error::DnsError;
use crate::propagation::Propagation;

/// DNS-01 provider contract.
///
/// Implementors can write `async fn present(...)` directly; the returned future must be `Send` so
/// that it can run on a multi-threaded runtime and in the cancellation-safe cleanup reaper.
/// Credentials must be injected explicitly through the implementor's own `Config` struct; reading
/// environment variables inside the library is not allowed.
#[diagnostic::on_unimplemented(
    message = "`{Self}` 没有实现 `lers_dns::DnsProvider` / `{Self}` is not a lers DNS-01 provider",
    label = "这里需要一个 DNS-01 提供商 / a DNS-01 provider is required here",
    note = "实现 `name`、`present` 与 `cleanup`，凭据通过显式 Config 注入 / implement `name`, `present` and `cleanup`, injecting credentials through an explicit config struct",
    note = "如需按名称动态构造，再实现 `ConfigurableProvider` 并注册到 `ProviderRegistry` / implement `ConfigurableProvider` to build it by name from `ProviderRegistry`"
)]
pub trait DnsProvider: Send + Sync {
    /// Returns the provider kind name, used in logs and error messages.
    fn name(&self) -> &str;

    /// Returns the concurrency policy this provider requires, fully parallel by default.
    fn concurrency_policy(&self) -> ConcurrencyPolicy {
        ConcurrencyPolicy::Parallel
    }

    /// Returns propagation metadata, by default a 120-second timeout with 2-second polling.
    fn propagation(&self) -> Propagation {
        Propagation::default()
    }

    /// Publishes a TXT record.
    ///
    /// The same FQDN may hold several values at once (a wildcard and its base domain share the
    /// record name), so implementations must append rather than overwrite.
    fn present(
        &self,
        fqdn: &Fqdn,
        value: &Dns01TxtValue,
    ) -> impl Future<Output = Result<(), DnsError>> + Send;

    /// Deletes the TXT record that matches `value`, leaving any other values in place.
    fn cleanup(
        &self,
        fqdn: &Fqdn,
        value: &Dns01TxtValue,
    ) -> impl Future<Output = Result<(), DnsError>> + Send;
}
