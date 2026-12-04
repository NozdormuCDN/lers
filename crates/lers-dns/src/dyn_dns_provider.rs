use std::fmt::{self, Debug, Formatter};
use std::pin::Pin;
use std::sync::Arc;

use lers_proto::{Dns01TxtValue, Fqdn};

use crate::concurrency_policy::ConcurrencyPolicy;
use crate::dns_error::DnsError;
use crate::dns_provider::DnsProvider;
use crate::propagation::Propagation;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Object-safe version of [`DnsProvider`], visible only within this crate.
trait ErasedDnsProvider: Send + Sync {
    fn name(&self) -> &str;
    fn concurrency_policy(&self) -> ConcurrencyPolicy;
    fn propagation(&self) -> Propagation;
    fn present<'a>(
        &'a self,
        fqdn: &'a Fqdn,
        value: &'a Dns01TxtValue,
    ) -> BoxFuture<'a, Result<(), DnsError>>;
    fn cleanup<'a>(
        &'a self,
        fqdn: &'a Fqdn,
        value: &'a Dns01TxtValue,
    ) -> BoxFuture<'a, Result<(), DnsError>>;
}

impl<P: DnsProvider> ErasedDnsProvider for P {
    fn name(&self) -> &str {
        DnsProvider::name(self)
    }

    fn concurrency_policy(&self) -> ConcurrencyPolicy {
        DnsProvider::concurrency_policy(self)
    }

    fn propagation(&self) -> Propagation {
        DnsProvider::propagation(self)
    }

    fn present<'a>(
        &'a self,
        fqdn: &'a Fqdn,
        value: &'a Dns01TxtValue,
    ) -> BoxFuture<'a, Result<(), DnsError>> {
        Box::pin(DnsProvider::present(self, fqdn, value))
    }

    fn cleanup<'a>(
        &'a self,
        fqdn: &'a Fqdn,
        value: &'a Dns01TxtValue,
    ) -> BoxFuture<'a, Result<(), DnsError>> {
        Box::pin(DnsProvider::cleanup(self, fqdn, value))
    }
}

/// Type-erased DNS provider handle.
///
/// Cloning only bumps a reference count; a cleanup task can keep a clone and finish cleaning up
/// after the original caller has been canceled.
#[derive(Clone)]
pub struct DynDnsProvider(Arc<dyn ErasedDnsProvider>);

impl DynDnsProvider {
    /// Erases the concrete provider type.
    #[must_use]
    pub fn new<P: DnsProvider + 'static>(provider: P) -> Self {
        Self(Arc::new(provider))
    }

    /// Returns the provider kind name.
    #[must_use]
    pub fn name(&self) -> &str {
        self.0.name()
    }

    /// Returns the concurrency policy.
    #[must_use]
    pub fn concurrency_policy(&self) -> ConcurrencyPolicy {
        self.0.concurrency_policy()
    }

    /// Returns the propagation metadata.
    #[must_use]
    pub fn propagation(&self) -> Propagation {
        self.0.propagation()
    }

    /// Publishes a TXT record.
    ///
    /// # Errors
    ///
    /// Passes through any error from the underlying provider.
    pub async fn present(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), DnsError> {
        self.0.present(fqdn, value).await
    }

    /// Deletes a TXT record.
    ///
    /// # Errors
    ///
    /// Passes through any error from the underlying provider.
    pub async fn cleanup(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), DnsError> {
        self.0.cleanup(fqdn, value).await
    }
}

impl Debug for DynDnsProvider {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DynDnsProvider").field(&self.name()).finish()
    }
}
