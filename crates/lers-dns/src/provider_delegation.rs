/// Implements [`DnsProvider`](crate::DnsProvider) for a public provider type by delegating every
/// method to the engine in its field `engine`.
///
/// The provider type takes one type parameter, its [`HttpTransport`](lers_http::HttpTransport),
/// as `CloudflareDnsProvider<T>` does:
///
/// ```text
/// delegate_dns_provider!(CloudflareDnsProvider);
/// ```
macro_rules! delegate_dns_provider {
    ($provider:ident) => {
        impl<T: lers_http::HttpTransport> $crate::dns_provider::DnsProvider for $provider<T> {
            fn name(&self) -> &str {
                $crate::dns_provider::DnsProvider::name(&self.engine)
            }

            fn concurrency_policy(&self) -> $crate::concurrency_policy::ConcurrencyPolicy {
                $crate::dns_provider::DnsProvider::concurrency_policy(&self.engine)
            }

            fn propagation(&self) -> $crate::propagation::Propagation {
                $crate::dns_provider::DnsProvider::propagation(&self.engine)
            }

            fn present(
                &self,
                fqdn: &lers_proto::Fqdn,
                value: &lers_proto::Dns01TxtValue,
            ) -> impl Future<Output = Result<(), $crate::dns_error::DnsError>> + Send {
                $crate::dns_provider::DnsProvider::present(&self.engine, fqdn, value)
            }

            fn cleanup(
                &self,
                fqdn: &lers_proto::Fqdn,
                value: &lers_proto::Dns01TxtValue,
            ) -> impl Future<Output = Result<(), $crate::dns_error::DnsError>> + Send {
                $crate::dns_provider::DnsProvider::cleanup(&self.engine, fqdn, value)
            }
        }
    };
}

pub(crate) use delegate_dns_provider;
