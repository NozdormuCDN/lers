//! The engine of the providers whose API keeps each TXT value of a name in a record of its own.

use std::fmt::{self, Debug, Formatter};

use lers_http::ReqwestTransport;
use lers_proto::{Dns01TxtValue, Fqdn};

use crate::cloud_api::txt_matches;
use crate::cloud_vendor::{self, CloudVendor, ConfigurableVendor};
use crate::created_records::CreatedRecords;
use crate::dns_error::DnsError;
use crate::dns_provider::DnsProvider;
use crate::field_spec::FieldSpec;
use crate::propagation::Propagation;
use crate::provider_options::ProviderOptions;
use crate::provider_registry::ConfigurableProvider;
use crate::vendor_error::{VendorError, VendorErrorKind};
use crate::zone_cache::ZoneCache;

/// The `propagation_timeout_secs` setting of the providers on this engine, which wait only until
/// the authoritative name servers serve a new record.
pub(crate) const PROPAGATION_TIMEOUT_SECS: FieldSpec = FieldSpec::optional(
    "propagation_timeout_secs",
    "Maximum time, in seconds, to wait until every authoritative name server of the zone serves \
     the record",
)
.with_default("120");

/// The requests of an API that keeps each TXT value of a name in a record of its own, which it
/// creates and deletes one at a time.
///
/// The requests name a record twice: `fqdn` is its full name, and `name` is that name as the API
/// writes it, in the [`RECORD_NAME_STYLE`](CloudVendor::RECORD_NAME_STYLE) of the vendor.
pub trait CrudVendor: CloudVendor {
    /// The vendor's handle of a record, such as its ID.
    type Record: Send + Sync;

    /// Creates a TXT record named `fqdn` in `zone` that holds `value`, and returns its handle.
    ///
    /// Fails with an error of kind [`VendorErrorKind::Conflict`] if the record exists already.
    fn create_txt(
        &self,
        zone: &Self::Zone,
        fqdn: &Fqdn,
        name: &str,
        value: &Dns01TxtValue,
    ) -> impl Future<Output = Result<Self::Record, VendorError>> + Send;

    /// Lists the TXT records named `fqdn` in `zone`.
    fn list_txt(
        &self,
        zone: &Self::Zone,
        fqdn: &Fqdn,
        name: &str,
    ) -> impl Future<Output = Result<Vec<TxtRecord<Self::Record>>, VendorError>> + Send;

    /// Deletes the record `record` of `zone`.
    ///
    /// Fails with an error of kind [`VendorErrorKind::NotFound`] if the record does not exist.
    fn delete_txt(
        &self,
        zone: &Self::Zone,
        record: &Self::Record,
    ) -> impl Future<Output = Result<(), VendorError>> + Send;
}

/// A TXT record, as the vendor lists it.
#[derive(Debug)]
pub struct TxtRecord<R> {
    /// The vendor's handle of the record.
    pub(crate) record: R,
    /// The text of the record as the vendor reports it, in double quotes or not.
    pub(crate) content: String,
}

/// The engine of the providers whose API keeps each TXT value of a name in a record of its own,
/// which it creates and deletes one at a time. Such a provider, like `CloudflareDnsProvider`, is
/// an alias of this type over the vendor that sends its requests.
///
/// Presenting a value finds the zone of the record name, which is kept for a while, and creates
/// a record that holds the value; a record that exists already counts as created. The handle of
/// a new record is kept until cleanup, which deletes the record by it, because the list APIs of
/// some vendors show a new record only after a delay. Without a handle, for example after a
/// restart, cleanup lists the records of the name and deletes those that hold its value. A
/// record that is gone already counts as deleted, so cleanup can run again. When the vendor
/// answers a creation or a listing with not found, the next request looks the zone up again.
///
/// Present with any provider on this engine, such as `provider-cloudflare`.
pub struct CrudProvider<V: CrudVendor> {
    vendor: V,
    zones: ZoneCache<V::Zone>,
    created: CreatedRecords<(V::Zone, V::Record)>,
}

impl<V: CrudVendor + ConfigurableVendor> CrudProvider<V> {
    /// Creates a provider that sends its requests through `transport`.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::InvalidConfig`] if a setting cannot be used in a request.
    pub fn with_transport(config: V::Config, transport: V::Transport) -> Result<Self, DnsError> {
        cloud_vendor::build(config, transport).map(Self::from_vendor)
    }
}

impl<V: CrudVendor + ConfigurableVendor<Transport = ReqwestTransport>> CrudProvider<V> {
    /// Creates a provider that connects with a [`ReqwestTransport`], through the proxy of
    /// `options` if it names one.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::InvalidConfig`] if a setting cannot be used in a request, and
    /// [`DnsError::Transport`] if the transport cannot be set up.
    pub fn new(config: V::Config, options: &ProviderOptions) -> Result<Self, DnsError> {
        cloud_vendor::connect(config, options).map(Self::from_vendor)
    }
}

impl<V: CrudVendor> CrudProvider<V> {
    /// Creates a provider that sends its requests through `vendor`.
    pub(crate) fn from_vendor(vendor: V) -> Self {
        Self {
            vendor,
            zones: ZoneCache::default(),
            created: CreatedRecords::default(),
        }
    }

    /// Creates a TXT record that holds `value`.
    async fn add(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), VendorError> {
        let zone = self.zones.zone(&self.vendor, fqdn).await?;
        let name = zone.record_name::<V>(fqdn)?;
        match self.vendor.create_txt(&zone.zone, fqdn, &name, value).await {
            Ok(record) => {
                self.created.insert(fqdn, value, (zone.zone, record));
                Ok(())
            }
            // The value is already published, for example by an earlier attempt whose answer
            // was lost; cleanup will find the record by its value.
            Err(error) if error.kind() == VendorErrorKind::Conflict => Ok(()),
            Err(error) => Err(self.zones.zone_error(fqdn, error)),
        }
    }

    /// Deletes the TXT records that hold `value`.
    async fn remove(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), VendorError> {
        if let Some((zone, record)) = self.created.take(fqdn, value) {
            let result = self.delete(&zone, &record).await;
            if result.is_err() {
                self.created.insert(fqdn, value, (zone, record));
            }
            return result;
        }
        let zone = self.zones.zone(&self.vendor, fqdn).await?;
        let name = zone.record_name::<V>(fqdn)?;
        let records = self
            .vendor
            .list_txt(&zone.zone, fqdn, &name)
            .await
            .map_err(|error| self.zones.zone_error(fqdn, error))?;
        for record in records {
            if txt_matches(&record.content, value) {
                self.delete(&zone.zone, &record.record).await?;
            }
        }
        Ok(())
    }

    /// Deletes one record; a record that no longer exists counts as deleted.
    async fn delete(&self, zone: &V::Zone, record: &V::Record) -> Result<(), VendorError> {
        match self.vendor.delete_txt(zone, record).await {
            Err(error) if error.kind() == VendorErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

impl<V: CrudVendor> DnsProvider for CrudProvider<V> {
    fn name(&self) -> &str {
        V::KIND
    }

    fn propagation(&self) -> Propagation {
        self.vendor.propagation()
    }

    async fn present(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), DnsError> {
        self.add(fqdn, value)
            .await
            .map_err(|error| error.into_dns_error(V::KIND))
    }

    async fn cleanup(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), DnsError> {
        self.remove(fqdn, value)
            .await
            .map_err(|error| error.into_dns_error(V::KIND))
    }
}

impl<V> ConfigurableProvider for CrudProvider<V>
where
    V: CrudVendor + ConfigurableVendor<Transport = ReqwestTransport> + 'static,
{
    const KIND: &'static str = V::KIND;
    const DESCRIPTION: &'static str = V::DESCRIPTION;
    const ALIASES: &'static [&'static str] = V::ALIASES;
    const FIELDS: &'static [FieldSpec] = V::FIELDS;
    type Config = V::Config;

    fn from_config(config: V::Config, options: &ProviderOptions) -> Result<Self, DnsError> {
        Self::new(config, options)
    }
}

/// Shows the provider kind and the configuration, whose credentials stay hidden.
impl<V: CrudVendor + ConfigurableVendor> Debug for CrudProvider<V> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CrudProvider")
            .field("kind", &V::KIND)
            .field("config", self.vendor.config())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::future;
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::time::Duration;

    use super::*;
    use crate::cloud_vendor::ZoneMatch;
    use crate::record_name_style::RecordNameStyle;

    /// What the fake vendor's account holds and what it was asked.
    #[derive(Debug, Default)]
    struct Account {
        /// The apexes of the zones in the account.
        zones: Vec<Fqdn>,
        /// The records by ID: zone, name and content.
        records: BTreeMap<u32, (String, String, String)>,
        next_id: u32,
        /// The calls so far, such as `create _acme-challenge`.
        calls: Vec<String>,
        /// Failures of the next calls of an operation, such as `delete`.
        failures: VecDeque<(&'static str, VendorErrorKind)>,
    }

    /// Vendor that keeps its records in memory and names them relative to the zone.
    #[derive(Debug, Default)]
    struct FakeVendor {
        account: Mutex<Account>,
    }

    impl FakeVendor {
        fn with_zones(zones: &[&str]) -> Self {
            let vendor = Self::default();
            vendor.account().zones = zones.iter().map(|zone| fqdn(zone)).collect();
            vendor
        }

        fn account(&self) -> MutexGuard<'_, Account> {
            self.account.lock().unwrap_or_else(PoisonError::into_inner)
        }

        /// Records the call `call` of `operation`, and fails it if a failure is scheduled.
        fn call(&self, operation: &'static str, call: String) -> Result<(), VendorError> {
            let mut account = self.account();
            account.calls.push(call);
            if account
                .failures
                .front()
                .is_some_and(|(failing, _)| *failing == operation)
                && let Some((_, kind)) = account.failures.pop_front()
            {
                return Err(VendorError::api(kind, 400, "Scripted", operation));
            }
            Ok(())
        }
    }

    impl CloudVendor for FakeVendor {
        const KIND: &'static str = "fake";
        const RECORD_NAME_STYLE: RecordNameStyle =
            RecordNameStyle::RelativeToZone { apex_marker: "@" };
        type Zone = String;

        fn propagation(&self) -> Propagation {
            Propagation::default()
        }

        fn find_zone(
            &self,
            _: &Fqdn,
            candidates: &[Fqdn],
        ) -> impl Future<Output = Result<Option<ZoneMatch<String>>, VendorError>> + Send {
            future::ready(self.call("find_zone", "find_zone".to_owned()).map(|()| {
                let account = self.account();
                candidates
                    .iter()
                    .find(|candidate| account.zones.contains(candidate))
                    .map(|apex| ZoneMatch {
                        apex: Some(apex.clone()),
                        zone: apex.without_trailing_dot().to_owned(),
                    })
            }))
        }
    }

    impl CrudVendor for FakeVendor {
        type Record = u32;

        fn create_txt(
            &self,
            zone: &String,
            _: &Fqdn,
            name: &str,
            value: &Dns01TxtValue,
        ) -> impl Future<Output = Result<u32, VendorError>> + Send {
            future::ready(self.call("create", format!("create {name}")).map(|()| {
                let mut account = self.account();
                account.next_id += 1;
                let id = account.next_id;
                let record = (zone.clone(), name.to_owned(), format!("\"{value}\""));
                account.records.insert(id, record);
                id
            }))
        }

        fn list_txt(
            &self,
            zone: &String,
            _: &Fqdn,
            name: &str,
        ) -> impl Future<Output = Result<Vec<TxtRecord<u32>>, VendorError>> + Send {
            future::ready(self.call("list", format!("list {name}")).map(|()| {
                self.account()
                    .records
                    .iter()
                    .filter(|(_, (in_zone, named, _))| in_zone == zone && named == name)
                    .map(|(&record, (_, _, content))| TxtRecord {
                        record,
                        content: content.clone(),
                    })
                    .collect()
            }))
        }

        fn delete_txt(
            &self,
            _: &String,
            record: &u32,
        ) -> impl Future<Output = Result<(), VendorError>> + Send {
            let result = self
                .call("delete", format!("delete {record}"))
                .and_then(|()| match self.account().records.remove(record) {
                    Some(_) => Ok(()),
                    None => Err(VendorError::api(
                        VendorErrorKind::NotFound,
                        404,
                        "NoRecord",
                        "gone",
                    )),
                });
            future::ready(result)
        }
    }

    fn fqdn(name: &str) -> Fqdn {
        Fqdn::try_new(name).expect("test FQDN must be valid")
    }

    fn values() -> (Dns01TxtValue, Dns01TxtValue) {
        (
            Dns01TxtValue::from_digest(&[1; 32]),
            Dns01TxtValue::from_digest(&[2; 32]),
        )
    }

    /// Takes the calls that `provider`'s vendor received so far.
    fn calls(provider: &CrudProvider<FakeVendor>) -> Vec<String> {
        std::mem::take(&mut provider.vendor.account().calls)
    }

    fn contents(provider: &CrudProvider<FakeVendor>) -> Vec<String> {
        let account = provider.vendor.account();
        account
            .records
            .values()
            .map(|(_, _, content)| content.clone())
            .collect()
    }

    #[tokio::test]
    async fn the_values_of_one_name_share_one_zone_lookup() {
        let provider = CrudProvider::from_vendor(FakeVendor::with_zones(&["example.com"]));
        let name = fqdn("_acme-challenge.example.com");
        let (first, second) = values();

        provider.present(&name, &first).await.expect("presents");
        provider.present(&name, &second).await.expect("presents");
        assert_eq!(
            calls(&provider),
            [
                "find_zone",
                "create _acme-challenge",
                "create _acme-challenge"
            ]
        );

        // Cleanup deletes by the handle that creation returned.
        provider.cleanup(&name, &first).await.expect("cleans up");
        assert_eq!(calls(&provider), ["delete 1"]);
        assert_eq!(contents(&provider), [format!("\"{second}\"")]);
    }

    #[tokio::test]
    async fn records_at_the_apex_use_the_apex_marker() {
        let provider = CrudProvider::from_vendor(FakeVendor::with_zones(&["example.com"]));
        let (value, _) = values();

        provider
            .present(&fqdn("example.com"), &value)
            .await
            .expect("presents");

        assert_eq!(calls(&provider), ["find_zone", "create @"]);
    }

    #[tokio::test]
    async fn cleanup_without_a_handle_deletes_the_records_with_its_value() {
        let vendor = FakeVendor::with_zones(&["example.com"]);
        let (ours, theirs) = values();
        for content in [
            format!("\"{ours}\""),
            format!("\"{theirs}\""),
            ours.as_str().to_owned(),
        ] {
            vendor.account().next_id += 1;
            let id = vendor.account().next_id;
            let record = (
                "example.com".to_owned(),
                "_acme-challenge".to_owned(),
                content,
            );
            vendor.account().records.insert(id, record);
        }
        let provider = CrudProvider::from_vendor(vendor);

        provider
            .cleanup(&fqdn("_acme-challenge.example.com"), &ours)
            .await
            .expect("cleans up");

        assert_eq!(
            calls(&provider),
            ["find_zone", "list _acme-challenge", "delete 1", "delete 3"]
        );
        assert_eq!(contents(&provider), [format!("\"{theirs}\"")]);
    }

    #[tokio::test]
    async fn existing_records_count_as_created_and_gone_ones_as_deleted() {
        let provider = CrudProvider::from_vendor(FakeVendor::with_zones(&["example.com"]));
        let name = fqdn("_acme-challenge.example.com");
        let (value, _) = values();
        provider
            .vendor
            .account()
            .failures
            .push_back(("create", VendorErrorKind::Conflict));

        provider.present(&name, &value).await.expect("presents");
        // Without a handle, cleanup lists the records and finds none to delete.
        provider.cleanup(&name, &value).await.expect("cleans up");
        assert_eq!(
            calls(&provider),
            [
                "find_zone",
                "create _acme-challenge",
                "list _acme-challenge"
            ]
        );

        provider.present(&name, &value).await.expect("presents");
        provider.vendor.account().records.clear();
        provider.cleanup(&name, &value).await.expect("cleans up");
        provider
            .cleanup(&name, &value)
            .await
            .expect("cleans up again");
        assert_eq!(
            calls(&provider),
            ["create _acme-challenge", "delete 1", "list _acme-challenge"]
        );
    }

    #[tokio::test]
    async fn a_failed_deletion_keeps_the_handle_for_the_next_cleanup() {
        let provider = CrudProvider::from_vendor(FakeVendor::with_zones(&["example.com"]));
        let name = fqdn("_acme-challenge.example.com");
        let (value, _) = values();
        provider.present(&name, &value).await.expect("presents");
        provider
            .vendor
            .account()
            .failures
            .push_back(("delete", VendorErrorKind::Permanent));

        let error = provider
            .cleanup(&name, &value)
            .await
            .expect_err("the deletion fails");
        assert!(
            matches!(&error, DnsError::Api { provider, .. } if provider == "fake"),
            "{error:?}"
        );
        provider.cleanup(&name, &value).await.expect("cleans up");

        assert_eq!(
            calls(&provider),
            [
                "find_zone",
                "create _acme-challenge",
                "delete 1",
                "delete 1"
            ]
        );
        assert_eq!(contents(&provider), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_zone_that_the_vendor_no_longer_knows_is_looked_up_again() {
        let provider = CrudProvider::from_vendor(FakeVendor::with_zones(&["example.com"]));
        let name = fqdn("_acme-challenge.example.com");
        let (first, second) = values();
        provider.present(&name, &first).await.expect("presents");
        provider
            .vendor
            .account()
            .failures
            .push_back(("create", VendorErrorKind::NotFound));

        provider
            .present(&name, &second)
            .await
            .expect_err("the zone is gone");
        provider.present(&name, &second).await.expect("presents");

        assert_eq!(
            calls(&provider),
            [
                "find_zone",
                "create _acme-challenge",
                "create _acme-challenge",
                "find_zone",
                "create _acme-challenge"
            ]
        );

        // The same holds for the listing of a cleanup without a handle.
        let unknown = Dns01TxtValue::from_digest(&[3; 32]);
        provider
            .vendor
            .account()
            .failures
            .push_back(("list", VendorErrorKind::NotFound));
        provider
            .cleanup(&name, &unknown)
            .await
            .expect_err("the zone is gone");
        provider.cleanup(&name, &unknown).await.expect("cleans up");
        assert_eq!(
            calls(&provider),
            ["list _acme-challenge", "find_zone", "list _acme-challenge"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn zones_are_looked_up_again_after_a_while() {
        let provider = CrudProvider::from_vendor(FakeVendor::with_zones(&["example.com"]));
        let name = fqdn("_acme-challenge.example.com");
        let (first, second) = values();

        provider.present(&name, &first).await.expect("presents");
        tokio::time::advance(Duration::from_mins(11)).await;
        provider.present(&name, &second).await.expect("presents");

        assert_eq!(
            calls(&provider),
            [
                "find_zone",
                "create _acme-challenge",
                "find_zone",
                "create _acme-challenge"
            ]
        );
    }

    #[tokio::test]
    async fn names_outside_every_zone_are_reported() {
        let provider = CrudProvider::from_vendor(FakeVendor::with_zones(&["example.org"]));
        let (value, _) = values();

        let error = provider
            .present(&fqdn("_acme-challenge.example.com"), &value)
            .await
            .expect_err("no zone holds the name");

        assert!(
            matches!(&error, DnsError::ZoneNotFound { provider, name }
                if provider == "fake" && name == "_acme-challenge.example.com."),
            "{error:?}"
        );
    }
}
