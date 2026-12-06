//! The engine of the providers whose API keeps every TXT value of a name in one record set.

use std::fmt::{self, Debug, Formatter};
use std::hash::Hash;
use std::time::Duration;

use lers_http::ReqwestTransport;
use lers_proto::{Dns01TxtValue, Fqdn};

use crate::cloud_api::{Backoff, txt_matches};
use crate::cloud_vendor::{self, CloudVendor, ConfigurableVendor};
use crate::dns_error::DnsError;
use crate::dns_provider::DnsProvider;
use crate::field_spec::FieldSpec;
use crate::keyed_mutex::KeyedMutex;
use crate::propagation::Propagation;
use crate::provider_options::ProviderOptions;
use crate::provider_registry::ConfigurableProvider;
use crate::vendor_error::{VendorError, VendorErrorKind};
use crate::zone_cache::ZoneCache;

/// The requests of an API that keeps every TXT value of a name in one record set, which it
/// replaces as a whole.
///
/// The requests name a record set twice: `fqdn` is its full name, and `name` is that name as the
/// API writes it, in the [`RECORD_NAME_STYLE`](CloudVendor::RECORD_NAME_STYLE) of the vendor.
pub trait RrsetVendor: CloudVendor<Zone: Eq + Hash> {
    /// How often to check whether the vendor has applied a change.
    const CHANGE_POLLING_INTERVAL: Duration;
    /// A change that the vendor has accepted but may not have applied on all of its name servers
    /// yet, such as the ID of a change batch.
    type Change: Send + Sync;

    /// Reads the TXT record set named `fqdn` in `zone`, or returns `None` if the name has none.
    fn read_txt(
        &self,
        zone: &Self::Zone,
        fqdn: &Fqdn,
        name: &str,
    ) -> impl Future<Output = Result<Option<TxtRecordSet>, VendorError>> + Send;

    /// Replaces `current`, the TXT record set named `fqdn` in `zone` as it was read, with
    /// `edited`. `current` is `None` if the name has no set yet, and `edited` is `None` if the
    /// set is to be deleted; they are never both `None`. Returns the change if the vendor may not
    /// have applied it on all of its name servers yet.
    ///
    /// Fails with an error of kind [`VendorErrorKind::Conflict`] if the set is no longer
    /// `current`.
    fn write_txt(
        &self,
        zone: &Self::Zone,
        fqdn: &Fqdn,
        name: &str,
        current: Option<&TxtRecordSet>,
        edited: Option<&TxtRecordSet>,
    ) -> impl Future<Output = Result<Option<Self::Change>, VendorError>> + Send;

    /// Whether the vendor has applied `change` on all of its name servers.
    fn is_applied(
        &self,
        change: &Self::Change,
    ) -> impl Future<Output = Result<bool, VendorError>> + Send;
}

/// The TXT record set of a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxtRecordSet {
    /// TTL of the records, in seconds.
    pub(crate) ttl: u32,
    /// The values as the vendor lists them, such as in double quotes with escape sequences. The
    /// engine adds values in double quotes.
    pub(crate) values: Vec<String>,
}

/// A change to the values of a TXT record set.
#[derive(Clone, Copy)]
enum Edit<'a> {
    /// Adds a value, and gives the set this TTL.
    Add(&'a Dns01TxtValue, u32),
    /// Removes a value.
    Remove(&'a Dns01TxtValue),
}

impl Edit<'_> {
    /// Returns the set that results from this edit of `current`.
    fn apply(self, current: Option<&TxtRecordSet>) -> Option<TxtRecordSet> {
        match self {
            Self::Add(value, ttl) => {
                let mut values = current.map(|set| set.values.clone()).unwrap_or_default();
                if values.iter().any(|existing| txt_matches(existing, value)) {
                    return current.cloned();
                }
                values.push(format!("\"{value}\""));
                Some(TxtRecordSet { ttl, values })
            }
            Self::Remove(value) => {
                let current = current?;
                let values: Vec<String> = current
                    .values
                    .iter()
                    .filter(|existing| !txt_matches(existing, value))
                    .cloned()
                    .collect();
                if values.is_empty() {
                    None
                } else {
                    Some(TxtRecordSet {
                        ttl: current.ttl,
                        values,
                    })
                }
            }
        }
    }
}

/// The engine of the providers whose API keeps every TXT value of a name in one record set,
/// which it replaces as a whole. Such a provider, like `Route53DnsProvider`, is an alias of this
/// type over the vendor that sends its requests.
///
/// Presenting or cleaning up a value reads the TXT record set of its name, adds or removes the
/// value, and has the vendor replace the set as it was read; removing the last value deletes the
/// set. If another client changed the set in the meantime, the vendor rejects the replacement,
/// and the set is read and edited again. A value that is in place already, or a value to clean
/// up that is gone, changes nothing. The zone of a name is kept for a while; when the vendor
/// answers a reading or a replacement with not found, the next edit looks the zone up again.
///
/// Edits in one zone wait for each other, because some vendors, such as Route 53, reject a
/// request that comes while they still process another for the same zone. When the vendor
/// applies a change in the background, presenting waits until it has, for at most the
/// propagation timeout, and fails if it has not.
///
/// Present with any provider on this engine, such as `provider-route53`.
pub struct RrsetProvider<V: RrsetVendor> {
    vendor: V,
    zones: ZoneCache<V::Zone>,
    /// Held while a record set of the zone is read and replaced.
    editing: KeyedMutex<V::Zone>,
}

impl<V: RrsetVendor + ConfigurableVendor> RrsetProvider<V> {
    /// Creates a provider that sends its requests through `transport`.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::InvalidConfig`] if a setting cannot be used in a request.
    pub fn with_transport(config: V::Config, transport: V::Transport) -> Result<Self, DnsError> {
        cloud_vendor::build(config, transport).map(Self::from_vendor)
    }
}

impl<V: RrsetVendor + ConfigurableVendor<Transport = ReqwestTransport>> RrsetProvider<V> {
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

impl<V: RrsetVendor> RrsetProvider<V> {
    /// Creates a provider that sends its requests through `vendor`.
    pub(crate) fn from_vendor(vendor: V) -> Self {
        Self {
            vendor,
            zones: ZoneCache::default(),
            editing: KeyedMutex::default(),
        }
    }

    /// Adds `value` to the TXT record set of `fqdn`, and waits until the vendor has applied the
    /// change.
    async fn add(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), VendorError> {
        let propagation = self.vendor.propagation();
        let Some(change) = self.edit(fqdn, Edit::Add(value, propagation.ttl)).await? else {
            return Ok(());
        };
        tokio::time::timeout(propagation.timeout, self.wait_until_applied(&change))
            .await
            .unwrap_or_else(|_| {
                Err(VendorError::Dns(DnsError::Timeout {
                    provider: V::KIND.to_owned(),
                    timeout: propagation.timeout,
                }))
            })
    }

    /// Removes `value` from the TXT record set of `fqdn`.
    async fn remove(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), VendorError> {
        self.edit(fqdn, Edit::Remove(value)).await.map(drop)
    }

    /// Applies `edit` to the TXT record set of `fqdn`, and returns the change if the vendor may
    /// not have applied it yet, or `None` if the set stays as it is.
    async fn edit(&self, fqdn: &Fqdn, edit: Edit<'_>) -> Result<Option<V::Change>, VendorError> {
        let zone = self.zones.zone(&self.vendor, fqdn).await?;
        let name = zone.record_name::<V>(fqdn)?;
        let _editing = self.editing.lock(&zone.zone).await;
        let mut backoff = Backoff::default();
        loop {
            let current = self
                .vendor
                .read_txt(&zone.zone, fqdn, &name)
                .await
                .map_err(|error| self.zones.zone_error(fqdn, error))?;
            let edited = edit.apply(current.as_ref());
            if edited == current {
                return Ok(None);
            }
            let written = self
                .vendor
                .write_txt(&zone.zone, fqdn, &name, current.as_ref(), edited.as_ref())
                .await;
            match written {
                Ok(change) => return Ok(change),
                Err(error) => {
                    backoff
                        .retry_after(error, |error| error.kind() == VendorErrorKind::Conflict)
                        .await
                        .map_err(|error| self.zones.zone_error(fqdn, error))?;
                }
            }
        }
    }

    /// Checks every [`CHANGE_POLLING_INTERVAL`](RrsetVendor::CHANGE_POLLING_INTERVAL) until the
    /// vendor has applied `change`.
    async fn wait_until_applied(&self, change: &V::Change) -> Result<(), VendorError> {
        loop {
            tokio::time::sleep(V::CHANGE_POLLING_INTERVAL).await;
            if self.vendor.is_applied(change).await? {
                return Ok(());
            }
        }
    }
}

impl<V: RrsetVendor> DnsProvider for RrsetProvider<V> {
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

impl<V> ConfigurableProvider for RrsetProvider<V>
where
    V: RrsetVendor + ConfigurableVendor<Transport = ReqwestTransport> + 'static,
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
impl<V: RrsetVendor + ConfigurableVendor> Debug for RrsetProvider<V> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RrsetProvider")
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

    use tokio::time::Instant;

    use super::*;
    use crate::cloud_vendor::ZoneMatch;
    use crate::record_name_style::RecordNameStyle;

    /// The TTL that the fake vendor gives new record sets.
    const TTL: u32 = 60;
    /// The propagation timeout of the fake vendor.
    const TIMEOUT: Duration = Duration::from_secs(30);
    /// The record name of the tests, and its name in the API of the fake vendor.
    const NAME: &str = "_acme-challenge.example.com.";
    /// The call that reads the record set of [`NAME`].
    const READ: &str = "read _acme-challenge.example.com.";
    /// The call that replaces the record set of [`NAME`].
    const WRITE: &str = "write _acme-challenge.example.com.";

    /// What the fake vendor's account holds and what it was asked.
    #[derive(Debug, Default)]
    struct Account {
        /// The apexes of the zones in the account.
        zones: Vec<Fqdn>,
        /// The record sets by zone and name.
        sets: BTreeMap<(String, String), TxtRecordSet>,
        /// The calls so far, such as `read _acme-challenge.example.com.`.
        calls: Vec<String>,
        /// Failures of the next calls of an operation, such as `write`.
        failures: VecDeque<(&'static str, VendorErrorKind)>,
        /// How many checks find a change pending before it is applied; with none, a change is
        /// applied when it is written.
        pending_checks: u32,
    }

    /// Vendor that keeps its record sets in memory and names them by their full names.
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
        const RECORD_NAME_STYLE: RecordNameStyle = RecordNameStyle::FqdnWithTrailingDot;
        type Zone = String;

        fn propagation(&self) -> Propagation {
            Propagation {
                timeout: TIMEOUT,
                ttl: TTL,
                ..Propagation::default()
            }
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

    impl RrsetVendor for FakeVendor {
        const CHANGE_POLLING_INTERVAL: Duration = Duration::from_secs(5);
        type Change = u32;

        fn read_txt(
            &self,
            zone: &String,
            _: &Fqdn,
            name: &str,
        ) -> impl Future<Output = Result<Option<TxtRecordSet>, VendorError>> + Send {
            future::ready(self.call("read", format!("read {name}")).map(|()| {
                let key = (zone.clone(), name.to_owned());
                self.account().sets.get(&key).cloned()
            }))
        }

        async fn write_txt(
            &self,
            zone: &String,
            _: &Fqdn,
            name: &str,
            current: Option<&TxtRecordSet>,
            edited: Option<&TxtRecordSet>,
        ) -> Result<Option<u32>, VendorError> {
            // Lets another edit run between the reading and the replacement, as a request does.
            tokio::task::yield_now().await;
            self.call("write", format!("write {name}"))?;
            let mut account = self.account();
            let key = (zone.clone(), name.to_owned());
            if account.sets.get(&key) != current {
                return Err(VendorError::api(
                    VendorErrorKind::Conflict,
                    400,
                    "Changed",
                    "the set has changed",
                ));
            }
            match edited {
                Some(set) => account.sets.insert(key, set.clone()),
                None => account.sets.remove(&key),
            };
            Ok((account.pending_checks > 0).then_some(1))
        }

        fn is_applied(
            &self,
            change: &u32,
        ) -> impl Future<Output = Result<bool, VendorError>> + Send {
            future::ready(self.call("check", format!("check {change}")).map(|()| {
                let mut account = self.account();
                account.pending_checks = account.pending_checks.saturating_sub(1);
                account.pending_checks == 0
            }))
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

    fn provider() -> RrsetProvider<FakeVendor> {
        RrsetProvider::from_vendor(FakeVendor::with_zones(&["example.com"]))
    }

    /// Takes the calls that `provider`'s vendor received so far.
    fn calls(provider: &RrsetProvider<FakeVendor>) -> Vec<String> {
        std::mem::take(&mut provider.vendor.account().calls)
    }

    /// Returns the record set of [`NAME`] in the zone `example.com`.
    fn record_set(provider: &RrsetProvider<FakeVendor>) -> Option<TxtRecordSet> {
        let key = ("example.com".to_owned(), NAME.to_owned());
        provider.vendor.account().sets.get(&key).cloned()
    }

    fn quoted(value: &Dns01TxtValue) -> String {
        format!("\"{value}\"")
    }

    #[tokio::test]
    async fn the_values_of_one_name_share_one_record_set() {
        let provider = provider();
        let name = fqdn(NAME);
        let (first, second) = values();

        provider.present(&name, &first).await.expect("presents");
        provider.present(&name, &second).await.expect("presents");
        assert_eq!(
            record_set(&provider),
            Some(TxtRecordSet {
                ttl: TTL,
                values: vec![quoted(&first), quoted(&second)],
            })
        );

        provider.cleanup(&name, &first).await.expect("cleans up");
        assert_eq!(
            record_set(&provider),
            Some(TxtRecordSet {
                ttl: TTL,
                values: vec![quoted(&second)],
            })
        );
        provider.cleanup(&name, &second).await.expect("cleans up");
        assert_eq!(record_set(&provider), None);

        assert_eq!(
            calls(&provider),
            [
                "find_zone",
                READ,
                WRITE,
                READ,
                WRITE,
                READ,
                WRITE,
                READ,
                WRITE
            ]
        );
    }

    #[tokio::test]
    async fn values_in_place_change_nothing() {
        let provider = provider();
        let name = fqdn(NAME);
        let (ours, theirs) = values();
        // A set that another client wrote, with another TTL and a value without quotes.
        let key = ("example.com".to_owned(), NAME.to_owned());
        let set = TxtRecordSet {
            ttl: 300,
            values: vec![ours.as_str().to_owned(), quoted(&theirs)],
        };
        provider.vendor.account().sets.insert(key, set);

        provider.present(&name, &ours).await.expect("presents");
        provider
            .cleanup(&name, &Dns01TxtValue::from_digest(&[3; 32]))
            .await
            .expect("cleans up");
        assert_eq!(calls(&provider), ["find_zone", READ, READ]);

        // Removing a value keeps the TTL and the other values as the vendor listed them.
        provider.cleanup(&name, &ours).await.expect("cleans up");
        assert_eq!(
            record_set(&provider),
            Some(TxtRecordSet {
                ttl: 300,
                values: vec![quoted(&theirs)],
            })
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_rejected_replacement_is_retried_with_the_set_read_again() {
        let provider = provider();
        let name = fqdn(NAME);
        let (first, second) = values();
        provider
            .vendor
            .account()
            .failures
            .push_back(("write", VendorErrorKind::Conflict));

        provider.present(&name, &first).await.expect("presents");
        assert_eq!(calls(&provider), ["find_zone", READ, WRITE, READ, WRITE]);

        // Other failures are not retried.
        provider
            .vendor
            .account()
            .failures
            .push_back(("write", VendorErrorKind::Permanent));
        let error = provider
            .present(&name, &second)
            .await
            .expect_err("the replacement fails");
        assert!(
            matches!(&error, DnsError::Api { provider, .. } if provider == "fake"),
            "{error:?}"
        );
        assert_eq!(calls(&provider), [READ, WRITE]);
    }

    #[tokio::test(start_paused = true)]
    async fn presenting_waits_until_the_change_is_applied() {
        let provider = provider();
        let name = fqdn(NAME);
        let (value, _) = values();
        provider.vendor.account().pending_checks = 2;
        let started = Instant::now();

        provider.present(&name, &value).await.expect("presents");

        assert_eq!(started.elapsed(), FakeVendor::CHANGE_POLLING_INTERVAL * 2);
        assert_eq!(
            calls(&provider),
            ["find_zone", READ, WRITE, "check 1", "check 1"]
        );

        // Cleanup does not wait.
        provider.vendor.account().pending_checks = 2;
        provider.cleanup(&name, &value).await.expect("cleans up");
        assert_eq!(calls(&provider), [READ, WRITE]);
    }

    #[tokio::test(start_paused = true)]
    async fn presenting_fails_when_the_change_is_not_applied_in_time() {
        let provider = provider();
        let (value, _) = values();
        provider.vendor.account().pending_checks = u32::MAX;

        let error = provider
            .present(&fqdn(NAME), &value)
            .await
            .expect_err("the change is still pending");

        assert!(
            matches!(&error, DnsError::Timeout { provider, timeout }
                if provider == "fake" && *timeout == TIMEOUT),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn edits_in_one_zone_wait_for_each_other() {
        let provider = provider();
        let name = fqdn(NAME);
        let (first, second) = values();

        let (presented_first, presented_second) = tokio::join!(
            provider.present(&name, &first),
            provider.present(&name, &second)
        );
        presented_first.expect("presents");
        presented_second.expect("presents");

        // Without waiting, both edits would read the set before either replaced it, and the
        // vendor would reject the second replacement.
        assert_eq!(calls(&provider), ["find_zone", READ, WRITE, READ, WRITE]);
        let values = record_set(&provider).map(|set| set.values);
        assert!(
            values.as_ref().is_some_and(|values| values.len() == 2
                && values.contains(&quoted(&first))
                && values.contains(&quoted(&second))),
            "{values:?}"
        );
    }

    #[tokio::test]
    async fn a_zone_that_the_vendor_no_longer_knows_is_looked_up_again() {
        let provider = provider();
        let name = fqdn(NAME);
        let (first, second) = values();
        provider.present(&name, &first).await.expect("presents");
        provider
            .vendor
            .account()
            .failures
            .push_back(("read", VendorErrorKind::NotFound));

        provider
            .present(&name, &second)
            .await
            .expect_err("the zone is gone");
        provider.present(&name, &second).await.expect("presents");

        assert_eq!(
            calls(&provider),
            ["find_zone", READ, WRITE, READ, "find_zone", READ, WRITE]
        );
    }
}
