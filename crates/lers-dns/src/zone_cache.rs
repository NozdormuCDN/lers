//! The zones that a provider found, kept for a while.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use lers_proto::Fqdn;
use tokio::time::Instant;

use crate::cloud_api::zone_candidates;
use crate::cloud_vendor::{CloudVendor, ZoneMatch};
use crate::dns_error::DnsError;
use crate::vendor_error::{VendorError, VendorErrorKind};

/// How long a zone that was found is kept: long enough for the presentations and cleanups of one
/// order, short enough that a daemon finds a zone again in its next round.
const ZONE_LIFETIME: Duration = Duration::from_mins(10);

/// The zones that the vendor found for record names, so that the records of one name, such as
/// those of a domain and its wildcard, need one zone lookup.
#[derive(Debug)]
pub(crate) struct ZoneCache<Z> {
    zones: Mutex<HashMap<Fqdn, (Instant, ZoneMatch<Z>)>>,
}

impl<Z> Default for ZoneCache<Z> {
    fn default() -> Self {
        Self {
            zones: Mutex::new(HashMap::new()),
        }
    }
}

impl<Z: Clone> ZoneCache<Z> {
    /// Returns the zone that holds the record name `fqdn`, from the cache or else from `vendor`.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::ZoneNotFound`] if the account of `vendor` has no zone that holds
    /// `fqdn`, and the error of the lookup if it fails.
    pub(crate) async fn zone<V>(&self, vendor: &V, fqdn: &Fqdn) -> Result<ZoneMatch<Z>, VendorError>
    where
        V: CloudVendor<Zone = Z>,
    {
        if let Some(zone) = self.cached(fqdn) {
            return Ok(zone);
        }
        let candidates = zone_candidates(fqdn);
        let Some(zone) = vendor.find_zone(fqdn, &candidates).await? else {
            return Err(VendorError::Dns(DnsError::ZoneNotFound {
                provider: V::KIND.to_owned(),
                name: fqdn.to_string(),
            }));
        };
        self.lock()
            .insert(fqdn.clone(), (Instant::now(), zone.clone()));
        Ok(zone)
    }

    /// Returns `error`, the failure of a request in the zone of `fqdn`. If the vendor no longer
    /// knows the zone, which may be gone or replaced by one with another handle, the zone is
    /// forgotten, so that the next request looks it up again.
    pub(crate) fn zone_error(&self, fqdn: &Fqdn, error: VendorError) -> VendorError {
        if error.kind() == VendorErrorKind::NotFound {
            self.lock().remove(fqdn);
        }
        error
    }

    /// Returns the zone of `fqdn` if it was found less than [`ZONE_LIFETIME`] ago.
    fn cached(&self, fqdn: &Fqdn) -> Option<ZoneMatch<Z>> {
        let mut zones = self.lock();
        match zones.get(fqdn) {
            Some((found, zone)) if found.elapsed() < ZONE_LIFETIME => Some(zone.clone()),
            Some(_) => {
                zones.remove(fqdn);
                None
            }
            None => None,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Fqdn, (Instant, ZoneMatch<Z>)>> {
        self.zones.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
