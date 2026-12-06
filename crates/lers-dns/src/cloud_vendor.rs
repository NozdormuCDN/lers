//! What the record engines need from the vendor of every cloud DNS API they drive.

use std::time::Duration;

use lers_proto::Fqdn;

use crate::dns_error::DnsError;
use crate::propagation::Propagation;
use crate::record_name_style::RecordNameStyle;
use crate::vendor_error::VendorError;

/// The requests of one cloud DNS API that every record engine needs: how to find the zone of a
/// record. A vendor holds the configuration and the transport, and an engine holds the vendor.
pub(crate) trait CloudVendor: Send + Sync {
    /// Provider kind name, used in logs and error messages.
    const KIND: &'static str;
    /// How the API writes the name of a record.
    const RECORD_NAME_STYLE: RecordNameStyle;
    /// The vendor's handle of a zone, such as its ID.
    type Zone: Clone + Send + Sync;

    /// Returns the TTL of the records and how long to wait for them.
    fn propagation(&self) -> Propagation;

    /// Finds the zone that holds the record name `fqdn`. `candidates` are the names that can be
    /// the apex of that zone, most specific first; the zone is the first of them that the
    /// account has. Returns `None` if the account has none of them.
    fn find_zone(
        &self,
        fqdn: &Fqdn,
        candidates: &[Fqdn],
    ) -> impl Future<Output = Result<Option<ZoneMatch<Self::Zone>>, VendorError>> + Send;
}

/// The zone that holds a record name.
#[derive(Clone, Debug)]
pub(crate) struct ZoneMatch<Z> {
    /// Apex of the zone, if known; a vendor whose records are named relative to the zone must
    /// know it.
    pub(crate) apex: Option<Fqdn>,
    /// The vendor's handle of the zone.
    pub(crate) zone: Z,
}

impl<Z> ZoneMatch<Z> {
    /// Returns the name of the record `fqdn` in this zone, as the API of `V` writes it.
    pub(crate) fn record_name<V: CloudVendor>(&self, fqdn: &Fqdn) -> Result<String, VendorError> {
        V::RECORD_NAME_STYLE
            .record_name(fqdn, self.apex.as_ref())
            .ok_or_else(|| {
                VendorError::Dns(DnsError::Provider {
                    provider: V::KIND.to_owned(),
                    message: match &self.apex {
                        Some(apex) => format!("`{fqdn}` is not in the zone `{apex}`"),
                        None => format!("the apex of the zone that holds `{fqdn}` is unknown"),
                    },
                })
            })
    }
}

/// Returns the propagation settings of a provider whose records have the TTL `ttl`, and whose
/// configuration may set the propagation timeout in seconds.
pub(crate) fn propagation(ttl: u32, timeout_secs: Option<u64>) -> Propagation {
    let defaults = Propagation::default();
    Propagation {
        timeout: timeout_secs.map_or(defaults.timeout, Duration::from_secs),
        ttl,
        ..defaults
    }
}
