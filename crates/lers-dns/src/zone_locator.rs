use std::fmt::{self, Debug, Formatter};
use std::net::IpAddr;

use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use hickory_resolver::{Resolver, ResolverBuilder, TokioResolver};
use lers_proto::Fqdn;

use crate::dns_error::DnsError;

/// Maximum number of CNAME hops to follow, which guards against loops.
const MAX_CNAME_HOPS: usize = 16;

/// Authoritative zone locator built on hickory.
///
/// Follows the CNAME delegation of `_acme-challenge`, locates the zone apex and lists the
/// authoritative name servers.
pub struct ZoneLocator {
    resolver: TokioResolver,
}

impl ZoneLocator {
    /// Creates a locator that uses the system resolver configuration (`/etc/resolv.conf` on Unix).
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Resolve`] if the system resolver configuration cannot be read.
    pub fn from_system_config() -> Result<Self, DnsError> {
        let resolver = TokioResolver::builder_tokio()
            .and_then(ResolverBuilder::build)
            .map_err(|error| resolve_error("<system>", &error))?;
        Ok(Self { resolver })
    }

    /// Creates a locator that queries the given recursive resolvers (UDP/TCP port 53).
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Resolve`] if the resolver cannot be built.
    pub fn with_nameservers(nameservers: &[IpAddr]) -> Result<Self, DnsError> {
        let config = ResolverConfig::from_name_servers(
            nameservers
                .iter()
                .copied()
                .map(NameServerConfig::udp_and_tcp)
                .collect(),
        );
        let resolver = Resolver::builder_with_config(config, TokioRuntimeProvider::default())
            .build()
            .map_err(|error| resolve_error("<custom>", &error))?;
        Ok(Self { resolver })
    }

    /// Follows the CNAME chain to the name that ultimately hosts the record.
    ///
    /// Returns `fqdn` unchanged when it has no CNAME.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Resolve`] if a query fails or the CNAME chain reaches 16 hops.
    pub async fn follow_cname(&self, fqdn: &Fqdn) -> Result<Fqdn, DnsError> {
        let mut current = fqdn.clone();
        for _ in 0..MAX_CNAME_HOPS {
            let lookup = match self
                .resolver
                .lookup(to_name(&current)?, RecordType::CNAME)
                .await
            {
                Ok(lookup) => lookup,
                Err(error) if error.is_no_records_found() => return Ok(current),
                Err(error) => return Err(resolve_error(current.as_str(), &error)),
            };
            let owner = to_name(&current)?;
            let target = lookup
                .answers()
                .iter()
                .find_map(|record| match &record.data {
                    RData::CNAME(cname) if record.name == owner => Some(cname.0.to_ascii()),
                    _ => None,
                });
            let Some(target) = target else {
                return Ok(current);
            };
            current = Fqdn::try_new(&target)?;
        }
        Err(DnsError::Resolve {
            name: fqdn.to_string(),
            message: format!("CNAME chain reached the {MAX_CNAME_HOPS}-hop limit"),
        })
    }

    /// Returns the apex of the zone containing `fqdn`, querying SOA records from the bottom up.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Resolve`] if a query fails or no SOA record is found up to the
    /// top-level domain.
    pub async fn find_zone_apex(&self, fqdn: &Fqdn) -> Result<Fqdn, DnsError> {
        let mut candidate = Some(fqdn.clone());
        while let Some(name) = candidate {
            let query = to_name(&name)?;
            match self.resolver.lookup(query.clone(), RecordType::SOA).await {
                Ok(lookup) => {
                    let is_apex = lookup.answers().iter().any(|record| {
                        matches!(&record.data, RData::SOA(_)) && record.name == query
                    });
                    if is_apex {
                        return Ok(name);
                    }
                }
                Err(error) if error.is_no_records_found() => {}
                Err(error) => return Err(resolve_error(name.as_str(), &error)),
            }
            candidate = name.parent();
        }
        Err(DnsError::Resolve {
            name: fqdn.to_string(),
            message: "no SOA record found up to the top-level domain".to_owned(),
        })
    }

    /// Lists the authoritative name servers of `zone`.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Resolve`] if the query fails.
    pub async fn authoritative_nameservers(&self, zone: &Fqdn) -> Result<Vec<Fqdn>, DnsError> {
        let lookup = self
            .resolver
            .lookup(to_name(zone)?, RecordType::NS)
            .await
            .map_err(|error| resolve_error(zone.as_str(), &error))?;
        let mut nameservers = Vec::new();
        for record in lookup.answers() {
            if let RData::NS(nameserver) = &record.data {
                nameservers.push(Fqdn::try_new(&nameserver.0.to_ascii())?);
            }
        }
        Ok(nameservers)
    }
}

impl Debug for ZoneLocator {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZoneLocator").finish_non_exhaustive()
    }
}

fn to_name(fqdn: &Fqdn) -> Result<Name, DnsError> {
    Name::from_ascii(fqdn.as_str()).map_err(|error| DnsError::Resolve {
        name: fqdn.to_string(),
        message: error.to_string(),
    })
}

fn resolve_error(name: &str, error: &NetError) -> DnsError {
    DnsError::Resolve {
        name: name.to_owned(),
        message: error.to_string(),
    }
}
