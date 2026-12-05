use std::fmt::{self, Debug, Formatter};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use hickory_resolver::{Resolver, ResolverBuilder, TokioResolver};
use lers_proto::{Dns01TxtValue, Fqdn};

use crate::dns_error::DnsError;
use crate::txt_record_status::TxtRecordStatus;

/// Maximum number of CNAME hops to follow, which guards against loops.
const MAX_CNAME_HOPS: usize = 16;
/// Port of the authoritative name servers.
const DNS_PORT: u16 = 53;
/// How long to wait for an authoritative name server to answer one query.
const AUTHORITATIVE_TIMEOUT: Duration = Duration::from_secs(3);

/// Authoritative zone locator built on hickory.
///
/// Follows the CNAME delegation of `_acme-challenge`, locates the zone apex, lists the
/// authoritative name servers and asks them whether they serve a TXT record.
pub struct ZoneLocator {
    resolver: TokioResolver,
    /// Port on which the authoritative name servers are asked.
    authoritative_port: u16,
    /// How long to wait for an authoritative name server to answer one query.
    authoritative_timeout: Duration,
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
        Ok(Self::new(resolver))
    }

    /// Creates a locator that queries the given recursive resolvers over UDP and TCP.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Resolve`] if the resolver cannot be built.
    pub fn with_nameservers(nameservers: &[SocketAddr]) -> Result<Self, DnsError> {
        let config = ResolverConfig::from_name_servers(
            nameservers
                .iter()
                .map(|address| name_server(*address, &udp_and_tcp()))
                .collect(),
        );
        let resolver = Resolver::builder_with_config(config, TokioRuntimeProvider::default())
            .build()
            .map_err(|error| resolve_error("<custom>", &error))?;
        Ok(Self::new(resolver))
    }

    fn new(resolver: TokioResolver) -> Self {
        Self {
            resolver,
            authoritative_port: DNS_PORT,
            authoritative_timeout: AUTHORITATIVE_TIMEOUT,
        }
    }

    /// Asks the authoritative name servers on `port` instead of 53, so that tests can serve them
    /// from an unprivileged port.
    #[cfg(test)]
    fn with_authoritative_port(mut self, port: u16) -> Self {
        self.authoritative_port = port;
        self
    }

    /// Waits `timeout` for each answer of an authoritative name server, so that tests of queries
    /// that get no answer are quick.
    #[cfg(test)]
    fn with_authoritative_timeout(mut self, timeout: Duration) -> Self {
        self.authoritative_timeout = timeout;
        self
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

    /// Asks every authoritative name server of the zone that contains `fqdn` whether it serves
    /// `value` in a TXT record at `fqdn`.
    ///
    /// The zone, its name servers and their addresses are looked up through the recursive
    /// resolvers. The name servers themselves are asked directly, without recursion and without a
    /// cache, one after the other in name order; the first one that does not serve the value yet
    /// ends the check. Each is asked over UDP, and again over TCP if no answer comes back, as on
    /// networks that drop DNS traffic over UDP. Pass the name that holds the record, which is the
    /// end of the CNAME chain that [`follow_cname`](Self::follow_cname) returns.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Resolve`] if the zone, its name servers or their addresses cannot be
    /// looked up, or if a name server fails to answer.
    pub async fn check_txt_record(
        &self,
        fqdn: &Fqdn,
        value: &Dns01TxtValue,
    ) -> Result<TxtRecordStatus, DnsError> {
        let zone = self.find_zone_apex(fqdn).await?;
        let mut nameservers = self.authoritative_nameservers(&zone).await?;
        if nameservers.is_empty() {
            return Err(DnsError::Resolve {
                name: zone.to_string(),
                message: "the zone has no NS records".to_owned(),
            });
        }
        nameservers.sort_unstable();
        nameservers.dedup();
        for nameserver in nameservers {
            let values = self.served_txt_values(&nameserver, fqdn).await?;
            if !values.iter().any(|served| served == value.as_str()) {
                return Ok(TxtRecordStatus::Pending { nameserver, values });
            }
        }
        Ok(TxtRecordStatus::Propagated)
    }

    /// Asks `nameserver` for the TXT records at `fqdn` and returns their values.
    async fn served_txt_values(
        &self,
        nameserver: &Fqdn,
        fqdn: &Fqdn,
    ) -> Result<Vec<String>, DnsError> {
        let addresses: Vec<IpAddr> = self
            .resolver
            .lookup_ip(to_name(nameserver)?)
            .await
            .map_err(|error| resolve_error(nameserver.as_str(), &error))?
            .iter()
            .collect();
        let name = to_name(fqdn)?;
        // UDP, with TCP for a truncated answer; then TCP alone if UDP got no answer at all.
        let mut result = self
            .ask_authoritative(&addresses, &udp_and_tcp(), &name)
            .await;
        if matches!(&result, Err(error) if error.is_transport_error()) {
            result = self
                .ask_authoritative(&addresses, &[ConnectionConfig::tcp()], &name)
                .await;
        }
        let lookup = match result {
            Ok(lookup) => lookup,
            Err(error) if error.is_no_records_found() => return Ok(Vec::new()),
            Err(error) => {
                return Err(DnsError::Resolve {
                    name: fqdn.to_string(),
                    message: format!("name server `{nameserver}` failed to answer: {error}"),
                });
            }
        };
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                // A value may be split into several character-strings; the CA joins them.
                RData::TXT(txt) if record.name == name => {
                    Some(String::from_utf8_lossy(&txt.txt_data.concat()).into_owned())
                }
                _ => None,
            })
            .collect())
    }

    /// Asks the name server at `addresses` for the TXT records at `name` over `connections`,
    /// without recursion and without a cache, and without retrying, since the caller polls.
    async fn ask_authoritative(
        &self,
        addresses: &[IpAddr],
        connections: &[ConnectionConfig],
        name: &Name,
    ) -> Result<Lookup, NetError> {
        let config = ResolverConfig::from_name_servers(
            addresses
                .iter()
                .map(|ip| name_server(SocketAddr::new(*ip, self.authoritative_port), connections))
                .collect(),
        );
        let mut builder = Resolver::builder_with_config(config, TokioRuntimeProvider::default());
        let options = builder.options_mut();
        // The server must answer from its own zone data, and every check must reach it.
        options.recursion_desired = false;
        options.cache_size = 0;
        options.use_hosts_file = ResolveHosts::Never;
        options.timeout = self.authoritative_timeout;
        options.attempts = 0;
        builder.build()?.lookup(name.clone(), RecordType::TXT).await
    }
}

impl Debug for ZoneLocator {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZoneLocator").finish_non_exhaustive()
    }
}

/// UDP, and TCP for answers truncated over UDP.
fn udp_and_tcp() -> [ConnectionConfig; 2] {
    [ConnectionConfig::udp(), ConnectionConfig::tcp()]
}

/// A name server at `address`, reached over `connections`.
fn name_server(address: SocketAddr, connections: &[ConnectionConfig]) -> NameServerConfig {
    let connections = connections
        .iter()
        .cloned()
        .map(|mut connection| {
            connection.port = address.port();
            connection
        })
        .collect();
    NameServerConfig::new(address.ip(), true, connections)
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

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex, PoisonError};

    use hickory_resolver::proto::op::{Message, ResponseCode};
    use hickory_resolver::proto::rr::Record;
    use hickory_resolver::proto::rr::rdata::{A, NS, SOA, TXT};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::task::JoinHandle;

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    const ZONE: &str = "example.test.";
    const NS1: &str = "ns1.example.test.";
    const NS2: &str = "ns2.example.test.";
    const RECORD: &str = "_acme-challenge.www.example.test.";

    /// The answer to one TXT query for [`RECORD`].
    #[derive(Clone)]
    enum TxtAnswer {
        /// These values, or NXDOMAIN if there are none.
        Values(Vec<String>),
        /// REFUSED.
        Refused,
    }

    struct ServerState {
        /// Answers to the TXT queries, in order; the last one repeats.
        script: Vec<TxtAnswer>,
        /// The recursion-desired flag of each TXT query.
        recursion_desired: Vec<bool>,
    }

    /// A DNS server on 127.0.0.1 that plays both the recursive resolver and the two
    /// authoritative name servers of [`ZONE`], whose addresses are 127.0.0.1.
    struct TestServer {
        address: SocketAddr,
        state: Arc<Mutex<ServerState>>,
        tasks: Vec<JoinHandle<()>>,
    }

    impl TestServer {
        async fn start(script: Vec<TxtAnswer>) -> Result<Self, Box<dyn Error>> {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let address = socket.local_addr()?;
            let state = Arc::new(Mutex::new(ServerState {
                script,
                recursion_desired: Vec::new(),
            }));
            let task = tokio::spawn(serve(socket, Arc::clone(&state)));
            Ok(Self {
                address,
                state,
                tasks: vec![task],
            })
        }

        /// Also serves the authoritative name servers over TCP alone, on a port of their own,
        /// and returns that port.
        async fn serve_over_tcp_only(&mut self) -> Result<u16, Box<dyn Error>> {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let port = listener.local_addr()?.port();
            let state = Arc::clone(&self.state);
            self.tasks.push(tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(serve_connection(stream, Arc::clone(&state)));
                }
            }));
            Ok(port)
        }

        fn locator(&self) -> Result<ZoneLocator, DnsError> {
            Ok(ZoneLocator::with_nameservers(&[self.address])?
                .with_authoritative_port(self.address.port()))
        }

        fn recursion_desired(&self) -> Vec<bool> {
            self.state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .recursion_desired
                .clone()
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            for task in &self.tasks {
                task.abort();
            }
        }
    }

    async fn serve(socket: UdpSocket, state: Arc<Mutex<ServerState>>) {
        let mut buffer = [0; 4096];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            let Ok(response) = Message::from_vec(&buffer[..length])
                .map_err(Box::from)
                .and_then(|query| answer(&query, &state))
            else {
                continue;
            };
            if socket.send_to(&response, peer).await.is_err() {
                return;
            }
        }
    }

    /// Answers the queries on a TCP connection, each framed by its two-byte length.
    async fn serve_connection(mut stream: TcpStream, state: Arc<Mutex<ServerState>>) {
        loop {
            let mut length = [0; 2];
            if stream.read_exact(&mut length).await.is_err() {
                return;
            }
            let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
            if stream.read_exact(&mut query).await.is_err() {
                return;
            }
            let Some(response) = Message::from_vec(&query)
                .ok()
                .and_then(|query| answer(&query, &state).ok())
            else {
                return;
            };
            let Ok(length) = u16::try_from(response.len()) else {
                return;
            };
            if stream.write_all(&length.to_be_bytes()).await.is_err()
                || stream.write_all(&response).await.is_err()
            {
                return;
            }
        }
    }

    /// Answers `query` and encodes the response.
    fn answer(query: &Message, state: &Mutex<ServerState>) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut response = Message::response(query.metadata.id, query.metadata.op_code);
        response.metadata.authoritative = true;
        response.metadata.recursion_desired = query.metadata.recursion_desired;
        response.queries.clone_from(&query.queries);
        let question = query.queries.first().ok_or("the query has no question")?;
        let owner = question.name().clone();
        let records = match (owner.to_ascii().as_str(), question.query_type()) {
            (ZONE, RecordType::SOA) => vec![RData::SOA(soa()?)],
            (ZONE, RecordType::NS) => vec![
                RData::NS(NS(Name::from_ascii(NS2)?)),
                RData::NS(NS(Name::from_ascii(NS1)?)),
            ],
            (NS1 | NS2, RecordType::A) => vec![RData::A(A(Ipv4Addr::LOCALHOST))],
            (RECORD, RecordType::TXT) => {
                let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
                let index = state.recursion_desired.len();
                let answer = state
                    .script
                    .get(index)
                    .or(state.script.last())
                    .cloned()
                    .ok_or("the TXT script is empty")?;
                state
                    .recursion_desired
                    .push(query.metadata.recursion_desired);
                match answer {
                    TxtAnswer::Values(values) if values.is_empty() => {
                        response.metadata.response_code = ResponseCode::NXDomain;
                        Vec::new()
                    }
                    TxtAnswer::Values(values) => values
                        .into_iter()
                        .map(|value| TXT::try_new([value.into_bytes()].into_iter()).map(RData::TXT))
                        .collect::<Result<_, _>>()?,
                    TxtAnswer::Refused => {
                        response.metadata.response_code = ResponseCode::Refused;
                        return Ok(response.to_vec()?);
                    }
                }
            }
            _ => Vec::new(),
        };
        if records.is_empty() {
            // Negative answers carry the zone's SOA record.
            response.add_authority(Record::from_rdata(
                Name::from_ascii(ZONE)?,
                60,
                RData::SOA(soa()?),
            ));
        }
        for data in records {
            response.add_answer(Record::from_rdata(owner.clone(), 60, data));
        }
        Ok(response.to_vec()?)
    }

    fn soa() -> Result<SOA, Box<dyn Error>> {
        Ok(SOA::new(
            Name::from_ascii(NS1)?,
            Name::from_ascii("hostmaster.example.test.")?,
            1,
            3600,
            600,
            86_400,
            60,
        ))
    }

    fn values(values: &[&Dns01TxtValue]) -> TxtAnswer {
        TxtAnswer::Values(
            values
                .iter()
                .map(|value| value.as_str().to_owned())
                .collect(),
        )
    }

    #[tokio::test]
    async fn check_asks_every_authoritative_name_server_without_recursion() -> TestResult {
        let value = Dns01TxtValue::from_digest(&[1; 32]);
        let other = Dns01TxtValue::from_digest(&[2; 32]);
        let server = TestServer::start(vec![
            // First check: ns1 has no record yet.
            values(&[]),
            // Second check: ns1 serves another value only.
            values(&[&other]),
            // Third check: ns1 serves the value, ns2 does not yet.
            values(&[&other, &value]),
            values(&[]),
            // Fourth check: both serve the value.
            values(&[&value]),
            values(&[&value]),
        ])
        .await?;
        let locator = server.locator()?;
        let record = Fqdn::try_new(RECORD)?;
        let ns1 = Fqdn::try_new(NS1)?;
        let ns2 = Fqdn::try_new(NS2)?;

        assert_eq!(
            locator.check_txt_record(&record, &value).await?,
            TxtRecordStatus::Pending {
                nameserver: ns1.clone(),
                values: Vec::new(),
            }
        );
        assert_eq!(
            locator.check_txt_record(&record, &value).await?,
            TxtRecordStatus::Pending {
                nameserver: ns1,
                values: vec![other.as_str().to_owned()],
            }
        );
        assert_eq!(
            locator.check_txt_record(&record, &value).await?,
            TxtRecordStatus::Pending {
                nameserver: ns2,
                values: Vec::new(),
            }
        );
        assert_eq!(
            locator.check_txt_record(&record, &value).await?,
            TxtRecordStatus::Propagated
        );
        assert_eq!(
            server.recursion_desired(),
            [false; 6],
            "each check must ask the name servers themselves, once per name server it reaches"
        );
        Ok(())
    }

    #[tokio::test]
    async fn check_asks_over_tcp_when_udp_gets_no_answer() -> TestResult {
        let value = Dns01TxtValue::from_digest(&[1; 32]);
        let mut server = TestServer::start(vec![values(&[&value])]).await?;
        let port = server.serve_over_tcp_only().await?;
        let locator = ZoneLocator::with_nameservers(&[server.address])?
            .with_authoritative_port(port)
            .with_authoritative_timeout(Duration::from_millis(200));

        assert_eq!(
            locator
                .check_txt_record(&Fqdn::try_new(RECORD)?, &value)
                .await?,
            TxtRecordStatus::Propagated
        );
        assert_eq!(
            server.recursion_desired(),
            [false; 2],
            "each name server must be asked over TCP once UDP gets no answer"
        );
        Ok(())
    }

    #[tokio::test]
    async fn check_fails_when_a_name_server_refuses_to_answer() -> TestResult {
        let server = TestServer::start(vec![TxtAnswer::Refused]).await?;
        let locator = server.locator()?;
        let error = locator
            .check_txt_record(
                &Fqdn::try_new(RECORD)?,
                &Dns01TxtValue::from_digest(&[1; 32]),
            )
            .await
            .expect_err("a refusal is not an answer");
        assert!(
            matches!(&error, DnsError::Resolve { name, message }
                if name == RECORD && message.contains("name server `ns1.example.test.`")),
            "{error}"
        );
        Ok(())
    }
}
