use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::num::NonZeroU64;
use std::str;
use std::time::Duration;

use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, Response};
use lers_http::{HttpTransport, ReqwestTransport};
use lers_proto::Fqdn;
use roxmltree::{Document, Node};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use time::OffsetDateTime;

use crate::cloud_api::{self, Backoff, path_segment, query_string, send};
use crate::cloud_vendor::{self, CloudVendor, ZoneMatch};
use crate::config_error::ConfigError;
use crate::dns_error::DnsError;
use crate::field_spec::FieldSpec;
use crate::propagation::Propagation;
use crate::provider_delegation::delegate_dns_provider;
use crate::provider_options::ProviderOptions;
use crate::provider_registry::ConfigurableProvider;
use crate::record_name_style::RecordNameStyle;
use crate::request_signing::{CanonicalRequest, sha256_hex};
use crate::rrset_provider::{RrsetProvider, RrsetVendor, TxtRecordSet};
use crate::sigv4_signer;
use crate::vendor_error::{VendorError, VendorErrorKind};

/// Provider kind name.
const KIND: &str = "route53";
/// Default host name of the Route 53 API.
const DEFAULT_ENDPOINT: &str = "route53.amazonaws.com";
/// Default region in the credential scope of the signature, the one that the default endpoint
/// expects.
const DEFAULT_REGION: &str = "us-east-1";
/// Service name in the credential scope of the signature.
const SERVICE: &str = "route53";
/// Path of the API version that the provider uses.
const API_PATH: &str = "/2013-04-01";
/// XML namespace of that API version.
const XML_NAMESPACE: &str = "https://route53.amazonaws.com/doc/2013-04-01/";
/// Content type of a request with a body.
const XML_CONTENT_TYPE: &str = "application/xml";
/// Default TTL of the TXT records, in seconds.
const DEFAULT_TTL: u32 = 60;
/// Default timeout for a single API request, in seconds.
const DEFAULT_TIMEOUT_SECS: NonZeroU64 = NonZeroU64::new(30).unwrap();
/// Hosted zones requested per lookup; the most that the API returns at once.
const MAX_ZONES: &str = "100";
/// Interval between the checks of whether a change has reached all Route 53 name servers.
const CHANGE_POLLING_INTERVAL: Duration = Duration::from_secs(4);
/// Status of a change that all Route 53 name servers have applied.
const IN_SYNC: &str = "INSYNC";
/// Error code of a change batch that does not fit the current records, for example because
/// another client changed them after they were read.
const INVALID_CHANGE_BATCH: &str = "InvalidChangeBatch";
/// Error code of a rate limit.
const THROTTLING: &str = "Throttling";
/// Error code of a request made while an earlier change is still being applied.
const PRIOR_REQUEST_NOT_COMPLETE: &str = "PriorRequestNotComplete";

/// Configuration for the Amazon Route 53 provider.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route53DnsConfig {
    /// Access key ID of an IAM user or role. It needs the `route53:ListResourceRecordSets`,
    /// `route53:ChangeResourceRecordSets` and `route53:GetChange` actions, and
    /// `route53:ListHostedZonesByName` unless `hosted_zone_id` is set. In a
    /// [`ProviderConfig`](crate::ProviderConfig), `access_key_id_file` can name a file that holds
    /// it, as can the `_file` keys of the other credentials.
    pub access_key_id: SecretString,
    /// Secret access key that belongs to `access_key_id`.
    pub secret_access_key: SecretString,
    /// Session token of temporary credentials, such as those from AWS Security Token Service
    /// (STS).
    #[serde(default)]
    pub session_token: Option<SecretString>,
    /// ID of the hosted zone that holds the records, such as `Z1D633PJN98FT9`. Without it, the
    /// zone is the public hosted zone whose name is the longest suffix of the record name.
    #[serde(default)]
    pub hosted_zone_id: Option<String>,
    /// Host name of the API: `route53.amazonaws.com.cn` in the China Regions, and
    /// `route53.us-gov.amazonaws.com` in AWS GovCloud (US).
    #[serde(default = "default_endpoint")]
    pub endpoint: String,
    /// Region in the credential scope of the signature: `cn-northwest-1` in the China Regions,
    /// and `us-gov-west-1` in AWS GovCloud (US).
    #[serde(default = "default_region")]
    pub region: String,
    /// TTL of the TXT records, in seconds.
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    /// Timeout for a single API request, in seconds.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: NonZeroU64,
    /// Maximum time, in seconds, to wait until Route 53 has applied a change on its name servers,
    /// and then until every authoritative name server of the zone serves the record: the
    /// provider's [`Propagation::timeout`](crate::Propagation::timeout); 120 if unset.
    #[serde(default)]
    pub propagation_timeout_secs: Option<u64>,
}

fn default_endpoint() -> String {
    DEFAULT_ENDPOINT.to_owned()
}

fn default_region() -> String {
    DEFAULT_REGION.to_owned()
}

fn default_ttl() -> u32 {
    DEFAULT_TTL
}

fn default_timeout_secs() -> NonZeroU64 {
    DEFAULT_TIMEOUT_SECS
}

/// Provider that publishes TXT records through the API of Amazon Route 53.
///
/// Requests carry AWS Signature Version 4. Route 53 keeps every TXT value of a name in one
/// record set, so presenting a value replaces the set with one that also holds it, and cleanup
/// replaces the set with one without its value, or deletes the set when no other value is left.
/// A change deletes the set as it was read and creates its replacement in one batch, which Route
/// 53 applies only as a whole: if another client changed the set in the meantime, the batch
/// fails, and the provider reads the set again and retries. One instance changes one record set
/// of a hosted zone at a time, because Route 53 rejects a request that comes while it still
/// processes another for the same hosted zone. Because changes use the `DELETE` and `CREATE`
/// actions and never `UPSERT`, an IAM policy that limits
/// `route53:ChangeResourceRecordSetsActions` must allow both.
///
/// Presenting a value waits until Route 53 reports that all of its name servers have applied
/// the change (`INSYNC`), for at most the propagation timeout, and fails if they have not.
/// The provider does not change record sets with a routing policy or alias records: presenting
/// or cleaning up a value at a name that has one fails.
pub struct Route53DnsProvider<T: HttpTransport = ReqwestTransport> {
    engine: RrsetProvider<Route53<T>>,
}

/// The requests of the Route 53 API.
struct Route53<T> {
    config: Route53DnsConfig,
    transport: T,
    /// Host name of the API, in lowercase.
    host: String,
    /// The configured hosted zone ID, without the `/hostedzone/` prefix.
    hosted_zone_id: Option<String>,
}

/// A hosted zone, as `ListHostedZonesByName` lists it.
#[derive(Debug)]
struct HostedZone {
    id: String,
    name: String,
    private: bool,
}

/// A record set, as `ListResourceRecordSets` lists it.
#[derive(Debug)]
struct ListedRecordSet {
    name: String,
    record_type: String,
    /// TTL, which alias records do not have.
    ttl: Option<u32>,
    values: Vec<String>,
    /// Whether the set has a routing policy or is an alias record.
    special: bool,
}

/// The ID and status of a change.
#[derive(Debug)]
struct ChangeInfo {
    id: String,
    status: String,
}

impl Route53DnsProvider {
    /// Creates a provider that connects with a [`ReqwestTransport`], through the proxy of
    /// `options` if it names one.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::InvalidConfig`] if a setting cannot be used in a request, and
    /// [`DnsError::Transport`] if the transport cannot be set up.
    pub fn new(config: Route53DnsConfig, options: &ProviderOptions) -> Result<Self, DnsError> {
        let timeout = Duration::from_secs(config.timeout_secs.get());
        let transport = cloud_api::default_transport(KIND, timeout, options)?;
        Self::with_transport(config, transport)
    }
}

impl<T: HttpTransport> Route53DnsProvider<T> {
    /// Creates a provider that sends its requests through `transport`.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::InvalidConfig`] if a setting cannot be used in a request.
    pub fn with_transport(config: Route53DnsConfig, transport: T) -> Result<Self, DnsError> {
        if !is_alphanumeric(config.access_key_id.expose_secret()) {
            return Err(invalid_config(
                "access_key_id",
                "must be letters and digits, such as `AKIAIOSFODNN7EXAMPLE`",
            ));
        }
        if config.secret_access_key.expose_secret().is_empty() {
            return Err(invalid_config("secret_access_key", "must not be empty"));
        }
        if let Some(token) = &config.session_token
            && !is_header_token(token.expose_secret())
        {
            return Err(invalid_config(
                "session_token",
                "must be visible ASCII characters without spaces",
            ));
        }
        let hosted_zone_id = match &config.hosted_zone_id {
            Some(id) => {
                let id = id.strip_prefix("/hostedzone/").unwrap_or(id);
                if !is_alphanumeric(id) {
                    return Err(invalid_config(
                        "hosted_zone_id",
                        "must be the ID of a hosted zone, such as `Z1D633PJN98FT9`",
                    ));
                }
                Some(id.to_owned())
            }
            None => None,
        };
        if !is_host_name(&config.endpoint) {
            return Err(invalid_config(
                "endpoint",
                "must be a host name such as `route53.amazonaws.com`",
            ));
        }
        if !is_region(&config.region) {
            return Err(invalid_config(
                "region",
                "must be the name of a region, such as `us-east-1`",
            ));
        }
        Ok(Self {
            engine: RrsetProvider::new(Route53 {
                host: config.endpoint.to_ascii_lowercase(),
                config,
                transport,
                hosted_zone_id,
            }),
        })
    }
}

impl<T: HttpTransport> CloudVendor for Route53<T> {
    const KIND: &'static str = KIND;
    const RECORD_NAME_STYLE: RecordNameStyle = RecordNameStyle::FqdnWithTrailingDot;
    /// The hosted zone ID, without the `/hostedzone/` prefix.
    type Zone = String;

    fn propagation(&self) -> Propagation {
        cloud_vendor::propagation(self.config.ttl, self.config.propagation_timeout_secs)
    }

    /// Returns the configured hosted zone, or else the public hosted zone named after the most
    /// specific candidate.
    async fn find_zone(
        &self,
        _: &Fqdn,
        candidates: &[Fqdn],
    ) -> Result<Option<ZoneMatch<String>>, VendorError> {
        if let Some(id) = &self.hosted_zone_id {
            return Ok(Some(ZoneMatch {
                apex: None,
                zone: id.clone(),
            }));
        }
        let path = format!("{API_PATH}/hostedzonesbyname");
        for candidate in candidates {
            // The list starts at the zones named `candidate`, if there are any.
            let query = query_string(&[
                ("dnsname", candidate.without_trailing_dot()),
                ("maxitems", MAX_ZONES),
            ]);
            let zones = self
                .call(&Method::GET, &path, &query, &[], read_hosted_zones)
                .await?;
            let mut public = zones
                .into_iter()
                .filter(|zone| !zone.private && same_name(&zone.name, candidate));
            if let Some(zone) = public.next() {
                if public.next().is_some() {
                    return Err(provider_error(format!(
                        "several public hosted zones are named `{candidate}`; set \
                         `hosted_zone_id` to choose one"
                    )));
                }
                let id = zone.id.strip_prefix("/hostedzone/").unwrap_or(&zone.id);
                return Ok(Some(ZoneMatch {
                    apex: Some(candidate.clone()),
                    zone: path_segment(id, "hosted zone ID")?.to_owned(),
                }));
            }
        }
        Ok(None)
    }
}

impl<T: HttpTransport> RrsetVendor for Route53<T> {
    const CHANGE_POLLING_INTERVAL: Duration = CHANGE_POLLING_INTERVAL;
    /// The change ID, without the `/change/` prefix.
    type Change = String;

    async fn read_txt(
        &self,
        zone: &String,
        fqdn: &Fqdn,
        _: &str,
    ) -> Result<Option<TxtRecordSet>, VendorError> {
        let path = format!("{API_PATH}/hostedzone/{zone}/rrset");
        // The list starts at the first record set whose name and type do not come before these
        // in the order of the list: the TXT record set of `fqdn`, if it exists.
        let query = query_string(&[
            ("maxitems", "1"),
            ("name", fqdn.without_trailing_dot()),
            ("type", "TXT"),
        ]);
        let sets = self
            .call(&Method::GET, &path, &query, &[], read_record_sets)
            .await?;
        let Some(set) = sets
            .into_iter()
            .next()
            .filter(|set| set.record_type == "TXT" && same_name(&set.name, fqdn))
        else {
            return Ok(None);
        };
        match set.ttl {
            Some(ttl) if !set.special => Ok(Some(TxtRecordSet {
                ttl,
                values: set.values,
            })),
            _ => Err(provider_error(format!(
                "the TXT record set of `{fqdn}` has a routing policy or is an alias record, which \
                 this provider does not change"
            ))),
        }
    }

    /// Deletes the set as it was read and creates the edited one in one batch, which Route 53
    /// rejects if the set has changed since it was read.
    async fn write_txt(
        &self,
        zone: &String,
        _: &Fqdn,
        name: &str,
        current: Option<&TxtRecordSet>,
        edited: Option<&TxtRecordSet>,
    ) -> Result<Option<String>, VendorError> {
        let path = format!("{API_PATH}/hostedzone/{zone}/rrset/");
        let body = change_batch(name, current, edited);
        let change = self
            .call(&Method::POST, &path, "", &body, read_change_info)
            .await?;
        if change.status == IN_SYNC {
            return Ok(None);
        }
        let id = change.id.strip_prefix("/change/").unwrap_or(&change.id);
        Ok(Some(path_segment(id, "change ID")?.to_owned()))
    }

    async fn is_applied(&self, change: &String) -> Result<bool, VendorError> {
        let path = format!("{API_PATH}/change/{change}");
        let change = self
            .call(&Method::GET, &path, "", &[], read_change_info)
            .await?;
        Ok(change.status == IN_SYNC)
    }
}

impl<T: HttpTransport> Route53<T> {
    /// Sends `method path?query` with `body`, retrying transient failures and rate limits, and
    /// returns what `read` finds in the response.
    async fn call<R>(
        &self,
        method: &Method,
        path: &str,
        query: &str,
        body: &[u8],
        read: impl Fn(Node<'_, '_>) -> Option<R>,
    ) -> Result<R, VendorError> {
        let mut backoff = Backoff::default();
        loop {
            let request = signed_request(
                &self.config,
                &self.host,
                method,
                path,
                query,
                body.to_vec(),
                OffsetDateTime::now_utc(),
            )?;
            match send(&self.transport, request)
                .await
                .and_then(|response| parse_response(&response, &read))
            {
                Err(error) => {
                    backoff
                        .retry_after(error, VendorError::is_retryable)
                        .await?;
                }
                result => return result,
            }
        }
    }
}

impl<T: HttpTransport> Debug for Route53DnsProvider<T> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Route53DnsProvider")
            .field("config", &self.engine.vendor().config)
            .finish_non_exhaustive()
    }
}

delegate_dns_provider!(Route53DnsProvider);

impl ConfigurableProvider for Route53DnsProvider {
    const KIND: &'static str = KIND;
    const DESCRIPTION: &'static str =
        "Amazon Route 53: manages TXT records through the Route 53 API with an AWS access key";
    const ALIASES: &'static [&'static str] = &["aws"];
    const FIELDS: &'static [FieldSpec] = &[
        FieldSpec::required("access_key_id", "Access key ID of an IAM user or role").secret(),
        FieldSpec::required(
            "secret_access_key",
            "Secret access key that belongs to access_key_id",
        )
        .secret(),
        FieldSpec::optional(
            "session_token",
            "Session token of temporary credentials, such as those from AWS STS",
        )
        .secret(),
        FieldSpec::optional(
            "hosted_zone_id",
            "ID of the hosted zone that holds the records; the public hosted zone is found by \
             name when unset",
        ),
        FieldSpec::optional(
            "endpoint",
            "Host name of the API; route53.amazonaws.com.cn in the China Regions",
        )
        .with_default(DEFAULT_ENDPOINT),
        FieldSpec::optional(
            "region",
            "Region in the credential scope of the signature; cn-northwest-1 in the China \
             Regions",
        )
        .with_default(DEFAULT_REGION),
        FieldSpec::optional("ttl", "TTL of the TXT records, in seconds").with_default("60"),
        FieldSpec::optional(
            "timeout_secs",
            "Timeout for a single API request, in seconds",
        )
        .with_default("30"),
        FieldSpec::optional(
            "propagation_timeout_secs",
            "Maximum time, in seconds, to wait until Route 53 has applied a change, and then \
             until every authoritative name server of the zone serves the record",
        )
        .with_default("120"),
    ];
    type Config = Route53DnsConfig;

    fn from_config(config: Self::Config, options: &ProviderOptions) -> Result<Self, DnsError> {
        Self::new(config, options)
    }
}

/// Builds the signed request `method path?query` to `host` with `body`, sent at `now`.
///
/// `path` must need no percent-encoding, and `query` must be in canonical form, as
/// [`query_string`] builds it.
fn signed_request(
    config: &Route53DnsConfig,
    host: &str,
    method: &Method,
    path: &str,
    query: &str,
    body: Vec<u8>,
    now: OffsetDateTime,
) -> Result<Request<Vec<u8>>, VendorError> {
    let amz_date = sigv4_signer::amz_date(now);
    let mut headers = BTreeMap::from([("host", host), ("x-amz-date", amz_date.as_str())]);
    if !body.is_empty() {
        headers.insert("content-type", XML_CONTENT_TYPE);
    }
    if let Some(token) = &config.session_token {
        headers.insert("x-amz-security-token", token.expose_secret());
    }
    let canonical = CanonicalRequest::new(method, path, query, &headers, &sha256_hex(&body));
    let mut authorization = HeaderValue::from_str(&sigv4_signer::authorization(
        config.access_key_id.expose_secret(),
        config.secret_access_key.expose_secret(),
        &config.region,
        SERVICE,
        now,
        &canonical,
    ))
    .map_err(http::Error::from)?;
    authorization.set_sensitive(true);
    let uri = if query.is_empty() {
        format!("https://{host}{path}")
    } else {
        format!("https://{host}{path}?{query}")
    };
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(uri)
        .header(AUTHORIZATION, authorization)
        .header("x-amz-date", amz_date);
    if !body.is_empty() {
        builder = builder.header(CONTENT_TYPE, XML_CONTENT_TYPE);
    }
    if let Some(token) = &config.session_token {
        let mut token = HeaderValue::from_str(token.expose_secret()).map_err(http::Error::from)?;
        token.set_sensitive(true);
        builder = builder.header("x-amz-security-token", token);
    }
    Ok(builder.body(body)?)
}

/// Builds the body of a `ChangeResourceRecordSets` request that replaces the TXT record set
/// `current` named `name` with `edited`; either can be absent.
fn change_batch(
    name: &str,
    current: Option<&TxtRecordSet>,
    edited: Option<&TxtRecordSet>,
) -> Vec<u8> {
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <ChangeResourceRecordSetsRequest xmlns=\"{XML_NAMESPACE}\"><ChangeBatch><Changes>"
    );
    for (action, set) in [("DELETE", current), ("CREATE", edited)] {
        let Some(set) = set else {
            continue;
        };
        for part in [
            "<Change><Action>",
            action,
            "</Action><ResourceRecordSet><Name>",
        ] {
            xml.push_str(part);
        }
        push_escaped(&mut xml, name);
        for part in [
            "</Name><Type>TXT</Type><TTL>",
            &set.ttl.to_string(),
            "</TTL><ResourceRecords>",
        ] {
            xml.push_str(part);
        }
        for value in &set.values {
            xml.push_str("<ResourceRecord><Value>");
            push_escaped(&mut xml, value);
            xml.push_str("</Value></ResourceRecord>");
        }
        xml.push_str("</ResourceRecords></ResourceRecordSet></Change>");
    }
    xml.push_str("</Changes></ChangeBatch></ChangeResourceRecordSetsRequest>");
    xml.into_bytes()
}

/// Appends `text` to `xml`, escaping the characters that XML character data cannot hold as
/// they are.
fn push_escaped(xml: &mut String, text: &str) {
    for character in text.chars() {
        match character {
            '&' => xml.push_str("&amp;"),
            '<' => xml.push_str("&lt;"),
            '>' => xml.push_str("&gt;"),
            _ => xml.push(character),
        }
    }
}

/// Returns what an error response means: a change batch that does not fit the current records,
/// a rate limit, a change sent before the previous one is applied, a hosted zone or change that
/// does not exist, or what the status says.
fn error_kind(status: u16, code: &str) -> VendorErrorKind {
    match code {
        INVALID_CHANGE_BATCH => VendorErrorKind::Conflict,
        THROTTLING => VendorErrorKind::RateLimited,
        PRIOR_REQUEST_NOT_COMPLETE => VendorErrorKind::Transient,
        _ if status == 404 => VendorErrorKind::NotFound,
        _ => VendorErrorKind::from_status(status),
    }
}

/// Returns what `read` finds in the root element of the XML body of a response, or the error
/// that the body reports.
fn parse_response<R>(
    response: &Response<Vec<u8>>,
    read: impl FnOnce(Node<'_, '_>) -> Option<R>,
) -> Result<R, VendorError> {
    let status = response.status().as_u16();
    let unexpected = |reason: &str| VendorError::unexpected(status, reason);
    let text = str::from_utf8(response.body())
        .map_err(|error| unexpected(&format!("the body is not UTF-8: {error}")))?;
    let document = Document::parse(text)
        .map_err(|error| unexpected(&format!("the body is not XML: {error}")))?;
    let root = document.root_element();
    if let Some((code, message)) = read_error(root) {
        return Err(VendorError::api(
            error_kind(status, code),
            status,
            code,
            &message,
        ));
    }
    if !response.status().is_success() {
        return Err(unexpected("the request failed without an error document"));
    }
    read(root)
        .ok_or_else(|| unexpected(&format!("unexpected `{}` document", root.tag_name().name())))
}

/// Returns the code and message of an error document: an `ErrorResponse`, or the
/// `InvalidChangeBatch` document with which Route 53 rejects a change batch.
fn read_error<'a>(root: Node<'a, '_>) -> Option<(&'a str, String)> {
    if root.has_tag_name("ErrorResponse") {
        let error = child(root, "Error")?;
        let message = child_text(error, "Message").unwrap_or_default();
        return Some((child_text(error, "Code")?, message.to_owned()));
    }
    if root.has_tag_name(INVALID_CHANGE_BATCH) {
        let messages: Vec<&str> = root
            .descendants()
            .filter(|node| node.has_tag_name("Message"))
            .filter_map(|node| node.text())
            .collect();
        return Some((INVALID_CHANGE_BATCH, messages.join("; ")));
    }
    None
}

/// Reads the hosted zones of a `ListHostedZonesByName` response.
fn read_hosted_zones(root: Node<'_, '_>) -> Option<Vec<HostedZone>> {
    if !root.has_tag_name("ListHostedZonesByNameResponse") {
        return None;
    }
    let Some(zones) = child(root, "HostedZones") else {
        return Some(Vec::new());
    };
    elements(zones, "HostedZone")
        .map(|zone| {
            let private =
                child(zone, "Config").and_then(|config| child_text(config, "PrivateZone"));
            Some(HostedZone {
                id: child_text(zone, "Id")?.to_owned(),
                name: child_text(zone, "Name")?.to_owned(),
                private: private == Some("true"),
            })
        })
        .collect()
}

/// Reads the record sets of a `ListResourceRecordSets` response.
fn read_record_sets(root: Node<'_, '_>) -> Option<Vec<ListedRecordSet>> {
    if !root.has_tag_name("ListResourceRecordSetsResponse") {
        return None;
    }
    let Some(sets) = child(root, "ResourceRecordSets") else {
        return Some(Vec::new());
    };
    elements(sets, "ResourceRecordSet")
        .map(|set| {
            let values = match child(set, "ResourceRecords") {
                Some(records) => elements(records, "ResourceRecord")
                    .map(|record| child_text(record, "Value").map(str::to_owned))
                    .collect::<Option<_>>()?,
                None => Vec::new(),
            };
            Some(ListedRecordSet {
                name: child_text(set, "Name")?.to_owned(),
                record_type: child_text(set, "Type")?.to_owned(),
                ttl: child_text(set, "TTL").map(str::parse).transpose().ok()?,
                values,
                special: child(set, "SetIdentifier").is_some()
                    || child(set, "AliasTarget").is_some(),
            })
        })
        .collect()
}

/// Reads the change of a `ChangeResourceRecordSets` or `GetChange` response.
fn read_change_info(root: Node<'_, '_>) -> Option<ChangeInfo> {
    if !root.has_tag_name("ChangeResourceRecordSetsResponse")
        && !root.has_tag_name("GetChangeResponse")
    {
        return None;
    }
    let info = child(root, "ChangeInfo")?;
    Some(ChangeInfo {
        id: child_text(info, "Id")?.to_owned(),
        status: child_text(info, "Status")?.to_owned(),
    })
}

/// Returns the child elements of `node` named `name`, in any namespace.
fn elements<'a, 'input>(
    node: Node<'a, 'input>,
    name: &str,
) -> impl Iterator<Item = Node<'a, 'input>> {
    node.children()
        .filter(move |child| child.has_tag_name(name))
}

/// Returns the first child element of `node` named `name`.
fn child<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    elements(node, name).next()
}

/// Returns the text of the first child element of `node` named `name`.
fn child_text<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    child(node, name)?.text()
}

/// Whether `name`, as Route 53 lists it, is `fqdn`.
fn same_name(name: &str, fqdn: &Fqdn) -> bool {
    name.strip_suffix('.')
        .unwrap_or(name)
        .eq_ignore_ascii_case(fqdn.without_trailing_dot())
}

/// Whether `value` is a non-empty string of ASCII letters and digits.
fn is_alphanumeric(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// Whether `value` can be the value of a header without changes.
fn is_header_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Whether `value` is a host name.
fn is_host_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
}

/// Whether `value` can be the name of a region, such as `us-east-1`.
fn is_region(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn provider_error(message: String) -> VendorError {
    VendorError::Dns(DnsError::Provider {
        provider: KIND.to_owned(),
        message,
    })
}

fn invalid_config(key: &str, message: &str) -> DnsError {
    DnsError::InvalidConfig {
        kind: KIND.to_owned(),
        source: Box::new(ConfigError::Invalid {
            key: key.to_owned(),
            message: message.to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;

    use super::*;

    fn config(session_token: Option<&str>) -> Route53DnsConfig {
        Route53DnsConfig {
            access_key_id: SecretString::from("AKIDEXAMPLE"),
            secret_access_key: SecretString::from("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"),
            session_token: session_token.map(SecretString::from),
            hosted_zone_id: None,
            endpoint: default_endpoint(),
            region: default_region(),
            ttl: DEFAULT_TTL,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            propagation_timeout_secs: None,
        }
    }

    fn response(status: StatusCode, body: &str) -> Response<Vec<u8>> {
        let mut response = Response::new(body.as_bytes().to_vec());
        *response.status_mut() = status;
        response
    }

    /// The expected signatures were computed independently, from the published algorithm.
    #[test]
    fn requests_are_signed_as_they_are_sent() {
        let now = OffsetDateTime::from_unix_timestamp(1_440_938_160).expect("valid timestamp");
        let query = query_string(&[("maxitems", MAX_ZONES), ("dnsname", "example.com")]);
        let request = signed_request(
            &config(None),
            DEFAULT_ENDPOINT,
            &Method::GET,
            "/2013-04-01/hostedzonesbyname",
            &query,
            Vec::new(),
            now,
        )
        .expect("request must build");

        assert_eq!(request.method(), Method::GET);
        assert_eq!(
            request.uri(),
            "https://route53.amazonaws.com/2013-04-01/hostedzonesbyname\
             ?dnsname=example.com&maxitems=100"
        );
        let headers = request.headers();
        assert_eq!(headers["x-amz-date"], "20150830T123600Z");
        assert!(!headers.contains_key(CONTENT_TYPE));
        assert!(!headers.contains_key("x-amz-security-token"));
        assert!(!headers.contains_key("host"));
        assert_eq!(
            headers[AUTHORIZATION],
            "AWS4-HMAC-SHA256 \
             Credential=AKIDEXAMPLE/20150830/us-east-1/route53/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=38568a8b7c07011328b9ea6297bc88eebfd11a307c763baf011a6aa74b700b50"
        );
        assert!(headers[AUTHORIZATION].is_sensitive());

        let body = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
            <ChangeResourceRecordSetsRequest \
            xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"/>"
            .to_vec();
        let request = signed_request(
            &config(Some("session-token-1")),
            DEFAULT_ENDPOINT,
            &Method::POST,
            "/2013-04-01/hostedzone/Z1D633PJN98FT9/rrset/",
            "",
            body.clone(),
            now,
        )
        .expect("request must build");

        assert_eq!(request.method(), Method::POST);
        assert_eq!(
            request.uri(),
            "https://route53.amazonaws.com/2013-04-01/hostedzone/Z1D633PJN98FT9/rrset/"
        );
        assert_eq!(request.body(), &body);
        let headers = request.headers();
        assert_eq!(headers[CONTENT_TYPE], "application/xml");
        assert_eq!(headers["x-amz-security-token"], "session-token-1");
        assert!(headers["x-amz-security-token"].is_sensitive());
        assert_eq!(
            headers[AUTHORIZATION],
            "AWS4-HMAC-SHA256 \
             Credential=AKIDEXAMPLE/20150830/us-east-1/route53/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date;x-amz-security-token, \
             Signature=f6c16196b680397ca599eb714949de1f1dd74f03e38621becac8d038b8d9debe"
        );
    }

    #[test]
    fn change_batches_replace_the_set_as_it_was_read() {
        let name = "_acme-challenge.example.com.";
        let current = TxtRecordSet {
            ttl: 300,
            values: vec!["\"a&b<c>\"".to_owned()],
        };
        let edited = TxtRecordSet {
            ttl: 60,
            values: vec!["\"a&b<c>\"".to_owned(), "\"new\"".to_owned()],
        };

        let body = change_batch(name, Some(&current), Some(&edited));

        let text = str::from_utf8(&body).expect("the body is UTF-8");
        assert_eq!(
            text,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <ChangeResourceRecordSetsRequest \
             xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes>\
             <Change><Action>DELETE</Action><ResourceRecordSet>\
             <Name>_acme-challenge.example.com.</Name><Type>TXT</Type><TTL>300</TTL>\
             <ResourceRecords><ResourceRecord><Value>\"a&amp;b&lt;c&gt;\"</Value>\
             </ResourceRecord></ResourceRecords></ResourceRecordSet></Change>\
             <Change><Action>CREATE</Action><ResourceRecordSet>\
             <Name>_acme-challenge.example.com.</Name><Type>TXT</Type><TTL>60</TTL>\
             <ResourceRecords><ResourceRecord><Value>\"a&amp;b&lt;c&gt;\"</Value>\
             </ResourceRecord><ResourceRecord><Value>\"new\"</Value></ResourceRecord>\
             </ResourceRecords></ResourceRecordSet></Change>\
             </Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"
        );
        // A value that was read goes back exactly as Route 53 listed it.
        let document = Document::parse(text).expect("the body is XML");
        let values: Vec<&str> = document
            .descendants()
            .filter(|node| node.has_tag_name("Value"))
            .filter_map(|node| node.text())
            .collect();
        assert_eq!(values, ["\"a&b<c>\"", "\"a&b<c>\"", "\"new\""]);

        let created = change_batch(name, None, Some(&edited));
        let deleted = change_batch(name, Some(&current), None);
        let actions = |body: &[u8]| -> Vec<String> {
            let text = str::from_utf8(body).expect("the body is UTF-8");
            let document = Document::parse(text).expect("the body is XML");
            document
                .descendants()
                .filter(|node| node.has_tag_name("Action"))
                .filter_map(|node| node.text().map(str::to_owned))
                .collect()
        };
        assert_eq!(actions(&created), ["CREATE"]);
        assert_eq!(actions(&deleted), ["DELETE"]);
    }

    #[test]
    fn error_documents_are_reported() {
        let throttled = parse_response(
            &response(
                StatusCode::BAD_REQUEST,
                "<?xml version=\"1.0\"?>\n<ErrorResponse \
                 xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><Error>\
                 <Type>Sender</Type><Code>Throttling</Code><Message>Rate exceeded</Message>\
                 </Error><RequestId>ab4f1426</RequestId></ErrorResponse>",
            ),
            read_change_info,
        )
        .expect_err("the request failed");
        assert!(
            matches!(&throttled, VendorError::Api { status: 400, code, message, .. }
                if code == "Throttling" && message == "Rate exceeded"),
            "{throttled:?}"
        );
        assert_eq!(throttled.kind(), VendorErrorKind::RateLimited);
        assert!(throttled.is_retryable());

        let conflict = parse_response(
            &response(
                StatusCode::BAD_REQUEST,
                "<?xml version=\"1.0\"?>\n<InvalidChangeBatch \
                 xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><Messages>\
                 <Message>Tried to create resource record set \
                 [name='_acme-challenge.example.com.', type='TXT'] but it already exists\
                 </Message></Messages><RequestId>ab4f1426</RequestId></InvalidChangeBatch>",
            ),
            read_change_info,
        )
        .expect_err("the batch was rejected");
        assert!(
            matches!(&conflict, VendorError::Api { status: 400, code, message, .. }
                if code == INVALID_CHANGE_BATCH && message.ends_with("but it already exists")),
            "{conflict:?}"
        );
        assert_eq!(conflict.kind(), VendorErrorKind::Conflict);
        assert!(!conflict.is_retryable());

        let gateway = parse_response(
            &response(
                StatusCode::BAD_GATEWAY,
                "<html><body>502 Bad Gateway</body></html>",
            ),
            read_change_info,
        )
        .expect_err("the request failed");
        assert!(
            matches!(gateway, VendorError::UnexpectedResponse { status: 502, .. }),
            "{gateway:?}"
        );
        assert!(gateway.is_retryable());

        for body in [
            "{}",
            "<GetHostedZoneResponse/>",
            "<!DOCTYPE r [<!ENTITY e \"INSYNC\">]><GetChangeResponse><ChangeInfo><Id>C1</Id>\
             <Status>&e;</Status></ChangeInfo></GetChangeResponse>",
        ] {
            let error = parse_response(&response(StatusCode::OK, body), read_change_info)
                .expect_err("the body is not a change");
            assert!(
                matches!(error, VendorError::UnexpectedResponse { status: 200, .. }),
                "{body}: {error:?}"
            );
        }
    }
}
