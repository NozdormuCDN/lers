use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::time::Duration;

use aws_lc_rs::rand;
use http::header::{ACCEPT, AUTHORIZATION};
use http::{HeaderValue, Method, Request, Response};
use lers_http::{HttpTransport, ReqwestTransport};
use lers_proto::{Dns01TxtValue, Fqdn};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde::de::{DeserializeOwned, IgnoredAny};
use time::OffsetDateTime;

use crate::acs3_signer;
use crate::cloud_api::{self, query_string, sensitive_header};
use crate::cloud_settings::{self, check_header_value, check_host_name, check_not_empty};
use crate::cloud_vendor::{self, CloudVendor, ConfigurableVendor, ZoneMatch};
use crate::config_error::ConfigError;
use crate::crud_provider::{self, CrudProvider, CrudVendor, TxtRecord};
use crate::field_spec::FieldSpec;
use crate::propagation::Propagation;
use crate::record_name_style::RecordNameStyle;
use crate::request_signing::{CanonicalRequest, EMPTY_BODY_SHA256, hex};
use crate::vendor_error::{VendorError, VendorErrorKind};

/// Provider kind name.
const KIND: &str = "alidns";
/// Default host name of the Alibaba Cloud DNS API.
const DEFAULT_ENDPOINT: &str = "alidns.aliyuncs.com";
/// Version of the Alibaba Cloud DNS API.
const API_VERSION: &str = "2015-01-09";
/// Records requested per page when listing; the largest page size the API documents.
const PAGE_SIZE: u32 = 100;
/// Pages listed at most; more TXT records than this on one name are not expected.
const MAX_PAGES: u32 = 20;
/// Error code of a record with the same name, type and value as an existing one.
const RECORD_EXISTS: &str = "DomainRecordDuplicate";
/// Error codes with which the deletion of a record that no longer exists fails.
const RECORD_GONE: [&str; 2] = ["DomainRecordNotBelongToUser", "InvalidRR.NoExist"];

/// Configuration for the Alibaba Cloud DNS provider.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlibabaDnsConfig {
    /// AccessKey ID of a RAM user or role. It needs the `alidns:DescribeDomains`,
    /// `alidns:AddDomainRecord`, `alidns:DescribeSubDomainRecords` and
    /// `alidns:DeleteDomainRecord` actions, all of which the `AliyunDNSFullAccess` policy grants.
    /// In a [`ProviderConfig`](crate::ProviderConfig), `access_key_id_file` can name a file that
    /// holds it, as can the `_file` keys of the other credentials.
    pub access_key_id: SecretString,
    /// AccessKey secret that belongs to `access_key_id`.
    pub access_key_secret: SecretString,
    /// Security token of temporary credentials from Security Token Service (STS).
    #[serde(default)]
    pub security_token: Option<SecretString>,
    /// Host name of the API.
    #[serde(default = "default_endpoint")]
    pub endpoint: String,
    /// TTL of the TXT records, in seconds.
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    /// Timeout for a single API request, in seconds.
    #[serde(default = "cloud_settings::default_timeout_secs")]
    pub timeout_secs: NonZeroU64,
    /// Maximum time, in seconds, to wait until every authoritative name server of the zone serves
    /// the record: the provider's [`Propagation::timeout`](crate::Propagation::timeout); 120 if
    /// unset.
    #[serde(default)]
    pub propagation_timeout_secs: Option<u64>,
}

fn default_endpoint() -> String {
    DEFAULT_ENDPOINT.to_owned()
}

/// Default TTL of the TXT records, in seconds.
fn default_ttl() -> u32 {
    600
}

/// Provider that publishes TXT records through the API of Alibaba Cloud DNS (Alidns).
///
/// Requests carry the V3 signature of Alibaba Cloud OpenAPI (`ACS3-HMAC-SHA256`). Each value is
/// a TXT record of its own, so a name can hold several values at once, and cleanup deletes only
/// the record that holds its value. The zone is the domain in the account whose name is the
/// longest suffix of the record name.
///
/// `new` builds the provider from a [`AlibabaDnsConfig`]; `with_transport` does too, with
/// another [`HttpTransport`].
pub type AlibabaDnsProvider<T = ReqwestTransport> = CrudProvider<Alidns<T>>;

/// The requests of the Alibaba Cloud DNS API.
pub struct Alidns<T> {
    config: AlibabaDnsConfig,
    transport: T,
}

impl<T: HttpTransport> ConfigurableVendor for Alidns<T> {
    const DESCRIPTION: &'static str =
        "Alibaba Cloud DNS (Alidns): manages TXT records through the API with an AccessKey";
    const ALIASES: &'static [&'static str] = &["aliyun"];
    const FIELDS: &'static [FieldSpec] = &[
        FieldSpec::required(
            "access_key_id",
            "AccessKey ID of a RAM user or role with the AliyunDNSFullAccess policy",
        )
        .secret(),
        FieldSpec::required(
            "access_key_secret",
            "AccessKey secret that belongs to access_key_id",
        )
        .secret(),
        FieldSpec::optional(
            "security_token",
            "Security token of temporary credentials from Security Token Service (STS)",
        )
        .secret(),
        FieldSpec::optional("endpoint", "Host name of the API").with_default(DEFAULT_ENDPOINT),
        FieldSpec::optional("ttl", "TTL of the TXT records, in seconds").with_default("600"),
        cloud_settings::TIMEOUT_SECS,
        crud_provider::PROPAGATION_TIMEOUT_SECS,
    ];
    type Config = AlibabaDnsConfig;
    type Transport = T;

    fn new(config: AlibabaDnsConfig, transport: T) -> Result<Self, ConfigError> {
        check_header_value("access_key_id", Some(&config.access_key_id))?;
        check_not_empty("access_key_secret", &config.access_key_secret)?;
        check_header_value("security_token", config.security_token.as_ref())?;
        check_host_name("endpoint", &config.endpoint, DEFAULT_ENDPOINT)?;
        Ok(Self { config, transport })
    }

    fn config(&self) -> &AlibabaDnsConfig {
        &self.config
    }

    fn request_timeout(config: &AlibabaDnsConfig) -> Duration {
        Duration::from_secs(config.timeout_secs.get())
    }
}

impl<T: HttpTransport> CloudVendor for Alidns<T> {
    const KIND: &'static str = KIND;
    const RECORD_NAME_STYLE: RecordNameStyle = RecordNameStyle::RelativeToZone { apex_marker: "@" };
    /// The name of the domain, as the account reports it.
    type Zone = String;

    fn propagation(&self) -> Propagation {
        cloud_vendor::propagation(self.config.ttl, self.config.propagation_timeout_secs)
    }

    async fn find_zone(
        &self,
        _: &Fqdn,
        candidates: &[Fqdn],
    ) -> Result<Option<ZoneMatch<String>>, VendorError> {
        for candidate in candidates {
            let params = [
                ("KeyWord", candidate.without_trailing_dot()),
                ("SearchMode", "EXACT"),
                ("PageSize", "100"),
            ];
            let found: DomainPage = self.call("DescribeDomains", &params).await?;
            // Internationalized domain names are reported in Unicode, with the ASCII form in
            // `PunyCode`.
            let domain = found.domains.domain.into_iter().find(|domain| {
                [&domain.domain_name, &domain.puny_code]
                    .into_iter()
                    .any(|name| Fqdn::try_new(name).is_ok_and(|name| name == *candidate))
            });
            if let Some(domain) = domain {
                return Ok(Some(ZoneMatch {
                    apex: Some(candidate.clone()),
                    zone: domain.domain_name,
                }));
            }
        }
        Ok(None)
    }
}

impl<T: HttpTransport> CrudVendor for Alidns<T> {
    /// The record ID.
    type Record = String;

    async fn create_txt(
        &self,
        zone: &String,
        _: &Fqdn,
        name: &str,
        value: &Dns01TxtValue,
    ) -> Result<String, VendorError> {
        let ttl = self.config.ttl.to_string();
        let params = [
            ("DomainName", zone.as_str()),
            ("RR", name),
            ("Type", "TXT"),
            ("Value", value.as_str()),
            ("TTL", ttl.as_str()),
        ];
        let added: AddedRecord = self.call("AddDomainRecord", &params).await?;
        Ok(added.record_id)
    }

    async fn list_txt(
        &self,
        zone: &String,
        fqdn: &Fqdn,
        _: &str,
    ) -> Result<Vec<TxtRecord<String>>, VendorError> {
        let page_size = PAGE_SIZE.to_string();
        let mut records = Vec::new();
        for page in 1..=MAX_PAGES {
            let page_number = page.to_string();
            let params = [
                ("DomainName", zone.as_str()),
                ("SubDomain", fqdn.without_trailing_dot()),
                ("Type", "TXT"),
                ("PageNumber", page_number.as_str()),
                ("PageSize", page_size.as_str()),
            ];
            let listed: RecordPage = self.call("DescribeSubDomainRecords", &params).await?;
            let empty = listed.domain_records.record.is_empty();
            records.extend(
                listed
                    .domain_records
                    .record
                    .into_iter()
                    .map(|record| TxtRecord {
                        record: record.record_id,
                        content: record.value,
                    }),
            );
            if empty || records.len() >= listed.total_count {
                break;
            }
        }
        Ok(records)
    }

    async fn delete_txt(&self, _: &String, record: &String) -> Result<(), VendorError> {
        let params = [("RecordId", record.as_str())];
        self.call::<IgnoredAny>("DeleteDomainRecord", &params)
            .await
            .map(drop)
    }
}

impl<T: HttpTransport> Alidns<T> {
    /// Calls `action`, retrying transient failures and throttling, and returns the response.
    async fn call<R: DeserializeOwned>(
        &self,
        action: &str,
        params: &[(&str, &str)],
    ) -> Result<R, VendorError> {
        let mut pairs = params.to_vec();
        pairs.push(("Lang", "en"));
        let query = query_string(&pairs);
        cloud_api::call(
            &self.transport,
            || {
                signed_request(
                    &self.config,
                    action,
                    &query,
                    OffsetDateTime::now_utc(),
                    &nonce()?,
                )
            },
            parse_response,
        )
        .await
    }
}

/// Builds the signed request of `action` with the canonical query string `query`.
fn signed_request(
    config: &AlibabaDnsConfig,
    action: &str,
    query: &str,
    now: OffsetDateTime,
    nonce: &str,
) -> Result<Request<Vec<u8>>, VendorError> {
    let date = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let mut headers = BTreeMap::from([
        ("host", config.endpoint.as_str()),
        ("x-acs-action", action),
        ("x-acs-content-sha256", EMPTY_BODY_SHA256),
        ("x-acs-date", date.as_str()),
        ("x-acs-signature-nonce", nonce),
        ("x-acs-version", API_VERSION),
    ]);
    if let Some(token) = &config.security_token {
        headers.insert("x-acs-security-token", token.expose_secret());
    }
    let canonical = CanonicalRequest::new(&Method::POST, "/", query, &headers, EMPTY_BODY_SHA256);
    let authorization = sensitive_header(&acs3_signer::authorization(
        config.access_key_id.expose_secret(),
        config.access_key_secret.expose_secret(),
        &canonical,
    ))?;
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{}/?{query}", config.endpoint))
        .header(ACCEPT, "application/json")
        .header(AUTHORIZATION, authorization);
    // The transport sets `host` from the URI.
    for (&name, &value) in headers.iter().filter(|(name, _)| **name != "host") {
        let mut value = HeaderValue::from_str(value).map_err(http::Error::from)?;
        value.set_sensitive(name == "x-acs-security-token");
        builder = builder.header(name, value);
    }
    Ok(builder.body(Vec::new())?)
}

/// Returns a random nonce for `x-acs-signature-nonce`.
fn nonce() -> Result<String, VendorError> {
    let mut bytes = [0; 16];
    rand::fill(&mut bytes)
        .map_err(|_| VendorError::provider(KIND, "cannot generate a request nonce"))?;
    Ok(hex(&bytes))
}

/// Returns what an error response means, by its code and otherwise by its status.
fn error_kind(status: u16, code: &str) -> VendorErrorKind {
    if code == RECORD_EXISTS {
        VendorErrorKind::Conflict
    } else if RECORD_GONE.contains(&code) {
        VendorErrorKind::NotFound
    } else if code.starts_with("Throttling") {
        VendorErrorKind::RateLimited
    } else if code.starts_with("InvalidAccessKeyId") {
        VendorErrorKind::Unauthorized
    } else {
        VendorErrorKind::from_status(status)
    }
}

/// Error response of the API.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ErrorBody {
    code: String,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DomainPage {
    #[serde(default)]
    domains: Domains,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Domains {
    #[serde(default)]
    domain: Vec<Domain>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Domain {
    domain_name: String,
    #[serde(default)]
    puny_code: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct AddedRecord {
    record_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RecordPage {
    #[serde(default)]
    total_count: usize,
    #[serde(default)]
    domain_records: DomainRecords,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DomainRecords {
    #[serde(default)]
    record: Vec<DomainRecord>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DomainRecord {
    record_id: String,
    #[serde(default)]
    value: String,
}

/// Returns the body of a successful response, or the error that the response reports.
fn parse_response<R: DeserializeOwned>(response: &Response<Vec<u8>>) -> Result<R, VendorError> {
    let status = response.status().as_u16();
    if response.status().is_success() {
        return serde_json::from_slice(response.body()).map_err(|error| {
            VendorError::unexpected(status, &format!("unexpected response body: {error}"))
        });
    }
    match serde_json::from_slice::<ErrorBody>(response.body()) {
        Ok(error) => Err(VendorError::api(
            error_kind(status, &error.code),
            status,
            error.code,
            &error.message,
        )),
        Err(_) => Err(VendorError::unexpected(
            status,
            "the error response is not an API error",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(security_token: Option<&str>) -> AlibabaDnsConfig {
        AlibabaDnsConfig {
            access_key_id: SecretString::from("YourAccessKeyId"),
            access_key_secret: SecretString::from("YourAccessKeySecret"),
            security_token: security_token.map(SecretString::from),
            endpoint: default_endpoint(),
            ttl: default_ttl(),
            timeout_secs: cloud_settings::default_timeout_secs(),
            propagation_timeout_secs: None,
        }
    }

    /// The expected signatures were computed independently, from the published algorithm.
    #[test]
    fn requests_are_signed_as_they_are_sent() {
        let now = OffsetDateTime::from_unix_timestamp(1_698_315_752).expect("valid timestamp");
        let query = query_string(&[
            ("KeyWord", "example.com"),
            ("SearchMode", "EXACT"),
            ("PageSize", "100"),
            ("Lang", "en"),
        ]);
        let nonce = "3156853299f313e23d1673dc12e1703d";

        let request = signed_request(&config(None), "DescribeDomains", &query, now, nonce)
            .expect("request must build");

        assert_eq!(request.method(), Method::POST);
        assert_eq!(
            request.uri(),
            "https://alidns.aliyuncs.com/?KeyWord=example.com&Lang=en&PageSize=100&SearchMode=EXACT"
        );
        let headers = request.headers();
        assert_eq!(headers["x-acs-action"], "DescribeDomains");
        assert_eq!(headers["x-acs-version"], "2015-01-09");
        assert_eq!(headers["x-acs-date"], "2023-10-26T10:22:32Z");
        assert_eq!(headers["x-acs-signature-nonce"], nonce);
        assert_eq!(headers["x-acs-content-sha256"], EMPTY_BODY_SHA256);
        assert!(!headers.contains_key("host"));
        assert_eq!(request.body(), &Vec::<u8>::new());
        assert_eq!(
            headers[AUTHORIZATION],
            "ACS3-HMAC-SHA256 Credential=YourAccessKeyId,\
             SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;\
             x-acs-signature-nonce;x-acs-version,\
             Signature=0a6fb93e46ec94130027538e098728e53a239494a039c6dc60156c1eb8b229af"
        );
        assert!(headers[AUTHORIZATION].is_sensitive());

        let request = signed_request(
            &config(Some("CAIS-sts-token")),
            "DescribeDomains",
            &query,
            now,
            nonce,
        )
        .expect("request must build");
        let headers = request.headers();
        assert_eq!(headers["x-acs-security-token"], "CAIS-sts-token");
        assert!(headers["x-acs-security-token"].is_sensitive());
        assert_eq!(
            headers[AUTHORIZATION],
            "ACS3-HMAC-SHA256 Credential=YourAccessKeyId,\
             SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;\
             x-acs-security-token;x-acs-signature-nonce;x-acs-version,\
             Signature=5fea7f8a8743b2595dffee07ec5b627e55297109be45d1e5326a73401f98c3bb"
        );
    }

    #[test]
    fn nonces_are_unique() {
        let first = nonce().expect("nonce");
        let second = nonce().expect("nonce");
        assert_eq!(first.len(), 32);
        assert_ne!(first, second);
    }
}
