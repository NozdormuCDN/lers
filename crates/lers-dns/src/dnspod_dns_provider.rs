use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::time::Duration;

use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, Response};
use lers_http::{HttpTransport, ReqwestTransport};
use lers_proto::{Dns01TxtValue, Fqdn};
use secrecy::{ExposeSecret, SecretString};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use crate::cloud_api::{self, json_body, sensitive_header};
use crate::cloud_settings::{self, check_header_value, check_host_name, check_not_empty};
use crate::cloud_vendor::{self, CloudVendor, ConfigurableVendor, ZoneMatch};
use crate::config_error::ConfigError;
use crate::crud_provider::{self, CrudProvider, CrudVendor, TxtRecord};
use crate::field_spec::FieldSpec;
use crate::propagation::Propagation;
use crate::record_name_style::RecordNameStyle;
use crate::request_signing::{CanonicalRequest, sha256_hex};
use crate::tc3_signer;
use crate::vendor_error::{VendorError, VendorErrorKind};

/// Provider kind name.
const KIND: &str = "dnspod";
/// Default host name of the DNSPod API.
const DEFAULT_ENDPOINT: &str = "dnspod.tencentcloudapi.com";
/// Service name in the credential scope of the signature.
const SERVICE: &str = "dnspod";
/// Version of the DNSPod API.
const API_VERSION: &str = "2021-03-23";
/// Content type of every request.
const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";
/// Domains or records requested per page when listing; the largest page size the API allows.
const PAGE_SIZE: usize = 3000;
/// Pages listed at most.
const MAX_PAGES: usize = 10;
/// Name of the default resolution line, which `DEFAULT_LINE_ID` identifies as well.
const DEFAULT_LINE: &str = "默认";
/// ID of the default resolution line.
const DEFAULT_LINE_ID: &str = "0";
/// Error code of a record with the same name, type and value as an existing one.
const RECORD_EXISTS: &str = "InvalidParameter.DomainRecordExist";
/// Error codes of records that do not exist: the deletion of a record that no longer exists
/// fails with them, and the list of a name without records with the second.
const RECORD_GONE: [&str; 2] = [
    "InvalidParameter.RecordIdInvalid",
    "ResourceNotFound.NoDataOfRecord",
];
/// Error code of a rate limit, besides the `RequestLimitExceeded` codes.
const FREQUENCY_LIMIT: &str = "FailedOperation.FrequencyLimit";
/// Error codes of failures that ask to try again later, besides the `InternalError` codes.
const TRY_AGAIN: [&str; 2] = [
    "FailedOperation.UnknowError",
    "InvalidParameter.OperateFailed",
];

/// Configuration for the DNSPod provider.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnspodDnsConfig {
    /// SecretId of a Tencent Cloud API key. It needs the `dnspod:DescribeDomainList`,
    /// `dnspod:CreateRecord`, `dnspod:DescribeRecordList` and `dnspod:DeleteRecord` actions, all
    /// of which the `QcloudDNSPodFullAccess` policy grants. In a
    /// [`ProviderConfig`](crate::ProviderConfig), `secret_id_file` can name a file that holds
    /// it, as can the `_file` keys of the other credentials.
    pub secret_id: SecretString,
    /// SecretKey that belongs to `secret_id`.
    pub secret_key: SecretString,
    /// Token of temporary credentials.
    #[serde(default)]
    pub token: Option<SecretString>,
    /// Host name of the API, such as `dnspod.intl.tencentcloudapi.com` for the international
    /// site.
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

/// Default TTL of the TXT records, in seconds; the smallest TTL of the free plan.
fn default_ttl() -> u32 {
    600
}

/// Provider that publishes TXT records through the DNSPod API of Tencent Cloud (API 3.0).
///
/// Requests carry the `TC3-HMAC-SHA256` signature. Each value is a TXT record of its own, so a
/// name can hold several values at once, and cleanup deletes only the record that holds its
/// value. The zone is the domain in the account whose name is the longest suffix of the record
/// name.
///
/// A new record can take about 30 seconds to appear in the record list, so cleanup deletes a
/// record that this instance created by the ID returned at creation.
///
/// `new` builds the provider from a [`DnspodDnsConfig`]; `with_transport` does too, with
/// another [`HttpTransport`].
pub type DnspodDnsProvider<T = ReqwestTransport> = CrudProvider<Dnspod<T>>;

/// The requests of the DNSPod API.
pub struct Dnspod<T> {
    config: DnspodDnsConfig,
    transport: T,
}

/// A domain of the account.
#[derive(Clone, Debug)]
pub struct Domain {
    name: String,
    id: u64,
}

impl<T: HttpTransport> ConfigurableVendor for Dnspod<T> {
    const DESCRIPTION: &'static str =
        "DNSPod (Tencent Cloud): manages TXT records through API 3.0 with a SecretId and SecretKey";
    const ALIASES: &'static [&'static str] = &["tencentcloud"];
    const FIELDS: &'static [FieldSpec] = &[
        FieldSpec::required(
            "secret_id",
            "SecretId of a Tencent Cloud API key with the QcloudDNSPodFullAccess policy",
        )
        .secret(),
        FieldSpec::required("secret_key", "SecretKey that belongs to secret_id").secret(),
        FieldSpec::optional("token", "Token of temporary credentials").secret(),
        FieldSpec::optional(
            "endpoint",
            "Host name of the API; dnspod.intl.tencentcloudapi.com for the international site",
        )
        .with_default(DEFAULT_ENDPOINT),
        FieldSpec::optional("ttl", "TTL of the TXT records, in seconds").with_default("600"),
        cloud_settings::TIMEOUT_SECS,
        crud_provider::PROPAGATION_TIMEOUT_SECS,
    ];
    type Config = DnspodDnsConfig;
    type Transport = T;

    fn new(config: DnspodDnsConfig, transport: T) -> Result<Self, ConfigError> {
        check_header_value("secret_id", Some(&config.secret_id))?;
        check_not_empty("secret_key", &config.secret_key)?;
        check_header_value("token", config.token.as_ref())?;
        check_host_name("endpoint", &config.endpoint, DEFAULT_ENDPOINT)?;
        Ok(Self { config, transport })
    }

    fn config(&self) -> &DnspodDnsConfig {
        &self.config
    }

    fn request_timeout(config: &DnspodDnsConfig) -> Duration {
        Duration::from_secs(config.timeout_secs.get())
    }
}

impl<T: HttpTransport> CloudVendor for Dnspod<T> {
    const KIND: &'static str = KIND;
    const RECORD_NAME_STYLE: RecordNameStyle = RecordNameStyle::RelativeToZone { apex_marker: "@" };
    type Zone = Domain;

    fn propagation(&self) -> Propagation {
        cloud_vendor::propagation(self.config.ttl, self.config.propagation_timeout_secs)
    }

    /// Lists the domains of the account, which the API cannot look up by name, and picks the
    /// most specific candidate among them.
    async fn find_zone(
        &self,
        _: &Fqdn,
        candidates: &[Fqdn],
    ) -> Result<Option<ZoneMatch<Domain>>, VendorError> {
        // The index in `candidates` of the best match so far; lower is more specific.
        let mut best: Option<(usize, DomainListItem)> = None;
        let mut offset = 0;
        for _ in 0..MAX_PAGES {
            let body = ListDomains {
                offset,
                limit: PAGE_SIZE,
            };
            let listed: DomainList = self.call("DescribeDomainList", &body).await?;
            let count = listed.domain_list.len();
            offset += count;
            for domain in listed.domain_list {
                let ascii = if domain.punycode.is_empty() {
                    &domain.name
                } else {
                    &domain.punycode
                };
                let Ok(domain_fqdn) = Fqdn::try_new(ascii) else {
                    continue;
                };
                if let Some(index) = candidates.iter().position(|name| *name == domain_fqdn)
                    && best.as_ref().is_none_or(|(best, _)| index < *best)
                {
                    best = Some((index, domain));
                }
            }
            if count == 0 || offset >= listed.domain_count_info.domain_total {
                break;
            }
        }
        Ok(best.map(|(index, domain)| ZoneMatch {
            apex: Some(candidates[index].clone()),
            zone: Domain {
                name: domain.name,
                id: domain.domain_id,
            },
        }))
    }
}

impl<T: HttpTransport> CrudVendor for Dnspod<T> {
    /// The record ID.
    type Record = u64;

    async fn create_txt(
        &self,
        zone: &Domain,
        _: &Fqdn,
        name: &str,
        value: &Dns01TxtValue,
    ) -> Result<u64, VendorError> {
        let body = NewRecord {
            domain: &zone.name,
            domain_id: zone.id,
            sub_domain: name,
            record_type: "TXT",
            record_line: DEFAULT_LINE,
            record_line_id: DEFAULT_LINE_ID,
            value: value.as_str(),
            ttl: self.config.ttl,
        };
        let created: NewRecordId = self.call("CreateRecord", &body).await?;
        Ok(created.record_id)
    }

    async fn list_txt(
        &self,
        zone: &Domain,
        _: &Fqdn,
        name: &str,
    ) -> Result<Vec<TxtRecord<u64>>, VendorError> {
        let mut records = Vec::new();
        for _ in 0..MAX_PAGES {
            let body = ListRecords {
                domain: &zone.name,
                domain_id: zone.id,
                sub_domain: name,
                record_type: "TXT",
                error_on_empty: "no",
                offset: records.len(),
                limit: PAGE_SIZE,
            };
            let listed = match self.call::<RecordList>("DescribeRecordList", &body).await {
                Ok(listed) => listed,
                // A name without records fails with `ResourceNotFound.NoDataOfRecord`.
                Err(error) if error.kind() == VendorErrorKind::NotFound => break,
                Err(error) => return Err(error),
            };
            let empty = listed.record_list.is_empty();
            records.extend(listed.record_list.into_iter().map(|record| TxtRecord {
                record: record.record_id,
                content: record.value,
            }));
            if empty || records.len() >= listed.record_count_info.total_count {
                break;
            }
        }
        Ok(records)
    }

    async fn delete_txt(&self, zone: &Domain, record: &u64) -> Result<(), VendorError> {
        let body = DeleteRecord {
            domain: &zone.name,
            domain_id: zone.id,
            record_id: *record,
        };
        self.call::<IgnoredAny>("DeleteRecord", &body)
            .await
            .map(drop)
    }
}

impl<T: HttpTransport> Dnspod<T> {
    /// Calls `action` with `body`, retrying transient failures and rate limits, and returns the
    /// response.
    async fn call<R: DeserializeOwned>(
        &self,
        action: &str,
        body: &impl Serialize,
    ) -> Result<R, VendorError> {
        let body = json_body(KIND, body)?;
        cloud_api::call(
            &self.transport,
            || {
                signed_request(
                    &self.config,
                    action,
                    body.clone(),
                    OffsetDateTime::now_utc(),
                )
            },
            parse_response,
        )
        .await
    }
}

/// Builds the signed request of `action` with the JSON body `body`, sent at `now`.
fn signed_request(
    config: &DnspodDnsConfig,
    action: &str,
    body: Vec<u8>,
    now: OffsetDateTime,
) -> Result<Request<Vec<u8>>, VendorError> {
    // TC3 signs the values of the headers in lowercase.
    let host = config.endpoint.to_ascii_lowercase();
    let signed_action = action.to_ascii_lowercase();
    let headers = BTreeMap::from([
        ("content-type", JSON_CONTENT_TYPE),
        ("host", host.as_str()),
        ("x-tc-action", signed_action.as_str()),
    ]);
    let canonical = CanonicalRequest::new(&Method::POST, "/", "", &headers, &sha256_hex(&body));
    let authorization = sensitive_header(&tc3_signer::authorization(
        config.secret_id.expose_secret(),
        config.secret_key.expose_secret(),
        SERVICE,
        now,
        &canonical,
    ))?;
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{}/", config.endpoint))
        .header(ACCEPT, "application/json")
        .header(AUTHORIZATION, authorization)
        .header(CONTENT_TYPE, JSON_CONTENT_TYPE)
        .header("x-tc-action", action)
        .header("x-tc-timestamp", now.unix_timestamp())
        .header("x-tc-version", API_VERSION)
        .header("x-tc-language", "en-US");
    if let Some(token) = &config.token {
        builder = builder.header("x-tc-token", sensitive_header(token.expose_secret())?);
    }
    Ok(builder.body(body)?)
}

/// Returns what an error response means, by its code and otherwise by its status, which is
/// usually 200.
fn error_kind(status: u16, code: &str) -> VendorErrorKind {
    if code == RECORD_EXISTS {
        VendorErrorKind::Conflict
    } else if RECORD_GONE.contains(&code) {
        VendorErrorKind::NotFound
    } else if code.starts_with("RequestLimitExceeded") || code == FREQUENCY_LIMIT {
        VendorErrorKind::RateLimited
    } else if code.starts_with("InternalError") || TRY_AGAIN.contains(&code) {
        VendorErrorKind::Transient
    } else if code.starts_with("AuthFailure") {
        VendorErrorKind::Unauthorized
    } else {
        VendorErrorKind::from_status(status)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ListDomains {
    offset: usize,
    limit: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct NewRecord<'a> {
    domain: &'a str,
    domain_id: u64,
    sub_domain: &'a str,
    record_type: &'a str,
    record_line: &'a str,
    record_line_id: &'a str,
    value: &'a str,
    #[serde(rename = "TTL")]
    ttl: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ListRecords<'a> {
    domain: &'a str,
    domain_id: u64,
    sub_domain: &'a str,
    record_type: &'a str,
    error_on_empty: &'a str,
    offset: usize,
    limit: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct DeleteRecord<'a> {
    domain: &'a str,
    domain_id: u64,
    record_id: u64,
}

/// Error inside the `Response` object of a reply.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ApiError {
    code: String,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DomainList {
    #[serde(default)]
    domain_count_info: DomainCountInfo,
    #[serde(default)]
    domain_list: Vec<DomainListItem>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DomainCountInfo {
    #[serde(default)]
    domain_total: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DomainListItem {
    domain_id: u64,
    name: String,
    #[serde(default)]
    punycode: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct NewRecordId {
    record_id: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RecordList {
    #[serde(default)]
    record_count_info: RecordCountInfo,
    #[serde(default)]
    record_list: Vec<RecordListItem>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RecordCountInfo {
    #[serde(default)]
    total_count: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RecordListItem {
    record_id: u64,
    #[serde(default)]
    value: String,
}

/// Returns the `Response` object of a reply, or the error that it reports.
///
/// API 3.0 reports errors inside `Response`, usually with HTTP status 200.
fn parse_response<R: DeserializeOwned>(response: &Response<Vec<u8>>) -> Result<R, VendorError> {
    let status = response.status().as_u16();
    let unexpected = |reason: &str| VendorError::unexpected(status, reason);
    let mut body: Value = serde_json::from_slice(response.body())
        .map_err(|error| unexpected(&format!("the body is not JSON: {error}")))?;
    let Some(reply) = body.get_mut("Response").map(Value::take) else {
        return Err(unexpected("the body has no `Response` object"));
    };
    if let Some(error) = reply.get("Error") {
        let error = ApiError::deserialize(error)
            .map_err(|error| unexpected(&format!("unexpected error object: {error}")))?;
        return Err(VendorError::api(
            error_kind(status, &error.code),
            status,
            error.code,
            &error.message,
        ));
    }
    if !response.status().is_success() {
        return Err(unexpected("the request failed without an error object"));
    }
    serde_json::from_value(reply)
        .map_err(|error| unexpected(&format!("unexpected response: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The expected signature was computed independently, from the published algorithm.
    #[test]
    fn requests_are_signed_as_they_are_sent() {
        let config = DnspodDnsConfig {
            secret_id: SecretString::from("AKIDEXAMPLE"),
            secret_key: SecretString::from("Gu5t9xGARNpq86cd98joQYCN3EXAMPLE"),
            token: Some(SecretString::from("temporary-token")),
            endpoint: default_endpoint(),
            ttl: default_ttl(),
            timeout_secs: cloud_settings::default_timeout_secs(),
            propagation_timeout_secs: None,
        };
        let now = OffsetDateTime::from_unix_timestamp(1_551_113_065).expect("valid timestamp");
        let body = serde_json::to_vec(&ListDomains {
            offset: 0,
            limit: PAGE_SIZE,
        })
        .expect("body must encode");
        assert_eq!(body, br#"{"Offset":0,"Limit":3000}"#);

        let request = signed_request(&config, "DescribeDomainList", body.clone(), now)
            .expect("request must build");

        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri(), "https://dnspod.tencentcloudapi.com/");
        assert_eq!(request.body(), &body);
        let headers = request.headers();
        assert_eq!(headers[CONTENT_TYPE], "application/json; charset=utf-8");
        assert_eq!(headers["x-tc-action"], "DescribeDomainList");
        assert_eq!(headers["x-tc-timestamp"], "1551113065");
        assert_eq!(headers["x-tc-version"], "2021-03-23");
        assert_eq!(headers["x-tc-token"], "temporary-token");
        assert!(headers["x-tc-token"].is_sensitive());
        assert!(!headers.contains_key("host"));
        assert_eq!(
            headers[AUTHORIZATION],
            "TC3-HMAC-SHA256 \
             Credential=AKIDEXAMPLE/2019-02-25/dnspod/tc3_request, \
             SignedHeaders=content-type;host;x-tc-action, \
             Signature=60a2fa1422c7aebcbd2c317809cd4d09265fbcc6812b2c399fea6e565f6dfb92"
        );
        assert!(headers[AUTHORIZATION].is_sensitive());
    }
}
