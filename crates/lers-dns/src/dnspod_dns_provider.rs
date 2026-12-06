use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::num::NonZeroU64;
use std::time::Duration;

use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, Response};
use lers_http::{HttpTransport, ReqwestTransport};
use lers_proto::{Dns01TxtValue, Fqdn};
use secrecy::{ExposeSecret, SecretString};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use crate::cloud_api::{self, Backoff, host_record, send, txt_matches, zone_candidates};
use crate::config_error::ConfigError;
use crate::created_records::CreatedRecords;
use crate::dns_error::DnsError;
use crate::dns_provider::DnsProvider;
use crate::field_spec::FieldSpec;
use crate::propagation::Propagation;
use crate::provider_options::ProviderOptions;
use crate::provider_registry::ConfigurableProvider;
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
/// Default TTL of the TXT records, in seconds; the smallest TTL of the free plan.
const DEFAULT_TTL: u32 = 600;
/// Default timeout for a single API request, in seconds.
const DEFAULT_TIMEOUT_SECS: NonZeroU64 = NonZeroU64::new(30).unwrap();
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
    #[serde(default = "default_timeout_secs")]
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

fn default_ttl() -> u32 {
    DEFAULT_TTL
}

fn default_timeout_secs() -> NonZeroU64 {
    DEFAULT_TIMEOUT_SECS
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
pub struct DnspodDnsProvider<T = ReqwestTransport> {
    config: DnspodDnsConfig,
    transport: T,
    created: CreatedRecords<CreatedRecord>,
}

/// A domain of the account, and the host record of a name in it.
struct DomainRecordName {
    domain: String,
    domain_id: u64,
    sub_domain: String,
}

/// A record that this provider created.
#[derive(Debug)]
struct CreatedRecord {
    domain: String,
    domain_id: u64,
    record_id: u64,
}

impl DnspodDnsProvider {
    /// Creates a provider that connects with a [`ReqwestTransport`], through the proxy of
    /// `options` if it names one.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::InvalidConfig`] if a setting cannot be used in a request, and
    /// [`DnsError::Transport`] if the transport cannot be set up.
    pub fn new(config: DnspodDnsConfig, options: &ProviderOptions) -> Result<Self, DnsError> {
        let timeout = Duration::from_secs(config.timeout_secs.get());
        let transport = cloud_api::default_transport(KIND, timeout, options)?;
        Self::with_transport(config, transport)
    }
}

impl<T: HttpTransport> DnspodDnsProvider<T> {
    /// Creates a provider that sends its requests through `transport`.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::InvalidConfig`] if a setting cannot be used in a request.
    pub fn with_transport(config: DnspodDnsConfig, transport: T) -> Result<Self, DnsError> {
        if !is_header_token(config.secret_id.expose_secret()) {
            return Err(invalid_config(
                "secret_id",
                "must be visible ASCII characters without spaces",
            ));
        }
        if config.secret_key.expose_secret().is_empty() {
            return Err(invalid_config("secret_key", "must not be empty"));
        }
        if let Some(token) = &config.token
            && !is_header_token(token.expose_secret())
        {
            return Err(invalid_config(
                "token",
                "must be visible ASCII characters without spaces",
            ));
        }
        if !is_host_name(&config.endpoint) {
            return Err(invalid_config(
                "endpoint",
                "must be a host name such as `dnspod.tencentcloudapi.com`",
            ));
        }
        Ok(Self {
            config,
            transport,
            created: CreatedRecords::default(),
        })
    }

    /// Adds a TXT record that holds `value`.
    async fn add(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), VendorError> {
        let name = self.domain_record_name(fqdn).await?;
        let body = NewRecord {
            domain: &name.domain,
            domain_id: name.domain_id,
            sub_domain: &name.sub_domain,
            record_type: "TXT",
            record_line: DEFAULT_LINE,
            record_line_id: DEFAULT_LINE_ID,
            value: value.as_str(),
            ttl: self.config.ttl,
        };
        match self.call::<NewRecordId>("CreateRecord", &body).await {
            Ok(created) => {
                let record = CreatedRecord {
                    domain: name.domain,
                    domain_id: name.domain_id,
                    record_id: created.record_id,
                };
                self.created.insert(fqdn, value, record);
                Ok(())
            }
            // The value is already published, for example by an earlier attempt whose answer
            // was lost; cleanup will find the record by its value.
            Err(error) if error.kind() == VendorErrorKind::Conflict => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Deletes the TXT records that hold `value`.
    async fn remove(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), VendorError> {
        if let Some(record) = self.created.take(fqdn, value) {
            let result = self
                .delete(&record.domain, record.domain_id, record.record_id)
                .await;
            if result.is_err() {
                self.created.insert(fqdn, value, record);
            }
            return result;
        }
        let name = self.domain_record_name(fqdn).await?;
        for record in self.txt_records(&name).await? {
            if txt_matches(&record.value, value) {
                self.delete(&name.domain, name.domain_id, record.record_id)
                    .await?;
            }
        }
        Ok(())
    }

    /// Deletes one record; a record that no longer exists counts as deleted.
    async fn delete(
        &self,
        domain: &str,
        domain_id: u64,
        record_id: u64,
    ) -> Result<(), VendorError> {
        let body = DeleteRecord {
            domain,
            domain_id,
            record_id,
        };
        match self.call::<IgnoredAny>("DeleteRecord", &body).await {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == VendorErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Lists the TXT records of the host record in `name`.
    async fn txt_records(
        &self,
        name: &DomainRecordName,
    ) -> Result<Vec<RecordListItem>, VendorError> {
        let mut records = Vec::new();
        for _ in 0..MAX_PAGES {
            let body = ListRecords {
                domain: &name.domain,
                domain_id: name.domain_id,
                sub_domain: &name.sub_domain,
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
            records.extend(listed.record_list);
            if empty || records.len() >= listed.record_count_info.total_count {
                break;
            }
        }
        Ok(records)
    }

    /// Finds the domain of the account that holds `fqdn`, and the host record of `fqdn` in it.
    async fn domain_record_name(&self, fqdn: &Fqdn) -> Result<DomainRecordName, VendorError> {
        let candidates = zone_candidates(fqdn);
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
        let found = best.and_then(|(index, domain)| {
            let sub_domain = host_record(fqdn, &candidates[index])?;
            Some(DomainRecordName {
                domain: domain.name,
                domain_id: domain.domain_id,
                sub_domain,
            })
        });
        found.ok_or_else(|| {
            VendorError::Dns(DnsError::ZoneNotFound {
                provider: KIND.to_owned(),
                name: fqdn.to_string(),
            })
        })
    }

    /// Calls `action` with `body`, retrying transient failures and rate limits, and returns the
    /// response.
    async fn call<R: DeserializeOwned>(
        &self,
        action: &str,
        body: &impl Serialize,
    ) -> Result<R, VendorError> {
        let body = serde_json::to_vec(body).map_err(|error| {
            VendorError::Dns(DnsError::Provider {
                provider: KIND.to_owned(),
                message: format!("cannot encode the request body: {error}"),
            })
        })?;
        let mut backoff = Backoff::default();
        loop {
            let request = signed_request(
                &self.config,
                action,
                body.clone(),
                OffsetDateTime::now_utc(),
            )?;
            match send(&self.transport, request)
                .await
                .and_then(|response| parse_response(&response))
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

impl<T> Debug for DnspodDnsProvider<T> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DnspodDnsProvider")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<T: HttpTransport> DnsProvider for DnspodDnsProvider<T> {
    fn name(&self) -> &str {
        KIND
    }

    fn propagation(&self) -> Propagation {
        let defaults = Propagation::default();
        Propagation {
            timeout: self
                .config
                .propagation_timeout_secs
                .map_or(defaults.timeout, Duration::from_secs),
            ttl: self.config.ttl,
            ..defaults
        }
    }

    async fn present(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), DnsError> {
        self.add(fqdn, value)
            .await
            .map_err(|error| error.into_dns_error(KIND))
    }

    async fn cleanup(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), DnsError> {
        self.remove(fqdn, value)
            .await
            .map_err(|error| error.into_dns_error(KIND))
    }
}

impl ConfigurableProvider for DnspodDnsProvider {
    const KIND: &'static str = KIND;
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
        FieldSpec::optional(
            "timeout_secs",
            "Timeout for a single API request, in seconds",
        )
        .with_default("30"),
        FieldSpec::optional(
            "propagation_timeout_secs",
            "Maximum time, in seconds, to wait until every authoritative name server of the \
             zone serves the record",
        )
        .with_default("120"),
    ];
    type Config = DnspodDnsConfig;

    fn from_config(config: Self::Config, options: &ProviderOptions) -> Result<Self, DnsError> {
        Self::new(config, options)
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
    let mut authorization = HeaderValue::from_str(&tc3_signer::authorization(
        config.secret_id.expose_secret(),
        config.secret_key.expose_secret(),
        SERVICE,
        now,
        &canonical,
    ))
    .map_err(http::Error::from)?;
    authorization.set_sensitive(true);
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
        let mut token = HeaderValue::from_str(token.expose_secret()).map_err(http::Error::from)?;
        token.set_sensitive(true);
        builder = builder.header("x-tc-token", token);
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
    use super::*;

    /// The expected signature was computed independently, from the published algorithm.
    #[test]
    fn requests_are_signed_as_they_are_sent() {
        let config = DnspodDnsConfig {
            secret_id: SecretString::from("AKIDEXAMPLE"),
            secret_key: SecretString::from("Gu5t9xGARNpq86cd98joQYCN3EXAMPLE"),
            token: Some(SecretString::from("temporary-token")),
            endpoint: default_endpoint(),
            ttl: DEFAULT_TTL,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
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
