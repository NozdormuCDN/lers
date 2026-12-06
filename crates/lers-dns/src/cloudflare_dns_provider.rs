use std::num::NonZeroU64;
use std::time::Duration;

use http::{Method, Response};
use lers_http::{HttpTransport, ReqwestTransport};
use lers_proto::{Dns01TxtValue, Fqdn};
use secrecy::SecretString;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bearer_signer::json_request;
use crate::cloud_api::{self, json_body, path_segment, query_string};
use crate::cloud_settings::{self, check_header_value, invalid};
use crate::cloud_vendor::{self, CloudVendor, ConfigurableVendor, ZoneMatch};
use crate::config_error::ConfigError;
use crate::crud_provider::{self, CrudProvider, CrudVendor, TxtRecord};
use crate::field_spec::FieldSpec;
use crate::propagation::Propagation;
use crate::record_name_style::RecordNameStyle;
use crate::vendor_error::{VendorError, VendorErrorKind};

/// Provider kind name.
const KIND: &str = "cloudflare";
/// Base URL of Cloudflare API v4.
const API_BASE: &str = "https://api.cloudflare.com/client/v4";
/// Error code for a record with the same name, type and content as an existing one.
const IDENTICAL_RECORD_EXISTS: &str = "81058";
/// Records requested per page when listing.
const RECORDS_PER_PAGE: u32 = 100;
/// Pages listed at most; more TXT records than this on one name are not expected.
const MAX_PAGES: u32 = 20;

/// Configuration for the Cloudflare provider.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudflareDnsConfig {
    /// API token with the `DNS:Edit` permission on the zones, and `Zone:Read` to find a zone by
    /// name. In a [`ProviderConfig`](crate::ProviderConfig), `api_token_file` can name a file
    /// that holds it.
    pub api_token: SecretString,
    /// ID of the zone that holds the records. When unset, the provider looks for the zone whose
    /// name is the longest suffix of the record name.
    #[serde(default)]
    pub zone_id: Option<String>,
    /// TTL of the TXT records, in seconds. `1` lets Cloudflare choose.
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

/// Default TTL of the TXT records, in seconds.
fn default_ttl() -> u32 {
    120
}

/// Provider that publishes TXT records through Cloudflare API v4.
///
/// Each value is a TXT record of its own, so a name can hold several values at once. Values are
/// sent in double quotes, as Cloudflare asks for TXT content. Cleanup deletes the record that
/// holds the value and leaves other values in place.
///
/// `new` builds the provider from a [`CloudflareDnsConfig`]; `with_transport` does too, with
/// another [`HttpTransport`].
pub type CloudflareDnsProvider<T = ReqwestTransport> = CrudProvider<Cloudflare<T>>;

/// The requests of Cloudflare API v4.
pub struct Cloudflare<T> {
    config: CloudflareDnsConfig,
    transport: T,
}

impl<T: HttpTransport> ConfigurableVendor for Cloudflare<T> {
    const DESCRIPTION: &'static str =
        "Cloudflare: manages TXT records through API v4 with an API token";
    const FIELDS: &'static [FieldSpec] = &[
        FieldSpec::required(
            "api_token",
            "API token with the DNS:Edit permission on the zones, and Zone:Read to find a zone \
             by name",
        )
        .secret(),
        FieldSpec::optional(
            "zone_id",
            "ID of the zone that holds the records; found by name when unset",
        ),
        FieldSpec::optional(
            "ttl",
            "TTL of the TXT records, in seconds; 1 lets Cloudflare choose",
        )
        .with_default("120"),
        cloud_settings::TIMEOUT_SECS,
        crud_provider::PROPAGATION_TIMEOUT_SECS,
    ];
    type Config = CloudflareDnsConfig;
    type Transport = T;

    fn new(config: CloudflareDnsConfig, transport: T) -> Result<Self, ConfigError> {
        check_header_value("api_token", Some(&config.api_token))?;
        if let Some(zone_id) = &config.zone_id
            && path_segment(zone_id, "zone ID").is_err()
        {
            return Err(invalid(
                "zone_id",
                "must consist of letters, digits, `-` and `_`",
            ));
        }
        Ok(Self { config, transport })
    }

    fn config(&self) -> &CloudflareDnsConfig {
        &self.config
    }

    fn request_timeout(config: &CloudflareDnsConfig) -> Duration {
        Duration::from_secs(config.timeout_secs.get())
    }
}

impl<T: HttpTransport> CloudVendor for Cloudflare<T> {
    const KIND: &'static str = KIND;
    const RECORD_NAME_STYLE: RecordNameStyle = RecordNameStyle::FullFqdn;
    /// The zone ID.
    type Zone = String;

    fn propagation(&self) -> Propagation {
        cloud_vendor::propagation(self.config.ttl, self.config.propagation_timeout_secs)
    }

    async fn find_zone(
        &self,
        _: &Fqdn,
        candidates: &[Fqdn],
    ) -> Result<Option<ZoneMatch<String>>, VendorError> {
        if let Some(zone_id) = &self.config.zone_id {
            return Ok(Some(ZoneMatch {
                apex: None,
                zone: zone_id.clone(),
            }));
        }
        for candidate in candidates {
            let query = query_string(&[
                ("name", candidate.without_trailing_dot()),
                ("per_page", "50"),
            ]);
            let (zones, _) = self
                .call::<Vec<Zone>>(&Method::GET, &format!("/zones?{query}"), None)
                .await?;
            let mut matching: Vec<Zone> = zones
                .into_iter()
                .filter(|zone| Fqdn::try_new(&zone.name).is_ok_and(|name| name == *candidate))
                .collect();
            if matching.len() > 1 {
                // The token may reach the same name in several accounts; only one of them can
                // be the active zone.
                matching.retain(|zone| zone.status == "active");
            }
            match matching.as_slice() {
                [] => {}
                [zone] => {
                    return Ok(Some(ZoneMatch {
                        apex: Some(candidate.clone()),
                        zone: path_segment(&zone.id, "zone ID")?.to_owned(),
                    }));
                }
                _ => {
                    return Err(VendorError::provider(
                        KIND,
                        format!(
                            "the API token reaches several zones named `{candidate}`; set `zone_id`"
                        ),
                    ));
                }
            }
        }
        Ok(None)
    }
}

impl<T: HttpTransport> CrudVendor for Cloudflare<T> {
    /// The record ID.
    type Record = String;

    async fn create_txt(
        &self,
        zone: &String,
        _: &Fqdn,
        name: &str,
        value: &Dns01TxtValue,
    ) -> Result<String, VendorError> {
        let body = json_body(
            KIND,
            &NewRecord {
                kind: "TXT",
                name,
                content: format!("\"{value}\""),
                ttl: self.config.ttl,
            },
        )?;
        let path = format!("/zones/{zone}/dns_records");
        let (created, _) = self
            .call::<Created>(&Method::POST, &path, Some(&body))
            .await?;
        Ok(path_segment(&created.id, "record ID")?.to_owned())
    }

    async fn list_txt(
        &self,
        zone: &String,
        _: &Fqdn,
        name: &str,
    ) -> Result<Vec<TxtRecord<String>>, VendorError> {
        let per_page = RECORDS_PER_PAGE.to_string();
        let mut records = Vec::new();
        for page in 1..=MAX_PAGES {
            let page_number = page.to_string();
            let query = query_string(&[
                ("type", "TXT"),
                ("name.exact", name),
                ("per_page", &per_page),
                ("page", &page_number),
            ]);
            let path = format!("/zones/{zone}/dns_records?{query}");
            let (batch, info) = self
                .call::<Vec<DnsRecord>>(&Method::GET, &path, None)
                .await?;
            let last = batch.is_empty() || info.is_none_or(|info| page >= info.total_pages);
            records.extend(batch.into_iter().map(|record| TxtRecord {
                record: record.id,
                content: record.content,
            }));
            if last {
                break;
            }
        }
        Ok(records)
    }

    async fn delete_txt(&self, zone: &String, record: &String) -> Result<(), VendorError> {
        let path = format!(
            "/zones/{zone}/dns_records/{}",
            path_segment(record, "record ID")?
        );
        self.call::<Value>(&Method::DELETE, &path, None)
            .await
            .map(drop)
    }
}

impl<T: HttpTransport> Cloudflare<T> {
    /// Sends a request, retrying transient failures, and returns the `result` of the response
    /// with its paging information.
    async fn call<R: DeserializeOwned>(
        &self,
        method: &Method,
        path_and_query: &str,
        body: Option<&[u8]>,
    ) -> Result<(R, Option<ResultInfo>), VendorError> {
        let uri = format!("{API_BASE}{path_and_query}");
        cloud_api::call(
            &self.transport,
            || json_request(method, &uri, &self.config.api_token, body),
            parse_response,
        )
        .await
    }
}

/// Body of a request that creates a record.
#[derive(Serialize)]
struct NewRecord<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    name: &'a str,
    content: String,
    ttl: u32,
}

/// Every API v4 response wraps its result in this envelope.
#[derive(Deserialize)]
struct Envelope {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    errors: Vec<ApiMessage>,
    #[serde(default)]
    result: Option<Value>,
    #[serde(default)]
    result_info: Option<ResultInfo>,
}

#[derive(Deserialize)]
struct ApiMessage {
    code: i64,
    #[serde(default)]
    message: String,
}

/// Paging information of a list.
#[derive(Clone, Copy, Deserialize)]
struct ResultInfo {
    #[serde(default)]
    total_pages: u32,
}

#[derive(Deserialize)]
struct Zone {
    id: String,
    name: String,
    #[serde(default)]
    status: String,
}

#[derive(Deserialize)]
struct DnsRecord {
    id: String,
    #[serde(default)]
    content: String,
}

#[derive(Deserialize)]
struct Created {
    id: String,
}

/// Returns the `result` of a successful response, or the error it reports.
fn parse_response<R: DeserializeOwned>(
    response: &Response<Vec<u8>>,
) -> Result<(R, Option<ResultInfo>), VendorError> {
    let status = response.status().as_u16();
    let envelope: Envelope = serde_json::from_slice(response.body()).map_err(|error| {
        VendorError::unexpected(
            status,
            &format!("the body is not an API v4 response: {error}"),
        )
    })?;
    if !response.status().is_success() || !envelope.success {
        let Some(first) = envelope.errors.first() else {
            return Err(VendorError::unexpected(
                status,
                "the response reports a failure without an error",
            ));
        };
        let messages: Vec<&str> = envelope
            .errors
            .iter()
            .map(|error| error.message.as_str())
            .collect();
        let code = first.code.to_string();
        return Err(VendorError::api(
            error_kind(status, &code),
            status,
            code,
            &messages.join("; "),
        ));
    }
    let result = serde_json::from_value(envelope.result.unwrap_or(Value::Null))
        .map_err(|error| VendorError::unexpected(status, &format!("unexpected result: {error}")))?;
    Ok((result, envelope.result_info))
}

/// Returns what an error response means: an identical record, a missing record or zone, or
/// what the status says.
fn error_kind(status: u16, code: &str) -> VendorErrorKind {
    if code == IDENTICAL_RECORD_EXISTS {
        VendorErrorKind::Conflict
    } else if status == 404 {
        VendorErrorKind::NotFound
    } else {
        VendorErrorKind::from_status(status)
    }
}
