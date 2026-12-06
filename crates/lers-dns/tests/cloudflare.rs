//! The Cloudflare provider against a scripted Cloudflare API v4.

mod support;

use std::time::Duration;

use http::{Method, StatusCode};
use lers_dns::{
    CloudflareDnsConfig, CloudflareDnsProvider, DnsError, DnsProvider, ProviderConfig,
    ProviderOptions, ProviderRegistry,
};
use lers_proto::Dns01TxtValue;
use serde_json::{Value, json};

use crate::support::contract::{CloudApi, ErrorReply, contract_tests};
use crate::support::{ScriptedTransport, TestResult, challenge_name, error_chain, values};

const API: &str = "https://api.cloudflare.com/client/v4";
const TOKEN: &str = "cf-test-token-7Hq2";
const ZONE_ID: &str = "023e105f4ecef8ad9ca31a8372d0c353";
const OTHER_ZONE_ID: &str = "9a7806061c88ada191ed06f989cc3dac";
const RECORD_ID: &str = "372e67954025e0ba6aaa6d586b9e0b59";
const OTHER_RECORD_ID: &str = "e5b8f3a8e14f4d0b8f5d2c7a9b1e3f40";
const NAME: &str = "_acme-challenge.example.com";

fn config(extra: &str) -> Result<CloudflareDnsConfig, toml::de::Error> {
    toml::from_str(&format!("api_token = \"{TOKEN}\"\n{extra}"))
}

/// A provider for the zone `ZONE_ID`, so that no zone lookup takes place.
fn provider_in_zone(
    transport: &ScriptedTransport,
) -> Result<CloudflareDnsProvider<ScriptedTransport>, Box<dyn std::error::Error>> {
    let config = config(&format!("zone_id = \"{ZONE_ID}\""))?;
    Ok(CloudflareDnsProvider::with_transport(
        config,
        transport.clone(),
    )?)
}

fn zones_url(name: &str) -> String {
    format!("{API}/zones?name={name}&per_page=50")
}

fn records_url(zone_id: &str) -> String {
    format!("{API}/zones/{zone_id}/dns_records")
}

fn record_url(record_id: &str) -> String {
    format!("{API}/zones/{ZONE_ID}/dns_records/{record_id}")
}

fn list_url(page: u32) -> String {
    format!("{API}/zones/{ZONE_ID}/dns_records?name.exact={NAME}&page={page}&per_page=100&type=TXT")
}

/// A successful API v4 response.
fn success(result: &Value) -> String {
    json!({ "success": true, "errors": [], "messages": [], "result": result }).to_string()
}

/// A successful API v4 response with one page of a list.
fn page(result: &Value, page: u32, total_pages: u32) -> String {
    json!({
        "success": true,
        "errors": [],
        "messages": [],
        "result": result,
        "result_info": { "page": page, "per_page": 100, "total_pages": total_pages },
    })
    .to_string()
}

/// A failed API v4 response.
fn failure(code: u32, message: &str) -> String {
    json!({
        "success": false,
        "errors": [{ "code": code, "message": message }],
        "messages": [],
        "result": null,
    })
    .to_string()
}

fn txt_record(id: &str, content: &str) -> Value {
    json!({ "id": id, "type": "TXT", "name": NAME, "content": content, "ttl": 120 })
}

/// Cloudflare API v4, as the contract tests script it. The ID of the record that holds a value
/// is the value itself.
struct CloudflareApi;

impl CloudApi for CloudflareApi {
    const KIND: &'static str = "cloudflare";
    const HOST: &'static str = "api.cloudflare.com";
    const SETTINGS: &'static [(&'static str, &'static str)] = &[("api_token", TOKEN)];
    type Provider = CloudflareDnsProvider<ScriptedTransport>;

    fn provider(
        settings: &str,
        transport: &ScriptedTransport,
    ) -> Result<Self::Provider, Box<dyn std::error::Error>> {
        Ok(CloudflareDnsProvider::with_transport(
            toml::from_str(settings)?,
            transport.clone(),
        )?)
    }

    fn first_request() -> (Method, String) {
        (Method::GET, zones_url(NAME))
    }

    fn expect_zone(transport: &ScriptedTransport) {
        transport
            .expect(
                Method::GET,
                &zones_url(NAME),
                StatusCode::OK,
                success(&json!([])),
            )
            .expect(
                Method::GET,
                &zones_url("example.com"),
                StatusCode::OK,
                success(&json!([{ "id": ZONE_ID, "name": "example.com", "status": "active" }])),
            );
    }

    fn expect_present(transport: &ScriptedTransport, _: &[&Dns01TxtValue], value: &Dns01TxtValue) {
        transport.expect(
            Method::POST,
            &records_url(ZONE_ID),
            StatusCode::OK,
            success(&json!({ "id": value.as_str() })),
        );
    }

    fn expect_cleanup(transport: &ScriptedTransport, _: &[&Dns01TxtValue], value: &Dns01TxtValue) {
        transport.expect(
            Method::DELETE,
            &record_url(value.as_str()),
            StatusCode::OK,
            success(&json!({ "id": value.as_str() })),
        );
    }

    fn expect_cleanup_of_deleted(transport: &ScriptedTransport, value: &Dns01TxtValue) {
        transport.expect(
            Method::DELETE,
            &record_url(value.as_str()),
            StatusCode::NOT_FOUND,
            failure(81044, "Record does not exist."),
        );
    }

    fn expect_cleanup_of_unknown(transport: &ScriptedTransport, _: &Dns01TxtValue) {
        transport.expect(
            Method::GET,
            &list_url(1),
            StatusCode::OK,
            page(&json!([]), 1, 0),
        );
    }

    fn unauthorized() -> ErrorReply {
        ErrorReply {
            status: StatusCode::FORBIDDEN,
            body: failure(10000, "Authentication error"),
            message: "10000: Authentication error",
        }
    }

    fn rate_limited() -> ErrorReply {
        ErrorReply {
            status: StatusCode::TOO_MANY_REQUESTS,
            body: failure(
                971,
                "Please wait and consider throttling your request speed",
            ),
            message: "971: Please wait and consider throttling your request speed",
        }
    }

    fn unavailable() -> ErrorReply {
        ErrorReply {
            status: StatusCode::SERVICE_UNAVAILABLE,
            body: failure(10013, "Service temporarily unavailable"),
            message: "10013: Service temporarily unavailable",
        }
    }
}

contract_tests!(CloudflareApi);

#[tokio::test]
async fn present_finds_the_zone_and_creates_a_quoted_record() -> TestResult {
    let transport = ScriptedTransport::default();
    transport
        .expect(
            Method::GET,
            &zones_url(NAME),
            StatusCode::OK,
            success(&json!([])),
        )
        .expect(
            Method::GET,
            &zones_url("example.com"),
            StatusCode::OK,
            success(&json!([{ "id": ZONE_ID, "name": "example.com", "status": "active" }])),
        )
        .expect(
            Method::POST,
            &records_url(ZONE_ID),
            StatusCode::OK,
            success(&json!({ "id": RECORD_ID })),
        )
        .expect(
            Method::DELETE,
            &record_url(RECORD_ID),
            StatusCode::OK,
            success(&json!({ "id": RECORD_ID })),
        );
    let provider = CloudflareDnsProvider::with_transport(config("")?, transport.clone())?;
    let name = challenge_name()?;
    let (value, _) = values();

    provider.present(&name, &value).await?;
    // The ID returned at creation is enough to delete the record.
    provider.cleanup(&name, &value).await?;

    assert_eq!(transport.remaining(), 0);
    let requests = transport.recorded();
    let create = &requests[2];
    let body: Value = serde_json::from_slice(&create.body)?;
    assert_eq!(
        body,
        json!({ "type": "TXT", "name": NAME, "content": format!("\"{value}\""), "ttl": 120 })
    );
    assert_eq!(create.headers["content-type"], "application/json");
    for request in &requests {
        let authorization = &request.headers["authorization"];
        assert_eq!(authorization, format!("Bearer {TOKEN}").as_str());
        assert!(authorization.is_sensitive(), "the token must not be logged");
    }
    Ok(())
}

#[tokio::test]
async fn cleanup_without_a_known_id_deletes_only_its_own_value() -> TestResult {
    let (ours, theirs) = values();
    let transport = ScriptedTransport::default();
    transport
        .expect(
            Method::GET,
            &list_url(1),
            StatusCode::OK,
            page(
                &json!([
                    txt_record(OTHER_RECORD_ID, &format!("\"{theirs}\"")),
                    // TXT content compares case-sensitively.
                    txt_record("lower", &format!("\"{}\"", ours.as_str().to_lowercase())),
                ]),
                1,
                2,
            ),
        )
        .expect(
            Method::GET,
            &list_url(2),
            StatusCode::OK,
            // A record created without quotes holds the value as well.
            page(&json!([txt_record(RECORD_ID, ours.as_str())]), 2, 2),
        )
        .expect(
            Method::DELETE,
            &record_url(RECORD_ID),
            StatusCode::OK,
            success(&json!({ "id": RECORD_ID })),
        );
    let provider = provider_in_zone(&transport)?;

    provider.cleanup(&challenge_name()?, &ours).await?;

    assert_eq!(transport.remaining(), 0);
    Ok(())
}

#[tokio::test]
async fn an_identical_record_counts_as_published() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    transport
        .expect(
            Method::POST,
            &records_url(ZONE_ID),
            StatusCode::BAD_REQUEST,
            failure(81058, "An identical record already exists."),
        )
        .expect(
            Method::GET,
            &list_url(1),
            StatusCode::OK,
            page(
                &json!([txt_record(RECORD_ID, &format!("\"{value}\""))]),
                1,
                1,
            ),
        )
        .expect(
            Method::DELETE,
            &record_url(RECORD_ID),
            StatusCode::OK,
            success(&json!({ "id": RECORD_ID })),
        );
    let provider = provider_in_zone(&transport)?;
    let name = challenge_name()?;

    provider.present(&name, &value).await?;
    // Cleanup has no ID for the record and finds it by its content.
    provider.cleanup(&name, &value).await?;

    assert_eq!(transport.remaining(), 0);
    Ok(())
}

#[tokio::test]
async fn a_name_outside_every_zone_is_reported() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    transport
        .expect(
            Method::GET,
            &zones_url(NAME),
            StatusCode::OK,
            success(&json!([])),
        )
        .expect(
            Method::GET,
            &zones_url("example.com"),
            StatusCode::OK,
            // Only an exact name is a match.
            success(&json!([{ "id": ZONE_ID, "name": "other-example.com", "status": "active" }])),
        );
    let provider = CloudflareDnsProvider::with_transport(config("")?, transport.clone())?;

    let error = provider
        .present(&challenge_name()?, &value)
        .await
        .expect_err("no zone holds the name");

    assert!(
        matches!(&error, DnsError::ZoneNotFound { name, .. } if name == "_acme-challenge.example.com."),
        "{error:?}"
    );
    assert_eq!(transport.remaining(), 0);
    Ok(())
}

#[tokio::test]
async fn the_active_zone_wins_over_one_with_the_same_name() -> TestResult {
    let (value, _) = values();
    let zones = json!([
        { "id": OTHER_ZONE_ID, "name": "example.com", "status": "pending" },
        { "id": ZONE_ID, "name": "example.com", "status": "active" },
    ]);
    let transport = ScriptedTransport::default();
    transport
        .expect(
            Method::GET,
            &zones_url(NAME),
            StatusCode::OK,
            success(&json!([])),
        )
        .expect(
            Method::GET,
            &zones_url("example.com"),
            StatusCode::OK,
            success(&zones),
        )
        .expect(
            Method::POST,
            &records_url(ZONE_ID),
            StatusCode::OK,
            success(&json!({ "id": RECORD_ID })),
        );
    let provider = CloudflareDnsProvider::with_transport(config("")?, transport.clone())?;

    provider.present(&challenge_name()?, &value).await?;

    assert_eq!(transport.remaining(), 0);
    Ok(())
}

#[tokio::test]
async fn several_active_zones_with_one_name_need_a_zone_id() -> TestResult {
    let (value, _) = values();
    let zones = json!([
        { "id": OTHER_ZONE_ID, "name": "example.com", "status": "active" },
        { "id": ZONE_ID, "name": "example.com", "status": "active" },
    ]);
    let transport = ScriptedTransport::default();
    transport
        .expect(
            Method::GET,
            &zones_url(NAME),
            StatusCode::OK,
            success(&json!([])),
        )
        .expect(
            Method::GET,
            &zones_url("example.com"),
            StatusCode::OK,
            success(&zones),
        );
    let provider = CloudflareDnsProvider::with_transport(config("")?, transport.clone())?;

    let error = provider
        .present(&challenge_name()?, &value)
        .await
        .expect_err("the zone is ambiguous");

    assert!(error_chain(&error).contains("set `zone_id`"), "{error}");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn transient_failures_are_retried() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    transport
        .fail(Method::POST, &records_url(ZONE_ID))
        .expect(
            Method::POST,
            &records_url(ZONE_ID),
            StatusCode::BAD_GATEWAY,
            "<html><body>502 Bad Gateway</body></html>",
        )
        .expect(
            Method::POST,
            &records_url(ZONE_ID),
            StatusCode::OK,
            success(&json!({ "id": RECORD_ID })),
        );
    let provider = provider_in_zone(&transport)?;
    let started = tokio::time::Instant::now();

    provider.present(&challenge_name()?, &value).await?;

    assert_eq!(transport.remaining(), 0);
    assert_eq!(
        started.elapsed(),
        Duration::from_secs(3),
        "waits 1 s, then 2 s"
    );
    Ok(())
}

#[tokio::test]
async fn a_response_that_is_not_json_is_reported() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    transport.expect(
        Method::POST,
        &records_url(ZONE_ID),
        StatusCode::OK,
        "<html>captive portal</html>",
    );
    let provider = provider_in_zone(&transport)?;

    let error = provider
        .present(&challenge_name()?, &value)
        .await
        .expect_err("the response is unusable");

    assert!(
        matches!(error, DnsError::UnexpectedResponse { status: 200, .. }),
        "{error:?}"
    );
    Ok(())
}

#[test]
fn the_registry_builds_the_provider_from_toml() -> TestResult {
    let registry = ProviderRegistry::with_builtin_providers();
    let config: ProviderConfig = toml::from_str(&format!(
        "api_token = \"{TOKEN}\"\nzone_id = \"{ZONE_ID}\"\nttl = 300\npropagation_timeout_secs = 600"
    ))?;

    let provider = registry.build("cloudflare", &config, &ProviderOptions::default())?;

    assert_eq!(provider.name(), "cloudflare");
    let propagation = provider.propagation();
    assert_eq!(propagation.ttl, 300);
    assert_eq!(propagation.timeout, Duration::from_mins(10));
    assert!(!format!("{provider:?}").contains(TOKEN));
    Ok(())
}

#[test]
fn unusable_settings_are_rejected() -> TestResult {
    let registry = ProviderRegistry::with_builtin_providers();
    for (settings, key) in [
        ("api_token = \"\"", "api_token"),
        ("api_token = \"two words\"", "api_token"),
        ("api_token = \"t\"\nzone_id = \"../zones\"", "zone_id"),
        ("api_token = \"t\"\nemail = \"admin@example.com\"", "email"),
    ] {
        let config: ProviderConfig = toml::from_str(settings)?;
        let error = registry
            .build("cloudflare", &config, &ProviderOptions::default())
            .expect_err("the settings are invalid");
        assert!(
            matches!(error, DnsError::InvalidConfig { .. }),
            "{settings}: {error:?}"
        );
        assert!(error_chain(&error).contains(key), "{settings}: {error}");
    }
    Ok(())
}

#[test]
fn debug_output_hides_the_token() -> TestResult {
    let provider =
        CloudflareDnsProvider::with_transport(config("")?, ScriptedTransport::default())?;
    let debug = format!("{provider:?}");
    assert!(!debug.contains(TOKEN), "{debug}");
    assert!(debug.contains("kind: \"cloudflare\""), "{debug}");
    assert!(debug.contains("CloudflareDnsConfig"), "{debug}");
    Ok(())
}
