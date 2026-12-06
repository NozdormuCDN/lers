//! The Alibaba Cloud DNS provider against a scripted Alidns API.

mod support;

use std::collections::HashSet;
use std::time::Duration;

use http::{Method, StatusCode};
use lers_dns::{
    AlibabaDnsConfig, AlibabaDnsProvider, DnsError, DnsProvider, ProviderConfig, ProviderOptions,
    ProviderRegistry,
};
use lers_proto::{Dns01TxtValue, Fqdn};
use serde_json::{Value, json};

use crate::support::{ScriptedTransport, TestResult, challenge_name, error_chain, values};

const API: &str = "https://alidns.aliyuncs.com/";
const ACCESS_KEY_ID: &str = "LTAI5tTestAccessKeyId";
const ACCESS_KEY_SECRET: &str = "ali-test-secret-K9w";
const RECORD_ID: &str = "9999985";
const OTHER_RECORD_ID: &str = "9999986";
const REQUEST_ID: &str = "536E9CAD-DB30-4647-AC87-AA5CC38C5382";

fn config() -> Result<AlibabaDnsConfig, toml::de::Error> {
    toml::from_str(&format!(
        "access_key_id = \"{ACCESS_KEY_ID}\"\naccess_key_secret = \"{ACCESS_KEY_SECRET}\""
    ))
}

fn provider(
    transport: &ScriptedTransport,
) -> Result<AlibabaDnsProvider<ScriptedTransport>, Box<dyn std::error::Error>> {
    Ok(AlibabaDnsProvider::with_transport(
        config()?,
        transport.clone(),
    )?)
}

fn describe_domains_url(name: &str) -> String {
    format!("{API}?KeyWord={name}&Lang=en&PageSize=100&SearchMode=EXACT")
}

fn add_url(domain_name: &str, value: &Dns01TxtValue) -> String {
    format!(
        "{API}?DomainName={domain_name}&Lang=en&RR=_acme-challenge&TTL=600&Type=TXT&Value={value}"
    )
}

fn list_url(page: u32) -> String {
    format!(
        "{API}?DomainName=example.com&Lang=en&PageNumber={page}&PageSize=100\
         &SubDomain=_acme-challenge.example.com&Type=TXT"
    )
}

fn delete_url(record_id: &str) -> String {
    format!("{API}?Lang=en&RecordId={record_id}")
}

fn domains(domains: &Value) -> String {
    let count = domains.as_array().map_or(0, Vec::len);
    json!({
        "RequestId": REQUEST_ID,
        "TotalCount": count,
        "PageNumber": 1,
        "PageSize": 100,
        "Domains": { "Domain": domains },
    })
    .to_string()
}

fn domain(name: &str, puny_code: &str) -> Value {
    json!({
        "DomainId": "00efd71a-770e-4255-b54e-6fe5659baffe",
        "DomainName": name,
        "PunyCode": puny_code,
    })
}

fn record_id(record_id: &str) -> String {
    json!({ "RequestId": REQUEST_ID, "RecordId": record_id }).to_string()
}

fn records(records: &[(&str, &str)], page: u32, total: u32) -> String {
    let records: Vec<Value> = records
        .iter()
        .map(|(id, value)| {
            json!({
                "RecordId": id,
                "RR": "_acme-challenge",
                "Type": "TXT",
                "Value": value,
                "DomainName": "example.com",
                "Line": "default",
                "TTL": 600,
                "Status": "ENABLE",
                "Locked": false,
            })
        })
        .collect();
    json!({
        "RequestId": REQUEST_ID,
        "TotalCount": total,
        "PageNumber": page,
        "PageSize": 100,
        "DomainRecords": { "Record": records },
    })
    .to_string()
}

fn error(code: &str, message: &str) -> String {
    json!({
        "RequestId": REQUEST_ID,
        "HostId": "alidns.aliyuncs.com",
        "Code": code,
        "Message": message,
        "Recommend": "https://api.aliyun.com/troubleshoot",
    })
    .to_string()
}

/// Scripts the lookup that finds the domain `example.com` for `_acme-challenge.example.com`.
fn expect_example_com(transport: &ScriptedTransport) {
    transport
        .expect(
            Method::POST,
            &describe_domains_url("_acme-challenge.example.com"),
            StatusCode::OK,
            domains(&json!([])),
        )
        .expect(
            Method::POST,
            &describe_domains_url("example.com"),
            StatusCode::OK,
            domains(&json!([domain("example.com", "example.com")])),
        );
}

#[tokio::test]
async fn present_finds_the_domain_and_sends_signed_requests() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    expect_example_com(&transport);
    transport
        .expect(
            Method::POST,
            &add_url("example.com", &value),
            StatusCode::OK,
            record_id(RECORD_ID),
        )
        .expect(
            Method::POST,
            &delete_url(RECORD_ID),
            StatusCode::OK,
            record_id(RECORD_ID),
        );
    let provider = provider(&transport)?;
    let name = challenge_name()?;

    provider.present(&name, &value).await?;
    // The ID returned at creation is enough to delete the record.
    provider.cleanup(&name, &value).await?;

    assert_eq!(transport.remaining(), 0);
    let requests = transport.recorded();
    let actions: Vec<&str> = requests
        .iter()
        .map(|request| request.headers["x-acs-action"].to_str())
        .collect::<Result<_, _>>()?;
    assert_eq!(
        actions,
        [
            "DescribeDomains",
            "DescribeDomains",
            "AddDomainRecord",
            "DeleteDomainRecord"
        ]
    );
    let prefix = format!(
        "ACS3-HMAC-SHA256 Credential={ACCESS_KEY_ID},SignedHeaders=host;x-acs-action;\
         x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version,Signature="
    );
    let mut nonces = HashSet::new();
    for request in &requests {
        let headers = &request.headers;
        assert_eq!(headers["x-acs-version"], "2015-01-09");
        assert_eq!(
            headers["x-acs-content-sha256"],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(request.body, Vec::<u8>::new());
        let authorization = headers["authorization"].to_str()?;
        let signature = authorization
            .strip_prefix(&prefix)
            .ok_or("unexpected Authorization header")?;
        assert_eq!(signature.len(), 64, "{authorization}");
        assert!(headers["authorization"].is_sensitive());
        assert!(
            nonces.insert(headers["x-acs-signature-nonce"].clone()),
            "each request needs a new nonce"
        );
    }
    Ok(())
}

#[tokio::test]
async fn cleanup_without_a_known_id_deletes_only_its_own_value() -> TestResult {
    let (ours, theirs) = values();
    let transport = ScriptedTransport::default();
    expect_example_com(&transport);
    transport
        .expect(
            Method::POST,
            &list_url(1),
            StatusCode::OK,
            records(&[(OTHER_RECORD_ID, theirs.as_str())], 1, 2),
        )
        .expect(
            Method::POST,
            &list_url(2),
            StatusCode::OK,
            records(&[(RECORD_ID, ours.as_str())], 2, 2),
        )
        .expect(
            Method::POST,
            &delete_url(RECORD_ID),
            StatusCode::OK,
            record_id(RECORD_ID),
        );
    let provider = provider(&transport)?;

    provider.cleanup(&challenge_name()?, &ours).await?;

    assert_eq!(transport.remaining(), 0);
    Ok(())
}

#[tokio::test]
async fn a_duplicate_record_counts_as_published() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    expect_example_com(&transport);
    transport.expect(
        Method::POST,
        &add_url("example.com", &value),
        StatusCode::BAD_REQUEST,
        error("DomainRecordDuplicate", "The DNS record already exists."),
    );
    let provider = provider(&transport)?;

    provider.present(&challenge_name()?, &value).await?;

    assert_eq!(transport.remaining(), 0);
    Ok(())
}

#[tokio::test]
async fn cleanup_succeeds_when_the_record_is_already_gone() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    expect_example_com(&transport);
    transport
        .expect(
            Method::POST,
            &add_url("example.com", &value),
            StatusCode::OK,
            record_id(RECORD_ID),
        )
        .expect(
            Method::POST,
            &delete_url(RECORD_ID),
            StatusCode::BAD_REQUEST,
            error(
                "DomainRecordNotBelongToUser",
                "The DNS record does not exist or you are not authorized to operate on it.",
            ),
        )
        // The second cleanup has no record ID and lists the records, in the zone that
        // presenting found.
        .expect(
            Method::POST,
            &list_url(1),
            StatusCode::OK,
            records(&[], 1, 0),
        );
    let provider = provider(&transport)?;
    let name = challenge_name()?;

    provider.present(&name, &value).await?;
    provider.cleanup(&name, &value).await?;
    // Cleanup runs again after a failed or cancelled attempt, so it must be idempotent.
    provider.cleanup(&name, &value).await?;

    assert_eq!(transport.remaining(), 0);
    Ok(())
}

#[tokio::test]
async fn api_errors_report_the_code_and_message_but_not_the_secret() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    transport.expect(
        Method::POST,
        &describe_domains_url("_acme-challenge.example.com"),
        StatusCode::NOT_FOUND,
        error(
            "InvalidAccessKeyId.NotFound",
            "Specified access key is not found.",
        ),
    );
    let provider = provider(&transport)?;

    let error = provider
        .present(&challenge_name()?, &value)
        .await
        .expect_err("a rejected request must fail");

    assert!(
        matches!(
            &error,
            DnsError::Api { provider, status: 404, message }
                if provider == "alidns"
                    && message == "InvalidAccessKeyId.NotFound: Specified access key is not found."
        ),
        "{error:?}"
    );
    let text = error_chain(&error);
    assert!(!text.contains(ACCESS_KEY_SECRET), "{text}");
    assert_eq!(transport.remaining(), 0, "a client error is not retried");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn throttling_and_transient_failures_are_retried() -> TestResult {
    let (value, _) = values();
    let first_lookup = describe_domains_url("_acme-challenge.example.com");
    let transport = ScriptedTransport::default();
    transport
        .expect(
            Method::POST,
            &first_lookup,
            StatusCode::BAD_REQUEST,
            error(
                "Throttling.User",
                "Request was denied due to user flow control.",
            ),
        )
        .fail(Method::POST, &first_lookup);
    expect_example_com(&transport);
    transport.expect(
        Method::POST,
        &add_url("example.com", &value),
        StatusCode::OK,
        record_id(RECORD_ID),
    );
    let provider = provider(&transport)?;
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
async fn a_name_outside_every_domain_is_reported() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    transport
        .expect(
            Method::POST,
            &describe_domains_url("_acme-challenge.example.com"),
            StatusCode::OK,
            domains(&json!([])),
        )
        .expect(
            Method::POST,
            &describe_domains_url("example.com"),
            StatusCode::OK,
            // Only an exact name is a match.
            domains(&json!([domain("example.com.cn", "example.com.cn")])),
        );
    let provider = provider(&transport)?;

    let error = provider
        .present(&challenge_name()?, &value)
        .await
        .expect_err("no domain holds the name");

    assert!(
        matches!(&error, DnsError::ZoneNotFound { name, .. } if name == "_acme-challenge.example.com."),
        "{error:?}"
    );
    assert_eq!(transport.remaining(), 0);
    Ok(())
}

#[tokio::test]
async fn an_internationalized_domain_is_found_by_its_ascii_form() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    transport
        .expect(
            Method::POST,
            &describe_domains_url("_acme-challenge.xn--fsqu00a.com"),
            StatusCode::OK,
            domains(&json!([])),
        )
        .expect(
            Method::POST,
            &describe_domains_url("xn--fsqu00a.com"),
            StatusCode::OK,
            domains(&json!([domain("例子.com", "xn--fsqu00a.com")])),
        )
        .expect(
            Method::POST,
            // The domain name goes back as the API reported it.
            &add_url("%E4%BE%8B%E5%AD%90.com", &value),
            StatusCode::OK,
            record_id(RECORD_ID),
        );
    let provider = provider(&transport)?;

    provider
        .present(&Fqdn::try_new("_acme-challenge.例子.com")?, &value)
        .await?;

    assert_eq!(transport.remaining(), 0);
    Ok(())
}

#[test]
fn the_registry_builds_the_provider_from_toml() -> TestResult {
    let registry = ProviderRegistry::with_builtin_providers();
    let config: ProviderConfig = toml::from_str(&format!(
        "access_key_id = \"{ACCESS_KEY_ID}\"\naccess_key_secret = \"{ACCESS_KEY_SECRET}\"\n\
         security_token = \"CAIS-sts-token\"\nendpoint = \"alidns.cn-hangzhou.aliyuncs.com\"\n\
         ttl = 60\npropagation_timeout_secs = 900"
    ))?;

    let provider = registry.build("alidns", &config, &ProviderOptions::default())?;

    assert_eq!(provider.name(), "alidns");
    let propagation = provider.propagation();
    assert_eq!(propagation.ttl, 60);
    assert_eq!(propagation.timeout, Duration::from_mins(15));
    let debug = format!("{provider:?}");
    for secret in [ACCESS_KEY_ID, ACCESS_KEY_SECRET, "CAIS-sts-token"] {
        assert!(!debug.contains(secret), "{debug}");
    }
    Ok(())
}

#[test]
fn unusable_settings_are_rejected() -> TestResult {
    let registry = ProviderRegistry::with_builtin_providers();
    let credentials = "access_key_id = \"id\"\naccess_key_secret = \"secret\"";
    for (settings, key) in [
        (
            "access_key_id = \"\"\naccess_key_secret = \"secret\"".to_owned(),
            "access_key_id",
        ),
        (
            "access_key_id = \"id\"\naccess_key_secret = \"\"".to_owned(),
            "access_key_secret",
        ),
        (
            format!("{credentials}\nsecurity_token = \"two words\""),
            "security_token",
        ),
        (
            format!("{credentials}\nendpoint = \"https://alidns.aliyuncs.com/\""),
            "endpoint",
        ),
        (format!("{credentials}\nregion = \"cn-hangzhou\""), "region"),
    ] {
        let config: ProviderConfig = toml::from_str(&settings)?;
        let error = registry
            .build("alidns", &config, &ProviderOptions::default())
            .expect_err("the settings are invalid");
        assert!(
            matches!(error, DnsError::InvalidConfig { .. }),
            "{settings}: {error:?}"
        );
        assert!(error_chain(&error).contains(key), "{settings}: {error}");
    }
    Ok(())
}
