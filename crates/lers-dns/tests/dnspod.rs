//! The DNSPod provider against a scripted DNSPod API 3.0.

mod support;

use std::time::Duration;

use http::{Method, StatusCode};
use lers_dns::{
    DnsError, DnsProvider, DnspodDnsConfig, DnspodDnsProvider, ProviderConfig, ProviderOptions,
    ProviderRegistry,
};
use lers_proto::{Dns01TxtValue, Fqdn};
use serde_json::{Value, json};

use crate::support::contract::{CloudApi, ErrorReply, contract_tests};
use crate::support::{
    Recorded, ScriptedTransport, TestResult, challenge_name, error_chain, values,
};

const API: &str = "https://dnspod.tencentcloudapi.com/";
const SECRET_ID: &str = "AKIDTestSecretId0123456789";
const SECRET_KEY: &str = "dnspod-test-secret-Q7v";
const DOMAIN_ID: u64 = 62;
const RECORD_ID: u64 = 162;
const OTHER_RECORD_ID: u64 = 163;
const REQUEST_ID: &str = "ab4f1426-ea15-42ea-8183-dc1b44151166";

fn config() -> Result<DnspodDnsConfig, toml::de::Error> {
    toml::from_str(&format!(
        "secret_id = \"{SECRET_ID}\"\nsecret_key = \"{SECRET_KEY}\""
    ))
}

fn provider(
    transport: &ScriptedTransport,
) -> Result<DnspodDnsProvider<ScriptedTransport>, Box<dyn std::error::Error>> {
    Ok(DnspodDnsProvider::with_transport(
        config()?,
        transport.clone(),
    )?)
}

/// A successful reply.
fn reply(mut response: Value) -> String {
    response["RequestId"] = json!(REQUEST_ID);
    json!({ "Response": response }).to_string()
}

/// A failed reply; API 3.0 answers it with HTTP status 200.
fn error(code: &str, message: &str) -> String {
    reply(json!({ "Error": { "Code": code, "Message": message } }))
}

fn domain_list(domains: &[(u64, &str)]) -> String {
    let list: Vec<Value> = domains
        .iter()
        .map(|(id, name)| {
            json!({ "DomainId": id, "Name": name, "Punycode": name, "Status": "ENABLE" })
        })
        .collect();
    reply(json!({
        "DomainCountInfo": { "DomainTotal": domains.len(), "AllTotal": domains.len() },
        "DomainList": list,
    }))
}

fn record_list(records: &[(u64, &str)]) -> String {
    let list: Vec<Value> = records
        .iter()
        .map(|(id, value)| {
            json!({
                "RecordId": id,
                "Value": value,
                "Status": "ENABLE",
                "Name": "_acme-challenge",
                "Line": "默认",
                "LineId": "0",
                "Type": "TXT",
                "TTL": 600,
            })
        })
        .collect();
    reply(json!({
        "RecordCountInfo": {
            "SubdomainCount": 1,
            "ListCount": records.len(),
            "TotalCount": records.len(),
        },
        "RecordList": list,
    }))
}

/// Scripts the next request, which goes to the one endpoint of the API, with a reply.
fn expect(transport: &ScriptedTransport, body: String) {
    transport.expect(Method::POST, API, StatusCode::OK, body);
}

fn actions(requests: &[Recorded]) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    requests
        .iter()
        .map(|request| Ok(request.headers["x-tc-action"].to_str()?.to_owned()))
        .collect()
}

fn body(request: &Recorded) -> Result<Value, serde_json::Error> {
    serde_json::from_slice(&request.body)
}

/// The DNSPod API, as the contract tests script it. Every request goes to the one endpoint of
/// the API, so the records of all values can have one ID.
struct DnspodApi;

impl CloudApi for DnspodApi {
    const KIND: &'static str = "dnspod";
    const HOST: &'static str = "dnspod.tencentcloudapi.com";
    const SETTINGS: &'static [(&'static str, &'static str)] =
        &[("secret_id", SECRET_ID), ("secret_key", SECRET_KEY)];
    type Provider = DnspodDnsProvider<ScriptedTransport>;

    fn provider(
        settings: &str,
        transport: &ScriptedTransport,
    ) -> Result<Self::Provider, Box<dyn std::error::Error>> {
        Ok(DnspodDnsProvider::with_transport(
            toml::from_str(settings)?,
            transport.clone(),
        )?)
    }

    fn first_request() -> (Method, String) {
        (Method::POST, API.to_owned())
    }

    fn expect_zone(transport: &ScriptedTransport) {
        expect(transport, domain_list(&[(DOMAIN_ID, "example.com")]));
    }

    fn expect_present(transport: &ScriptedTransport, _: &[&Dns01TxtValue], _: &Dns01TxtValue) {
        expect(transport, reply(json!({ "RecordId": RECORD_ID })));
    }

    fn expect_cleanup(transport: &ScriptedTransport, _: &[&Dns01TxtValue], _: &Dns01TxtValue) {
        expect(transport, reply(json!({})));
    }

    fn expect_cleanup_of_deleted(transport: &ScriptedTransport, _: &Dns01TxtValue) {
        expect(
            transport,
            error(
                "InvalidParameter.RecordIdInvalid",
                "The record ID is invalid.",
            ),
        );
    }

    fn expect_cleanup_of_unknown(transport: &ScriptedTransport, _: &Dns01TxtValue) {
        expect(
            transport,
            error(
                "ResourceNotFound.NoDataOfRecord",
                "No records exist under the domain name.",
            ),
        );
    }

    fn unauthorized() -> ErrorReply {
        ErrorReply {
            status: StatusCode::OK,
            body: error(
                "AuthFailure.SignatureFailure",
                "The provided credentials could not be validated.",
            ),
            message: "AuthFailure.SignatureFailure: \
                      The provided credentials could not be validated.",
        }
    }

    fn rate_limited() -> ErrorReply {
        ErrorReply {
            status: StatusCode::OK,
            body: error(
                "RequestLimitExceeded",
                "The request frequency exceeds the limit.",
            ),
            message: "RequestLimitExceeded: The request frequency exceeds the limit.",
        }
    }

    fn unavailable() -> ErrorReply {
        ErrorReply {
            status: StatusCode::OK,
            body: error("InternalError", "An internal error occurred."),
            message: "InternalError: An internal error occurred.",
        }
    }
}

contract_tests!(DnspodApi);

#[tokio::test]
async fn present_and_cleanup_send_signed_requests() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    expect(
        &transport,
        domain_list(&[(DOMAIN_ID, "example.com"), (63, "other-example.com")]),
    );
    expect(&transport, reply(json!({ "RecordId": RECORD_ID })));
    expect(&transport, reply(json!({})));
    let provider = provider(&transport)?;
    let name = challenge_name()?;

    provider.present(&name, &value).await?;
    // The ID returned at creation is enough to delete the record.
    provider.cleanup(&name, &value).await?;

    assert_eq!(transport.remaining(), 0);
    let requests = transport.recorded();
    assert_eq!(
        actions(&requests)?,
        ["DescribeDomainList", "CreateRecord", "DeleteRecord"]
    );
    assert_eq!(body(&requests[0])?, json!({ "Offset": 0, "Limit": 3000 }));
    assert_eq!(
        body(&requests[1])?,
        json!({
            "Domain": "example.com",
            "DomainId": DOMAIN_ID,
            "SubDomain": "_acme-challenge",
            "RecordType": "TXT",
            "RecordLine": "默认",
            "RecordLineId": "0",
            "Value": value.as_str(),
            "TTL": 600,
        })
    );
    assert_eq!(
        body(&requests[2])?,
        json!({ "Domain": "example.com", "DomainId": DOMAIN_ID, "RecordId": RECORD_ID })
    );
    for request in &requests {
        let headers = &request.headers;
        assert_eq!(headers["content-type"], "application/json; charset=utf-8");
        assert_eq!(headers["x-tc-version"], "2021-03-23");
        assert_eq!(headers["x-tc-language"], "en-US");
        assert!(headers["x-tc-timestamp"].to_str()?.parse::<i64>().is_ok());
        let authorization = headers["authorization"].to_str()?;
        let rest = authorization
            .strip_prefix(&format!("TC3-HMAC-SHA256 Credential={SECRET_ID}/"))
            .ok_or("unexpected Authorization header")?;
        let (_, signature) = rest
            .split_once(
                "/dnspod/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=",
            )
            .ok_or("unexpected Authorization header")?;
        assert_eq!(signature.len(), 64, "{authorization}");
        assert!(headers["authorization"].is_sensitive());
    }
    Ok(())
}

#[tokio::test]
async fn cleanup_without_a_known_id_deletes_only_its_own_value() -> TestResult {
    let (ours, theirs) = values();
    let transport = ScriptedTransport::default();
    expect(&transport, domain_list(&[(DOMAIN_ID, "example.com")]));
    expect(
        &transport,
        record_list(&[
            (OTHER_RECORD_ID, theirs.as_str()),
            (RECORD_ID, ours.as_str()),
        ]),
    );
    expect(&transport, reply(json!({})));
    let provider = provider(&transport)?;

    provider.cleanup(&challenge_name()?, &ours).await?;

    assert_eq!(transport.remaining(), 0);
    let requests = transport.recorded();
    assert_eq!(
        actions(&requests)?,
        ["DescribeDomainList", "DescribeRecordList", "DeleteRecord"]
    );
    assert_eq!(
        body(&requests[1])?,
        json!({
            "Domain": "example.com",
            "DomainId": DOMAIN_ID,
            "SubDomain": "_acme-challenge",
            "RecordType": "TXT",
            "ErrorOnEmpty": "no",
            "Offset": 0,
            "Limit": 3000,
        })
    );
    assert_eq!(body(&requests[2])?["RecordId"], RECORD_ID);
    Ok(())
}

#[tokio::test]
async fn the_most_specific_domain_wins() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    expect(
        &transport,
        domain_list(&[(DOMAIN_ID, "example.com"), (64, "shop.example.com")]),
    );
    expect(&transport, reply(json!({ "RecordId": RECORD_ID })));
    let provider = provider(&transport)?;

    provider
        .present(&Fqdn::try_new("_acme-challenge.shop.example.com")?, &value)
        .await?;

    let requests = transport.recorded();
    let create = body(&requests[1])?;
    assert_eq!(create["Domain"], "shop.example.com");
    assert_eq!(create["DomainId"], 64);
    assert_eq!(create["SubDomain"], "_acme-challenge");
    Ok(())
}

#[tokio::test]
async fn a_duplicate_record_counts_as_published() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    expect(&transport, domain_list(&[(DOMAIN_ID, "example.com")]));
    expect(
        &transport,
        error(
            "InvalidParameter.DomainRecordExist",
            "Record already exists.",
        ),
    );
    let provider = provider(&transport)?;

    provider.present(&challenge_name()?, &value).await?;

    assert_eq!(transport.remaining(), 0);
    Ok(())
}

#[tokio::test]
async fn a_name_outside_every_domain_is_reported() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    expect(
        &transport,
        domain_list(&[(DOMAIN_ID, "example.org"), (63, "ample.com")]),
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

#[test]
fn the_registry_builds_the_provider_from_toml() -> TestResult {
    let registry = ProviderRegistry::with_builtin_providers();
    let config: ProviderConfig = toml::from_str(&format!(
        "secret_id = \"{SECRET_ID}\"\nsecret_key = \"{SECRET_KEY}\"\ntoken = \"temporary-token\"\n\
         endpoint = \"dnspod.intl.tencentcloudapi.com\"\nttl = 120\npropagation_timeout_secs = 300"
    ))?;

    let provider = registry.build("dnspod", &config, &ProviderOptions::default())?;

    assert_eq!(provider.name(), "dnspod");
    let propagation = provider.propagation();
    assert_eq!(propagation.ttl, 120);
    assert_eq!(propagation.timeout, Duration::from_mins(5));
    let debug = format!("{provider:?}");
    for secret in [SECRET_ID, SECRET_KEY, "temporary-token"] {
        assert!(!debug.contains(secret), "{debug}");
    }
    Ok(())
}

#[test]
fn unusable_settings_are_rejected() -> TestResult {
    let registry = ProviderRegistry::with_builtin_providers();
    let credentials = "secret_id = \"id\"\nsecret_key = \"key\"";
    for (settings, key) in [
        (
            "secret_id = \"\"\nsecret_key = \"key\"".to_owned(),
            "secret_id",
        ),
        (
            "secret_id = \"id\"\nsecret_key = \"\"".to_owned(),
            "secret_key",
        ),
        (format!("{credentials}\ntoken = \"two words\""), "token"),
        (
            format!("{credentials}\nendpoint = \"dnspod/api\""),
            "endpoint",
        ),
        (
            format!("{credentials}\nregion = \"ap-guangzhou\""),
            "region",
        ),
    ] {
        let config: ProviderConfig = toml::from_str(&settings)?;
        let error = registry
            .build("dnspod", &config, &ProviderOptions::default())
            .expect_err("the settings are invalid");
        assert!(
            matches!(error, DnsError::InvalidConfig { .. }),
            "{settings}: {error:?}"
        );
        assert!(error_chain(&error).contains(key), "{settings}: {error}");
    }
    Ok(())
}
