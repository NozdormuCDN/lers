//! The Route 53 provider against a scripted Route 53 API.

mod support;

use std::error::Error;
use std::str;
use std::time::Duration;

use http::{Method, StatusCode};
use lers_dns::{
    DnsError, DnsProvider, ProviderConfig, ProviderOptions, ProviderRegistry, Route53DnsConfig,
    Route53DnsProvider,
};
use lers_proto::Dns01TxtValue;
use roxmltree::{Document, Node};
use tokio::time::Instant;

use crate::support::contract::{CloudApi, ErrorReply, contract_tests};
use crate::support::{
    Recorded, ScriptedTransport, TestResult, challenge_name, error_chain, values,
};

const API: &str = "https://route53.amazonaws.com/2013-04-01";
const NAMESPACE: &str = "https://route53.amazonaws.com/doc/2013-04-01/";
const ACCESS_KEY_ID: &str = "AKIAIOSFODNN7EXAMPLE";
const SECRET_ACCESS_KEY: &str = "route53-test-secret-K9w";
const ZONE_ID: &str = "Z2ZONEEXAMPLE";
const CHANGE_ID: &str = "C2CHANGEEXAMPLE";
const REQUEST_ID: &str = "ab4f1426-ea15-42ea-8183-dc1b44151166";

fn config(settings: &str) -> Result<Route53DnsConfig, toml::de::Error> {
    toml::from_str(&format!(
        "access_key_id = \"{ACCESS_KEY_ID}\"\nsecret_access_key = \"{SECRET_ACCESS_KEY}\"\n\
         {settings}"
    ))
}

fn provider(
    transport: &ScriptedTransport,
    settings: &str,
) -> Result<Route53DnsProvider<ScriptedTransport>, Box<dyn Error>> {
    Ok(Route53DnsProvider::with_transport(
        config(settings)?,
        transport.clone(),
    )?)
}

/// A provider with a configured hosted zone, which looks up no zone.
fn provider_in_zone(
    transport: &ScriptedTransport,
) -> Result<Route53DnsProvider<ScriptedTransport>, Box<dyn Error>> {
    provider(transport, &format!("hosted_zone_id = \"{ZONE_ID}\""))
}

fn zones_uri(dns_name: &str) -> String {
    format!("{API}/hostedzonesbyname?dnsname={dns_name}&maxitems=100")
}

fn record_sets_uri() -> String {
    format!("{API}/hostedzone/{ZONE_ID}/rrset?maxitems=1&name=_acme-challenge.example.com&type=TXT")
}

fn change_uri() -> String {
    format!("{API}/hostedzone/{ZONE_ID}/rrset/")
}

fn get_change_uri() -> String {
    format!("{API}/change/{CHANGE_ID}")
}

/// A `ListHostedZonesByName` response with zones given by ID, name and whether they are private.
fn hosted_zones(zones: &[(&str, &str, bool)]) -> String {
    let zones = zones
        .iter()
        .map(|(id, name, private)| {
            format!(
                "<HostedZone><Id>/hostedzone/{id}</Id><Name>{name}</Name>\
                 <CallerReference>lers-test</CallerReference>\
                 <Config><PrivateZone>{private}</PrivateZone></Config>\
                 <ResourceRecordSetCount>3</ResourceRecordSetCount></HostedZone>"
            )
        })
        .collect::<Vec<_>>()
        .concat();
    format!(
        "<?xml version=\"1.0\"?>\n<ListHostedZonesByNameResponse xmlns=\"{NAMESPACE}\">\
         <HostedZones>{zones}</HostedZones><IsTruncated>false</IsTruncated>\
         <MaxItems>100</MaxItems></ListHostedZonesByNameResponse>"
    )
}

/// A `ListResourceRecordSets` response with the given record sets.
fn record_sets(sets: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<ListResourceRecordSetsResponse xmlns=\"{NAMESPACE}\">\
         <ResourceRecordSets>{sets}</ResourceRecordSets><IsTruncated>false</IsTruncated>\
         <MaxItems>1</MaxItems></ListResourceRecordSetsResponse>"
    )
}

/// A listing that starts with the TXT record set of the challenge name.
fn txt_record_set(ttl: u32, values: &[&str]) -> String {
    let records = values
        .iter()
        .map(|value| format!("<ResourceRecord><Value>\"{value}\"</Value></ResourceRecord>"))
        .collect::<Vec<_>>()
        .concat();
    record_sets(&format!(
        "<ResourceRecordSet><Name>_acme-challenge.example.com.</Name><Type>TXT</Type>\
         <TTL>{ttl}</TTL><ResourceRecords>{records}</ResourceRecords></ResourceRecordSet>"
    ))
}

/// A listing that starts after the challenge name, which therefore has no TXT record set.
fn no_txt_record_set() -> String {
    record_sets(
        "<ResourceRecordSet><Name>www.example.com.</Name><Type>A</Type><TTL>300</TTL>\
         <ResourceRecords><ResourceRecord><Value>192.0.2.1</Value></ResourceRecord>\
         </ResourceRecords></ResourceRecordSet>",
    )
}

/// The response to an accepted change batch.
fn change_info(status: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<ChangeResourceRecordSetsResponse xmlns=\"{NAMESPACE}\">\
         <ChangeInfo><Id>/change/{CHANGE_ID}</Id><Status>{status}</Status>\
         <SubmittedAt>2026-12-04T08:00:00.000Z</SubmittedAt></ChangeInfo>\
         </ChangeResourceRecordSetsResponse>"
    )
}

/// The response to `GetChange`.
fn get_change(status: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<GetChangeResponse xmlns=\"{NAMESPACE}\">\
         <ChangeInfo><Id>/change/{CHANGE_ID}</Id><Status>{status}</Status>\
         <SubmittedAt>2026-12-04T08:00:00.000Z</SubmittedAt></ChangeInfo></GetChangeResponse>"
    )
}

/// The error document of most failed requests.
fn error_response(code: &str, message: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<ErrorResponse xmlns=\"{NAMESPACE}\"><Error>\
         <Type>Sender</Type><Code>{code}</Code><Message>{message}</Message></Error>\
         <RequestId>{REQUEST_ID}</RequestId></ErrorResponse>"
    )
}

/// The error document of a rejected change batch.
fn invalid_change_batch(message: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<InvalidChangeBatch xmlns=\"{NAMESPACE}\"><Messages>\
         <Message>{message}</Message></Messages><RequestId>{REQUEST_ID}</RequestId>\
         </InvalidChangeBatch>"
    )
}

/// One change of a recorded `ChangeResourceRecordSets` request.
#[derive(Debug, PartialEq)]
struct Change {
    action: String,
    name: String,
    record_type: String,
    ttl: u32,
    values: Vec<String>,
}

/// A change of the TXT record set of the challenge name.
fn change(action: &str, ttl: u32, values: &[&str]) -> Change {
    Change {
        action: action.to_owned(),
        name: "_acme-challenge.example.com.".to_owned(),
        record_type: "TXT".to_owned(),
        ttl,
        values: values.iter().map(|value| format!("\"{value}\"")).collect(),
    }
}

/// The changes of a recorded `ChangeResourceRecordSets` request.
fn changes(request: &Recorded) -> Result<Vec<Change>, Box<dyn Error>> {
    let document = Document::parse(str::from_utf8(&request.body)?)?;
    let root = document.root_element();
    assert_eq!(
        (root.tag_name().namespace(), root.tag_name().name()),
        (Some(NAMESPACE), "ChangeResourceRecordSetsRequest")
    );
    let text = |node: Node<'_, '_>, name: &str| -> Result<String, Box<dyn Error>> {
        let element = node
            .descendants()
            .find(|element| element.has_tag_name(name))
            .ok_or_else(|| format!("the change has no `{name}`"))?;
        Ok(element.text().unwrap_or_default().to_owned())
    };
    root.descendants()
        .filter(|node| node.has_tag_name("Change"))
        .map(|node| {
            Ok(Change {
                action: text(node, "Action")?,
                name: text(node, "Name")?,
                record_type: text(node, "Type")?,
                ttl: text(node, "TTL")?.parse()?,
                values: node
                    .descendants()
                    .filter(|element| element.has_tag_name("Value"))
                    .map(|element| element.text().unwrap_or_default().to_owned())
                    .collect(),
            })
        })
        .collect()
}

/// The listing of the record sets that starts at the challenge name, whose TXT record set holds
/// `values`.
fn listing(values: &[&Dns01TxtValue]) -> String {
    if values.is_empty() {
        return no_txt_record_set();
    }
    let values: Vec<&str> = values.iter().map(|value| value.as_str()).collect();
    txt_record_set(60, &values)
}

/// The Route 53 API, as the contract tests script it.
struct Route53Api;

impl CloudApi for Route53Api {
    const KIND: &'static str = "route53";
    const HOST: &'static str = "route53.amazonaws.com";
    const SETTINGS: &'static [(&'static str, &'static str)] = &[
        ("access_key_id", ACCESS_KEY_ID),
        ("secret_access_key", SECRET_ACCESS_KEY),
    ];
    type Provider = Route53DnsProvider<ScriptedTransport>;

    fn provider(
        settings: &str,
        transport: &ScriptedTransport,
    ) -> Result<Self::Provider, Box<dyn Error>> {
        Ok(Route53DnsProvider::with_transport(
            toml::from_str(settings)?,
            transport.clone(),
        )?)
    }

    fn first_request() -> (Method, String) {
        (Method::GET, zones_uri("_acme-challenge.example.com"))
    }

    fn expect_zone(transport: &ScriptedTransport) {
        transport
            .expect(
                Method::GET,
                &zones_uri("_acme-challenge.example.com"),
                StatusCode::OK,
                hosted_zones(&[]),
            )
            .expect(
                Method::GET,
                &zones_uri("example.com"),
                StatusCode::OK,
                hosted_zones(&[(ZONE_ID, "example.com.", false)]),
            );
    }

    fn expect_present(
        transport: &ScriptedTransport,
        published: &[&Dns01TxtValue],
        _: &Dns01TxtValue,
    ) {
        transport
            .expect(
                Method::GET,
                &record_sets_uri(),
                StatusCode::OK,
                listing(published),
            )
            .expect(
                Method::POST,
                &change_uri(),
                StatusCode::OK,
                change_info("INSYNC"),
            );
    }

    fn expect_cleanup(
        transport: &ScriptedTransport,
        published: &[&Dns01TxtValue],
        _: &Dns01TxtValue,
    ) {
        transport
            .expect(
                Method::GET,
                &record_sets_uri(),
                StatusCode::OK,
                listing(published),
            )
            // Cleanup does not wait until the change is in sync.
            .expect(
                Method::POST,
                &change_uri(),
                StatusCode::OK,
                change_info("PENDING"),
            );
    }

    fn expect_cleanup_of_deleted(transport: &ScriptedTransport, _: &Dns01TxtValue) {
        transport.expect(
            Method::GET,
            &record_sets_uri(),
            StatusCode::OK,
            no_txt_record_set(),
        );
    }

    fn expect_cleanup_of_unknown(transport: &ScriptedTransport, _: &Dns01TxtValue) {
        transport.expect(
            Method::GET,
            &record_sets_uri(),
            StatusCode::OK,
            no_txt_record_set(),
        );
    }

    fn unauthorized() -> ErrorReply {
        ErrorReply {
            status: StatusCode::FORBIDDEN,
            body: error_response(
                "InvalidClientTokenId",
                "The security token included in the request is invalid.",
            ),
            message: "InvalidClientTokenId: \
                      The security token included in the request is invalid.",
        }
    }

    fn rate_limited() -> ErrorReply {
        ErrorReply {
            status: StatusCode::BAD_REQUEST,
            body: error_response("Throttling", "Rate exceeded"),
            message: "Throttling: Rate exceeded",
        }
    }

    fn unavailable() -> ErrorReply {
        ErrorReply {
            status: StatusCode::SERVICE_UNAVAILABLE,
            body: error_response("ServiceUnavailable", "Service is unavailable."),
            message: "ServiceUnavailable: Service is unavailable.",
        }
    }
}

contract_tests!(Route53Api);

#[tokio::test(start_paused = true)]
async fn present_finds_the_zone_creates_the_set_and_waits_until_it_is_in_sync() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    // No zone is named after the record itself; the next zone in the order of the list follows.
    transport.expect(
        Method::GET,
        &zones_uri("_acme-challenge.example.com"),
        StatusCode::OK,
        hosted_zones(&[("Z9OTHERZONE", "www.example.com.", false)]),
    );
    transport.expect(
        Method::GET,
        &zones_uri("example.com"),
        StatusCode::OK,
        hosted_zones(&[
            ("Z1PRIVATEZONE", "example.com.", true),
            (ZONE_ID, "example.com.", false),
            ("Z9OTHERZONE", "www.example.com.", false),
        ]),
    );
    transport.expect(
        Method::GET,
        &record_sets_uri(),
        StatusCode::OK,
        no_txt_record_set(),
    );
    transport.expect(
        Method::POST,
        &change_uri(),
        StatusCode::OK,
        change_info("PENDING"),
    );
    transport.expect(
        Method::GET,
        &get_change_uri(),
        StatusCode::OK,
        get_change("PENDING"),
    );
    transport.expect(
        Method::GET,
        &get_change_uri(),
        StatusCode::OK,
        get_change("INSYNC"),
    );
    let provider = provider(&transport, "")?;
    let started = Instant::now();

    provider.present(&challenge_name()?, &value).await?;

    assert_eq!(transport.remaining(), 0);
    assert_eq!(
        started.elapsed(),
        Duration::from_secs(8),
        "checks the change every 4 s"
    );
    let requests = transport.recorded();
    assert_eq!(
        changes(&requests[3])?,
        [change("CREATE", 60, &[value.as_str()])]
    );
    assert_eq!(requests[3].headers["content-type"], "application/xml");
    for (index, request) in requests.iter().enumerate() {
        let headers = &request.headers;
        let date = headers["x-amz-date"].to_str()?;
        let day = date.get(..8).ok_or("the date is too short")?;
        let signed_headers = if index == 3 {
            "content-type;host;x-amz-date"
        } else {
            "host;x-amz-date"
        };
        let authorization = headers["authorization"].to_str()?;
        let signature = authorization
            .strip_prefix(&format!(
                "AWS4-HMAC-SHA256 Credential={ACCESS_KEY_ID}/{day}/us-east-1/route53/aws4_request, \
                 SignedHeaders={signed_headers}, Signature="
            ))
            .ok_or_else(|| format!("unexpected Authorization header: {authorization}"))?;
        assert_eq!(signature.len(), 64, "{authorization}");
        assert!(headers["authorization"].is_sensitive());
        assert!(!headers.contains_key("x-amz-security-token"));
    }
    Ok(())
}

#[tokio::test]
async fn present_adds_its_value_to_the_values_of_other_challenges() -> TestResult {
    let (ours, theirs) = values();
    let transport = ScriptedTransport::default();
    transport.expect(
        Method::GET,
        &record_sets_uri(),
        StatusCode::OK,
        txt_record_set(300, &[theirs.as_str()]),
    );
    transport.expect(
        Method::POST,
        &change_uri(),
        StatusCode::OK,
        change_info("INSYNC"),
    );
    // The ID as the API and the console show it.
    let provider = provider(
        &transport,
        &format!("hosted_zone_id = \"/hostedzone/{ZONE_ID}\""),
    )?;

    provider.present(&challenge_name()?, &ours).await?;

    assert_eq!(transport.remaining(), 0);
    let requests = transport.recorded();
    assert_eq!(
        changes(&requests[1])?,
        [
            change("DELETE", 300, &[theirs.as_str()]),
            change("CREATE", 60, &[theirs.as_str(), ours.as_str()]),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn present_changes_nothing_when_the_value_is_published() -> TestResult {
    let (ours, theirs) = values();
    let transport = ScriptedTransport::default();
    transport.expect(
        Method::GET,
        &record_sets_uri(),
        StatusCode::OK,
        txt_record_set(60, &[theirs.as_str(), ours.as_str()]),
    );
    let provider = provider_in_zone(&transport)?;

    provider.present(&challenge_name()?, &ours).await?;

    assert_eq!(transport.remaining(), 0);
    assert_eq!(transport.recorded().len(), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_conflicting_change_is_retried_with_the_set_read_again() -> TestResult {
    let (ours, theirs) = values();
    let transport = ScriptedTransport::default();
    transport.expect(
        Method::GET,
        &record_sets_uri(),
        StatusCode::OK,
        no_txt_record_set(),
    );
    // Another client created the set after it was read.
    transport.expect(
        Method::POST,
        &change_uri(),
        StatusCode::BAD_REQUEST,
        invalid_change_batch(
            "Tried to create resource record set [name='_acme-challenge.example.com.', \
             type='TXT'] but it already exists",
        ),
    );
    transport.expect(
        Method::GET,
        &record_sets_uri(),
        StatusCode::OK,
        txt_record_set(60, &[theirs.as_str()]),
    );
    transport.expect(
        Method::POST,
        &change_uri(),
        StatusCode::OK,
        change_info("INSYNC"),
    );
    let provider = provider_in_zone(&transport)?;
    let started = Instant::now();

    provider.present(&challenge_name()?, &ours).await?;

    assert_eq!(transport.remaining(), 0);
    assert_eq!(started.elapsed(), Duration::from_secs(1));
    let requests = transport.recorded();
    assert_eq!(
        changes(&requests[1])?,
        [change("CREATE", 60, &[ours.as_str()])]
    );
    assert_eq!(
        changes(&requests[3])?,
        [
            change("DELETE", 60, &[theirs.as_str()]),
            change("CREATE", 60, &[theirs.as_str(), ours.as_str()]),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn cleanup_leaves_the_values_of_other_challenges() -> TestResult {
    let (ours, theirs) = values();
    let transport = ScriptedTransport::default();
    transport.expect(
        Method::GET,
        &record_sets_uri(),
        StatusCode::OK,
        txt_record_set(120, &[theirs.as_str(), ours.as_str()]),
    );
    transport.expect(
        Method::POST,
        &change_uri(),
        StatusCode::OK,
        change_info("PENDING"),
    );
    let provider = provider_in_zone(&transport)?;

    provider.cleanup(&challenge_name()?, &ours).await?;

    assert_eq!(
        transport.remaining(),
        0,
        "cleanup does not wait for the change"
    );
    let requests = transport.recorded();
    assert_eq!(
        changes(&requests[1])?,
        [
            change("DELETE", 120, &[theirs.as_str(), ours.as_str()]),
            change("CREATE", 120, &[theirs.as_str()]),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn cleanup_deletes_a_set_that_holds_only_its_value() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    transport.expect(
        Method::GET,
        &record_sets_uri(),
        StatusCode::OK,
        txt_record_set(60, &[value.as_str()]),
    );
    transport.expect(
        Method::POST,
        &change_uri(),
        StatusCode::OK,
        change_info("PENDING"),
    );
    transport.expect(
        Method::GET,
        &record_sets_uri(),
        StatusCode::OK,
        no_txt_record_set(),
    );
    let provider = provider_in_zone(&transport)?;
    let name = challenge_name()?;

    provider.cleanup(&name, &value).await?;
    // Cleanup runs again after a failed or cancelled attempt, so it must be idempotent.
    provider.cleanup(&name, &value).await?;

    assert_eq!(transport.remaining(), 0);
    let requests = transport.recorded();
    assert_eq!(
        changes(&requests[1])?,
        [change("DELETE", 60, &[value.as_str()])]
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn rate_limits_and_transient_failures_are_retried() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    transport.expect(
        Method::GET,
        &record_sets_uri(),
        StatusCode::BAD_REQUEST,
        error_response("Throttling", "Rate exceeded"),
    );
    transport.fail(Method::GET, &record_sets_uri());
    transport.expect(
        Method::GET,
        &record_sets_uri(),
        StatusCode::OK,
        no_txt_record_set(),
    );
    transport.expect(
        Method::POST,
        &change_uri(),
        StatusCode::BAD_REQUEST,
        error_response(
            "PriorRequestNotComplete",
            "The request was rejected because Route 53 was still processing a prior request.",
        ),
    );
    transport.expect(
        Method::POST,
        &change_uri(),
        StatusCode::OK,
        change_info("INSYNC"),
    );
    let provider = provider_in_zone(&transport)?;
    let started = Instant::now();

    provider.present(&challenge_name()?, &value).await?;

    assert_eq!(transport.remaining(), 0);
    assert_eq!(
        started.elapsed(),
        Duration::from_secs(4),
        "waits 1 s and 2 s while reading, then 1 s while changing"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn present_fails_when_the_change_is_not_in_sync_in_time() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    transport.expect(
        Method::GET,
        &record_sets_uri(),
        StatusCode::OK,
        no_txt_record_set(),
    );
    transport.expect(
        Method::POST,
        &change_uri(),
        StatusCode::OK,
        change_info("PENDING"),
    );
    for _ in 0..2 {
        transport.expect(
            Method::GET,
            &get_change_uri(),
            StatusCode::OK,
            get_change("PENDING"),
        );
    }
    let provider = provider(
        &transport,
        &format!("hosted_zone_id = \"{ZONE_ID}\"\npropagation_timeout_secs = 10"),
    )?;

    let error = provider
        .present(&challenge_name()?, &value)
        .await
        .expect_err("the change is still pending");

    assert!(
        matches!(error, DnsError::Timeout { timeout, .. } if timeout == Duration::from_secs(10)),
        "{error:?}"
    );
    assert_eq!(transport.remaining(), 0);
    Ok(())
}

#[tokio::test]
async fn record_sets_with_a_routing_policy_are_left_alone() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    transport.expect(
        Method::GET,
        &record_sets_uri(),
        StatusCode::OK,
        record_sets(
            "<ResourceRecordSet><Name>_acme-challenge.example.com.</Name><Type>TXT</Type>\
             <SetIdentifier>blue</SetIdentifier><Weight>10</Weight><TTL>60</TTL>\
             <ResourceRecords><ResourceRecord><Value>\"other\"</Value></ResourceRecord>\
             </ResourceRecords></ResourceRecordSet>",
        ),
    );
    let provider = provider_in_zone(&transport)?;

    let error = provider
        .present(&challenge_name()?, &value)
        .await
        .expect_err("a weighted record set is not changed");

    assert!(
        matches!(&error, DnsError::Provider { message, .. } if message.contains("routing policy")),
        "{error:?}"
    );
    assert_eq!(transport.remaining(), 0);
    Ok(())
}

#[tokio::test]
async fn several_public_zones_with_one_name_need_a_configured_zone() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    transport.expect(
        Method::GET,
        &zones_uri("_acme-challenge.example.com"),
        StatusCode::OK,
        hosted_zones(&[]),
    );
    transport.expect(
        Method::GET,
        &zones_uri("example.com"),
        StatusCode::OK,
        hosted_zones(&[
            (ZONE_ID, "example.com.", false),
            ("Z3SECONDZONE", "example.com.", false),
        ]),
    );
    let provider = provider(&transport, "")?;

    let error = provider
        .present(&challenge_name()?, &value)
        .await
        .expect_err("the zone is ambiguous");

    assert!(
        matches!(&error, DnsError::Provider { message, .. } if message.contains("hosted_zone_id")),
        "{error:?}"
    );
    assert_eq!(transport.remaining(), 0);
    Ok(())
}

#[tokio::test]
async fn a_name_outside_every_public_zone_is_reported() -> TestResult {
    let (value, _) = values();
    let transport = ScriptedTransport::default();
    transport.expect(
        Method::GET,
        &zones_uri("_acme-challenge.example.com"),
        StatusCode::OK,
        hosted_zones(&[]),
    );
    transport.expect(
        Method::GET,
        &zones_uri("example.com"),
        StatusCode::OK,
        hosted_zones(&[
            ("Z1PRIVATEZONE", "example.com.", true),
            ("Z9OTHERZONE", "example.net.", false),
        ]),
    );
    let provider = provider(&transport, "")?;

    let error = provider
        .cleanup(&challenge_name()?, &value)
        .await
        .expect_err("no public zone holds the name");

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
        "access_key_id = \"{ACCESS_KEY_ID}\"\nsecret_access_key = \"{SECRET_ACCESS_KEY}\"\n\
         session_token = \"temporary-token\"\nhosted_zone_id = \"{ZONE_ID}\"\n\
         endpoint = \"route53.amazonaws.com.cn\"\nregion = \"cn-northwest-1\"\nttl = 120\n\
         propagation_timeout_secs = 300"
    ))?;

    let provider = registry.build("route53", &config, &ProviderOptions::default())?;

    assert_eq!(provider.name(), "route53");
    let propagation = provider.propagation();
    assert_eq!(propagation.ttl, 120);
    assert_eq!(propagation.timeout, Duration::from_mins(5));
    let debug = format!("{provider:?}");
    for secret in [ACCESS_KEY_ID, SECRET_ACCESS_KEY, "temporary-token"] {
        assert!(!debug.contains(secret), "{debug}");
    }
    Ok(())
}

#[test]
fn unusable_settings_are_rejected() -> TestResult {
    let registry = ProviderRegistry::with_builtin_providers();
    let credentials = "access_key_id = \"AKIDEXAMPLE\"\nsecret_access_key = \"secret\"";
    for (settings, key) in [
        (
            "access_key_id = \"AKID EXAMPLE\"\nsecret_access_key = \"secret\"".to_owned(),
            "access_key_id",
        ),
        (
            "access_key_id = \"AKIDEXAMPLE\"\nsecret_access_key = \"\"".to_owned(),
            "secret_access_key",
        ),
        (
            format!("{credentials}\nsession_token = \"two words\""),
            "session_token",
        ),
        (
            format!("{credentials}\nhosted_zone_id = \"../{ZONE_ID}\""),
            "hosted_zone_id",
        ),
        (
            format!("{credentials}\nhosted_zone_id = \"/hostedzone/\""),
            "hosted_zone_id",
        ),
        (
            format!("{credentials}\nendpoint = \"route53/api\""),
            "endpoint",
        ),
        (format!("{credentials}\nregion = \"US East\""), "region"),
        (format!("{credentials}\nzone = \"example.com\""), "zone"),
    ] {
        let config: ProviderConfig = toml::from_str(&settings)?;
        let error = registry
            .build("route53", &config, &ProviderOptions::default())
            .expect_err("the settings are invalid");
        assert!(
            matches!(error, DnsError::InvalidConfig { .. }),
            "{settings}: {error:?}"
        );
        assert!(error_chain(&error).contains(key), "{settings}: {error}");
    }
    Ok(())
}
