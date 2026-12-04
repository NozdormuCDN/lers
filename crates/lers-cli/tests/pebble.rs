//! End-to-end tests of the `lers` binary against a real Pebble instance, ignored by default.
//!
//! They need the setup of `crates/lers-core/tests/pebble.rs`: Pebble from
//! `docker-compose.pebble.yml`, with its minica root copied to `crates/lers-core/tests/fixtures`.
//! Pebble validates against the standalone servers that `lers cert issue` starts on Pebble's
//! validation ports 5002 and 5001. It reaches this host at the compose network's gateway,
//! 10.30.50.1, on Linux; with Docker Desktop, set `LERS_PEBBLE_HOST_IP` to the address of
//! `host.docker.internal` instead, usually 192.168.65.254.

mod common;

use std::env::{self, VarError};
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr};

use tempfile::TempDir;

use crate::common::{TestResult, lers, path_str};

/// Pebble's root certificate, which also issued the certificate of its ACME server.
const MINICA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../lers-core/tests/fixtures/pebble.minica.pem"
);
/// Environment variable that overrides the address at which Pebble reaches this host.
const HOST_IP_VARIABLE: &str = "LERS_PEBBLE_HOST_IP";
/// Gateway of the compose network, at which containers reach the host on Linux.
const DEFAULT_HOST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 30, 50, 1));

/// Returns the address at which Pebble reaches servers on this host.
#[expect(
    clippy::disallowed_methods,
    reason = "the ban covers library code; this test-only knob selects the Docker environment"
)]
fn host_ip() -> Result<IpAddr, Box<dyn Error>> {
    match env::var(HOST_IP_VARIABLE) {
        Ok(address) => Ok(address
            .parse()
            .map_err(|error| format!("{HOST_IP_VARIABLE}={address}: {error}"))?),
        Err(VarError::NotPresent) => Ok(DEFAULT_HOST_IP),
        Err(error) => Err(format!("{HOST_IP_VARIABLE}: {error}").into()),
    }
}

/// Returns the value of the line with this label in a certificate summary, such as
/// `Serial number`.
fn field<'summary>(summary: &'summary str, label: &str) -> Option<&'summary str> {
    summary
        .lines()
        .find_map(|line| line.trim_start().strip_prefix(label))
        .map(str::trim)
}

/// Returns the value of the `Serial number` line of a certificate summary.
fn serial(summary: &str) -> Option<&str> {
    field(summary, "Serial number")
}

#[test]
#[ignore = "requires Pebble: docker compose -f docker-compose.pebble.yml up -d"]
fn pebble_issues_renews_and_inspects_with_the_cli() -> TestResult {
    let dir = TempDir::new()?;
    let storage = path_str(dir.path())?;
    let run = lers(&[
        "account",
        "register",
        "--server",
        "pebble",
        "--accept-tos",
        "--ca-bundle",
        MINICA,
        "--storage",
        storage,
    ]);
    assert!(run.success, "{}", run.stderr);

    // An IP address needs no DNS record; the certificate is named after it.
    let host = host_ip()?.to_string();
    let run = lers(&[
        "cert",
        "issue",
        "-d",
        &host,
        "--http-listen",
        "[::]:5002",
        "--ca-bundle",
        MINICA,
        "--storage",
        storage,
    ]);
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout.contains(&format!("Certificate `{host}` issued")),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains(&format!("  Subjects       {host}\n")),
        "{}",
        run.stdout
    );
    let first_serial = serial(&run.stdout).ok_or("no serial number")?.to_owned();

    let alpn = [
        "cert",
        "issue",
        "-d",
        &host,
        "--challenge",
        "alpn",
        "--alpn-listen",
        "0.0.0.0:5001",
        "--ca-bundle",
        MINICA,
        "--storage",
        storage,
    ];
    let run = lers(&alpn);
    assert!(
        !run.success,
        "an existing certificate must not be replaced unasked"
    );
    assert!(run.stderr.contains("already exists"), "{}", run.stderr);
    let run = lers(&[&alpn[..], &["--force"]].concat());
    assert!(run.success, "{}", run.stderr);
    let second_serial = serial(&run.stdout).ok_or("no serial number")?.to_owned();
    assert_ne!(first_serial, second_serial);

    let run = lers(&["cert", "inspect", "-n", &host, "--storage", storage]);
    assert!(run.success, "{}", run.stderr);
    assert_eq!(serial(&run.stdout), Some(second_serial.as_str()));
    let third_serial = renew_with_the_cli(&host, storage, &run.stdout)?;
    assert_ne!(second_serial, third_serial);
    let run = lers(&["cert", "inspect", "-n", &host, "--storage", storage]);
    assert!(run.success, "{}", run.stderr);
    assert_eq!(serial(&run.stdout), Some(third_serial.as_str()));

    let run = lers(&[
        "cert",
        "inspect",
        "--remote",
        "localhost:14000",
        "--ca-bundle",
        MINICA,
    ]);
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout.contains("  Trusted        yes ("),
        "{}",
        run.stdout
    );
    Ok(())
}

/// Renews the certificate named `host`, whose `cert inspect` summary is `summary`: `cert renew`
/// leaves it alone while the CA's ARI window says it is not due, and `--force` replaces it,
/// naming it in the order. Returns the serial number of the new certificate.
fn renew_with_the_cli(host: &str, storage: &str, summary: &str) -> Result<String, Box<dyn Error>> {
    let ari_id = field(summary, "ARI ID").ok_or("no ARI ID")?;
    let renew = [
        "cert",
        "renew",
        "--http-listen",
        "[::]:5002",
        "--ca-bundle",
        MINICA,
        "--storage",
        storage,
    ];
    let run = lers(&[&renew[..], &["--dry-run"]].concat());
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout.starts_with(&format!("{host}  renew after ")),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains(" (CA's ARI suggested window)"),
        "{}",
        run.stdout
    );
    let run = lers(&renew);
    assert!(run.success, "{}", run.stderr);
    assert!(!run.stdout.contains("renewed"), "{}", run.stdout);

    let run = lers(&[&renew[..], &["--force"]].concat());
    assert!(run.success, "{}", run.stderr);
    assert!(
        run.stdout
            .contains(&format!("Certificate `{host}` renewed")),
        "{}",
        run.stdout
    );
    assert!(
        run.stderr.contains(ari_id),
        "the order must name the certificate it replaces: {}",
        run.stderr
    );
    assert!(
        field(&run.stdout, "Renewal")
            .is_some_and(|renewal| renewal.ends_with(" (CA's ARI suggested window)")),
        "the new certificate's ARI window is fetched right away: {}",
        run.stdout
    );
    Ok(serial(&run.stdout).ok_or("no serial number")?.to_owned())
}
