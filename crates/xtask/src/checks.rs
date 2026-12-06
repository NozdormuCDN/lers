//! The checks that CI runs, one function per task.

use std::ffi::OsStr;
use std::fs;

use crate::step::{Step, workspace_root};
use crate::task_error::TaskError;

/// The manifest whose `provider-*` features `check-features` tries one at a time.
const DNS_MANIFEST: &str = "crates/lers-dns/Cargo.toml";

/// The prefix of the lers-dns features that each turn on one DNS provider.
const PROVIDER_FEATURE_PREFIX: &str = "provider-";

/// The lers-dns feature that turns on every provider, which the `lers` binary uses.
const ALL_PROVIDERS_FEATURE: &str = "all-providers";

/// The packages and feature selections besides lers-dns that `check-features` lints: each package
/// with no features and with all of them, and lers-cli with each feature alone. A package built on
/// its own gets only the features of its dependencies that it asks for, so these catch a feature
/// that works in the workspace build only because another package turns on what it needs.
const PACKAGE_FEATURE_SETS: &[(&str, &[&str])] = &[
    ("lers-proto", &["--no-default-features"]),
    ("lers-proto", &["--all-features"]),
    ("lers-crypto", &["--no-default-features"]),
    ("lers-crypto", &["--all-features"]),
    ("lers-http", &[]),
    ("lers-storage", &["--no-default-features"]),
    ("lers-storage", &["--all-features"]),
    // The tests of lers-solver use the memory provider of lers-dns.
    ("lers-solver", &[]),
    ("lers-core", &["--no-default-features"]),
    ("lers-core", &["--all-features"]),
    ("lers-cli", &["--no-default-features"]),
    (
        "lers-cli",
        &["--no-default-features", "--features", "ml-dsa"],
    ),
    ("lers-cli", &["--no-default-features", "--features", "mtc"]),
    ("lers-cli", &["--all-features"]),
];

/// The arguments of the `lers` binary that the smoke tests run it with.
const SMOKE_TESTS: &[&[&str]] = &[
    &["--help"],
    &["daemon", "--help"],
    &["daemon", "--check", "-c", "examples/lers.example.toml"],
];

/// Formats the workspace, or with `check` only checks that it is formatted.
pub(crate) fn fmt(check: bool) -> Result<(), TaskError> {
    let step = Step::cargo(["fmt", "--all"]);
    if check {
        step.args(["--", "--check"])
    } else {
        step
    }
    .run()
}

/// Runs clippy on every target of the workspace with all features.
pub(crate) fn lint() -> Result<(), TaskError> {
    clippy(["--workspace", "--all-targets", "--all-features"])
}

/// Checks that the `all-providers` feature of lers-dns turns on each of its providers. Then runs
/// clippy and the tests of lers-dns with no provider, with each provider alone and with all
/// features; then clippy on each selection of [`PACKAGE_FEATURE_SETS`], and on lers-solver without
/// its tests, which builds lers-dns with no provider at all.
pub(crate) fn check_features() -> Result<(), TaskError> {
    let providers = dns_provider_features()?;
    let mut dns_feature_sets = vec![vec!["--no-default-features"]];
    for provider in &providers {
        dns_feature_sets.push(vec!["--no-default-features", "--features", provider]);
    }
    dns_feature_sets.push(vec!["--all-features"]);
    for features in &dns_feature_sets {
        clippy(["-p", "lers-dns", "--all-targets"].iter().chain(features))?;
        Step::cargo(["nextest", "run", "-p", "lers-dns"])
            .args(features)
            .run()?;
    }
    for (package, features) in PACKAGE_FEATURE_SETS {
        clippy(["-p", package, "--all-targets"].iter().chain(*features))?;
    }
    clippy(["-p", "lers-solver", "--lib"])
}

/// Runs the tests of the workspace with cargo-nextest and `nextest_args`, then the doctests,
/// which cargo-nextest does not run, then the smoke tests of the `lers` binary.
pub(crate) fn test<S: AsRef<OsStr>>(nextest_args: &[S]) -> Result<(), TaskError> {
    Step::cargo(["nextest", "run", "--workspace", "--all-features"])
        .args(nextest_args)
        .run()?;
    Step::cargo(["test", "--workspace", "--doc", "--all-features"]).run()?;
    for args in SMOKE_TESTS {
        Step::cargo(["run", "--bin", "lers", "--"])
            .args(*args)
            .run()?;
    }
    Ok(())
}

/// Builds the API documentation of the workspace and fails on any rustdoc warning.
pub(crate) fn doc() -> Result<(), TaskError> {
    Step::cargo(["doc", "--workspace", "--no-deps", "--all-features"])
        .env("RUSTDOCFLAGS", "-D warnings")
        .run()
}

/// Checks the dependency graph against `deny.toml` with cargo-deny.
pub(crate) fn deny() -> Result<(), TaskError> {
    Step::cargo(["deny", "check"]).run()
}

/// Runs the tasks of every CI job that needs no Docker, in the order of the README: `fmt --check`,
/// `lint`, `check-features`, `test --profile ci`, `doc` and `deny`.
pub(crate) fn ci() -> Result<(), TaskError> {
    fmt(true)?;
    lint()?;
    check_features()?;
    test(&["--profile", "ci"])?;
    doc()?;
    deny()
}

/// Runs `cargo clippy` with `args`, denying every warning.
fn clippy<I, S>(args: I) -> Result<(), TaskError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    Step::cargo(["clippy"])
        .args(args)
        .args(["--", "-D", "warnings"])
        .run()
}

/// Returns the `provider-*` features of lers-dns, read from its manifest so that a new provider
/// joins the feature matrix without a change here, after checking that its `all-providers`
/// feature turns on each of them.
fn dns_provider_features() -> Result<Vec<String>, TaskError> {
    let path = workspace_root().join(DNS_MANIFEST);
    let manifest = fs::read_to_string(&path).map_err(|source| TaskError::Io {
        path: path.clone(),
        source,
    })?;
    let providers = provider_features(&manifest);
    if providers.is_empty() {
        return Err(TaskError::NoProviderFeatures(path));
    }
    let missing = missing_from_all_providers(&manifest, &providers);
    if !missing.is_empty() {
        return Err(TaskError::IncompleteFeature {
            path,
            feature: ALL_PROVIDERS_FEATURE,
            missing,
        });
    }
    Ok(providers)
}

/// Returns the features of `providers` that the [`ALL_PROVIDERS_FEATURE`] of a manifest does not
/// turn on: all of them if the manifest has no such feature.
fn missing_from_all_providers(manifest: &str, providers: &[String]) -> Vec<String> {
    let all = feature_members(manifest, ALL_PROVIDERS_FEATURE).unwrap_or_default();
    providers
        .iter()
        .filter(|provider| !all.contains(provider))
        .cloned()
        .collect()
}

/// Returns the features that the feature `name` of a manifest turns on, or `None` if its
/// `[features]` table has no such key. The key must start a line, and its array ends with the
/// first line that holds a `]`, which is how the workspace's manifests are formatted.
fn feature_members(manifest: &str, name: &str) -> Option<Vec<String>> {
    let mut in_features = false;
    let mut lines = manifest.lines();
    let first = lines.by_ref().find_map(|line| {
        if line.starts_with('[') {
            in_features = line.trim_end() == "[features]";
            return None;
        }
        let (key, value) = line.split_once('=')?;
        (in_features && key.trim_end() == name).then_some(value)
    })?;
    let mut array = first.to_owned();
    if !first.contains(']') {
        for line in lines {
            array.push_str(line);
            if line.contains(']') {
                break;
            }
        }
    }
    Some(
        array
            .split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect(),
    )
}

/// Returns the keys of the `[features]` table of a manifest that start with
/// [`PROVIDER_FEATURE_PREFIX`], in the order they appear. Only keys at the start of a line count,
/// which is how the workspace's manifests are formatted.
fn provider_features(manifest: &str) -> Vec<String> {
    let mut in_features = false;
    let mut providers = Vec::new();
    for line in manifest.lines() {
        let line = line.trim_end();
        if line.starts_with('[') {
            in_features = line == "[features]";
            continue;
        }
        if !in_features || !line.starts_with(PROVIDER_FEATURE_PREFIX) {
            continue;
        }
        if let Some((key, _)) = line.split_once('=') {
            providers.push(key.trim().to_owned());
        }
    }
    providers
}

#[cfg(test)]
mod tests {
    use super::{feature_members, missing_from_all_providers, provider_features};

    #[test]
    fn provider_features_are_read_from_the_features_table_only() {
        let manifest = "\
[package]
name = \"lers-dns\"

[features]
default = [\"provider-memory\"]
# A provider.
provider-memory = [\"tokio/sync\"]
provider-route53 = [
  \"dep:aws-lc-rs\",
]
_engine-crud = []

[dependencies]
provider-lookalike = \"1\"
";
        assert_eq!(
            provider_features(manifest),
            ["provider-memory", "provider-route53"]
        );
    }

    #[test]
    fn feature_members_are_read_across_lines() {
        let manifest = "\
[features]
default = [\"provider-memory\"]
all-providers = [
  \"provider-memory\",
  \"provider-route53\",
]
provider-memory = [\"tokio/sync\"]

[dependencies]
all-providers = \"1\"
";
        assert_eq!(
            feature_members(manifest, "all-providers"),
            Some(vec![
                "provider-memory".to_owned(),
                "provider-route53".to_owned()
            ])
        );
        assert_eq!(
            feature_members(manifest, "default"),
            Some(vec!["provider-memory".to_owned()])
        );
        assert_eq!(feature_members(manifest, "provider"), None);
        assert_eq!(
            feature_members("[dependencies]\nall-providers = [\"1\"]\n", "all-providers"),
            None
        );

        let providers = ["provider-memory", "provider-route53", "provider-exec"].map(String::from);
        assert_eq!(
            missing_from_all_providers(manifest, &providers),
            ["provider-exec"]
        );
        assert_eq!(
            missing_from_all_providers("[features]\n", &providers),
            providers
        );
    }

    #[test]
    fn the_lers_dns_manifest_has_provider_features() {
        let manifest = include_str!("../../lers-dns/Cargo.toml");
        let providers = provider_features(manifest);
        assert!(
            providers
                .iter()
                .any(|provider| provider == "provider-memory"),
            "{providers:?}"
        );
        assert!(
            providers
                .iter()
                .all(|provider| provider.starts_with("provider-"))
        );
        let missing = missing_from_all_providers(manifest, &providers);
        assert!(missing.is_empty(), "all-providers misses {missing:?}");
    }
}
