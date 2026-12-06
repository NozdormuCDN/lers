//! The checks that CI runs, one function per task.

use std::ffi::OsStr;

use crate::dns_manifest::{self, ALL_PROVIDERS_FEATURE};
use crate::step::Step;
use crate::task_error::TaskError;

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
    let (path, manifest) = dns_manifest::read()?;
    let providers = dns_manifest::provider_features(&manifest);
    if providers.is_empty() {
        return Err(TaskError::NoProviderFeatures(path));
    }
    let missing = dns_manifest::missing_from_all_providers(&manifest, &providers);
    if !missing.is_empty() {
        return Err(TaskError::IncompleteFeature {
            path,
            feature: ALL_PROVIDERS_FEATURE,
            missing,
        });
    }
    Ok(providers)
}
