//! The manifest of lers-dns, whose features say which DNS providers there are.

use std::fs;
use std::path::PathBuf;

use crate::step::workspace_root;
use crate::task_error::TaskError;

/// The manifest of lers-dns, relative to the workspace root.
pub(crate) const DNS_MANIFEST: &str = "crates/lers-dns/Cargo.toml";

/// The prefix of the features that each turn on one DNS provider.
pub(crate) const PROVIDER_FEATURE_PREFIX: &str = "provider-";

/// The feature that turns on every provider, which the `lers` binary uses.
pub(crate) const ALL_PROVIDERS_FEATURE: &str = "all-providers";

/// Reads the manifest of lers-dns, and returns its path and its text.
pub(crate) fn read() -> Result<(PathBuf, String), TaskError> {
    let path = workspace_root().join(DNS_MANIFEST);
    match fs::read_to_string(&path) {
        Ok(manifest) => Ok((path, manifest)),
        Err(source) => Err(TaskError::Io { path, source }),
    }
}

/// Returns the features of `providers` that the [`ALL_PROVIDERS_FEATURE`] of a manifest does not
/// turn on: all of them if the manifest has no such feature.
pub(crate) fn missing_from_all_providers(manifest: &str, providers: &[String]) -> Vec<String> {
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
pub(crate) fn provider_features(manifest: &str) -> Vec<String> {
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
