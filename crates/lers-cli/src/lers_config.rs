use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::num::{NonZeroU16, NonZeroU64};
use std::path::{Path, PathBuf};
use std::time::Duration;

use lers_core::{AriUsage, RenewalPolicy, TermsOfService};
use lers_crypto::KeyAlgorithm;
use lers_dns::{DynDnsProvider, ProviderRegistry};
use lers_storage::{AccountId, CertName};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::ca_directory::CaDirectory;
use crate::challenge_kind::ChallengeKind;
use crate::cli_error::CliError;
use crate::config_subject::ConfigSubject;
use crate::contact::Contact;
use crate::report;

const DEFAULT_CHECK_INTERVAL_SECS: NonZeroU64 = NonZeroU64::new(3600).unwrap();
const DEFAULT_CLEANUP_TIMEOUT_SECS: NonZeroU64 = NonZeroU64::new(120).unwrap();

/// Daemon configuration (TOML).
///
/// Validated on construction: a value can only be obtained through [`LersConfig::load`] or
/// [`LersConfig::from_toml`], and it already satisfies constraints such as unique names, existing
/// references and challenge types that fit the subjects.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LersConfig {
    /// Daemon settings.
    pub(crate) daemon: DaemonSettings,
    /// Renewal policy.
    #[serde(default)]
    pub(crate) renewal: RenewalSettings,
    /// DNS provider instances.
    #[serde(default, rename = "dns_provider")]
    pub(crate) dns_providers: Vec<DnsProviderSettings>,
    /// Tenants; each tenant has its own ACME account.
    #[serde(default, rename = "tenant")]
    pub(crate) tenants: Vec<TenantSettings>,
}

/// `[daemon]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DaemonSettings {
    /// Storage directory for certificates and accounts.
    pub(crate) storage: PathBuf,
    /// Maximum interval between two renewal checks, in seconds.
    #[serde(default = "default_check_interval_secs")]
    pub(crate) check_interval_secs: NonZeroU64,
    /// Timeout for cleaning up challenge records in the background, in seconds.
    #[serde(default = "default_cleanup_timeout_secs")]
    pub(crate) cleanup_timeout_secs: NonZeroU64,
}

/// `[renewal]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RenewalSettings {
    /// Renew once the remaining validity drops below this percentage of the total lifetime.
    #[serde(default)]
    remaining_percent: RemainingPercent,
    /// Fixed number of days before expiry to renew; takes precedence over the percentage.
    #[serde(default)]
    renew_before_days: Option<NonZeroU16>,
    /// Whether to consult ARI.
    #[serde(default)]
    ari: AriSetting,
}

/// A percentage from 1 to 99.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "u8")]
struct RemainingPercent(u8);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum AriSetting {
    #[default]
    Prefer,
    Ignore,
}

/// `[[dns_provider]]`: one DNS provider instance.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DnsProviderSettings {
    /// Instance name that certificates refer to.
    pub(crate) name: String,
    /// Provider kind; see `lers dns list`.
    pub(crate) kind: String,
    /// Configuration passed to the provider.
    #[serde(default)]
    pub(crate) config: toml::Table,
}

/// `[[tenant]]`: one ACME account and its certificates.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TenantSettings {
    /// Tenant name, which is also the account name in the storage directory.
    pub(crate) name: AccountId,
    /// ACME directory.
    pub(crate) directory: CaDirectory,
    /// Contact emails.
    #[serde(default)]
    pub(crate) contact: Vec<Contact>,
    /// Whether the terms of service are agreed to.
    #[serde(default)]
    pub(crate) terms_of_service: TosSetting,
    /// Account key algorithm; defaults to [`KeyAlgorithm::ACCOUNT_DEFAULT`].
    #[serde(default = "default_account_key")]
    pub(crate) account_key: KeyAlgorithm,
    /// External Account Binding (EAB).
    #[serde(default)]
    pub(crate) eab: Option<EabSettings>,
    /// Certificates managed by this tenant.
    #[serde(default, rename = "certificate")]
    pub(crate) certificates: Vec<CertificateSettings>,
}

/// Terms of service setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum TosSetting {
    /// Not agreed.
    #[default]
    NotAgreed,
    /// Agreed.
    Agreed,
}

/// External Account Binding settings; the HMAC key is only ever read from a file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EabSettings {
    /// Key ID assigned by the CA.
    pub(crate) key_id: String,
    /// File containing the base64url HMAC key.
    pub(crate) hmac_key_file: PathBuf,
}

/// `[[tenant.certificate]]`: one managed certificate.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CertificateSettings {
    /// Certificate name (its directory name in storage), unique across all tenants.
    pub(crate) name: CertName,
    /// Certificate subjects.
    pub(crate) subjects: Vec<ConfigSubject>,
    /// Challenge type.
    pub(crate) challenge: ChallengeKind,
    /// Name of the DNS provider instance used for dns-01.
    #[serde(default)]
    pub(crate) dns_provider: Option<String>,
    /// Certificate private key algorithm; defaults to [`KeyAlgorithm::CERTIFICATE_DEFAULT`].
    #[serde(default = "default_certificate_key")]
    pub(crate) key_type: KeyAlgorithm,
    /// ACME profile.
    #[serde(default)]
    pub(crate) profile: Option<String>,
}

/// A problem in the configuration text; the caller adds the file path to turn it into a
/// [`CliError`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ConfigIssue {
    /// Syntax or type error.
    Syntax {
        /// Line number, starting at 1.
        line: usize,
        /// Column number, starting at 1.
        column: usize,
        /// Reason.
        message: String,
    },
    /// Invalid cross-references or combination of values.
    Invalid(String),
}

impl LersConfig {
    /// Reads and validates a configuration file. The content may contain credentials, so the
    /// buffer is zeroized on drop.
    pub(crate) fn load(path: &Path) -> Result<Self, CliError> {
        let text =
            Zeroizing::new(
                fs::read_to_string(path).map_err(|source| CliError::ReadFile {
                    path: path.to_owned(),
                    source,
                })?,
            );
        Self::from_toml(&text).map_err(|issue| issue.at(path))
    }

    /// Parses and validates configuration text.
    pub(crate) fn from_toml(text: &str) -> Result<Self, ConfigIssue> {
        let config: Self =
            toml::from_str(text).map_err(|error| ConfigIssue::syntax(text, &error))?;
        config.check()?;
        Ok(config)
    }

    /// Names of all managed certificates.
    pub(crate) fn certificate_names(&self) -> impl Iterator<Item = &CertName> + use<'_> {
        self.tenants
            .iter()
            .flat_map(|tenant| &tenant.certificates)
            .map(|certificate| &certificate.name)
    }

    /// Builds every configured DNS provider instance, so that configuration errors surface early.
    pub(crate) fn build_dns_providers(
        &self,
        registry: &ProviderRegistry,
    ) -> Result<BTreeMap<String, DynDnsProvider>, CliError> {
        self.dns_providers
            .iter()
            .map(|settings| {
                registry
                    .build(&settings.kind, &settings.config)
                    .map(|provider| (settings.name.clone(), provider))
                    .map_err(|source| CliError::DnsProvider {
                        name: settings.name.clone(),
                        source,
                    })
            })
            .collect()
    }

    /// Writes a configuration summary for `lers daemon --check`. DNS provider configuration values
    /// are never printed.
    pub(crate) fn describe(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "Storage directory   {}", self.daemon.storage.display())?;
        writeln!(
            out,
            "Check interval      {} s (cleanup timeout {} s)",
            self.daemon.check_interval_secs, self.daemon.cleanup_timeout_secs
        )?;
        writeln!(out, "Renewal policy      {}", self.renewal.describe())?;
        for provider in &self.dns_providers {
            writeln!(
                out,
                "DNS provider        {} ({})",
                provider.name, provider.kind
            )?;
        }
        for tenant in &self.tenants {
            writeln!(out, "Tenant {}", tenant.name)?;
            writeln!(out, "  CA directory      {}", tenant.directory)?;
            writeln!(out, "  Contact           {}", report::join(&tenant.contact))?;
            writeln!(
                out,
                "  Terms of service  {}",
                tenant.terms_of_service.describe()
            )?;
            writeln!(out, "  Account key       {}", tenant.account_key)?;
            if let Some(eab) = &tenant.eab {
                writeln!(
                    out,
                    "  EAB               key ID {}, HMAC key file {}",
                    eab.key_id,
                    eab.hmac_key_file.display()
                )?;
            }
            for certificate in &tenant.certificates {
                writeln!(out, "  Certificate {}", certificate.name)?;
                writeln!(
                    out,
                    "    Subjects        {}",
                    report::join(certificate.subjects.iter().map(ConfigSubject::get))
                )?;
                let provider = certificate
                    .dns_provider
                    .as_deref()
                    .map(|name| format!(" (DNS provider {name})"))
                    .unwrap_or_default();
                writeln!(
                    out,
                    "    Challenge type  {}{provider}",
                    certificate.challenge.challenge_type()
                )?;
                writeln!(out, "    Key algorithm   {}", certificate.key_type)?;
                writeln!(
                    out,
                    "    Profile         {}",
                    certificate.profile.as_deref().unwrap_or("-")
                )?;
            }
        }
        Ok(())
    }

    fn check(&self) -> Result<(), ConfigIssue> {
        let mut providers = BTreeSet::new();
        for provider in &self.dns_providers {
            if provider.name.is_empty() {
                return Err(ConfigIssue::Invalid(
                    "DNS provider name must not be empty".to_owned(),
                ));
            }
            if !providers.insert(provider.name.as_str()) {
                return Err(ConfigIssue::Invalid(format!(
                    "duplicate DNS provider name `{}`",
                    provider.name
                )));
            }
        }
        let mut tenants = BTreeSet::new();
        let mut certificates = BTreeSet::new();
        for tenant in &self.tenants {
            if !tenants.insert(&tenant.name) {
                return Err(ConfigIssue::Invalid(format!(
                    "duplicate tenant name `{}`",
                    tenant.name
                )));
            }
            for certificate in &tenant.certificates {
                if !certificates.insert(&certificate.name) {
                    return Err(ConfigIssue::Invalid(format!(
                        "duplicate certificate name `{}`; certificate names must be unique across \
                         all tenants",
                        certificate.name
                    )));
                }
                certificate.check(&providers).map_err(|reason| {
                    ConfigIssue::Invalid(format!("certificate `{}`: {reason}", certificate.name))
                })?;
            }
        }
        Ok(())
    }
}

impl DaemonSettings {
    /// Maximum interval between two checks.
    pub(crate) fn check_interval(&self) -> Duration {
        Duration::from_secs(self.check_interval_secs.get())
    }

    /// Timeout for the cleanup tasks.
    pub(crate) fn cleanup_timeout(&self) -> Duration {
        Duration::from_secs(self.cleanup_timeout_secs.get())
    }
}

impl RenewalSettings {
    /// Converts to the core library's renewal policy.
    pub(crate) fn policy(&self) -> RenewalPolicy {
        RenewalPolicy {
            remaining_percent: self.remaining_percent.0,
            renew_before: self
                .renew_before_days
                .map(|days| time::Duration::days(i64::from(days.get()))),
            ari: match self.ari {
                AriSetting::Prefer => AriUsage::Prefer,
                AriSetting::Ignore => AriUsage::Ignore,
            },
        }
    }

    fn describe(&self) -> String {
        let threshold = match self.renew_before_days {
            Some(days) => format!(
                "{days} {} before expiry",
                if days.get() == 1 { "day" } else { "days" }
            ),
            None => format!("remaining validity below {}%", self.remaining_percent.0),
        };
        let ari = match self.ari {
            AriSetting::Prefer => "prefer the CA's ARI suggested window",
            AriSetting::Ignore => "ignore ARI",
        };
        format!("{threshold}, {ari}")
    }
}

impl Default for RenewalSettings {
    fn default() -> Self {
        Self {
            remaining_percent: RemainingPercent::default(),
            renew_before_days: None,
            ari: AriSetting::Prefer,
        }
    }
}

impl Default for RemainingPercent {
    fn default() -> Self {
        Self(33)
    }
}

impl TryFrom<u8> for RemainingPercent {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if (1..=99).contains(&value) {
            Ok(Self(value))
        } else {
            Err(format!(
                "remaining_percent must be between 1 and 99, got {value}"
            ))
        }
    }
}

impl TosSetting {
    /// Converts to the core library's value.
    pub(crate) fn terms_of_service(self) -> TermsOfService {
        match self {
            Self::NotAgreed => TermsOfService::NotAgreed,
            Self::Agreed => TermsOfService::Agreed,
        }
    }

    fn describe(self) -> &'static str {
        match self.terms_of_service() {
            TermsOfService::Agreed => "agreed",
            TermsOfService::NotAgreed => "not agreed",
        }
    }
}

impl CertificateSettings {
    fn check(&self, providers: &BTreeSet<&str>) -> Result<(), String> {
        if self.subjects.is_empty() {
            return Err("at least one subject is required".to_owned());
        }
        self.challenge
            .check_subjects(self.subjects.iter().map(ConfigSubject::get))
            .map_err(|error| error.to_string())?;
        self.challenge
            .check_option(
                "dns_provider",
                ChallengeKind::Dns01,
                self.dns_provider.is_some(),
            )
            .map_err(|error| error.to_string())?;
        match (self.challenge, self.dns_provider.as_deref()) {
            (ChallengeKind::Dns01, None) => Err("dns-01 requires setting dns_provider".to_owned()),
            (_, Some(name)) if !providers.contains(name) => {
                Err(format!("refers to unknown DNS provider `{name}`"))
            }
            _ => Ok(()),
        }
    }
}

impl ConfigIssue {
    pub(crate) fn syntax(text: &str, error: &toml::de::Error) -> Self {
        let (line, column) =
            error
                .span()
                .and_then(|span| text.get(..span.start))
                .map_or((1, 1), |before| {
                    let line = before.matches('\n').count() + 1;
                    let column = before
                        .rsplit('\n')
                        .next()
                        .map_or(0, |current| current.chars().count())
                        + 1;
                    (line, column)
                });
        Self::Syntax {
            line,
            column,
            message: error.message().to_owned(),
        }
    }

    /// Adds the file path.
    pub(crate) fn at(self, path: &Path) -> CliError {
        match self {
            Self::Syntax {
                line,
                column,
                message,
            } => CliError::ConfigSyntax {
                path: path.to_owned(),
                line,
                column,
                message,
            },
            Self::Invalid(reason) => CliError::ConfigInvalid {
                path: path.to_owned(),
                reason,
            },
        }
    }
}

fn default_check_interval_secs() -> NonZeroU64 {
    DEFAULT_CHECK_INTERVAL_SECS
}

fn default_cleanup_timeout_secs() -> NonZeroU64 {
    DEFAULT_CLEANUP_TIMEOUT_SECS
}

fn default_account_key() -> KeyAlgorithm {
    KeyAlgorithm::ACCOUNT_DEFAULT
}

fn default_certificate_key() -> KeyAlgorithm {
    KeyAlgorithm::CERTIFICATE_DEFAULT
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../../examples/lers.example.toml");

    fn invalid(text: &str) -> String {
        match LersConfig::from_toml(text) {
            Err(ConfigIssue::Invalid(reason)) => reason,
            other => panic!("expected a validation error, got {other:?}"),
        }
    }

    const MINIMAL: &str = r#"
[daemon]
storage = "/var/lib/lers"

[[dns_provider]]
name = "lab"
kind = "memory"
"#;

    #[test]
    fn example_config_deserializes_and_validates() -> Result<(), CliError> {
        let config =
            LersConfig::from_toml(EXAMPLE).map_err(|issue| issue.at(Path::new("example")))?;
        assert_eq!(config.tenants.len(), 2);
        let names: Vec<&str> = config.certificate_names().map(CertName::as_str).collect();
        assert_eq!(
            names,
            ["www.example.com", "_.example.com", "api.partner.example"]
        );
        let providers = config.build_dns_providers(&ProviderRegistry::with_builtin_providers())?;
        assert_eq!(
            providers.keys().map(String::as_str).collect::<Vec<_>>(),
            ["corp-dns"]
        );
        assert_eq!(config.renewal.policy(), RenewalPolicy::default());
        assert_eq!(config.daemon.check_interval(), Duration::from_secs(3600));
        let mut summary = Vec::new();
        config.describe(&mut summary)?;
        let summary = String::from_utf8_lossy(&summary);
        assert!(
            summary.contains("dns-01 (DNS provider corp-dns)"),
            "{summary}"
        );
        assert!(
            !summary.contains("replace-me"),
            "summary must not print provider credentials"
        );
        Ok(())
    }

    #[test]
    fn defaults_apply_when_sections_are_omitted() -> Result<(), CliError> {
        let config = LersConfig::from_toml(MINIMAL).map_err(|issue| issue.at(Path::new("min")))?;
        assert_eq!(config.daemon.cleanup_timeout(), Duration::from_secs(120));
        assert_eq!(config.renewal.policy(), RenewalPolicy::default());
        assert_eq!(config.certificate_names().count(), 0);
        Ok(())
    }

    #[test]
    fn key_algorithms_default_by_purpose() -> Result<(), CliError> {
        let text = format!(
            "{MINIMAL}\n[[tenant]]\nname = \"lab\"\ndirectory = \"pebble\"\n\n\
             [[tenant.certificate]]\nname = \"www.example.com\"\n\
             subjects = [\"www.example.com\"]\nchallenge = \"http-01\"\n"
        );
        let config = LersConfig::from_toml(&text).map_err(|issue| issue.at(Path::new("lab")))?;
        let tenant = &config.tenants[0];
        assert_eq!(tenant.account_key, KeyAlgorithm::ACCOUNT_DEFAULT);
        assert_eq!(
            tenant.certificates[0].key_type,
            KeyAlgorithm::CERTIFICATE_DEFAULT
        );
        Ok(())
    }

    #[test]
    fn syntax_errors_report_the_location_without_echoing_values() {
        let text = "[daemon]\nstorage = \"/x\"\nsecret_token = \"hunter2\"\n";
        let Err(ConfigIssue::Syntax { line, message, .. }) = LersConfig::from_toml(text) else {
            panic!("unknown fields should be rejected");
        };
        assert_eq!(line, 3);
        assert!(message.contains("secret_token"), "{message}");
        assert!(!message.contains("hunter2"), "{message}");
    }

    #[test]
    fn out_of_range_percent_is_rejected() {
        let text = format!("{MINIMAL}\n[renewal]\nremaining_percent = 100\n");
        assert!(matches!(
            LersConfig::from_toml(&text),
            Err(ConfigIssue::Syntax { .. })
        ));
    }

    #[test]
    fn cross_references_are_checked() {
        let tenant = r#"
[[tenant]]
name = "corp"
directory = "letsencrypt-staging"
"#;
        let dns_without_provider = format!(
            "{MINIMAL}{tenant}[[tenant.certificate]]\nname = \"a\"\nsubjects = [\"a.example\"]\nchallenge = \"dns-01\"\n"
        );
        assert!(invalid(&dns_without_provider).contains("dns_provider"));

        let unknown_provider = format!(
            "{MINIMAL}{tenant}[[tenant.certificate]]\nname = \"a\"\nsubjects = [\"a.example\"]\nchallenge = \"dns\"\ndns_provider = \"nope\"\n"
        );
        assert!(invalid(&unknown_provider).contains("`nope`"));

        let wildcard_over_http = format!(
            "{MINIMAL}{tenant}[[tenant.certificate]]\nname = \"a\"\nsubjects = [\"*.a.example\"]\nchallenge = \"http-01\"\n"
        );
        assert!(invalid(&wildcard_over_http).contains("dns-01"));

        let duplicate = format!(
            "{MINIMAL}{tenant}[[tenant.certificate]]\nname = \"a\"\nsubjects = [\"a.example\"]\nchallenge = \"http\"\n[[tenant.certificate]]\nname = \"a\"\nsubjects = [\"b.example\"]\nchallenge = \"alpn\"\n"
        );
        assert!(invalid(&duplicate).contains("duplicate certificate name"));

        let empty = format!(
            "{MINIMAL}{tenant}[[tenant.certificate]]\nname = \"a\"\nsubjects = []\nchallenge = \"http\"\n"
        );
        assert!(invalid(&empty).contains("at least one subject is required"));
    }

    #[test]
    fn provider_configs_are_validated_by_the_registry() -> Result<(), CliError> {
        let text = "[daemon]\nstorage = \"/x\"\n[[dns_provider]]\nname = \"hook\"\nkind = \"exec\"\n[dns_provider.config]\ncommand = \"/bin/true\"\ntimeout_secs = 0\n";
        let config = LersConfig::from_toml(text).map_err(|issue| issue.at(Path::new("t")))?;
        let result = config.build_dns_providers(&ProviderRegistry::with_builtin_providers());
        assert!(
            matches!(&result, Err(CliError::DnsProvider { name, .. }) if name == "hook"),
            "{result:?}"
        );
        Ok(())
    }
}
