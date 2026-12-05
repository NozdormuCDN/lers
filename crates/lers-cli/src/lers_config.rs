use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::mem;
use std::net::SocketAddr;
use std::num::{NonZeroU16, NonZeroU64};
use std::path::{Path, PathBuf};
use std::time::Duration;

use lers_core::{AriUsage, CertificateSpec, Proxy, RenewalPolicy, TermsOfService};
use lers_crypto::KeyAlgorithm;
use lers_dns::{DnsError, DynDnsProvider, ProviderConfig, ProviderOptions, ProviderRegistry};
use lers_storage::{AccountId, CertName};
use serde::Deserialize;
use url::Url;
use zeroize::Zeroizing;

use crate::ca_directory::CaDirectory;
use crate::challenge_kind::ChallengeKind;
use crate::challenge_setup::{DEFAULT_ALPN_LISTEN, DEFAULT_HTTP_LISTEN};
use crate::cli_error::CliError;
use crate::config_subject::ConfigSubject;
use crate::contact::Contact;
use crate::deploy_hook::DeployHook;
use crate::proxy_args;
use crate::report;
use crate::resolver_address::ResolverAddress;
use crate::trust_args;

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
    /// Programs to run after certificates were renewed.
    #[serde(default, rename = "deploy_hook")]
    pub(crate) deploy_hooks: Vec<DeployHook>,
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
    /// Timeout for cleaning up challenge records in the background, in seconds. Read at startup;
    /// a reload keeps the old value.
    #[serde(default = "default_cleanup_timeout_secs")]
    pub(crate) cleanup_timeout_secs: NonZeroU64,
    /// Address of the standalone HTTP-01 server, which runs while a certificate uses http-01
    /// without a webroot.
    #[serde(default = "default_http_listen")]
    pub(crate) http_listen: SocketAddr,
    /// Address of the standalone TLS-ALPN-01 listener, which runs while a certificate uses
    /// tls-alpn-01.
    #[serde(default = "default_alpn_listen")]
    pub(crate) alpn_listen: SocketAddr,
    /// Recursive resolvers that find where dns-01 records go and which name servers must serve
    /// them; the system's resolvers if empty.
    #[serde(default)]
    pub(crate) dns_resolvers: Vec<ResolverAddress>,
    /// Whether dns-01 waits until every authoritative name server serves a record before the CA
    /// is asked to validate it.
    #[serde(default = "default_dns_propagation_check")]
    pub(crate) dns_propagation_check: bool,
    /// Proxy of the HTTP requests to the CAs and to the DNS provider APIs.
    #[serde(default)]
    pub(crate) proxy: Option<ProxySettings>,
}

/// `[daemon.proxy]`: the proxy of the HTTP requests to the CAs and to the DNS provider APIs.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProxySettings {
    /// Proxy URL: `http://` or `https://`.
    pub(crate) url: Url,
    /// User name for basic authentication; goes with `password_file`.
    #[serde(default)]
    pub(crate) username: Option<String>,
    /// File holding the password for basic authentication, read when the configuration is
    /// loaded.
    #[serde(default)]
    pub(crate) password_file: Option<PathBuf>,
}

/// `[renewal]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RenewalSettings {
    /// Renew once the remaining validity drops below this percentage of the total lifetime.
    #[serde(default)]
    remaining_percent: RemainingPercent,
    /// Fixed number of days before expiry to renew; takes precedence over the percentage, except
    /// for certificates whose lifetime is not longer.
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
    /// Configuration passed to the provider. Settings kept in files (`<key>_file`) are read when
    /// the provider is built.
    #[serde(default)]
    pub(crate) config: ProviderConfig,
}

/// `[[tenant]]`: one ACME account and its certificates.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TenantSettings {
    /// Tenant name, which is also the account name in the storage directory.
    pub(crate) name: AccountId,
    /// ACME directory.
    pub(crate) directory: CaDirectory,
    /// Trust only the root certificates in this PEM file when connecting to the CA, instead of
    /// the system trust store.
    #[serde(default)]
    pub(crate) ca_bundle: Option<PathBuf>,
    /// Contact emails.
    #[serde(default)]
    pub(crate) contact: Vec<Contact>,
    /// Whether the terms of service are agreed to.
    #[serde(default)]
    pub(crate) terms_of_service: TosSetting,
    /// Account key algorithm; defaults to [`KeyAlgorithm::ACCOUNT_DEFAULT`]. ML-DSA algorithms
    /// are for certificate keys only.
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
    /// For http-01, write the challenge files under this document root of a running web server
    /// instead of answering from the standalone server.
    #[serde(default)]
    pub(crate) webroot: Option<PathBuf>,
    /// Certificate private key algorithm; defaults to [`KeyAlgorithm::CERTIFICATE_DEFAULT`].
    #[serde(default = "default_certificate_key")]
    pub(crate) key_type: KeyAlgorithm,
    /// ACME profile.
    #[serde(default)]
    pub(crate) profile: Option<String>,
    /// Prefer the alternate chain whose topmost certificate is issued by this common name.
    #[serde(default)]
    pub(crate) preferred_chain: Option<String>,
    /// Name of the deploy hook to run after each renewal.
    #[serde(default)]
    pub(crate) deploy_hook: Option<String>,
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

    /// Every managed certificate with its tenant.
    pub(crate) fn certificates(
        &self,
    ) -> impl Iterator<Item = (&TenantSettings, &CertificateSettings)> + use<'_> {
        self.tenants.iter().flat_map(|tenant| {
            tenant
                .certificates
                .iter()
                .map(move |certificate| (tenant, certificate))
        })
    }

    /// The deploy hook with this name.
    pub(crate) fn deploy_hook(&self, name: &str) -> Option<&DeployHook> {
        self.deploy_hooks.iter().find(|hook| hook.name == name)
    }

    /// Address of the standalone HTTP-01 server, if a certificate needs it.
    pub(crate) fn http01_listen(&self) -> Option<SocketAddr> {
        self.certificates()
            .any(|(_, certificate)| {
                certificate.challenge == ChallengeKind::Http01 && certificate.webroot.is_none()
            })
            .then_some(self.daemon.http_listen)
    }

    /// Address of the standalone TLS-ALPN-01 listener, if a certificate needs it.
    pub(crate) fn tls_alpn01_listen(&self) -> Option<SocketAddr> {
        self.certificates()
            .any(|(_, certificate)| certificate.challenge == ChallengeKind::TlsAlpn01)
            .then_some(self.daemon.alpn_listen)
    }

    /// Whether a certificate uses dns-01.
    pub(crate) fn uses_dns01(&self) -> bool {
        self.certificates()
            .any(|(_, certificate)| certificate.challenge == ChallengeKind::Dns01)
    }

    /// Checks the files the configuration names: CA bundles must contain certificates, webroots
    /// must be directories and deploy hooks given by absolute path must exist. EAB key files are
    /// read only when an account is registered.
    pub(crate) fn check_files(&self, path: &Path) -> Result<(), CliError> {
        for tenant in &self.tenants {
            if let Some(bundle) = &tenant.ca_bundle {
                trust_args::load_roots(bundle)?;
            }
        }
        for (_, certificate) in self.certificates() {
            if let Some(webroot) = &certificate.webroot
                && !webroot.is_dir()
            {
                return Err(ConfigIssue::Invalid(format!(
                    "certificate `{}`: webroot `{}` is not a directory",
                    certificate.name,
                    webroot.display()
                ))
                .at(path));
            }
        }
        for hook in &self.deploy_hooks {
            if hook.command.is_absolute() && !hook.command.is_file() {
                return Err(ConfigIssue::Invalid(format!(
                    "deploy hook `{}`: program `{}` does not exist",
                    hook.name,
                    hook.command.display()
                ))
                .at(path));
            }
        }
        Ok(())
    }

    /// Builds every configured DNS provider instance, so that configuration errors surface early.
    ///
    /// Settings kept in files (`<key>_file`) are read here. The provider configurations move into
    /// the providers: afterwards `self` keeps only the names and kinds of the providers, and each
    /// credential is held once, by its provider.
    pub(crate) fn build_dns_providers(
        &mut self,
        registry: &ProviderRegistry,
        options: &ProviderOptions,
    ) -> Result<BTreeMap<String, DynDnsProvider>, CliError> {
        self.dns_providers
            .iter_mut()
            .map(|settings| {
                let config = mem::take(&mut settings.config);
                build_dns_provider(registry, &settings.kind, config, options)
                    .map(|provider| (settings.name.clone(), provider))
                    .map_err(|source| CliError::dns_provider(settings.name.clone(), source))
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
        if let Some(proxy) = &self.daemon.proxy {
            match &proxy.username {
                Some(username) => {
                    writeln!(out, "Proxy               {} (user {username})", proxy.url)?;
                }
                None => writeln!(out, "Proxy               {}", proxy.url)?,
            }
        }
        if let Some(address) = self.http01_listen() {
            writeln!(out, "HTTP-01 server      {address}")?;
        }
        if let Some(address) = self.tls_alpn01_listen() {
            writeln!(out, "TLS-ALPN-01 server  {address}")?;
        }
        for provider in &self.dns_providers {
            writeln!(
                out,
                "DNS provider        {} ({})",
                provider.name, provider.kind
            )?;
        }
        if self.uses_dns01() {
            let resolvers = if self.daemon.dns_resolvers.is_empty() {
                "the system's".to_owned()
            } else {
                report::join(&self.daemon.dns_resolvers)
            };
            writeln!(out, "DNS resolvers       {resolvers}")?;
            let check = if self.daemon.dns_propagation_check {
                "wait for every authoritative name server"
            } else {
                "off"
            };
            writeln!(out, "Propagation check   {check}")?;
        }
        for hook in &self.deploy_hooks {
            writeln!(
                out,
                "Deploy hook         {} ({}, timeout {} s)",
                hook.name,
                hook.command.display(),
                hook.timeout_secs
            )?;
        }
        for tenant in &self.tenants {
            tenant.describe(out)?;
        }
        Ok(())
    }

    fn check(&self) -> Result<(), ConfigIssue> {
        if let Some(proxy) = &self.daemon.proxy {
            proxy.check()?;
        }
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
        let mut hooks = BTreeSet::new();
        for hook in &self.deploy_hooks {
            if hook.name.is_empty() {
                return Err(ConfigIssue::Invalid(
                    "deploy hook name must not be empty".to_owned(),
                ));
            }
            if !hooks.insert(hook.name.as_str()) {
                return Err(ConfigIssue::Invalid(format!(
                    "duplicate deploy hook name `{}`",
                    hook.name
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
            if tenant.account_key.jws_algorithm().is_none() {
                return Err(ConfigIssue::Invalid(format!(
                    "tenant `{}`: `{}` is for certificate keys only and cannot be the \
                     `account_key`",
                    tenant.name, tenant.account_key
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
                certificate.check(&providers, &hooks).map_err(|reason| {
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

    /// Builds the proxy of `[daemon.proxy]`, reading its password file; `None` without one.
    pub(crate) fn proxy(&self) -> Result<Option<Proxy>, CliError> {
        let Some(settings) = &self.proxy else {
            return Ok(None);
        };
        let credentials = settings
            .username
            .as_deref()
            .zip(settings.password_file.as_deref());
        proxy_args::build_proxy(&settings.url, credentials).map(Some)
    }
}

impl TenantSettings {
    /// Writes the summary of the tenant and its certificates for `lers daemon --check`.
    fn describe(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "Tenant {}", self.name)?;
        writeln!(out, "  CA directory      {}", self.directory)?;
        if let Some(bundle) = &self.ca_bundle {
            writeln!(out, "  CA bundle         {}", bundle.display())?;
        }
        writeln!(out, "  Contact           {}", report::join(&self.contact))?;
        writeln!(
            out,
            "  Terms of service  {}",
            self.terms_of_service.describe()
        )?;
        writeln!(out, "  Account key       {}", self.account_key)?;
        if let Some(eab) = &self.eab {
            writeln!(
                out,
                "  EAB               key ID {}, HMAC key file {}",
                eab.key_id,
                eab.hmac_key_file.display()
            )?;
        }
        for certificate in &self.certificates {
            writeln!(out, "  Certificate {}", certificate.name)?;
            writeln!(
                out,
                "    Subjects        {}",
                report::join(certificate.subjects.iter().map(ConfigSubject::get))
            )?;
            let provider = match (&certificate.dns_provider, &certificate.webroot) {
                (Some(name), _) => format!(" (DNS provider {name})"),
                (None, Some(webroot)) => format!(" (webroot {})", webroot.display()),
                (None, None) => String::new(),
            };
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
            if let Some(issuer) = &certificate.preferred_chain {
                writeln!(out, "    Preferred chain {issuer}")?;
            }
            writeln!(
                out,
                "    Deploy hook     {}",
                certificate.deploy_hook.as_deref().unwrap_or("-")
            )?;
        }
        Ok(())
    }
}

impl ProxySettings {
    /// Checks the URL and that the user name and the password file come together; the password
    /// file is read when the proxy is built.
    fn check(&self) -> Result<(), ConfigIssue> {
        if self.username.is_some() != self.password_file.is_some() {
            return Err(ConfigIssue::Invalid(
                "`[daemon.proxy]`: `username` and `password_file` must be set together".to_owned(),
            ));
        }
        Proxy::new(self.url.clone())
            .map(drop)
            .map_err(|error| ConfigIssue::Invalid(format!("`[daemon.proxy]`: {error}")))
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
    /// What to request at each issuance; `None` if no subject is configured, which the
    /// configuration check rules out.
    pub(crate) fn spec(&self) -> Option<CertificateSpec> {
        let (first, others) = self.subjects.split_first()?;
        let mut spec = CertificateSpec::new(first.get().clone())
            .subjects(others.iter().map(|subject| subject.get().clone()))
            .key_algorithm(self.key_type);
        if let Some(profile) = &self.profile {
            spec = spec.profile(profile.clone());
        }
        if let Some(issuer) = &self.preferred_chain {
            spec = spec.preferred_chain(issuer.clone());
        }
        Some(spec)
    }

    fn check(&self, providers: &BTreeSet<&str>, hooks: &BTreeSet<&str>) -> Result<(), String> {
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
        self.challenge
            .check_option("webroot", ChallengeKind::Http01, self.webroot.is_some())
            .map_err(|error| error.to_string())?;
        if let Some(name) = &self.deploy_hook
            && !hooks.contains(name.as_str())
        {
            return Err(format!("refers to unknown deploy hook `{name}`"));
        }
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

/// Builds a DNS provider after reading the settings that its configuration keeps in files. An
/// unknown kind is reported before any file is read.
pub(crate) fn build_dns_provider(
    registry: &ProviderRegistry,
    kind: &str,
    mut config: ProviderConfig,
    options: &ProviderOptions,
) -> Result<DynDnsProvider, DnsError> {
    if registry.contains(kind) {
        config
            .resolve_file_references()
            .map_err(|source| DnsError::InvalidConfig {
                kind: kind.to_owned(),
                source: Box::new(source),
            })?;
    }
    registry.build(kind, &config, options)
}

fn default_check_interval_secs() -> NonZeroU64 {
    DEFAULT_CHECK_INTERVAL_SECS
}

fn default_cleanup_timeout_secs() -> NonZeroU64 {
    DEFAULT_CLEANUP_TIMEOUT_SECS
}

fn default_http_listen() -> SocketAddr {
    DEFAULT_HTTP_LISTEN
}

fn default_dns_propagation_check() -> bool {
    true
}

fn default_alpn_listen() -> SocketAddr {
    DEFAULT_ALPN_LISTEN
}

fn default_account_key() -> KeyAlgorithm {
    KeyAlgorithm::ACCOUNT_DEFAULT
}

fn default_certificate_key() -> KeyAlgorithm {
    KeyAlgorithm::CERTIFICATE_DEFAULT
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use tempfile::TempDir;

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
        let mut config =
            LersConfig::from_toml(EXAMPLE).map_err(|issue| issue.at(Path::new("example")))?;
        assert_eq!(config.tenants.len(), 2);
        let names: Vec<&str> = config.certificate_names().map(CertName::as_str).collect();
        assert_eq!(
            names,
            [
                "www.example.com",
                "_.example.com",
                "example.org",
                "api.partner.example"
            ]
        );
        let providers = config.build_dns_providers(
            &ProviderRegistry::with_builtin_providers(),
            &ProviderOptions::default(),
        )?;
        assert_eq!(
            providers.keys().map(String::as_str).collect::<Vec<_>>(),
            ["corp-dns", "public-dns"]
        );
        assert_eq!(config.renewal.policy(), RenewalPolicy::default());
        assert_eq!(config.daemon.check_interval(), Duration::from_secs(3600));
        assert_eq!(config.http01_listen(), Some(DEFAULT_HTTP_LISTEN));
        assert_eq!(config.tls_alpn01_listen(), Some(DEFAULT_ALPN_LISTEN));
        assert!(config.uses_dns01());
        assert_eq!(config.daemon.dns_resolvers, Vec::new());
        assert!(config.daemon.dns_propagation_check);
        assert!(config.deploy_hook("reload-nginx").is_some());
        config.check_files(Path::new("example"))?;
        let mut summary = Vec::new();
        config.describe(&mut summary)?;
        let summary = String::from_utf8_lossy(&summary);
        assert!(
            summary.contains("dns-01 (DNS provider corp-dns)"),
            "{summary}"
        );
        assert!(
            summary.contains("dns-01 (DNS provider public-dns)"),
            "{summary}"
        );
        assert!(
            summary.contains("DNS resolvers       the system's\n"),
            "{summary}"
        );
        assert!(
            summary.contains("Propagation check   wait for every authoritative name server\n"),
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
        assert_eq!(config.daemon.dns_resolvers, Vec::new());
        assert!(config.daemon.dns_propagation_check);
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

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_keys_are_certificate_keys_only() -> Result<(), CliError> {
        let tenant = format!("{MINIMAL}\n[[tenant]]\nname = \"lab\"\ndirectory = \"pebble\"\n");
        let certificate = "\n[[tenant.certificate]]\nname = \"www.example.com\"\n\
                           subjects = [\"www.example.com\"]\nchallenge = \"http-01\"\n\
                           key_type = \"ml-dsa-65\"\n";
        let config = LersConfig::from_toml(&format!("{tenant}{certificate}"))
            .map_err(|issue| issue.at(Path::new("lab")))?;
        assert_eq!(
            config.tenants[0].certificates[0].key_type,
            KeyAlgorithm::MlDsa65
        );

        let reason = invalid(&tenant.replace(
            "directory = \"pebble\"",
            "directory = \"pebble\"\naccount_key = \"ml-dsa-65\"",
        ));
        assert_eq!(
            reason,
            "tenant `lab`: `ml-dsa-65` is for certificate keys only and cannot be the `account_key`"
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
    fn deploy_hooks_and_webroots_are_checked() {
        let tenant = "[[tenant]]\nname = \"corp\"\ndirectory = \"pebble\"\n";
        let hook = "[[deploy_hook]]\nname = \"reload\"\ncommand = \"/bin/true\"\n";
        assert!(
            invalid(&format!("{MINIMAL}{hook}{hook}"))
                .contains("duplicate deploy hook name `reload`")
        );
        let unnamed = "[[deploy_hook]]\nname = \"\"\ncommand = \"/bin/true\"\n";
        assert!(invalid(&format!("{MINIMAL}{unnamed}")).contains("must not be empty"));

        let certificate = "[[tenant.certificate]]\nname = \"a\"\nsubjects = [\"a.example\"]\n";
        let unknown_hook = format!(
            "{MINIMAL}{hook}{tenant}{certificate}challenge = \"http\"\ndeploy_hook = \"restart\"\n"
        );
        assert!(invalid(&unknown_hook).contains("unknown deploy hook `restart`"));
        let webroot_over_dns = format!(
            "{MINIMAL}{tenant}{certificate}challenge = \"dns\"\ndns_provider = \"lab\"\n\
             webroot = \"/var/www\"\n"
        );
        assert!(invalid(&webroot_over_dns).contains("`webroot` applies only to http-01"));
    }

    #[test]
    fn standalone_servers_run_only_for_the_certificates_that_need_them() -> Result<(), CliError> {
        let text = "[daemon]\nstorage = \"/x\"\nhttp_listen = \"127.0.0.1:8080\"\n\
                    [[tenant]]\nname = \"corp\"\ndirectory = \"pebble\"\n\
                    [[tenant.certificate]]\nname = \"a\"\nsubjects = [\"a.example\"]\n\
                    challenge = \"http\"\nwebroot = \"/var/www\"\n";
        let config = LersConfig::from_toml(text).map_err(|issue| issue.at(Path::new("t")))?;
        assert_eq!(config.http01_listen(), None, "a webroot needs no server");
        assert_eq!(config.tls_alpn01_listen(), None);

        let text = text.replace("webroot = \"/var/www\"\n", "");
        let config = LersConfig::from_toml(&text).map_err(|issue| issue.at(Path::new("t")))?;
        assert_eq!(
            config.http01_listen().map(|address| address.to_string()),
            Some("127.0.0.1:8080".to_owned())
        );
        Ok(())
    }

    #[test]
    fn dns_resolvers_and_the_propagation_check_are_configurable() -> Result<(), Box<dyn Error>> {
        let text = "[daemon]\nstorage = \"/x\"\n\
                    dns_resolvers = [\"192.0.2.53\", \"[2001:db8::53]:5353\"]\n\
                    dns_propagation_check = false\n\
                    [[dns_provider]]\nname = \"lab\"\nkind = \"memory\"\n\
                    [[tenant]]\nname = \"corp\"\ndirectory = \"pebble\"\n\
                    [[tenant.certificate]]\nname = \"a\"\nsubjects = [\"a.example\"]\n\
                    challenge = \"dns\"\ndns_provider = \"lab\"\n";
        let config = LersConfig::from_toml(text).map_err(|issue| issue.at(Path::new("t")))?;
        assert_eq!(
            report::join(&config.daemon.dns_resolvers),
            "192.0.2.53:53, [2001:db8::53]:5353"
        );
        assert!(!config.daemon.dns_propagation_check);
        let mut summary = Vec::new();
        config.describe(&mut summary)?;
        let summary = String::from_utf8_lossy(&summary);
        assert!(
            summary.contains("DNS resolvers       192.0.2.53:53, [2001:db8::53]:5353\n"),
            "{summary}"
        );
        assert!(summary.contains("Propagation check   off\n"), "{summary}");

        let text = "[daemon]\nstorage = \"/x\"\ndns_resolvers = [\"dns.example.com\"]\n";
        let Err(ConfigIssue::Syntax { line, message, .. }) = LersConfig::from_toml(text) else {
            panic!("a host name is not a resolver address");
        };
        assert_eq!(line, 3);
        assert!(message.contains("is not an IP address"), "{message}");
        Ok(())
    }

    #[test]
    fn check_files_reports_missing_files() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let bundle = dir.path().join("ca.pem");
        let missing = dir.path().join("missing");
        let check = |extra: &str| -> Result<(), CliError> {
            let text = format!(
                "{MINIMAL}{extra}[[tenant]]\nname = \"corp\"\ndirectory = \"pebble\"\n\
                 ca_bundle = \"{}\"\n",
                bundle.display()
            );
            LersConfig::from_toml(&text)
                .map_err(|issue| issue.at(Path::new("t")))?
                .check_files(Path::new("t"))
        };
        fs::write(&bundle, "not a certificate\n")?;
        let error = check("")
            .err()
            .ok_or("an empty CA bundle should be rejected")?;
        assert!(matches!(error, CliError::NoCertificate { .. }), "{error:?}");

        let root = rcgen::CertificateParams::new(vec!["ca.example".to_owned()])?
            .self_signed(&rcgen::KeyPair::generate()?)?;
        fs::write(&bundle, root.pem())?;
        check("")?;

        let hook = format!(
            "[[deploy_hook]]\nname = \"reload\"\ncommand = \"{}\"\n",
            missing.display()
        );
        let error = check(&hook)
            .err()
            .ok_or("a missing hook program should be rejected")?;
        assert!(
            error.to_string().contains("deploy hook `reload`: program"),
            "{error}"
        );
        // Programs found through PATH are looked up only when the hook runs.
        check("[[deploy_hook]]\nname = \"reload\"\ncommand = \"true\"\n")?;

        let text = format!(
            "{MINIMAL}[[tenant]]\nname = \"corp\"\ndirectory = \"pebble\"\n\
             [[tenant.certificate]]\nname = \"a\"\nsubjects = [\"a.example\"]\n\
             challenge = \"http\"\nwebroot = \"{}\"\n",
            missing.display()
        );
        let error = LersConfig::from_toml(&text)
            .map_err(|issue| issue.at(Path::new("t")))?
            .check_files(Path::new("t"))
            .err()
            .ok_or("a missing webroot should be rejected")?;
        assert!(error.to_string().contains("is not a directory"), "{error}");
        Ok(())
    }

    #[test]
    fn provider_configs_are_validated_by_the_registry() -> Result<(), CliError> {
        let text = "[daemon]\nstorage = \"/x\"\n[[dns_provider]]\nname = \"hook\"\nkind = \"exec\"\n[dns_provider.config]\ncommand = \"/bin/true\"\ntimeout_secs = 0\n";
        let mut config = LersConfig::from_toml(text).map_err(|issue| issue.at(Path::new("t")))?;
        let result = config.build_dns_providers(
            &ProviderRegistry::with_builtin_providers(),
            &ProviderOptions::default(),
        );
        assert!(
            matches!(&result, Err(CliError::DnsProvider { name, help: None, .. }) if name == "hook"),
            "{result:?}"
        );

        // Only an unknown kind gets the hint to list the kinds.
        let text =
            "[daemon]\nstorage = \"/x\"\n[[dns_provider]]\nname = \"cloud\"\nkind = \"nope\"\n";
        let mut config = LersConfig::from_toml(text).map_err(|issue| issue.at(Path::new("t")))?;
        let result = config.build_dns_providers(
            &ProviderRegistry::with_builtin_providers(),
            &ProviderOptions::default(),
        );
        assert!(
            matches!(&result, Err(CliError::DnsProvider { name, help: Some(_), .. })
                if name == "cloud"),
            "{result:?}"
        );
        Ok(())
    }

    #[test]
    fn provider_settings_can_be_kept_in_files() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let token = dir.path().join("token");
        let text = format!(
            "[daemon]\nstorage = \"/x\"\n[[dns_provider]]\nname = \"hook\"\nkind = \"exec\"\n\
             [dns_provider.config]\ncommand = \"/bin/true\"\n\
             [dns_provider.config.env]\nAPI_TOKEN_file = {}\n",
            toml::Value::String(token.display().to_string())
        );
        let registry = ProviderRegistry::with_builtin_providers();

        let mut config = LersConfig::from_toml(&text).map_err(|issue| issue.at(Path::new("t")))?;
        let error = config
            .build_dns_providers(&registry, &ProviderOptions::default())
            .err()
            .ok_or("a missing credential file should be rejected")?;
        let chain = report::error_chain(&error);
        assert!(
            chain.starts_with("failed to build DNS provider `hook`"),
            "{chain}"
        );
        assert!(
            chain.contains(&format!(
                "cannot read `{}`, named by `env.API_TOKEN_file`",
                token.display()
            )),
            "{chain}"
        );

        fs::write(&token, "s3cr3t-token\n")?;
        let mut config = LersConfig::from_toml(&text).map_err(|issue| issue.at(Path::new("t")))?;
        let providers = config.build_dns_providers(&registry, &ProviderOptions::default())?;
        assert_eq!(
            providers.keys().map(String::as_str).collect::<Vec<_>>(),
            ["hook"]
        );
        // The configuration moved into the provider, which holds the only copy of the token.
        assert_eq!(
            format!("{:?}", config.dns_providers[0].config),
            "ProviderConfig({})"
        );
        Ok(())
    }

    #[test]
    fn the_daemon_proxy_is_checked_and_its_password_read_from_a_file() -> Result<(), Box<dyn Error>>
    {
        let dir = TempDir::new()?;
        let password = dir.path().join("proxy-password");
        let text = format!(
            "[daemon]\nstorage = \"/x\"\n[daemon.proxy]\nurl = \"http://proxy.example:3128\"\n\
             username = \"lers\"\npassword_file = {}\n",
            toml::Value::String(password.display().to_string())
        );
        let config = LersConfig::from_toml(&text).map_err(|issue| issue.at(Path::new("t")))?;
        let mut summary = Vec::new();
        config.describe(&mut summary)?;
        let summary = String::from_utf8_lossy(&summary);
        assert!(
            summary.contains("Proxy               http://proxy.example:3128/ (user lers)\n"),
            "{summary}"
        );
        let error = config
            .daemon
            .proxy()
            .err()
            .ok_or("a missing password file should be rejected")?;
        assert!(
            matches!(error, CliError::ReadFile { ref path, .. } if *path == password),
            "{error:?}"
        );
        fs::write(&password, "s3cret\n")?;
        let proxy = config.daemon.proxy()?.ok_or("the proxy is configured")?;
        assert_eq!(proxy.url().as_str(), "http://proxy.example:3128/");
        assert_eq!(proxy.username(), Some("lers"));
        assert!(!format!("{proxy:?}").contains("s3cret"));

        let without_password = "[daemon]\nstorage = \"/x\"\n[daemon.proxy]\n\
                                url = \"http://proxy.example:3128\"\nusername = \"lers\"\n";
        assert_eq!(
            invalid(without_password),
            "`[daemon.proxy]`: `username` and `password_file` must be set together"
        );
        let socks =
            "[daemon]\nstorage = \"/x\"\n[daemon.proxy]\nurl = \"socks5://proxy.example\"\n";
        assert_eq!(
            invalid(socks),
            "`[daemon.proxy]`: invalid proxy: the scheme must be http or https"
        );
        Ok(())
    }
}
