//! The daemon runtime: keeps the configured certificates issued, renewed, published and
//! deployed.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::mem;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use lers_core::{
    AccountBound, AcmeClient, BoxError, CheckOutcome, Checked, ExternalAccountKey, Issuer,
    ManagedCertificate, NewAccountOptions, Proxy, RenewalEvent, RenewalReason, Renewer,
    RetryPolicy, SolverSet, TermsOfService, Unregistered,
};
use lers_dns::{DynDnsProvider, ProviderOptions, ProviderRegistry, ZoneLocator};
use lers_solver::{CleanupReaper, ReaperOptions, WebrootSolver};
use lers_storage::{
    AccountId, AccountStore, CertName, CertificateBundle, FsStore, StorageError, StorageLock,
    StoredAccount,
};
use time::OffsetDateTime;
use tracing::Instrument;
use url::Url;

use crate::account_args;
use crate::challenge_kind::ChallengeKind;
use crate::challenge_servers::ChallengeServers;
use crate::challenge_setup;
use crate::cli_error::CliError;
use crate::daemon_event::DaemonEvent;
use crate::daemon_signals::{DaemonSignal, DaemonSignals};
use crate::deploy_hook::Deployment;
use crate::lers_config::{CertificateSettings, LersConfig, TenantSettings};
use crate::trust_args;

/// Delay before connecting a tenant again after its first failure; it doubles with each further
/// failure, up to [`MAX_TENANT_RETRY`].
const FIRST_TENANT_RETRY: Duration = Duration::from_mins(1);
/// Longest delay before connecting a tenant again.
const MAX_TENANT_RETRY: Duration = Duration::from_hours(1);
/// Delay before checking a certificate again that is due right after its renewal, so that it is
/// not renewed in a loop.
const RECHECK_AFTER_RENEWAL: Duration = Duration::from_hours(1);
/// How often a round tries again to take the storage lock while another process holds it.
const STORAGE_LOCK_POLL: Duration = Duration::from_secs(1);
/// Delay before the next round when the storage lock cannot be taken at all.
const STORAGE_LOCK_RETRY: Duration = Duration::from_mins(1);

/// A configuration with what loading it sets up.
pub(crate) struct LoadedConfig {
    /// The configuration.
    pub(crate) config: LersConfig,
    /// The proxy of the HTTP requests to the CAs and to the DNS provider APIs, with its password
    /// read from its file.
    pub(crate) proxy: Option<Proxy>,
    /// What the dns-01 certificates share.
    pub(crate) dns: DnsSetup,
}

/// What the dns-01 certificates of a configuration share.
pub(crate) struct DnsSetup {
    /// DNS provider instances by name.
    pub(crate) providers: BTreeMap<String, DynDnsProvider>,
    /// Finds where the records go and which name servers must serve them; built only when a
    /// certificate uses dns-01.
    zone_locator: Option<Arc<ZoneLocator>>,
    /// Whether to wait until every authoritative name server serves a record.
    check_propagation: bool,
}

/// Reads and validates the configuration file, builds its proxy and its DNS providers, checks the
/// files it names and, if a certificate uses dns-01, sets up the zone locator.
pub(crate) fn load_config(path: &Path) -> Result<LoadedConfig, CliError> {
    let mut config = LersConfig::load(path)?;
    let proxy = config.daemon.proxy()?;
    let options = ProviderOptions {
        proxy: proxy.clone(),
    };
    let providers =
        config.build_dns_providers(&ProviderRegistry::with_builtin_providers(), &options)?;
    config.check_files(path)?;
    let zone_locator = if config.uses_dns01() {
        Some(challenge_setup::zone_locator(&config.daemon.dns_resolvers)?)
    } else {
        None
    };
    let dns = DnsSetup {
        providers,
        zone_locator,
        check_propagation: config.daemon.dns_propagation_check,
    };
    Ok(LoadedConfig { config, proxy, dns })
}

/// Daemon runtime.
///
/// Each round takes the lock of the storage directory, waiting while another process such as a
/// `lers` command holds it, and keeps it to the end. It connects the tenants' accounts,
/// registering those not saved yet and connecting again those whose saved account changed, as
/// after `lers account key-rollover`. A restored account whose contact differs from its tenant's
/// gets the tenant's contact. Then the round checks the certificates whose time has come with a
/// [`Renewer`]. A check publishes a new version of the certificate to its `CertWatch`, polls the
/// CA's ARI window, issues the certificate if it is missing or due, answering the challenges
/// through the shared challenge servers, and runs its deploy hook. Then the daemon sleeps until
/// the next check is due, at most for the check interval.
///
/// SIGHUP reloads the configuration once the round is over. SIGINT and SIGTERM cancel the round,
/// wait for the challenge cleanup and stop the daemon.
pub(crate) struct Daemon {
    config_path: PathBuf,
    config: LersConfig,
    /// The proxy of the HTTP requests to the CAs; the DNS providers keep their own.
    proxy: Option<Proxy>,
    dns: DnsSetup,
    renewer: Renewer<FsStore>,
    servers: ChallengeServers,
    reaper: CleanupReaper,
    /// Timeout of the challenge cleanup, read from the configuration at startup.
    cleanup_timeout: Duration,
    /// One client per CA, shared by the tenants that use it.
    cas: BTreeMap<CaEndpoint, AcmeClient<Unregistered>>,
    tenants: BTreeMap<AccountId, TenantState>,
    certificates: BTreeMap<CertName, CertificateState>,
    /// Whether the configuration was reloaded since the last round, which then lifts the delay
    /// that earlier failures put on the next attempts.
    reloaded: bool,
}

/// A CA as tenants name it: its directory and the roots trusted when connecting to it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CaEndpoint {
    directory: Url,
    ca_bundle: Option<PathBuf>,
}

/// Whether a tenant's account is connected.
enum TenantState {
    Connected(Box<AcmeClient<AccountBound>>),
    Failed {
        /// Consecutive failures.
        failures: u32,
        /// When to try again.
        retry_at: OffsetDateTime,
    },
}

/// A certificate of a connected tenant.
struct CertificateState {
    managed: ManagedCertificate,
    /// When to check the certificate next.
    next_check: OffsetDateTime,
    /// The schedule reported last, so that an unchanged one is not reported again.
    reported: Option<Schedule>,
}

/// When a certificate that is not issued now will be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Schedule {
    At {
        at: OffsetDateTime,
        reason: RenewalReason,
    },
    BackingOff {
        until: OffsetDateTime,
    },
}

impl Daemon {
    /// Starts the challenge servers that the configuration needs and the cleanup task. Must be
    /// called within a Tokio runtime.
    pub(crate) async fn start(
        config_path: PathBuf,
        LoadedConfig { config, proxy, dns }: LoadedConfig,
    ) -> Result<Self, CliError> {
        let mut servers = ChallengeServers::new();
        servers
            .listen(config.http01_listen(), config.tls_alpn01_listen())
            .await?;
        let cleanup_timeout = config.daemon.cleanup_timeout();
        Ok(Self {
            renewer: renewer(&config),
            reaper: CleanupReaper::spawn(ReaperOptions { cleanup_timeout }),
            cleanup_timeout,
            config_path,
            config,
            proxy,
            dns,
            servers,
            cas: BTreeMap::new(),
            tenants: BTreeMap::new(),
            certificates: BTreeMap::new(),
            reloaded: false,
        })
    }

    /// Runs until a shutdown signal arrives, passing every event to `hook`.
    pub(crate) async fn run<H>(mut self, signals: &mut DaemonSignals, hook: H)
    where
        H: AsyncFn(&DaemonEvent<'_>),
    {
        let (http01, tls_alpn01) = self.servers.addresses();
        hook(&DaemonEvent::Started {
            tenants: self.config.tenants.len(),
            certificates: self.config.certificate_names().count(),
            http01,
            tls_alpn01,
        })
        .await;
        'running: loop {
            let mut reload = false;
            {
                // A round with an issuance in progress takes much memory, so it lives on the heap.
                let mut round = Box::pin(self.round(&hook));
                loop {
                    tokio::select! {
                        () = &mut round => break,
                        signal = signals.recv() => match signal {
                            DaemonSignal::Shutdown => break 'running,
                            // Reloading now would cancel a renewal in progress.
                            DaemonSignal::Reload => reload = true,
                        },
                    }
                }
            }
            if !reload {
                let wake = self.next_wake(OffsetDateTime::now_utc());
                tokio::select! {
                    () = tokio::time::sleep(wake) => {}
                    signal = signals.recv() => match signal {
                        DaemonSignal::Shutdown => break,
                        DaemonSignal::Reload => reload = true,
                    },
                }
            }
            if reload {
                self.reload(&hook).await;
            }
        }
        self.stop(signals, &hook).await;
    }

    /// Takes the storage lock, lifts the failure backoff after a reload, connects the tenants
    /// that are due and checks the certificates that are due.
    async fn round<H>(&mut self, hook: &H)
    where
        H: AsyncFn(&DaemonEvent<'_>),
    {
        let Some(_lock) = self.lock_storage(hook).await else {
            return;
        };
        if mem::take(&mut self.reloaded) {
            self.lift_backoff(hook).await;
        }
        self.connect_tenants(hook).await;
        self.check_certificates(hook).await;
    }

    /// Takes the storage lock, waiting while another process holds it. Returns `None` if the
    /// lock cannot be taken at all, after reporting why and waiting before the next round.
    async fn lock_storage<H>(&self, hook: &H) -> Option<StorageLock>
    where
        H: AsyncFn(&DaemonEvent<'_>),
    {
        let mut waiting = false;
        loop {
            match self.renewer.store().try_lock().await {
                Ok(lock) => return Some(lock),
                Err(StorageError::Locked { .. }) => {
                    if !waiting {
                        hook(&DaemonEvent::StorageBusy).await;
                        waiting = true;
                    }
                    tokio::time::sleep(STORAGE_LOCK_POLL).await;
                }
                Err(error) => {
                    let retry_at = after(OffsetDateTime::now_utc(), STORAGE_LOCK_RETRY);
                    hook(&DaemonEvent::StorageLockFailed {
                        error: &error,
                        retry_at,
                    })
                    .await;
                    tokio::time::sleep(STORAGE_LOCK_RETRY).await;
                    return None;
                }
            }
        }
    }

    /// Lifts the delay that earlier failures put on the next attempt to renew each certificate.
    async fn lift_backoff<H>(&self, hook: &H)
    where
        H: AsyncFn(&DaemonEvent<'_>),
    {
        let renewer = &self.renewer;
        for name in self.config.certificate_names() {
            async {
                match renewer.clear_backoff(name).await {
                    Ok(true) => hook(&DaemonEvent::BackoffLifted).await,
                    Ok(false) => {}
                    Err(error) => hook(&DaemonEvent::BackoffNotLifted { error: &error }).await,
                }
            }
            .instrument(tracing::info_span!("renew", certificate = %name))
            .await;
        }
    }

    /// Connects the accounts of the tenants that are not connected, unless earlier failures delay
    /// the next attempt, and connects again those whose saved account changed. A restored account
    /// whose contact differs from its tenant's gets the tenant's contact.
    async fn connect_tenants<H>(&mut self, hook: &H)
    where
        H: AsyncFn(&DaemonEvent<'_>),
    {
        let store = self.renewer.store();
        let proxy = self.proxy.as_ref();
        for tenant in &self.config.tenants {
            let failures = match self.tenants.get(&tenant.name) {
                None => 0,
                Some(TenantState::Connected(client)) => {
                    match account_changed(store, &tenant.name, client).await {
                        Ok(false) => continue,
                        Ok(true) => {
                            hook(&DaemonEvent::AccountChanged {
                                tenant: &tenant.name,
                            })
                            .await;
                            // The certificates are set up again with the new client.
                            self.certificates.retain(|name, _| {
                                tenant
                                    .certificates
                                    .iter()
                                    .all(|certificate| certificate.name != *name)
                            });
                            0
                        }
                        Err(error) => {
                            hook(&DaemonEvent::AccountUnreadable {
                                tenant: &tenant.name,
                                error: &error,
                            })
                            .await;
                            continue;
                        }
                    }
                }
                Some(&TenantState::Failed { failures, retry_at }) => {
                    if retry_at > OffsetDateTime::now_utc() {
                        continue;
                    }
                    failures
                }
            };
            let state = match connect_account(&mut self.cas, store, tenant, proxy).await {
                Ok((mut client, restored)) => {
                    let event = if restored.is_some() {
                        DaemonEvent::AccountRestored {
                            tenant: &tenant.name,
                            url: client.account_url(),
                        }
                    } else {
                        DaemonEvent::AccountRegistered {
                            tenant: &tenant.name,
                            url: client.account_url(),
                        }
                    };
                    hook(&event).await;
                    if let Some(saved) = restored {
                        match sync_contact(store, tenant, &mut client, saved).await {
                            Ok(None) => {}
                            Ok(Some(contact)) => {
                                hook(&DaemonEvent::ContactUpdated {
                                    tenant: &tenant.name,
                                    contact: &contact,
                                })
                                .await;
                            }
                            Err(error) => {
                                hook(&DaemonEvent::ContactNotUpdated {
                                    tenant: &tenant.name,
                                    error: &error,
                                })
                                .await;
                            }
                        }
                    }
                    TenantState::Connected(Box::new(client))
                }
                Err(error) => {
                    let failures = failures.saturating_add(1);
                    let retry_at = after(OffsetDateTime::now_utc(), tenant_retry(failures));
                    hook(&DaemonEvent::TenantFailed {
                        tenant: &tenant.name,
                        error: &error,
                        retry_at,
                    })
                    .await;
                    TenantState::Failed { failures, retry_at }
                }
            };
            self.tenants.insert(tenant.name.clone(), state);
        }
    }

    /// Checks the certificates of the connected tenants that are due for a check.
    async fn check_certificates<H>(&mut self, hook: &H)
    where
        H: AsyncFn(&DaemonEvent<'_>),
    {
        let interval = self.config.daemon.check_interval();
        let renewer = &self.renewer;
        for (tenant, settings) in self.config.certificates() {
            let Some(TenantState::Connected(client)) = self.tenants.get(&tenant.name) else {
                continue;
            };
            let certificate = match self.certificates.entry(settings.name.clone()) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let Some(spec) = settings.spec() else {
                        continue;
                    };
                    let solvers = solvers(settings, &self.servers, &self.reaper, &self.dns);
                    entry.insert(CertificateState {
                        managed: ManagedCertificate::new(
                            settings.name.clone(),
                            spec,
                            Issuer::new(AcmeClient::clone(client), solvers),
                        ),
                        next_check: OffsetDateTime::UNIX_EPOCH,
                        reported: None,
                    })
                }
            };
            if certificate.next_check > OffsetDateTime::now_utc() {
                continue;
            }
            let deploy_hook = settings
                .deploy_hook
                .as_deref()
                .and_then(|name| self.config.deploy_hook(name));
            let deploy = async |bundle: &CertificateBundle| -> Result<(), BoxError> {
                if let Some(deploy_hook) = deploy_hook {
                    let deployment = Deployment {
                        tenant: &tenant.name,
                        store: renewer.store(),
                        bundle,
                    };
                    deploy_hook.run(&deployment).await?;
                }
                Ok(())
            };
            let on_event = async |event: &RenewalEvent<'_>| {
                hook(&DaemonEvent::Renewal(event)).await;
            };
            async {
                let checked = renewer
                    .check(&mut certificate.managed, deploy, on_event)
                    .await;
                certificate.record(checked, interval, hook).await;
            }
            .instrument(tracing::info_span!("renew", certificate = %settings.name))
            .await;
        }
    }

    /// How long to sleep before the next round: until the next certificate check or attempt to
    /// connect a tenant, at most for the check interval.
    fn next_wake(&self, now: OffsetDateTime) -> Duration {
        let checks = self
            .certificates
            .values()
            .map(|certificate| certificate.next_check);
        let retries = self.tenants.values().filter_map(|tenant| match tenant {
            TenantState::Connected(_) => None,
            TenantState::Failed { retry_at, .. } => Some(*retry_at),
        });
        let interval = self.config.daemon.check_interval();
        checks.chain(retries).min().map_or(interval, |at| {
            Duration::try_from(at - now)
                .unwrap_or(Duration::ZERO)
                .min(interval)
        })
    }

    /// Reloads the configuration file. A valid configuration replaces the old one: in the next
    /// round, the tenants connect again, and every certificate is checked at once, without the
    /// delay that earlier failures put on its next attempt. On error, the old configuration stays
    /// in use.
    async fn reload<H>(&mut self, hook: &H)
    where
        H: AsyncFn(&DaemonEvent<'_>),
    {
        let LoadedConfig { config, proxy, dns } = match load_config(&self.config_path) {
            Ok(loaded) => loaded,
            Err(error) => {
                hook(&DaemonEvent::ConfigReloadFailed { error: &error }).await;
                return;
            }
        };
        if let Err(error) = self
            .servers
            .listen(config.http01_listen(), config.tls_alpn01_listen())
            .await
        {
            hook(&DaemonEvent::ConfigReloadFailed { error: &error }).await;
            return;
        }
        self.renewer = renewer(&config);
        self.config = config;
        self.proxy = proxy;
        self.dns = dns;
        self.cas.clear();
        self.tenants.clear();
        self.certificates.clear();
        self.reloaded = true;
        let (http01, tls_alpn01) = self.servers.addresses();
        hook(&DaemonEvent::ConfigReloaded {
            tenants: self.config.tenants.len(),
            certificates: self.config.certificate_names().count(),
            http01,
            tls_alpn01,
        })
        .await;
    }

    /// Waits for the challenge cleanup, at most for the cleanup timeout or until a second
    /// shutdown signal, then stops the challenge servers.
    async fn stop<H>(self, signals: &mut DaemonSignals, hook: &H)
    where
        H: AsyncFn(&DaemonEvent<'_>),
    {
        hook(&DaemonEvent::Stopping).await;
        let timeout = self.cleanup_timeout;
        tokio::select! {
            flushed = tokio::time::timeout(timeout, self.reaper.flush()) => {
                if flushed.is_err() {
                    hook(&DaemonEvent::CleanupTimedOut { timeout }).await;
                }
            }
            () = shutdown_signal(signals) => hook(&DaemonEvent::CleanupSkipped).await,
        }
        self.servers.shutdown().await;
    }
}

impl CertificateState {
    /// Records the result of a check, reports what changed and schedules the next check, at most
    /// `interval` from now.
    async fn record<H>(&mut self, checked: Checked, interval: Duration, hook: &H)
    where
        H: AsyncFn(&DaemonEvent<'_>),
    {
        let Checked {
            outcome,
            next_check,
            ..
        } = checked;
        let now = OffsetDateTime::now_utc();
        self.next_check = next_check.min(after(now, interval));
        let mut schedule = None;
        match outcome {
            CheckOutcome::Scheduled { at, reason } => schedule = Some(Schedule::At { at, reason }),
            CheckOutcome::BackingOff { until } => schedule = Some(Schedule::BackingOff { until }),
            CheckOutcome::Renewed { .. } if next_check <= now => {
                self.next_check = after(now, RECHECK_AFTER_RENEWAL);
                hook(&DaemonEvent::DueAfterRenewal {
                    next_check: self.next_check,
                })
                .await;
            }
            CheckOutcome::Failed { error } => {
                hook(&DaemonEvent::CheckFailed {
                    error: &error,
                    retry_at: next_check,
                })
                .await;
            }
            _ => {}
        }
        if schedule != self.reported {
            match schedule {
                Some(Schedule::At { at, reason }) => {
                    hook(&DaemonEvent::RenewalScheduled { at, reason }).await;
                }
                Some(Schedule::BackingOff { until }) => {
                    hook(&DaemonEvent::BackingOff { until }).await;
                }
                None => {}
            }
        }
        self.reported = schedule;
    }
}

/// Connects a tenant's account: restores the saved one, or registers and saves a new one with
/// the tenant's contact, terms of service agreement and EAB credentials. Returns the client bound
/// to the account and, if the account was restored, the account as saved.
async fn connect_account(
    cas: &mut BTreeMap<CaEndpoint, AcmeClient<Unregistered>>,
    store: &FsStore,
    tenant: &TenantSettings,
    proxy: Option<&Proxy>,
) -> Result<(AcmeClient<AccountBound>, Option<StoredAccount>), CliError> {
    let directory = tenant.directory.url();
    let saved = store.load_account(&tenant.name).await?;
    if let Some(saved) = &saved
        && saved.directory != *directory
    {
        return Err(CliError::AccountDirectoryMismatch {
            account: tenant.name.clone(),
            saved: saved.directory.to_string(),
            configured: directory.to_string(),
        });
    }
    let client = ca_client(cas, tenant, proxy).await?;
    if let Some(saved) = saved {
        let (saved, client) =
            account_args::restore_account(&client, store, &tenant.name, saved).await?;
        return Ok((client, Some(saved)));
    }
    let terms_of_service = tenant.terms_of_service.terms_of_service();
    if let Some(terms) = &client.directory().meta.terms_of_service
        && terms_of_service == TermsOfService::NotAgreed
    {
        return Err(CliError::TenantTermsNotAgreed {
            tenant: tenant.name.clone(),
            terms: terms.clone(),
        });
    }
    let external_account = match &tenant.eab {
        Some(eab) => Some(ExternalAccountKey {
            key_id: eab.key_id.clone(),
            hmac_key: account_args::read_hmac_key(&eab.hmac_key_file)?,
        }),
        None => None,
    };
    let options = NewAccountOptions {
        contact: tenant
            .contact
            .iter()
            .map(|contact| contact.url().clone())
            .collect(),
        terms_of_service,
        external_account,
    };
    let client = account_args::register_account(
        &client,
        directory,
        store,
        &tenant.name,
        tenant.account_key,
        &options,
    )
    .await?;
    Ok((client, None))
}

/// Whether the saved account of a tenant differs from the account the daemon is connected to:
/// another URL or key, or a key rollover that did not finish, as after `lers account
/// key-rollover`. A missing saved account counts as unchanged, so the daemon keeps its account.
async fn account_changed(
    store: &FsStore,
    id: &AccountId,
    client: &AcmeClient<AccountBound>,
) -> Result<bool, CliError> {
    let Some(saved) = store.load_account(id).await? else {
        return Ok(false);
    };
    if saved.pending_private_key_pem.is_some() || saved.account_url != *client.account_url() {
        return Ok(true);
    }
    let signer = account_args::account_signer(&saved.private_key_pem)?;
    Ok(signer.thumbprint() != client.signer().thumbprint())
}

/// Updates the contact of a restored account, at the CA and in storage, if the tenant's contact
/// differs from the saved one. Returns the new contact, or `None` if it was up to date.
async fn sync_contact(
    store: &FsStore,
    tenant: &TenantSettings,
    client: &mut AcmeClient<AccountBound>,
    mut saved: StoredAccount,
) -> Result<Option<Vec<Url>>, CliError> {
    let contact: Vec<Url> = tenant
        .contact
        .iter()
        .map(|contact| contact.url().clone())
        .collect();
    if saved.contact == contact {
        return Ok(None);
    }
    client.update_contact(&contact).await?;
    saved.contact.clone_from(&contact);
    store.save_account(&tenant.name, &saved).await?;
    Ok(Some(contact))
}

/// Returns the client of the tenant's CA, connecting to the CA through `proxy` unless another
/// tenant did.
async fn ca_client(
    cas: &mut BTreeMap<CaEndpoint, AcmeClient<Unregistered>>,
    tenant: &TenantSettings,
    proxy: Option<&Proxy>,
) -> Result<AcmeClient<Unregistered>, CliError> {
    let endpoint = CaEndpoint {
        directory: tenant.directory.url().clone(),
        ca_bundle: tenant.ca_bundle.clone(),
    };
    if let Some(client) = cas.get(&endpoint) {
        return Ok(client.clone());
    }
    let anchors = trust_args::anchors(tenant.ca_bundle.as_deref())?;
    let transport = trust_args::transport(anchors, proxy.cloned())?;
    let client =
        AcmeClient::connect(transport, &endpoint.directory, RetryPolicy::default()).await?;
    cas.insert(endpoint, client.clone());
    Ok(client)
}

/// The solvers that answer the challenges of a certificate.
fn solvers(
    settings: &CertificateSettings,
    servers: &ChallengeServers,
    reaper: &CleanupReaper,
    dns: &DnsSetup,
) -> SolverSet {
    let solvers = SolverSet::new();
    match settings.challenge {
        ChallengeKind::Http01 => match &settings.webroot {
            Some(webroot) => {
                solvers.with_solver(WebrootSolver::new(webroot.clone(), reaper.clone()))
            }
            None => solvers.with_solver(servers.http01_solver(reaper)),
        },
        ChallengeKind::TlsAlpn01 => solvers.with_solver(servers.tls_alpn01_solver(reaper)),
        // The configuration check makes sure that the provider exists, and the zone locator
        // exists whenever a certificate uses dns-01.
        ChallengeKind::Dns01 => match (
            settings
                .dns_provider
                .as_ref()
                .and_then(|name| dns.providers.get(name)),
            &dns.zone_locator,
        ) {
            (Some(provider), Some(zone_locator)) => {
                solvers.with_solver(challenge_setup::dns01_solver(
                    provider.clone(),
                    reaper,
                    Arc::clone(zone_locator),
                    dns.check_propagation,
                ))
            }
            _ => solvers,
        },
    }
}

fn renewer(config: &LersConfig) -> Renewer<FsStore> {
    Renewer::new(
        FsStore::new(&config.daemon.storage),
        config.renewal.policy(),
    )
}

/// Delay before connecting a tenant again after `failures` consecutive failures.
fn tenant_retry(failures: u32) -> Duration {
    FIRST_TENANT_RETRY
        .saturating_mul(2_u32.saturating_pow(failures.saturating_sub(1)))
        .min(MAX_TENANT_RETRY)
}

/// Returns `now + delay`, or the latest representable time if that is out of range.
fn after(now: OffsetDateTime, delay: Duration) -> OffsetDateTime {
    now.saturating_add(time::Duration::try_from(delay).unwrap_or(time::Duration::MAX))
}

/// Resolves at the next shutdown signal; reload signals are ignored.
async fn shutdown_signal(signals: &mut DaemonSignals) {
    while signals.recv().await != DaemonSignal::Shutdown {}
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fs;
    use std::sync::Mutex;

    use lers_crypto::{KeyAlgorithm, PrivateKeyMaterial};
    use lers_storage::{RenewalState, RenewalStateStore, StoredAccount};
    use tempfile::TempDir;

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    const CERT: &str = "www.example.com";
    const MINUTE: Duration = Duration::from_mins(1);

    /// A configuration with the tenant `corp` on `directory` and, if `with_certificate`, one
    /// dns-01 certificate, which needs no challenge server.
    fn config_text(storage: &Path, directory: &str, with_certificate: bool) -> String {
        let certificate = if with_certificate {
            format!(
                "[[tenant.certificate]]\nname = \"{CERT}\"\nsubjects = [\"{CERT}\"]\n\
                 challenge = \"dns-01\"\ndns_provider = \"lab\"\n"
            )
        } else {
            String::new()
        };
        format!(
            "[daemon]\nstorage = \"{}\"\n\n[[dns_provider]]\nname = \"lab\"\nkind = \"memory\"\n\n\
             [[tenant]]\nname = \"corp\"\ndirectory = \"{directory}\"\n{certificate}",
            storage.display()
        )
    }

    /// Writes a configuration file into `dir` and starts a daemon with it.
    async fn start(dir: &Path, text: &str) -> Result<Daemon, Box<dyn Error>> {
        let path = dir.join("lers.toml");
        fs::write(&path, text)?;
        let loaded = load_config(&path)?;
        Ok(Daemon::start(path, loaded).await?)
    }

    fn summary(event: &DaemonEvent<'_>) -> String {
        match event {
            DaemonEvent::TenantFailed { tenant, error, .. } => {
                format!("tenant {tenant} failed: {error}")
            }
            DaemonEvent::ConfigReloaded {
                tenants,
                certificates,
                ..
            } => format!("reloaded {tenants} tenants, {certificates} certificates"),
            DaemonEvent::ConfigReloadFailed { error } => format!("reload failed: {error}"),
            DaemonEvent::BackoffLifted => "backoff lifted".to_owned(),
            other => format!("{other:?}"),
        }
    }

    /// Saves an account of another CA for the tenant `corp`, so that connecting it fails without
    /// the network.
    async fn save_foreign_account(storage: &Path) -> TestResult {
        let key = PrivateKeyMaterial::generate(KeyAlgorithm::ACCOUNT_DEFAULT)?;
        let account = StoredAccount {
            directory: "https://acme-staging-v02.api.letsencrypt.org/directory".parse()?,
            account_url: "https://acme-staging-v02.api.letsencrypt.org/acme/acct/1".parse()?,
            contact: Vec::new(),
            private_key_pem: key.to_pkcs8_pem(),
            pending_private_key_pem: None,
            created_at: OffsetDateTime::now_utc(),
        };
        FsStore::new(storage)
            .save_account(&AccountId::try_new("corp")?, &account)
            .await?;
        Ok(())
    }

    /// Whether `event` reports that the tenant `corp` failed because its saved account belongs
    /// to another CA.
    fn is_foreign_account_failure(event: &str) -> bool {
        event.starts_with(
            "tenant corp failed: account `corp` belongs to \
             https://acme-staging-v02.api.letsencrypt.org/directory, but its tenant names \
             https://localhost:14000/dir",
        )
    }

    /// The time at which the tenant `corp` is connected again.
    fn tenant_retry_at(daemon: &Daemon) -> Result<OffsetDateTime, Box<dyn Error>> {
        match daemon.tenants.get(&AccountId::try_new("corp")?) {
            Some(TenantState::Failed { retry_at, .. }) => Ok(*retry_at),
            _ => Err("the tenant should have failed".into()),
        }
    }

    #[tokio::test]
    async fn tenants_that_cannot_connect_are_tried_again_later() -> TestResult {
        let dir = TempDir::new()?;
        save_foreign_account(dir.path()).await?;
        let mut daemon = start(dir.path(), &config_text(dir.path(), "pebble", true)).await?;
        let events = Mutex::new(Vec::new());
        let hook = async |event: &DaemonEvent<'_>| {
            events.lock().expect("event lock").push(summary(event));
        };

        let before = OffsetDateTime::now_utc();
        daemon.round(&hook).await;
        let retry_at = tenant_retry_at(&daemon)?;
        assert!(retry_at >= after(before, MINUTE), "{retry_at}");
        assert!(
            retry_at <= after(OffsetDateTime::now_utc(), MINUTE),
            "{retry_at}"
        );
        assert!(
            daemon.certificates.is_empty(),
            "certificates of a tenant that is not connected wait"
        );
        let wake = daemon.next_wake(OffsetDateTime::now_utc());
        assert!(wake > Duration::from_secs(50) && wake <= MINUTE, "{wake:?}");

        // Nothing happens before the retry time.
        daemon.round(&hook).await;
        assert_eq!(tenant_retry_at(&daemon)?, retry_at);

        // The delay doubles with each failure.
        if let Some(TenantState::Failed { retry_at, .. }) =
            daemon.tenants.get_mut(&AccountId::try_new("corp")?)
        {
            *retry_at = before;
        }
        let before = OffsetDateTime::now_utc();
        daemon.round(&hook).await;
        assert!(tenant_retry_at(&daemon)? >= after(before, 2 * MINUTE));

        let events = events.into_inner().expect("event lock");
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(
            events.iter().all(|event| is_foreign_account_failure(event)),
            "{events:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn rounds_wait_while_another_process_holds_the_storage_lock() -> TestResult {
        let dir = TempDir::new()?;
        save_foreign_account(dir.path()).await?;
        let mut daemon = start(dir.path(), &config_text(dir.path(), "pebble", false)).await?;
        let events = Mutex::new(Vec::new());
        let hook = async |event: &DaemonEvent<'_>| {
            events.lock().expect("event lock").push(summary(event));
        };

        let lock = FsStore::new(dir.path()).try_lock().await?;
        let release = async {
            while events.lock().expect("event lock").is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            drop(lock);
        };
        tokio::join!(daemon.round(&hook), release);

        let events = events.into_inner().expect("event lock");
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(events[0], "StorageBusy");
        assert!(is_foreign_account_failure(&events[1]), "{events:?}");
        Ok(())
    }

    #[tokio::test]
    async fn reload_swaps_valid_configs_and_keeps_the_old_one_on_error() -> TestResult {
        let dir = TempDir::new()?;
        save_foreign_account(dir.path()).await?;
        let text = config_text(dir.path(), "pebble", true);
        let mut daemon = start(dir.path(), &text).await?;
        let events = Mutex::new(Vec::new());
        let hook = async |event: &DaemonEvent<'_>| {
            events.lock().expect("event lock").push(summary(event));
        };
        let name = CertName::try_new(CERT)?;
        let mut state = RenewalState::default();
        state.failures = 2;
        state.retry_at = Some(after(OffsetDateTime::now_utc(), MAX_TENANT_RETRY));
        daemon
            .renewer
            .store()
            .save_renewal_state(&name, &state)
            .await?;
        daemon.tenants.insert(
            AccountId::try_new("corp")?,
            TenantState::Failed {
                failures: 1,
                retry_at: OffsetDateTime::now_utc(),
            },
        );

        let path = dir.path().join("lers.toml");
        fs::write(&path, "[daemon]\nstorage = 42\n")?;
        daemon.reload(&hook).await;
        assert_eq!(
            daemon.config.certificate_names().count(),
            1,
            "the old configuration is kept on failure"
        );
        assert_eq!(daemon.tenants.len(), 1);

        fs::write(&path, &text)?;
        daemon.reload(&hook).await;
        assert!(daemon.tenants.is_empty(), "the tenants connect again");
        // The next round lifts the failure backoff, while it holds the storage lock.
        daemon.round(&hook).await;
        let state = daemon
            .renewer
            .store()
            .load_renewal_state(&name)
            .await?
            .ok_or("the renewal state should be kept")?;
        assert_eq!(state.retry_at, None, "the failure backoff is lifted");
        assert_eq!(state.failures, 2, "the failures still count");

        fs::write(&path, config_text(dir.path(), "pebble", false))?;
        daemon.reload(&hook).await;
        assert_eq!(daemon.config.certificate_names().count(), 0);

        let events = events.into_inner().expect("event lock");
        assert_eq!(events.len(), 5, "{events:?}");
        assert!(events[0].starts_with("reload failed: line 2"), "{events:?}");
        assert_eq!(
            events[1..3],
            ["reloaded 1 tenants, 1 certificates", "backoff lifted"]
        );
        assert!(is_foreign_account_failure(&events[3]), "{events:?}");
        assert_eq!(events[4], "reloaded 1 tenants, 0 certificates");
        Ok(())
    }

    #[test]
    fn tenant_retries_double_up_to_an_hour() {
        let delays: Vec<u64> = [1, 2, 3, 6, 7, 40, u32::MAX]
            .into_iter()
            .map(|failures| tenant_retry(failures).as_secs() / 60)
            .collect();
        assert_eq!(delays, [1, 2, 4, 32, 60, 60, 60]);
    }

    #[test]
    fn times_out_of_range_saturate() {
        let now = OffsetDateTime::now_utc();
        assert_eq!(after(now, MINUTE), now + MINUTE);
        assert!(after(now, Duration::MAX) > now + Duration::from_hours(24 * 365 * 1000));
    }
}
