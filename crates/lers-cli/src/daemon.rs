use std::collections::BTreeMap;
use std::path::PathBuf;

use lers_core::{CertWatch, RenewalDecision};
use lers_dns::ProviderRegistry;
use lers_solver::{CleanupReaper, ReaperOptions};
use lers_storage::{CertName, CertStore, CertificateBundle, FsStore};
use time::OffsetDateTime;

use crate::cli_error::CliError;
use crate::daemon_event::DaemonEvent;
use crate::daemon_signals::{DaemonSignal, DaemonSignals};
use crate::lers_config::LersConfig;
use crate::renewal_schedule::RenewalSchedule;

/// Daemon runtime.
///
/// Each check reads the managed certificates from storage, publishes those whose serial number
/// changed to their [`CertWatch`] (zero-downtime hot reload), then computes the next wake-up time
/// from the renewal policy. SIGHUP reloads the configuration; SIGINT / SIGTERM wait for cleanup
/// tasks, then exit.
pub(crate) struct Daemon {
    config_path: PathBuf,
    config: LersConfig,
    store: FsStore,
    reaper: CleanupReaper,
    certificates: BTreeMap<CertName, ManagedCertificate>,
}

/// Hot-reload channel and published version of one managed certificate.
#[derive(Debug, Default)]
struct ManagedCertificate {
    watch: CertWatch,
    published_serial: Option<String>,
}

impl Daemon {
    /// Creates the runtime and spawns the cleanup task. Must be called within a Tokio runtime.
    pub(crate) fn start(config_path: PathBuf, config: LersConfig) -> Self {
        let reaper = CleanupReaper::spawn(ReaperOptions {
            cleanup_timeout: config.daemon.cleanup_timeout(),
        });
        Self {
            store: FsStore::new(&config.daemon.storage),
            config_path,
            config,
            reaper,
            certificates: BTreeMap::new(),
        }
    }

    /// Runs until a shutdown signal arrives, passing every event to `hook`.
    pub(crate) async fn run<H>(
        mut self,
        signals: &mut DaemonSignals,
        hook: H,
    ) -> Result<(), CliError>
    where
        H: AsyncFn(&DaemonEvent<'_>),
    {
        hook(&DaemonEvent::Started {
            certificates: self.config.certificate_names().count(),
        })
        .await;
        loop {
            let now = OffsetDateTime::now_utc();
            let schedule = self.check(now, &hook).await;
            let wake = schedule.next_wake(now, self.config.daemon.check_interval());
            tokio::select! {
                () = tokio::time::sleep(wake) => {}
                signal = signals.recv() => match signal {
                    DaemonSignal::Reload => self.reload(&hook).await,
                    DaemonSignal::Shutdown => break,
                },
            }
        }
        hook(&DaemonEvent::Stopping).await;
        let timeout = self.config.daemon.cleanup_timeout();
        if tokio::time::timeout(timeout, self.reaper.flush())
            .await
            .is_err()
        {
            hook(&DaemonEvent::CleanupTimedOut { timeout }).await;
        }
        Ok(())
    }

    async fn check<H>(&mut self, now: OffsetDateTime, hook: &H) -> RenewalSchedule
    where
        H: AsyncFn(&DaemonEvent<'_>),
    {
        let policy = self.config.renewal.policy();
        let names: Vec<CertName> = self.config.certificate_names().cloned().collect();
        let mut schedule = RenewalSchedule::default();
        for name in names {
            let bundle = match self.store.load_certificate(&name).await {
                Ok(Some(bundle)) => bundle,
                Ok(None) => {
                    hook(&DaemonEvent::CertificateMissing { name: &name }).await;
                    continue;
                }
                Err(error) => {
                    hook(&DaemonEvent::StorageFailed {
                        name: &name,
                        error: &error,
                    })
                    .await;
                    continue;
                }
            };
            self.publish_if_changed(&bundle, hook).await;
            let entropy = lers_crypto::secure_random_u64().unwrap_or_default();
            let decision = policy.decide(bundle.metadata(), None, now, entropy);
            match decision {
                RenewalDecision::RenewNow { reason } => {
                    hook(&DaemonEvent::RenewalDue {
                        name: &name,
                        reason,
                    })
                    .await;
                }
                RenewalDecision::RenewAt { at, reason } => {
                    hook(&DaemonEvent::RenewalScheduled {
                        name: &name,
                        at,
                        reason,
                    })
                    .await;
                }
                _ => {}
            }
            schedule.push(name, decision);
        }
        schedule
    }

    async fn publish_if_changed<H>(&mut self, bundle: &CertificateBundle, hook: &H)
    where
        H: AsyncFn(&DaemonEvent<'_>),
    {
        let name = bundle.name();
        let metadata = bundle.metadata();
        let managed = self.certificates.entry(name.clone()).or_default();
        if managed.published_serial.as_deref() == Some(metadata.serial_hex.as_str()) {
            return;
        }
        match managed
            .watch
            .publish_pem(bundle.chain_pem(), bundle.private_key_pem())
        {
            Ok(()) => {
                managed.published_serial = Some(metadata.serial_hex.clone());
                hook(&DaemonEvent::CertificatePublished { name, metadata }).await;
            }
            Err(error) => {
                hook(&DaemonEvent::PublishFailed {
                    name,
                    error: &error,
                })
                .await;
            }
        }
    }

    async fn reload<H>(&mut self, hook: &H)
    where
        H: AsyncFn(&DaemonEvent<'_>),
    {
        let reloaded = LersConfig::load(&self.config_path).and_then(|config| {
            config.build_dns_providers(&ProviderRegistry::with_builtin_providers())?;
            Ok(config)
        });
        match reloaded {
            Ok(config) => {
                self.store = FsStore::new(&config.daemon.storage);
                self.config = config;
                let managed: Vec<CertName> = self.config.certificate_names().cloned().collect();
                self.certificates.retain(|name, _| managed.contains(name));
                hook(&DaemonEvent::ConfigReloaded {
                    certificates: managed.len(),
                })
                .await;
            }
            Err(error) => hook(&DaemonEvent::ConfigReloadFailed { error: &error }).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fs;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use lers_core::RenewalReason;
    use rcgen::{CertificateParams, KeyPair};
    use secrecy::SecretString;
    use tempfile::TempDir;

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    const CERT: &str = "www.example.com";

    fn config_text(storage: &Path, with_certificate: bool) -> String {
        let certificate = if with_certificate {
            "[[tenant.certificate]]\nname = \"www.example.com\"\nsubjects = [\"www.example.com\"]\nchallenge = \"http-01\"\n"
        } else {
            ""
        };
        format!(
            "[daemon]\nstorage = \"{}\"\n[[tenant]]\nname = \"corp\"\ndirectory = \"pebble\"\n{certificate}",
            storage.display()
        )
    }

    /// Saves a new certificate version (valid since `age_days` days ago, with a total lifetime of
    /// `lifetime_days` days) and returns its serial number.
    async fn save_version(
        store: &FsStore,
        age_days: i64,
        lifetime_days: i64,
    ) -> Result<String, Box<dyn Error>> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![CERT.to_owned()])?;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - ::time::Duration::days(age_days);
        params.not_after = params.not_before + ::time::Duration::days(lifetime_days);
        let chain = params.self_signed(&key)?.pem();
        let bundle = CertificateBundle::try_new(
            CertName::try_new(CERT)?,
            chain,
            SecretString::from(key.serialize_pem()),
        )?;
        let serial = bundle.metadata().serial_hex.clone();
        store.save_certificate(&bundle).await?;
        Ok(serial)
    }

    fn summary(event: &DaemonEvent<'_>) -> String {
        match event {
            DaemonEvent::CertificatePublished { metadata, .. } => {
                format!("published {}", metadata.serial_hex)
            }
            DaemonEvent::CertificateMissing { name } => format!("missing {name}"),
            DaemonEvent::RenewalScheduled { reason, .. } => format!("scheduled {reason:?}"),
            DaemonEvent::RenewalDue { reason, .. } => format!("due {reason:?}"),
            DaemonEvent::ConfigReloaded { certificates } => format!("reloaded {certificates}"),
            DaemonEvent::ConfigReloadFailed { .. } => "reload failed".to_owned(),
            other => format!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn check_hot_swaps_only_new_certificate_versions() -> TestResult {
        let dir = TempDir::new()?;
        let config = LersConfig::from_toml(&config_text(dir.path(), true))
            .map_err(|issue| format!("{issue:?}"))?;
        let store = FsStore::new(dir.path());
        let mut daemon = Daemon::start(dir.path().join("lers.toml"), config);
        let events = Mutex::new(Vec::new());
        let hook = async |event: &DaemonEvent<'_>| {
            events.lock().expect("event lock").push(summary(event));
        };
        let now = OffsetDateTime::now_utc();

        daemon.check(now, &hook).await;
        let first = save_version(&store, 1, 90).await?;
        daemon.check(now, &hook).await;
        let name = CertName::try_new(CERT)?;
        let subscriber = daemon
            .certificates
            .get(&name)
            .map(|managed| managed.watch.subscribe())
            .ok_or("certificate should be tracked")?;
        let published = subscriber
            .current()
            .ok_or("certificate should be published")?;

        daemon.check(now, &hook).await;
        assert!(
            subscriber
                .current()
                .is_some_and(|current| Arc::ptr_eq(&current, &published)),
            "an unchanged serial number must not be published again"
        );

        let second = save_version(&store, 85, 90).await?;
        daemon.check(now, &hook).await;
        assert!(
            subscriber
                .current()
                .is_some_and(|current| !Arc::ptr_eq(&current, &published)),
            "a new version should be hot-swapped to subscribers"
        );

        let threshold = format!("{:?}", RenewalReason::Threshold);
        assert_eq!(
            events.into_inner().expect("event lock"),
            [
                format!("missing {CERT}"),
                format!("published {first}"),
                format!("scheduled {threshold}"),
                format!("scheduled {threshold}"),
                format!("published {second}"),
                format!("due {threshold}"),
            ]
        );
        Ok(())
    }

    #[tokio::test]
    async fn reload_swaps_valid_configs_and_keeps_the_old_one_on_error() -> TestResult {
        let dir = TempDir::new()?;
        let path = dir.path().join("lers.toml");
        fs::write(&path, config_text(dir.path(), true))?;
        let mut daemon = Daemon::start(path.clone(), LersConfig::load(&path)?);
        let store = FsStore::new(dir.path());
        save_version(&store, 1, 90).await?;
        let events = Mutex::new(Vec::new());
        let hook = async |event: &DaemonEvent<'_>| {
            events.lock().expect("event lock").push(summary(event));
        };
        daemon.check(OffsetDateTime::now_utc(), &hook).await;
        assert_eq!(daemon.certificates.len(), 1);

        fs::write(&path, "[daemon]\nstorage = 42\n")?;
        daemon.reload(&hook).await;
        assert_eq!(
            daemon.config.certificate_names().count(),
            1,
            "the old configuration is kept on failure"
        );

        fs::write(&path, config_text(dir.path(), false))?;
        daemon.reload(&hook).await;
        assert_eq!(daemon.config.certificate_names().count(), 0);
        assert!(
            daemon.certificates.is_empty(),
            "channels of unmanaged certificates are removed"
        );

        let events = events.into_inner().expect("event lock");
        assert_eq!(&events[events.len() - 2..], ["reload failed", "reloaded 0"]);
        Ok(())
    }
}
