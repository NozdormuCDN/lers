use std::sync::Arc;

use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use secrecy::SecretString;
use tokio::sync::watch;

use crate::core_error::CoreError;

/// Publishing side of certificate hot reload.
///
/// Call [`publish`](Self::publish) after a renewal completes: every [`CertSubscriber`] uses the
/// new certificate from the next handshake on, without restarting the listener.
#[derive(Debug)]
pub struct CertWatch {
    sender: watch::Sender<Option<Arc<CertifiedKey>>>,
}

impl CertWatch {
    /// Creates a publisher with no certificate yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sender: watch::Sender::new(None),
        }
    }

    /// Creates a publisher initialized with an existing certificate.
    #[must_use]
    pub fn with_certificate(certified_key: Arc<CertifiedKey>) -> Self {
        Self {
            sender: watch::Sender::new(Some(certified_key)),
        }
    }

    /// Publishes a new certificate.
    pub fn publish(&self, certified_key: Arc<CertifiedKey>) {
        self.sender.send_replace(Some(certified_key));
    }

    /// Builds and publishes a certificate from a PEM chain and private key.
    ///
    /// Refuses to publish if the private key does not match the certificate.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Crypto`] if the PEM cannot be parsed or the private key does not
    /// match the certificate.
    pub fn publish_pem(
        &self,
        chain_pem: &str,
        private_key_pem: &SecretString,
    ) -> Result<(), CoreError> {
        let certified_key = lers_crypto::certified_key_from_pem(chain_pem, private_key_pem)?;
        self.publish(Arc::new(certified_key));
        Ok(())
    }

    /// Creates a subscriber.
    #[must_use]
    pub fn subscribe(&self) -> CertSubscriber {
        CertSubscriber {
            receiver: self.sender.subscribe(),
        }
    }

    /// Returns the current number of subscribers.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.sender.receiver_count()
    }
}

impl Default for CertWatch {
    fn default() -> Self {
        Self::new()
    }
}

/// Subscribing side of certificate hot reload.
///
/// Implements [`ResolvesServerCert`] by reading the latest certificate on every handshake, so
/// it can serve directly as the fallback resolver of `AcmeResolvesServerCert` for zero-downtime
/// hot reload.
#[derive(Clone, Debug)]
pub struct CertSubscriber {
    receiver: watch::Receiver<Option<Arc<CertifiedKey>>>,
}

impl CertSubscriber {
    /// Returns the current certificate.
    #[must_use]
    pub fn current(&self) -> Option<Arc<CertifiedKey>> {
        self.receiver.borrow().clone()
    }

    /// Calls `hook` each time a new certificate is published, until the publisher is dropped.
    ///
    /// Only the latest value is guaranteed to be seen: certificates published in quick
    /// succession while `hook` runs are coalesced into the last one.
    pub async fn on_update<F>(mut self, mut hook: F)
    where
        F: AsyncFnMut(Arc<CertifiedKey>),
    {
        while self.receiver.changed().await.is_ok() {
            let latest = self.receiver.borrow_and_update().clone();
            if let Some(certified_key) = latest {
                hook(certified_key).await;
            }
        }
    }
}

impl ResolvesServerCert for CertSubscriber {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current()
    }
}
