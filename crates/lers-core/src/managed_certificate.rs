use std::fmt::{self, Debug, Formatter};

use lers_storage::CertName;

use crate::cert_watch::{CertSubscriber, CertWatch};
use crate::certificate_spec::CertificateSpec;
use crate::http_transport::HttpTransport;
use crate::issuer::Issuer;
use crate::reqwest_transport::ReqwestTransport;

/// A certificate that a [`Renewer`](crate::Renewer) keeps valid.
///
/// It names the certificate in storage, says what to request and which [`Issuer`] (account and
/// challenge solvers) issues it, and owns the [`CertWatch`] to which the renewer publishes every
/// new version of the certificate.
pub struct ManagedCertificate<T: HttpTransport = ReqwestTransport> {
    name: CertName,
    spec: CertificateSpec,
    issuer: Issuer<T>,
    watch: CertWatch,
    published_serial: Option<String>,
}

impl<T: HttpTransport> ManagedCertificate<T> {
    /// Creates a managed certificate whose watch has nothing published yet; the renewer publishes
    /// the stored certificate at its first check.
    #[must_use]
    pub fn new(name: CertName, spec: CertificateSpec, issuer: Issuer<T>) -> Self {
        Self {
            name,
            spec,
            issuer,
            watch: CertWatch::new(),
            published_serial: None,
        }
    }

    /// Returns the name of the certificate in storage.
    #[must_use]
    pub fn name(&self) -> &CertName {
        &self.name
    }

    /// Returns what is requested at each issuance.
    #[must_use]
    pub fn spec(&self) -> &CertificateSpec {
        &self.spec
    }

    /// Returns the issuer.
    #[must_use]
    pub fn issuer(&self) -> &Issuer<T> {
        &self.issuer
    }

    /// Returns the watch that publishes the certificate.
    #[must_use]
    pub fn watch(&self) -> &CertWatch {
        &self.watch
    }

    /// Subscribes to the certificate, for example as the certificate resolver of a TLS listener.
    #[must_use]
    pub fn subscribe(&self) -> CertSubscriber {
        self.watch.subscribe()
    }

    /// Returns the serial number of the version published last.
    pub(crate) fn published_serial(&self) -> Option<&str> {
        self.published_serial.as_deref()
    }

    /// Records that the version with this serial number was published.
    pub(crate) fn set_published_serial(&mut self, serial_hex: String) {
        self.published_serial = Some(serial_hex);
    }
}

impl<T: HttpTransport> Debug for ManagedCertificate<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedCertificate")
            .field("name", &self.name)
            .field("spec", &self.spec)
            .field("issuer", &self.issuer)
            .field("published_serial", &self.published_serial)
            .finish_non_exhaustive()
    }
}
