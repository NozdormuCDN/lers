use std::path::{Path, PathBuf};

use clap::Args;
use lers_core::{Proxy, ReqwestTransport, TransportOptions, TrustAnchors};
use lers_dns::ProviderOptions;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::{self, PemObject};

use crate::cli_error::CliError;
use crate::proxy_args::ProxyArgs;

/// How lers connects to the CA: the root certificates it trusts and the proxy it goes through.
#[derive(Debug, Args)]
pub(crate) struct TrustArgs {
    /// Trust only the root certificates in this PEM file (such as Pebble's minica)
    ///
    /// The system trust store is not used when this option is given.
    #[arg(long, value_name = "FILE")]
    ca_bundle: Option<PathBuf>,
    #[command(flatten)]
    proxy: ProxyArgs,
}

impl TrustArgs {
    /// Trusts the roots in `ca_bundle` only, or the system trust store when it is `None`, and
    /// connects through the proxy of `proxy`.
    pub(crate) fn new(ca_bundle: Option<PathBuf>, proxy: ProxyArgs) -> Self {
        Self { ca_bundle, proxy }
    }

    /// Loads the trust anchors.
    pub(crate) fn anchors(&self) -> Result<TrustAnchors, CliError> {
        anchors(self.ca_bundle.as_deref())
    }

    /// Builds the proxy, reading its password file; `None` without `--proxy`.
    pub(crate) fn proxy(&self) -> Result<Option<Proxy>, CliError> {
        self.proxy.proxy()
    }

    /// The options of the DNS providers: they send their API requests through the proxy too.
    pub(crate) fn provider_options(&self) -> Result<ProviderOptions, CliError> {
        Ok(ProviderOptions {
            proxy: self.proxy()?,
        })
    }

    /// Builds the HTTP transport.
    pub(crate) fn transport(&self) -> Result<ReqwestTransport, CliError> {
        transport(self.anchors()?, self.proxy()?)
    }

    /// Human-readable description of the trust settings.
    pub(crate) fn describe(&self) -> String {
        match &self.ca_bundle {
            Some(path) => format!("{} only", path.display()),
            None => "system trust store".to_owned(),
        }
    }
}

/// Loads the trust anchors: the roots in `ca_bundle` only, or the system trust store when it is
/// `None`.
pub(crate) fn anchors(ca_bundle: Option<&Path>) -> Result<TrustAnchors, CliError> {
    Ok(match ca_bundle {
        Some(path) => TrustAnchors::Only(load_roots(path)?),
        None => TrustAnchors::Platform,
    })
}

/// Builds the HTTP transport, which goes through `proxy` if it is given.
pub(crate) fn transport(
    trust_anchors: TrustAnchors,
    proxy: Option<Proxy>,
) -> Result<ReqwestTransport, CliError> {
    Ok(ReqwestTransport::new(&TransportOptions {
        trust_anchors,
        proxy,
        ..TransportOptions::default()
    })?)
}

/// Reads every certificate in a PEM file.
pub(crate) fn load_roots(path: &Path) -> Result<Vec<CertificateDer<'static>>, CliError> {
    let invalid = |error: pem::Error| CliError::InvalidPem {
        path: path.to_owned(),
        message: error.to_string(),
    };
    let roots = CertificateDer::pem_file_iter(path)
        .map_err(invalid)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(invalid)?;
    if roots.is_empty() {
        return Err(CliError::NoCertificate {
            path: path.to_owned(),
        });
    }
    Ok(roots)
}
