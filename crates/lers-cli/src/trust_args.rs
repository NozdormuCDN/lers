use std::path::{Path, PathBuf};

use clap::Args;
use lers_core::{ReqwestTransport, TransportOptions, TrustAnchors};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::{self, PemObject};

use crate::cli_error::CliError;

/// TLS trust settings for connecting to the CA.
#[derive(Debug, Args)]
pub(crate) struct TrustArgs {
    /// Trust only the root certificates in this PEM file (such as Pebble's minica)
    ///
    /// The system trust store is not used when this option is given.
    #[arg(long, value_name = "FILE")]
    ca_bundle: Option<PathBuf>,
}

impl TrustArgs {
    /// Trusts the roots in `ca_bundle` only, or the system trust store when it is `None`.
    pub(crate) fn new(ca_bundle: Option<PathBuf>) -> Self {
        Self { ca_bundle }
    }

    /// Loads the trust anchors.
    pub(crate) fn anchors(&self) -> Result<TrustAnchors, CliError> {
        Ok(match &self.ca_bundle {
            Some(path) => TrustAnchors::Only(load_roots(path)?),
            None => TrustAnchors::Platform,
        })
    }

    /// Builds the HTTP transport.
    pub(crate) fn transport(&self) -> Result<ReqwestTransport, CliError> {
        Ok(ReqwestTransport::new(&TransportOptions {
            trust_anchors: self.anchors()?,
            ..TransportOptions::default()
        })?)
    }

    /// Human-readable description of the trust settings.
    pub(crate) fn describe(&self) -> String {
        match &self.ca_bundle {
            Some(path) => format!("{} only", path.display()),
            None => "system trust store".to_owned(),
        }
    }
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
