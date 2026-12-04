use std::net::IpAddr;

use lers_proto::{AriCertId, SubjectId};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, ParsedExtension};

use crate::storage_error::StorageError;

/// Metadata parsed from a leaf certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CertMetadata {
    /// DNS names and IP addresses from the SAN, in certificate order.
    pub subjects: Vec<SubjectId>,
    /// Start of the validity period.
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    /// Expiry time.
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    /// Serial number as lowercase hex of the DER content bytes.
    pub serial_hex: String,
    /// RFC 9773 ARI CertID, or `None` if the certificate has no AKI keyIdentifier.
    pub ari_cert_id: Option<AriCertId>,
    /// Issuer DN.
    pub issuer: String,
}

impl CertMetadata {
    /// Parses a DER-encoded leaf certificate.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidCertificate`] if the certificate cannot be parsed or its
    /// SAN extension is malformed, and [`StorageError::Proto`] if a SAN DNS name or the ARI
    /// CertID is invalid.
    pub fn from_leaf_der(der: &[u8]) -> Result<Self, StorageError> {
        let (_, certificate) =
            x509_parser::parse_x509_certificate(der).map_err(|error| invalid(&error))?;
        let serial = certificate.raw_serial();
        let ari_cert_id = authority_key_identifier(&certificate)
            .map(|key_identifier| AriCertId::try_new(key_identifier, serial))
            .transpose()?;
        let validity = certificate.validity();
        Ok(Self {
            subjects: subject_alt_names(&certificate)?,
            not_before: validity.not_before.to_datetime(),
            not_after: validity.not_after.to_datetime(),
            serial_hex: to_hex(serial),
            ari_cert_id,
            issuer: certificate.issuer().to_string(),
        })
    }

    /// Returns the validity remaining at `now`; negative once the certificate has expired.
    #[must_use]
    pub fn remaining_validity(&self, now: OffsetDateTime) -> Duration {
        self.not_after - now
    }

    /// Returns the total length of the certificate's validity period.
    #[must_use]
    pub fn lifetime(&self) -> Duration {
        self.not_after - self.not_before
    }
}

fn authority_key_identifier<'der>(certificate: &X509Certificate<'der>) -> Option<&'der [u8]> {
    certificate
        .extensions()
        .iter()
        .find_map(|extension| match extension.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(identifier) => {
                identifier.key_identifier.as_ref().map(|key| key.0)
            }
            _ => None,
        })
}

fn subject_alt_names(certificate: &X509Certificate<'_>) -> Result<Vec<SubjectId>, StorageError> {
    let Some(extension) = certificate
        .subject_alternative_name()
        .map_err(|error| invalid(&error))?
    else {
        return Ok(Vec::new());
    };
    let mut subjects = Vec::new();
    for name in &extension.value.general_names {
        match name {
            GeneralName::DNSName(name) => subjects.push(SubjectId::try_new(name)?),
            GeneralName::IPAddress(bytes) => subjects.push(SubjectId::from(ip_address(bytes)?)),
            _ => {}
        }
    }
    Ok(subjects)
}

fn ip_address(bytes: &[u8]) -> Result<IpAddr, StorageError> {
    if let Ok(octets) = <[u8; 4]>::try_from(bytes) {
        return Ok(IpAddr::from(octets));
    }
    <[u8; 16]>::try_from(bytes)
        .map(IpAddr::from)
        .map_err(|_| StorageError::InvalidCertificate {
            reason: format!("invalid IP address length in SAN: {} bytes", bytes.len()),
        })
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0x0f])
        .map(|nibble| char::from(HEX_DIGITS[usize::from(nibble)]))
        .collect()
}

fn invalid(error: &impl ToString) -> StorageError {
    StorageError::InvalidCertificate {
        reason: error.to_string(),
    }
}
