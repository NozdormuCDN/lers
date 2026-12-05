//! Describes Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs-09) and their optional
//! alternate chains for the terminal.

use std::io::{self, Write};
use std::path::Path;

use lers_core::RenewalEvent;
use lers_proto::{
    CertificatePath, CertificatePropertyList, Cosignature, MtcProof, ProtoError, TrustAnchorId,
};
use lers_storage::CertificateBundle;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use x509_parser::asn1_rs::Tag;
use x509_parser::certificate::X509Certificate;

use crate::report;

/// `id-alg-mtcProof` (1.3.6.1.5.5.7.6.67), the signature algorithm of Merkle Tree Certificates
/// (§6.2), as the contents of its DER encoding.
const ID_ALG_MTC_PROOF: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43];
/// `id-rdna-trustAnchorID` (1.3.6.1.5.5.7.25.3), the attribute type of the CA ID in the issuer of
/// a Merkle Tree Certificate (draft-ietf-tls-trust-anchor-ids-08 §4.1), as the contents of its DER
/// encoding.
const ID_RDNA_TRUST_ANCHOR_ID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03];
/// Number of low bits of the serial number that hold the index of the certificate's entry in its
/// issuance log; the bits above them hold the log number (§6.2).
const INDEX_BITS: u32 = 48;

/// What a Merkle Tree Certificate tells about itself (§6.2). Each part is parsed on its own, so
/// that a malformed one does not hide the others; the error of a malformed part says what is
/// invalid.
struct MtcLeaf {
    /// The CA ID, from the issuer.
    ca_id: Result<TrustAnchorId, String>,
    /// The log number and the index of the entry in the log, from the serial number.
    entry: Result<(u64, u64), &'static str>,
    /// The inclusion proof and the cosignatures, from the signature value.
    proof: Result<MtcProof, ProtoError>,
}

impl MtcLeaf {
    /// Parses a DER leaf certificate, or returns `None` if it is not a Merkle Tree Certificate.
    fn parse(der: &[u8]) -> Option<Self> {
        let (_, certificate) = x509_parser::parse_x509_certificate(der).ok()?;
        if certificate.signature_algorithm.algorithm.as_bytes() != ID_ALG_MTC_PROOF {
            return None;
        }
        Some(Self {
            ca_id: ca_id(&certificate),
            entry: log_entry(certificate.raw_serial()),
            proof: MtcProof::from_bytes(&certificate.signature_value.data),
        })
    }

    /// Writes the CA, the log entry, the subtree that the proof covers and its cosigners.
    fn write(&self, out: &mut impl Write) -> io::Result<()> {
        match &self.ca_id {
            Ok(ca_id) => writeln!(out, "  MTC CA         {ca_id}")?,
            Err(error) => writeln!(out, "  MTC CA         {error}")?,
        }
        match self.entry {
            Ok((log_number, index)) => {
                writeln!(out, "  MTC log entry  index {index} of log {log_number}")?;
            }
            Err(error) => writeln!(out, "  MTC log entry  {error}")?,
        }
        match &self.proof {
            Ok(proof) => {
                writeln!(out, "  MTC subtree    [{}, {})", proof.start(), proof.end())?;
                writeln!(
                    out,
                    "  MTC cosigners  {}",
                    report::join(proof.cosignatures().iter().map(Cosignature::cosigner_id))
                )
            }
            Err(error) => writeln!(out, "  MTC proof      {error}"),
        }
    }
}

/// Writes what a leaf certificate tells as a Merkle Tree Certificate: its CA, its entry in the
/// CA's issuance log, the subtree that its proof covers and the cosigners of the subtree. Writes
/// nothing for other certificates.
pub(crate) fn leaf(out: &mut impl Write, der: &[u8]) -> io::Result<()> {
    match MtcLeaf::parse(der) {
        Some(leaf) => leaf.write(out),
        None => Ok(()),
    }
}

/// Writes what a stored certificate holds beyond its chain: what [`leaf`] writes, the certificate
/// properties of the chain, the state of each optional alternate chain and, if the certificate
/// has a PEM credential list, its path `credentials`. Writes nothing for certificates that are
/// neither Merkle Tree Certificates nor came with certificate properties or optional alternate
/// chains.
pub(crate) fn bundle(
    out: &mut impl Write,
    bundle: &CertificateBundle,
    credentials: &Path,
) -> io::Result<()> {
    let leaf = first_certificate(bundle).and_then(|der| MtcLeaf::parse(&der));
    if let Some(leaf) = &leaf {
        leaf.write(out)?;
    }
    if let Some(properties) = bundle.properties() {
        let ca_id = leaf.as_ref().and_then(|leaf| leaf.ca_id.as_ref().ok());
        write_properties(out, properties, ca_id)?;
    }
    for alternate in bundle.optional_alternates() {
        let state = alternate
            .path()
            .map_or_else(|| "not downloaded yet".to_owned(), downloaded);
        writeln!(out, "  Alternate      {}: {state}", alternate.url())?;
    }
    if matches!(bundle.credential_list(), Ok(Some(_))) {
        writeln!(out, "  Credentials    {}", credentials.display())?;
    }
    Ok(())
}

/// Describes what happened to an optional alternate chain, or returns `None` for other events.
pub(crate) fn alternate_event(event: &RenewalEvent<'_>) -> Option<String> {
    let line = match event {
        RenewalEvent::AlternateDownloaded { url, path } => format!("{url}: {}", downloaded(path)),
        RenewalEvent::AlternatePending { url, next_attempt } => format!(
            "{url}: not ready yet; next attempt after {}",
            report::rfc3339(*next_attempt)
        ),
        RenewalEvent::AlternateFailed {
            url,
            error,
            next_attempt,
        } => format!(
            "{url}: download failed: {}; next attempt after {}",
            report::error_chain(*error),
            report::rfc3339(*next_attempt)
        ),
        RenewalEvent::AlternateNotSaved {
            url,
            error,
            next_attempt,
        } => format!(
            "{url}: not saved: {}; next attempt after {}",
            report::error_chain(*error),
            report::rfc3339(*next_attempt)
        ),
        _ => return None,
    };
    Some(line)
}

/// Writes the trust anchor ID and the trust anchor groups of a certification path.
fn write_properties(
    out: &mut impl Write,
    properties: &CertificatePropertyList,
    ca_id: Option<&TrustAnchorId>,
) -> io::Result<()> {
    if let Some(id) = properties.trust_anchor_id() {
        writeln!(out, "  Trust anchor   {}", trust_anchor(id, ca_id))?;
    }
    if !properties.trust_anchor_groups().is_empty() {
        writeln!(
            out,
            "  Anchor groups  {}",
            report::join(properties.trust_anchor_groups())
        )?;
    }
    Ok(())
}

/// Describes a downloaded optional alternate chain by its trust anchor ID.
fn downloaded(path: &CertificatePath) -> String {
    let Some(id) = path.properties().trust_anchor_id() else {
        return "downloaded, without a trust anchor ID".to_owned();
    };
    let ca_id = MtcLeaf::parse(path.end_entity()).and_then(|leaf| leaf.ca_id.ok());
    format!(
        "downloaded, trust anchor {}",
        trust_anchor(id, ca_id.as_ref())
    )
}

/// Describes the trust anchor ID of a certification path whose leaf is a Merkle Tree Certificate
/// of the CA `ca_id`: the CA ID names standalone certificates (§8.1), and `{caID 1 N L}` the
/// landmark-relative certificates of landmark L of log N (§8.2).
fn trust_anchor(id: &TrustAnchorId, ca_id: Option<&TrustAnchorId>) -> String {
    let form = ca_id.and_then(|ca_id| {
        if id == ca_id {
            return Some("standalone".to_owned());
        }
        let id = id.to_string();
        let (log_number, landmark) = id.strip_prefix(&format!("{ca_id}.1."))?.split_once('.')?;
        let is_number =
            |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
        (is_number(log_number) && is_number(landmark))
            .then(|| format!("landmark {landmark} of log {log_number}"))
    });
    match form {
        Some(form) => format!("{id} ({form})"),
        None => id.to_string(),
    }
}

/// Returns the first certificate of a bundle's chain, DER encoded.
fn first_certificate(bundle: &CertificateBundle) -> Option<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(bundle.chain_pem().as_bytes())
        .next()?
        .ok()
}

/// Reads the CA ID from the issuer of a Merkle Tree Certificate: the value of its
/// `id-rdna-trustAnchorID` attribute, a relative OID (§5.2.1).
fn ca_id(certificate: &X509Certificate<'_>) -> Result<TrustAnchorId, String> {
    let attribute = certificate
        .issuer()
        .iter_attributes()
        .find(|attribute| attribute.attr_type().as_bytes() == ID_RDNA_TRUST_ANCHOR_ID)
        .ok_or("invalid CA ID: the issuer names none")?;
    let value = attribute.attr_value();
    if value.tag() != Tag::RelativeOid {
        return Err("invalid CA ID: it is not a relative OID".to_owned());
    }
    TrustAnchorId::from_binary(value.data).map_err(|error| error.to_string())
}

/// Splits the serial number of a Merkle Tree Certificate, given as the contents of its DER
/// encoding, into the log number and the index of the entry in the log: the serial number is
/// `(log_number << 48) | index`, with a log number from 1 to 65535 (§5.2, §6.2).
fn log_entry(serial: &[u8]) -> Result<(u64, u64), &'static str> {
    if serial.first().is_some_and(|&byte| byte & 0x80 != 0) {
        return Err("invalid serial number: it is negative");
    }
    let serial = serial
        .iter()
        .try_fold(0_u64, |value, &byte| {
            Some(value.checked_mul(0x100)? | u64::from(byte))
        })
        .ok_or("invalid serial number: it is larger than 2^64-1")?;
    let log_number = serial >> INDEX_BITS;
    if log_number == 0 {
        return Err("invalid serial number: it names no log");
    }
    Ok((log_number, serial & ((1 << INDEX_BITS) - 1)))
}

#[cfg(test)]
mod tests {
    use lers_storage::StorageError;
    use rcgen::{CertificateParams, KeyPair};
    use time::OffsetDateTime;
    use url::Url;

    use super::*;

    #[test]
    fn serial_numbers_split_into_log_number_and_index() {
        assert_eq!(
            log_entry(&[0x08, 0x00, 0x00, 0x00, 0x00, 0x04, 0xd2]),
            Ok((8, 1234))
        );
        assert_eq!(
            log_entry(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            Ok((0xffff, (1 << 48) - 1))
        );
        assert_eq!(
            log_entry(&[0x04, 0xd2]),
            Err("invalid serial number: it names no log")
        );
        assert_eq!(
            log_entry(&[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
            Err("invalid serial number: it is larger than 2^64-1")
        );
        assert_eq!(
            log_entry(&[0x80]),
            Err("invalid serial number: it is negative")
        );
    }

    #[test]
    fn trust_anchor_ids_name_the_form_of_the_certificate() {
        let id = |text: &str| text.parse::<TrustAnchorId>().unwrap();
        let ca_id = id("32473.100");
        assert_eq!(trust_anchor(&ca_id, Some(&ca_id)), "32473.100 (standalone)");
        assert_eq!(
            trust_anchor(&id("32473.100.1.8.42"), Some(&ca_id)),
            "32473.100.1.8.42 (landmark 42 of log 8)"
        );
        for other in [
            "32473.100.1.8",
            "32473.100.1.8.42.1",
            "32473.100.2.8.42",
            "32473.1000.1.8.42",
        ] {
            assert_eq!(trust_anchor(&id(other), Some(&ca_id)), other);
        }
        assert_eq!(trust_anchor(&ca_id, None), "32473.100");
    }

    #[test]
    fn alternate_events_are_described() {
        let url = Url::parse("https://ca.test/cert/1/landmark").unwrap();
        let next_attempt = OffsetDateTime::UNIX_EPOCH;
        let pending = RenewalEvent::AlternatePending {
            url: &url,
            next_attempt,
        };
        assert_eq!(
            alternate_event(&pending).unwrap(),
            "https://ca.test/cert/1/landmark: not ready yet; next attempt after \
             1970-01-01T00:00:00Z"
        );
        let error = StorageError::InvalidCertificate {
            reason: "disk full".to_owned(),
        };
        let not_saved = RenewalEvent::AlternateNotSaved {
            url: &url,
            error: &error,
            next_attempt,
        };
        assert!(
            alternate_event(&not_saved).unwrap().starts_with(
                "https://ca.test/cert/1/landmark: not saved: invalid certificate: disk full;"
            ),
            "{not_saved:?}"
        );
        let certificate = CertificateParams::new(vec!["example.com".to_owned()])
            .unwrap()
            .self_signed(&KeyPair::generate().unwrap())
            .unwrap();
        let path = CertificatePath::new(
            CertificatePropertyList::default(),
            vec![certificate.der().to_vec()],
        )
        .unwrap();
        let downloaded = RenewalEvent::AlternateDownloaded {
            url: &url,
            path: &path,
        };
        assert_eq!(
            alternate_event(&downloaded).unwrap(),
            "https://ca.test/cert/1/landmark: downloaded, without a trust anchor ID"
        );
        let renewed = RenewalEvent::StateNotSaved { error: &error };
        assert_eq!(alternate_event(&renewed), None);
    }
}
