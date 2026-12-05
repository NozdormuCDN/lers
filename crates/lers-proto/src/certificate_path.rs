use std::fmt::{self, Debug, Formatter};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::certificate_property_list::CertificatePropertyList;
use crate::proto_error::ProtoError;

/// PEM label of a certificate property list (draft-ietf-tls-trust-anchor-ids-08 §7.3).
const PROPERTIES_LABEL: &str = "CERTIFICATE PROPERTIES";
/// PEM label of a certificate (RFC 7468 §5.1).
const CERTIFICATE_LABEL: &str = "CERTIFICATE";
/// Base64 characters per line in the PEM that lers writes (RFC 7468 §3).
const LINE_LENGTH: usize = 64;

/// A certification path with its certificate properties: one path of the
/// `application/pem-certificate-chain-with-properties` format (draft-ietf-tls-trust-anchor-ids-08
/// §7.3), in which CAs that issue Merkle Tree Certificates deliver them over ACME
/// (draft-ietf-plants-merkle-tree-certs-09 §9.2).
///
/// The certificates are DER, end-entity certificate first. Each following certificate should
/// certify the one before it, and the trust anchor is left out; lers does not check the chain.
///
/// In PEM, the path is a `CERTIFICATE PROPERTIES` block followed by one `CERTIFICATE` block per
/// certificate. The draft requires the strict encoding of RFC 7468 and forbids explanatory text.
/// lers rejects any text outside the blocks, but accepts base64 lines of any length and blank
/// lines between blocks.
#[derive(Clone, PartialEq, Eq)]
pub struct CertificatePath {
    properties: CertificatePropertyList,
    certificates: Vec<Vec<u8>>,
}

impl CertificatePath {
    /// Creates a path from its properties and DER certificates, end-entity certificate first.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidCertificatePath`] if `certificates` is empty or holds an empty
    /// certificate.
    pub fn new(
        properties: CertificatePropertyList,
        certificates: Vec<Vec<u8>>,
    ) -> Result<Self, ProtoError> {
        let invalid = |reason| ProtoError::InvalidCertificatePath { reason };
        if certificates.is_empty() {
            return Err(invalid("a path has no certificate"));
        }
        if certificates.iter().any(Vec::is_empty) {
            return Err(invalid("a certificate is empty"));
        }
        Ok(Self {
            properties,
            certificates,
        })
    }

    /// Parses a file of the `application/pem-certificate-chain-with-properties` format, which
    /// holds one path.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidCertificatePath`] if the PEM is malformed, does not start
    /// with a `CERTIFICATE PROPERTIES` block, has a block with another label, or holds no path or
    /// more than one, and the errors of [`CertificatePropertyList::from_bytes`] if the property
    /// list is malformed.
    pub fn from_pem(text: &str) -> Result<Self, ProtoError> {
        let mut paths = paths(text)?.into_iter();
        match (paths.next(), paths.next()) {
            (Some(path), None) => Ok(path),
            _ => Err(ProtoError::InvalidCertificatePath {
                reason: "the file holds more than one path",
            }),
        }
    }

    /// Returns the certificate properties.
    #[must_use]
    pub fn properties(&self) -> &CertificatePropertyList {
        &self.properties
    }

    /// Returns the DER certificates, end-entity certificate first.
    #[must_use]
    pub fn certificates(&self) -> &[Vec<u8>] {
        &self.certificates
    }

    /// Returns the DER end-entity certificate.
    #[must_use]
    pub fn end_entity(&self) -> &[u8] {
        self.certificates.first().map_or(&[], Vec::as_slice)
    }

    /// Returns the path in the `application/pem-certificate-chain-with-properties` format.
    #[must_use]
    pub fn to_pem(&self) -> String {
        let mut pem = String::new();
        self.write_pem(&mut pem);
        pem
    }

    /// Returns the certificates in the `application/pem-certificate-chain` format of RFC 8555
    /// §9.1, without the properties.
    #[must_use]
    pub fn chain_pem(&self) -> String {
        let mut pem = String::new();
        for certificate in &self.certificates {
            write_block(&mut pem, CERTIFICATE_LABEL, certificate);
        }
        pem
    }

    fn write_pem(&self, pem: &mut String) {
        write_block(pem, PROPERTIES_LABEL, self.properties.as_bytes());
        for certificate in &self.certificates {
            write_block(pem, CERTIFICATE_LABEL, certificate);
        }
    }
}

impl Debug for CertificatePath {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificatePath")
            .field("properties", &self.properties)
            .field("certificates", &self.certificates.len())
            .finish()
    }
}

/// A PEM credential list (draft-ietf-tls-trust-anchor-ids-08 §7.5): several certification paths
/// in one file, each in the PEM format of [`CertificatePath`] and so each starting with its
/// `CERTIFICATE PROPERTIES` block.
#[derive(Clone, PartialEq, Eq)]
pub struct PemCredentialList(Vec<CertificatePath>);

impl PemCredentialList {
    /// Creates a list from its paths.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidCertificatePath`] if `paths` is empty.
    pub fn new(paths: Vec<CertificatePath>) -> Result<Self, ProtoError> {
        if paths.is_empty() {
            return Err(ProtoError::InvalidCertificatePath {
                reason: "the file holds no path",
            });
        }
        Ok(Self(paths))
    }

    /// Parses a PEM credential list.
    ///
    /// # Errors
    ///
    /// The same as [`CertificatePath::from_pem`], except that any number of paths but zero is
    /// accepted.
    pub fn from_pem(text: &str) -> Result<Self, ProtoError> {
        paths(text).map(Self)
    }

    /// Returns the paths, in file order.
    #[must_use]
    pub fn paths(&self) -> &[CertificatePath] {
        &self.0
    }

    /// Returns the list in PEM.
    #[must_use]
    pub fn to_pem(&self) -> String {
        let mut pem = String::new();
        for path in &self.0 {
            path.write_pem(&mut pem);
        }
        pem
    }
}

impl Debug for PemCredentialList {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PemCredentialList").field(&self.0).finish()
    }
}

/// Parses one or more paths.
fn paths(text: &str) -> Result<Vec<CertificatePath>, ProtoError> {
    let mut paths = Vec::new();
    let mut current: Option<(CertificatePropertyList, Vec<Vec<u8>>)> = None;
    for block in blocks(text)? {
        match block.label {
            Label::Properties => {
                if let Some((properties, certificates)) = current.take() {
                    paths.push(CertificatePath::new(properties, certificates)?);
                }
                current = Some((CertificatePropertyList::from_bytes(&block.der)?, Vec::new()));
            }
            Label::Certificate => {
                let Some((_, certificates)) = current.as_mut() else {
                    return Err(ProtoError::InvalidCertificatePath {
                        reason: "the file does not start with a CERTIFICATE PROPERTIES block",
                    });
                };
                certificates.push(block.der);
            }
        }
    }
    if let Some((properties, certificates)) = current {
        paths.push(CertificatePath::new(properties, certificates)?);
    }
    if paths.is_empty() {
        return Err(ProtoError::InvalidCertificatePath {
            reason: "the file holds no path",
        });
    }
    Ok(paths)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Label {
    Properties,
    Certificate,
}

impl Label {
    fn parse(text: &str) -> Option<Self> {
        match text {
            PROPERTIES_LABEL => Some(Self::Properties),
            CERTIFICATE_LABEL => Some(Self::Certificate),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Properties => PROPERTIES_LABEL,
            Self::Certificate => CERTIFICATE_LABEL,
        }
    }
}

/// A decoded PEM block.
struct Block {
    label: Label,
    der: Vec<u8>,
}

/// Splits PEM text into its blocks.
///
/// Lines may end in LF or CRLF, and trailing whitespace is ignored.
fn blocks(text: &str) -> Result<Vec<Block>, ProtoError> {
    let invalid = |reason| ProtoError::InvalidCertificatePath { reason };
    let mut blocks = Vec::new();
    let mut open: Option<(Label, String)> = None;
    for line in text.lines().map(str::trim_end) {
        let Some((label, mut base64)) = open.take() else {
            if line.is_empty() {
                continue;
            }
            let label = line
                .strip_prefix("-----BEGIN ")
                .and_then(|rest| rest.strip_suffix("-----"))
                .ok_or(invalid("the file has text outside PEM blocks"))?;
            let label = Label::parse(label).ok_or(invalid(
                "a PEM block is neither CERTIFICATE PROPERTIES nor CERTIFICATE",
            ))?;
            open = Some((label, String::new()));
            continue;
        };
        if let Some(end) = line
            .strip_prefix("-----END ")
            .and_then(|rest| rest.strip_suffix("-----"))
        {
            if end != label.as_str() {
                return Err(invalid("a PEM END line does not match its BEGIN line"));
            }
            let der = STANDARD
                .decode(&base64)
                .map_err(|_| invalid("a PEM block is not valid base64"))?;
            blocks.push(Block { label, der });
        } else if line.starts_with("-----") {
            return Err(invalid("a PEM block is not terminated"));
        } else {
            base64.push_str(line);
            open = Some((label, base64));
        }
    }
    if open.is_some() {
        return Err(invalid("a PEM block is not terminated"));
    }
    Ok(blocks)
}

/// Appends a PEM block with 64-character lines.
fn write_block(pem: &mut String, label: &str, der: &[u8]) {
    let encoded = STANDARD.encode(der);
    pem.push_str("-----BEGIN ");
    pem.push_str(label);
    pem.push_str("-----\n");
    let mut rest = encoded.as_str();
    while !rest.is_empty() {
        // Base64 is ASCII, so every index is a character boundary.
        let (line, after) = rest.split_at(rest.len().min(LINE_LENGTH));
        pem.push_str(line);
        pem.push('\n');
        rest = after;
    }
    pem.push_str("-----END ");
    pem.push_str(label);
    pem.push_str("-----\n");
}
