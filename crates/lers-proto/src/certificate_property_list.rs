use std::fmt::{self, Debug, Formatter};

use crate::proto_error::ProtoError;
use crate::trust_anchor_id::TrustAnchorId;
use crate::trust_anchor_id_pattern::TrustAnchorIdPattern;

/// Type of the `trust_anchor_id` property (draft-ietf-tls-trust-anchor-ids-08 §7.1).
const TRUST_ANCHOR_ID: u16 = 0;
/// Type of the `trust_anchor_groups` property (draft-ietf-tls-trust-anchor-ids-08 §7.2).
const TRUST_ANCHOR_GROUPS: u16 = 1;
/// Encoding of a list without properties.
const EMPTY: [u8; 2] = [0, 0];

/// A certificate property list (draft-ietf-tls-trust-anchor-ids-08 §7): additional properties
/// of a certification path, such as the trust anchor ID that a TLS server matches against the
/// trust anchors a client asks for.
///
/// lers interprets the `trust_anchor_id` and `trust_anchor_groups` properties. It keeps every
/// property, including those it does not recognize, so [`as_bytes`](Self::as_bytes) returns the
/// list exactly as it was parsed: a TLS server that knows newer properties can still use them, as
/// the extensible list intends.
#[derive(Clone, PartialEq, Eq)]
pub struct CertificatePropertyList {
    encoded: Vec<u8>,
    properties: Vec<CertificateProperty>,
    trust_anchor_id: Option<TrustAnchorId>,
    trust_anchor_groups: Vec<TrustAnchorIdPattern>,
}

impl CertificatePropertyList {
    /// Parses a serialized `CertificatePropertyList`, including its two-byte length prefix.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidCertificateProperties`] if the list is truncated or followed
    /// by more data, if its properties are not sorted by type or a type repeats, which the draft
    /// requires parsers to reject, or if a `trust_anchor_groups` property is malformed. Returns
    /// [`ProtoError::InvalidTrustAnchorId`] or [`ProtoError::InvalidTrustAnchorIdPattern`] if a
    /// trust anchor ID or pattern is malformed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        let invalid = |reason| ProtoError::InvalidCertificateProperties { reason };
        let mut reader = Reader(bytes);
        let mut list = Reader(
            reader
                .vector_u16()
                .ok_or(invalid("the list is truncated"))?,
        );
        if !reader.0.is_empty() {
            return Err(invalid("data follows the list"));
        }
        let mut properties: Vec<CertificateProperty> = Vec::new();
        let mut trust_anchor_id = None;
        let mut trust_anchor_groups = Vec::new();
        while !list.0.is_empty() {
            let (Some(property_type), Some(data)) = (list.u16(), list.vector_u16()) else {
                return Err(invalid("a property is truncated"));
            };
            if properties
                .last()
                .is_some_and(|previous| previous.property_type >= property_type)
            {
                return Err(invalid(
                    "the properties are not sorted by type, or a type repeats",
                ));
            }
            match property_type {
                TRUST_ANCHOR_ID => trust_anchor_id = Some(TrustAnchorId::from_binary(data)?),
                TRUST_ANCHOR_GROUPS => trust_anchor_groups = patterns(data)?,
                // The draft requires ignoring unrecognized properties.
                _ => {}
            }
            properties.push(CertificateProperty {
                property_type,
                data: data.to_vec(),
            });
        }
        Ok(Self {
            encoded: bytes.to_vec(),
            properties,
            trust_anchor_id,
            trust_anchor_groups,
        })
    }

    /// Returns the serialized list, including its two-byte length prefix.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }

    /// Returns the trust anchor ID of the path's trust anchor (the `trust_anchor_id` property).
    #[must_use]
    pub fn trust_anchor_id(&self) -> Option<&TrustAnchorId> {
        self.trust_anchor_id.as_ref()
    }

    /// Returns the patterns of the trust anchor groups that the path belongs to (the
    /// `trust_anchor_groups` property); empty if the property is absent.
    #[must_use]
    pub fn trust_anchor_groups(&self) -> &[TrustAnchorIdPattern] {
        &self.trust_anchor_groups
    }

    /// Returns every property in the list, sorted by type, including those that lers does not
    /// interpret.
    #[must_use]
    pub fn properties(&self) -> &[CertificateProperty] {
        &self.properties
    }

    /// Returns whether the list has no properties.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.properties.is_empty()
    }
}

impl Default for CertificatePropertyList {
    /// Returns a list without properties.
    fn default() -> Self {
        Self {
            encoded: EMPTY.to_vec(),
            properties: Vec::new(),
            trust_anchor_id: None,
            trust_anchor_groups: Vec::new(),
        }
    }
}

impl Debug for CertificatePropertyList {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let other: Vec<u16> = self
            .properties
            .iter()
            .map(CertificateProperty::property_type)
            .filter(|kind| !matches!(*kind, TRUST_ANCHOR_ID | TRUST_ANCHOR_GROUPS))
            .collect();
        f.debug_struct("CertificatePropertyList")
            .field("trust_anchor_id", &self.trust_anchor_id)
            .field("trust_anchor_groups", &self.trust_anchor_groups)
            .field("other_property_types", &other)
            .finish_non_exhaustive()
    }
}

/// One property of a [`CertificatePropertyList`].
#[derive(Clone, PartialEq, Eq)]
pub struct CertificateProperty {
    property_type: u16,
    data: Vec<u8>,
}

impl CertificateProperty {
    /// Returns the property type, a value of the IANA TLS `CertificatePropertyType` registry.
    #[must_use]
    pub fn property_type(&self) -> u16 {
        self.property_type
    }

    /// Returns the property data.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

impl Debug for CertificateProperty {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateProperty")
            .field("property_type", &self.property_type)
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// Parses the `TrustAnchorIDPatternList` of a `trust_anchor_groups` property: a two-byte length
/// and at least one pattern, each with a one-byte length.
fn patterns(data: &[u8]) -> Result<Vec<TrustAnchorIdPattern>, ProtoError> {
    let invalid = |reason| ProtoError::InvalidCertificateProperties { reason };
    let mut reader = Reader(data);
    let mut list = Reader(
        reader
            .vector_u16()
            .ok_or(invalid("the trust_anchor_groups property is truncated"))?,
    );
    if !reader.0.is_empty() {
        return Err(invalid("data follows the trust_anchor_groups patterns"));
    }
    if list.0.is_empty() {
        return Err(invalid("the trust_anchor_groups property has no pattern"));
    }
    let mut patterns = Vec::new();
    while !list.0.is_empty() {
        let pattern = list
            .vector_u8()
            .ok_or(invalid("a trust_anchor_groups pattern is truncated"))?;
        patterns.push(TrustAnchorIdPattern::from_bytes(pattern)?);
    }
    Ok(patterns)
}

/// Reads TLS presentation language values (RFC 9846 §3) from the front of a byte string.
struct Reader<'input>(&'input [u8]);

impl<'input> Reader<'input> {
    fn take(&mut self, len: usize) -> Option<&'input [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn u8(&mut self) -> Option<u8> {
        let (&value, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(value)
    }

    fn u16(&mut self) -> Option<u16> {
        let (&bytes, rest) = self.0.split_first_chunk::<2>()?;
        self.0 = rest;
        Some(u16::from_be_bytes(bytes))
    }

    /// Reads a vector with a one-byte length prefix.
    fn vector_u8(&mut self) -> Option<&'input [u8]> {
        let len = self.u8()?;
        self.take(usize::from(len))
    }

    /// Reads a vector with a two-byte length prefix.
    fn vector_u16(&mut self) -> Option<&'input [u8]> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }
}
