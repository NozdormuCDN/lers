use std::fmt::{self, Debug, Display, Formatter};
use std::str::FromStr;

use crate::base128::{self, IntegerError};
use crate::proto_error::ProtoError;

/// Longest binary representation of a trust anchor ID (draft-ietf-tls-trust-anchor-ids-08 §4).
const MAX_BINARY_LEN: usize = 32;

/// A trust anchor ID (draft-ietf-tls-trust-anchor-ids-08 §4): an object identifier under the arc
/// of an IANA private enterprise number that names a trust anchor or a group of trust anchors,
/// written relative to the prefix 1.3.6.1.4.1.
///
/// The ID is kept in its binary representation, the contents octets of the relative OID's DER
/// encoding, so components of any size work, as the draft recommends (§8). The text form is the
/// dotted decimal notation, such as `32473.1`, whose binary representation is `81 fd 59 01`.
///
/// Merkle Tree Certificates use trust anchor IDs to name their CA and its landmarks
/// (draft-ietf-plants-merkle-tree-certs-09 §8).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct TrustAnchorId(Vec<u8>);

impl TrustAnchorId {
    /// Parses the binary representation of a trust anchor ID.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidTrustAnchorId`] if `binary` is empty, longer than 32 bytes, or
    /// not a sequence of minimally encoded base-128 components.
    pub fn from_binary(binary: &[u8]) -> Result<Self, ProtoError> {
        let invalid = |reason| ProtoError::InvalidTrustAnchorId { reason };
        if binary.is_empty() {
            return Err(invalid("the ID is empty"));
        }
        if binary.len() > MAX_BINARY_LEN {
            return Err(invalid("the binary representation is longer than 32 bytes"));
        }
        let mut rest = binary;
        while !rest.is_empty() {
            (_, rest) = base128::split_integer(rest).map_err(|error| {
                invalid(match error {
                    IntegerError::NotMinimal => "a component is not minimally encoded",
                    IntegerError::Missing | IntegerError::Truncated => "a component is truncated",
                })
            })?;
        }
        Ok(Self(binary.to_vec()))
    }

    /// Returns the binary representation.
    #[must_use]
    pub fn as_binary(&self) -> &[u8] {
        &self.0
    }

    /// Returns the components, or `None` if one of them is larger than 2^64-1.
    fn components(&self) -> Option<Vec<u64>> {
        let mut components = Vec::new();
        let mut rest = self.0.as_slice();
        while !rest.is_empty() {
            let (component, after) = base128::split_integer(rest).ok()?;
            components.push(base128::value(component)?);
            rest = after;
        }
        Some(components)
    }
}

impl FromStr for TrustAnchorId {
    type Err = ProtoError;

    /// Parses the dotted decimal form, such as `32473.1`.
    ///
    /// Components larger than 2^64-1 are rejected, as draft-ietf-tls-trust-anchor-ids-08 §8
    /// allows for text input; [`TrustAnchorId::from_binary`] accepts them.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut binary = Vec::new();
        for component in text.split('.') {
            let value = base128::parse_decimal(component)
                .map_err(|reason| ProtoError::InvalidTrustAnchorId { reason })?;
            base128::encode(value, &mut binary);
        }
        Self::from_binary(&binary)
    }
}

impl Display for TrustAnchorId {
    /// Writes the dotted decimal form, or, if a component is larger than 2^64-1, `#` followed by
    /// the binary representation in hexadecimal.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Some(components) = self.components() else {
            return base128::write_hex(f, &self.0);
        };
        for (index, component) in components.iter().enumerate() {
            if index > 0 {
                f.write_str(".")?;
            }
            write!(f, "{component}")?;
        }
        Ok(())
    }
}

impl Debug for TrustAnchorId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TrustAnchorId")
            .field(&format_args!("{self}"))
            .finish()
    }
}
