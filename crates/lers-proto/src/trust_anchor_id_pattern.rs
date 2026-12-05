use std::cmp::Ordering;
use std::fmt::{self, Debug, Display, Formatter};

use crate::base128::{self, IntegerError};
use crate::proto_error::ProtoError;
use crate::trust_anchor_id::TrustAnchorId;

/// Longest pattern: patterns are a TLS `opaque<0..2^8-1>` (draft-ietf-tls-trust-anchor-ids-08
/// §7.2).
const MAX_LEN: usize = 255;
/// Encoding of a `max` value of infinity (draft-ietf-tls-trust-anchor-ids-08 §5.3.1).
const INFINITY: u8 = 0x80;

/// A trust anchor ID pattern (draft-ietf-tls-trust-anchor-ids-08 §5.3.1): a sequence of `min`
/// and `max` pairs that matches the IDs of trust anchor groups.
///
/// A pattern contains an ID that has one component per pair, each between the pair's `min` and
/// `max`, inclusive; `max` can be infinity. The text form writes a pair as its value if `min`
/// equals `max`, as `{min-max}` otherwise, and as `{min-}` if `max` is infinity: the pattern
/// `32473.{123-456}.{789-}` contains `32473.300.900`. Like [`TrustAnchorId`], the pattern is kept
/// in its byte representation, which supports values of any size.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct TrustAnchorIdPattern(Vec<u8>);

impl TrustAnchorIdPattern {
    /// Parses the byte representation of a pattern.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidTrustAnchorIdPattern`] if `bytes` is longer than 255 bytes,
    /// a value is not minimally encoded or is truncated, a `min` value is infinity, or the last
    /// pair has no `max` value.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        let invalid = |reason| ProtoError::InvalidTrustAnchorIdPattern { reason };
        if bytes.len() > MAX_LEN {
            return Err(invalid("the pattern is longer than 255 bytes"));
        }
        let mut rest = bytes;
        while !rest.is_empty() {
            if rest.first() == Some(&INFINITY) {
                return Err(invalid("a min value is infinity"));
            }
            (_, rest) = base128::split_integer(rest).map_err(|error| invalid(reason(error)))?;
            rest = match rest.split_first() {
                Some((&INFINITY, after)) => after,
                Some(_) => {
                    base128::split_integer(rest)
                        .map_err(|error| invalid(reason(error)))?
                        .1
                }
                None => return Err(invalid("the last pair has no max value")),
            };
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Returns the byte representation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns whether the pattern contains `id`, by the procedure of
    /// draft-ietf-tls-trust-anchor-ids-08 §5.3.1.
    #[must_use]
    pub fn contains(&self, id: &TrustAnchorId) -> bool {
        let mut id = id.as_binary();
        let mut pattern = self.0.as_slice();
        while !id.is_empty() {
            let Ok((component, rest)) = base128::split_integer(id) else {
                return false;
            };
            id = rest;
            let Ok((min, rest)) = base128::split_integer(pattern) else {
                return false;
            };
            pattern = rest;
            if base128::compare(component, min) == Ordering::Less {
                return false;
            }
            if let Some((&INFINITY, rest)) = pattern.split_first() {
                pattern = rest;
                continue;
            }
            let Ok((max, rest)) = base128::split_integer(pattern) else {
                return false;
            };
            pattern = rest;
            if base128::compare(max, component) == Ordering::Less {
                return false;
            }
        }
        pattern.is_empty()
    }

    /// Returns the `min` and `max` values, `None` standing for a `max` of infinity, or `None` if a
    /// value is larger than 2^64-1.
    fn pairs(&self) -> Option<Vec<(u64, Option<u64>)>> {
        let mut pairs = Vec::new();
        let mut rest = self.0.as_slice();
        while !rest.is_empty() {
            let (min, after) = base128::split_integer(rest).ok()?;
            let min = base128::value(min)?;
            let (max, after) = if let Some((&INFINITY, after)) = after.split_first() {
                (None, after)
            } else {
                let (max, after) = base128::split_integer(after).ok()?;
                (Some(base128::value(max)?), after)
            };
            pairs.push((min, max));
            rest = after;
        }
        Some(pairs)
    }
}

fn reason(error: IntegerError) -> &'static str {
    match error {
        IntegerError::NotMinimal => "a value is not minimally encoded",
        IntegerError::Missing | IntegerError::Truncated => "a value is truncated",
    }
}

impl Display for TrustAnchorIdPattern {
    /// Writes the text form, or, if a value is larger than 2^64-1, `#` followed by the byte
    /// representation in hexadecimal.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Some(pairs) = self.pairs() else {
            return base128::write_hex(f, &self.0);
        };
        for (index, (min, max)) in pairs.into_iter().enumerate() {
            if index > 0 {
                f.write_str(".")?;
            }
            match max {
                Some(max) if max == min => write!(f, "{min}")?,
                Some(max) => write!(f, "{{{min}-{max}}}")?,
                None => write!(f, "{{{min}-}}")?,
            }
        }
        Ok(())
    }
}

impl Debug for TrustAnchorIdPattern {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TrustAnchorIdPattern")
            .field(&format_args!("{self}"))
            .finish()
    }
}
