//! Base-128 integers, the components of trust anchor IDs and the values of trust anchor ID patterns
//! (draft-ietf-tls-trust-anchor-ids-08 §4 and §5.3.1).
//!
//! An integer is encoded big-endian in the seven low bits of each byte, with the high bit set on
//! every byte but the last, in the fewest bytes possible (X.690 §8.19.2). The draft recommends
//! working on these bytes directly (§8), so only text conversion decodes them, and only up to
//! 2^64-1.

use std::cmp::Ordering;
use std::fmt::{self, Formatter};

/// Why an integer cannot be split off a byte string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IntegerError {
    /// The byte string is empty.
    Missing,
    /// The first byte is 0x80, so the integer is not minimally encoded.
    NotMinimal,
    /// No byte has its high bit unset, so the integer is truncated.
    Truncated,
}

/// Splits one encoded integer off the front of `input`, as the procedure "remove an encoded
/// base-128 integer" of draft-ietf-tls-trust-anchor-ids-08 §5.3.1 does.
pub(crate) fn split_integer(input: &[u8]) -> Result<(&[u8], &[u8]), IntegerError> {
    match input.first() {
        None => Err(IntegerError::Missing),
        Some(0x80) => Err(IntegerError::NotMinimal),
        Some(_) => {
            let last = input
                .iter()
                .position(|byte| byte & 0x80 == 0)
                .ok_or(IntegerError::Truncated)?;
            Ok(input.split_at(last + 1))
        }
    }
}

/// Compares two minimally encoded integers: the shorter one is smaller, and integers of the same
/// length compare byte by byte.
pub(crate) fn compare(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Returns the value of an encoded integer, or `None` if it is larger than 2^64-1.
pub(crate) fn value(encoded: &[u8]) -> Option<u64> {
    encoded.iter().try_fold(0_u64, |value, byte| {
        value.checked_mul(128)?.checked_add(u64::from(byte & 0x7f))
    })
}

/// Appends the minimal encoding of `value` to `out`.
pub(crate) fn encode(value: u64, out: &mut Vec<u8>) {
    let start = out.len();
    let mut rest = value;
    out.push(low_seven_bits(rest));
    rest >>= 7;
    while rest > 0 {
        out.push(low_seven_bits(rest) | 0x80);
        rest >>= 7;
    }
    out[start..].reverse();
}

fn low_seven_bits(value: u64) -> u8 {
    (value & 0x7f).to_le_bytes()[0]
}

/// Parses a decimal integer as the text forms of the draft write it: digits only, without a sign
/// or leading zeros.
pub(crate) fn parse_decimal(text: &str) -> Result<u64, &'static str> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("a component is not a decimal integer");
    }
    if text.len() > 1 && text.starts_with('0') {
        return Err("a component has a leading zero");
    }
    text.parse()
        .map_err(|_| "a component is larger than 2^64-1, the largest that lers parses")
}

/// Writes `bytes` as `#` followed by lowercase hexadecimal: the fallback text of an ID or pattern
/// with a value larger than 2^64-1, which draft-ietf-tls-trust-anchor-ids-08 §8 allows.
pub(crate) fn write_hex(f: &mut Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    f.write_str("#")?;
    bytes.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_round_trip_at_the_encoding_boundaries() {
        for (value, encoded) in [
            (0, &[0x00][..]),
            (127, &[0x7f]),
            (128, &[0x81, 0x00]),
            (32473, &[0x81, 0xfd, 0x59]),
            (
                u64::MAX,
                &[0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
            ),
        ] {
            let mut out = Vec::new();
            encode(value, &mut out);
            assert_eq!(out, encoded, "{value}");
            assert_eq!(super::value(encoded), Some(value));
            assert_eq!(split_integer(encoded), Ok((encoded, &[][..])));
        }
        let two_to_the_64 = [0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
        assert_eq!(value(&two_to_the_64), None);
    }

    #[test]
    fn malformed_integers_are_rejected() {
        assert_eq!(split_integer(&[]), Err(IntegerError::Missing));
        assert_eq!(split_integer(&[0x80, 0x01]), Err(IntegerError::NotMinimal));
        assert_eq!(split_integer(&[0x81, 0xff]), Err(IntegerError::Truncated));
        assert_eq!(
            split_integer(&[0x81, 0x00, 0x05]),
            Ok((&[0x81, 0x00][..], &[0x05][..]))
        );
    }

    #[test]
    fn decimal_text_is_strict() {
        assert_eq!(parse_decimal("0"), Ok(0));
        assert_eq!(parse_decimal("32473"), Ok(32473));
        assert_eq!(parse_decimal("18446744073709551615"), Ok(u64::MAX));
        for text in ["", "-1", "+1", "1a", " 1", "01", "18446744073709551616"] {
            assert!(parse_decimal(text).is_err(), "{text:?}");
        }
    }
}
