//! Unpadded base64url encoding and decoding (RFC 4648 §5).
//!
//! ACME uses this one encoding for JWS, JWK Thumbprints, nonces, challenge tokens, and the ARI
//! CertID, so the whole workspace calls into this module instead of each crate configuring its
//! own engine.

use crate::proto_error::ProtoError;

/// Fixed length of an encoded SHA-256 digest (32 bytes encode to 43 characters).
pub(crate) const SHA256_ENCODED_LEN: usize = 43;

/// Length constraint on a token field.
#[derive(Clone, Copy, Debug)]
pub(crate) enum TokenLength {
    /// Contains at least the given number of characters.
    AtLeast(usize),
    /// Must decode to exactly 32 bytes, the size of a SHA-256 digest.
    Sha256Digest,
}

/// Encodes bytes as an unpadded base64url string.
#[must_use]
pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes an unpadded base64url string.
///
/// # Errors
///
/// Returns [`ProtoError::InvalidToken`] if the input contains characters outside the alphabet,
/// has `=` padding, or has non-zero trailing bits.
pub fn decode(input: &str) -> Result<Vec<u8>, ProtoError> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|_| ProtoError::InvalidToken {
            kind: "base64url",
            reason: "not valid unpadded base64url",
        })
}

/// Checks whether the string uses only the base64url alphabet (`A-Z a-z 0-9 - _`).
pub(crate) fn is_alphabet(input: &str) -> bool {
    input
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Validates a base64url token against the constraints of its protocol field.
pub(crate) fn validate(
    input: &str,
    kind: &'static str,
    length: TokenLength,
) -> Result<(), ProtoError> {
    if !is_alphabet(input) {
        return Err(ProtoError::InvalidToken {
            kind,
            reason: "only base64url alphabet characters are allowed",
        });
    }
    match length {
        TokenLength::AtLeast(minimum) if input.len() < minimum => Err(ProtoError::InvalidToken {
            kind,
            reason: "too short",
        }),
        TokenLength::AtLeast(_) => Ok(()),
        TokenLength::Sha256Digest if input.len() != SHA256_ENCODED_LEN => {
            Err(ProtoError::InvalidToken {
                kind,
                reason: "must be a 43-character SHA-256 digest",
            })
        }
        TokenLength::Sha256Digest => {
            decode(input)
                .map(|_| ())
                .map_err(|_| ProtoError::InvalidToken {
                    kind,
                    reason: "does not decode to a 32-byte digest",
                })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_without_padding() {
        let encoded = encode([0xfb, 0xff, 0x00]);
        assert_eq!(
            encoded, "-_8A",
            "base64url must use `-` and `_` without padding"
        );
        assert_eq!(
            decode(&encoded).expect("freshly encoded value must decode"),
            [0xfb, 0xff, 0x00]
        );
    }

    #[test]
    fn rejects_padding_and_standard_alphabet() {
        assert!(decode("AQAB==").is_err(), "padded input must be rejected");
        assert!(
            !is_alphabet("ab+/"),
            "standard base64 alphabet characters must be rejected"
        );
    }
}
