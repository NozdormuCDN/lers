//! Hashes and the canonical request that the request signatures of Alibaba Cloud (ACS3), Tencent
//! Cloud (TC3) and AWS (Signature Version 4) share, built on aws-lc-rs.

use std::collections::BTreeMap;

use aws_lc_rs::{digest, hmac};
use http::Method;
use zeroize::Zeroizing;

/// SHA-256 of an empty body, in hex.
#[cfg(feature = "provider-alidns")]
pub(crate) const EMPTY_BODY_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Returns the SHA-256 digest of `data` in lowercase hex.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, data).as_ref())
}

/// Returns the HMAC-SHA256 of `data` under `key`.
///
/// The key derivations of TC3 and Signature Version 4 use each result as the key of the next
/// step, so the result is zeroized on drop.
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data);
    let mut output = Zeroizing::new([0; 32]);
    output.copy_from_slice(tag.as_ref());
    output
}

/// Encodes `bytes` in lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| {
            [
                HEX_DIGITS[usize::from(byte >> 4)],
                HEX_DIGITS[usize::from(byte & 0x0f)],
            ]
        })
        .map(char::from)
        .collect()
}

/// The canonical form of a request, which the signature covers:
///
/// ```text
/// method \n path \n query \n headers \n signed header names \n hex(SHA-256(body))
/// ```
pub(crate) struct CanonicalRequest {
    /// The canonical request. It can hold a security token, so it is zeroized on drop.
    pub(crate) text: Zeroizing<String>,
    /// The names of the signed headers, sorted and joined with `;`.
    pub(crate) signed_headers: String,
}

impl CanonicalRequest {
    /// Builds the canonical request.
    ///
    /// `path` and `query` must be in canonical form already, and the names in `headers` must be
    /// in lowercase. The header values are trimmed; values with runs of inner spaces are not
    /// expected.
    pub(crate) fn new(
        method: &Method,
        path: &str,
        query: &str,
        headers: &BTreeMap<&str, &str>,
        payload_hash: &str,
    ) -> Self {
        let mut text = Zeroizing::new(String::new());
        for part in [method.as_str(), "\n", path, "\n", query, "\n"] {
            text.push_str(part);
        }
        for (&name, &value) in headers {
            for part in [name, ":", value.trim(), "\n"] {
                text.push_str(part);
            }
        }
        let signed_headers = headers.keys().copied().collect::<Vec<_>>().join(";");
        for part in ["\n", signed_headers.as_str(), "\n", payload_hash] {
            text.push_str(part);
        }
        Self {
            text,
            signed_headers,
        }
    }

    /// Returns the SHA-256 digest of the canonical request in lowercase hex.
    pub(crate) fn digest(&self) -> String {
        sha256_hex(self.text.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_match_known_answers() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // RFC 4231, test case 2.
        assert_eq!(
            hex(&*hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(hex(&[0x00, 0x7f, 0xff]), "007fff");
    }

    #[test]
    fn canonical_requests_sort_and_trim_the_headers() {
        let headers = BTreeMap::from([("x-b", " two "), ("host", "example.com"), ("x-a", "1")]);
        let request = CanonicalRequest::new(&Method::GET, "/", "a=1", &headers, "abc");
        assert_eq!(
            request.text.as_str(),
            "GET\n/\na=1\nhost:example.com\nx-a:1\nx-b:two\n\nhost;x-a;x-b\nabc"
        );
        assert_eq!(request.signed_headers, "host;x-a;x-b");
    }
}
