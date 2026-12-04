//! Signature V3 of Tencent Cloud API 3.0, `TC3-HMAC-SHA256`.
//!
//! See <https://cloud.tencent.com/document/api/1427/56189>.

use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::request_signing::{CanonicalRequest, hex, hmac_sha256};

/// Name of the signature algorithm.
const ALGORITHM: &str = "TC3-HMAC-SHA256";

/// Returns the value of the `Authorization` header of a request to `service` sent at `time`,
/// whose Unix time goes into `X-TC-Timestamp`.
///
/// The canonical request must sign at least `content-type` and `host`, with header values in
/// lowercase.
pub(crate) fn authorization(
    secret_id: &str,
    secret_key: &str,
    service: &str,
    time: OffsetDateTime,
    request: &CanonicalRequest,
) -> String {
    let date = format!(
        "{:04}-{:02}-{:02}",
        time.year(),
        u8::from(time.month()),
        time.day()
    );
    let mut prefixed_key = Zeroizing::new(String::with_capacity(3 + secret_key.len()));
    prefixed_key.push_str("TC3");
    prefixed_key.push_str(secret_key);
    let secret_date = hmac_sha256(prefixed_key.as_bytes(), date.as_bytes());
    sign_with_date_key(
        secret_id,
        &secret_date,
        service,
        time.unix_timestamp(),
        &date,
        request,
    )
}

/// Finishes the signature from `SecretDate`, the first key of the derivation.
fn sign_with_date_key(
    secret_id: &str,
    secret_date: &[u8; 32],
    service: &str,
    timestamp: i64,
    date: &str,
    request: &CanonicalRequest,
) -> String {
    let secret_service = hmac_sha256(secret_date, service.as_bytes());
    let secret_signing = hmac_sha256(&*secret_service, b"tc3_request");
    let scope = format!("{date}/{service}/tc3_request");
    let string_to_sign = format!("{ALGORITHM}\n{timestamp}\n{scope}\n{}", request.digest());
    let signature = hmac_sha256(&*secret_signing, string_to_sign.as_bytes());
    format!(
        "{ALGORITHM} Credential={secret_id}/{scope}, SignedHeaders={}, Signature={}",
        request.signed_headers,
        hex(&*signature)
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use http::Method;

    use super::*;
    use crate::request_signing::sha256_hex;

    /// The example of the signature documentation. It masks the secret key, so the check starts
    /// from the `SecretDate` it publishes. Its SecretId is replaced with one that secret scanners
    /// do not take for a real one; the SecretId goes into the `Credential` field only, not into
    /// the signature.
    #[test]
    fn signs_the_published_example() {
        let payload = br#"{"Limit": 1, "Filters": [{"Values": ["\u672a\u547d\u540d"], "Name": "instance-name"}]}"#;
        let headers = BTreeMap::from([
            ("content-type", "application/json; charset=utf-8"),
            ("host", "cvm.tencentcloudapi.com"),
            ("x-tc-action", "describeinstances"),
        ]);
        let request = CanonicalRequest::new(&Method::POST, "/", "", &headers, &sha256_hex(payload));
        assert_eq!(
            sha256_hex(payload),
            "35e9c5b0e3ae67532d3c9f17ead6c90222632e5b1ff7f6e89887f1398934f064"
        );
        assert_eq!(
            request.digest(),
            "7019a55be8395899b900fb5564e4200d984910f34794a27cb3fb7d10ff6a1e84"
        );

        let mut secret_date = [0; 32];
        for (byte, pair) in secret_date.iter_mut().zip(
            "da98fb70dcf6b112dc21038d1eeeb3a95c74b4dcb12c1131f864f6066bd02be0"
                .as_bytes()
                .chunks(2),
        ) {
            let pair = std::str::from_utf8(pair).expect("hex is ASCII");
            *byte = u8::from_str_radix(pair, 16).expect("valid hex");
        }
        assert_eq!(
            sign_with_date_key(
                "AKIDEXAMPLE",
                &secret_date,
                "cvm",
                1_551_113_065,
                "2019-02-25",
                &request
            ),
            "TC3-HMAC-SHA256 \
             Credential=AKIDEXAMPLE/2019-02-25/cvm/tc3_request, \
             SignedHeaders=content-type;host;x-tc-action, \
             Signature=10b1a37a7301a02ca19a647ad722d5e43b4b3cff309d421d85b46093f6ab6c4f"
        );
    }
}
