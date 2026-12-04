//! AWS Signature Version 4, `AWS4-HMAC-SHA256`.
//!
//! See <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html>.

use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::request_signing::{CanonicalRequest, hex, hmac_sha256};

/// Name of the signature algorithm.
const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// Returns the value of the `X-Amz-Date` header for `time`: ISO 8601 basic format in UTC.
pub(crate) fn amz_date(time: OffsetDateTime) -> String {
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        time.year(),
        u8::from(time.month()),
        time.day(),
        time.hour(),
        time.minute(),
        time.second()
    )
}

/// Returns the value of the `Authorization` header of a request to `service` in `region`, sent
/// at `time`.
///
/// The canonical request must sign `host` and `x-amz-date` with the value of [`amz_date`] for
/// `time`, and `x-amz-security-token` with temporary credentials. Its path must need no
/// encoding: Signature Version 4 encodes each path segment twice for services other than S3.
pub(crate) fn authorization(
    access_key_id: &str,
    secret_access_key: &str,
    region: &str,
    service: &str,
    time: OffsetDateTime,
    request: &CanonicalRequest,
) -> String {
    let date = format!(
        "{:04}{:02}{:02}",
        time.year(),
        u8::from(time.month()),
        time.day()
    );
    let mut secret = Zeroizing::new(String::with_capacity(4 + secret_access_key.len()));
    secret.push_str("AWS4");
    secret.push_str(secret_access_key);
    let date_key = hmac_sha256(secret.as_bytes(), date.as_bytes());
    let region_key = hmac_sha256(&*date_key, region.as_bytes());
    let service_key = hmac_sha256(&*region_key, service.as_bytes());
    let signing_key = hmac_sha256(&*service_key, b"aws4_request");
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "{ALGORITHM}\n{}\n{scope}\n{}",
        amz_date(time),
        request.digest()
    );
    let signature = hmac_sha256(&*signing_key, string_to_sign.as_bytes());
    format!(
        "{ALGORITHM} Credential={access_key_id}/{scope}, SignedHeaders={}, Signature={}",
        request.signed_headers,
        hex(&*signature)
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use http::Method;

    use super::*;
    use crate::cloud_api::query_string;
    use crate::request_signing::sha256_hex;

    /// One case of the Signature Version 4 test suite in awslabs/aws-c-auth
    /// (`tests/aws-signing-test-suite/v4`), all signed with the same credentials at the same
    /// time for region `us-east-1` and service `service`.
    struct Vector {
        name: &'static str,
        method: Method,
        path: &'static str,
        /// Query parameters before encoding, in the order of the request.
        query: &'static [(&'static str, &'static str)],
        /// Signed headers besides `host` and `x-amz-date`.
        headers: &'static [(&'static str, &'static str)],
        body: &'static [u8],
        canonical_request_sha256: &'static str,
        signature: &'static str,
    }

    const UNRESERVED: &str = "-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    const VECTORS: &[Vector] = &[
        Vector {
            name: "get-vanilla",
            method: Method::GET,
            path: "/",
            query: &[],
            headers: &[],
            body: b"",
            canonical_request_sha256: "bb579772317eb040ac9ed261061d46c1f17a8133879d6129b6e1c25292927e63",
            signature: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
        },
        Vector {
            name: "post-vanilla",
            method: Method::POST,
            path: "/",
            query: &[],
            headers: &[],
            body: b"",
            canonical_request_sha256: "553f88c9e4d10fc9e109e2aeb65f030801b70c2f6468faca261d401ae622fc87",
            signature: "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b",
        },
        Vector {
            name: "post-x-www-form-urlencoded",
            method: Method::POST,
            path: "/",
            query: &[],
            headers: &[
                ("content-length", "13"),
                ("content-type", "application/x-www-form-urlencoded"),
                (
                    "x-amz-content-sha256",
                    "9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e",
                ),
            ],
            body: b"Param1=value1",
            canonical_request_sha256: "b1edd1d03544c25390e32085d55b57acc9a3961bb59415ff86c45c3d89d16cfb",
            signature: "d3875051da38690788ef43de4db0d8f280229d82040bfac253562e56c3f20e0b",
        },
        Vector {
            name: "get-vanilla-query-order-key-case",
            method: Method::GET,
            path: "/",
            query: &[("Param2", "value2"), ("Param1", "value1")],
            headers: &[],
            body: b"",
            canonical_request_sha256: "816cd5b414d056048ba4f7c5386d6e0533120fb1fcfa93762cf0fc39e2cf19e0",
            signature: "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
        },
        Vector {
            name: "get-vanilla-query-unreserved",
            method: Method::GET,
            path: "/",
            query: &[(UNRESERVED, UNRESERVED)],
            headers: &[],
            body: b"",
            canonical_request_sha256: "c30d4703d9f799439be92736156d47ccfb2d879ddf56f5befa6d1d6aab979177",
            signature: "9c3e54bfcdf0b19771a7f523ee5669cdf59bc7cc0884027167c21bb143a40197",
        },
        Vector {
            name: "get-vanilla-utf8-query",
            method: Method::GET,
            path: "/",
            query: &[("\u{1234}", "bar")],
            headers: &[],
            body: b"",
            canonical_request_sha256: "eb30c5bed55734080471a834cc727ae56beb50e5f39d1bff6d0d38cb192a7073",
            signature: "2cdec8eed098649ff3a119c94853b13c643bcf08f8b0a1d91e12c9027818dd04",
        },
        Vector {
            name: "get-vanilla-query-order-encoded",
            method: Method::GET,
            path: "/",
            query: &[
                ("Param-3", "Value3"),
                ("Param", "Value2"),
                ("\u{1234}", "Value1"),
            ],
            headers: &[],
            body: b"",
            canonical_request_sha256: "868294f5c38bd141c4972a373a76654f1418a8e4fc18b2e7903ae45e8ae0ec71",
            signature: "371d3713e185cc334048618a97f809c9ffe339c62934c032af5a0e595648fcac",
        },
        Vector {
            name: "get-vanilla-empty-query-key",
            method: Method::GET,
            path: "/",
            query: &[("Param1", "value1")],
            headers: &[],
            body: b"",
            canonical_request_sha256: "1e24db194ed7d0eec2de28d7369675a243488e08526e8c1c73571282f7c517ab",
            signature: "a67d582fa61cc504c4bae71f336f98b97f1ea3c7a6bfe1b6e45aec72011b9aeb",
        },
        Vector {
            name: "get-unreserved",
            method: Method::GET,
            path: "/-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            query: &[],
            headers: &[],
            body: b"",
            canonical_request_sha256: "6a968768eefaa713e2a6b16b589a8ea192661f098f37349f4e2c0082757446f9",
            signature: "07ef7494c76fa4850883e2b006601f940f8a34d404d0cfa977f52a65bbf5f24f",
        },
        Vector {
            name: "get-vanilla-with-session-token",
            method: Method::GET,
            path: "/",
            query: &[],
            headers: &[(
                "x-amz-security-token",
                "6e86291e8372ff2a2260956d9b8aae1d763fbf315fa00fa31553b73ebf194267",
            )],
            body: b"",
            canonical_request_sha256: "067b36aa60031588cea4a4cde1f21215227a047690c72247f1d70b32fbbfad2b",
            signature: "07ec1639c89043aa0e3e2de82b96708f198cceab042d4a97044c66dd9f74e7f8",
        },
    ];

    #[test]
    fn signs_the_aws_test_suite() {
        let time = OffsetDateTime::from_unix_timestamp(1_440_938_160).expect("valid timestamp");
        let date = amz_date(time);
        assert_eq!(date, "20150830T123600Z");
        for vector in VECTORS {
            let mut headers =
                BTreeMap::from([("host", "example.amazonaws.com"), ("x-amz-date", &*date)]);
            headers.extend(vector.headers.iter().copied());
            let query = query_string(vector.query);
            let request = CanonicalRequest::new(
                &vector.method,
                vector.path,
                &query,
                &headers,
                &sha256_hex(vector.body),
            );

            assert_eq!(
                request.digest(),
                vector.canonical_request_sha256,
                "{}",
                vector.name
            );
            let authorization = authorization(
                "AKIDEXAMPLE",
                "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
                "us-east-1",
                "service",
                time,
                &request,
            );
            assert_eq!(
                authorization,
                format!(
                    "AWS4-HMAC-SHA256 \
                     Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
                     SignedHeaders={}, Signature={}",
                    request.signed_headers, vector.signature
                ),
                "{}",
                vector.name
            );
        }
    }
}
