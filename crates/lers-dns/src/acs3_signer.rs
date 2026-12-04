//! Signature V3 of Alibaba Cloud OpenAPI, `ACS3-HMAC-SHA256`.
//!
//! See <https://www.alibabacloud.com/help/en/sdk/product-overview/v3-request-structure-and-signature>.

use crate::request_signing::{CanonicalRequest, hex, hmac_sha256};

/// Name of the signature algorithm.
const ALGORITHM: &str = "ACS3-HMAC-SHA256";

/// Returns the value of the `Authorization` header of a request.
///
/// The canonical request must sign `host` and every `x-acs-*` header: `x-acs-action`,
/// `x-acs-version`, `x-acs-date`, `x-acs-signature-nonce`, `x-acs-content-sha256` and, with
/// temporary credentials, `x-acs-security-token`.
pub(crate) fn authorization(
    access_key_id: &str,
    access_key_secret: &str,
    request: &CanonicalRequest,
) -> String {
    let string_to_sign = format!("{ALGORITHM}\n{}", request.digest());
    let signature = hmac_sha256(access_key_secret.as_bytes(), string_to_sign.as_bytes());
    format!(
        "{ALGORITHM} Credential={access_key_id},SignedHeaders={},Signature={}",
        request.signed_headers,
        hex(&*signature)
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use http::Method;

    use super::*;
    use crate::request_signing::EMPTY_BODY_SHA256;

    /// The example of the signature documentation, whose secret is published.
    #[test]
    fn signs_the_published_example() {
        let headers = BTreeMap::from([
            ("host", "ecs.cn-shanghai.aliyuncs.com"),
            ("x-acs-action", "RunInstances"),
            ("x-acs-content-sha256", EMPTY_BODY_SHA256),
            ("x-acs-date", "2023-10-26T10:22:32Z"),
            ("x-acs-signature-nonce", "3156853299f313e23d1673dc12e1703d"),
            ("x-acs-version", "2014-05-26"),
        ]);
        let request = CanonicalRequest::new(
            &Method::POST,
            "/",
            "ImageId=win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd&RegionId=cn-shanghai",
            &headers,
            EMPTY_BODY_SHA256,
        );

        assert_eq!(
            request.digest(),
            "7ea06492da5221eba5297e897ce16e55f964061054b7695beedaac1145b1e259"
        );
        assert_eq!(
            authorization("YourAccessKeyId", "YourAccessKeySecret", &request),
            "ACS3-HMAC-SHA256 Credential=YourAccessKeyId,\
             SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;\
             x-acs-signature-nonce;x-acs-version,\
             Signature=06563a9e1b43f5dfe96b81484da74bceab24a1d853912eee15083a6f0f3283c0"
        );
    }
}
