use lers_proto::SubjectId;
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use zeroize::Zeroizing;

use crate::crypto_error::CryptoError;
use crate::csr_builder;

/// OID of the `id-pe-acmeIdentifier` extension: 1.3.6.1.5.5.7.1.31 (RFC 8737 §6.1).
pub const ACME_IDENTIFIER_OID: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 31];
/// DER tag of an `OCTET STRING`.
const DER_OCTET_STRING_TAG: u8 = 0x04;
/// DER short-form length of a 32-byte digest.
const DER_SHA256_LEN: u8 = 0x20;

/// Builds an RFC 8737 TLS-ALPN-01 self-signed challenge certificate.
///
/// The certificate uses an ephemeral ECDSA P-256 private key. Its SAN contains only the
/// identifier being validated (IP identifiers go into iPAddress per RFC 8738 §6), and it
/// carries a **critical** `id-pe-acmeIdentifier` extension whose value is exactly the
/// `OCTET STRING` `0x04 0x20 || SHA-256(key authorization)`.
///
/// # Errors
///
/// Returns [`CryptoError::WildcardNotAllowed`] if the identifier is a wildcard, and the
/// corresponding error if certificate generation fails or rustls cannot load the private key.
pub fn build_tls_alpn_01_cert(
    subject: &SubjectId,
    key_auth_sha256: [u8; 32],
) -> Result<CertifiedKey, CryptoError> {
    if subject.is_wildcard() {
        return Err(CryptoError::WildcardNotAllowed {
            subject: subject.to_string(),
        });
    }
    let key_pair = Zeroizing::new(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?);

    let mut acme_identifier = Vec::with_capacity(2 + key_auth_sha256.len());
    acme_identifier.extend_from_slice(&[DER_OCTET_STRING_TAG, DER_SHA256_LEN]);
    acme_identifier.extend_from_slice(&key_auth_sha256);
    let mut extension = CustomExtension::from_oid_content(ACME_IDENTIFIER_OID, acme_identifier);
    extension.set_criticality(true);

    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.subject_alt_names = vec![csr_builder::subject_alt_name(subject)?];
    params.custom_extensions.push(extension);
    let certificate = params.self_signed(&*key_pair)?;

    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialized_der()));
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der)?;
    Ok(CertifiedKey::new(
        vec![certificate.der().clone()],
        signing_key,
    ))
}
