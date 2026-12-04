use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::crypto_error::CryptoError;

/// Builds a rustls [`CertifiedKey`] from a PEM certificate chain and a PEM private key.
///
/// Intended for hot reloading in a gateway. It checks that the private key matches the leaf
/// certificate's public key, so a mismatched certificate is never pushed to a live listener.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidPem`] if the certificate chain is empty or cannot be parsed,
/// or if the private key cannot be parsed. Returns [`CryptoError::Tls`] if the private key is
/// not supported or does not match the certificate.
pub fn certified_key_from_pem(
    chain_pem: &str,
    private_key_pem: &SecretString,
) -> Result<CertifiedKey, CryptoError> {
    use rustls_pki_types::pem::PemObject as _;

    let chain = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()
        .map_err(|_| CryptoError::InvalidPem {
            reason: "certificate chain is not valid PEM",
        })?;
    if chain.is_empty() {
        return Err(CryptoError::InvalidPem {
            reason: "certificate chain is empty",
        });
    }
    let key = Zeroizing::new(
        PrivateKeyDer::from_pem_slice(private_key_pem.expose_secret().as_bytes()).map_err(
            |_| CryptoError::InvalidPem {
                reason: "private key is not valid PEM",
            },
        )?,
    );
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)?;
    let certified_key = CertifiedKey::new(chain, signing_key);
    certified_key.keys_match()?;
    Ok(certified_key)
}
