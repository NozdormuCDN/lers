use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use crate::crypto_error::CryptoError;

/// Reads a `u64` from the system CSPRNG, for uses such as backoff jitter.
///
/// # Errors
///
/// Returns [`CryptoError::Random`] if the system random number source is unavailable.
pub fn secure_random_u64() -> Result<u64, CryptoError> {
    let mut bytes = [0_u8; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| CryptoError::Random)?;
    Ok(u64::from_le_bytes(bytes))
}
