//! PEM encoding of private keys.
//!
//! Decoding is always left to `PemObject` from `rustls-pki-types`.

use secrecy::SecretString;
use zeroize::Zeroizing;

/// Number of characters per line of the PEM body (RFC 7468 §2).
const LINE_WIDTH: usize = 64;

/// Encodes DER bytes as PEM text with the given label.
///
/// The output buffer is allocated once at its final length, so growing it never leaves key
/// material behind in a freed buffer. The intermediate base64 text is zeroized before the
/// function returns.
pub(crate) fn encode_secret(label: &str, der: &[u8]) -> SecretString {
    use base64::Engine as _;

    let body = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(der));
    let header = format!("-----BEGIN {label}-----\n");
    let footer = format!("-----END {label}-----\n");
    let line_count = body.len().div_ceil(LINE_WIDTH);
    let mut pem = String::with_capacity(header.len() + body.len() + line_count + footer.len());
    pem.push_str(&header);
    let mut column = 0;
    for character in body.chars() {
        pem.push(character);
        column += 1;
        if column == LINE_WIDTH {
            pem.push('\n');
            column = 0;
        }
    }
    if column > 0 {
        pem.push('\n');
    }
    pem.push_str(&footer);
    SecretString::from(pem)
}
