use secrecy::SecretString;
use time::OffsetDateTime;
use url::Url;

/// A persisted ACME account.
///
/// `Debug` output replaces the private key with `[REDACTED]`.
#[derive(Clone, Debug)]
pub struct StoredAccount {
    /// Directory URL of the CA the account belongs to.
    pub directory: Url,
    /// Account URL assigned by the CA (the JWS `kid`).
    pub account_url: Url,
    /// Contact URLs.
    pub contact: Vec<Url>,
    /// Account private key (PKCS#8 PEM).
    pub private_key_pem: SecretString,
    /// Time of the first save.
    pub created_at: OffsetDateTime,
}
