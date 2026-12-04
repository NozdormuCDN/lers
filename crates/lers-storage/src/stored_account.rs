use secrecy::SecretString;
use time::OffsetDateTime;
use url::Url;

/// A persisted ACME account.
///
/// `Debug` output replaces the private keys with `[REDACTED]`.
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
    /// New private key of an account key rollover whose outcome is not known yet (PKCS#8 PEM).
    ///
    /// It is saved before the rollover is sent, so the key survives a lost answer or a crash.
    /// Whichever of the two keys the CA then accepts is kept, and the other is dropped.
    pub pending_private_key_pem: Option<SecretString>,
    /// Time of the first save.
    pub created_at: OffsetDateTime,
}
