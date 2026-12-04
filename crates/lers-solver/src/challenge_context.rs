use lers_proto::{ChallengeToken, Dns01TxtValue, JwkThumbprint, KeyAuthorization, SubjectId};

/// All inputs needed to solve one challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChallengeContext {
    subject: SubjectId,
    token: ChallengeToken,
    key_authorization: KeyAuthorization,
}

impl ChallengeContext {
    /// Creates a context from the identifier, challenge token and account public key thumbprint.
    ///
    /// The key authorization is built internally, so it always matches the token.
    #[must_use]
    pub fn new(subject: SubjectId, token: ChallengeToken, thumbprint: &JwkThumbprint) -> Self {
        let key_authorization = KeyAuthorization::new(&token, thumbprint);
        Self {
            subject,
            token,
            key_authorization,
        }
    }

    /// Returns the identifier being validated.
    #[must_use]
    pub fn subject(&self) -> &SubjectId {
        &self.subject
    }

    /// Returns the challenge token issued by the CA.
    #[must_use]
    pub fn token(&self) -> &ChallengeToken {
        &self.token
    }

    /// Returns the key authorization (the HTTP-01 response body).
    #[must_use]
    pub fn key_authorization(&self) -> &KeyAuthorization {
        &self.key_authorization
    }

    /// Returns the TXT value to publish for DNS-01.
    #[must_use]
    pub fn dns01_txt_value(&self) -> Dns01TxtValue {
        lers_crypto::dns01_txt_value(&self.key_authorization)
    }

    /// Returns the SHA-256 digest for the TLS-ALPN-01 acmeIdentifier extension.
    #[must_use]
    pub fn tls_alpn01_digest(&self) -> [u8; 32] {
        lers_crypto::tls_alpn01_digest(&self.key_authorization)
    }
}
