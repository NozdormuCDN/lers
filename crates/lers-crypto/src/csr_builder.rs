use std::fmt::{self, Debug, Formatter};

use lers_proto::{SubjectId, base64url};
use rcgen::string::Ia5String;
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, PKCS_ED25519, PKCS_RSA_SHA256, SanType, SignatureAlgorithm,
};
use rustls_pki_types::PrivatePkcs8KeyDer;
use zeroize::Zeroizing;

use crate::crypto_error::CryptoError;
use crate::key_algorithm::KeyAlgorithm;
#[cfg(feature = "ml-dsa")]
use crate::ml_dsa;
use crate::private_key_material::PrivateKeyMaterial;

/// OID of the TLS Feature extension (RFC 7633), used to request OCSP Must-Staple.
const TLS_FEATURE_OID: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 24];
/// DER encoding of `TLSFeatures ::= SEQUENCE { INTEGER 5 (status_request) }`.
const MUST_STAPLE_VALUE: [u8; 5] = [0x30, 0x03, 0x02, 0x01, 0x05];
/// Maximum length of an X.520 `CommonName`.
const MAX_COMMON_NAME_LEN: usize = 64;

/// Whether the CSR requests OCSP Must-Staple (RFC 7633).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum MustStaple {
    /// Not requested (the default).
    #[default]
    Disabled,
    /// Requested through the `status_request` TLS Feature extension.
    Enabled,
}

/// Source of the private key used by the CSR.
enum CsrKey {
    Generate(KeyAlgorithm),
    Existing(PrivateKeyMaterial),
}

/// Type-safe CSR builder.
///
/// The builder can only be created with at least one identifier, so a CSR without any SAN cannot
/// be expressed. Duplicate identifiers are removed at build time, keeping the order of first
/// appearance. By default every CSR gets a freshly generated private key of
/// [`KeyAlgorithm::CERTIFICATE_DEFAULT`] (ECDSA P-384).
pub struct CsrBuilder {
    subjects: Vec<SubjectId>,
    must_staple: MustStaple,
    key: CsrKey,
}

impl CsrBuilder {
    /// Creates a builder with the first identifier, which is also the `CommonName` candidate.
    #[must_use]
    pub fn new(first_subject: SubjectId) -> Self {
        Self {
            subjects: vec![first_subject],
            must_staple: MustStaple::Disabled,
            key: CsrKey::Generate(KeyAlgorithm::CERTIFICATE_DEFAULT),
        }
    }

    /// Adds a SAN identifier.
    #[must_use]
    pub fn subject(mut self, subject: SubjectId) -> Self {
        self.subjects.push(subject);
        self
    }

    /// Adds several SAN identifiers.
    #[must_use]
    pub fn subjects(mut self, subjects: impl IntoIterator<Item = SubjectId>) -> Self {
        self.subjects.extend(subjects);
        self
    }

    /// Sets whether to request OCSP Must-Staple.
    #[must_use]
    pub fn must_staple(mut self, must_staple: MustStaple) -> Self {
        self.must_staple = must_staple;
        self
    }

    /// Uses a newly generated private key of the given algorithm.
    #[must_use]
    pub fn key_algorithm(mut self, algorithm: KeyAlgorithm) -> Self {
        self.key = CsrKey::Generate(algorithm);
        self
    }

    /// Uses the private key supplied by the caller.
    #[must_use]
    pub fn private_key(mut self, key: PrivateKeyMaterial) -> Self {
        self.key = CsrKey::Existing(key);
        self
    }

    /// Iterates over the identifiers added so far (not yet deduplicated).
    pub fn pending_subjects(&self) -> impl Iterator<Item = &SubjectId> + use<'_> {
        self.subjects.iter()
    }

    /// Builds the DER-encoded CSR.
    ///
    /// # Errors
    ///
    /// Returns an error if generating or loading the private key fails, a SAN cannot be
    /// encoded, or signing the CSR fails.
    pub fn build(self) -> Result<Csr, CryptoError> {
        let mut subjects: Vec<SubjectId> = Vec::with_capacity(self.subjects.len());
        for subject in self.subjects {
            if !subjects.contains(&subject) {
                subjects.push(subject);
            }
        }
        let private_key = match self.key {
            CsrKey::Generate(algorithm) => PrivateKeyMaterial::generate(algorithm)?,
            CsrKey::Existing(key) => key,
        };
        let signing_key = csr_signing_key(&private_key)?;

        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        if let Some(first) = subjects.first()
            && let common_name = first.to_string()
            && common_name.len() <= MAX_COMMON_NAME_LEN
        {
            params
                .distinguished_name
                .push(DnType::CommonName, common_name);
        }
        params.subject_alt_names = subjects
            .iter()
            .map(subject_alt_name)
            .collect::<Result<Vec<SanType>, CryptoError>>()?;
        if self.must_staple == MustStaple::Enabled {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    TLS_FEATURE_OID,
                    MUST_STAPLE_VALUE.to_vec(),
                ));
        }
        let request = match &signing_key {
            CsrSigningKey::Rcgen(key_pair) => params.serialize_request(&**key_pair)?,
            #[cfg(feature = "ml-dsa")]
            CsrSigningKey::MlDsa(key) => params.serialize_request(key)?,
        };
        Ok(Csr {
            der: request.der().to_vec(),
            private_key,
        })
    }
}

impl Debug for CsrBuilder {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let key = match &self.key {
            CsrKey::Generate(algorithm) => format!("Generate({algorithm})"),
            CsrKey::Existing(key) => format!("{key:?}"),
        };
        f.debug_struct("CsrBuilder")
            .field("subjects", &self.subjects)
            .field("must_staple", &self.must_staple)
            .field("key", &key)
            .finish()
    }
}

/// A built CSR together with its certificate private key.
#[derive(Debug)]
pub struct Csr {
    der: Vec<u8>,
    private_key: PrivateKeyMaterial,
}

impl Csr {
    /// Returns the DER-encoded CSR.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// Returns the base64url encoding required by the `finalize` request.
    #[must_use]
    pub fn to_base64url(&self) -> String {
        base64url::encode(&self.der)
    }

    /// Returns a reference to the certificate private key.
    #[must_use]
    pub fn private_key(&self) -> &PrivateKeyMaterial {
        &self.private_key
    }

    /// Consumes the CSR and returns the certificate private key.
    ///
    /// This lets the caller persist the key together with the certificate after issuance.
    #[must_use]
    pub fn into_private_key(self) -> PrivateKeyMaterial {
        self.private_key
    }
}

/// Converts an identifier into an X.509 SAN entry.
///
/// DNS names go into dNSName and IP addresses into iPAddress (RFC 8738).
pub(crate) fn subject_alt_name(subject: &SubjectId) -> Result<SanType, CryptoError> {
    match subject {
        SubjectId::Dns(name) => Ok(SanType::DnsName(Ia5String::try_from(name.as_str())?)),
        SubjectId::Ip(ip) => Ok(SanType::IpAddress(*ip)),
        _ => Err(CryptoError::UnsupportedSubject {
            subject: subject.to_string(),
        }),
    }
}

/// A certificate private key, loaded to sign a CSR through rcgen.
enum CsrSigningKey {
    /// Loaded by rcgen, whose copy of the DER is zeroized on drop.
    Rcgen(Zeroizing<KeyPair>),
    /// Loaded by aws-lc-rs, because rcgen cannot load ML-DSA keys.
    #[cfg(feature = "ml-dsa")]
    MlDsa(ml_dsa::CsrSigner),
}

/// Loads private key material to sign a CSR with.
fn csr_signing_key(key: &PrivateKeyMaterial) -> Result<CsrSigningKey, CryptoError> {
    let algorithm: &'static SignatureAlgorithm = match key.algorithm() {
        KeyAlgorithm::EcP256 => &PKCS_ECDSA_P256_SHA256,
        KeyAlgorithm::EcP384 => &PKCS_ECDSA_P384_SHA384,
        KeyAlgorithm::Ed25519 => &PKCS_ED25519,
        KeyAlgorithm::Rsa2048 | KeyAlgorithm::Rsa3072 | KeyAlgorithm::Rsa4096 => &PKCS_RSA_SHA256,
        #[cfg(feature = "ml-dsa")]
        KeyAlgorithm::MlDsa44 | KeyAlgorithm::MlDsa65 | KeyAlgorithm::MlDsa87 => {
            return Ok(CsrSigningKey::MlDsa(ml_dsa::CsrSigner::new(key)?));
        }
    };
    let der = PrivatePkcs8KeyDer::from(key.pkcs8_der());
    Ok(CsrSigningKey::Rcgen(Zeroizing::new(
        KeyPair::from_pkcs8_der_and_sign_algo(&der, algorithm)?,
    )))
}
