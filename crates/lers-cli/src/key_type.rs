use clap::ValueEnum;
use lers_crypto::KeyAlgorithm;

/// Certificate key algorithms selectable on the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum KeyType {
    /// ECDSA P-256.
    #[value(name = "ec-p256")]
    EcP256,
    /// ECDSA P-384 (default for certificate keys).
    #[value(name = "ec-p384")]
    EcP384,
    /// Ed25519.
    #[value(name = "ed25519")]
    Ed25519,
    /// RSA 2048.
    #[value(name = "rsa2048")]
    Rsa2048,
    /// RSA 3072 (recommended when RSA is required).
    #[value(name = "rsa3072")]
    Rsa3072,
    /// RSA 4096.
    #[value(name = "rsa4096")]
    Rsa4096,
    /// ML-DSA-44 (FIPS 204).
    #[cfg(feature = "ml-dsa")]
    #[value(name = "ml-dsa-44")]
    MlDsa44,
    /// ML-DSA-65 (FIPS 204).
    #[cfg(feature = "ml-dsa")]
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    /// ML-DSA-87 (FIPS 204).
    #[cfg(feature = "ml-dsa")]
    #[value(name = "ml-dsa-87")]
    MlDsa87,
}

impl KeyType {
    /// Default for certificate keys; mirrors [`KeyAlgorithm::CERTIFICATE_DEFAULT`].
    pub(crate) const CERTIFICATE_DEFAULT: Self = Self::EcP384;
}

impl From<KeyType> for KeyAlgorithm {
    fn from(key_type: KeyType) -> Self {
        match key_type {
            KeyType::EcP256 => Self::EcP256,
            KeyType::EcP384 => Self::EcP384,
            KeyType::Ed25519 => Self::Ed25519,
            KeyType::Rsa2048 => Self::Rsa2048,
            KeyType::Rsa3072 => Self::Rsa3072,
            KeyType::Rsa4096 => Self::Rsa4096,
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa44 => Self::MlDsa44,
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa65 => Self::MlDsa65,
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa87 => Self::MlDsa87,
        }
    }
}

/// Account key algorithms selectable on the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum AccountKeyType {
    /// ECDSA P-256 (default for account keys).
    #[value(name = "ec-p256")]
    EcP256,
    /// ECDSA P-384.
    #[value(name = "ec-p384")]
    EcP384,
    /// Ed25519.
    #[value(name = "ed25519")]
    Ed25519,
    /// RSA 2048.
    #[value(name = "rsa2048")]
    Rsa2048,
    /// RSA 3072.
    #[value(name = "rsa3072")]
    Rsa3072,
    /// RSA 4096.
    #[value(name = "rsa4096")]
    Rsa4096,
    /// ML-DSA-44 (FIPS 204; the CA must accept ML-DSA account keys).
    #[cfg(feature = "ml-dsa")]
    #[value(name = "ml-dsa-44")]
    MlDsa44,
    /// ML-DSA-65 (FIPS 204; the CA must accept ML-DSA account keys).
    #[cfg(feature = "ml-dsa")]
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    /// ML-DSA-87 (FIPS 204; the CA must accept ML-DSA account keys).
    #[cfg(feature = "ml-dsa")]
    #[value(name = "ml-dsa-87")]
    MlDsa87,
}

impl AccountKeyType {
    /// Default for account keys; mirrors [`KeyAlgorithm::ACCOUNT_DEFAULT`].
    pub(crate) const DEFAULT: Self = Self::EcP256;
}

impl From<AccountKeyType> for KeyAlgorithm {
    fn from(key_type: AccountKeyType) -> Self {
        match key_type {
            AccountKeyType::EcP256 => Self::EcP256,
            AccountKeyType::EcP384 => Self::EcP384,
            AccountKeyType::Ed25519 => Self::Ed25519,
            AccountKeyType::Rsa2048 => Self::Rsa2048,
            AccountKeyType::Rsa3072 => Self::Rsa3072,
            AccountKeyType::Rsa4096 => Self::Rsa4096,
            #[cfg(feature = "ml-dsa")]
            AccountKeyType::MlDsa44 => Self::MlDsa44,
            #[cfg(feature = "ml-dsa")]
            AccountKeyType::MlDsa65 => Self::MlDsa65,
            #[cfg(feature = "ml-dsa")]
            AccountKeyType::MlDsa87 => Self::MlDsa87,
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::ValueEnum;

    use super::*;

    /// The command-line name of `value` and the name of the key algorithm it selects.
    fn names<T: ValueEnum + Copy + Into<KeyAlgorithm>>(value: T) -> (Option<String>, String) {
        let name = value
            .to_possible_value()
            .map(|value| value.get_name().to_owned());
        (name, value.into().to_string())
    }

    #[test]
    fn value_names_match_the_config_file_spelling() {
        for &key_type in KeyType::value_variants() {
            let (name, algorithm) = names(key_type);
            assert_eq!(name, Some(algorithm));
        }
        for &key_type in AccountKeyType::value_variants() {
            let (name, algorithm) = names(key_type);
            assert_eq!(name, Some(algorithm));
        }
    }

    #[test]
    fn every_library_algorithm_is_selectable_for_its_purpose() {
        let certificate_keys: Vec<KeyAlgorithm> = KeyType::value_variants()
            .iter()
            .copied()
            .map(KeyAlgorithm::from)
            .collect();
        assert_eq!(certificate_keys, KeyAlgorithm::all());

        let account_keys: Vec<KeyAlgorithm> = AccountKeyType::value_variants()
            .iter()
            .copied()
            .map(KeyAlgorithm::from)
            .collect();
        assert_eq!(account_keys, KeyAlgorithm::all());
    }

    #[test]
    fn defaults_match_the_library() {
        assert_eq!(
            KeyAlgorithm::from(AccountKeyType::DEFAULT),
            KeyAlgorithm::ACCOUNT_DEFAULT
        );
        assert_eq!(
            KeyAlgorithm::from(KeyType::CERTIFICATE_DEFAULT),
            KeyAlgorithm::CERTIFICATE_DEFAULT
        );
    }
}
