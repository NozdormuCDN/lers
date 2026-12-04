use clap::ValueEnum;
use lers_crypto::KeyAlgorithm;

/// Key algorithms selectable on the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum KeyType {
    /// ECDSA P-256 (default for account keys).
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
}

impl KeyType {
    /// Default for account keys; mirrors [`KeyAlgorithm::ACCOUNT_DEFAULT`].
    pub(crate) const ACCOUNT_DEFAULT: Self = Self::EcP256;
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
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::ValueEnum;

    use super::*;

    #[test]
    fn value_names_match_the_config_file_spelling() {
        for key_type in KeyType::value_variants() {
            let name = key_type
                .to_possible_value()
                .map(|value| value.get_name().to_owned());
            assert_eq!(name, Some(KeyAlgorithm::from(*key_type).to_string()));
        }
    }

    #[test]
    fn every_library_algorithm_is_selectable() {
        let selectable: Vec<KeyAlgorithm> = KeyType::value_variants()
            .iter()
            .copied()
            .map(KeyAlgorithm::from)
            .collect();
        assert_eq!(selectable, KeyAlgorithm::all());
    }

    #[test]
    fn defaults_match_the_library() {
        assert_eq!(
            KeyAlgorithm::from(KeyType::ACCOUNT_DEFAULT),
            KeyAlgorithm::ACCOUNT_DEFAULT
        );
        assert_eq!(
            KeyAlgorithm::from(KeyType::CERTIFICATE_DEFAULT),
            KeyAlgorithm::CERTIFICATE_DEFAULT
        );
    }
}
