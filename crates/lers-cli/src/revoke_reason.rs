use clap::ValueEnum;
use lers_proto::RevocationReason;

/// Revocation reasons selectable on the command line (RFC 5280 §5.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum RevokeReason {
    /// No reason given.
    Unspecified,
    /// The private key was compromised.
    KeyCompromise,
    /// The subject's information changed.
    AffiliationChanged,
    /// Replaced by a new certificate.
    Superseded,
    /// Operations have ceased.
    CessationOfOperation,
}

impl From<RevokeReason> for RevocationReason {
    fn from(reason: RevokeReason) -> Self {
        match reason {
            RevokeReason::Unspecified => Self::Unspecified,
            RevokeReason::KeyCompromise => Self::KeyCompromise,
            RevokeReason::AffiliationChanged => Self::AffiliationChanged,
            RevokeReason::Superseded => Self::Superseded,
            RevokeReason::CessationOfOperation => Self::CessationOfOperation,
        }
    }
}
