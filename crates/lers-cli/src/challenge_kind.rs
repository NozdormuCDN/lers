use clap::ValueEnum;
use lers_proto::{ChallengeType, SubjectId};
use serde::Deserialize;
use thiserror::Error;

/// Challenge type used to validate a certificate's subjects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Deserialize)]
pub(crate) enum ChallengeKind {
    /// HTTP-01: serve `/.well-known/acme-challenge/` on port 80.
    #[value(name = "http")]
    #[serde(rename = "http-01", alias = "http")]
    Http01,
    /// TLS-ALPN-01: answer with the `acme-tls/1` protocol on port 443.
    #[value(name = "alpn")]
    #[serde(rename = "tls-alpn-01", alias = "alpn")]
    TlsAlpn01,
    /// DNS-01: publish an `_acme-challenge` TXT record; supports wildcards.
    #[value(name = "dns")]
    #[serde(rename = "dns-01", alias = "dns")]
    Dns01,
}

/// The challenge type does not fit the certificate subjects or the DNS provider setting.
#[derive(Debug, Error)]
pub(crate) enum ChallengeMismatch {
    /// Wildcards can only be validated with dns-01: the CA/Browser Forum Baseline Requirements
    /// (§3.2.2.4) do not allow the HTTP-01 or TLS-ALPN-01 methods for wildcard domain names.
    #[error("wildcard `{0}` can only be validated with dns-01")]
    WildcardRequiresDns(SubjectId),
    /// IP addresses cannot be validated with dns-01 (RFC 8738 §7).
    #[error("IP address `{0}` cannot be validated with dns-01; use http-01 or tls-alpn-01")]
    IpRequiresHttpOrAlpn(SubjectId),
    /// Only dns-01 needs a DNS provider.
    #[error("only dns-01 needs a DNS provider, but the challenge type is {0}")]
    UnusedDnsProvider(ChallengeType),
}

impl ChallengeKind {
    /// The corresponding ACME challenge type.
    pub(crate) fn challenge_type(self) -> ChallengeType {
        match self {
            Self::Http01 => ChallengeType::Http01,
            Self::TlsAlpn01 => ChallengeType::TlsAlpn01,
            Self::Dns01 => ChallengeType::Dns01,
        }
    }

    /// Checks that every subject can be validated with this challenge type.
    pub(crate) fn check_subjects<'s>(
        self,
        subjects: impl IntoIterator<Item = &'s SubjectId>,
    ) -> Result<(), ChallengeMismatch> {
        for subject in subjects {
            match self {
                Self::Http01 | Self::TlsAlpn01 if subject.is_wildcard() => {
                    return Err(ChallengeMismatch::WildcardRequiresDns(subject.clone()));
                }
                Self::Dns01 if matches!(subject, SubjectId::Ip(_)) => {
                    return Err(ChallengeMismatch::IpRequiresHttpOrAlpn(subject.clone()));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Checks that no DNS provider is given when none is needed.
    pub(crate) fn check_dns_provider(self, has_provider: bool) -> Result<(), ChallengeMismatch> {
        if has_provider && self != Self::Dns01 {
            return Err(ChallengeMismatch::UnusedDnsProvider(self.challenge_type()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subjects(names: &[&str]) -> Vec<SubjectId> {
        names
            .iter()
            .filter_map(|name| SubjectId::try_new(name).ok())
            .collect()
    }

    #[test]
    fn wildcards_require_dns_and_ips_forbid_it() {
        let wildcard = subjects(&["example.com", "*.example.com"]);
        assert!(matches!(
            ChallengeKind::Http01.check_subjects(&wildcard),
            Err(ChallengeMismatch::WildcardRequiresDns(_))
        ));
        assert!(ChallengeKind::Dns01.check_subjects(&wildcard).is_ok());

        let ip = subjects(&["192.0.2.10"]);
        assert!(matches!(
            ChallengeKind::Dns01.check_subjects(&ip),
            Err(ChallengeMismatch::IpRequiresHttpOrAlpn(_))
        ));
        assert!(ChallengeKind::TlsAlpn01.check_subjects(&ip).is_ok());
    }

    #[test]
    fn only_dns_accepts_a_provider() {
        assert!(ChallengeKind::Dns01.check_dns_provider(true).is_ok());
        assert!(ChallengeKind::Http01.check_dns_provider(false).is_ok());
        assert!(matches!(
            ChallengeKind::TlsAlpn01.check_dns_provider(true),
            Err(ChallengeMismatch::UnusedDnsProvider(
                ChallengeType::TlsAlpn01
            ))
        ));
    }
}
