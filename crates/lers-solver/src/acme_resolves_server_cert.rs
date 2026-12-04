use std::fmt::{self, Debug, Formatter};
use std::net::IpAddr;
use std::sync::Arc;

use lers_proto::{ACME_TLS_ALPN_PROTOCOL, SubjectId};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::challenge_cert_table::ChallengeCertTable;
use crate::solver_error::SolverError;

/// rustls certificate resolver that serves challenge certificates to ACME validation handshakes.
///
/// All other handshakes are forwarded to the application resolver. Per RFC 8737 §3, the
/// validator's ClientHello offers only `acme-tls/1` via ALPN; only such handshakes consult the
/// challenge certificate table, so ordinary clients never receive a challenge certificate.
pub struct AcmeResolvesServerCert {
    challenges: ChallengeCertTable,
    fallback: Arc<dyn ResolvesServerCert>,
}

impl AcmeResolvesServerCert {
    /// Creates a resolver that forwards non-ACME handshakes to `fallback`.
    ///
    /// For example, `fallback` can be a hot-reloaded application certificate resolver.
    #[must_use]
    pub fn new(fallback: Arc<dyn ResolvesServerCert>) -> Self {
        Self {
            challenges: ChallengeCertTable::default(),
            fallback,
        }
    }

    /// Creates a resolver for a standalone, validation-only listener.
    ///
    /// Non-ACME handshakes never get a certificate.
    #[must_use]
    pub fn standalone() -> Self {
        Self::new(Arc::new(NoCertificate))
    }

    pub(crate) fn challenge_table(&self) -> ChallengeCertTable {
        self.challenges.clone()
    }
}

impl ResolvesServerCert for AcmeResolvesServerCert {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if offers_only_acme_tls(&client_hello) {
            let server_name = client_hello.server_name()?.to_ascii_lowercase();
            return self.challenges.get(&server_name);
        }
        self.fallback.resolve(client_hello)
    }
}

impl Debug for AcmeResolvesServerCert {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcmeResolvesServerCert")
            .field("fallback", &self.fallback)
            .finish_non_exhaustive()
    }
}

/// Builds a rustls server config that serves both TLS-ALPN-01 validation and application traffic.
///
/// The config uses the aws-lc-rs backend. `application_protocols` are the application ALPN
/// protocols (such as `h2` and `http/1.1`), and `acme-tls/1` is appended last: ordinary clients
/// negotiate an application protocol by server preference, and only validators that offer just
/// `acme-tls/1` negotiate it.
///
/// # Errors
///
/// Returns [`SolverError::Tls`] if rustls rejects the protocol version combination.
pub fn alpn_server_config(
    resolver: Arc<AcmeResolvesServerCert>,
    application_protocols: &[&[u8]],
) -> Result<ServerConfig, SolverError> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = application_protocols
        .iter()
        .copied()
        .filter(|protocol| *protocol != ACME_TLS_ALPN_PROTOCOL)
        .chain([ACME_TLS_ALPN_PROTOCOL])
        .map(<[u8]>::to_vec)
        .collect();
    Ok(config)
}

/// Returns the SNI that an identifier maps to in a TLS-ALPN-01 handshake.
///
/// Domain names are used as is. IP addresses cannot appear in SNI, so the reverse DNS name is
/// used instead, per RFC 8738 §6.
pub(crate) fn server_name_for(subject: &SubjectId) -> Option<String> {
    match subject {
        SubjectId::Dns(name) => Some(name.as_str().to_owned()),
        SubjectId::Ip(ip) => Some(reverse_dns_name(*ip)),
        _ => None,
    }
}

fn offers_only_acme_tls(client_hello: &ClientHello<'_>) -> bool {
    client_hello.alpn().is_some_and(|mut protocols| {
        protocols.next() == Some(ACME_TLS_ALPN_PROTOCOL) && protocols.next().is_none()
    })
}

fn reverse_dns_name(ip: IpAddr) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(ip) => {
            let mut name = String::with_capacity(72);
            for byte in ip.octets().into_iter().rev() {
                for nibble in [byte & 0x0f, byte >> 4] {
                    name.push(char::from(HEX_DIGITS[usize::from(nibble)]));
                    name.push('.');
                }
            }
            name.push_str("ip6.arpa");
            name
        }
    }
}

#[derive(Debug)]
struct NoCertificate;

impl ResolvesServerCert for NoCertificate {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_dns_names_follow_rfc_8738() {
        assert_eq!(
            reverse_dns_name(IpAddr::from([192, 0, 2, 1])),
            "1.2.0.192.in-addr.arpa"
        );
        let ip: IpAddr = "2001:db8::1".parse().expect("IPv6 address must be valid");
        assert_eq!(
            reverse_dns_name(ip),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
    }
}
