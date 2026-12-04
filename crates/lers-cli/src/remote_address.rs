use std::fmt::{self, Display, Formatter};
use std::net::Ipv6Addr;
use std::num::NonZeroU16;
use std::str::FromStr;

use rustls_pki_types::{IpAddr, ServerName};
use thiserror::Error;

/// Port used when the address names none.
const DEFAULT_PORT: NonZeroU16 = NonZeroU16::new(443).unwrap();

/// Address of a TLS server: `HOST[:PORT]`, where an IPv6 host with a port is written in brackets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RemoteAddress {
    server_name: ServerName<'static>,
    port: NonZeroU16,
}

/// The text is not a valid `HOST[:PORT]`.
#[derive(Debug, Error, PartialEq, Eq)]
pub(crate) enum InvalidRemoteAddress {
    /// The host is neither a DNS name nor an IP address.
    #[error("`{0}` is neither a DNS name nor an IP address")]
    Host(String),
    /// The port is not a number from 1 to 65535.
    #[error("`{0}` is not a port number from 1 to 65535")]
    Port(String),
    /// An IPv6 address in brackets is malformed.
    #[error("expected `[IPv6]` or `[IPv6]:PORT`, such as `[2001:db8::1]:443`")]
    Bracketed,
}

impl RemoteAddress {
    /// Name for SNI and certificate verification; IP addresses are verified but not sent as SNI.
    pub(crate) fn server_name(&self) -> ServerName<'static> {
        self.server_name.clone()
    }

    /// Host and port to connect to; a DNS name is resolved by the system.
    pub(crate) fn connect_target(&self) -> (String, u16) {
        (self.server_name.to_str().into_owned(), self.port.get())
    }
}

impl FromStr for RemoteAddress {
    type Err = InvalidRemoteAddress;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (host, port) = split_host_port(text)?;
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| InvalidRemoteAddress::Host(host.to_owned()))?;
        Ok(Self { server_name, port })
    }
}

impl Display for RemoteAddress {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let host = self.server_name.to_str();
        match self.server_name {
            ServerName::IpAddress(IpAddr::V6(_)) => write!(f, "[{host}]:{}", self.port),
            _ => write!(f, "{host}:{}", self.port),
        }
    }
}

fn split_host_port(text: &str) -> Result<(&str, NonZeroU16), InvalidRemoteAddress> {
    if let Some(rest) = text.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or(InvalidRemoteAddress::Bracketed)?;
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(InvalidRemoteAddress::Bracketed);
        }
        let port = match after {
            "" => DEFAULT_PORT,
            _ => parse_port(
                after
                    .strip_prefix(':')
                    .ok_or(InvalidRemoteAddress::Bracketed)?,
            )?,
        };
        return Ok((host, port));
    }
    // An IPv6 address without brackets has several colons and cannot carry a port.
    if text.parse::<Ipv6Addr>().is_ok() {
        return Ok((text, DEFAULT_PORT));
    }
    match text.rsplit_once(':') {
        Some((host, port)) => Ok((host, parse_port(port)?)),
        None => Ok((text, DEFAULT_PORT)),
    }
}

fn parse_port(text: &str) -> Result<NonZeroU16, InvalidRemoteAddress> {
    text.parse()
        .map_err(|_| InvalidRemoteAddress::Port(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Result<(String, u16, String), InvalidRemoteAddress> {
        let address: RemoteAddress = text.parse()?;
        let (host, port) = address.connect_target();
        Ok((host, port, address.to_string()))
    }

    fn expected(host: &str, port: u16, display: &str) -> (String, u16, String) {
        (host.to_owned(), port, display.to_owned())
    }

    #[test]
    fn hosts_take_an_optional_port() {
        assert_eq!(
            parsed("example.com"),
            Ok(expected("example.com", 443, "example.com:443"))
        );
        assert_eq!(
            parsed("example.com:8443"),
            Ok(expected("example.com", 8443, "example.com:8443"))
        );
        assert_eq!(
            parsed("192.0.2.1:853"),
            Ok(expected("192.0.2.1", 853, "192.0.2.1:853"))
        );
        assert_eq!(
            parsed("[2001:db8::1]:8443"),
            Ok(expected("2001:db8::1", 8443, "[2001:db8::1]:8443"))
        );
        assert_eq!(
            parsed("[2001:db8::1]"),
            Ok(expected("2001:db8::1", 443, "[2001:db8::1]:443"))
        );
        assert_eq!(
            parsed("2001:db8::1"),
            Ok(expected("2001:db8::1", 443, "[2001:db8::1]:443"))
        );
    }

    #[test]
    fn malformed_addresses_are_rejected() {
        assert_eq!(
            parsed("example.com:0"),
            Err(InvalidRemoteAddress::Port("0".to_owned()))
        );
        assert_eq!(
            parsed("example.com:"),
            Err(InvalidRemoteAddress::Port(String::new()))
        );
        assert_eq!(
            parsed("example.com:https"),
            Err(InvalidRemoteAddress::Port("https".to_owned()))
        );
        assert_eq!(
            parsed("exa mple.com"),
            Err(InvalidRemoteAddress::Host("exa mple.com".to_owned()))
        );
        assert_eq!(parsed("[2001:db8::1"), Err(InvalidRemoteAddress::Bracketed));
        assert_eq!(
            parsed("[2001:db8::1]8443"),
            Err(InvalidRemoteAddress::Bracketed)
        );
        assert_eq!(
            parsed("[example.com]"),
            Err(InvalidRemoteAddress::Bracketed)
        );
    }
}
