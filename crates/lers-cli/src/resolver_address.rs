use std::fmt::{self, Display, Formatter};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use serde::Deserialize;
use thiserror::Error;

/// Port used when the address names none.
const DNS_PORT: u16 = 53;

/// Address of a recursive DNS resolver: an IP address with an optional port, 53 by default. An
/// IPv6 address with a port is written in brackets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct ResolverAddress(SocketAddr);

/// The text is not an IP address with an optional port.
#[derive(Debug, Error, PartialEq, Eq)]
#[error(
    "`{0}` is not an IP address with an optional port from 1 to 65535, such as `192.0.2.53` or \
     `[2001:db8::53]:53`"
)]
pub(crate) struct InvalidResolverAddress(String);

impl ResolverAddress {
    /// The socket address.
    pub(crate) fn get(self) -> SocketAddr {
        self.0
    }
}

impl FromStr for ResolverAddress {
    type Err = InvalidResolverAddress;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let address = if let Ok(address) = text.parse::<SocketAddr>() {
            address
        } else if let Ok(ip) = text.parse::<IpAddr>() {
            SocketAddr::new(ip, DNS_PORT)
        } else if let Some(ip) = text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .and_then(|ip| ip.parse::<Ipv6Addr>().ok())
        {
            SocketAddr::new(IpAddr::V6(ip), DNS_PORT)
        } else {
            return Err(InvalidResolverAddress(text.to_owned()));
        };
        if address.port() == 0 {
            return Err(InvalidResolverAddress(text.to_owned()));
        }
        Ok(Self(address))
    }
}

impl TryFrom<String> for ResolverAddress {
    type Error = InvalidResolverAddress;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl Display for ResolverAddress {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Result<String, InvalidResolverAddress> {
        text.parse::<ResolverAddress>()
            .map(|address| address.to_string())
    }

    #[test]
    fn addresses_take_an_optional_port() {
        assert_eq!(parsed("192.0.2.53"), Ok("192.0.2.53:53".to_owned()));
        assert_eq!(parsed("192.0.2.53:5353"), Ok("192.0.2.53:5353".to_owned()));
        assert_eq!(parsed("2001:db8::53"), Ok("[2001:db8::53]:53".to_owned()));
        assert_eq!(parsed("[2001:db8::53]"), Ok("[2001:db8::53]:53".to_owned()));
        assert_eq!(
            parsed("[2001:db8::53]:5353"),
            Ok("[2001:db8::53]:5353".to_owned())
        );
    }

    #[test]
    fn host_names_and_bad_ports_are_rejected() {
        for text in [
            "dns.example.com",
            "dns.example.com:53",
            "192.0.2.53:0",
            "192.0.2.53:65536",
            "[192.0.2.53]",
            "",
        ] {
            assert_eq!(
                parsed(text),
                Err(InvalidResolverAddress(text.to_owned())),
                "{text}"
            );
        }
    }
}
