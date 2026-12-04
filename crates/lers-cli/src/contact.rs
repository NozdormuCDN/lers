use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use lers_proto::DnsName;
use serde::Deserialize;
use thiserror::Error;
use url::Url;

/// Account contact email, normalized to a `mailto:` URL.
///
/// Accepts `ops@example.com` or `mailto:ops@example.com`. Rejects multiple recipients and `?`
/// header fields, which the CA would reject (RFC 8555 §7.3).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct Contact(Url);

/// Invalid contact email.
#[derive(Debug, Error)]
#[error("`{input}` is not a valid contact email: {reason}")]
pub(crate) struct ContactError {
    input: String,
    reason: &'static str,
}

impl Contact {
    /// The `mailto:` URL.
    pub(crate) fn url(&self) -> &Url {
        &self.0
    }
}

impl FromStr for Contact {
    type Err = ContactError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let error = |reason| ContactError {
            input: input.to_owned(),
            reason,
        };
        let address = input.strip_prefix("mailto:").unwrap_or(input);
        let Some((local, domain)) = address.rsplit_once('@') else {
            return Err(error("missing `@`"));
        };
        let local_is_valid = !local.is_empty()
            && local
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && !b",;:<>\"()[]\\?&%@".contains(&byte));
        if !local_is_valid {
            return Err(error("local part contains disallowed characters"));
        }
        let domain = DnsName::try_new(domain).map_err(|_| error("invalid domain part"))?;
        if domain.is_wildcard() {
            return Err(error("domain part must not be a wildcard"));
        }
        Url::parse(&format!("mailto:{local}@{domain}"))
            .map(Self)
            .map_err(|_| error("cannot build a mailto URL"))
    }
}

impl TryFrom<String> for Contact {
    type Error = ContactError;

    fn try_from(input: String) -> Result<Self, Self::Error> {
        input.parse()
    }
}

impl Display for Contact {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_and_mailto_forms_normalize_to_the_same_url() {
        let plain: Result<Contact, _> = "ops@example.com".parse();
        let mailto: Result<Contact, _> = "mailto:ops@example.com".parse();
        assert_eq!(
            plain.as_ref().ok().map(ToString::to_string),
            Some("mailto:ops@example.com".to_owned())
        );
        assert_eq!(plain.ok(), mailto.ok());
    }

    #[test]
    fn idn_domains_are_converted_to_ascii() {
        let contact: Result<Contact, _> = "admin@例え.jp".parse();
        assert_eq!(
            contact.ok().map(|contact| contact.to_string()),
            Some("mailto:admin@xn--r8jz45g.jp".to_owned())
        );
    }

    #[test]
    fn multiple_recipients_and_header_fields_are_rejected() {
        for input in [
            "ops",
            "@example.com",
            "a@example.com,b@example.com",
            "ops@example.com?subject=hi",
            "o ps@example.com",
            "ops@*.example.com",
        ] {
            assert!(input.parse::<Contact>().is_err(), "{input}");
        }
    }
}
