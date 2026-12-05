use std::fmt::{self, Display, Formatter};

use lers_proto::Fqdn;

/// What the authoritative name servers of a zone answer for a TXT record, as
/// [`ZoneLocator::check_txt_record`](crate::ZoneLocator::check_txt_record) reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TxtRecordStatus {
    /// Every authoritative name server serves the value.
    Propagated,
    /// An authoritative name server does not serve the value yet.
    Pending {
        /// The first name server, in name order, that does not serve the value.
        nameserver: Fqdn,
        /// The TXT values that this name server serves at the name instead.
        values: Vec<String>,
    },
}

impl Display for TxtRecordStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Propagated => f.write_str("every authoritative name server serves the value"),
            Self::Pending { nameserver, values } if values.is_empty() => {
                write!(
                    f,
                    "name server `{nameserver}` serves no TXT record at the name"
                )
            }
            Self::Pending { nameserver, values } => {
                write!(f, "name server `{nameserver}` serves only other values: ")?;
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "`{value}`")?;
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_names_the_name_server_and_what_it_serves() -> Result<(), lers_proto::ProtoError> {
        let nameserver = Fqdn::try_new("ns1.example.com.")?;
        assert_eq!(
            TxtRecordStatus::Pending {
                nameserver: nameserver.clone(),
                values: Vec::new(),
            }
            .to_string(),
            "name server `ns1.example.com.` serves no TXT record at the name"
        );
        assert_eq!(
            TxtRecordStatus::Pending {
                nameserver,
                values: vec!["first".to_owned(), "second".to_owned()],
            }
            .to_string(),
            "name server `ns1.example.com.` serves only other values: `first`, `second`"
        );
        Ok(())
    }
}
