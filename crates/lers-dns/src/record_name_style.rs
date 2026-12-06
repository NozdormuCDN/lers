use lers_proto::Fqdn;

/// How the API of a DNS provider writes the name of a record.
///
/// ```
/// use lers_dns::RecordNameStyle;
/// use lers_proto::Fqdn;
///
/// let name = Fqdn::try_new("_acme-challenge.www.example.com")?;
/// let zone = Fqdn::try_new("example.com")?;
/// let relative = RecordNameStyle::RelativeToZone { apex_marker: "@" };
/// assert_eq!(
///     relative.record_name(&name, Some(&zone)).as_deref(),
///     Some("_acme-challenge.www")
/// );
/// assert_eq!(relative.record_name(&zone, Some(&zone)).as_deref(), Some("@"));
/// assert_eq!(
///     RecordNameStyle::FullFqdn.record_name(&name, None).as_deref(),
///     Some("_acme-challenge.www.example.com")
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordNameStyle {
    /// The full name without the trailing dot, such as `_acme-challenge.example.com`.
    FullFqdn,
    /// The full name with the trailing dot, such as `_acme-challenge.example.com.`.
    FqdnWithTrailingDot,
    /// The name relative to the apex of the zone, such as `_acme-challenge` in `example.com`.
    RelativeToZone {
        /// Name of the apex itself, such as `@`.
        apex_marker: &'static str,
    },
}

impl RecordNameStyle {
    /// Writes the name of the record `fqdn` in this style. `zone_apex` is the apex of the zone
    /// that holds the record, which only [`RelativeToZone`](Self::RelativeToZone) needs.
    ///
    /// Returns `None` if the style needs the apex and `zone_apex` is `None`, or if `fqdn` is not
    /// in the zone.
    #[must_use]
    pub fn record_name(self, fqdn: &Fqdn, zone_apex: Option<&Fqdn>) -> Option<String> {
        match self {
            Self::FullFqdn => Some(fqdn.without_trailing_dot().to_owned()),
            Self::FqdnWithTrailingDot => Some(fqdn.as_str().to_owned()),
            Self::RelativeToZone { apex_marker } => {
                let apex = zone_apex?;
                if fqdn == apex {
                    return Some(apex_marker.to_owned());
                }
                fqdn.as_str()
                    .strip_suffix(apex.as_str())?
                    .strip_suffix('.')
                    .filter(|relative| !relative.is_empty())
                    .map(str::to_owned)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fqdn(name: &str) -> Fqdn {
        Fqdn::try_new(name).expect("test FQDN must be valid")
    }

    #[test]
    fn full_names_keep_or_drop_the_trailing_dot() {
        let name = fqdn("_acme-challenge.example.com");
        assert_eq!(
            RecordNameStyle::FullFqdn
                .record_name(&name, None)
                .as_deref(),
            Some("_acme-challenge.example.com")
        );
        assert_eq!(
            RecordNameStyle::FqdnWithTrailingDot
                .record_name(&name, None)
                .as_deref(),
            Some("_acme-challenge.example.com.")
        );
    }

    #[test]
    fn relative_names_need_a_zone_that_holds_the_record() {
        let style = RecordNameStyle::RelativeToZone { apex_marker: "@" };
        let zone = fqdn("example.com");
        assert_eq!(
            style
                .record_name(&fqdn("_acme-challenge.www.example.com"), Some(&zone))
                .as_deref(),
            Some("_acme-challenge.www")
        );
        assert_eq!(style.record_name(&zone, Some(&zone)).as_deref(), Some("@"));
        assert_eq!(
            style.record_name(&fqdn("notexample.com"), Some(&zone)),
            None
        );
        assert_eq!(style.record_name(&fqdn("example.org"), Some(&zone)), None);
        assert_eq!(style.record_name(&zone, None), None);
    }
}
