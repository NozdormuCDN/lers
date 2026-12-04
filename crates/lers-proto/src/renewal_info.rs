use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use url::Url;

/// ARI renewal suggestion (RFC 9773 §4.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RenewalInfo {
    /// Renewal window suggested by the CA.
    pub suggested_window: SuggestedWindow,
    /// URL of a page that explains the suggestion, for example a mass revocation event.
    #[serde(
        rename = "explanationURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub explanation_url: Option<Url>,
}

/// Renewal window suggested by the CA; RFC 9773 requires `start` to be earlier than `end`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SuggestedWindow {
    /// Start of the window.
    #[serde(with = "time::serde::rfc3339")]
    pub start: OffsetDateTime,
    /// End of the window.
    #[serde(with = "time::serde::rfc3339")]
    pub end: OffsetDateTime,
}

impl SuggestedWindow {
    /// Returns whether the given instant is at or past the start of the suggested window.
    #[must_use]
    pub fn has_opened(&self, now: OffsetDateTime) -> bool {
        now >= self.start
    }
}
