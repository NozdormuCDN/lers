//! Text formatting for the terminal.

use std::io::{self, Write};

use lers_core::{RenewalDecision, RenewalReason};
use lers_proto::{AccountStatus, AriCertId, SubjectId};
use lers_storage::CertMetadata;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Formats a time as RFC 3339, falling back to `Display` when that fails (year out of range).
pub(crate) fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_else(|_| at.to_string())
}

/// Joins any displayable values with commas; an empty list is shown as `-`.
pub(crate) fn join<T: ToString>(items: impl IntoIterator<Item = T>) -> String {
    let joined = items
        .into_iter()
        .map(|item| item.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if joined.is_empty() {
        "-".to_owned()
    } else {
        joined
    }
}

/// Human-readable name of a renewal reason.
pub(crate) fn reason(reason: RenewalReason) -> &'static str {
    match reason {
        RenewalReason::Expired => "certificate expired",
        RenewalReason::AriWindow => "CA's ARI suggested window",
        RenewalReason::Threshold => "local threshold",
        _ => "other reason",
    }
}

/// One-line description of a renewal decision.
pub(crate) fn decision(decision: &RenewalDecision) -> String {
    match *decision {
        RenewalDecision::RenewNow { reason: why } => format!("renew now ({})", reason(why)),
        RenewalDecision::RenewAt { at, reason: why } => {
            format!("renew after {} ({})", rfc3339(at), reason(why))
        }
        _ => "unknown renewal decision".to_owned(),
    }
}

/// Name of an account status.
pub(crate) fn account_status(status: AccountStatus) -> &'static str {
    match status {
        AccountStatus::Valid => "valid",
        AccountStatus::Deactivated => "deactivated",
        AccountStatus::Revoked => "revoked",
    }
}

/// Writes the metadata and renewal decision of one certificate.
pub(crate) fn certificate(
    out: &mut impl Write,
    label: &str,
    metadata: &CertMetadata,
    renewal: &RenewalDecision,
    now: OffsetDateTime,
) -> io::Result<()> {
    writeln!(out, "{label}")?;
    writeln!(
        out,
        "  Subjects       {}",
        join(metadata.subjects.iter().map(SubjectId::to_string))
    )?;
    writeln!(out, "  Issuer         {}", metadata.issuer)?;
    writeln!(out, "  Valid from     {}", rfc3339(metadata.not_before))?;
    let days_left = metadata.remaining_validity(now).whole_days();
    writeln!(
        out,
        "  Expires        {} ({days_left} {} left)",
        rfc3339(metadata.not_after),
        if days_left == 1 { "day" } else { "days" }
    )?;
    writeln!(out, "  Serial number  {}", metadata.serial_hex)?;
    writeln!(
        out,
        "  ARI ID         {}",
        metadata.ari_cert_id.as_ref().map_or("-", AriCertId::as_str)
    )?;
    writeln!(out, "  Renewal        {}", decision(renewal))
}
