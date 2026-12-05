//! Text formatting for the terminal.

use std::error::Error;
use std::io::{self, Write};

use lers_core::{PlannedAction, RenewalDecision, RenewalPlan, RenewalReason, RenewalTrigger};
use lers_proto::{AccountStatus, AriCertId, RenewalInfo, SubjectId};
use lers_storage::{CertMetadata, RenewalState};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Formats a time as RFC 3339 in whole seconds, falling back to `Display` when that fails (year
/// out of range).
pub(crate) fn rfc3339(at: OffsetDateTime) -> String {
    let at = at.replace_nanosecond(0).unwrap_or(at);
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
        RenewalReason::SubjectsChanged => "subjects changed",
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

/// One-line description of what a renewal check found.
pub(crate) fn plan(plan: &RenewalPlan) -> String {
    match plan.action() {
        PlannedAction::Issue => "not stored; issue now".to_owned(),
        PlannedAction::RenewNow { reason: why } => format!("renew now ({})", reason(why)),
        PlannedAction::RenewAt { at, reason: why } => {
            format!("renew after {} ({})", rfc3339(at), reason(why))
        }
        PlannedAction::BackingOff { until } => backing_off(until, plan.state()),
        _ => "unknown renewal action".to_owned(),
    }
}

/// One-line description of when a stored certificate is renewed, from the renewal decision and
/// the renewal state saved for the certificate: a due certificate waits while earlier failures
/// delay the next attempt, as it does in `lers cert renew`.
pub(crate) fn stored_decision(
    decision: &RenewalDecision,
    state: Option<&RenewalState>,
    now: OffsetDateTime,
) -> String {
    if let RenewalDecision::RenewNow { .. } = decision
        && let Some(state) = state
        && let Some(until) = state.retry_at
        && until > now
    {
        return backing_off(until, state);
    }
    self::decision(decision)
}

/// Describes a due renewal whose next attempt waits until `until` because of earlier failures.
fn backing_off(until: OffsetDateTime, state: &RenewalState) -> String {
    format!(
        "due; next attempt after {} ({} failed {}{})",
        rfc3339(until),
        state.failures,
        if state.failures == 1 {
            "attempt"
        } else {
            "attempts"
        },
        if state.retry_at_from_ca {
            ", the CA asked to wait"
        } else {
            ""
        }
    )
}

/// Writes the CA's ARI suggested window and the URL that explains it.
pub(crate) fn renewal_info(out: &mut impl Write, info: &RenewalInfo) -> io::Result<()> {
    let window = info.suggested_window;
    let validity = if window.end > window.start {
        ""
    } else {
        " (invalid: it does not end after it starts)"
    };
    writeln!(
        out,
        "  ARI window     {} to {}{validity}",
        rfc3339(window.start),
        rfc3339(window.end)
    )?;
    if let Some(url) = &info.explanation_url {
        writeln!(out, "  ARI details    {url}")?;
    }
    Ok(())
}

/// Writes what the renewal state saved for a stored certificate holds: the CA's ARI window and
/// when it is fetched again, and the last failed renewal.
pub(crate) fn renewal_state(out: &mut impl Write, state: Option<&RenewalState>) -> io::Result<()> {
    match state.and_then(|state| state.renewal_info.as_ref()) {
        Some(info) => renewal_info(out, info)?,
        None => writeln!(out, "  ARI window     none saved")?,
    }
    let Some(state) = state else {
        return Ok(());
    };
    if let Some(next_fetch) = state.next_renewal_info_fetch {
        let failures = match state.renewal_info_failures {
            0 => String::new(),
            1 => " (after 1 failed fetch)".to_owned(),
            failures => format!(" (after {failures} failed fetches)"),
        };
        writeln!(out, "  ARI next fetch {}{failures}", rfc3339(next_fetch))?;
    }
    if let Some(failure) = &state.last_failure {
        writeln!(
            out,
            "  Last failure   {}: {}",
            rfc3339(failure.at),
            failure.message
        )?;
    }
    Ok(())
}

/// Why a renewal was started.
pub(crate) fn trigger(trigger: RenewalTrigger) -> &'static str {
    match trigger {
        RenewalTrigger::Missing => "certificate missing",
        RenewalTrigger::Due(why) => reason(why),
        RenewalTrigger::Forced => "forced",
        _ => "other reason",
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

/// Renders an error and its causes on one line.
pub(crate) fn error_chain(error: &dyn Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

/// Writes the metadata of one certificate and, as `renewal`, when it is renewed.
pub(crate) fn certificate(
    out: &mut impl Write,
    label: &str,
    metadata: &CertMetadata,
    renewal: &str,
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
    writeln!(out, "  Renewal        {renewal}")
}
