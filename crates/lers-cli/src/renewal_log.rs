//! Logs the progress that the issuer and the renewer report. Callers wrap the work in a span that
//! names the certificate.

use std::error::Error;

use lers_core::{IssueEvent, RenewalEvent, ReplacesOmitted};

use crate::report;

/// Logs the progress of an issuance.
pub(crate) fn log_issue_event(event: &IssueEvent<'_>) {
    match event {
        IssueEvent::ReplacesOmitted {
            reason: ReplacesOmitted::AriUnsupported,
        } => tracing::info!("the CA does not offer ARI; ordering without `replaces`"),
        IssueEvent::ReplacesOmitted {
            reason: ReplacesOmitted::AlreadyReplaced,
        } => tracing::warn!(
            "another order already replaced the certificate; ordering again without `replaces`"
        ),
        IssueEvent::OrderCreated { url, .. } => tracing::info!(order = %url, "order created"),
        IssueEvent::AuthorizationReused { subject } => {
            tracing::info!(%subject, "authorization is still valid; no challenge needed");
        }
        IssueEvent::ChallengeStarted { subject, challenge } => {
            tracing::info!(%subject, %challenge, "setting up the challenge");
        }
        IssueEvent::ChallengeSubmitted { subject, challenge } => {
            tracing::info!(%subject, %challenge, "waiting for the CA to validate");
        }
        IssueEvent::AuthorizationValid { subject } => {
            tracing::info!(%subject, "authorization valid");
        }
        IssueEvent::AuthorizationDeactivated { subject } => {
            tracing::info!(%subject, "deactivated the pending authorization");
        }
        IssueEvent::Finalizing { url } => tracing::info!(order = %url, "finalizing the order"),
        IssueEvent::PreferredChainUnavailable { issuer } => tracing::warn!(
            %issuer,
            "the CA offers no chain from this issuer; keeping its default chain"
        ),
        IssueEvent::CertificateIssued { url } => {
            tracing::info!(%url, "certificate downloaded");
        }
        _ => tracing::debug!(?event, "issuance event"),
    }
}

/// Logs the progress of a renewal check.
pub(crate) fn log_renewal_event(event: &RenewalEvent<'_>) {
    match event {
        RenewalEvent::Published { metadata } => tracing::debug!(
            serial = %metadata.serial_hex,
            "certificate published to its watchers"
        ),
        RenewalEvent::PublishFailed { error } => tracing::warn!(
            error = *error as &dyn Error,
            "the stored certificate cannot be used"
        ),
        RenewalEvent::StateUnreadable { error } => tracing::warn!(
            error = *error as &dyn Error,
            "the saved renewal state is unreadable; starting over"
        ),
        RenewalEvent::StateNotSaved { error } => tracing::warn!(
            error = *error as &dyn Error,
            "failed to save the renewal state; ARI polling and failure backoff restart with the \
             next run"
        ),
        RenewalEvent::RenewBeforeIgnored {
            renew_before,
            lifetime,
        } => tracing::warn!(
            %renew_before,
            %lifetime,
            "the renewal lead time (`--days` or `renew_before_days`) is not shorter than the \
             certificate's lifetime, so the remaining-validity percentage applies instead"
        ),
        RenewalEvent::RenewalInfoFetched {
            renewal_info,
            next_fetch,
        } => tracing::info!(
            window_start = %report::rfc3339(renewal_info.suggested_window.start),
            window_end = %report::rfc3339(renewal_info.suggested_window.end),
            next_fetch = %report::rfc3339(*next_fetch),
            "fetched the CA's ARI suggested window"
        ),
        RenewalEvent::RenewalInfoInvalid { next_fetch } => tracing::warn!(
            next_fetch = %report::rfc3339(*next_fetch),
            "the CA's ARI window ends before it starts; ignoring it"
        ),
        RenewalEvent::RenewalInfoFailed { error, next_fetch } => tracing::warn!(
            error = *error as &dyn Error,
            next_fetch = %report::rfc3339(*next_fetch),
            "failed to fetch the CA's ARI suggested window"
        ),
        RenewalEvent::Renewing { trigger, replaces } => tracing::info!(
            trigger = report::trigger(*trigger),
            replaces = replaces.map_or("-", |cert_id| cert_id.as_str()),
            "renewing the certificate"
        ),
        RenewalEvent::Issue(event) => log_issue_event(event),
        RenewalEvent::Renewed { metadata } => tracing::info!(
            serial = %metadata.serial_hex,
            not_after = %report::rfc3339(metadata.not_after),
            "certificate renewed and saved"
        ),
        RenewalEvent::DeployFailed { error } => tracing::error!(
            error = &***error as &dyn Error,
            "deploy hook failed; the new certificate is saved, but not deployed"
        ),
        #[cfg(feature = "mtc")]
        RenewalEvent::AlternateDownloaded { url, path } => tracing::info!(
            %url,
            trust_anchor_id = %report::join(path.properties().trust_anchor_id()),
            "optional alternate chain downloaded and saved"
        ),
        #[cfg(feature = "mtc")]
        RenewalEvent::AlternatePending { url, next_attempt } => tracing::info!(
            %url,
            next_attempt = %report::rfc3339(*next_attempt),
            "the CA does not have the optional alternate chain ready yet"
        ),
        #[cfg(feature = "mtc")]
        RenewalEvent::AlternateFailed {
            url,
            error,
            next_attempt,
        } => tracing::warn!(
            %url,
            error = *error as &dyn Error,
            next_attempt = %report::rfc3339(*next_attempt),
            "failed to download the optional alternate chain"
        ),
        #[cfg(feature = "mtc")]
        RenewalEvent::AlternateNotSaved {
            url,
            error,
            next_attempt,
        } => tracing::warn!(
            %url,
            error = *error as &dyn Error,
            next_attempt = %report::rfc3339(*next_attempt),
            "failed to save the downloaded optional alternate chain"
        ),
        _ => tracing::debug!(?event, "renewal event"),
    }
}
