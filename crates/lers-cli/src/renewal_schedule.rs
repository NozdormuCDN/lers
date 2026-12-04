use std::time::Duration;

use lers_core::RenewalDecision;
use lers_storage::CertName;
use time::OffsetDateTime;

/// Renewal decisions from one check, used to choose the next wake-up time.
#[derive(Debug, Default)]
pub(crate) struct RenewalSchedule {
    entries: Vec<(CertName, RenewalDecision)>,
}

impl RenewalSchedule {
    /// Records the decision for one certificate.
    pub(crate) fn push(&mut self, name: CertName, decision: RenewalDecision) {
        self.entries.push((name, decision));
    }

    /// Time until the next wake-up: the earliest scheduled renewal, capped at `max_interval`.
    ///
    /// Certificates that need renewal now do not shorten the wait: they were already reported in
    /// this round and are retried in the next one, at most `max_interval` later.
    pub(crate) fn next_wake(&self, now: OffsetDateTime, max_interval: Duration) -> Duration {
        self.entries
            .iter()
            .filter_map(|(_, decision)| match *decision {
                RenewalDecision::RenewAt { at, .. } => {
                    Some(Duration::try_from(at - now).unwrap_or(Duration::ZERO))
                }
                _ => None,
            })
            .min()
            .map_or(max_interval, |until| until.min(max_interval))
    }
}

#[cfg(test)]
mod tests {
    use lers_core::RenewalReason;
    use lers_storage::StorageError;

    use super::*;

    const HOUR: Duration = Duration::from_hours(1);

    fn name(value: &str) -> Result<CertName, StorageError> {
        CertName::try_new(value)
    }

    fn renew_at(now: OffsetDateTime, minutes: i64) -> RenewalDecision {
        RenewalDecision::RenewAt {
            at: now + time::Duration::minutes(minutes),
            reason: RenewalReason::Threshold,
        }
    }

    #[test]
    fn wakes_for_the_earliest_scheduled_renewal() -> Result<(), StorageError> {
        let now = OffsetDateTime::UNIX_EPOCH;
        let mut schedule = RenewalSchedule::default();
        schedule.push(name("a")?, renew_at(now, 120));
        schedule.push(name("b")?, renew_at(now, 30));
        schedule.push(
            name("c")?,
            RenewalDecision::RenewNow {
                reason: RenewalReason::Expired,
            },
        );
        assert_eq!(schedule.next_wake(now, HOUR), Duration::from_mins(30));
        Ok(())
    }

    #[test]
    fn never_sleeps_longer_than_the_check_interval() -> Result<(), StorageError> {
        let now = OffsetDateTime::UNIX_EPOCH;
        assert_eq!(RenewalSchedule::default().next_wake(now, HOUR), HOUR);
        let mut schedule = RenewalSchedule::default();
        schedule.push(name("a")?, renew_at(now, 600));
        assert_eq!(schedule.next_wake(now, HOUR), HOUR);
        let mut overdue = RenewalSchedule::default();
        overdue.push(name("a")?, renew_at(now, -5));
        assert_eq!(overdue.next_wake(now, HOUR), Duration::ZERO);
        Ok(())
    }
}
