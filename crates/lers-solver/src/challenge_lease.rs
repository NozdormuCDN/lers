use std::fmt::{self, Debug, Formatter};

use crate::cleanup_action::CleanupAction;
use crate::cleanup_reaper::CleanupReaper;
use crate::solver_error::SolverError;

/// Cleanup lease for challenge resources that have been set up.
///
/// - On the normal path, call [`release`](Self::release): it waits for the cleanup to finish and
///   returns its result. Even if `release` itself is canceled, the cleanup still runs to
///   completion in [`CleanupReaper`].
/// - When the lease is dropped (for example because `select!` or a timeout canceled the outer
///   future), `Drop` hands the cleanup to [`CleanupReaper`].
#[must_use = "dropping the lease hands cleanup to the background reaper; call `release().await` instead"]
pub struct ChallengeLease {
    cleanup: Option<CleanupAction>,
    reaper: CleanupReaper,
}

impl ChallengeLease {
    /// Creates a lease.
    ///
    /// Solvers should create the lease before mutating external state, so that cancellation
    /// during the mutation also triggers cleanup.
    pub fn new(cleanup: CleanupAction, reaper: CleanupReaper) -> Self {
        Self {
            cleanup: Some(cleanup),
            reaper,
        }
    }

    /// Cleans up the challenge resources and waits for the result.
    ///
    /// # Errors
    ///
    /// Passes through errors from the cleanup action. Returns [`SolverError::CleanupTimeout`] if
    /// the cleanup times out, and [`SolverError::CleanupAbandoned`] if the cleanup is abandoned
    /// because the runtime is shutting down.
    pub async fn release(mut self) -> Result<(), SolverError> {
        let Some(action) = self.cleanup.take() else {
            return Ok(());
        };
        self.reaper
            .submit_tracked(action)
            .await
            .unwrap_or(Err(SolverError::CleanupAbandoned))
    }
}

impl Drop for ChallengeLease {
    fn drop(&mut self) {
        if let Some(action) = self.cleanup.take() {
            tracing::debug!(
                ?action,
                "lease was not released explicitly, handing cleanup to the background reaper"
            );
            self.reaper.submit(action);
        }
    }
}

impl Debug for ChallengeLease {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChallengeLease")
            .field("cleanup", &self.cleanup)
            .finish_non_exhaustive()
    }
}
