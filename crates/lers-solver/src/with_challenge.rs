use crate::challenge_context::ChallengeContext;
use crate::challenge_solver::ChallengeSolver;
use crate::solver_error::SolverError;

/// Runs `scope` while the challenge resources are live, then cleans them up.
///
/// - If `scope` returns normally, its output is returned once cleanup has finished. A failed
///   cleanup is only logged as a warning and does not override the result of `scope`.
/// - If the returned future is dropped at any `.await`, the lease's `Drop` hands the cleanup to
///   [`CleanupReaper`](crate::CleanupReaper).
///
/// Whether the future of `scope` is `Send` depends on the concrete type at the call site, so an
/// `async` closure that borrows outside state can be passed directly.
///
/// # Errors
///
/// Returns [`SolverError`] if setting up the challenge fails.
pub async fn with_challenge<S, F, T>(
    solver: &S,
    challenge: &ChallengeContext,
    scope: F,
) -> Result<T, SolverError>
where
    S: ChallengeSolver,
    F: AsyncFnOnce(&ChallengeContext) -> T,
{
    let lease = solver.present(challenge).await?;
    let output = scope(challenge).await;
    if let Err(error) = lease.release().await {
        tracing::warn!(%error, subject = %challenge.subject(), "challenge resource cleanup failed");
    }
    Ok(output)
}
