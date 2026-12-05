use lers_proto::ChallengeType;

use crate::challenge_context::ChallengeContext;
use crate::challenge_lease::ChallengeLease;
use crate::solver_error::SolverError;

/// ACME challenge solver.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not an ACME challenge solver",
    label = "a challenge solver is required here",
    note = "implement `challenge_type` and `present`, and create the `ChallengeLease` before changing any external state",
    note = "built-in solvers: `Dns01Solver`, `Http01Solver`, `WebrootSolver` and `TlsAlpn01Solver`"
)]
pub trait ChallengeSolver: Send + Sync {
    /// Returns the challenge type this solver handles.
    fn challenge_type(&self) -> ChallengeType;

    /// Sets up the challenge resources and returns a cleanup lease.
    ///
    /// Implementations must create the [`ChallengeLease`] before mutating external state, so that
    /// the lease's `Drop` still triggers cleanup even if the returned future is canceled midway.
    fn present(
        &self,
        challenge: &ChallengeContext,
    ) -> impl Future<Output = Result<ChallengeLease, SolverError>> + Send;
}
