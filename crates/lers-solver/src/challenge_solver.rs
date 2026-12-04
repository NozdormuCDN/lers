use lers_proto::ChallengeType;

use crate::challenge_context::ChallengeContext;
use crate::challenge_lease::ChallengeLease;
use crate::solver_error::SolverError;

/// ACME challenge solver.
#[diagnostic::on_unimplemented(
    message = "`{Self}` 没有实现 `lers_solver::ChallengeSolver` / `{Self}` is not an ACME challenge solver",
    label = "这里需要一个挑战求解器 / a challenge solver is required here",
    note = "实现 `challenge_type` 与 `present`，并在修改外部状态之前创建 `ChallengeLease` / implement `challenge_type` and `present`, creating the `ChallengeLease` before mutating external state",
    note = "内置实现：`Dns01Solver`、`TlsAlpn01Solver`、`Http01Solver` / built-in solvers: `Dns01Solver`, `TlsAlpn01Solver`, `Http01Solver`"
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
