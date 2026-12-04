use std::fmt::{self, Debug, Formatter};
use std::pin::Pin;

use crate::solver_error::SolverError;

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// One-shot action that undoes the external state left behind by `present`.
///
/// Implementations must be idempotent: the state may have been written only partially, and it may
/// be cleaned up only after `present` has failed.
#[diagnostic::on_unimplemented(
    message = "`{Self}` 没有实现 `lers_solver::Cleanup` / `{Self}` is not a challenge cleanup action",
    note = "实现 `Debug` 与消费自身的幂等 `cleanup(self)` / implement `Debug` and an idempotent `cleanup(self)`"
)]
pub trait Cleanup: Debug + Send + 'static {
    /// Runs the cleanup.
    fn cleanup(self) -> impl Future<Output = Result<(), SolverError>> + Send;
}

/// Object-safe version of [`Cleanup`], visible only within this crate.
trait ErasedCleanup: Debug + Send {
    fn run(self: Box<Self>) -> BoxFuture<Result<(), SolverError>>;
}

impl<C: Cleanup> ErasedCleanup for C {
    fn run(self: Box<Self>) -> BoxFuture<Result<(), SolverError>> {
        Box::pin(Cleanup::cleanup(*self))
    }
}

/// Type-erased cleanup action.
///
/// It can be handed across threads to [`CleanupReaper`](crate::CleanupReaper).
pub struct CleanupAction(Box<dyn ErasedCleanup>);

impl CleanupAction {
    /// Erases the concrete cleanup type.
    #[must_use]
    pub fn new<C: Cleanup>(cleanup: C) -> Self {
        Self(Box::new(cleanup))
    }

    pub(crate) async fn run(self) -> Result<(), SolverError> {
        self.0.run().await
    }
}

impl Debug for CleanupAction {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Debug::fmt(&self.0, f)
    }
}
