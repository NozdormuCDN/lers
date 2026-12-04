use std::fmt::{self, Debug, Formatter};
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::mpsc::error::SendError;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinError, JoinSet};
use tokio::time;

use crate::cleanup_action::CleanupAction;
use crate::solver_error::SolverError;

/// Options for [`CleanupReaper`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReaperOptions {
    /// Maximum run time of a single cleanup action.
    pub cleanup_timeout: Duration,
}

impl Default for ReaperOptions {
    fn default() -> Self {
        Self {
            cleanup_timeout: Duration::from_secs(120),
        }
    }
}

type OutcomeSender = oneshot::Sender<Result<(), SolverError>>;

enum ReaperMessage {
    Cleanup(CleanupJob),
    Flush(oneshot::Sender<()>),
}

struct CleanupJob {
    action: CleanupAction,
    outcome: Option<OutcomeSender>,
}

impl CleanupJob {
    async fn run(self, timeout: Duration) {
        let Self { action, outcome } = self;
        let description = format!("{action:?}");
        let result = time::timeout(timeout, action.run())
            .await
            .unwrap_or_else(|_| {
                Err(SolverError::CleanupTimeout {
                    action: description.clone(),
                    timeout,
                })
            });
        // When someone awaits the result, the waiter handles the error; when nobody does (or the
        // waiter has been canceled), log it here.
        let unreported = match outcome {
            Some(sender) => sender.send(result).err(),
            None => Some(result),
        };
        if let Some(Err(error)) = unreported {
            tracing::warn!(%error, action = %description, "challenge resource cleanup failed");
        }
    }
}

/// Background cleanup reaper.
///
/// Cleanup actions are submitted through an unbounded `mpsc` channel: `Drop` is synchronous and
/// cannot wait for room in a bounded channel, so submitting never blocks and never fails. Handles
/// are cheap to clone; once the last handle is dropped and the queue is drained, the background
/// task exits on its own.
#[derive(Clone)]
pub struct CleanupReaper {
    sender: mpsc::UnboundedSender<ReaperMessage>,
    cleanup_timeout: Duration,
}

impl CleanupReaper {
    /// Spawns the background reaper task on the current Tokio runtime.
    ///
    /// # Panics
    ///
    /// Like `tokio::spawn`, panics if called outside a Tokio runtime.
    #[must_use]
    pub fn spawn(options: ReaperOptions) -> Self {
        let (sender, receiver) = mpsc::unbounded_channel();
        tokio::spawn(reap(receiver, options.cleanup_timeout));
        Self {
            sender,
            cleanup_timeout: options.cleanup_timeout,
        }
    }

    /// Submits a cleanup action and returns immediately.
    pub fn submit(&self, action: CleanupAction) {
        self.dispatch(CleanupJob {
            action,
            outcome: None,
        });
    }

    /// Waits until every cleanup action submitted before this call has finished.
    pub async fn flush(&self) {
        let (ack, done) = oneshot::channel();
        if self.sender.send(ReaperMessage::Flush(ack)).is_ok() {
            // If the reaper task has already exited, `done` returns an error immediately, and
            // there is no cleanup left to wait for either.
            let _ = done.await;
        }
    }

    /// Submits a cleanup action and returns a channel that receives its result.
    ///
    /// Dropping the receiver does not cancel the cleanup.
    pub(crate) fn submit_tracked(
        &self,
        action: CleanupAction,
    ) -> oneshot::Receiver<Result<(), SolverError>> {
        let (outcome, receiver) = oneshot::channel();
        self.dispatch(CleanupJob {
            action,
            outcome: Some(outcome),
        });
        receiver
    }

    fn dispatch(&self, job: CleanupJob) {
        if let Err(SendError(message)) = self.sender.send(ReaperMessage::Cleanup(job))
            && let ReaperMessage::Cleanup(job) = message
        {
            run_detached(job, self.cleanup_timeout);
        }
    }
}

impl Debug for CleanupReaper {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CleanupReaper")
            .field("cleanup_timeout", &self.cleanup_timeout)
            .field("running", &!self.sender.is_closed())
            .finish()
    }
}

/// Fallback for when the reaper task has exited (the runtime is shutting down).
///
/// Tries to run the job directly on the current runtime.
fn run_detached(job: CleanupJob, timeout: Duration) {
    match Handle::try_current() {
        Ok(runtime) => {
            runtime.spawn(job.run(timeout));
        }
        Err(_) => {
            tracing::error!(
                action = ?job.action,
                "reaper stopped and no Tokio runtime is available; challenge resources may leak"
            );
        }
    }
}

async fn reap(mut receiver: mpsc::UnboundedReceiver<ReaperMessage>, timeout: Duration) {
    let mut running = JoinSet::new();
    loop {
        tokio::select! {
            message = receiver.recv() => match message {
                Some(ReaperMessage::Cleanup(job)) => {
                    running.spawn(job.run(timeout));
                }
                Some(ReaperMessage::Flush(ack)) => {
                    drain(&mut running).await;
                    let _ = ack.send(());
                }
                None => break,
            },
            Some(joined) = running.join_next(), if !running.is_empty() => report(joined),
        }
    }
    drain(&mut running).await;
}

async fn drain(running: &mut JoinSet<()>) {
    while let Some(joined) = running.join_next().await {
        report(joined);
    }
}

fn report(joined: Result<(), JoinError>) {
    if let Err(error) = joined
        && error.is_panic()
    {
        tracing::error!(%error, "cleanup task panicked");
    }
}
