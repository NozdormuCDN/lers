//! Helpers shared by the integration tests, which run `lers` as a child process.

use std::error::Error;
use std::path::Path;
use std::process::{Command, Output};

/// Result of a test function.
pub(crate) type TestResult = Result<(), Box<dyn Error>>;

/// Runs `lers` and returns its exit status and output. The child's environment is cleared, which
/// also proves that the program does not depend on any environment variable.
#[expect(
    clippy::expect_used,
    reason = "failing to start the program under test fails the test"
)]
pub(crate) fn lers(args: &[&str]) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_lers"))
        .args(args)
        .env_clear()
        .output()
        .expect("failed to start lers");
    Run::from(output)
}

/// Exit status and output of one run of `lers`.
pub(crate) struct Run {
    pub(crate) success: bool,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

impl From<Output> for Run {
    fn from(output: Output) -> Self {
        Self {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

/// Returns `path` as text, to pass it as an argument.
pub(crate) fn path_str(path: &Path) -> Result<&str, Box<dyn Error>> {
    path.to_str().ok_or_else(|| "path is not UTF-8".into())
}
