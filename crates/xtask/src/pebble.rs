//! The end-to-end tests against Pebble, run as the CI job runs them.

use std::fs;
use std::io;
use std::thread;
use std::time::Duration;

use crate::step::{Step, report, workspace_root};
use crate::task_error::TaskError;

/// The compose file that defines Pebble and its challenge test server.
const COMPOSE_FILE: &str = "docker-compose.pebble.yml";

/// Pebble's ACME directory, served once Pebble is ready.
const DIRECTORY_URL: &str = "https://localhost:14000/dir";

/// How many times the directory is requested, one second apart, before giving up.
const READY_ATTEMPTS: u32 = 60;

/// The root certificate of Pebble's HTTPS listener inside its container.
const ROOT_IN_CONTAINER: &str = "pebble:/test/certs/pebble.minica.pem";

/// The directory the tests read Pebble's root certificate from, relative to the workspace root.
const FIXTURES_DIR: &str = "crates/lers-core/tests/fixtures";

/// Where the tests read Pebble's root certificate from, relative to the workspace root.
const ROOT_FILE: &str = "crates/lers-core/tests/fixtures/pebble.minica.pem";

/// Starts Pebble, waits for its directory, copies its root certificate out of the container, runs
/// the ignored Pebble tests of lers-core and lers-cli with cargo-nextest and `nextest_args`, and
/// prints Pebble's logs if any of this fails.
///
/// Pebble is stopped and the copied root certificate removed whether the run succeeds, fails or
/// panics. Interrupting the task, for example with Ctrl-C, skips this; then run
/// `docker compose -f docker-compose.pebble.yml down`.
pub(crate) fn run(nextest_args: &[String]) -> Result<(), TaskError> {
    // Armed before Pebble starts, so that a partial start is torn down too.
    let _teardown = Teardown;
    let result = compose(["up", "-d"])
        .run()
        .and_then(|()| wait_for_directory())
        .and_then(|()| copy_root())
        .and_then(|()| run_tests(nextest_args));
    if result.is_err()
        && let Err(error) = compose(["logs"]).run()
    {
        report(format_args!(
            "warning: could not print Pebble's logs: {error}"
        ));
    }
    result
}

/// Returns a `docker compose` step for Pebble's compose file with `args`.
fn compose<const N: usize>(args: [&str; N]) -> Step {
    Step::new("docker", ["compose", "-f", COMPOSE_FILE]).args(args)
}

/// Waits until Pebble serves its directory, as the CI job did before it ran the tests.
fn wait_for_directory() -> Result<(), TaskError> {
    report(format_args!(
        "waiting up to {READY_ATTEMPTS} seconds for {DIRECTORY_URL}"
    ));
    for attempt in 1..=READY_ATTEMPTS {
        let probe = Step::new("curl", ["--silent", "--fail", "--insecure", DIRECTORY_URL]);
        if probe.succeeds_quietly()? {
            return Ok(());
        }
        if attempt < READY_ATTEMPTS {
            thread::sleep(Duration::from_secs(1));
        }
    }
    Err(TaskError::PebbleNotReady {
        url: DIRECTORY_URL,
        seconds: READY_ATTEMPTS,
    })
}

/// Copies the root certificate of Pebble's HTTPS listener to where the tests read it.
fn copy_root() -> Result<(), TaskError> {
    let fixtures = workspace_root().join(FIXTURES_DIR);
    fs::create_dir_all(&fixtures).map_err(|source| TaskError::Io {
        path: fixtures,
        source,
    })?;
    compose(["cp", ROOT_IN_CONTAINER, ROOT_FILE]).run()?;
    let root = workspace_root().join(ROOT_FILE);
    match fs::metadata(&root) {
        Ok(metadata) if metadata.len() > 0 => Ok(()),
        Ok(_) => Err(TaskError::EmptyRoot(root)),
        Err(source) => Err(TaskError::Io { path: root, source }),
    }
}

/// Runs the ignored Pebble tests of lers-core and lers-cli, including the test with ML-DSA keys.
fn run_tests(nextest_args: &[String]) -> Result<(), TaskError> {
    Step::cargo(["nextest", "run", "-p", "lers-core", "-p", "lers-cli"])
        .args([
            "--features",
            "lers-cli/ml-dsa",
            "--test",
            "pebble",
            "--run-ignored",
            "only",
        ])
        .args(nextest_args)
        .run()
}

/// Stops Pebble and removes the copied root certificate when dropped.
struct Teardown;

impl Drop for Teardown {
    fn drop(&mut self) {
        if let Err(error) = compose(["down"]).run() {
            report(format_args!("warning: could not stop Pebble: {error}"));
        }
        let root = workspace_root().join(ROOT_FILE);
        match fs::remove_file(&root) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                report(format_args!(
                    "warning: could not remove {}: {error}",
                    root.display()
                ));
            }
        }
        // Fails, and so keeps the directory, unless the directory is empty.
        let _ = fs::remove_dir(workspace_root().join(FIXTURES_DIR));
    }
}
