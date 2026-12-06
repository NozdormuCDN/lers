//! Commands that run in the workspace root and are echoed before they run.

use std::ffi::OsStr;
use std::fmt;
use std::io::{self, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::task_error::TaskError;

/// Returns the workspace root, which every step runs in.
pub(crate) fn workspace_root() -> &'static Path {
    // This crate lives in `crates/xtask` of the workspace.
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

/// Writes a line to stderr, where the task reports its progress next to the commands' output.
pub(crate) fn report(line: fmt::Arguments<'_>) {
    // A task whose stderr is gone has no other place to report to.
    let _ = writeln!(io::stderr(), "{line}");
}

/// One command of a task, run in the workspace root.
pub(crate) struct Step {
    command: Command,
}

impl Step {
    /// Returns a step that runs `program` with `args`.
    pub(crate) fn new<I, S>(program: &str, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut command = Command::new(program);
        command.args(args).current_dir(workspace_root());
        Self { command }
    }

    /// Returns a step that runs `cargo` with `args`.
    pub(crate) fn cargo<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        Self::new("cargo", args)
    }

    /// Appends `args` to the command line.
    #[must_use]
    pub(crate) fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command.args(args);
        self
    }

    /// Sets an environment variable for the command.
    #[must_use]
    pub(crate) fn env(mut self, key: &str, value: &str) -> Self {
        self.command.env(key, value);
        self
    }

    /// Echoes the command line, runs it with this process's standard streams and fails unless it
    /// exits successfully.
    pub(crate) fn run(mut self) -> Result<(), TaskError> {
        let line = self.to_string();
        report(format_args!("$ {line}"));
        match self.command.status() {
            Ok(status) if status.success() => Ok(()),
            Ok(status) => Err(TaskError::Failed {
                command: line,
                status,
            }),
            Err(source) => Err(TaskError::Spawn {
                command: line,
                source,
            }),
        }
    }

    /// Runs the command without echoing it or showing its output, and returns whether it exits
    /// successfully.
    pub(crate) fn succeeds_quietly(mut self) -> Result<bool, TaskError> {
        let line = self.to_string();
        self.command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        match self.command.status() {
            Ok(status) => Ok(status.success()),
            Err(source) => Err(TaskError::Spawn {
                command: line,
                source,
            }),
        }
    }
}

impl fmt::Display for Step {
    /// Formats the command as a shell command line, with the environment variables it sets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (key, value) in self.command.get_envs() {
            if let Some(value) = value {
                write!(f, "{}={} ", key.display(), quoted(value))?;
            }
        }
        write!(f, "{}", self.command.get_program().display())?;
        for arg in self.command.get_args() {
            write!(f, " {}", quoted(arg))?;
        }
        Ok(())
    }
}

/// Quotes a word for the echoed command line unless a POSIX shell reads it as it is, so that the
/// line can be pasted into a shell.
fn quoted(word: &OsStr) -> String {
    let word = word.display().to_string();
    let plain = !word.is_empty()
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_./:=@,+%".contains(&byte));
    if plain {
        word
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::{Step, quoted};

    #[test]
    fn words_are_quoted_only_when_a_shell_would_change_them() {
        assert_eq!(quoted(OsStr::new("--profile")), "--profile");
        assert_eq!(quoted(OsStr::new("lers-cli/ml-dsa")), "lers-cli/ml-dsa");
        assert_eq!(quoted(OsStr::new("-D warnings")), "'-D warnings'");
        assert_eq!(quoted(OsStr::new("test(name)")), "'test(name)'");
        assert_eq!(quoted(OsStr::new("[::]:5002")), "'[::]:5002'");
        assert_eq!(quoted(OsStr::new("it's")), r"'it'\''s'");
        assert_eq!(quoted(OsStr::new("")), "''");
    }

    #[test]
    fn steps_echo_their_environment_and_arguments() {
        let step = Step::cargo(["doc", "--workspace"]).env("RUSTDOCFLAGS", "-D warnings");
        assert_eq!(
            step.to_string(),
            "RUSTDOCFLAGS='-D warnings' cargo doc --workspace"
        );
    }
}
