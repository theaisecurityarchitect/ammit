//! Starts the program that carries a review prompt (`claude` or `curl`): no shell, a
//! time limit, an output limit, and an empty folder to run in.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The longest Ammit waits for an answer.
const TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// The most Ammit reads from the program.
const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// An empty folder of our own, removed on drop. A program started in it finds
/// no project files.
pub(crate) struct EmptyDir(PathBuf);

impl EmptyDir {
    pub(crate) fn new() -> std::io::Result<EmptyDir> {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path =
            std::env::temp_dir().join(format!("ammit-review-{}-{nanos}-{n}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        // Fails if the path exists, so nobody can prepare the folder for us.
        builder.create(&path)?;
        Ok(EmptyDir(path))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for EmptyDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs a program with the limits above. `input` goes to its standard input.
pub(crate) fn run(
    program: &str,
    args: &[&str],
    env: &[(&str, &str)],
    dir: &Path,
    input: &str,
) -> Result<(bool, Vec<u8>), String> {
    run_limited(program, args, env, dir, input, TIMEOUT, MAX_OUTPUT_BYTES)
}

/// Runs a program without a shell. Returns whether it succeeded and what it printed.
fn run_limited(
    program: &str,
    args: &[&str],
    env: &[(&str, &str)],
    dir: &Path,
    input: &str,
    timeout: Duration,
    max: usize,
) -> Result<(bool, Vec<u8>), String> {
    let deadline = Instant::now() + timeout;
    let mut child = Command::new(program)
        .args(args)
        .current_dir(dir)
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => {
                format!("`{program}` was not found; is it installed and on your PATH?")
            }
            _ => format!("cannot run `{program}`: {e}"),
        })?;
    // Writing and reading happen side by side, so neither side can block the other.
    if let Some(mut stdin) = child.stdin.take() {
        let input = input.to_string();
        std::thread::spawn(move || {
            let _ = stdin.write_all(input.as_bytes());
        });
    }
    let (send, receive) = mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let read = stdout.take(max as u64 + 1).read_to_end(&mut out);
            let _ = send.send(read.map(|_| out));
        });
    }
    // ammit: mitigates T-018 (a time limit and a size limit; the program is ended at either)
    let result = match receive.recv_timeout(timeout) {
        Ok(Ok(out)) if out.len() > max => Err(format!("`{program}` printed too much")),
        Ok(Ok(out)) => loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok((status.success(), out)),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Ok(None) => break Err(format!("`{program}` did not finish in time")),
                Err(e) => break Err(format!("lost track of `{program}`: {e}")),
            }
        },
        Ok(Err(e)) => Err(format!("cannot read from `{program}`: {e}")),
        Err(_) => Err(format!("`{program}` did not answer in time")),
    };
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    // ammit: verifies T-018
    #[cfg(unix)]
    #[test]
    fn a_program_that_hangs_or_floods_is_ended() {
        let dir = std::env::temp_dir();
        let sh = |script: &str, input: &str, ms: u64, max: usize| {
            let limit = Duration::from_millis(ms);
            run_limited("sh", &["-c", script], &[], &dir, input, limit, max)
        };
        let start = Instant::now();
        assert!(sh("exec sleep 30", "", 200, 100).is_err());
        // Closing the output early does not get around the limit.
        assert!(sh("exec sleep 30 >&-", "", 200, 100).is_err());
        assert!(sh("exec yes", "", 10_000, 1000).is_err());
        assert!(start.elapsed() < Duration::from_secs(20));

        // A large input that is echoed back does not deadlock.
        let big = "x".repeat(500_000);
        let (ok, out) = sh("cat; exit 3", &big, 20_000, 1_000_000).unwrap();
        assert!(!ok);
        assert_eq!(out.len(), big.len());
    }

    #[test]
    fn a_missing_program_is_a_clear_error() {
        let dir = std::env::temp_dir();
        let e = run_limited(
            "ammit-no-such-program",
            &[],
            &[],
            &dir,
            "",
            Duration::from_secs(1),
            1,
        );
        assert!(e.unwrap_err().contains("not found"));
    }
}
