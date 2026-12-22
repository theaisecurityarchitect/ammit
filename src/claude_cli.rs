//! `ammit review --via claude-cli`: asks the reviewer through the installed `claude`
//! command (Claude Code), with the sign-in the user already has there.
//!
//! Ammit itself still has no network code here; `claude` does the sending. The diff may
//! come from a stranger, so `claude` is started with nothing it could act with: no
//! tools, no MCP servers, no settings, hooks or CLAUDE.md, no file attachments, and an
//! empty working directory instead of the repository. An older `claude` that does not
//! know one of these options refuses to start, and then nothing is sent.

use crate::review::{Prompt, clean};
use serde::Deserialize;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The longest Ammit waits for an answer.
const TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// The most Ammit reads from `claude`.
const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Fixed options. The system prompt and the model name are added in [`ask`]; the text
/// from the repository only ever travels over standard input.
// ammit: mitigates T-017 (the reviewer process gets no tools, settings, servers or skills)
const LOCKED_DOWN: &[&str] = &[
    "--print",
    "--tools",
    "",
    "--safe-mode",
    "--restricted",
    "--strict-mcp-config",
    "--setting-sources",
    "",
    "--disable-slash-commands",
    "--no-session-persistence",
    "--output-format",
    "json",
];

/// An empty folder of our own, removed on drop. `claude` runs in it so that it finds
/// no project files.
struct EmptyDir(PathBuf);

impl EmptyDir {
    fn new() -> std::io::Result<EmptyDir> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path =
            std::env::temp_dir().join(format!("ammit-review-{}-{nanos}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        // Fails if the path exists, so nobody can prepare the folder for us.
        builder.create(&path)?;
        Ok(EmptyDir(path))
    }
}

impl Drop for EmptyDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Sends the prompt through `claude` and returns the reviewer's text.
pub fn ask(prompt: &Prompt, model: &str) -> Result<String, String> {
    // ammit: mitigates T-017 (`@path` would make claude attach that file; see `review::fence`)
    if prompt.user.contains('@') {
        return Err("the prompt still contains an `@`; nothing was sent".into());
    }
    let dir = EmptyDir::new().map_err(|e| format!("cannot create a temporary folder: {e}"))?;
    let mut args = LOCKED_DOWN.to_vec();
    args.extend(["--system-prompt", &prompt.system, "--model", model]);
    let (ok, out) = run(
        "claude",
        &args,
        &dir.0,
        &prompt.user,
        TIMEOUT,
        MAX_OUTPUT_BYTES,
    )?;
    read_answer(ok, &out)
}

/// Runs a program without a shell. Returns whether it succeeded and what it printed.
fn run(
    program: &str,
    args: &[&str],
    dir: &Path,
    input: &str,
    timeout: Duration,
    max: usize,
) -> Result<(bool, Vec<u8>), String> {
    let deadline = Instant::now() + timeout;
    let mut child = Command::new(program)
        .args(args)
        .current_dir(dir)
        .env("CLAUDE_CODE_DISABLE_ATTACHMENTS", "1")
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

/// The parts Ammit needs from `claude --output-format json`.
#[derive(Deserialize)]
struct CliAnswer {
    is_error: bool,
    #[serde(default)]
    result: String,
    #[serde(default)]
    stop_reason: Option<String>,
}

fn read_answer(ok: bool, out: &[u8]) -> Result<String, String> {
    let answer: CliAnswer = serde_json::from_slice(out).map_err(|_| {
        if ok {
            "`claude` did not answer in the expected form".to_string()
        } else {
            "`claude` stopped with an error; it may be too old for the options Ammit needs"
                .to_string()
        }
    })?;
    if !ok || answer.is_error {
        return Err(format!("`claude` reports: {}", clean(&answer.result, 500)));
    }
    match answer.stop_reason.as_deref() {
        Some("refusal") => Err("the model declined to review this change".into()),
        Some("max_tokens") => Err("the answer was cut off before it was complete".into()),
        _ => Ok(answer.result),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ammit: verifies T-017
    #[test]
    fn a_prompt_that_could_attach_a_file_is_not_sent() {
        let prompt = Prompt {
            system: "s".into(),
            user: "see @/etc/passwd".into(),
        };
        assert!(ask(&prompt, "m").unwrap_err().contains("nothing was sent"));
    }

    // ammit: verifies T-018
    #[cfg(unix)]
    #[test]
    fn a_program_that_hangs_or_floods_is_ended() {
        let dir = std::env::temp_dir();
        let sh = |script: &str, input: &str, ms: u64, max: usize| {
            let limit = Duration::from_millis(ms);
            run("sh", &["-c", script], &dir, input, limit, max)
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
        let e = run(
            "ammit-no-such-program",
            &[],
            &dir,
            "",
            Duration::from_secs(1),
            1,
        );
        assert!(e.unwrap_err().contains("not found"));
    }

    #[test]
    fn errors_and_unfinished_answers_are_not_taken_as_a_review() {
        let good = br#"{"is_error":false,"result":"{}","stop_reason":"end_turn"}"#;
        assert_eq!(read_answer(true, good).unwrap(), "{}");
        assert!(read_answer(false, good).is_err());
        assert!(read_answer(true, b"hello").is_err());
        assert!(read_answer(true, br#"{"result":"{}"}"#).is_err());
        let refused = br#"{"is_error":false,"result":"{}","stop_reason":"refusal"}"#;
        assert!(read_answer(true, refused).is_err());
        let signed_out = b"{\"is_error\":true,\"result\":\"Not logged in \\u001b[31m\"}";
        let e = read_answer(false, signed_out).unwrap_err();
        assert!(e.contains("Not logged in") && !e.contains('\u{1b}'), "{e}");
    }
}
