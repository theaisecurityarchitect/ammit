//! `ammit review --via claude-cli`: asks the reviewer through the installed `claude`
//! command (Claude Code), with the sign-in the user already has there.
//!
//! Ammit itself still has no network code here; `claude` does the sending. The diff may
//! come from a stranger, so `claude` is started with nothing it could act with: no
//! tools, no MCP servers, no settings, hooks or CLAUDE.md, no file attachments, and an
//! empty working directory instead of the repository. An older `claude` that does not
//! know one of these options refuses to start, and then nothing is sent.

use crate::child::{EmptyDir, run};
use crate::review::{Prompt, clean};
use serde::Deserialize;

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

/// Sends the prompt through `claude` and returns the reviewer's text.
pub fn ask(prompt: &Prompt, model: &str) -> Result<String, String> {
    // ammit: mitigates T-017 (`@path` would make claude attach that file; see `review::fence`)
    if prompt.user.contains('@') {
        return Err("the prompt still contains an `@`; nothing was sent".into());
    }
    let dir = EmptyDir::new().map_err(|e| format!("cannot create a temporary folder: {e}"))?;
    let mut args = LOCKED_DOWN.to_vec();
    args.extend(["--system-prompt", &prompt.system, "--model", model]);
    let no_attachments = [("CLAUDE_CODE_DISABLE_ATTACHMENTS", "1")];
    let (ok, out) = run("claude", &args, &no_attachments, dir.path(), &prompt.user)?;
    read_answer(ok, &out)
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
