//! Read-only `git` calls. (The only other programs Ammit starts are `claude`
//! and `curl`, in `child.rs`, when the user asks `review` to send its prompt.)
//!
//! Every call uses `std::process::Command` with a fixed list of arguments. There is
//! no shell, so nothing in a ref name or a file name is ever interpreted. A ref given
//! by the user is checked, resolved to a commit hash once, and only the hash is used
//! afterwards.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

/// Longest ref name Ammit accepts.
const MAX_REF_LEN: usize = 200;

/// Limit for lists of file names read from git.
const MAX_LIST_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum GitError {
    /// The ref name is not acceptable. Nothing was run.
    BadRef(String),
    /// git could not be started.
    NotAvailable(String),
    /// git ran and reported a failure.
    Failed(&'static str),
    /// git printed more than Ammit is willing to read.
    TooLarge(&'static str),
}

impl std::fmt::Display for GitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GitError::BadRef(why) => write!(f, "not a usable git ref: {why}"),
            GitError::NotAvailable(e) => write!(f, "cannot run git: {e}"),
            GitError::Failed(what) => write!(f, "git could not {what}"),
            GitError::TooLarge(what) => write!(f, "git printed too much while trying to {what}"),
        }
    }
}

impl std::error::Error for GitError {}

/// Accepts branch names, tags, hashes and forms like `HEAD~2` or `origin/main`.
/// Refuses anything git could read as an option or a range.
// ammit: mitigates T-010 (refs are checked; git gets fixed arguments and no shell)
pub fn validate_ref(name: &str) -> Result<(), GitError> {
    let bad = |why: &str| Err(GitError::BadRef(why.to_string()));
    if name.is_empty() {
        return bad("it is empty");
    }
    if name.len() > MAX_REF_LEN {
        return bad("it is too long");
    }
    if name.starts_with('-') {
        return bad("it starts with `-`");
    }
    if name.contains("..") {
        return bad("it contains `..`; give one commit, not a range");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._/-~^@".contains(c))
    {
        return bad("only letters, digits and . _ / - ~ ^ @ are allowed");
    }
    Ok(())
}

/// Runs `git` in `root` and returns what it printed, up to `max` bytes.
/// `Ok(None)` means git exited with a failure.
fn run(
    root: &Path,
    args: &[&str],
    max: usize,
    what: &'static str,
) -> Result<Option<Vec<u8>>, GitError> {
    let mut child = Command::new("git")
        .arg("--no-optional-locks")
        .args(args)
        .current_dir(root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| GitError::NotAvailable(e.to_string()))?;
    let mut out = Vec::new();
    let read = match child.stdout.take() {
        // ammit: mitigates T-011 (never read more than the limit from git)
        Some(stdout) => stdout.take(max as u64 + 1).read_to_end(&mut out),
        None => Ok(0),
    };
    if read.is_err() || out.len() > max {
        let _ = child.kill();
        let _ = child.wait();
        return Err(GitError::TooLarge(what));
    }
    let status = child
        .wait()
        .map_err(|e| GitError::NotAvailable(e.to_string()))?;
    Ok(status.success().then_some(out))
}

fn is_hash(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Turns a ref into a full commit hash.
pub fn resolve(root: &Path, name: &str) -> Result<String, GitError> {
    validate_ref(name)?;
    let commit = format!("{name}^{{commit}}");
    let out = run(
        root,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &commit,
        ],
        256,
        "find the base commit",
    )?
    .ok_or(GitError::Failed(
        "find the base commit; is it fetched in this checkout?",
    ))?;
    let hash = String::from_utf8_lossy(&out).trim().to_string();
    if !is_hash(&hash) {
        return Err(GitError::Failed("find the base commit"));
    }
    Ok(hash)
}

/// A file's content at a commit. `None` if the file is not there.
/// `path` is relative to `root`; `commit` must come from [`resolve`].
pub fn file_at(
    root: &Path,
    commit: &str,
    path: &str,
    max: usize,
) -> Result<Option<Vec<u8>>, GitError> {
    if !is_hash(commit) {
        return Err(GitError::BadRef("not a commit hash".into()));
    }
    let object = format!("{commit}:./{path}");
    if run(root, &["cat-file", "-e", &object], 0, "look up a file")?.is_none() {
        return Ok(None);
    }
    run(root, &["cat-file", "blob", &object], max, "read a file")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Added,
    Modified,
    Deleted,
}

/// Files that differ between the commit and the working tree, with paths relative
/// to `root`. Files git does not track yet count as added.
pub fn changed_files(root: &Path, commit: &str) -> Result<Vec<(Change, String)>, GitError> {
    if !is_hash(commit) {
        return Err(GitError::BadRef("not a commit hash".into()));
    }
    let what = "list the changed files";
    let out = run(
        root,
        &[
            "diff",
            "--name-status",
            "-z",
            "--no-renames",
            "--no-ext-diff",
            "--relative",
            commit,
            "--",
        ],
        MAX_LIST_BYTES,
        what,
    )?
    .ok_or(GitError::Failed(what))?;
    let mut files = Vec::new();
    let mut fields = out.split(|b| *b == 0).filter(|f| !f.is_empty());
    while let (Some(status), Some(path)) = (fields.next(), fields.next()) {
        let change = match status.first() {
            Some(b'A') => Change::Added,
            Some(b'D') => Change::Deleted,
            _ => Change::Modified,
        };
        files.push((change, String::from_utf8_lossy(path).to_string()));
    }
    let untracked = run(
        root,
        &["ls-files", "--others", "--exclude-standard", "-z"],
        MAX_LIST_BYTES,
        what,
    )?
    .ok_or(GitError::Failed(what))?;
    for path in untracked.split(|b| *b == 0).filter(|f| !f.is_empty()) {
        files.push((Change::Added, String::from_utf8_lossy(path).to_string()));
    }
    files.sort_by(|a, b| a.1.cmp(&b.1));
    files.dedup_by(|a, b| a.1 == b.1);
    Ok(files)
}

/// The files git tracks, with paths relative to `root`. Ignored files such as `.env`
/// are not in this list.
pub fn tracked_files(root: &Path) -> Result<Vec<String>, GitError> {
    let what = "list the tracked files";
    let out = run(root, &["ls-files", "--cached", "-z"], MAX_LIST_BYTES, what)?
        .ok_or(GitError::Failed(what))?;
    let mut files: Vec<String> = out
        .split(|b| *b == 0)
        .filter(|f| !f.is_empty())
        .map(|f| String::from_utf8_lossy(f).to_string())
        .collect();
    files.sort();
    files.dedup();
    Ok(files)
}

/// The textual diff between the commit and the working tree, cut at `max` bytes.
/// Returns the text and whether it was cut. External diff tools and text
/// converters named in the repository are never run.
pub fn patch(root: &Path, commit: &str, max: usize) -> Result<(String, bool), GitError> {
    if !is_hash(commit) {
        return Err(GitError::BadRef("not a commit hash".into()));
    }
    let mut child = Command::new("git")
        .arg("--no-optional-locks")
        .args([
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--no-renames",
            "--relative",
            commit,
            "--",
        ])
        .current_dir(root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| GitError::NotAvailable(e.to_string()))?;
    let mut out = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let _ = stdout.take(max as u64 + 1).read_to_end(&mut out);
    }
    let cut = out.len() > max;
    if cut {
        let _ = child.kill();
        out.truncate(max);
        // Cut at a line end so the last line is whole.
        if let Some(pos) = out.iter().rposition(|b| *b == b'\n') {
            out.truncate(pos + 1);
        }
    }
    let status = child
        .wait()
        .map_err(|e| GitError::NotAvailable(e.to_string()))?;
    if !cut && !status.success() {
        return Err(GitError::Failed("produce the diff"));
    }
    Ok((String::from_utf8_lossy(&out).to_string(), cut))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test] // ammit: verifies T-010
    fn refuses_refs_git_could_read_as_options_or_ranges() {
        for bad in [
            "",
            "-",
            "--upload-pack=touch /tmp/x",
            "-n",
            "main..evil",
            "main; rm -rf /",
            "$(id)",
            "a b",
            "main:threats/model.toml",
            "x\ny",
            "`id`",
        ] {
            assert!(
                matches!(validate_ref(bad), Err(GitError::BadRef(_))),
                "{bad:?}"
            );
        }
        assert!(validate_ref(&"a".repeat(MAX_REF_LEN + 1)).is_err());
    }

    #[test]
    fn accepts_common_refs() {
        for good in [
            "main",
            "origin/main",
            "HEAD~2",
            "HEAD^",
            "v1.2.3",
            "9ed34e2",
            "feature/x_y-z",
            "@",
        ] {
            assert_eq!(validate_ref(good), Ok(()), "{good}");
        }
    }

    #[test] // ammit: verifies T-010
    fn only_full_hashes_reach_later_git_calls() {
        let here = Path::new(".");
        for bad in ["main", "--output=/tmp/x", "abc123"] {
            assert!(matches!(
                file_at(here, bad, "f", 10),
                Err(GitError::BadRef(_))
            ));
            assert!(matches!(changed_files(here, bad), Err(GitError::BadRef(_))));
            assert!(matches!(patch(here, bad, 10), Err(GitError::BadRef(_))));
        }
    }
}
