//! Walks the repository and collects `ammit:` markers from comments.
//!
//! The scanner only reads. It does not follow symbolic links, skips files larger
//! than [`MAX_FILE_BYTES`] and files that look binary, so a hostile repository
//! cannot make it read outside the tree or exhaust memory.

use std::fs;
use std::path::{Path, PathBuf};

// ammit: mitigates T-005 (no symlinks, size and binary limits while scanning)
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Directories never scanned.
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", ".next", "dist", "out"];

/// Documentation is not scanned: it quotes markers as examples.
const SKIP_EXTENSIONS: &[&str] = &["md", "markdown", "mdx"];

/// Comment openers a marker must follow on its line.
const COMMENT_OPENERS: &[&str] = &["//", "#", "/*", "--", "<!--", ";", "*"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `ammit: mitigates T-001`: code that implements the protection.
    Mitigates,
    /// `ammit: verifies T-001`: a test or CI step that checks the protection.
    Verifies,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    pub kind: Kind,
    pub threat: String,
    pub file: String,
    pub line: usize,
}

/// A comment that starts like a marker but cannot be read as one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Malformed {
    pub file: String,
    pub line: usize,
    pub text: String,
}

#[derive(Debug, Default)]
pub struct ScanResult {
    pub files: Vec<String>,
    pub markers: Vec<Marker>,
    pub malformed: Vec<Malformed>,
    pub skipped_large: Vec<String>,
}

/// Scans `root`. `exclude` holds repository-relative path prefixes; `model_rel` is
/// the model file itself, which is never scanned for markers.
pub fn scan(
    root: &Path,
    exclude: &[String],
    model_rel: Option<&str>,
) -> std::io::Result<ScanResult> {
    let mut result = ScanResult::default();
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            // symlink_metadata: a link is reported as a link and never followed.
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                continue;
            }
            let rel = relative(root, &path);
            if exclude.iter().any(|p| crate::model::path_matches(p, &rel)) {
                continue;
            }
            if meta.is_dir() {
                let name = entry.file_name();
                if SKIP_DIRS.iter().any(|s| name == *s) {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            result.files.push(rel.clone());
            if Some(rel.as_str()) == model_rel {
                continue;
            }
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if SKIP_EXTENSIONS.iter().any(|s| ext.eq_ignore_ascii_case(s)) {
                continue;
            }
            if meta.len() > MAX_FILE_BYTES {
                result.skipped_large.push(rel);
                continue;
            }
            let bytes = fs::read(&path)?;
            if bytes.iter().take(8192).any(|b| *b == 0) {
                continue;
            }
            let text = String::from_utf8_lossy(&bytes);
            scan_text(&text, &rel, &mut result);
        }
    }
    result.files.sort();
    Ok(result)
}

/// Whether the scanner reads markers from this repository-relative path.
/// `ammit diff` uses it so that the base side follows the same rules as the scan.
pub fn reads_markers_from(rel: &str, exclude: &[String], model_rel: Option<&str>) -> bool {
    let mut parts: Vec<&str> = rel.split('/').collect();
    let name = parts.pop().unwrap_or("");
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    Some(rel) != model_rel
        && !parts.iter().any(|d| SKIP_DIRS.contains(d))
        && !SKIP_EXTENSIONS.iter().any(|s| ext.eq_ignore_ascii_case(s))
        && !exclude.iter().any(|p| crate::model::path_matches(p, rel))
}

fn relative(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Reads markers from one file's text.
pub fn scan_text(text: &str, file: &str, out: &mut ScanResult) {
    for (idx, line) in text.lines().enumerate() {
        let mut rest = line;
        let mut offset = 0;
        while let Some(pos) = rest.find("ammit:") {
            let before = line[..offset + pos].trim_end();
            let after = &rest[pos + "ammit:".len()..];
            if COMMENT_OPENERS.iter().any(|o| before.ends_with(o)) {
                parse_marker(after, file, idx + 1, out);
            }
            offset += pos + "ammit:".len();
            rest = &line[offset..];
        }
    }
}

fn parse_marker(after: &str, file: &str, line: usize, out: &mut ScanResult) {
    let mut words = after
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|w| !w.is_empty());
    let kind = match words.next() {
        Some("mitigates") => Kind::Mitigates,
        Some("verifies") => Kind::Verifies,
        _ => {
            out.malformed.push(Malformed {
                file: file.into(),
                line,
                text: excerpt(after),
            });
            return;
        }
    };
    let mut found = false;
    for word in words {
        if crate::model::is_valid_id(word) {
            found = true;
            out.markers.push(Marker {
                kind,
                threat: word.into(),
                file: file.into(),
                line,
            });
        } else {
            break;
        }
    }
    if !found {
        out.malformed.push(Malformed {
            file: file.into(),
            line,
            text: excerpt(after),
        });
    }
}

/// The start of a marker Ammit cannot read. The rest of the line may be megabytes of
/// generated text, or hold characters that confuse a terminal.
fn excerpt(text: &str) -> String {
    const MAX_CHARS: usize = 80;
    let text = text.trim();
    let mut short: String = text
        .chars()
        .take(MAX_CHARS)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if text.chars().nth(MAX_CHARS).is_some() {
        short.push_str("...");
    }
    short
}

#[cfg(test)]
mod tests {
    use super::*;

    fn markers(text: &str) -> ScanResult {
        let mut r = ScanResult::default();
        scan_text(text, "f.rs", &mut r);
        r
    }

    #[test]
    fn reads_markers_after_comment_openers() {
        let r = markers(
            "fn a() {} // ammit\u{3a} mitigates T-001, T-002 (reason)\n\
             # ammit\u{3a} verifies T-003\n\
             <!-- ammit\u{3a} verifies T-004 -->\n",
        );
        let ids: Vec<_> = r
            .markers
            .iter()
            .map(|m| (m.kind, m.threat.as_str(), m.line))
            .collect();
        assert_eq!(
            ids,
            vec![
                (Kind::Mitigates, "T-001", 1),
                (Kind::Mitigates, "T-002", 1),
                (Kind::Verifies, "T-003", 2),
                (Kind::Verifies, "T-004", 3),
            ]
        );
        assert!(r.malformed.is_empty());
    }

    #[test]
    fn ignores_markers_inside_strings() {
        let r = markers("let s = \"ammit\u{3a} mitigates T-001\";\n");
        assert!(r.markers.is_empty());
        assert!(r.malformed.is_empty());
    }

    #[test]
    fn reports_typos_instead_of_dropping_them() {
        let r = markers("// ammit\u{3a} mitigate T-001\n// ammit\u{3a} verifies\n");
        assert!(r.markers.is_empty());
        assert_eq!(r.malformed.len(), 2);
    }

    #[test]
    fn an_unreadable_marker_is_quoted_only_in_part() {
        let mut out = ScanResult::default();
        let line = format!(
            "// ammit{} nonsense \u{1b}[31m {}",
            ':',
            "x".repeat(100_000)
        );
        scan_text(&line, "a.js", &mut out);
        let text = &out.malformed[0].text;
        assert!(text.starts_with("nonsense"), "{text}");
        assert!(text.chars().count() <= 83 && !text.contains('\u{1b}'));
    }
}
