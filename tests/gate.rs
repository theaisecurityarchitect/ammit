//! End-to-end tests: build a small repository on disk, run the real `ammit` binary.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A throwaway repository under the system temp folder, removed on drop.
struct Repo(PathBuf);

impl Repo {
    fn new() -> Repo {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ammit-test-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Repo(dir)
    }
    fn write(&self, rel: &str, text: &str) -> &Repo {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
        self
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Builds marker text without spelling the marker in this file, so Ammit's own
/// scan of this repository does not count these fixtures as evidence.
fn mark(kind: &str, ids: &str) -> String {
    format!("ammit{} {kind} {ids}", ':')
}

fn run(repo: &Repo, args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ammit"))
        .args(args)
        .arg("--root")
        .arg(repo.path())
        .env("AMMIT_TODAY", "2026-12-21")
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    (out.status.code().unwrap_or(-1), text)
}

const HEAD: &str = r#"
version = 1
[system]
name = "Test"
[[component]]
id = "api"
name = "API"
paths = ["src/"]
"#;

fn model(threats: &str) -> String {
    format!("{HEAD}\n{threats}")
}

const MITIGATED: &str = r#"
[[threat]]
id = "T-001"
title = "Unsigned payload accepted"
severity = "high"
components = ["api"]
status = "mitigated"
mitigation = "Signature is checked before parsing."
"#;

#[test]
fn mitigated_threat_with_code_and_test_evidence_passes() {
    let r = Repo::new();
    r.write("threats/model.toml", &model(MITIGATED))
        .write(
            "src/lib.rs",
            &format!("// {}\nfn verify() {{}}\n", mark("mitigates", "T-001")),
        )
        .write(
            "tests/t.rs",
            &format!("#[test] // {}\nfn t() {{}}\n", mark("verifies", "T-001")),
        );
    let (code, out) = run(&r, &["check"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("PASSED"), "{out}");
}

// ammit: verifies T-009
#[test]
fn open_threat_fails_by_default() {
    let r = Repo::new();
    r.write(
        "threats/model.toml",
        &model("[[threat]]\nid = \"T-001\"\ntitle = \"x\"\nseverity = \"low\"\ncomponents = [\"api\"]\nstatus = \"open\"\n"),
    )
    .write("src/lib.rs", "fn a() {}\n");
    let (code, out) = run(&r, &["check"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("threat-open"), "{out}");
}

#[test]
fn mitigated_without_evidence_fails() {
    let r = Repo::new();
    r.write("threats/model.toml", &model(MITIGATED))
        .write("src/lib.rs", "fn verify() {}\n");
    let (code, out) = run(&r, &["check"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("mitigation-without-code"), "{out}");
    assert!(out.contains("mitigation-without-test"), "{out}");
}

// ammit: verifies T-002
#[test]
fn marker_with_unknown_or_misspelled_id_fails() {
    let r = Repo::new();
    r.write("threats/model.toml", &model(MITIGATED))
        .write(
            "src/lib.rs",
            &format!(
                "// {}\n// {}\n// {}\n",
                mark("mitigates", "T-001"),
                mark("mitigates", "T-099"),
                mark("mitigate", "T-001")
            ),
        )
        .write("tests/t.rs", &format!("// {}\n", mark("verifies", "T-001")));
    let (code, out) = run(&r, &["check"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("marker-unknown-threat"), "{out}");
    assert!(out.contains("marker-malformed"), "{out}");
}

// ammit: verifies T-004
#[test]
fn acceptances_need_owner_reason_and_a_future_end_date() {
    let accepted = |extra: &str| {
        format!(
            "[[threat]]\nid = \"T-001\"\ntitle = \"x\"\nseverity = \"high\"\ncomponents = [\"api\"]\nstatus = \"accepted\"\n{extra}"
        )
    };
    let cases = [
        (
            "reason = \"r\"\nowner = \"o\"\nexpires = \"2027-01-31\"\n",
            0,
            "",
        ),
        (
            "reason = \"r\"\nowner = \"o\"\nexpires = \"2026-12-20\"\n",
            1,
            "acceptance-expired",
        ),
        (
            "owner = \"o\"\nexpires = \"2027-01-31\"\n",
            1,
            "acceptance-incomplete",
        ),
        (
            "reason = \"r\"\nexpires = \"2027-01-31\"\n",
            1,
            "acceptance-incomplete",
        ),
        (
            "reason = \"r\"\nowner = \"o\"\n",
            1,
            "acceptance-incomplete",
        ),
        (
            "reason = \"r\"\nowner = \"o\"\nexpires = \"2030-01-01\"\n",
            1,
            "acceptance-too-long",
        ),
    ];
    for (extra, want, rule) in cases {
        let r = Repo::new();
        r.write("threats/model.toml", &model(&accepted(extra)))
            .write("src/lib.rs", "fn a() {}\n");
        let (code, out) = run(&r, &["check"]);
        assert_eq!(code, want, "{extra}\n{out}");
        assert!(out.contains(rule), "{extra}\n{out}");
    }
}

// ammit: verifies T-005
#[test]
fn scanner_skips_symlinks_large_and_binary_files() {
    let outside = Repo::new();
    outside.write("secret.rs", &format!("// {}\n", mark("mitigates", "T-001")));
    let r = Repo::new();
    r.write("threats/model.toml", &model(MITIGATED))
        .write("tests/t.rs", &format!("// {}\n", mark("verifies", "T-001")));
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.path(), r.path().join("src")).unwrap();
    // A large file and a binary file, each carrying a marker that must not count.
    let big = format!(
        "// {}\n{}",
        mark("mitigates", "T-001"),
        "x".repeat(3 * 1024 * 1024)
    );
    r.write("big/huge.rs", &big);
    r.write(
        "bin/blob.rs",
        &format!("\0// {}\n", mark("mitigates", "T-001")),
    );
    let (code, out) = run(&r, &["check"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("mitigation-without-code"), "{out}");
    assert!(out.contains("file-too-large"), "{out}");
}

// ammit: verifies T-006
#[test]
fn hostile_or_sloppy_model_files_are_refused() {
    let r = Repo::new();
    r.write(
        "threats/model.toml",
        &format!("{HEAD}\nstatsu = \"open\"\n"),
    );
    let (code, out) = run(&r, &["check"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("not valid"), "{out}");

    let r = Repo::new();
    let padding = format!("# {}\n", "x".repeat(2 * 1024 * 1024));
    r.write("threats/model.toml", &format!("{HEAD}\n{padding}"));
    let (code, out) = run(&r, &["check"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("limit"), "{out}");
}

#[test]
fn context_lists_threats_for_changed_paths() {
    let r = Repo::new();
    r.write("threats/model.toml", &model(MITIGATED)).write(
        "src/lib.rs",
        &format!("// {}\n", mark("mitigates", "T-001")),
    );
    let (code, out) = run(&r, &["context", "src/lib.rs"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("T-001"), "{out}");
    assert!(out.contains("Signature is checked"), "{out}");
    assert!(out.contains("src/lib.rs:1"), "{out}");

    let (_, out) = run(&r, &["context", "README.md"]);
    assert!(out.contains("no component"), "{out}");
}

#[test]
fn sarif_output_is_valid_json_with_results() {
    let r = Repo::new();
    r.write("threats/model.toml", &model(MITIGATED))
        .write("src/lib.rs", "fn a() {}\n");
    let (code, out) = run(&r, &["check", "--format", "sarif"]);
    assert_eq!(code, 1);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["version"], "2.1.0");
    assert!(!v["runs"][0]["results"].as_array().unwrap().is_empty());
}

#[test]
fn init_writes_a_starter_model_and_refuses_to_overwrite() {
    let r = Repo::new();
    let (code, out) = run(&r, &["init"]);
    assert_eq!(code, 0, "{out}");
    assert!(r.path().join("threats/model.toml").exists());
    let (code, _) = run(&r, &["init"]);
    assert_eq!(code, 2);
    // The starter model has one open threat, so the first check fails on purpose.
    let (code, out) = run(&r, &["check"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("T-001"), "{out}");
}
