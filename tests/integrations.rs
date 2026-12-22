//! Checks on the integration files shipped with Ammit: the GitHub Action, the
//! workflows, the pre-commit hooks and the Claude Code files.

use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// `action.yml` and every workflow, with their paths.
fn ci_files() -> Vec<(String, String)> {
    let mut files = vec![("action.yml".to_string(), read("action.yml"))];
    let dir = root().join(".github/workflows");
    for entry in fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let rel = Path::new(".github/workflows").join(path.file_name().unwrap());
        files.push((
            rel.display().to_string(),
            fs::read_to_string(&path).unwrap(),
        ));
    }
    assert!(files.len() >= 3, "expected action.yml and two workflows");
    files
}

fn is_full_hash(s: &str) -> bool {
    s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit())
}

// ammit: verifies T-013
#[test]
fn outside_actions_are_pinned_to_a_full_commit_hash() {
    let mut seen = 0;
    for (name, text) in ci_files() {
        for line in text.lines() {
            let line = line.trim().trim_start_matches("- ");
            let Some(target) = line.strip_prefix("uses:") else {
                continue;
            };
            let target = target.split('#').next().unwrap().trim();
            if target.starts_with("./") {
                continue;
            }
            seen += 1;
            let (_, rev) = target
                .split_once('@')
                .unwrap_or_else(|| panic!("{name}: `{target}` has no @revision"));
            assert!(
                is_full_hash(rev),
                "{name}: `{target}` is not pinned to a commit hash"
            );
        }
    }
    assert!(seen >= 4, "expected to see the pinned actions");
}

// ammit: verifies T-013
#[test]
fn workflows_have_minimal_rights_and_keep_no_credentials() {
    for (name, text) in ci_files() {
        if name == "action.yml" {
            continue;
        }
        assert!(
            text.contains("\npermissions:\n  contents: read\n"),
            "{name}: needs top-level `permissions: contents: read`"
        );
        assert!(!text.contains("pull_request_target"), "{name}");
        assert!(!text.contains("write-all"), "{name}");
        for line in text.lines().map(|l| l.split('#').next().unwrap().trim()) {
            if line.ends_with(": write") {
                assert_eq!(line, "security-events: write", "{name}");
            }
        }
        assert_eq!(
            text.matches("actions/checkout@").count(),
            text.matches("persist-credentials: false").count(),
            "{name}: every checkout needs persist-credentials: false"
        );
        assert!(!text.contains("secrets."), "{name}: no secrets are needed");
    }
}

// ammit: verifies T-013
#[test]
fn the_action_never_pastes_inputs_into_a_shell_script() {
    let text = read("action.yml");
    let mut run_indent: Option<usize> = None;
    let mut script_lines = 0;
    for line in text.lines() {
        let indent = line.len() - line.trim_start().len();
        if let Some(at) = run_indent {
            if line.trim().is_empty() || indent > at {
                script_lines += 1;
                assert!(!line.contains("${{"), "expression inside a script: {line}");
                continue;
            }
            run_indent = None;
        }
        if let Some(rest) = line.trim().strip_prefix("run:") {
            assert!(!rest.contains("${{"), "expression inside a script: {line}");
            run_indent = Some(indent);
        }
    }
    assert!(script_lines >= 6, "expected to find the scripts");
    assert!(!text.contains("secrets.") && !text.contains("github.token"));
}

// ammit: verifies T-013
#[test]
fn pre_commit_hooks_run_fixed_commands() {
    let text = read(".pre-commit-hooks.yaml");
    let hooks = text.matches("- id:").count();
    assert_eq!(hooks, 2);
    assert_eq!(text.matches("pass_filenames: false").count(), hooks);
    for line in text.lines().filter(|l| l.trim().starts_with("entry:")) {
        let entry = line.trim().trim_start_matches("entry:").trim();
        assert!(
            ["ammit check", "ammit diff --base HEAD"].contains(&entry),
            "{entry}"
        );
    }
}

/// The value of one key in a Markdown file's front matter.
fn front_matter(text: &str, key: &str) -> Option<String> {
    let body = text.strip_prefix("---\n")?;
    let (head, _) = body.split_once("\n---\n")?;
    head.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}:")))
        .map(|v| v.trim().to_string())
}

// ammit: verifies T-016
#[test]
fn the_reviewer_agent_can_only_read() {
    let text = read("integrations/claude-code/agents/threat-model-reviewer.md");
    let tools = front_matter(&text, "tools").expect("the agent must list its tools");
    let tools: Vec<&str> = tools.split(',').map(str::trim).collect();
    assert!(!tools.is_empty());
    for tool in tools {
        assert!(
            ["Read", "Grep", "Glob"].contains(&tool),
            "the reviewer must not have the tool `{tool}`"
        );
    }
    assert!(front_matter(&text, "permissionMode").is_none());
}

// ammit: verifies T-016
#[test]
fn the_hook_runs_one_fixed_command_and_ignores_its_input() {
    let script = read("integrations/claude-code/hooks/ammit-check.sh");
    let code: Vec<&str> = script
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert!(code.contains(&"if report=$(ammit check 2>&1); then"));
    for line in &code {
        for word in [
            "eval",
            "$1",
            "$@",
            "$*",
            "jq",
            "cat",
            "read ",
            "xargs",
            "sh -c",
            "tool_input",
        ] {
            assert!(!line.contains(word), "`{word}` in the hook: {line}");
        }
    }
    // `ammit` is started exactly once, with no variable on its command line.
    let calls: Vec<&&str> = code.iter().filter(|l| l.contains("ammit check")).collect();
    assert_eq!(calls.len(), 2, "one call and one message");

    let settings: serde_json::Value =
        serde_json::from_str(&read("integrations/claude-code/settings.example.json")).unwrap();
    let hooks = settings["hooks"]["PostToolUse"].as_array().unwrap();
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0]["matcher"], "Edit|Write");
    assert_eq!(
        hooks[0]["hooks"][0]["command"],
        "\"${CLAUDE_PROJECT_DIR}\"/.claude/hooks/ammit-check.sh"
    );
}

// ammit: verifies T-016
#[test]
fn the_skill_pre_approves_only_ammit_context() {
    let text = read("integrations/claude-code/skills/threat-model/SKILL.md");
    assert_eq!(
        front_matter(&text, "allowed-tools").as_deref(),
        Some("Bash(ammit context *)")
    );
    assert!(text.contains("People own `threats/model.toml`"));
}

// ammit: verifies T-016, T-023
#[test]
fn the_draft_skill_sends_nothing_unasked_and_leaves_decisions_to_the_user() {
    let text = read("integrations/claude-code/skills/threat-model-draft/SKILL.md");
    // No wildcard: `ammit draft --via ...` must still ask for permission.
    assert_eq!(
        front_matter(&text, "allowed-tools").as_deref(),
        Some("Bash(ammit draft), Bash(ammit check)")
    );
    for rule in [
        "Ask the user before you send",
        "One threat at a time",
        "Never decide for the user",
        "The draft is not complete",
    ] {
        assert!(text.contains(rule), "missing: {rule}");
    }
}

/// These files are copied into other projects. A marker for one of Ammit's own
/// threats would be an unknown threat there and fail their check.
#[test]
fn files_meant_for_copying_carry_no_markers() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("integrations/claude-code");
    for folder in ["skills", "agents", "hooks"] {
        let found = ammit::scan::scan(&root.join(folder), &[], None).unwrap();
        assert!(found.markers.is_empty(), "{folder}: {:?}", found.markers);
    }
}
