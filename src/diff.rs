//! `ammit diff`: what a change does to the threat model and its evidence.
//!
//! The model of the base commit is the reference. A change that weakens the model
//! (a threat gone, a status downgraded, an acceptance stretched, a marker deleted)
//! is reported, so it cannot hide inside a large pull request. Like `check`, this is
//! deterministic.

use crate::check::{Finding, Level};
use crate::date;
use crate::model::{Model, Status, path_matches};
use crate::scan::{Kind, Marker};
use serde::Serialize;
use std::collections::BTreeMap;

/// What changed in the repository, as far as `diff` cares.
#[derive(Debug, Default)]
pub struct Changes {
    /// New files, relative to the repository root.
    pub added_files: Vec<String>,
    /// Markers in the changed files as they were at the base commit.
    pub base_markers: Vec<Marker>,
    /// Markers in the changed files as they are now.
    pub head_markers: Vec<Marker>,
}

#[derive(Debug, Serialize)]
pub struct DiffReport {
    pub base: String,
    pub base_commit: String,
    pub changed_files: Vec<String>,
    pub findings: Vec<Finding>,
}

impl DiffReport {
    pub fn failed(&self) -> bool {
        self.findings.iter().any(|f| f.level == Level::Error)
    }
}

/// Compares the base model with the current one. `base` is `None` when the base
/// commit has no threat model yet.
pub fn compare(base: Option<&Model>, head: &Model, changes: &Changes) -> Vec<Finding> {
    let mut findings = Vec::new();
    let Some(base) = base else {
        findings.push(Finding::new(
            "no-base-model",
            Level::Note,
            "the base commit has no threat model; nothing to compare".into(),
        ));
        return findings;
    };

    // ammit: mitigates T-001 (the base model is the reference; weakening it is reported)
    for old in &base.threats {
        let Some(new) = head.threat(&old.id) else {
            match head
                .removed
                .iter()
                .find(|r| r.id == old.id && !r.reason.trim().is_empty())
            {
                Some(r) => findings.push(
                    Finding::new(
                        "threat-removed",
                        Level::Note,
                        format!(
                            "{} was removed by {}: {}",
                            old.id,
                            r.owner.trim(),
                            r.reason.trim()
                        ),
                    )
                    .threat(&old.id),
                ),
                None => findings.push(
                    Finding::new(
                        "threat-removed-without-reason",
                        Level::Error,
                        format!(
                            "{} ({}) is gone from the threat model; add a [[removed]] entry with id, reason and owner, or put the threat back",
                            old.id, old.title
                        ),
                    )
                    .threat(&old.id),
                ),
            }
            continue;
        };
        if old.status == Status::Mitigated && new.status != Status::Mitigated {
            findings.push(
                Finding::new(
                    "status-downgraded",
                    Level::Warning,
                    format!("{} went from mitigated to {}", old.id, new.status),
                )
                .threat(&old.id),
            );
        }
        if old.status == Status::Open && new.status == Status::Accepted {
            findings.push(
                Finding::new(
                    "threat-accepted",
                    Level::Note,
                    format!("{} is newly accepted until {}", old.id, new.expires),
                )
                .threat(&old.id),
            );
        }
        if old.status == Status::Accepted
            && new.status == Status::Accepted
            && let (Some(before), Some(after)) = (
                date::parse_days(old.expires.trim()),
                date::parse_days(new.expires.trim()),
            )
            && after > before
        {
            findings.push(
                Finding::new(
                    "acceptance-extended",
                    Level::Warning,
                    format!(
                        "the acceptance of {} was extended from {} to {}",
                        old.id, old.expires, new.expires
                    ),
                )
                .threat(&old.id),
            );
        }
        if new.severity < old.severity {
            findings.push(
                Finding::new(
                    "severity-lowered",
                    Level::Warning,
                    format!(
                        "the severity of {} went from {} to {}",
                        old.id, old.severity, new.severity
                    ),
                )
                .threat(&old.id),
            );
        }
    }

    let (old, new) = (&base.policy, &head.policy);
    if new.fail_on_open > old.fail_on_open
        || (old.require_test_evidence && !new.require_test_evidence)
        || new.max_accept_days > old.max_accept_days
    {
        findings.push(Finding::new(
            "policy-weakened",
            Level::Warning,
            "the [policy] section is less strict than at the base commit".into(),
        ));
    }

    removed_markers(changes, &mut findings);
    new_files(base, head, changes, &mut findings);
    findings.sort_by(|a, b| b.level.cmp(&a.level).then_with(|| a.threat.cmp(&b.threat)));
    findings
}

/// A marker counts as removed when the changed files carry fewer markers of that
/// kind for that threat than before. Moving a marker to another file is fine.
fn removed_markers(changes: &Changes, findings: &mut Vec<Finding>) {
    let key = |m: &Marker| (m.threat.clone(), m.kind == Kind::Verifies);
    let mut before: BTreeMap<(String, bool), Vec<&Marker>> = BTreeMap::new();
    for m in &changes.base_markers {
        before.entry(key(m)).or_default().push(m);
    }
    for ((threat, verifies), old) in before {
        let now = changes
            .head_markers
            .iter()
            .filter(|m| key(m) == (threat.clone(), verifies))
            .count();
        if now >= old.len() {
            continue;
        }
        let kind = if verifies { "verifies" } else { "mitigates" };
        let mut files: Vec<&str> = old.iter().map(|m| m.file.as_str()).collect();
        files.dedup();
        findings.push(
            Finding::new(
                "marker-removed",
                Level::Warning,
                format!(
                    "{} of {} `{kind} {threat}` markers in the changed files were removed (before: {})",
                    old.len() - now,
                    old.len(),
                    files.join(", ")
                ),
            )
            .threat(&threat)
            .at(files[0], 0),
        );
    }
}

/// A new file in a component should come with a look at the threat model: either a
/// new threat for that component, or a new `[[reviewed]]` note that covers the file.
// ammit: mitigates T-012 (new files in a component need a new threat or a reviewed note)
fn new_files(base: &Model, head: &Model, changes: &Changes, findings: &mut Vec<Finding>) {
    for file in &changes.added_files {
        let components = head.components_for(file);
        if components.is_empty() {
            continue;
        }
        let new_threat = head.threats.iter().any(|t| {
            base.threat(&t.id).is_none()
                && t.components
                    .iter()
                    .any(|c| components.iter().any(|k| &k.id == c))
        });
        let new_note = head.reviewed.iter().any(|r| {
            !base.reviewed.contains(r)
                && !r.reason.trim().is_empty()
                && r.paths.iter().any(|p| path_matches(p, file))
        });
        if !new_threat && !new_note {
            let names: Vec<&str> = components.iter().map(|c| c.id.as_str()).collect();
            findings.push(
                Finding::new(
                    "new-file-without-threat",
                    Level::Warning,
                    format!(
                        "new file in component `{}`, but the threat model has no new threat for it; add one, or a [[reviewed]] note with paths, reason and owner",
                        names.join(", ")
                    ),
                )
                .at(file, 0),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = r#"
version = 1
[system]
name = "Test"
[[component]]
id = "api"
name = "API"
paths = ["src/"]
"#;

    fn threat(id: &str, rest: &str) -> String {
        format!(
            "[[threat]]\nid = \"{id}\"\ntitle = \"t\"\nseverity = \"high\"\ncomponents = [\"api\"]\n{rest}\n"
        )
    }

    fn model(body: &str) -> Model {
        Model::parse(&format!("{HEAD}\n{body}")).unwrap()
    }

    fn rules(base: &str, head: &str, changes: &Changes) -> Vec<(&'static str, Level)> {
        compare(Some(&model(base)), &model(head), changes)
            .iter()
            .map(|f| (f.rule, f.level))
            .collect()
    }

    const MITIGATED: &str = "status = \"mitigated\"\nmitigation = \"m\"";

    #[test] // ammit: verifies T-001
    fn a_vanished_threat_is_an_error_unless_a_reason_is_recorded() {
        let base = threat("T-001", MITIGATED);
        let none = Changes::default();
        assert_eq!(
            rules(&base, "", &none),
            vec![("threat-removed-without-reason", Level::Error)]
        );
        let reasoned =
            "[[removed]]\nid = \"T-001\"\nreason = \"feature deleted\"\nowner = \"Sam\"\n";
        assert_eq!(
            rules(&base, reasoned, &none),
            vec![("threat-removed", Level::Note)]
        );
        let empty_reason = "[[removed]]\nid = \"T-001\"\nreason = \" \"\nowner = \"Sam\"\n";
        assert_eq!(
            rules(&base, empty_reason, &none),
            vec![("threat-removed-without-reason", Level::Error)]
        );
    }

    #[test] // ammit: verifies T-001
    fn weakening_a_threat_or_the_policy_is_reported() {
        let none = Changes::default();
        let accepted = |date: &str| {
            format!("status = \"accepted\"\nreason = \"r\"\nowner = \"o\"\nexpires = \"{date}\"")
        };
        assert_eq!(
            rules(
                &threat("T-001", MITIGATED),
                &threat("T-001", "status = \"open\""),
                &none
            ),
            vec![("status-downgraded", Level::Warning)]
        );
        assert_eq!(
            rules(
                &threat("T-001", MITIGATED),
                &threat("T-001", &accepted("2027-01-01")),
                &none
            ),
            vec![("status-downgraded", Level::Warning)]
        );
        assert_eq!(
            rules(
                &threat("T-001", &accepted("2027-01-01")),
                &threat("T-001", &accepted("2027-06-01")),
                &none
            ),
            vec![("acceptance-extended", Level::Warning)]
        );
        assert_eq!(
            rules(
                &threat("T-001", MITIGATED),
                &threat("T-001", MITIGATED).replace("high", "low"),
                &none
            ),
            vec![("severity-lowered", Level::Warning)]
        );
        assert_eq!(
            rules("", "[policy]\nrequire_test_evidence = false\n", &none),
            vec![("policy-weakened", Level::Warning)]
        );
        // Unchanged or stricter: silent.
        assert!(
            rules(
                &threat("T-001", "status = \"open\""),
                &threat("T-001", MITIGATED),
                &none
            )
            .is_empty()
        );
    }

    fn marker(kind: Kind, threat: &str, file: &str) -> Marker {
        Marker {
            kind,
            threat: threat.into(),
            file: file.into(),
            line: 1,
        }
    }

    #[test] // ammit: verifies T-001
    fn a_deleted_marker_is_reported_but_a_moved_one_is_not() {
        let m = threat("T-001", MITIGATED);
        let deleted = Changes {
            base_markers: vec![
                marker(Kind::Mitigates, "T-001", "src/a.rs"),
                marker(Kind::Verifies, "T-001", "src/a.rs"),
            ],
            head_markers: vec![marker(Kind::Mitigates, "T-001", "src/a.rs")],
            ..Changes::default()
        };
        assert_eq!(
            rules(&m, &m, &deleted),
            vec![("marker-removed", Level::Warning)]
        );
        let moved = Changes {
            base_markers: vec![marker(Kind::Verifies, "T-001", "src/a.rs")],
            head_markers: vec![marker(Kind::Verifies, "T-001", "src/b.rs")],
            ..Changes::default()
        };
        assert!(rules(&m, &m, &moved).is_empty());
    }

    #[test] // ammit: verifies T-012
    fn a_new_file_in_a_component_needs_a_new_threat_or_a_note() {
        let old = threat("T-001", MITIGATED);
        let added = Changes {
            added_files: vec!["src/upload.rs".into(), "docs/notes.txt".into()],
            ..Changes::default()
        };
        assert_eq!(
            rules(&old, &old, &added),
            vec![("new-file-without-threat", Level::Warning)]
        );
        let with_threat = format!("{old}{}", threat("T-002", "status = \"open\""));
        assert!(rules(&old, &with_threat, &added).is_empty());
        let note = "[[reviewed]]\npaths = [\"src/upload.rs\"]\nreason = \"only moves code\"\nowner = \"Sam\"\n";
        assert!(rules(&old, &format!("{old}{note}"), &added).is_empty());
        // A note that was already in the base model does not cover new files.
        let broad = "[[reviewed]]\npaths = [\"src/\"]\nreason = \"old\"\nowner = \"Sam\"\n";
        assert_eq!(
            rules(&format!("{old}{broad}"), &format!("{old}{broad}"), &added),
            vec![("new-file-without-threat", Level::Warning)]
        );
    }

    #[test]
    fn no_base_model_is_only_a_note() {
        let f = compare(None, &model(""), &Changes::default());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].level, Level::Note);
    }
}
