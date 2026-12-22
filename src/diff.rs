//! `ammit diff`: what a change does to the threat model and its evidence.
//!
//! The model of the base commit is the reference. A change that weakens the model
//! (a threat gone, a status downgraded, an acceptance stretched, a marker deleted)
//! is an error, unless someone outside the change approved it (`--approved`) or strict
//! mode was already off (`strict_diff = false`). Like `check`, this is deterministic.

use crate::check::{Finding, Level};
use crate::date;
use crate::model::{Model, Status, Trust, is_valid_id, path_matches};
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

/// Findings that mean: this change makes the model or its evidence weaker.
const WEAKENING: &[&str] = &[
    "threat-removed",
    "status-downgraded",
    "acceptance-extended",
    "severity-lowered",
    "marker-removed",
    "policy-weakened",
    "scan-narrowed",
    "trust-raised",
    "remaining-dropped",
];

/// The word that approves a looser `[policy]` or `[scan]` section or more trust.
const POLICY: &str = "policy";

/// Reads `--approved`: threat IDs and the word `policy`, separated by commas or spaces.
pub fn parse_approved(text: &str) -> Result<Vec<String>, String> {
    text.split([',', ' '])
        .filter(|w| !w.is_empty())
        .map(|w| {
            if w == POLICY || is_valid_id(w) {
                Ok(w.to_string())
            } else {
                Err("--approved takes threat IDs like T-001 and the word `policy`".to_string())
            }
        })
        .collect()
}

/// In strict mode a weakening stops the change. Only `approved` lets it pass, and that
/// comes from the command line, never from a file the change could edit.
// ammit: mitigates T-001 (weakening is an error; the setting before the change counts too)
// ammit: mitigates T-020 (approvals name one threat, stay visible, and are reported when unused)
fn enforce(strict: bool, approved: &[String], findings: &mut Vec<Finding>) {
    let mut used: Vec<&String> = Vec::new();
    for f in findings.iter_mut() {
        if !strict || !WEAKENING.contains(&f.rule) {
            continue;
        }
        let subject = f.threat.as_deref().unwrap_or(POLICY);
        match approved.iter().find(|a| *a == subject) {
            Some(a) => {
                used.push(a);
                f.level = Level::Warning;
                f.message.push_str(" (approved with --approved)");
            }
            None => {
                f.level = Level::Error;
                f.message = format!(
                    "{}. If this is intended, someone who may decide it runs diff with `--approved {subject}`",
                    f.message.trim_end_matches('.')
                );
            }
        }
    }
    let unused: Vec<Finding> = approved
        .iter()
        .filter(|a| !used.contains(a))
        .map(|a| {
            Finding::new(
                "approval-unused",
                Level::Note,
                format!("`--approved {a}` matches nothing in this change; take it back so it cannot cover a later one"),
            )
        })
        .collect();
    findings.extend(unused);
}

/// Compares the base model with the current one. `base` is `None` when the base
/// commit has no threat model yet.
pub fn compare(
    base: Option<&Model>,
    head: &Model,
    changes: &Changes,
    approved: &[String],
) -> Vec<Finding> {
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
        // Accepted to transferred drops the end date, so it counts as a step down too.
        if (old.status == Status::Mitigated && new.status != Status::Mitigated)
            || (old.status == Status::Accepted && new.status == Status::Transferred)
        {
            findings.push(
                Finding::new(
                    "status-downgraded",
                    Level::Warning,
                    format!("{} went from {} to {}", old.id, old.status, new.status),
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

    // ammit: mitigates T-025 (more trust and a vanished remaining risk count as weakening)
    for old in &base.threats {
        if let Some(new) = head.threat(&old.id)
            && new.status == Status::Mitigated
            && !old.remaining.trim().is_empty()
            && new.remaining.trim().is_empty()
        {
            findings.push(
                Finding::new(
                    "remaining-dropped",
                    Level::Warning,
                    format!(
                        "{} no longer says what remains (before: {})",
                        old.id,
                        old.remaining.trim()
                    ),
                )
                .threat(&old.id),
            );
        }
    }
    for old in base.actors.iter().filter(|a| a.trust < Trust::Full) {
        let message = match head.actors.iter().find(|a| a.id == old.id) {
            Some(new) if new.trust > old.trust => format!(
                "the trust in `{}` went from {} to {}",
                old.id, old.trust, new.trust
            ),
            None => format!(
                "the actor `{}` (trust: {}) is gone from the threat model",
                old.id, old.trust
            ),
            Some(_) => continue,
        };
        findings.push(Finding::new("trust-raised", Level::Warning, message));
    }
    for new in &head.assumptions {
        if !base.assumptions.iter().any(|a| a.text == new.text) {
            findings.push(Finding::new(
                "assumption-new",
                Level::Note,
                format!("new or changed assumption `{}`: {}", new.id, new.text),
            ));
        }
    }

    let (old, new) = (&base.policy, &head.policy);
    if new.fail_on_open > old.fail_on_open
        || (old.require_test_evidence && !new.require_test_evidence)
        || new.max_accept_days > old.max_accept_days
        || (old.strict_diff && !new.strict_diff)
    {
        findings.push(Finding::new(
            "policy-weakened",
            Level::Warning,
            "the [policy] section is less strict than at the base commit".into(),
        ));
    }

    let hidden: Vec<&str> = head
        .scan
        .exclude
        .iter()
        .filter(|p| !base.scan.exclude.iter().any(|b| path_matches(b, p)))
        .map(String::as_str)
        .collect();
    if !hidden.is_empty() {
        findings.push(Finding::new(
            "scan-narrowed",
            Level::Warning,
            format!("[scan] now leaves out more: {}", hidden.join(", ")),
        ));
    }

    removed_markers(changes, &mut findings);
    new_files(base, head, changes, &mut findings);
    enforce(old.strict_diff || new.strict_diff, approved, &mut findings);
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
        // These tests look at what is found; the strict mode has its own tests.
        let lenient = |text: &str| {
            let mut m = model(text);
            m.policy.strict_diff = false;
            m
        };
        compare(Some(&lenient(base)), &lenient(head), changes, &[])
            .iter()
            .map(|f| (f.rule, f.level))
            .collect()
    }

    const MITIGATED: &str = "status = \"mitigated\"\nmitigation = \"m\"";

    #[test] // ammit: verifies T-025
    fn more_trust_and_a_vanished_remaining_risk_need_approval() {
        let body = |trust: &str, rest: &str| {
            format!(
                "[[actor]]\nid = \"web\"\nname = \"Web\"\ntrust = \"{trust}\"\n{}",
                threat("T-001", &format!("{MITIGATED}\n{rest}"))
            )
        };
        let base = body("none", "remaining = \"no rate limit\"");
        let none = Changes::default();
        assert!(rules(&base, &base, &none).is_empty());
        let quiet = body("full", "");
        assert_eq!(
            rules(&base, &quiet, &none),
            vec![
                ("trust-raised", Level::Warning),
                ("remaining-dropped", Level::Warning)
            ]
        );
        let gone = threat("T-001", &format!("{MITIGATED}\nremaining = \"x\""));
        assert_eq!(
            rules(&base, &gone, &none),
            vec![("trust-raised", Level::Warning)]
        );
        let strict = |approved: &[String]| {
            compare(Some(&model(&base)), &model(&quiet), &none, approved)
                .iter()
                .filter(|f| f.level == Level::Error)
                .count()
        };
        assert_eq!(strict(&[]), 2);
        assert_eq!(strict(&["T-001".into(), "policy".into()]), 0);
        // Less trust, and saying more about what is left, is always fine.
        assert!(rules(&quiet, &base, &none).is_empty());
        let more = format!("{base}\n[[assumption]]\nid = \"a\"\ntext = \"t\"\n");
        assert_eq!(
            rules(&base, &more, &none),
            vec![("assumption-new", Level::Note)]
        );
    }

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
        let f = compare(None, &model(""), &Changes::default(), &[]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].level, Level::Note);
    }

    fn strict(base: &str, head: &str, changes: &Changes, ok: &str) -> Vec<(&'static str, Level)> {
        let ok = parse_approved(ok).unwrap();
        compare(Some(&model(base)), &model(head), changes, &ok)
            .iter()
            .map(|f| (f.rule, f.level))
            .collect()
    }

    #[test] // ammit: verifies T-001
    fn weakening_stops_the_change_and_cannot_switch_that_off_for_itself() {
        let none = Changes::default();
        let base = threat("T-001", MITIGATED);
        let accepted = threat(
            "T-001",
            "status = \"accepted\"\nreason = \"r\"\nowner = \"o\"\nexpires = \"2027-01-01\"",
        );
        let transferred = threat(
            "T-001",
            "status = \"transferred\"\nto = \"x\"\nreason = \"r\"",
        );
        let removed = "[[removed]]\nid = \"T-001\"\nreason = \"made up\"\nowner = \"o\"\n";
        let off = "[policy]\nstrict_diff = false\n";
        for (before, after, rule) in [
            (base.as_str(), accepted.as_str(), "status-downgraded"),
            (&accepted, &transferred, "status-downgraded"),
            (&base, removed, "threat-removed"),
            (&base, &base.replace("high", "low"), "severity-lowered"),
            (
                "",
                "[policy]\nrequire_test_evidence = false\n",
                "policy-weakened",
            ),
            ("", "[scan]\nexclude = [\"src/\"]\n", "scan-narrowed"),
            ("", off, "policy-weakened"),
        ] {
            assert_eq!(
                strict(before, after, &none, ""),
                vec![(rule, Level::Error)],
                "{after}"
            );
        }
        // Switching strict mode off in the same change does not help.
        let both = format!("{off}{accepted}");
        let found = strict(&base, &both, &none, "");
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|(_, l)| *l == Level::Error), "{found:?}");
        // Switching it on applies at once.
        let loose = format!("{off}{base}");
        assert_eq!(
            strict(&loose, &accepted, &none, ""),
            vec![("status-downgraded", Level::Error)]
        );
        // Off before and after: a warning, as the project chose earlier.
        assert_eq!(
            strict(&loose, &both, &none, ""),
            vec![("status-downgraded", Level::Warning)]
        );
    }

    #[test] // ammit: verifies T-020
    fn an_approval_covers_only_what_it_names() {
        let base = format!(
            "{}{}",
            threat("T-001", MITIGATED),
            threat("T-002", MITIGATED)
        );
        let open = base.replace(
            "status = \"mitigated\"\nmitigation = \"m\"",
            "status = \"open\"",
        );
        let none = Changes::default();
        assert_eq!(
            strict(&base, &open, &none, "T-001"),
            vec![
                ("status-downgraded", Level::Error),
                ("status-downgraded", Level::Warning)
            ]
        );
        assert_eq!(
            strict(&base, &base, &none, "T-001, policy"),
            vec![("approval-unused", Level::Note); 2]
        );
        // A threat that vanishes still needs its reason on record.
        assert_eq!(
            strict(&threat("T-001", MITIGATED), "", &none, "T-001")[0],
            ("threat-removed-without-reason", Level::Error)
        );
        assert!(parse_approved("").unwrap().is_empty());
        for bad in ["all", "T-001;T-002", "--x"] {
            assert!(parse_approved(bad).is_err(), "{bad}");
        }
    }
}
