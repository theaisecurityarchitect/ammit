//! The deterministic gate: compares the threat model with the markers in the code.

use crate::date;
use crate::model::{Model, Status, is_valid_id};
use crate::scan::{Kind, ScanResult};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Note,
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule: &'static str,
    pub level: Level,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threat: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

impl Finding {
    pub(crate) fn new(rule: &'static str, level: Level, message: String) -> Self {
        Finding {
            rule,
            level,
            message,
            threat: None,
            file: None,
            line: None,
        }
    }
    pub(crate) fn threat(mut self, id: &str) -> Self {
        self.threat = Some(id.to_string());
        self
    }
    pub(crate) fn at(mut self, file: &str, line: usize) -> Self {
        self.file = Some(file.to_string());
        self.line = Some(line);
        self
    }
}

/// Per-threat evidence found in the code.
#[derive(Debug, Default, Clone, Serialize)]
pub struct Evidence {
    pub mitigates: Vec<String>,
    pub verifies: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub system: String,
    pub threats: usize,
    pub open: usize,
    pub mitigated: usize,
    pub accepted: usize,
    pub transferred: usize,
    pub findings: Vec<Finding>,
    pub evidence: HashMap<String, Evidence>,
}

impl Report {
    pub fn failed(&self) -> bool {
        self.findings.iter().any(|f| f.level == Level::Error)
    }
}

pub fn check(model: &Model, scan: &ScanResult, today: i64) -> Report {
    let mut findings = Vec::new();
    check_structure(model, &mut findings);

    let mut evidence: HashMap<String, Evidence> = HashMap::new();
    for m in &scan.markers {
        let place = format!("{}:{}", m.file, m.line);
        let e = evidence.entry(m.threat.clone()).or_default();
        match m.kind {
            Kind::Mitigates => e.mitigates.push(place),
            Kind::Verifies => e.verifies.push(place),
        }
    }

    // ammit: mitigates T-002 (markers must name a threat that exists)
    for m in &scan.markers {
        match model.threat(&m.threat) {
            None => findings.push(
                Finding::new(
                    "marker-unknown-threat",
                    Level::Error,
                    format!(
                        "marker names {}, which is not in the threat model",
                        m.threat
                    ),
                )
                .threat(&m.threat)
                .at(&m.file, m.line),
            ),
            Some(t) if t.status != Status::Mitigated => findings.push(
                Finding::new(
                    "marker-on-unmitigated-threat",
                    Level::Warning,
                    format!("marker names {}, but its status is {}", t.id, t.status),
                )
                .threat(&t.id)
                .at(&m.file, m.line),
            ),
            Some(_) => {}
        }
    }
    for bad in &scan.malformed {
        findings.push(
            Finding::new(
                "marker-malformed",
                Level::Error,
                format!(
                    "cannot read this marker: `ammit: {}`; write `mitigates` or `verifies` followed by threat IDs",
                    bad.text
                ),
            )
            .at(&bad.file, bad.line),
        );
    }
    for file in &scan.skipped_large {
        findings.push(
            Finding::new(
                "file-too-large",
                Level::Warning,
                format!(
                    "not scanned: larger than {} bytes",
                    crate::scan::MAX_FILE_BYTES
                ),
            )
            .at(file, 0),
        );
    }

    for t in &model.threats {
        let e = evidence.get(&t.id).cloned().unwrap_or_default();
        match t.status {
            // ammit: mitigates T-009 (open threats fail the gate by default)
            Status::Open => {
                let level = if t.severity >= model.policy.fail_on_open {
                    Level::Error
                } else {
                    Level::Warning
                };
                findings.push(
                    Finding::new(
                        "threat-open",
                        level,
                        format!("{} ({}) is open: {}", t.id, t.severity, t.title),
                    )
                    .threat(&t.id),
                );
            }
            Status::Mitigated => {
                if t.mitigation.trim().is_empty() {
                    findings.push(
                        Finding::new(
                            "mitigation-undescribed",
                            Level::Warning,
                            format!("{} is mitigated, but the model does not say how", t.id),
                        )
                        .threat(&t.id),
                    );
                }
                if e.mitigates.is_empty() {
                    findings.push(
                        Finding::new(
                            "mitigation-without-code",
                            Level::Error,
                            format!(
                                "{} is marked mitigated, but no code carries `ammit: mitigates {}`",
                                t.id, t.id
                            ),
                        )
                        .threat(&t.id),
                    );
                }
                if model.policy.require_test_evidence && e.verifies.is_empty() {
                    findings.push(
                        Finding::new(
                            "mitigation-without-test",
                            Level::Error,
                            format!(
                                "{} is marked mitigated, but no test or CI step carries `ammit: verifies {}`",
                                t.id, t.id
                            ),
                        )
                        .threat(&t.id),
                    );
                }
            }
            // ammit: mitigates T-004 (acceptances need a reason, an owner and an end date)
            Status::Accepted => {
                let mut missing = Vec::new();
                if t.reason.trim().is_empty() {
                    missing.push("reason");
                }
                if t.owner.trim().is_empty() {
                    missing.push("owner");
                }
                match date::parse_days(t.expires.trim()) {
                    None => missing.push("expires (YYYY-MM-DD)"),
                    Some(day) if day < today => findings.push(
                        Finding::new(
                            "acceptance-expired",
                            Level::Error,
                            format!(
                                "the acceptance of {} ended on {}; decide again",
                                t.id, t.expires
                            ),
                        )
                        .threat(&t.id),
                    ),
                    Some(day) if day - today > i64::from(model.policy.max_accept_days) => findings
                        .push(
                            Finding::new(
                                "acceptance-too-long",
                                Level::Error,
                                format!(
                                    "the acceptance of {} runs until {}, longer than the policy's {} days",
                                    t.id, t.expires, model.policy.max_accept_days
                                ),
                            )
                            .threat(&t.id),
                        ),
                    Some(_) => {}
                }
                if !missing.is_empty() {
                    findings.push(
                        Finding::new(
                            "acceptance-incomplete",
                            Level::Error,
                            format!("{} is accepted but lacks: {}", t.id, missing.join(", ")),
                        )
                        .threat(&t.id),
                    );
                }
            }
            Status::Transferred => {
                if t.to.trim().is_empty() || t.reason.trim().is_empty() {
                    findings.push(
                        Finding::new(
                            "transfer-incomplete",
                            Level::Error,
                            format!("{} is transferred but lacks `to` or `reason`", t.id),
                        )
                        .threat(&t.id),
                    );
                }
            }
        }
    }

    for c in &model.components {
        let has_files = scan
            .files
            .iter()
            .any(|f| c.paths.iter().any(|p| crate::model::path_matches(p, f)));
        if !c.paths.is_empty() && !has_files {
            findings.push(Finding::new(
                "component-without-files",
                Level::Warning,
                format!("component `{}` names paths that match no file", c.id),
            ));
        }
    }

    findings.sort_by(|a, b| b.level.cmp(&a.level).then_with(|| a.threat.cmp(&b.threat)));
    let count = |s: Status| model.threats.iter().filter(|t| t.status == s).count();
    Report {
        system: model.system.name.clone(),
        threats: model.threats.len(),
        open: count(Status::Open),
        mitigated: count(Status::Mitigated),
        accepted: count(Status::Accepted),
        transferred: count(Status::Transferred),
        findings,
        evidence,
    }
}

fn check_structure(model: &Model, findings: &mut Vec<Finding>) {
    if model.version != 1 {
        findings.push(Finding::new(
            "model-version",
            Level::Error,
            format!(
                "model version {} is not supported; use version = 1",
                model.version
            ),
        ));
    }
    let components: HashSet<&str> = model.components.iter().map(|c| c.id.as_str()).collect();
    let assets: HashSet<&str> = model.assets.iter().map(|a| a.id.as_str()).collect();

    let mut seen = HashSet::new();
    for c in &model.components {
        if !seen.insert(c.id.as_str()) {
            findings.push(Finding::new(
                "duplicate-component",
                Level::Error,
                format!("component `{}` appears twice", c.id),
            ));
        }
    }
    for b in &model.boundaries {
        for side in &b.between {
            if !components.contains(side.as_str()) {
                findings.push(Finding::new(
                    "unknown-component",
                    Level::Error,
                    format!("boundary `{}` names unknown component `{side}`", b.id),
                ));
            }
        }
    }

    let mut seen = HashSet::new();
    for t in &model.threats {
        if !is_valid_id(&t.id) {
            findings.push(
                Finding::new(
                    "invalid-threat-id",
                    Level::Error,
                    format!("`{}` is not a valid threat ID; use a form like T-001", t.id),
                )
                .threat(&t.id),
            );
        }
        if !seen.insert(t.id.as_str()) {
            findings.push(
                Finding::new(
                    "duplicate-threat",
                    Level::Error,
                    format!("{} appears twice", t.id),
                )
                .threat(&t.id),
            );
        }
        if t.components.is_empty() {
            findings.push(
                Finding::new(
                    "threat-without-component",
                    Level::Warning,
                    format!(
                        "{} names no component, so `ammit context` cannot show it",
                        t.id
                    ),
                )
                .threat(&t.id),
            );
        }
        for c in &t.components {
            if !components.contains(c.as_str()) {
                findings.push(
                    Finding::new(
                        "unknown-component",
                        Level::Error,
                        format!("{} names unknown component `{c}`", t.id),
                    )
                    .threat(&t.id),
                );
            }
        }
        if model.removed.iter().any(|r| r.id == t.id) {
            findings.push(
                Finding::new(
                    "removed-threat-still-present",
                    Level::Error,
                    format!(
                        "{} is listed under [[removed]] and is also a threat; removed IDs cannot be used again",
                        t.id
                    ),
                )
                .threat(&t.id),
            );
        }
        for a in &t.assets {
            if !assets.contains(a.as_str()) {
                findings.push(
                    Finding::new(
                        "unknown-asset",
                        Level::Error,
                        format!("{} names unknown asset `{a}`", t.id),
                    )
                    .threat(&t.id),
                );
            }
        }
    }
    for r in &model.removed {
        if !is_valid_id(&r.id) || r.reason.trim().is_empty() || r.owner.trim().is_empty() {
            findings.push(
                Finding::new(
                    "removal-incomplete",
                    Level::Error,
                    format!(
                        "[[removed]] entry `{}` needs a valid id, a reason and an owner",
                        r.id
                    ),
                )
                .threat(&r.id),
            );
        }
    }
    for r in &model.reviewed {
        if r.paths.is_empty() || r.reason.trim().is_empty() || r.owner.trim().is_empty() {
            findings.push(Finding::new(
                "review-note-incomplete",
                Level::Error,
                format!(
                    "[[reviewed]] entry for `{}` needs paths, a reason and an owner",
                    r.paths.join(", ")
                ),
            ));
        }
    }
}
