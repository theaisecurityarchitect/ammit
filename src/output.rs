//! Text, JSON and SARIF output for a check report.

use crate::check::{Finding, Level, Report};
use crate::diff::DiffReport;
use serde_json::{Value, json};

pub fn text(report: &Report) -> String {
    let mut out = format!(
        "Ammit: {} threats in {} ({} open, {} mitigated, {} accepted, {} transferred)\n",
        report.threats,
        report.system,
        report.open,
        report.mitigated,
        report.accepted,
        report.transferred
    );
    out.push_str(&findings_text(&report.findings));
    out
}

/// The findings as lines, followed by the PASSED or FAILED line.
pub fn findings_text(findings: &[Finding]) -> String {
    let mut out = String::new();
    for f in findings {
        let level = match f.level {
            Level::Error => "error",
            Level::Warning => "warning",
            Level::Note => "note",
        };
        let place = match (&f.file, f.line) {
            (Some(file), Some(line)) if line > 0 => format!(" {file}:{line}"),
            (Some(file), _) => format!(" {file}"),
            _ => String::new(),
        };
        out.push_str(&format!("{level}[{}]{place}: {}\n", f.rule, f.message));
    }
    let count = |l: Level| findings.iter().filter(|f| f.level == l).count();
    let (errors, warnings) = (count(Level::Error), count(Level::Warning));
    if errors > 0 {
        out.push_str(&format!("FAILED: {errors} errors, {warnings} warnings\n"));
    } else {
        out.push_str(&format!("PASSED: 0 errors, {warnings} warnings\n"));
    }
    out
}

pub fn diff_text(report: &DiffReport) -> String {
    let short: String = report.base_commit.chars().take(12).collect();
    format!(
        "Ammit diff against {} ({short}): {} changed files\n{}",
        report.base,
        report.changed_files.len(),
        findings_text(&report.findings)
    )
}

pub fn diff_json(report: &DiffReport) -> String {
    let mut v = serde_json::to_value(report).unwrap_or(Value::Null);
    if let Value::Object(map) = &mut v {
        map.insert("passed".into(), Value::Bool(!report.failed()));
    }
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

pub fn json(report: &Report) -> String {
    let mut v = serde_json::to_value(report).unwrap_or(Value::Null);
    if let Value::Object(map) = &mut v {
        map.insert("passed".into(), Value::Bool(!report.failed()));
    }
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

/// SARIF 2.1.0, for GitHub code scanning.
pub fn sarif(findings: &[Finding], model_path: &str) -> String {
    let mut rules: Vec<&str> = findings.iter().map(|f| f.rule).collect();
    rules.sort();
    rules.dedup();
    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            let level = match f.level {
                Level::Error => "error",
                Level::Warning => "warning",
                Level::Note => "note",
            };
            let uri = f.file.clone().unwrap_or_else(|| model_path.to_string());
            let mut region = json!({});
            if let Some(line) = f.line.filter(|l| *l > 0) {
                region = json!({ "startLine": line });
            }
            let mut location = json!({ "artifactLocation": { "uri": uri } });
            if region.as_object().is_some_and(|r| !r.is_empty()) {
                location["region"] = region;
            }
            json!({
                "ruleId": f.rule,
                "level": level,
                "message": { "text": f.message },
                "locations": [ { "physicalLocation": location } ],
            })
        })
        .collect();
    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "ammit",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/theaisecurityarchitect/ammit",
                "rules": rules.iter().map(|r| json!({ "id": r })).collect::<Vec<_>>(),
            }},
            "results": results,
        }],
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}
