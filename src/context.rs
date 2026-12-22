//! `ammit context`: which threats apply to the files someone is about to change.

use crate::check::Evidence;
use crate::model::Model;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Serialize)]
pub struct ContextThreat {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub mitigation: String,
    pub remaining: String,
    pub components: Vec<String>,
    pub mitigated_at: Vec<String>,
    pub verified_at: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Context {
    pub paths: Vec<String>,
    pub components: Vec<String>,
    pub unmapped: Vec<String>,
    pub threats: Vec<ContextThreat>,
}

pub fn context(model: &Model, paths: &[String], evidence: &HashMap<String, Evidence>) -> Context {
    let mut components = BTreeSet::new();
    let mut unmapped = Vec::new();
    for p in paths {
        let p = p.trim_start_matches("./");
        let found = model.components_for(p);
        if found.is_empty() {
            unmapped.push(p.to_string());
        }
        components.extend(found.into_iter().map(|c| c.id.clone()));
    }
    let threats = model
        .threats
        .iter()
        .filter(|t| t.components.iter().any(|c| components.contains(c)))
        .map(|t| {
            let e = evidence.get(&t.id).cloned().unwrap_or_default();
            ContextThreat {
                id: t.id.clone(),
                title: t.title.clone(),
                severity: t.severity.to_string(),
                status: t.status.to_string(),
                mitigation: t.mitigation.clone(),
                remaining: t.remaining.clone(),
                components: t.components.clone(),
                mitigated_at: e.mitigates,
                verified_at: e.verifies,
            }
        })
        .collect();
    Context {
        paths: paths.to_vec(),
        components: components.into_iter().collect(),
        unmapped,
        threats,
    }
}

pub fn text(ctx: &Context) -> String {
    let mut out = String::new();
    if ctx.components.is_empty() {
        out.push_str("These paths belong to no component in the threat model.\n");
        out.push_str("If they matter for security, add them to a component.\n");
        return out;
    }
    out.push_str(&format!("Components: {}\n", ctx.components.join(", ")));
    if !ctx.unmapped.is_empty() {
        out.push_str(&format!("Not in the model: {}\n", ctx.unmapped.join(", ")));
    }
    if ctx.threats.is_empty() {
        out.push_str("No threats are recorded for these components.\n");
        return out;
    }
    out.push_str("Keep these threats in mind:\n");
    for t in &ctx.threats {
        out.push_str(&format!(
            "- {} [{} / {}] {}\n",
            t.id, t.severity, t.status, t.title
        ));
        if !t.mitigation.is_empty() {
            out.push_str(&format!("  Protection: {}\n", t.mitigation));
        }
        if !t.remaining.trim().is_empty() {
            out.push_str(&format!("  Not covered: {}\n", t.remaining.trim()));
        }
        if !t.mitigated_at.is_empty() {
            out.push_str(&format!("  Code: {}\n", t.mitigated_at.join(", ")));
        }
        if !t.verified_at.is_empty() {
            out.push_str(&format!("  Checked by: {}\n", t.verified_at.join(", ")));
        }
    }
    out.push_str("Do not remove these protections. If your change creates a new risk, add a threat to the model.\n");
    out
}
