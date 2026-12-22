//! `ammit report`: the threat model as a Markdown page for people to read.
//!
//! The page is made from `threats/model.toml` and the check's result, so nobody has to
//! keep a second document up to date. Deterministic, no AI model, nothing is sent.

use crate::check::Report;
use crate::model::{Model, Status, Threat};
use crate::review::clean;
use std::collections::HashMap;

/// Text from the model as plain Markdown text: no markup, no HTML, no table cells, no
/// links. The model may come from a stranger's pull request.
// ammit: mitigates T-026 (every text from the model is written as plain text)
fn plain(text: &str) -> String {
    let mut out = String::new();
    for c in clean(text, 4000).trim().chars() {
        match c {
            '&' | '<' | '>' | '|' | '`' | '*' | '_' | '[' | ']' | '\\' | '~' | '#' | '$' | '!'
            | '@' | ':' | '{' | '}' => out.push_str(&format!("&#{};", c as u32)),
            _ => out.push(c),
        }
    }
    out.replace("www.", "www&#46;").replace("WWW.", "WWW&#46;")
}

/// Text for a label in the diagram. Mermaid has its own syntax, so only letters, digits
/// and a few signs go in.
fn label(text: &str) -> String {
    let kept: String = clean(text, 80)
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || " .,-/()".contains(c) {
                c
            } else {
                ' '
            }
        })
        .collect();
    let words = kept.split_whitespace().collect::<Vec<_>>().join(" ");
    if words.is_empty() { "-".into() } else { words }
}

fn diagram(model: &Model) -> String {
    let mut out = String::from("```mermaid\nflowchart LR\n");
    let mut nodes: HashMap<&str, String> = HashMap::new();
    for (n, a) in model.actors.iter().enumerate() {
        nodes.insert(&a.id, format!("a{n}"));
        out.push_str(&format!(
            "  a{n}([\"{} (trust {})\"])\n",
            label(&a.name),
            a.trust
        ));
    }
    for (n, c) in model.components.iter().enumerate() {
        nodes.insert(&c.id, format!("c{n}"));
        out.push_str(&format!("  c{n}[\"{}\"]\n", label(&c.name)));
    }
    for f in &model.flows {
        if let (Some(from), Some(to)) = (nodes.get(f.from.as_str()), nodes.get(f.to.as_str())) {
            out.push_str(&format!("  {from} -->|\"{}\"| {to}\n", label(&f.data)));
        }
    }
    out.push_str("```\n");
    out
}

/// What the reader sees as the state of a threat.
fn state(t: &Threat) -> &'static str {
    match t.status {
        Status::Open => "open",
        Status::Mitigated if t.remaining.trim().is_empty() => "protected",
        Status::Mitigated => "partly protected",
        Status::Accepted => "accepted",
        Status::Transferred => "transferred",
    }
}

pub fn markdown(model: &Model, report: &Report) -> String {
    let mut out = format!("# Threat model: {}\n\n", plain(&model.system.name));
    out.push_str(
        "_Made by `ammit report` from the threat model file. Change that file, not this page._\n\n",
    );
    if !model.system.description.is_empty() {
        out.push_str(&format!("{}\n\n", plain(&model.system.description)));
    }
    let partly = model
        .threats
        .iter()
        .filter(|t| state(t) == "partly protected")
        .count();
    out.push_str(&format!(
        "**{} threats:** {} open, {} protected, {partly} partly protected, {} accepted, {} transferred. `ammit check`: **{}**\n\n",
        report.threats,
        report.open,
        report.mitigated - partly,
        report.accepted,
        report.transferred,
        if report.failed() { "failed" } else { "passed" }
    ));
    out.push_str(
        "Passed means: everything written here is decided and has evidence. It does not mean that the list is complete or the system safe.\n\n",
    );
    if !model.components.is_empty() {
        out.push_str(&format!("## What it is made of\n\n{}\n", diagram(model)));
    }
    if !model.assets.is_empty() {
        out.push_str("## What is worth protecting\n\n");
        for a in &model.assets {
            out.push_str(&format!("- **{}**", plain(&a.name)));
            if !a.description.is_empty() {
                out.push_str(&format!(" ({})", plain(&a.description)));
            }
            out.push('\n');
        }
        out.push('\n');
    }
    if !model.actors.is_empty() {
        out.push_str("## Who is trusted\n\n| Who | Trust | Notes |\n|---|---|---|\n");
        for a in &model.actors {
            out.push_str(&format!(
                "| {} | {} | {} |\n",
                plain(&a.name),
                a.trust,
                plain(&a.description)
            ));
        }
        out.push('\n');
    }
    if !model.assumptions.is_empty() {
        out.push_str("## What has to be true\n\nNothing here checks these points.\n\n");
        for a in &model.assumptions {
            out.push_str(&format!("- {}\n", plain(&a.text)));
        }
        out.push('\n');
    }
    out.push_str("## What can go wrong\n\n");
    let mut threats: Vec<&Threat> = model.threats.iter().collect();
    // Open ones first, then by severity; the order in the file decides the rest.
    threats.sort_by_key(|t| (t.status != Status::Open, std::cmp::Reverse(t.severity)));
    for t in threats {
        out.push_str(&format!(
            "### {}: {}\n\n**{}**, severity {}\n\n",
            plain(&t.id),
            plain(&t.title),
            state(t),
            t.severity
        ));
        if !t.description.is_empty() {
            out.push_str(&format!("{}\n\n", plain(&t.description)));
        }
        let mut line = |name: &str, text: &str| {
            if !text.trim().is_empty() {
                out.push_str(&format!("- {name}: {}\n", plain(text)));
            }
        };
        line("Protection", &t.mitigation);
        line("What remains", &t.remaining);
        line("Carried by", &t.to);
        line("Reason", &t.reason);
        line("Decided by", &t.owner);
        line("Until", &t.expires);
        if let Some(e) = report.evidence.get(&t.id) {
            line("In the code", &e.mitigates.join(", "));
            line("Tested in", &e.verifies.join(", "));
        }
        out.push('\n');
    }
    if !model.removed.is_empty() {
        out.push_str("## No longer there\n\n");
        for r in &model.removed {
            out.push_str(&format!(
                "- {}: {} ({})\n",
                plain(&r.id),
                plain(&r.reason),
                plain(&r.owner)
            ));
        }
    }
    out.trim_end().to_string() + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::ScanResult;

    #[test] // ammit: verifies T-026
    fn text_from_the_model_stays_text() {
        let evil =
            "x | <img src=y> [a](https://e.example) `c`\\n# H\\n``` www.e.example \\\"] --> z";
        let model = Model::parse(&format!(
            "version = 1\n[system]\nname = \"{evil}\"\n[[component]]\nid = \"a\"\nname = \"{evil}\"\n[[actor]]\nid = \"b\"\nname = \"{evil}\"\ntrust = \"none\"\n[[flow]]\nfrom = \"b\"\nto = \"a\"\ndata = \"{evil}\"\n[[threat]]\nid = \"T-001\"\ntitle = \"{evil}\"\nseverity = \"low\"\ncomponents = [\"a\"]\nstatus = \"open\"\n"
        ))
        .unwrap();
        let report = crate::check::check(&model, &ScanResult::default(), 0);
        let page = markdown(&model, &report);
        for bad in ["<img", "](", "://", "\n# H", "\"]  -->", "`c`"] {
            assert!(!page.contains(bad), "{bad}: {page}");
        }
        let around: Vec<&str> = page.split("```").step_by(2).collect();
        assert!(!around.concat().contains("www."), "{page}");
        // One diagram, and every line in it is one Ammit wrote.
        assert_eq!(page.matches("```").count(), 2, "{page}");
        assert_eq!(page.matches("-->").count(), 1, "{page}");
        // A row keeps its three cells.
        let row = page.lines().find(|l| l.ends_with("| none |  |")).unwrap();
        assert_eq!(row.matches('|').count(), 4, "{row}");
    }

    #[test] // ammit: verifies T-026
    fn the_page_shows_what_is_open_and_what_remains() {
        let model = Model::parse(
            "version = 1\n[system]\nname = \"S\"\n[[component]]\nid = \"a\"\nname = \"A\"\n[[threat]]\nid = \"T-001\"\ntitle = \"one\"\nseverity = \"critical\"\ncomponents = [\"a\"]\nstatus = \"mitigated\"\nmitigation = \"m\"\nremaining = \"replay\"\n[[threat]]\nid = \"T-002\"\ntitle = \"two\"\nseverity = \"low\"\ncomponents = [\"a\"]\nstatus = \"open\"\n",
        )
        .unwrap();
        let page = markdown(
            &model,
            &crate::check::check(&model, &ScanResult::default(), 0),
        );
        assert!(page.contains("**failed**"), "{page}");
        assert!(page.contains("1 open, 0 protected, 1 partly protected"));
        assert!(page.contains("- What remains: replay"));
        assert!(page.find("T-002").unwrap() < page.find("T-001").unwrap());
        assert!(page.contains("does not mean that the list is complete"));
    }
}
