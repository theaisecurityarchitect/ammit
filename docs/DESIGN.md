# Ammit: design

Status: draft, not published. Licence: Apache-2.0 (like Khetem).

## The idea in one paragraph

In the Egyptian judgement of the dead, a heart is weighed against the feather of
Ma'at. If it is heavier, Ammit eats it. Here, every commit is weighed against the
project's threat model. If it leaves a known threat open, forgets one, or changes a
risky part of the system without anyone looking at the threat model, Ammit stops it.

Threat modelling asks four questions (Adam Shostack's framework):

1. What are we working on?
2. What can go wrong?
3. What are we going to do about it?
4. Did we do a good enough job?

Most teams answer 1 to 3 once, in a document nobody opens again. Ammit keeps the
answers in the repository, next to the code, and answers question 4 on every change.

## What it does

Two jobs, as asked:

- **While developing:** tells the developer or the coding agent which threats apply
  to the files they are touching, before they write code (`ammit context`).
- **While reviewing:** checks that no threat was forgotten and that every reported
  threat was really closed, with evidence in code and tests (`ammit check`,
  `ammit review`).

## Building blocks

### 1. The threat model as a file (`threats/model.toml`)

- System, components (with the paths that belong to them), assets, trust boundaries,
  data flows.
- Threats with a stable ID (`T-001`), STRIDE category, affected components, and a
  status: `open`, `mitigated`, `accepted`, `transferred`.
- `mitigated` needs evidence: a code marker and a test marker (see below).
- `accepted` needs a reason, an owner and an expiry date. After the date the threat
  counts as open again.
- Humans own this file. Ammit and its AI parts may only *propose* changes.

### 2. Markers in the code

```rust
// ammit: mitigates T-003 (signature checked before parsing)
fn verify(...) { ... }

#[test] // ammit: verifies T-003
fn rejects_unsigned_payload() { ... }
```

Plain comments, so they work in every language.

### 3. The CLI (`ammit`, Rust)

| Command | Deterministic? | What it does |
|---|---|---|
| `ammit init` | yes | Writes a starter model and the CI workflow. |
| `ammit check` | yes | Fails if a threat has no status, a mitigated threat lacks code or test evidence, an acceptance expired, or a marker names an unknown ID. Output: text, JSON, SARIF (GitHub code scanning). |
| `ammit diff --base <ref>` | yes | Maps changed files to components. Flags "model drift": a change to a component or trust boundary without a change to the model or a reviewed note. |
| `ammit context <paths>` | yes | Prints the threats and mitigations for those paths, for a human or an agent. |
| `ammit review --base <ref>` | no (AI) | Asks a model which threats the change adds or forgets. Writes proposals only. Never closes a threat, never edits the model. |

The deterministic checks are the gate. The AI reviewer is a second pair of eyes:
public benchmarks show AI reviewers miss most deliberately hidden flaws, so it must
never be the only check.

### 4. Integrations

- GitHub Action: `ammit check` and `ammit diff` on every pull request; SARIF upload.
- Claude Code: two skills (`threat-model`, `threat-review`), an agent definition for
  the reviewer, and a hook that runs `ammit context` when a file is opened for editing.
- Pre-commit hook for local use.

## Ammit's own threats (it must survive its own review)

| Threat | Protection | What remains open |
|---|---|---|
| A pull request edits the model to hide its own problem. | In CI the model is read from the base branch; model changes need a code owner's approval. | A code owner who approves carelessly. |
| Prompt injection in the diff, comments or PR text steers the AI reviewer. | The AI reviewer has no write token and no tools; its output is only a proposal; the deterministic gate does not depend on it. | Misleading proposals a human trusts. |
| Fake evidence: a marker on code that does not mitigate anything. | Mitigations need a test marker too; reviewers see marker changes in the diff. | Ammit checks that evidence exists, not that it is correct. |
| Supply chain of Ammit itself. | Few dependencies, `cargo deny`/`cargo audit` in CI, signed releases. | The Rust toolchain and the remaining crates. |
| Leaking the threat model (it is a map for attackers). | Works offline; the AI call is opt-in and sends only the parts the change touches. | Private repos still decide who reads the model. |

This table becomes `threats/model.toml` in this repository, so Ammit checks itself.

## Milestones

1. Model format, `check`, markers, JSON/SARIF output, own threat model. Tests.
2. `diff` and `context`, GitHub Action, pre-commit hook.
3. `review` with the Claude API, Claude Code skills, agent and hook.
4. Use it in the site repo and Khetem. Article and video.

## Prior art (checked 2026-12-21)

- OWASP pytm, Threagile: threat model as code, generate reports; no check of code
  evidence on every change.
- Grim Prompter: agent skill that writes an evidence-traced threat model and reviews
  changes against it; AI-driven, no deterministic gate.
- An open issue in another project (0sec-labs/0security #512) describes the gap Ammit
  fills: a committed, human-reviewed model that every later scan loads, read from the
  base branch.
