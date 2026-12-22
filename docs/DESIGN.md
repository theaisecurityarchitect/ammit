# Ammit: design

Status: early research project, version 0.1. Licence: Apache-2.0.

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
  actors with how far they are trusted, data flows, assumptions.
- Threats with a stable ID (`T-001`), STRIDE category, affected components, and a
  status: `open`, `mitigated`, `accepted`, `transferred`.
- `mitigated` needs evidence: a code marker and a test marker (see below).
- `remaining` says what a mitigation does not cover. `check` shows it on every run.
- `accepted` needs a reason, an owner and an expiry date. After the date the threat
  counts as open again.
- `[[removed]]` records why a threat was taken out (id, reason, owner). `[[reviewed]]`
  records that new files were looked at and need no new threat (paths, reason, owner).
- How to fill it in, and what a good entry looks like: [STANDARD.md](STANDARD.md).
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
| `ammit init` | yes | Writes a starter model. |
| `ammit check` | yes | Fails if a threat has no status, a mitigated threat lacks code or test evidence, an acceptance expired, or a marker names an unknown ID. Warns about source files in no component and components without a threat. Output: text, JSON, SARIF (GitHub code scanning). |
| `ammit diff --base <ref>` | yes | Reads the model at the base commit through git and compares. Errors in strict mode (`strict_diff`, the default): threat gone, status downgraded, acceptance extended, severity lowered, policy loosened, scan narrowed, marker deleted, actor trusted more, remaining risk no longer named. Warning: new file in a component without a new threat or a `[[reviewed]]` note. Output: text, JSON, SARIF. |
| `ammit draft [paths]` | no (AI) | Proposes a first threat model from the code, or additions to an existing one. Lists the files first and sends only with `--via` and a yes. Writes one new file, every threat `open`. Exits 2 if it could not run. |
| `ammit report` | yes | Writes the model and the result of the check as a Markdown page with a data flow diagram. Text from the model is escaped. |
| `ammit context <paths>` | yes | Prints the threats and mitigations for those paths, for a human or an agent. |
| `ammit review --base <ref>` | no (AI) | Builds a prompt from the diff, the diff findings and the threats of the touched components. Prints the prompt, or asks a model: through the installed Claude Code (`--via claude-cli`) or an OpenAI-compatible server such as one running Qwen (`--via openai-api`). Output: a list of suggestions, text or JSON. Exits 0 whatever the reviewer says, 2 if it could not run. Never closes a threat, never edits the model. |

Why strict mode looks at both sides: a change could remove a protection, mark its threat
as accepted with an invented owner, and switch the strict mode off, all at once. So strict
mode applies when it was on before the change or is on after it. A `[[removed]]` reason is
part of the change too, so it records the reason but does not approve anything. Approval is
a command-line option, which the CI takes from a place a pull request cannot edit.

How `diff` calls git: `std::process::Command` with fixed arguments, no shell. The ref
is checked (no leading `-`, no range, few characters), resolved once behind
`--end-of-options`, and only the commit hash is used after that. Everything read from
git has a byte limit.

How `review` keeps the reviewer harmless: no tools in the request, no write access,
repository text fenced as data, the answer parsed strictly into a bounded list, and
no exit code depends on it. Ammit has no network code: `claude` or the system's
`curl` does the sending, and only when `--via` names it. `curl` gets the key over
standard input, ignores its config file and follows no redirects. The server address
comes from the environment, never from the repository.

How `draft` keeps the AI model from deciding anything: the answer has no field for a
status or an ID that Ammit would read. Each threat must quote a line of the code that was
sent; Ammit looks the quote up, computes the line number itself and drops the threat if it
is not there. Strings are escaped, counts are limited, and the finished file is parsed
again before it is written with `create_new`. Because hostile code could talk the model
out of a threat, the summary counts gaps without the model: components and STRIDE
categories without a threat, files in no component, files that were not sent.

With `--via claude-cli`, Ammit starts the user's `claude` command. That program can
normally edit files and run commands, so it gets no tools, no MCP servers, no settings,
an empty working directory, a time limit and an output limit. The prompt goes in over
standard input. One gap needed its own fix: Claude Code attaches the file behind an
`@path` in a prompt even when it has no tools (seen with 2.1.355). Ammit therefore
replaces every `@` in repository text and also switches attachments off.

The deterministic checks are the gate. The AI reviewer is a second pair of eyes:
public benchmarks show AI reviewers miss most deliberately hidden flaws, so it must
never be the only check.

### 4. Integrations

- GitHub Action (`action.yml`, composite): builds Ammit, runs `check`, runs `diff` on
  pull requests, uploads SARIF. Minimal rights, outside actions pinned to commit
  hashes, no checkout credentials kept.
- Claude Code (`integrations/claude-code/`): a skill (`threat-model`, runs
  `ammit context` before edits), a skill that goes through a draft with the user
  (`threat-model-draft`), a read-only reviewer agent
  (`threat-model-reviewer`), and a hook that runs `ammit check` after edits.
- Pre-commit (`.pre-commit-hooks.yaml`, `docs/pre-commit.md`).

## Ammit's own threats (it must survive its own review)

| Threat | Protection | What remains open |
|---|---|---|
| A pull request edits the model to hide its own problem. | `ammit diff` reads the model from the base commit; weakening is an error, the setting before the change counts, and approval (`--approved`) comes from outside the change; model changes need a code owner's approval. | A code owner who approves carelessly. Reworded threats and markers kept on dead code: `diff` does not judge texts. |
| Prompt injection in the diff, comments or model text steers the AI reviewer. | The AI reviewer has no write token and no tools; diff text is fenced as data; its output is only a proposal; the deterministic gate does not depend on it. | Misleading proposals a human trusts. |
| Fake evidence: a marker on code that does not mitigate anything. | Mitigations need a test marker too; reviewers see marker changes in the diff; `diff` reports deleted markers. | Ammit checks that evidence exists, not that it is correct. |
| Supply chain of Ammit itself. | Three dependencies, no network code; `cargo deny` in CI. | The Rust toolchain and the remaining crates. No signed releases yet. |
| Leaking the threat model (it is a map for attackers). | Works offline; the AI call is opt-in and sends only the parts the change touches. | Private repos still decide who reads the model. |
| A hostile diff misuses the user's own Claude Code during `review --via claude-cli`. | No tools, servers, settings or attachments; empty folder; `@` replaced in all repository text. | Trust in Claude Code to honour its own options. |
| Hostile code steers `draft`, or `draft` sends too much. | Status, IDs and evidence are Ammit's; new files only; tracked files only, shown before sending. | Real quotes under a wrong claim, missing threats, secrets in an unknown format. A person must read list and draft. |
| A crafted ref name turns into a git option or a shell command. | No shell, fixed arguments, checked refs, commit hashes only. | Bugs in git itself. |
| The action or a hook gets too many rights. | Read-only rights, pinned actions, fixed commands, tests that read these files. | The rights the calling workflow grants. |

The full list is `threats/model.toml` in this repository, so Ammit checks itself.

## Milestones

1. [x] Model format, `check`, markers, JSON/SARIF output, `context`, `init`, own
   threat model. Tests.
2. [x] `diff`, GitHub Action, pre-commit hooks.
3. [x] `review` with an optional model call (Claude Code CLI or an OpenAI-compatible server), Claude Code skill, agent and hook.
4. [x] `draft` with a guided skill, coverage warnings in `check`.
5. [ ] A standard for threat models.
   - [x] `docs/STANDARD.md`; actors, flows, assumptions and `remaining` in the format.
   - [x] `ammit report` for reading.
   - [ ] Import of existing Markdown tables. Export to the OWASP schema.
   - [ ] Reminder when a model was not read for long, overview over several projects.
6. [ ] Use it in other projects. Article and video. Signed releases.

## Prior art (checked 2026-12-21)

- OWASP pytm, Threagile: threat model as code, generate reports; no check of code
  evidence on every change.
- Grim Prompter: agent skill that writes an evidence-traced threat model and reviews
  changes against it; AI-driven, no deterministic gate.
- OWASP Threat Model Library: a JSON Schema and a collection of threat models. Larger
  than what Ammit needs, with trust zones, data stores and risk scores; no link to code
  or tests.
- An open issue in another project (0sec-labs/0security #512) describes the gap Ammit
  fills: a committed, human-reviewed model that every later scan loads, read from the
  base branch.
