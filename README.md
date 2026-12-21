# Ammit

Ammit weighs every change against your threat model.

Your threat model lives in the repository, in `threats/model.toml`. Code and tests
point to the threats they handle with a plain comment:

```rust
// ammit: mitigates T-003 (signature checked before parsing)
fn verify(payload: &[u8]) -> Result<(), Error> { /* ... */ }

#[test] // ammit: verifies T-003
fn rejects_unsigned_payload() { /* ... */ }
```

`ammit check` fails when:

- a threat is still open,
- a threat is marked mitigated, but no code and no test carry its marker,
- a risk was accepted without a reason, an owner or an end date, or the date has passed,
- a marker names a threat that does not exist, or cannot be read.

The check is deterministic. It does not call an AI model, and it gives the same
answer on every run.

> Status: early research project, version 0.1. Not yet published.

## Commands

| Command | What it does |
|---|---|
| `ammit init` | Writes a starter `threats/model.toml`. |
| `ammit check [--format text\|json\|sarif]` | The gate. Exit code 1 on errors. SARIF works with GitHub code scanning. |
| `ammit context PATH...` | Lists the threats and protections for the files you are about to change. Useful for people and for coding agents. |

Planned: `ammit diff` (flags changes to risky parts without a look at the model),
`ammit review` (an AI reviewer that only proposes), a GitHub Action, Claude Code
skills and hooks. See [docs/DESIGN.md](docs/DESIGN.md).

## What Ammit does not do

- It checks that evidence exists, not that the protection works. A marker on the
  wrong function still counts; people review marker changes in the diff.
- It does not find threats for you. People write the model; the planned AI reviewer
  will only suggest.

## Ammit checks itself

This repository has its own threat model in [threats/model.toml](threats/model.toml),
and CI runs `ammit check` on every change.

## Licence

Apache-2.0
