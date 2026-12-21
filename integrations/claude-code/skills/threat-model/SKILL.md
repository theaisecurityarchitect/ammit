---
name: threat-model
description: Shows which threats from the project's threat model apply to the files you are about to change. Use it before editing code in a repository that has threats/model.toml, and when a change adds something new that could go wrong (new input, new network call, new secret, new permission).
allowed-tools: Bash(ammit context *)
---

# Work with the project's threat model

This repository keeps its threat model in `threats/model.toml`. A tool called Ammit
checks every change against it. Your job while coding is to keep the existing
protections intact and to notice when a change needs a new threat.

## Before you change files

Run this with the paths you are about to edit:

```sh
ammit context src/upload.rs src/auth/
```

It prints the components those paths belong to, the threats recorded for them, how
each is protected, and where the protecting code and its tests are. Read it before
you write code. If Ammit is not installed, read `threats/model.toml` directly.

## While you change code

- Code and tests point to threats with a plain comment: the word `ammit`, a colon,
  then `mitigates T-003` on the protecting code or `verifies T-003` on the test.
  Keep these comments with the code they describe. If you move the code, move the
  comment. If you delete a protection, say so to the user; do not delete it quietly.
- Do not add a marker to code that does not really do what the threat's protection
  says. A marker is a claim that people rely on.
- If your change adds a new way for something to go wrong, tell the user and propose
  a new threat entry (title, STRIDE category, severity, component). Propose it; the
  user decides.

## What you must leave to the user

People own `threats/model.toml`. Do not change a threat's status, remove a threat,
extend an acceptance, lower a severity or loosen `[policy]` to make a check pass.
If `ammit check` or `ammit diff` fails, fix the code, or explain the failure to the
user and ask what they want.

## Checking your work

```sh
ammit check              # the gate: open threats, missing evidence, expired acceptances
ammit diff --base main   # what this change does to the model and its markers
```

Both give the same answer every time and do not use an AI model. Report their
output to the user as it is, including failures.
