# Ammit in Claude Code

Small files that bring the threat model into a Claude Code session. They are
examples: copy them into your project's `.claude/` folder and change them as you like.
You need `ammit` on your `PATH`.

| File | What it does |
|---|---|
| `skills/threat-model/SKILL.md` | A skill. Before Claude edits code, it runs `ammit context` on the files and reads which threats and protections apply. |
| `skills/threat-model-draft/SKILL.md` | A skill for the start. It has Ammit draft a threat model and goes through it with you, one threat at a time. You decide. |
| `agents/threat-model-reviewer.md` | A subagent that reviews a change against the threat model. It can only read and search (`Read`, `Grep`, `Glob`). |
| `hooks/ammit-check.sh` with `settings.example.json` | A hook that runs `ammit check` after each edit and tells Claude when the gate fails. |

## Install

From the root of your project:

```sh
mkdir -p .claude/skills .claude/agents .claude/hooks
cp -R path/to/ammit/integrations/claude-code/skills/threat-model .claude/skills/
cp -R path/to/ammit/integrations/claude-code/skills/threat-model-draft .claude/skills/
cp path/to/ammit/integrations/claude-code/agents/threat-model-reviewer.md .claude/agents/
cp path/to/ammit/integrations/claude-code/hooks/ammit-check.sh .claude/hooks/
chmod +x .claude/hooks/ammit-check.sh
```

Then merge the `hooks` block from `settings.example.json` into `.claude/settings.json`.

## How the pieces fit

- The skill gives Claude the threats for the files at hand, so it does not remove a
  protection by accident. It only pre-approves `ammit context`.
- The draft skill shows the file list first. Sending it to a model (`ammit draft --via`)
  is not pre-approved, so Claude Code asks you.
- The reviewer agent gives a second opinion. Ask for it by name, for example:
  "Run `ammit diff --base main`, then let the threat-model-reviewer look at the change."
- The hook runs the deterministic gate after every edit.

## What these files must not do

- The reviewer has no write or shell tools. Keep it that way: it reads text that an
  attacker may have written, so it must not be able to act on it.
- The hook runs one fixed command and ignores its input. Do not add file names or
  other values from the edit to the command line.
- None of this replaces the check in CI. A session can be run without hooks, and an
  AI reviewer misses things. `ammit check` and `ammit diff` in CI are the gate.
