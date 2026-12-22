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

It warns when source files belong to no component and when a component has no threat.
If that is fine, say why in a `[[reviewed]]` note.

The check is deterministic. It does not call an AI model, and it gives the same
answer on every run. Ammit contains no network code.

> Status: early research project, version 0.1. Not on crates.io.

## Install

You need Rust 1.88 or later.

```sh
cargo install --locked --git https://github.com/theaisecurityarchitect/ammit
```

Then run `ammit init` in your repository for a commented starter file, or let an AI
model [propose a first draft](#a-first-threat-model-ammit-draft).

## Commands

| Command | What it does |
|---|---|
| `ammit init` | Writes a starter `threats/model.toml`. |
| `ammit check [--format text\|json\|sarif]` | The gate. Exit code 1 on errors. SARIF works with GitHub code scanning. |
| `ammit diff --base REF [--approved ID,...] [--format text\|json\|sarif]` | Compares with the threat model at a git commit. Exit code 1 when the change weakens it. |
| `ammit draft [PATH...] [--via claude-cli\|openai-api [--yes] \| --prompt-only]` | Shows which files an AI model would read, or asks it for a first threat model. |
| `ammit report` | Writes the threat model as a Markdown page with a diagram, to standard output. |
| `ammit context PATH...` | Lists the threats and protections for the files you are about to change. Useful for people and for coding agents. |
| `ammit review --base REF [--via claude-cli\|openai-api \| --prompt-only]` | Writes a prompt for an AI reviewer, or asks a model for suggestions. Never changes an exit code. |

Exit codes: 0 passed, 1 `check` or `diff` found errors, 2 Ammit could not run.

## The standard

[docs/STANDARD.md](docs/STANDARD.md) says how we do threat models: what one holds, where
it lives, what a good entry looks like, how to make one and how it stays true. Ammit
enforces the parts a program can check.

## A first threat model: `ammit draft`

```sh
ammit draft                      # lists the files a model would read; sends nothing
ammit draft --via claude-cli     # shows the list, asks, then sends
ammit check                      # fails until you have decided about every threat
```

The AI model proposes components, data flows, trust boundaries and threats. Ammit
writes them to `threats/model.toml`. If you already have a model, the additions go to
`threats/draft.toml` instead. Ammit never writes to an existing file.

What Ammit does itself:

- **It chooses the files.** Only files git tracks: source code, workflows, project files
  and the README. Tests, links, large files and files that look like they hold a secret
  stay out. The secret check knows common patterns only, so read the list. One request
  holds at most 400 KB; for more, run it per folder: `ammit draft --via claude-cli src/api/`.
- **It checks the evidence.** Each threat must quote a line of code. If the quote is not
  in the code that was sent, the threat is dropped. This proves that the line exists, not
  that the threat is real.
- **It sets every status to `open`** and gives out the IDs.
- **It lists the gaps:** components without a threat, STRIDE categories nobody proposed
  anything for, files the model did not see.

You decide about each threat: protect it and add markers, accept it with a reason, or
delete it. A draft misses things and gets things wrong. It is a start, not a finished
threat model.

Which model is asked works as in [`ammit review`](#ai-reviewer-ammit-review). Outside a
terminal, `--via` also needs `--yes`.

## What a change does to the model: `ammit diff`

`check` looks at the repository as it is. A pull request could pass it by deleting
the threat it breaks. `diff` closes that gap: it reads the model from the base commit
with git and compares.

| It finds | Level |
|---|---|
| A threat is gone | error |
| A status got weaker, for example from `mitigated` to `accepted` | error |
| An acceptance was extended or a severity lowered | error |
| An actor is trusted more or gone, or a `remaining` risk is no longer named | error |
| `[policy]` was loosened, or `[scan]` leaves out more files | error |
| A marker was deleted from the changed files | error |
| A new file in a component, with no new threat and no `[[reviewed]]` note | warning |

This is the strict mode, `strict_diff = true` in `[policy]`. It is on unless you switch
it off; then the errors above become warnings, except for a threat that is gone without a
reason. The setting from before the change counts too, so a change cannot switch it
off for itself.

Sometimes a weaker model is right: a feature is gone, a risk is accepted. Then someone
who may decide that names it outside the change:

```sh
ammit diff --base main --approved T-004          # or: --approved T-004,policy
```

An approved point stays visible as a warning. An approval that matches nothing is
reported, so take it back after use. A removed threat needs a recorded reason as well:

```toml
[[removed]]
id = "T-004"
reason = "The upload feature was deleted."
owner = "Asan Stefanski"

[[reviewed]]
paths = ["src/util.rs"]
reason = "Only string helpers; no new input or output."
owner = "Asan Stefanski"
```

Only errors fail the command. Warnings are for the person who reviews the change.

`diff` does not judge texts: someone can reword a threat or keep a marker on code that no
longer protects anything. Read changes to `threats/` and to workflow files yourself, and
require a code owner's review for them.

## GitHub Action

The repository is an action. It builds Ammit, runs `check`, runs `diff` against the
base of a pull request, and uploads both results as SARIF.

```yaml
permissions:
  contents: read

jobs:
  ammit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # only for the SARIF upload
    steps:
      - uses: actions/checkout@<full commit hash>
        with:
          persist-credentials: false
          fetch-depth: 0       # diff needs the base commit
      - uses: theaisecurityarchitect/ammit@<full commit hash>
        with:
          upload-sarif: ${{ github.event.pull_request.head.repo.fork != true }}
```

In a private repository without GitHub code scanning, set `upload-sarif: false`. The
results are still in the job's log.

Inputs: `root` (default `.`), `base` (default: the pull request's base commit),
`approved` (default empty, see above) and `upload-sarif` (default `true`). Take `approved`
from a place a pull request cannot change, for example a repository variable:
`approved: ${{ vars.AMMIT_APPROVED }}`. Clear the variable after the merge. The action needs no secrets. Pin it to a full commit
hash. See [.github/workflows/ammit.yml](.github/workflows/ammit.yml) for the workflow
Ammit uses on itself.

The action only stops a merge if GitHub waits for it. In the branch protection of `main`,
require a pull request and make this job a required status check, for administrators too.
If you work alone, leave the number of required approvals at zero; you can still merge
your own green pull requests.

## Before a commit

[docs/pre-commit.md](docs/pre-commit.md) shows a `pre-commit` setup and a plain git hook.

## AI reviewer: `ammit review`

`review` builds a prompt from the diff, the findings of `diff`, and the threats of
the components the change touches. The reviewer is asked for two things: threats the
change adds that the model lacks, and markers that look wrong.

- By default nothing is sent. Ammit prints the prompt, and you can give it to any
  model you like.
- `ammit review --base main --via claude-cli` asks through Claude Code, if `claude` is
  installed. It uses the sign-in you already have there, so you need no API key and no
  special build. Usage counts toward your Claude plan, or toward your API account if
  `claude` is set up with a key. Ammit starts `claude` with all tools, MCP servers,
  settings, hooks and file attachments switched off, in an empty folder. You need a
  recent version (tested with 2.1.355); an older one stops with an error.
- `ammit review --base main --via openai-api` asks any server that speaks the OpenAI
  chat format, for example Qwen on your own machine or network:

  ```sh
  export AMMIT_REVIEW_URL=http://127.0.0.1:8000/v1
  export AMMIT_REVIEW_MODEL=qwen3          # the server's name for the model
  export AMMIT_REVIEW_API_KEY=...          # only if the server wants a key
  ```

  `curl` does the sending. Plain `http://` works only for localhost and private network
  addresses; there, code and key travel unencrypted through your network.
- `--prompt-only` never sends anything. `AMMIT_REVIEW_MODEL` picks the model (default
  for `claude-cli`: `claude-opus-5-6`). That model needs 30-day data retention; if your organization has
  zero data retention, set `claude-opus-5-5`.
- Every `@` from the repository appears as `(at)` in the prompt. Claude Code attaches
  the file behind an `@path`, so a hostile diff could otherwise pull in private files.
- The reviewer gets no tools and cannot write anything. Text from the diff is
  treated as data, not as instructions. Its answer is a list of suggestions (text or
  JSON) and `review` always exits 0.

The gate stays `check` and `diff`. An AI reviewer can be wrong or be misled, so read
its suggestions as hints.

## Claude Code

[integrations/claude-code/](integrations/claude-code/) has a skill that runs
`ammit context` before edits, a skill that goes through a first draft with you threat by
threat, a read-only reviewer agent, and a hook that runs `ammit check` after edits.

## What Ammit does not do

- It checks that evidence exists, not that the protection works. A marker on the
  wrong function still counts; people review marker changes in the diff.
- It does not know which threats are real or whether the list is complete. `draft` and
  `review` only suggest; people decide.
- `diff` and `review` need git and a checkout that contains the base commit. `draft`
  needs git.

## Ammit checks itself

This repository has its own threat model in [threats/model.toml](threats/model.toml),
and CI runs `ammit check` and `ammit diff` on every change.

## Licence

Apache-2.0
