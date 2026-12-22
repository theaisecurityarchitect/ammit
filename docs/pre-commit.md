# Ammit before every commit

Two ways to run Ammit locally before a commit is made. Both only read; they never
change your files.

## With pre-commit

If you use [pre-commit](https://pre-commit.com), add this to
`.pre-commit-config.yaml`. Use a full commit hash for `rev`, not a branch name.

```yaml
repos:
  - repo: https://github.com/theaisecurityarchitect/ammit
    rev: <full commit hash>
    hooks:
      - id: ammit-check
      - id: ammit-diff
```

pre-commit builds Ammit from source the first time, so you need a Rust toolchain.

- `ammit-check` is the gate: open threats, missing evidence, expired acceptances.
- `ammit-diff` compares your working tree with the last commit (`--base HEAD`). It
  fails when the change weakens the model or deletes a marker, and warns about new
  files in a component. If you mean to weaken it, run `ammit diff --base HEAD --approved
  T-001` yourself and commit with `SKIP=ammit-diff git commit`.

The very first commit of a new repository has nothing to compare with, so `ammit-diff`
stops there. Make that one commit with `SKIP=ammit-diff git commit`.

## With a plain git hook

If `ammit` is already on your `PATH`, a small shell script is enough. Save it as
`.git/hooks/pre-commit` and make it executable (`chmod +x .git/hooks/pre-commit`).

```sh
#!/bin/sh
# Runs Ammit before each commit. Stops the commit if the gate fails.
set -eu

if ! command -v ammit >/dev/null 2>&1; then
    echo "ammit is not installed; skipping the threat model check" >&2
    exit 0
fi

ammit check

# Compare with the last commit, if there is one.
if git rev-parse --verify --quiet HEAD >/dev/null; then
    ammit diff --base HEAD
fi
```

The script takes no arguments and builds no command from file names, so nothing in
the repository can change what it runs.

A local hook is a convenience. Anyone can skip it with `git commit --no-verify`, so
keep the check in CI as well (see the GitHub Action in the README).
