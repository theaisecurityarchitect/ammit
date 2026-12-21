#!/bin/sh
# Claude Code hook: runs `ammit check` after a file was edited.
#
# ammit: mitigates T-016 (one fixed command; nothing from the edit is read or run)
#
# The hook ignores its input. It does not look at which file changed or what was
# written, so nothing in the repository can change what it runs. If the check
# fails, exit code 2 hands the report to Claude.

cd "${CLAUDE_PROJECT_DIR:-.}" || exit 0

# Nothing to do in projects without a threat model or without Ammit.
[ -f threats/model.toml ] || exit 0
command -v ammit >/dev/null 2>&1 || exit 0

if report=$(ammit check 2>&1); then
    exit 0
fi

printf '%s\n' "$report" >&2
printf '%s\n' "ammit check does not pass after this edit. Fix the code, or tell the user what failed. Do not change threats/model.toml to make it pass unless the user asks." >&2
exit 2
