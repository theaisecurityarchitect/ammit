# How we do threat models

This is the standard Ammit works by: what a threat model holds, where it lives, how it
is made, and how it stays true. It builds on Adam Shostack's four questions and on
STRIDE. `ammit check` and `ammit diff` enforce the parts a program can check; those are
marked with ⚙. The rest is up to people.

## 1. Where it lives

- One file per repository: `threats/model.toml`. ⚙
- It is versioned with the code and changes in the same pull request as the code.
- This file is the only source. Pages for reading are made from it, not written by hand.
- `threats/draft.toml` holds proposals that nobody has decided about. It is not part of
  the model and does not stay in the repository.

A threat model names weak spots. If the repository is public, the model is public too.
Report a gap that can be attacked today in private, fix it, and then write it down.

## 2. What it holds

| Section | Question it answers | Needed |
|---|---|---|
| `[system]` | What is this, in one or two sentences? | yes ⚙ |
| `[[component]]` | Which parts are there, and which files belong to them? | yes |
| `[[asset]]` | What is worth protecting? | yes |
| `[[actor]]` | Who or what is outside, and how far do we trust it? | yes |
| `[[flow]]` | What data travels between them? | for data that crosses a boundary |
| `[[boundary]]` | Where does trust change? | yes |
| `[[assumption]]` | What has to be true, although nothing here checks it? | if there are any |
| `[[threat]]` | What can go wrong, and what did we do about it? | yes |
| `[[removed]]`, `[[reviewed]]` | Why is a threat gone? Why did new code need none? | when it happens ⚙ |
| `[policy]` | How strict is the check? | the defaults are fine |

```toml
[[actor]]
id = "sender"
name = "Webhook sender"
trust = "none"          # none, partial or full

[[flow]]
from = "sender"         # an actor or a component
to = "api"
data = "order as JSON, with a signature"

[[assumption]]
id = "proxy-limit"
text = "The proxy in front refuses bodies over 1 MB."
```

`trust = "none"` is the normal case for anything that comes from outside. `full` means:
this party can do harm if it wants to, and nothing here stops it.

## 3. What a good threat looks like

```toml
[[threat]]
id = "T-003"
title = "Someone sends a forged order and the shop ships it"
stride = ["spoofing"]
severity = "high"
components = ["api"]
assets = ["orders"]
status = "mitigated"
mitigation = "The signature is checked before the body is read."
remaining = "A captured order can be sent again; there is no check for repeats."
```

- **The title says who does what, and what happens then.** "SQL injection" is a kind of
  attack, not a threat. "Someone reads other customers' orders through the search field"
  is one.
- **One threat, one entry.** If two parts need different protections, split it.
- **The mitigation says what the code does,** not what it should do.
- **`remaining` says what is still possible.** Leave it out only if you know of nothing.
- **IDs are never used twice.** ⚙ A threat that is gone gets a `[[removed]]` entry. ⚙

Severity, by what happens if it works:

| Severity | Meaning |
|---|---|
| critical | Someone takes over the system, or reads or changes everyone's data. |
| high | Real harm to users or to the project, without unusual luck. |
| medium | Harm that is limited, or that needs special conditions. |
| low | A nuisance, or a step that only helps with something else. |

## 4. The five states

| State | How it is written | What it needs |
|---|---|---|
| Open | `status = "open"` | A fix or a decision. The check fails. ⚙ |
| Protected | `status = "mitigated"` | `mitigation`, a marker in the code and one in a test. ⚙ |
| Partly protected | `mitigated` with `remaining` | The same, and it is shown on every run. ⚙ |
| Accepted | `status = "accepted"` | Reason, owner and an end date. ⚙ |
| Somebody else's | `status = "transferred"` | Who carries it, and why. ⚙ |

If what remains would be high or critical on its own, `remaining` is not enough. Make it a
threat of its own, so that someone has to accept it by name and with an end date.

Only a person accepts a risk. A tool or an AI model never fills in reason or owner.

## 5. Evidence

A protection that nobody tests is a hope. So:

- The marker `mitigates` sits on the code that protects, not on the module around it. ⚙
  (Ammit checks that it exists, not where it sits.)
- The marker `verifies` sits on a test that **fails when the protection is taken out**.
  Try it once: remove the protection, run the test, put it back.
- For limits ("size, depth and effort are bounded"), test the way around them too: input
  that is damaged, repeated, empty, or just below each limit but large in combination.

## 6. How to make one

1. **What are we working on?** Write system, components, assets, actors and flows.
   `ammit draft` proposes a first version from the code; `ammit init` writes an empty one.
2. **What can go wrong?** Follow every flow from an actor you do not trust. Go through
   STRIDE for each component. Ask what went wrong before.
3. **What do we do about it?** Decide each threat: protect, accept, hand over, or it is
   not real. One after the other, highest severity first.
4. **Did we do a good job?** `ammit check` passes. Someone who did not write the model
   reads it. Look at the gaps: parts without a threat, code that belongs to no part.

A draft from an AI model is a start. It misses things, and it can be wrong with a correct
quote.

## 7. How it stays true

| When | What to do |
|---|---|
| Before changing code | `ammit context <files>` shows what protects them. |
| With every change | `ammit check` and `ammit diff` run in CI. ⚙ Set them as required checks, so that the merge waits for them. |
| New input, network call, secret or permission | Add a threat, or a `[[reviewed]]` note with the reason. Ammit warns about new files without either. ⚙ |
| A gap was found | Fix it, add the test that would have caught it, correct the entry that promised too much. |
| An acceptance ends | Decide again. The check fails until someone does. ⚙ |
| Once a year, and after a larger rebuild | Read the whole model: do actors, assumptions and severities still hold? |

What weakens the model needs approval from outside the change (`--approved`). ⚙ That
covers a threat that is gone, a lower status or severity, a removed marker, a looser
policy, more trust in an actor, and a `remaining` that disappears.

## 8. What the check cannot tell you

It does not know whether the list is complete, whether a protection works, or whether a
text is true. A green check means: everything written down has been decided and has
evidence. It does not mean the system is safe.
