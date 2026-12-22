# Review rules

Rules for anyone, human or agent, reviewing a pull request in this repo. Reviewers should read this file from the base branch, so a PR that changes it is reviewed under the old rules.

## What failure means here

`cadence-hooks` runs on nearly every tool call in a Claude Code session, and merged changes ship to users through an automated release. The costly failures are:

- **A false block.** Exit 2 stops the tool call. A guard that refuses a routine command stops the work of everyone who upgrades.
- **A guard whose own error blocks the user.** Parse failures, unreadable files and unknown subcommands must exit 0 or 1, never 2 (ADR-0001, guards fail open).
- **A hook that never runs.** A subcommand needs its clap variant, its `HOOKS` entry and the right event; wiring that does not match does nothing and reports no error.
- **A missed accident a guard is meant to catch,** such as a secret entering the context or local work destroyed.

## Evidence

- Give every finding a file and line, and a concrete failure: the input or state, and what goes wrong for whom. If you cannot name the failure, do not report it.
- Report at most five nits. Pick the five that matter most and give the count of the rest.

## Guards

Guards stop accidents by a cooperative model, not a deliberate attacker (cadence-ecosystem ADR-0046; the five rules are in `CLAUDE.md`).

- Review false positives first. Score the everyday-command corpus at the head against `origin/main`, with `CADENCE_METRICS_DIR` set to a scratch directory. A new ALLOW to BLOCK is Critical unless the operator accepted it. If you cannot run the corpus, say so.
- A guard may block only when it read the command exactly and the harm is costly to undo. When it cannot read a command, it allows. Report a new refusal that rests on a guess.
- Do not report a spelling only a deliberate attacker would type, and do not file an issue for one.
- This narrower view does not cover what a guard does with its own input. Text from a payload or a file that reaches a subprocess, a path or Claude's context gets the full review.

## Report as Important unless the PR explains why

The explanation can be in the PR description or a commit message. Report each of these when it has none:

- Any change to `scripts/check.sh`, `.claude/`, `.github/workflows/` or this file.
- A test change that removes or loosens an assertion, deletes a test, or skips one. An `#[ignore]` or a new early return counts as a skip. A PR that only adds tests is not a finding.

## Skip what CI checks

CI already covers these, so do not repeat them. If one is red at the head, say so in one line.

- `cargo fmt`, `cargo clippy -D warnings`, and `cargo test --workspace` on Linux, Windows and macOS.
- Release-profile timing budgets, and tests that write to the default metrics directory.
- New `CHANGELOG.md` bullets sitting under `[Unreleased]`.
- OpenSpec validation and the generated OpenSpec skills.
- `cargo audit` and `cargo deny` (bans, licenses, sources).

CI does not judge whether a verdict is right, whether the spec in `openspec/specs/` still matches the behavior, or whether a test would fail without the change. Spend the review there.
