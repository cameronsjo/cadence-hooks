## Why

Agents create worktrees in improvised places: sibling directories (`<repo>-wt-<slug>`, `<repo>-wt/<branch>`), `/tmp`, and pi's `.pi/worktrees/`. Claude Code's `--worktree`/`EnterWorktree` and the cadence guards use `<primary>/.claude/worktrees/<slug>`, so a tree anywhere else is invisible to them and strays pile up. The git-workflow rule now names the one home; nothing reminds an agent of it at the moment it runs `git worktree add`.

Plan: cadence-ecosystem `docs/plans/2026-12-11-one-worktree-home.md`, Task 2. Threat model: cooperative (cadence-ecosystem ADR-0046), so the check is an advisory nudge that fails open.

## What Changes

- **New hook `guardrails warn-worktree-location`** (PreToolUse Bash, advisory, stateless). On each `git worktree add` it reads the path with the parse `enforce-worktree` already uses, resolves it from the payload `cwd` and any `git -C`, finds the owning repo's primary checkout (the parent of its git common dir, read from the filesystem), canonicalizes both, and nudges when the target is not under `<primary>/.claude/worktrees/`. Silent on anything it cannot read for certain (`cd`, `$VAR`, `~`, an unknown option, `--git-dir`/`--work-tree`, a bare repo, a submodule, no repo).
- **New per-repo switch `CADENCE_ALLOW_WORKTREE_ELSEWHERE`**, read from the owning repo's `.claude/settings.json` or `settings.local.json` env by this check only (`~/.dotfiles` keeps `~/.dotfiles-wt/` because chezmoi breaks on a nested source tree). It silences nothing else.
- The worktree recipe that `enforce-worktree` and `warn-branch-base` print, and `warn-subagent-worktree`'s message, name `<primary>/.claude/worktrees/<slug>`.
- The hook enters `PENDING_WIRING_HOOKS` until the cadence-guardrails `hooks.json` entry lands (plan Task 3).

## Capabilities

### Modified Capabilities

- `worktree-enforcement`: adds `warn-worktree-location`; the worktree recipe names the home under the primary checkout.

## Impact

- No subprocess: the primary checkout is read from `.git` files on disk.
- The switch is not a bypass (`tests/bypass_provenance_coverage.rs` `NOT_A_BYPASS`): it turns off a nudge that never blocks.
