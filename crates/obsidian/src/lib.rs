//! Hooks for the [cadence-obsidian](https://github.com/cameronsjo/cadence-obsidian) plugin.
//!
//! Obsidian vault-aware guards that preserve Obsidian's recoverability model.

/// Block `rm` inside an Obsidian vault — files should be moved to `.trash/` instead.
pub mod trash_guard;

/// SessionStart liveness check for [`trash_guard`]: probes each of its routes.
pub mod trash_guard_liveness;

/// Block git write operations inside an Obsidian vault unless scoped to `.claude/`.
pub mod vault_git_guard;
