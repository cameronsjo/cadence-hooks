//! Enforce line limits on auto-memory files.
//!
//! MEMORY.md is loaded into every session's context window, so it must stay
//! under 200 lines. Topic files have a softer 300-line guideline.

use cadence_hooks_core::{Check, CheckResult, HookInput};

const MEMORY_HARD_LIMIT: usize = 200;
const MEMORY_SOFT_LIMIT: usize = 180;
const TOPIC_SOFT_LIMIT: usize = 300;

/// Nudges when a write leaves MEMORY.md past 200 lines or close to it. It never
/// blocks: a long index can be trimmed later (cameronsjo/cadence-hooks#1638).
pub struct MemoryGuard;

impl MemoryGuard {
    /// True when `path` is an auto-memory file: under the resolved Claude
    /// config dir's `projects/<slug>/memory/` tree.
    ///
    /// Anchoring here keeps the guard off unrelated project files that merely
    /// have a `memory/` directory (`docs/memory/`, `assets/memory/`) — #93.
    fn is_memory_path(path: &str) -> bool {
        if !path.contains("memory") {
            return false;
        }
        let config_dir = cadence_hooks_core::paths::claude_config_dir();
        Self::is_memory_path_under(path, &config_dir.to_string_lossy())
    }

    /// Pure form of [`Self::is_memory_path`], env-free for unit testing.
    ///
    /// Auto-memory lives at `<root>/projects/<slug>/memory/<file>`, so `memory`
    /// must sit *directly* under a single slug under `projects` — rooted at
    /// either the resolved `<config_dir>/projects/` (honoring a relocated
    /// `CLAUDE_CONFIG_DIR`) or a default `.claude/projects/` tree. A bare
    /// `…/memory/…`, or a `memory/` nested deeper in the slug's subtree
    /// (`projects/<slug>/docs/memory/…`), no longer matches (#93).
    fn is_memory_path_under(path: &str, config_dir: &str) -> bool {
        // Normalize before component matching: resolve `.`/`..` and `\` so a
        // traversal-addressed path (`projects/foo/docs/../memory/MEMORY.md`,
        // which resolves to `projects/foo/memory/MEMORY.md`) can't slip past the
        // anchor by presenting `docs` where `memory` should be. The prior loose
        // `contains("/memory/")` matched such paths incidentally; the anchor
        // must not regress that coverage.
        fn normalized_components(raw: &str) -> Vec<String> {
            let mut out: Vec<String> = Vec::new();
            for component in raw.replace('\\', "/").split('/') {
                match component {
                    "" | "." => {}
                    ".." if out.last().is_some_and(|last| last != "..") => {
                        out.pop();
                    }
                    value => out.push(value.to_owned()),
                }
            }
            out
        }

        let components = normalized_components(path);
        let config_components = normalized_components(config_dir);

        // Rooted at <config_dir>/projects/<slug>/memory/<file> — honors a
        // relocated CLAUDE_CONFIG_DIR whose dir isn't named ".claude".
        if let Some(rest) = components.strip_prefix(config_components.as_slice())
            && rest.len() >= 4
            && rest[0] == "projects"
            && rest[2] == "memory"
        {
            return true;
        }

        // Rooted at a default `.claude/projects/<slug>/memory/` anywhere in the
        // path: window of [.claude, projects, <slug>, memory].
        components
            .windows(4)
            .any(|w| w[0] == ".claude" && w[1] == "projects" && w[3] == "memory")
    }

    fn is_memory_md(path: &str) -> bool {
        path.ends_with("/MEMORY.md")
    }
}

impl Check for MemoryGuard {
    fn name(&self) -> &str {
        "memory-guard"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        let Some(path) = input.file_path() else {
            return CheckResult::allow();
        };

        if !Self::is_memory_path(&path) {
            return CheckResult::allow();
        }

        // Measure the *resulting* document, not the edit fragment (#92).
        // effective_content() simulates Edit/MultiEdit against the on-disk file;
        // for Write it's the content as-is. A call with no new text (an MCP
        // move, rename or delete) writes nothing to measure, so it is allowed
        // (#1922), as is a call whose result cannot be read (ADR-0001).
        let Some(content) = input.effective_content() else {
            return CheckResult::allow();
        };

        let line_count = content.lines().count();

        if Self::is_memory_md(&path) {
            if line_count > MEMORY_HARD_LIMIT {
                // An edit that leaves an over-limit file no longer than it stands
                // is the remedy, not the problem, so it gets its own wording (#1922).
                // Read the literal target, the file effective_content() edited.
                let current = input
                    .literal_file_path()
                    .and_then(|p| std::fs::read_to_string(p).ok())
                    .map_or(0, |c| c.lines().count());
                if line_count <= current {
                    let change = if line_count < current {
                        "down from"
                    } else {
                        "was"
                    };
                    return CheckResult::nudge(format!(
                        "⚠️  MEMORY.md is {line_count} lines (limit: {MEMORY_HARD_LIMIT}), \
                         {change} {current}. Keep moving details to topic files."
                    ));
                }
                return CheckResult::nudge(format!(
                    "⚠️  MEMORY.md is {line_count} lines (limit: {MEMORY_HARD_LIMIT}).\n\
                     Move details to topic files in the same directory.\n\
                     Keep MEMORY.md as a concise index under {MEMORY_HARD_LIMIT} lines."
                ));
            }
            if line_count >= MEMORY_SOFT_LIMIT {
                return CheckResult::nudge(format!(
                    "⚠️  MEMORY.md is {line_count}/{MEMORY_HARD_LIMIT} lines. \
                     Consider moving details to topic files."
                ));
            }
        } else {
            // Topic file
            if line_count > TOPIC_SOFT_LIMIT {
                return CheckResult::nudge(format!(
                    "⚠️  Topic file is {line_count} lines (soft limit: {TOPIC_SOFT_LIMIT}). \
                     Consider splitting into smaller topic files."
                ));
            }
        }

        CheckResult::allow()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_input(path: &str, lines: usize) -> HookInput {
        let content: String = (0..lines).map(|i| format!("Line {i}\n")).collect();
        HookInput {
            tool_name: Some("Write".into()),
            tool_input: Some(cadence_hooks_core::ToolInput {
                file_path: Some(path.into()),
                path: None,
                command: None,
                content: Some(content),
                new_string: None,
                old_string: None,
                ..Default::default()
            }),
            cwd: None,
            ..Default::default()
        }
    }

    #[test]
    fn non_memory_path_allowed() {
        let input = make_input("/project/src/main.rs", 500);
        let result = MemoryGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn memory_md_under_limit_allowed() {
        let input = make_input("/home/user/.claude/projects/foo/memory/MEMORY.md", 100);
        let result = MemoryGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn memory_md_at_soft_limit_warns() {
        let input = make_input("/home/user/.claude/projects/foo/memory/MEMORY.md", 185);
        let result = MemoryGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    /// The nudge for a write that takes MEMORY.md past the limit, told apart
    /// from the lower tier (`n/200 lines`) and from a shrinking edit (`down
    /// from`) by its text.
    fn assert_over_limit(result: CheckResult, lines: usize) {
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
        let message = result.message.unwrap_or_default();
        assert!(
            message.contains(&format!("MEMORY.md is {lines} lines (limit: 200).")),
            "{message}"
        );
    }

    #[test]
    fn memory_md_over_hard_limit_nudges() {
        let input = make_input("/home/user/.claude/projects/foo/memory/MEMORY.md", 250);
        let result = MemoryGuard.run(&input);
        assert_over_limit(result, 250);
    }

    #[test]
    fn topic_file_over_soft_limit_warns() {
        let input = make_input("/home/user/.claude/projects/foo/memory/debugging.md", 350);
        let result = MemoryGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn memory_md_exactly_at_hard_limit_warns() {
        let input = make_input("/home/user/.claude/projects/foo/memory/MEMORY.md", 200);
        let result = MemoryGuard.run(&input);
        // 200 >= MEMORY_SOFT_LIMIT (180), so warns
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn memory_md_exactly_at_soft_limit_warns() {
        let input = make_input("/home/user/.claude/projects/foo/memory/MEMORY.md", 180);
        let result = MemoryGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn memory_md_one_under_soft_limit_allowed() {
        let input = make_input("/home/user/.claude/projects/foo/memory/MEMORY.md", 179);
        let result = MemoryGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn memory_md_at_201_nudges() {
        let input = make_input("/home/user/.claude/projects/foo/memory/MEMORY.md", 201);
        let result = MemoryGuard.run(&input);
        assert_over_limit(result, 201);
    }

    #[test]
    fn topic_file_at_300_allowed() {
        let input = make_input("/home/user/.claude/projects/foo/memory/debugging.md", 300);
        let result = MemoryGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn topic_file_at_301_warns() {
        let input = make_input("/home/user/.claude/projects/foo/memory/debugging.md", 301);
        let result = MemoryGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn empty_memory_md_allowed() {
        let input = make_input("/home/user/.claude/projects/foo/memory/MEMORY.md", 0);
        let result = MemoryGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn no_path_allowed() {
        let input = HookInput {
            tool_name: Some("Write".into()),
            tool_input: None,
            cwd: None,
            ..Default::default()
        };
        let result = MemoryGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    // --- Unhappy path: edge cases ---

    #[test]
    fn path_with_memory_substring_but_not_dir() {
        // "memory" in filename but not as /memory/ dir segment
        let input = make_input("/project/src/in_memory_cache.rs", 500);
        let result = MemoryGuard.run(&input);
        // Contains "/memory/" check — "in_memory_cache" does NOT contain "/memory/"
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn topic_file_under_limit_allowed() {
        let input = make_input("/home/user/.claude/projects/foo/memory/patterns.md", 100);
        let result = MemoryGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn different_memory_path_formats() {
        // Various valid memory paths
        assert!(MemoryGuard::is_memory_path(
            "/home/user/.claude/projects/foo/memory/MEMORY.md"
        ));
        assert!(MemoryGuard::is_memory_path(
            "/home/user/.claude/projects/bar/memory/topic.md"
        ));
        assert!(!MemoryGuard::is_memory_path(
            "/home/user/.claude/projects/foo/src/main.rs"
        ));
    }

    #[test]
    fn is_memory_md_detection() {
        assert!(MemoryGuard::is_memory_md(
            "/home/user/.claude/projects/foo/memory/MEMORY.md"
        ));
        assert!(!MemoryGuard::is_memory_md(
            "/home/user/.claude/projects/foo/memory/topic.md"
        ));
        assert!(!MemoryGuard::is_memory_md(
            "/home/user/.claude/projects/foo/memory/MEMORY.txt"
        ));
    }

    #[test]
    fn single_line_memory_md() {
        let input = make_input("/home/user/.claude/projects/foo/memory/MEMORY.md", 1);
        let result = MemoryGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn large_topic_file() {
        let input = make_input("/home/user/.claude/projects/foo/memory/debugging.md", 1000);
        let result = MemoryGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    // --- #93: path anchored to the auto-memory root (pure, env-free) ---

    #[test]
    fn auto_memory_under_default_claude_matches() {
        assert!(MemoryGuard::is_memory_path_under(
            "/home/user/.claude/projects/foo/memory/MEMORY.md",
            "/home/user/.claude"
        ));
    }

    #[test]
    fn auto_memory_under_relocated_config_dir_matches() {
        // CLAUDE_CONFIG_DIR relocation: config dir not named ".claude".
        assert!(MemoryGuard::is_memory_path_under(
            "/custom/cfg/projects/foo/memory/MEMORY.md",
            "/custom/cfg"
        ));
    }

    #[test]
    fn project_docs_memory_is_not_auto_memory() {
        // #93: a real project file in a docs/memory/ dir must NOT be guarded.
        assert!(!MemoryGuard::is_memory_path_under(
            "/work/repo/docs/memory/MEMORY.md",
            "/home/user/.claude"
        ));
    }

    #[test]
    fn project_assets_memory_topic_is_not_auto_memory() {
        assert!(!MemoryGuard::is_memory_path_under(
            "/work/repo/assets/memory/notes.md",
            "/home/user/.claude"
        ));
    }

    #[test]
    fn memory_nested_under_slug_subtree_is_not_auto_memory() {
        // #93 (CodeRabbit): a `memory/` nested *inside* the projects tree but
        // below an extra subdir (docs/, assets/) is NOT auto-memory — `memory`
        // must sit directly under the slug. Both roots must reject it.
        assert!(!MemoryGuard::is_memory_path_under(
            "/custom/cfg/projects/foo/docs/memory/MEMORY.md",
            "/custom/cfg"
        ));
        assert!(!MemoryGuard::is_memory_path_under(
            "/home/user/.claude/projects/foo/docs/memory/MEMORY.md",
            "/home/user/.claude"
        ));
    }

    #[test]
    fn auto_memory_with_dot_dot_components_still_matches() {
        // A traversal-addressed auto-memory path resolves back to
        // projects/<slug>/memory/ and must still be guarded — the anchor must
        // not let `..` smuggle the real MEMORY.md past the hard limit.
        assert!(MemoryGuard::is_memory_path_under(
            "/home/user/.claude/projects/foo/docs/../memory/MEMORY.md",
            "/home/user/.claude"
        ));
    }

    // --- #92: measure the resulting document, not the edit fragment ---

    fn on_disk_memory(lines: usize) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let mem_dir = dir.path().join(".claude/projects/foo/memory");
        std::fs::create_dir_all(&mem_dir).unwrap();
        let path = mem_dir.join("MEMORY.md");
        let body: String = (0..lines).map(|i| format!("Line {i}\n")).collect();
        std::fs::write(&path, &body).unwrap();
        (dir, path.to_str().unwrap().to_string())
    }

    #[test]
    fn edit_pushing_near_limit_file_over_hard_limit_nudges() {
        // 195-line MEMORY.md + an Edit appending 30 lines = 225, over the limit.
        // Old code measured the 30-line fragment and said nothing.
        let (_dir, path) = on_disk_memory(195);
        let appended: String = (0..30).map(|i| format!("New {i}\n")).collect();
        let input = HookInput {
            tool_name: Some("Edit".into()),
            tool_input: Some(cadence_hooks_core::ToolInput {
                file_path: Some(path),
                old_string: Some("Line 194\n".into()),
                new_string: Some(format!("Line 194\n{appended}")),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_over_limit(MemoryGuard.run(&input), 225);
    }

    #[test]
    fn small_edit_to_small_memory_file_allowed() {
        let (_dir, path) = on_disk_memory(50);
        let input = HookInput {
            tool_name: Some("Edit".into()),
            tool_input: Some(cadence_hooks_core::ToolInput {
                file_path: Some(path),
                old_string: Some("Line 0\n".into()),
                new_string: Some("Line 0 edited\n".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            MemoryGuard.run(&input).outcome,
            cadence_hooks_core::Outcome::Allow
        );
    }

    #[test]
    fn multi_edit_pushing_file_over_hard_limit_nudges() {
        // content() is None for MultiEdit → old code measured the PRE-edit file
        // (195 lines, the lower tier). effective_content() simulates edits[].
        let (_dir, path) = on_disk_memory(195);
        let grown: String = (0..35).map(|i| format!("Grown {i}\n")).collect();
        let input = HookInput {
            tool_name: Some("MultiEdit".into()),
            tool_input: Some(cadence_hooks_core::ToolInput {
                file_path: Some(path),
                edits: Some(vec![cadence_hooks_core::EditOperation {
                    old_string: Some("Line 100\n".into()),
                    new_string: Some(grown),
                    replace_all: None,
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_over_limit(MemoryGuard.run(&input), 229);
    }

    // --- #1922: an over-limit MEMORY.md can still be shrunk, moved or renamed ---

    fn edit_removing(path: &str, from: usize, count: usize) -> HookInput {
        let removed: String = (from..from + count)
            .map(|i| format!("Line {i}\n"))
            .collect();
        HookInput {
            tool_name: Some("Edit".into()),
            tool_input: Some(cadence_hooks_core::ToolInput {
                file_path: Some(path.into()),
                old_string: Some(removed),
                new_string: Some(String::new()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn edit_shrinking_over_limit_memory_md_says_what_it_came_down_from() {
        let (_dir, path) = on_disk_memory(250);
        let result = MemoryGuard.run(&edit_removing(&path, 10, 10));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
        assert!(
            result
                .message
                .as_deref()
                .unwrap_or("")
                .contains("240 lines")
        );
    }

    #[test]
    fn edit_keeping_line_count_of_over_limit_memory_md_says_was() {
        let (_dir, path) = on_disk_memory(250);
        let input = HookInput {
            tool_name: Some("Edit".into()),
            tool_input: Some(cadence_hooks_core::ToolInput {
                file_path: Some(path),
                old_string: Some("Line 0\n".into()),
                new_string: Some("Line 0 edited\n".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let result = MemoryGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
        let msg = result.message.unwrap_or_default();
        assert!(
            msg.contains("250 lines") && msg.contains("was 250"),
            "{msg}"
        );
        assert!(!msg.contains("down from"), "{msg}");
    }

    #[test]
    fn write_replacing_over_limit_memory_md_judged_against_disk() {
        let (_dir, path) = on_disk_memory(250);
        let shorter = MemoryGuard.run(&make_input(&path, 230));
        assert_eq!(shorter.outcome, cadence_hooks_core::Outcome::Nudge);
        assert!(
            shorter
                .message
                .unwrap_or_default()
                .contains("down from 250"),
            "a shorter Write is the remedy"
        );
        assert_over_limit(MemoryGuard.run(&make_input(&path, 260)), 260);
    }

    #[test]
    fn edit_growing_over_limit_memory_md_still_nudges() {
        let (_dir, path) = on_disk_memory(250);
        let input = HookInput {
            tool_name: Some("Edit".into()),
            tool_input: Some(cadence_hooks_core::ToolInput {
                file_path: Some(path),
                old_string: Some("Line 0\n".into()),
                new_string: Some("Line 0\nMore\n".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_over_limit(MemoryGuard.run(&input), 251);
    }

    #[test]
    fn move_of_over_limit_memory_md_is_allowed() {
        let (dir, path) = on_disk_memory(250);
        let input = HookInput {
            tool_name: Some("mcp__fs__move_file".into()),
            tool_input: Some(cadence_hooks_core::ToolInput {
                path: Some(path),
                destination: Some(
                    dir.path()
                        .join(".claude/projects/foo/memory/old.md")
                        .to_string_lossy()
                        .into_owned(),
                ),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            MemoryGuard.run(&input).outcome,
            cadence_hooks_core::Outcome::Allow
        );
    }
}
