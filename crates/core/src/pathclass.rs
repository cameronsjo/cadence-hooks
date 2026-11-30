//! Lexical path normalization for carve-out matching.
//!
//! The `path → class` map that once lived here lost its last consumer with the
//! recursive-delete guard (cameronsjo/cadence-ecosystem#582) and was deleted.
//! [`normalize`] stays: `nudges` matches suppression globs with it.

use crate::normalize_path;

/// Normalize `path` for carve-out matching: forward-slash / null / trailing-slash
/// cleanup (via [`normalize_path`]) **plus** lexical resolution of `.` and `..`
/// segments (cadence-hooks#152), so a crafted `foo/.claude/../src` cannot spoof
/// a `.claude` carve-out. Purely lexical — no filesystem access, so it holds for
/// a not-yet-created path — and never walks above the root (a leading `..` with
/// nothing to pop is dropped, matching `worktree::normalized_components`).
pub fn normalize(path: &str) -> String {
    let base = normalize_path(path);
    let leading = base.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for seg in base.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let joined = out.join("/");
    if leading {
        format!("/{joined}")
    } else {
        joined
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- normalize (folds in #152's `..` resolution) ---

    #[test]
    fn normalize_resolves_dot_and_parent() {
        assert_eq!(normalize("/a/b/../c"), "/a/c");
        assert_eq!(normalize("/a/./b"), "/a/b");
        assert_eq!(normalize("/a/b/../../c"), "/c");
    }

    #[test]
    fn normalize_collapses_empty_segments_and_trailing() {
        assert_eq!(normalize("/a//b/"), "/a/b");
        assert_eq!(normalize("a/b/"), "a/b");
    }

    #[test]
    fn normalize_leading_parent_has_nothing_to_pop() {
        // A leading `..` with no preceding component is dropped, never escaping
        // above the root — mirrors worktree::normalized_components.
        assert_eq!(normalize("../a/b"), "a/b");
        assert_eq!(normalize("/../a"), "/a");
    }

    #[test]
    fn normalize_backslashes_to_slashes() {
        assert_eq!(normalize(r"C:\Users\x"), "C:/Users/x");
    }

    // --- Temp ---

    // --- ClaudeScratch (strictly under a recognized scratch dir) ---

    // --- DocsPlans ---

    // --- HomeChild ---

    // --- GitRoot ---

    // --- Source (residual) ---

    // --- seed corpus (cadence-hooks#164) ---------------------------------
    //
    // The false-positive incident history is this classifier's regression
    // corpus (#164's own framing). Each case below locks the path-class fact
    // an incident turned on, so a future carve-out edit that re-opens one
    // fails here. Incidents that ride a *different* axis are noted, not tested:
    //
    // - #151 (check-idle-return cost/value) — the guard was retired, not
    //   migrated; no path-class fact to lock.
    // - #155 (nudge on an unrelated feature branch) — a GitState *branch* fact,
    //   not a path class; lands with its greenfield consumer.
    // - #158 (guard-gh-write read-vs-write axis) — the deferred operation-kind
    //   classifier, explicitly out of this module's scope.
}
