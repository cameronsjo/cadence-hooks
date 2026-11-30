//! Resolve a tool payload's relative path the way the harness will.

/// Resolve a relative `path` against the payload's `cwd` — the directory the
/// harness will write relative to — rather than this process's cwd. An absolute
/// path, or a relative one with no `cwd`, passes through unchanged.
pub fn anchor_to_cwd(path: &str, cwd: Option<&str>) -> String {
    let absolute = path.starts_with('/') || path.starts_with('\\') || path.get(1..2) == Some(":");
    match cwd {
        Some(dir) if !absolute && !dir.is_empty() => {
            format!("{}/{path}", dir.trim_end_matches(['/', '\\']))
        }
        _ => path.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths_resolve_against_the_payload_cwd() {
        assert_eq!(
            anchor_to_cwd("memory/x.md", Some("/home/u/.claude/projects/s/")),
            "/home/u/.claude/projects/s/memory/x.md"
        );
        assert_eq!(anchor_to_cwd("/abs/x.md", Some("/cwd")), "/abs/x.md");
        assert_eq!(anchor_to_cwd("rel.md", None), "rel.md");
    }
}
