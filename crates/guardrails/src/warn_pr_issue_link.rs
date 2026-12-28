//! Remind on `gh pr create` when the PR body has no closing keyword linking to an issue.
//!
//! Detects `gh pr create` commands and nudges (never blocks) when the PR body
//! lacks a recognized closing keyword (`closes`, `fixes`, `resolves` and their
//! variants) followed by an issue reference (`#N`). PRs without a linked issue
//! are a routine, intentional workflow — this check only reminds, so an issue
//! that does exist gets auto-closed on merge. When `--body-file`/`-F` is
//! present, the file's contents are also scanned so a keyword inside the file
//! is not false-flagged.

use crate::issue_refs::{body_has_closing_keyword, count_closing_keywords, has_closing_keyword};
use cadence_hooks_core::gh_bodies::read_body_file;
use cadence_hooks_core::shell::{
    HeredocInContext, command_segments_with_dirs, command_word, executable_tokens, gh_pr_segments,
    gh_pr_subcommand, heredocs_in_context, redirect_targets, skip_git_global_options,
    skip_transparent_prefixes, split_segments, split_segments_with_ops, tokenize,
};
use cadence_hooks_core::{Check, CheckResult, HookInput};

/// True when an executable segment invokes the literal `pr create` subcommand
/// on a `gh` command word. Only the command word folds.
fn is_gh_pr_create(command: &str) -> bool {
    // The shared `gh pr` matcher: reserved words, transparent prefixes and
    // assignments, gh's global `-R`, and a `pr`-level `-R` are all skipped
    // (cadence-hooks#545, #778).
    gh_pr_segments(command)
        .iter()
        .any(|tokens| gh_pr_subcommand(tokens) == Some("create"))
}

/// Extract the path argument from `--body-file <path>`, `--body-file=<path>`,
/// or `-F <path>`.
///
/// Pure: no I/O. Returns `None` when no body-file flag is present.
///
/// Operates on shell tokens, not the raw string, so flag-looking text inside
/// quoted arguments (`--body "see --body-file foo"`) is data, never a flag —
/// a raw regex scan there would conjure a phantom unreadable file and fail
/// the guard open.
pub(crate) fn extract_body_file_path(command: &str) -> Option<String> {
    let tokens = tokenize(command);
    let mut iter = tokens.into_iter();
    while let Some(token) = iter.next() {
        if token == "--body-file" || token == "-F" {
            return iter.next();
        }
        if let Some(path) = token.strip_prefix("--body-file=") {
            return Some(path.to_string());
        }
    }
    None
}

/// Resolution of the `--body-file`/`-F` flag on a `gh pr create` command.
#[derive(Debug)]
pub(crate) enum BodyFile {
    /// No body-file flag present.
    Absent,
    /// Flag present; the file was read successfully.
    Contents(String),
    /// Flag present but the file could not be read (race, permissions, path).
    Unreadable,
}

/// Pure decision function. Returns `Some(nudge_message)` when the PR body has
/// no closing keyword, `None` when it does (or when the check doesn't apply).
pub(crate) fn judge_pr_create(command: &str, body_file: &BodyFile) -> Option<String> {
    // Only guard an executable `gh pr create`; quoted prose is one argument.
    if !is_gh_pr_create(command) {
        return None;
    }

    // Check the inline command text for a closing keyword. The keyword lives
    // inside the quoted `--body "..."` string, so this checks the raw command.
    if has_closing_keyword(command) {
        return None;
    }

    match body_file {
        // File read and contains a keyword — silent.
        BodyFile::Contents(contents) if body_has_closing_keyword(contents) => None,
        // File read but no keyword anywhere — nudge.
        BodyFile::Contents(_) => Some(nudge_message()),
        // Flag present but the file could not be read — stay silent (ADR-0001).
        // This is the check's own verification failure (write/hook race,
        // permissions, path resolution), not the user's omission.
        BodyFile::Unreadable => None,
        // No body file and no keyword in the command — nudge.
        BodyFile::Absent => Some(nudge_message()),
    }
}

fn nudge_message() -> String {
    "warn-pr-issue-link: PR body has no closing keyword (Closes/Fixes/Resolves #N). \
     If this PR addresses an existing issue, add one so it auto-closes on merge. \
     If there's no issue, carry on."
        .to_string()
}

/// The first `gh pr create` segment of `command` and its `--body-file`/`-F`,
/// read relative to the directory that segment runs in. A directory the walk
/// cannot read makes the read fail, which stays silent. `None` when no
/// segment is a `gh pr create`.
fn pr_create_segment(command: &str, cwd: &str) -> Option<(String, BodyFile)> {
    let (segment, dir) = command_segments_with_dirs(command, cwd)
        .into_iter()
        .find(|(segment, _)| is_gh_pr_create(segment))?;
    let body_file = match extract_body_file_path(&segment) {
        None => BodyFile::Absent,
        Some(path) => match read_body_file(&path, &dir) {
            Ok(contents) => BodyFile::Contents(contents),
            Err(_) => BodyFile::Unreadable,
        },
    };
    Some((segment, body_file))
}

/// True when `segment` runs `git commit`.
fn is_git_commit(segment: &str) -> bool {
    let tokens = executable_tokens(segment);
    let Some((head, args)) = skip_transparent_prefixes(&tokens).split_first() else {
        return false;
    };
    command_word(head).as_ref() == "git"
        && skip_git_global_options(args)
            .first()
            .is_some_and(|sub| sub == "commit")
}

/// True when `heredoc` is only a commit message: read by `git commit` itself,
/// or by a `cat` that writes no file and pipes straight into one.
fn feeds_git_commit(heredoc: &HeredocInContext) -> bool {
    // `_` stands in for the `<<WORD` operator, so a separator just before it
    // still ends the earlier segment.
    let reader = split_segments(&format!("{} _", heredoc.before)).pop();
    let Some(reader) = reader else {
        return false;
    };
    if is_git_commit(&reader) {
        return true;
    }
    let tokens = executable_tokens(&reader);
    let is_cat = skip_transparent_prefixes(&tokens)
        .first()
        .is_some_and(|head| command_word(head) == "cat");
    let mut rest = split_segments_with_ops(&format!("_ {}", heredoc.after)).into_iter();
    let (Some((own, Some("|" | "|&"))), Some((next, _))) = (rest.next(), rest.next()) else {
        return false;
    };
    is_cat
        && redirect_targets(&reader).is_empty()
        && redirect_targets(&own).is_empty()
        && is_git_commit(&next)
}

/// True when the PR body may be taken from a commit message: `gh pr create
/// --fill` (and its variants) in `create`, or a `git log`/`git show` anywhere
/// in `command`.
fn body_may_come_from_a_commit(command: &str, create: &str) -> bool {
    command.contains("git log")
        || command.contains("git show")
        || tokenize(create)
            .iter()
            .any(|token| token == "-f" || token.starts_with("--fill"))
}

/// True when `command` holds a closing keyword that can reach the PR body: one
/// anywhere but in a `git commit`. The body is often built before the create
/// (`BODY="Closes #5"`, `echo "Closes #5" >> body.md`, a heredoc), and this
/// check reads neither variables nor pending writes, so any such keyword counts.
///
/// Compared by count, because a heredoc body is in `command` but in no segment.
/// One that feeds a `git commit` is counted with the commits (#1963).
fn has_keyword_outside_commits(command: &str, create: &str) -> bool {
    let total = count_closing_keywords(command);
    if total == 0 || body_may_come_from_a_commit(command, create) {
        return total > 0;
    }
    let in_commits: usize = split_segments(command)
        .iter()
        .filter(|segment| is_git_commit(segment))
        .map(|segment| count_closing_keywords(segment))
        .sum();
    let fed_to_commits: usize = heredocs_in_context(command)
        .iter()
        .filter(|heredoc| feeds_git_commit(heredoc))
        .map(|heredoc| count_closing_keywords(&heredoc.body))
        .sum();
    total > in_commits + fed_to_commits
}

/// Nudges on `gh pr create` when no closing keyword is found in the PR body.
pub struct WarnPrIssueLink;

impl Check for WarnPrIssueLink {
    fn name(&self) -> &str {
        "warn-pr-issue-link"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        let Some(command) = input.command() else {
            return CheckResult::allow();
        };

        // Fast-path: not an executable gh pr create.
        if !is_gh_pr_create(command) {
            return CheckResult::allow();
        }

        // Resolve the body file (if any) into the three-state BodyFile. Only
        // the `gh pr create` segment's own flag counts, so a `git commit -F`
        // earlier in the command is never read as the PR body, and a relative
        // path resolves where that segment runs: the payload cwd, moved by
        // any `cd` before it (#1931).
        // A `git commit -m "Fixes #3"` before it does not silence the nudge; a
        // keyword anywhere else in the command does.
        let cwd = input.cwd.as_deref().unwrap_or(".");
        let (segment, body_file) = pr_create_segment(command, cwd)
            .unwrap_or_else(|| (command.to_string(), BodyFile::Absent));
        if has_keyword_outside_commits(command, &segment) {
            return CheckResult::allow();
        }

        match judge_pr_create(&segment, &body_file) {
            Some(msg) => CheckResult::nudge(msg),
            None => CheckResult::allow(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::test_builders::make_bash;

    // ---- Pure function tests (judge_pr_create) ----

    // Test case 1: non-gh-pr-create command — allow
    #[test]
    fn non_pr_create_command_allowed() {
        assert!(judge_pr_create("git status", &BodyFile::Absent).is_none());
    }

    // Test case 2: inline body with "Closes #N" — allow
    #[test]
    fn inline_body_closes_allowed() {
        assert!(
            judge_pr_create(
                r#"gh pr create --title x --body "Closes #12""#,
                &BodyFile::Absent
            )
            .is_none()
        );
    }

    // Test case 3: case-insensitive — "fixes #7" — allow
    #[test]
    fn inline_body_fixes_lowercase_allowed() {
        assert!(
            judge_pr_create(
                r#"gh pr create --title x --body "fixes #7""#,
                &BodyFile::Absent
            )
            .is_none()
        );
    }

    // Test case 4: "Resolved #9" — allow (resolve[sd]? matches Resolved)
    #[test]
    fn inline_body_resolved_allowed() {
        assert!(
            judge_pr_create(
                r#"gh pr create --title x --body "Resolved #9""#,
                &BodyFile::Absent
            )
            .is_none()
        );
    }

    // Test case 5: no closing keyword in inline body — nudge
    #[test]
    fn inline_body_no_keyword_nudged() {
        assert!(
            judge_pr_create(
                r#"gh pr create --title x --body "no link here""#,
                &BodyFile::Absent
            )
            .is_some()
        );
    }

    // Test case 6: --body-file with keyword in file — allow (port improvement)
    #[test]
    fn body_file_with_keyword_allowed() {
        let contents = BodyFile::Contents("This PR closes #42 by implementing the feature.".into());
        assert!(judge_pr_create("gh pr create -t x -F body.md", &contents).is_none());
    }

    // Regression for #270: a cross-repo `Closes owner/repo#N` in a body file
    // must be recognized as a closing keyword — allow (no nudge).
    #[test]
    fn body_file_cross_repo_closes_allowed() {
        let contents = BodyFile::Contents("Closes cameronsjo/cadence#308".into());
        assert!(
            judge_pr_create(
                "gh pr create -R cameronsjo/cadence --draft --title x --body-file /tmp/pr-body-entry.md",
                &contents
            )
            .is_none()
        );
    }

    // Cross-repo `Closes owner/repo#N` in an inline body — allow (no nudge).
    #[test]
    fn inline_body_cross_repo_closes_allowed() {
        assert!(
            judge_pr_create(
                r#"gh pr create --body "Closes owner/repo#5""#,
                &BodyFile::Absent
            )
            .is_none()
        );
    }

    // Test case 6b: --body-file flag present but file unreadable — stay silent (ADR-0001).
    // An unreadable file is the check's own verification failure (write/hook race,
    // permissions, path resolution) — never bother the user about it.
    #[test]
    fn body_file_unreadable_fails_open() {
        assert!(
            judge_pr_create(
                "gh pr create -t x -F /nonexistent/body.md",
                &BodyFile::Unreadable
            )
            .is_none()
        );
    }

    // Test case 7: "#5" without closing keyword — nudge
    #[test]
    fn bare_issue_reference_without_keyword_nudged() {
        assert!(judge_pr_create(r#"gh pr create --body "see #5""#, &BodyFile::Absent).is_some());
    }

    // Test case 8: gh pr list — allow
    #[test]
    fn gh_pr_list_allowed() {
        assert!(judge_pr_create("gh pr list", &BodyFile::Absent).is_none());
    }

    // Quoted occurrence: 'gh pr create' inside a quoted string is data, not a
    // command — must not trigger the guard.
    #[test]
    fn quoted_pr_create_text_not_guarded() {
        assert!(
            judge_pr_create(
                r#"echo "gh pr create needs a closing keyword in its body""#,
                &BodyFile::Absent
            )
            .is_none()
        );
    }

    // Extra: long-form --body-file flag with keyword in file — allow
    #[test]
    fn long_form_body_file_with_keyword_allowed() {
        let contents = BodyFile::Contents("Fixes #99\n\nDetailed description here.".into());
        assert!(
            judge_pr_create(
                "gh pr create --title 'fix thing' --body-file body.md",
                &contents
            )
            .is_none()
        );
    }

    // Extra: body file with no keyword — nudge
    #[test]
    fn body_file_without_keyword_nudged() {
        let contents =
            BodyFile::Contents("This is a detailed description with no issue link.".into());
        assert!(judge_pr_create("gh pr create -t x -F body.md", &contents).is_some());
    }

    // Extra: "Closes" uppercase — allow (case insensitive)
    #[test]
    fn closes_uppercase_allowed() {
        assert!(
            judge_pr_create(r#"gh pr create --body "CLOSES #10""#, &BodyFile::Absent).is_none()
        );
    }

    // Extra: "Resolves #N" — allow
    #[test]
    fn resolves_allowed() {
        assert!(
            judge_pr_create(r#"gh pr create --body "Resolves #88""#, &BodyFile::Absent).is_none()
        );
    }

    // Extra: "Fixed #N" — allow
    #[test]
    fn fixed_allowed() {
        assert!(judge_pr_create(r#"gh pr create --body "Fixed #3""#, &BodyFile::Absent).is_none());
    }

    // ---- extract_body_file_path tests (pure parser) ----

    #[test]
    fn extracts_long_form_body_file_path() {
        let cmd = "gh pr create --title x --body-file ./my-body.md";
        assert_eq!(
            extract_body_file_path(cmd),
            Some("./my-body.md".to_string())
        );
    }

    #[test]
    fn extracts_short_form_body_file_path() {
        let cmd = "gh pr create -t x -F body.md";
        assert_eq!(extract_body_file_path(cmd), Some("body.md".to_string()));
    }

    #[test]
    fn extracts_body_file_path_strips_quotes() {
        let cmd = r#"gh pr create --body-file "path/to/body.md""#;
        assert_eq!(
            extract_body_file_path(cmd),
            Some("path/to/body.md".to_string())
        );
    }

    #[test]
    fn returns_none_when_no_body_file_flag() {
        let cmd = r#"gh pr create --title x --body "Closes #1""#;
        assert!(extract_body_file_path(cmd).is_none());
    }

    // `--body-file` appearing inside quoted body text is data, not a flag.
    // Treating it as a flag turns the phantom (unreadable) path into a
    // silent bypass: no keyword anywhere, yet no reminder fires.
    #[test]
    fn quoted_body_text_mentioning_body_file_is_not_a_flag() {
        let cmd = r#"gh pr create --title x --body "see --body-file foo""#;
        assert!(extract_body_file_path(cmd).is_none());
    }

    #[test]
    fn quoted_body_text_mentioning_short_flag_is_not_a_flag() {
        let cmd = r#"gh pr create --title x --body "pass -F notes.md to gh""#;
        assert!(extract_body_file_path(cmd).is_none());
    }

    // gh accepts `--body-file=path` — must resolve the same as the spaced form,
    // otherwise the flag goes undetected and a keyword-bearing file is ignored
    // (false nudge).
    #[test]
    fn extracts_equals_form_body_file_path() {
        let cmd = "gh pr create --title x --body-file=./body.md";
        assert_eq!(extract_body_file_path(cmd), Some("./body.md".to_string()));
    }

    // Quoted paths containing spaces must be captured whole — truncating at the
    // first space makes the file unreadable, and the silent path would then
    // skip the reminder for an unverified PR.
    #[test]
    fn extracts_double_quoted_path_with_spaces() {
        let cmd = r#"gh pr create -F "docs/pr bodies/body.md""#;
        assert_eq!(
            extract_body_file_path(cmd),
            Some("docs/pr bodies/body.md".to_string())
        );
    }

    #[test]
    fn extracts_single_quoted_path_with_spaces() {
        let cmd = "gh pr create --body-file 'my body files/pr.md'";
        assert_eq!(
            extract_body_file_path(cmd),
            Some("my body files/pr.md".to_string())
        );
    }

    // ---- Check::run integration tests ----

    #[test]
    fn check_nudges_pr_create_without_keyword() {
        let result = WarnPrIssueLink.run(&make_bash(
            r#"gh pr create --title "my PR" --body "no issue link""#,
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn check_nudges_case_folded_pr_create_without_keyword() {
        let result = WarnPrIssueLink.run(&make_bash(
            r#"GH pr create --title "my PR" --body "no issue link""#,
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn check_does_not_fold_pr_subcommand() {
        let result = WarnPrIssueLink.run(&make_bash(
            r#"GH PR create --title "my PR" --body "no issue link""#,
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn check_allows_pr_create_with_keyword() {
        let result = WarnPrIssueLink.run(&make_bash(
            r#"gh pr create --title "my PR" --body "Closes #5""#,
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn check_allows_non_pr_create() {
        let result = WarnPrIssueLink.run(&make_bash("git status"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    // End-to-end: quoted body text mentioning --body-file must NOT become a
    // phantom unreadable file (which would stay silent). No keyword → nudge.
    #[test]
    fn check_nudges_quoted_body_file_mention_without_keyword() {
        let result = WarnPrIssueLink.run(&make_bash(
            r#"gh pr create --title x --body "see --body-file foo""#,
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    // Check::run with an unreadable body file — stay silent end-to-end.
    #[test]
    fn check_allows_unreadable_body_file() {
        let result = WarnPrIssueLink.run(&make_bash(
            "gh pr create -t x --body-file /nonexistent/dir/body-that-cannot-exist.md",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    // A `-F` on another command is not the PR body, and a relative body file
    // resolves against the payload cwd and a leading `cd` (#1931).
    #[test]
    fn check_reads_the_pr_create_segments_body_file() {
        use cadence_hooks_core::test_builders::make_bash_with_cwd;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("msg.txt"), "tidy").unwrap();
        std::fs::write(root.join("body.md"), "Closes #5").unwrap();
        // Same names, opposite contents in root and sub: reading the wrong
        // directory changes the verdict.
        std::fs::write(root.join("linked.md"), "tidy").unwrap();
        std::fs::write(root.join("sub/linked.md"), "Closes #6").unwrap();
        std::fs::write(root.join("nolink.md"), "Closes #7").unwrap();
        std::fs::write(root.join("sub/nolink.md"), "tidy").unwrap();
        let root_s = root.to_str().unwrap();
        let msg = root.join("msg.txt");
        let body = root.join("body.md");
        for cmd in [
            format!(
                "git commit -F {} && gh pr create --title t --body-file {}",
                msg.display(),
                body.display()
            ),
            "gh pr create --title t --body-file body.md".to_string(),
            "cd sub && gh pr create --title t -F linked.md".to_string(),
            "gh pr create --title t --body \"$(cat <<'EOF'\nCloses #8\nEOF\n)\"".to_string(),
        ] {
            let result = WarnPrIssueLink.run(&make_bash_with_cwd(&cmd, root_s));
            assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow, "{cmd}");
        }
        for cmd in [
            "gh pr create --title t --body-file msg.txt",
            "cd sub && gh pr create --title t -F nolink.md",
            "gh pr create --title t --body-file linked.md",
            r#"git commit -m "Fixes #3" && gh pr create --title t --body "tidy""#,
        ] {
            let result = WarnPrIssueLink.run(&make_bash_with_cwd(cmd, root_s));
            assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge, "{cmd}");
        }
    }

    // The keyword can reach the body without standing in the create segment: a
    // variable set earlier, a body file this same command appends to or
    // writes, or the commit message itself under `--fill` (#1931 review).
    #[test]
    fn check_allows_a_keyword_that_reaches_the_body_from_an_earlier_command() {
        use cadence_hooks_core::test_builders::make_bash_with_cwd;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("body.md"), "tidy").unwrap();
        let cwd = dir.path().to_str().unwrap();
        let nudged: Vec<&str> = [
            r#"BODY="Closes #5"; gh pr create --title t --body "$BODY""#,
            r#"git commit -m "Fixes #3" && BODY="Closes #5" && gh pr create --title t --body "$BODY""#,
            r#"echo "Closes #5" >> body.md && gh pr create --title t -F body.md"#,
            "cat > body.md <<'EOF'\nCloses #5\nEOF\ngh pr create --title t -F body.md",
            r#"git commit -m "Fixes #3" && gh pr create --fill"#,
            r#"git commit -m "Fixes #3" && gh pr create --title t --body "$(git log -1 --format=%b)""#,
            // A heredoc that feeds a commit, where the keyword still reaches
            // the body: by `--fill`, or from another heredoc or a file.
            "git commit -F - <<'EOF'\nFixes #3\nEOF\ngh pr create --fill",
            "git commit -F - <<'M'\nFixes #3\nM\ncat > body.md <<'B'\nCloses #5\nB\ngh pr create --title t -F body.md",
            "git commit -F - <<'M' && gh pr create --title t -F - <<'B'\nFixes #3\nM\nCloses #5\nB",
            "cat > body.md <<'EOF' && git commit -F body.md && gh pr create --title t -F body.md\nCloses #5\nEOF",
            "tee body.md <<'EOF' | git commit -F -\nCloses #5\nEOF\ngh pr create --title t -F body.md",
            "git commit -m \"$(cat <<'M'\nFixes #3\nM\n)\" && gh pr create --title t --body \"$(cat <<'B'\nCloses #5\nB\n)\"",
            // The commit's heredoc is itself quoted text in the PR body.
            "gh pr create --title t --body \"Run:\ngit commit -F - <<'EOF'\nFixes #3\nEOF\n\"",
        ]
        .into_iter()
        .filter(|cmd| {
            WarnPrIssueLink.run(&make_bash_with_cwd(cmd, cwd)).outcome
                != cadence_hooks_core::Outcome::Allow
        })
        .collect();
        assert!(nudged.is_empty(), "false nudges: {nudged:#?}");
        // Controls: a keyword only in the commit message still nudges.
        for cmd in [
            r#"BODY="tidy"; gh pr create --title t --body "$BODY""#,
            r#"echo "tidy" >> body.md && gh pr create --title t -F body.md"#,
            r#"git -C . commit -m "Fixes #3" && gh pr create --title t --body "tidy""#,
            "git commit -m \"$(cat <<'EOF'\nFixes #3\nEOF\n)\" && gh pr create --title t --body tidy",
            // A commit message fed by a heredoc is commit text too (#1963).
            "git commit -F - <<'EOF'\nFixes #3\nEOF\ngh pr create --title t --body tidy",
            "git commit -F - <<EOF\nFixes #3\nEOF\ngh pr create --title t --body tidy",
            "git -C . commit -F- <<-'EOF' && gh pr create --title t --body tidy\n\tFixes #3\n\tEOF",
            "git add . && git commit --file=- <<'EOF' && git push\nCloses #3\nEOF\ngh pr create --title t --body tidy",
            "cat <<'EOF' | git commit -F -\nFixes #3\nEOF\ngh pr create --title t --body tidy",
            "git commit -F - <<'M' && cat > n.txt <<'B' && gh pr create --title t --body tidy\nFixes #3\nM\ntidy\nB",
        ] {
            let result = WarnPrIssueLink.run(&make_bash_with_cwd(cmd, cwd));
            assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge, "{cmd}");
        }
    }

    #[test]
    fn check_allows_no_command() {
        let input = HookInput {
            tool_name: Some("Bash".into()),
            tool_input: None,
            cwd: None,
            ..Default::default()
        };
        let result = WarnPrIssueLink.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn nudge_message_lists_closing_keywords() {
        let msg = nudge_message();
        assert!(msg.contains("Closes/Fixes/Resolves #N"));
    }

    // The nudge never reads as a block: no emoji, no imperative "Fix:" line,
    // and it explicitly tells the user it's fine to proceed without an issue.
    #[test]
    fn nudge_message_is_advisory_not_blocking() {
        let msg = nudge_message();
        assert!(!msg.contains("🚫"));
        assert!(!msg.contains("Fix:"));
        assert!(msg.contains("carry on"));
    }

    // The nudge message names this check so the user can find (and silence)
    // the responsible hook.
    #[test]
    fn nudge_message_names_the_check() {
        let msg = nudge_message();
        assert!(
            msg.contains("warn-pr-issue-link:"),
            "nudge message should name the check, got: {msg}"
        );
    }

    #[test]
    fn prefixed_and_keyword_wrapped_create_is_checked() {
        // cadence-hooks#545: each was silent because the segment head was
        // compared without skipping prefixes or reserved words.
        for command in [
            "GH_TOKEN=x gh pr create --title t --body 'no link'",
            "env GH_TOKEN=x gh pr create --title t --body 'no link'",
            "time gh pr create --title t --body 'no link'",
            "if true; then gh pr create --title t --body 'no link'; fi",
        ] {
            assert!(is_gh_pr_create(command), "{command}");
            let result = WarnPrIssueLink.run(&make_bash(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Nudge,
                "{command}"
            );
        }
    }

    #[test]
    fn the_rewrites_wins_and_controls_hold() {
        assert!(is_gh_pr_create("bash -c 'gh pr create --title t'"));
        assert!(is_gh_pr_create("/opt/homebrew/bin/gh pr create --title t"));
        assert!(!is_gh_pr_create("echo 'gh pr create'"));
        assert!(!is_gh_pr_create(
            "gh pr comment 5 --body 'then gh pr create'"
        ));
        assert!(!is_gh_pr_create("GH_TOKEN=x gh pr view 5"));
    }

    #[test]
    fn retargeted_create_is_checked() {
        // cadence-hooks#1070 review I4: gh's global and `pr`-level `-R`.
        assert!(is_gh_pr_create("gh -R o/r pr create --title t"));
        assert!(is_gh_pr_create("gh --repo=o/r pr create --title t"));
        assert!(is_gh_pr_create("gh pr -R o/r create --title t"));
        assert!(!is_gh_pr_create("gh -R o/r pr list"));
    }
}
