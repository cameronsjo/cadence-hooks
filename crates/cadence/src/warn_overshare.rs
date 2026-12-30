//! Nudge to audit about-to-ship content for personal-context overshare.
//!
//! Fires on push/PR/issue/post Bash commands and on Write/Edit to
//! `docs/field-reports/` paths. The hook does the path triage; the model
//! does the content judgment from the nudge text.
//!
//! A `git commit` whose text never contains `push` does not fire
//! (cadence-hooks#1636): a commit leaves the machine only when it is pushed,
//! and the push reminds. A command that holds a commit and also a push or a
//! post still fires, for the push or the post. A commit whose command text
//! contains the substring `push` anywhere fires, as it did before: that is
//! what keeps a push in any shape (a quoted remote command, a runner, a
//! heredoc) from going silent.
//!
//! A `gh pr merge` with no `--body`, `--body-file` or `--subject` does not
//! fire either (cadence-hooks#2053): it sends no text that was not already
//! reminded about when the PR was written.
//!
//! Reminds once per session per destination: a repository for a push (or a
//! commit that spells `push`), a thread for a `gh pr|issue` write to a URL or
//! to a number with `-R`. A write there reminds again when its arguments
//! or a body file's content changed. A subagent and the main thread are reminded separately. A command
//! whose destination [`crate::overshare_destination`] cannot read exactly, a
//! field-report edit, and a session whose state cannot be read or written all
//! remind every time.
//!
//! Skips:
//! - `CADENCE_SKIP_OVERSHARE_AUDIT=1` — session-scoped bypass for repos
//!   that legitimately hold personal context.
//! - Write/Edit under `$OBSIDIAN_VAULT` — the vault is the safe destination
//!   for personal context, not a public repo.
//!
//! The prior retro-path exemption (`docs/blog/*retro*`) was removed in
//! cadence-hooks#329: `cadence:retro` relocated its output out of the repo
//! (vault primary, gitignored fallback), so retro paths no longer have a
//! sanctioned repo destination to exempt.

use crate::overshare_destination::destinations;
use cadence_hooks_core::markers::{
    marker_dir_is_private, session_marker, tool_event_nudge_already_claimed, write_marker,
};
use cadence_hooks_core::{BypassProvenance, Check, CheckResult, HookEvent, HookInput, Outcome};

const FIELD_REPORTS_MARKER: &str = "/docs/field-reports/";

/// Nudges the model to audit about-to-ship content for overshare before
/// pushes, posts (PRs, issues, comments, releases), or field-report writes ship.
pub struct WarnOvershare;

impl Check for WarnOvershare {
    fn name(&self) -> &str {
        "warn-overshare"
    }

    fn spawns_subprocesses(&self) -> bool {
        true
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        let bypass = std::env::var(BYPASS_ENV).ok();
        let vault = std::env::var("OBSIDIAN_VAULT").ok();
        run_with_env(input, bypass.as_deref(), vault.as_deref())
    }
}

/// Core decision logic with env values passed in.
///
/// Split out from `Check::run` so unit tests exercise the decision tree
/// without mutating process env (unsafe in Rust 2024) or serializing tests.
fn run_with_env(input: &HookInput, bypass: Option<&str>, vault: Option<&str>) -> CheckResult {
    let result = assess(input, vault);
    // The bypass only counts as ridden when the nudge would have fired
    // (cadence-hooks#223): an unrelated tool call under a standing
    // `CADENCE_SKIP_OVERSHARE_AUDIT=1` is not a bypass event.
    if is_bypass_set(bypass) {
        return if result.outcome == Outcome::Allow {
            CheckResult::allow()
        } else {
            CheckResult::allow_bypassed(BypassProvenance::env_switch(BYPASS_ENV))
        };
    }
    if result.outcome == Outcome::Nudge
        && already_reminded(input, result.message.as_deref().unwrap_or_default())
    {
        return CheckResult::allow();
    }
    result
}

const BYPASS_ENV: &str = "CADENCE_SKIP_OVERSHARE_AUDIT";

/// The marker kind of one destination this session was reminded about.
const REMINDED_MARKER_KIND: &str = "overshare-reminded";

/// Process variables that move where `git` or `gh` sends, unseen in the command.
const REDIRECTING_ENV: &[&str] = &["GIT_DIR", "GIT_WORK_TREE", "GH_REPO", "GH_HOST"];

/// Has this session been reminded about everything this command sends to? When
/// not, the new destinations are recorded, since the caller is about to remind,
/// unless dispatch's fan-out dedupe gate will swallow this `message` for this
/// payload: a nudge never shown is not recorded, so a later call reminds.
///
/// Every doubt is `false`, which reminds: no session id, no `cwd`, a marker
/// directory another user could plant files in, a destination that cannot be
/// read exactly, or a marker that cannot be read or written.
fn already_reminded(input: &HookInput, message: &str) -> bool {
    let (Some(command), Some(cwd)) = (input.command(), input.cwd.as_deref()) else {
        return false;
    };
    if input.session_id().is_none_or(str::is_empty)
        || REDIRECTING_ENV
            .iter()
            .any(|v| std::env::var_os(v).is_some())
        || !marker_dir_is_private()
    {
        return false;
    }
    let Some(keys) = destinations(command, cwd) else {
        return false;
    };
    // A subagent's reminder reaches the subagent, not the main thread, so each
    // agent of the session keeps its own record.
    let agent = input.agent_id().unwrap_or_default();
    let missing: Vec<_> = keys
        .iter()
        .map(|key| {
            session_marker(
                input,
                REMINDED_MARKER_KIND,
                Some(&format!("{agent}\u{1f}{key}")),
            )
        })
        // A regular file only: anything else squatting the name is no record.
        .filter(|marker| !std::fs::symlink_metadata(marker).is_ok_and(|m| m.is_file()))
        .collect();
    if missing.is_empty() {
        return true;
    }
    // An identical payload already took this nudge within the gate's window
    // (an edited body file re-posted by the same command): the gate silences
    // this one, so recording it would mean its content is never shown.
    if !tool_event_nudge_already_claimed(input, HookEvent::PreToolUse, "warn-overshare", message) {
        for marker in missing {
            // A failed write costs a repeated reminder, never a missed one.
            let _ = write_marker(&marker, "");
        }
    }
    false
}

/// The decision with no bypass consulted.
fn assess(input: &HookInput, vault: Option<&str>) -> CheckResult {
    match input.normalized_tool_name() {
        Some("Bash") => {
            let Some(command) = input.command() else {
                return CheckResult::allow();
            };
            match bash_overshare_rule(command) {
                Some(rule) => CheckResult::nudge(nudge_text()).with_rule(rule),
                None => CheckResult::allow(),
            }
        }
        Some("Write" | "Edit" | "MultiEdit") => {
            let Some(path) = input.file_path() else {
                return CheckResult::allow();
            };
            if path_is_exempt(&path, vault) {
                return CheckResult::allow();
            }
            if path.contains(FIELD_REPORTS_MARKER) {
                CheckResult::nudge(nudge_text()).with_rule("field-report")
            } else {
                CheckResult::allow()
            }
        }
        _ => CheckResult::allow(),
    }
}

fn is_bypass_set(value: Option<&str>) -> bool {
    matches!(value, Some("1"))
}

/// Arm 3, the word pair: the two words `git` and `push` stand side by side in
/// the whitespace-split command, `main`'s exact match with no trimming. It
/// reads a push wherever the words appear unquoted: behind a runner the parsed
/// reader does not know (`ssh host git push`, `docker exec c git push`,
/// `parallel git push ::: a b`) and in a heredoc body. The price is a reminder
/// on text that is not a push: an unquoted `echo git push`.
fn carries_git_push_word_pair(command: &str) -> bool {
    let words: Vec<&str> = command.split_whitespace().collect();
    words
        .windows(2)
        .any(|pair| pair[0] == "git" && pair[1] == "push")
}

/// Arm 4, a commit that spells `push`: a segment that `main`'s own posting
/// gate reads (`is_external_post` and not a `gh api` write with no prose field,
/// which on `main` is how a `git commit` reminded) AND the raw command text
/// contains the substring `push`, case-sensitive, no parsing. It is a
/// guarantee more than a feature: any command that reminded on `main` through
/// its commit and holds a push in any spelling that includes the substring
/// still reminds, whatever the shape (a quoted remote command, a runner, a
/// heredoc, `make push`). The gate half is the same per-segment match `main`
/// used, not `is_external_post` on the whole command, which reads only the
/// first command of a chain. A `gh`/`tea` post also passes the gate, but arm 1
/// already reminds on those.
fn is_commit_that_spells_push(command: &str, segments: &[String]) -> bool {
    command.contains("push")
        && segments.iter().any(|seg| {
            crate::redact_external_content::is_external_post(seg)
                && !crate::redact_external_content::api_posts_no_prose(seg)
                && !merges_with_no_new_text(seg)
        })
}

/// `gh pr merge` flags that take no value and send no text.
const TEXTLESS_MERGE_SWITCHES: &[&str] = &[
    "--admin",
    "--auto",
    "--delete-branch",
    "--disable-auto",
    "--merge",
    "--rebase",
    "--squash",
];

/// `gh pr merge` flags whose value is not text for the PR.
const TEXTLESS_MERGE_OPTIONS: &[&str] = &["-R", "--repo", "--match-head-commit"];

/// Is this segment a `gh pr merge` that sends no new text? The merge commit
/// then takes the PR's title and body, which had their own reminder when they
/// were written.
///
/// An allowlist: a flag not named above (`--body`, `--body-file`, `--subject`,
/// their short forms, or one gh adds later) or a variable anywhere but the PR
/// selector, where it could hold such a flag, is `false`, which reminds. A
/// redirect and its target go to the shell, not to gh, so neither counts.
fn merges_with_no_new_text(segment: &str) -> bool {
    use cadence_hooks_core::shell::{
        command_word, executable_tokens_without_redirects, gh_pr_segments, gh_pr_subcommand,
    };

    if !gh_pr_segments(segment)
        .iter()
        .any(|tokens| gh_pr_subcommand(tokens) == Some("merge"))
    {
        return false;
    }
    let tokens = executable_tokens_without_redirects(segment);
    let mut words = tokens
        .iter()
        .skip_while(|word| command_word(word).as_ref() != "gh")
        .skip(1);
    // `pr`, `merge` and the PR selector are the first three plain words. The
    // first two are checked: the merge found above may sit in a substitution,
    // inside the text another `gh` command posts.
    let mut plain_words = 0;
    while let Some(word) = words.next() {
        if TEXTLESS_MERGE_OPTIONS.contains(&word.as_str()) {
            words.next();
        } else if let Some(shorts) = word.strip_prefix('-') {
            let known = TEXTLESS_MERGE_SWITCHES.contains(&word.as_str())
                || (!shorts.is_empty() && shorts.chars().all(|c| "dmrs".contains(c)))
                || word.starts_with("-R")
                || word
                    .split_once('=')
                    .is_some_and(|(flag, _)| TEXTLESS_MERGE_OPTIONS.contains(&flag));
            if !known {
                return false;
            }
        } else {
            plain_words += 1;
            let expected = match plain_words {
                1 => word == "pr",
                2 => word == "merge",
                3 => true,
                _ => !word.contains(['$', '`']),
            };
            if !expected {
                return false;
            }
        }
    }
    plain_words >= 2
}

/// A Bash command reminds when any of four arms holds (cadence-hooks#1636):
/// (1) a segment is a `gh`/`tea` post, the redact engine's posting gate minus
/// `git commit` ([`is_external_post_beyond_commit`]) and minus a `gh pr merge`
/// with no new text ([`merges_with_no_new_text`]), as before
/// (cadence-hooks#385: one gate, two consumers, so a new posting verb there is
/// covered here); (2) the parsed push reader sees a push
/// ([`carries_parsed_git_push`]); (3) the two words `git push` stand side by
/// side ([`carries_git_push_word_pair`]); (4) a commit whose command text
/// contains the substring `push` ([`is_commit_that_spells_push`]).
///
/// The guarantee: every command that #1636 made silent is a
/// commit, as `main` read it then, whose text never contains the substring `push`. A
/// commit alone leaves the machine only when pushed, so it no longer reminds; a
/// push that carries the substring still does, in any shape. That raw-text
/// boundary applies only to the commit arm: a push the parsed arm reads (such
/// as one split by a line continuation) still reminds even without `push` in
/// the raw text, while an unrecognized push without that substring (a make
/// target with another name, a script file) after a commit is silent. The
/// shared reader is not widened: it serves blocking guards, and this nudge must
/// not change them.
///
/// [`is_external_post_beyond_commit`]: crate::redact_external_content::is_external_post_beyond_commit
///
/// Precision caveat, accepted: quote-stripping each segment keeps a QUOTED
/// mention (`echo 'docs: gh pr comment usage'`) from tripping, but an unquoted
/// prose mention (`echo run gh pr comment 5 later`) still nudges. This is an
/// advisory nudge; a false fire costs a line of noise, and the extraction step
/// that gives the redact hook full mention-immunity has no meaning here (there
/// is no body to extract; the command shape IS the signal).
///
/// Returns the rule name of the first arm that holds, for the denial row
/// (cadence-hooks#1754): `push` for (2) and (3), `post` for (1),
/// `commit-naming-push` for (4). A command that both pushes and posts is a
/// `push`. The word pair is asked last: a commit message or PR body that only
/// mentions `git push` holds it too, and must not count as a push.
fn bash_overshare_rule(command: &str) -> Option<&'static str> {
    use cadence_hooks_core::shell::command_segments;

    let segments = command_segments(command);
    if carries_parsed_git_push(&segments) {
        Some("push")
    } else if segments.iter().any(|seg| {
        crate::redact_external_content::is_external_post_beyond_commit(seg)
            && !crate::redact_external_content::api_posts_no_prose(seg)
            && !merges_with_no_new_text(seg)
    }) {
        Some("post")
    } else if is_commit_that_spells_push(command, &segments) {
        Some("commit-naming-push")
    } else if carries_git_push_word_pair(command) {
        Some("push")
    } else {
        None
    }
}

/// Does this one segment remind when read by itself?
pub(crate) fn reminds_alone(segment: &str) -> bool {
    bash_overshare_rule(segment).is_some()
}

/// The parsed arm of the push trigger: the shared push reader finds a `git`
/// invocation whose subcommand is `push` in any of the segments
/// `command_segments` yields (so inside `sh -c`, `eval` and substitutions too).
fn carries_parsed_git_push(segments: &[String]) -> bool {
    use cadence_hooks_core::shell::git_push_segments;

    segments
        .iter()
        .any(|seg| !git_push_segments(seg).is_empty())
}

/// True when `path` is under the Obsidian vault.
///
/// Vault paths are the safe destination for personal context.
fn path_is_exempt(path: &str, vault: Option<&str>) -> bool {
    matches!(vault, Some(v) if !v.is_empty() && path.starts_with(v))
}

fn nudge_text() -> String {
    "Pre-ship audit: check what is leaving (message, body, files) for personal overshare: \
     health, relationships, non-technical biography. Keep the technical why; ask the user if \
     unsure. Personal context goes to the Obsidian vault, not a repo. Skip this session: \
     CADENCE_SKIP_OVERSHARE_AUDIT=1"
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::{
        HookInput, Outcome,
        test_builders::{make_bash, make_edit, make_write},
    };

    fn run(input: &HookInput) -> CheckResult {
        run_with_env(input, None, None)
    }

    fn run_bypassed(input: &HookInput) -> CheckResult {
        run_with_env(input, Some("1"), None)
    }

    fn run_with_vault(input: &HookInput, vault: &str) -> CheckResult {
        run_with_env(input, None, Some(vault))
    }

    /// The rule on the denial row (cadence-hooks#1754). Readers count by these
    /// names, so a changed one is a broken contract, not a wording fix.
    #[test]
    fn each_nudge_names_its_rule() {
        for (command, want) in [
            ("git push origin topic", Some("push")),
            ("git -C repo push", Some("push")),
            ("ssh host git push", Some("push")),
            ("gh pr create --title t --body b", Some("post")),
            ("git push && gh pr create --title t --body b", Some("push")),
            (
                "git commit -m 'fix the push path'",
                Some("commit-naming-push"),
            ),
            (
                "git commit -m 'fix git push hang'",
                Some("commit-naming-push"),
            ),
            (
                "git commit -m \"$(cat <<'EOF'\nfix: the git push path\nEOF\n)\"",
                Some("commit-naming-push"),
            ),
            (
                "gh issue comment 3 --body 'use git push here'",
                Some("post"),
            ),
            ("git commit -m wip", None),
            ("git status", None),
        ] {
            let result = run(&make_bash(command));
            assert_eq!(result.rule, want, "{command}");
            assert_eq!(
                result.outcome == Outcome::Nudge,
                want.is_some(),
                "{command}"
            );
        }
        let report = run(&make_write("/repo/docs/field-reports/a.md", "x"));
        assert_eq!(report.rule, Some("field-report"));
        assert_eq!(run_bypassed(&make_bash("git push origin topic")).rule, None);
    }

    #[test]
    fn bypass_records_provenance_only_when_the_nudge_would_have_fired() {
        let fired = run_bypassed(&make_bash("git push origin main"));
        assert_eq!(fired.outcome, Outcome::Allow);
        let prov = fired.bypass.expect("a ridden bypass records provenance");
        assert_eq!(prov.mechanism, "CADENCE_SKIP_OVERSHARE_AUDIT");
        assert_eq!(prov.kind, cadence_hooks_core::BypassKind::EnvSwitch);
        assert!(run_bypassed(&make_bash("ls")).bypass.is_none());
        assert!(run(&make_bash("git push origin main")).bypass.is_none());
    }

    // --- Once per session per destination ---

    use cadence_hooks_core::git_fixtures::{git_in, init_repo};
    use cadence_hooks_core::test_builders::with_marker_dir;

    /// A repository whose `origin` is `github.com/own/<name>`.
    fn repo(name: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        init_repo(dir.path());
        let url = format!("https://github.com/own/{name}.git");
        git_in(dir.path(), &["remote", "add", "origin", &url]);
        dir
    }

    /// The outcome of `command` run from `dir` in session `sid`.
    fn in_session(sid: &str, dir: &tempfile::TempDir, command: &str) -> Outcome {
        let mut input = make_bash(command);
        input.session_id = Some(sid.into());
        input.cwd = Some(dir.path().to_string_lossy().into_owned());
        run(&input).outcome
    }

    #[test]
    fn a_second_commit_or_push_in_the_same_repo_is_quiet() {
        let (markers, a) = (tempfile::tempdir().unwrap(), repo("a"));
        with_marker_dir(markers.path(), || {
            let first = "git commit -m 'one' && git push";
            assert_eq!(in_session("s", &a, first), Outcome::Nudge);
            for command in [
                "git commit -m 'two' && git push",
                "git commit -m 'fix: push hangs'",
                "git push origin feat/b",
            ] {
                assert_eq!(in_session("s", &a, command), Outcome::Allow, "{command}");
            }
            // A new session starts over.
            assert_eq!(in_session("s2", &a, first), Outcome::Nudge);
        });
    }

    #[test]
    fn a_commit_in_a_different_repo_reminds() {
        let (markers, a, b) = (tempfile::tempdir().unwrap(), repo("a"), repo("b"));
        with_marker_dir(markers.path(), || {
            let commit = "git commit -m 'one' && git push";
            assert_eq!(in_session("s", &a, commit), Outcome::Nudge);
            assert_eq!(in_session("s", &b, commit), Outcome::Nudge);
            assert_eq!(in_session("s", &b, commit), Outcome::Allow);
            assert_eq!(in_session("s", &a, commit), Outcome::Allow);
        });
    }

    #[test]
    fn a_different_destination_reminds() {
        // cadence-hooks#1753: a reminder for one repo must not silence a post
        // to another, however the command names it.
        let (markers, a, b) = (tempfile::tempdir().unwrap(), repo("a"), repo("b"));
        let into_b = format!("git -C {} push origin main", b.path().display());
        with_marker_dir(markers.path(), || {
            for command in [
                "git push origin feat",
                "gh pr edit 12 -R own/a --title t",
                "gh pr comment 5 -R someone/other-repo --body hi",
                "gh pr comment 6 -R someone/other-repo --body hi",
                &into_b,
            ] {
                assert_eq!(in_session("s", &a, command), Outcome::Nudge, "{command}");
                assert_eq!(in_session("s", &a, command), Outcome::Allow, "{command}");
            }
            assert_eq!(in_session("s", &b, "git push"), Outcome::Allow);
            assert_eq!(
                in_session("s", &b, "gh pr edit 12 -R own/b --title t"),
                Outcome::Nudge
            );
        });
    }

    #[test]
    fn an_edited_body_file_reminds() {
        let (markers, a) = (tempfile::tempdir().unwrap(), repo("a"));
        let body = a.path().join("b.md");
        with_marker_dir(markers.path(), || {
            let post = "gh pr edit 12 -R own/a --body-file b.md";
            std::fs::write(&body, "one").unwrap();
            assert_eq!(in_session("s", &a, post), Outcome::Nudge);
            assert_eq!(in_session("s", &a, post), Outcome::Allow);
            std::fs::write(&body, "two").unwrap();
            assert_eq!(in_session("s", &a, post), Outcome::Nudge);
            assert_eq!(in_session("s", &a, post), Outcome::Allow);
            // The same file on another thread is a new destination.
            assert_eq!(
                in_session("s", &a, "gh pr edit 13 -R own/a --body-file b.md"),
                Outcome::Nudge
            );
        });
    }

    #[test]
    fn a_body_file_a_merge_may_rewrite_reminds() {
        let (markers, a) = (tempfile::tempdir().unwrap(), repo("a"));
        std::fs::write(a.path().join("body.md"), "one").unwrap();
        with_marker_dir(markers.path(), || {
            let post = "gh pr comment 5 -R own/a --body-file body.md";
            assert_eq!(in_session("s", &a, post), Outcome::Nudge);
            let fetched = format!("git fetch origin && {post}");
            assert_eq!(in_session("s", &a, &fetched), Outcome::Allow);
            for merge in ["git merge topic", "git -C . merge topic"] {
                let command = format!("{merge} && {post}");
                assert_eq!(in_session("s", &a, &command), Outcome::Nudge, "{command}");
            }
        });
    }

    #[test]
    fn a_nudge_the_dedupe_gate_swallows_is_not_recorded() {
        use cadence_hooks_core::markers::{claim_tool_event_nudge, marker_dir};
        let (markers, a) = (tempfile::tempdir().unwrap(), repo("a"));
        let body = a.path().join("b.md");
        // What dispatch does: run the check, then let the gate decide.
        let shown = |input: &HookInput| {
            let result = run(input);
            result.outcome == Outcome::Nudge
                && claim_tool_event_nudge(
                    input,
                    HookEvent::PreToolUse,
                    "warn-overshare",
                    result.message.as_deref().unwrap_or_default(),
                )
        };
        // The gate's 30 s window ends.
        let expire_gate = || {
            for entry in std::fs::read_dir(marker_dir()).unwrap() {
                let path = entry.unwrap().path();
                if path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("dedupe-")
                {
                    std::fs::remove_file(path).unwrap();
                }
            }
        };
        with_marker_dir(markers.path(), || {
            cadence_hooks_core::markers::with_test_dedupe_hook("warn-overshare", || {
                let mut input = make_bash("gh pr edit 12 -R own/a --body-file b.md");
                input.session_id = Some("s".into());
                input.cwd = Some(a.path().to_string_lossy().into_owned());
                std::fs::write(&body, "one").unwrap();
                assert!(shown(&input));
                // Edited and re-posted by the same command inside the window: the
                // gate swallows it, so the new content stays unrecorded...
                std::fs::write(&body, "two").unwrap();
                assert!(!shown(&input));
                // ...and the next call after the window reminds about it.
                expire_gate();
                assert!(shown(&input));
                expire_gate();
                assert!(!shown(&input));
            });
        });
    }

    #[test]
    fn new_inline_text_on_a_known_thread_reminds() {
        let (markers, a) = (tempfile::tempdir().unwrap(), repo("a"));
        with_marker_dir(markers.path(), || {
            let one = "gh pr comment 12 -R own/a --body one";
            let two = "gh pr comment 12 -R own/a --body two";
            assert_eq!(in_session("s", &a, one), Outcome::Nudge);
            assert_eq!(in_session("s", &a, one), Outcome::Allow);
            assert_eq!(in_session("s", &a, two), Outcome::Nudge);
        });
    }

    #[test]
    fn a_new_title_or_merge_text_on_a_known_thread_reminds() {
        let (markers, a) = (tempfile::tempdir().unwrap(), repo("a"));
        with_marker_dir(markers.path(), || {
            for (first, second) in [
                (
                    "gh pr edit 12 -R own/a --title one",
                    "gh pr edit 12 -R own/a --title two",
                ),
                (
                    "gh pr merge 13 -R own/a -m --subject one",
                    "gh pr merge 13 -R own/a -m --subject two",
                ),
                (
                    "gh pr merge 14 -R own/a -m --body one",
                    "gh pr merge 14 -R own/a -m --body two",
                ),
            ] {
                assert_eq!(in_session("s", &a, first), Outcome::Nudge, "{first}");
                assert_eq!(in_session("s", &a, first), Outcome::Allow, "{first}");
                assert_eq!(in_session("s", &a, second), Outcome::Nudge, "{second}");
            }
        });
    }

    #[test]
    fn a_merge_with_no_new_text_is_silent() {
        for command in [
            "gh pr merge 5",
            "gh pr merge 5 --squash --delete-branch",
            "gh pr merge 5 -sd",
            "gh pr merge 5 -R own/a --merge --admin --match-head-commit abc123",
            "gh pr merge 5 --repo=own/push-tool --auto",
            "gh -R own/a pr merge 5 -r",
            "gh pr merge https://github.com/own/a/pull/5 --squash 2>&1 | tail -3",
            "for n in 1 2; do gh pr merge \"$n\" --squash; done",
            "gh pr merge 5 --match-head-commit \"$(gh pr view 5 --json headRefOid -q .headRefOid)\"",
            "GH_TOKEN=x gh pr merge 5 --squash",
            "gh pr merge 5 --squash > \"$LOG\" 2>&1",
            "gh pr merge 5 --squash >\"$LOG\"",
            "gh pr merge > \"$LOG\" \"$PR\" --squash",
        ] {
            assert_eq!(
                run(&make_bash(command)).outcome,
                Outcome::Allow,
                "{command}"
            );
        }
    }

    #[test]
    fn a_merge_that_carries_or_may_carry_text_reminds() {
        for command in [
            "gh pr merge 5 --body x",
            "gh pr merge 5 --body=x",
            "gh pr merge 5 -b x",
            "gh pr merge 5 -bx",
            "gh pr merge 5 -sb x",
            "gh pr merge 5 --body-file b.md",
            "gh pr merge 5 -F b.md",
            "gh pr merge 5 --subject s",
            "gh pr merge 5 --subject=s",
            "gh pr merge 5 -st s",
            // A flag this reader does not know, or a variable that may hold one.
            "gh pr merge 5 --new-flag",
            "gh pr merge 5 --squash $EXTRA",
            // A redirect hides neither.
            "gh pr merge 5 > \"$LOG\" --body x",
            "gh pr merge 5 --squash > \"$LOG\" $EXTRA",
            "gh pr merge 5 '>' --body x",
            // The merge is inside the text another command posts.
            "gh pr comment 5 --body \"$(gh pr merge 6 --squash)\"",
            // The rest of the command still sends text.
            "gh pr merge 5 --squash && gh pr comment 5 --body done",
            "gh pr merge 5 --squash && git push origin main",
            "gh pr merge 5 --squash; gh pr merge 6 --body x",
            "gh pr create --title t --body b",
            "gh pr edit 5 --body-file b.md",
        ] {
            assert_eq!(
                run(&make_bash(command)).outcome,
                Outcome::Nudge,
                "{command}"
            );
        }
    }

    #[test]
    fn a_git_query_or_merge_before_the_push_keeps_the_destination() {
        let (markers, a) = (tempfile::tempdir().unwrap(), repo("a"));
        with_marker_dir(markers.path(), || {
            assert_eq!(in_session("s", &a, "git push"), Outcome::Nudge);
            for before in [
                "git merge-base --is-ancestor origin/main HEAD",
                "git rev-list --count origin/main..HEAD",
                "git ls-remote origin",
                "git fetch origin && git merge origin/main",
            ] {
                let command = format!("{before} && git push");
                assert_eq!(in_session("s", &a, &command), Outcome::Allow, "{command}");
            }
            for before in ["git remote set-url origin x", "git checkout other"] {
                let command = format!("{before} && git push");
                assert_eq!(in_session("s", &a, &command), Outcome::Nudge, "{command}");
            }
        });
    }

    #[test]
    fn a_subagent_reminder_does_not_silence_the_main_thread() {
        let (markers, a) = (tempfile::tempdir().unwrap(), repo("a"));
        with_marker_dir(markers.path(), || {
            let at = |agent: Option<&str>| {
                let mut input = make_bash("git push");
                input.session_id = Some("s".into());
                input.agent_id = agent.map(Into::into);
                input.cwd = Some(a.path().to_string_lossy().into_owned());
                run(&input).outcome
            };
            assert_eq!(at(Some("sub-1")), Outcome::Nudge);
            assert_eq!(at(Some("sub-1")), Outcome::Allow);
            assert_eq!(at(None), Outcome::Nudge);
            assert_eq!(at(None), Outcome::Allow);
            assert_eq!(at(Some("sub-2")), Outcome::Nudge);
        });
    }

    #[test]
    fn a_destination_it_cannot_read_reminds_every_time() {
        let (markers, a) = (tempfile::tempdir().unwrap(), repo("a"));
        with_marker_dir(markers.path(), || {
            for command in [
                "gh pr create --title t --body b",
                "gh pr comment 12 --body hi",
                "gh api repos/own/a/issues -f body=x",
                "ssh host git push",
            ] {
                for _ in 0..2 {
                    assert_eq!(in_session("s", &a, command), Outcome::Nudge, "{command}");
                }
            }
        });
    }

    #[test]
    fn unreadable_session_state_reminds() {
        let (markers, a) = (tempfile::tempdir().unwrap(), repo("a"));
        // The marker base is a file, so no marker can be read or written.
        let base = markers.path().join("not-a-dir");
        std::fs::write(&base, "").unwrap();
        with_marker_dir(&base, || {
            for _ in 0..2 {
                assert_eq!(in_session("s", &a, "git push"), Outcome::Nudge);
            }
        });
        // A directory squats the marker's name: there, but no record.
        with_marker_dir(markers.path(), || {
            assert_eq!(in_session("s", &a, "git push"), Outcome::Nudge);
            assert_eq!(in_session("s", &a, "git push"), Outcome::Allow);
            let dir = cadence_hooks_core::markers::marker_dir();
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                std::fs::remove_file(&path).unwrap();
                std::fs::create_dir(&path).unwrap();
            }
            for _ in 0..2 {
                assert_eq!(in_session("s", &a, "git push"), Outcome::Nudge);
            }
        });
        // No session id: nothing to key the state on.
        with_marker_dir(markers.path(), || {
            for _ in 0..2 {
                assert_eq!(in_session("", &a, "git push"), Outcome::Nudge);
            }
        });
    }

    #[test]
    fn a_bypassed_push_does_not_use_up_the_reminder() {
        let (markers, a) = (tempfile::tempdir().unwrap(), repo("a"));
        with_marker_dir(markers.path(), || {
            let mut input = make_bash("git push");
            input.session_id = Some("s".into());
            input.cwd = Some(a.path().to_string_lossy().into_owned());
            assert_eq!(run_bypassed(&input).outcome, Outcome::Allow);
            assert_eq!(run(&input).outcome, Outcome::Nudge);
        });
    }

    // --- Guard clauses ---

    #[test]
    fn unmatched_tool_allows() {
        let input = HookInput {
            tool_name: Some("Read".into()),
            ..Default::default()
        };
        assert_eq!(run(&input).outcome, Outcome::Allow);
    }

    #[test]
    fn no_tool_name_allows() {
        let input = HookInput::default();
        assert_eq!(run(&input).outcome, Outcome::Allow);
    }

    #[test]
    fn bash_without_command_allows() {
        let input = HookInput {
            tool_name: Some("Bash".into()),
            ..Default::default()
        };
        assert_eq!(run(&input).outcome, Outcome::Allow);
    }

    #[test]
    fn write_without_path_allows() {
        let input = HookInput {
            tool_name: Some("Write".into()),
            ..Default::default()
        };
        assert_eq!(run(&input).outcome, Outcome::Allow);
    }

    #[test]
    fn unrelated_bash_command_allows() {
        assert_eq!(run(&make_bash("ls -la")).outcome, Outcome::Allow);
    }

    #[test]
    fn unrelated_write_path_allows() {
        let result = run(&make_write("src/main.rs", "fn main() {}"));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    // --- Bash happy path: each trigger fires ---

    #[test]
    fn git_push_nudges() {
        let result = run(&make_bash("git push origin main"));
        assert_eq!(result.outcome, Outcome::Nudge);
        assert!(result.message.unwrap_or_default().contains("overshare"));
    }

    #[test]
    fn git_commit_alone_is_silent() {
        // Was `git_commit_nudges`: a commit stays on the machine until a push
        // (cadence-hooks#1636), and the push reminds.
        let result = run(&make_bash("git commit -m 'add feature'"));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn gh_pr_create_nudges() {
        assert_eq!(
            run(&make_bash("gh pr create --title test")).outcome,
            Outcome::Nudge
        );
    }

    #[test]
    fn gh_pr_edit_nudges() {
        assert_eq!(
            run(&make_bash("gh pr edit 42 --body new")).outcome,
            Outcome::Nudge
        );
    }

    #[test]
    fn gh_issue_create_nudges() {
        assert_eq!(
            run(&make_bash("gh issue create --title test")).outcome,
            Outcome::Nudge
        );
    }

    #[test]
    fn gh_issue_comment_nudges() {
        assert_eq!(
            run(&make_bash("gh issue comment 1 --body hi")).outcome,
            Outcome::Nudge
        );
    }

    // --- EXTERNAL_POST-gated surfaces (#385): every posting verb the leak
    // scanner gates now nudges here too. ---

    #[test]
    fn external_post_surfaces_nudge() {
        for cmd in [
            "gh pr comment 7 --body text",
            "gh pr review 7 --approve --body lgtm",
            "gh issue edit 9 --body updated",
            "gh release create v1.0 --notes text",
            "gh gist create notes.md --desc d",
            "gh discussion create --title t --body b",
            "gh issue reopen 4 --comment back",
            "tea pr create --title t --description d",
            "tea issue comment 3 hello",
            "cd subdir && gh pr comment 1 --body compound",
        ] {
            assert_eq!(
                run(&make_bash(cmd)).outcome,
                Outcome::Nudge,
                "expected nudge for: {cmd}"
            );
        }
    }

    #[test]
    fn gh_api_writes_repo_edits_and_merges_nudge_reads_do_not() {
        // The identity-tier widening took the shared gate to `gh api` writes that
        // carry text, `gh repo create/edit` and `gh pr merge`; the nudge
        // follows it, and a read stays silent.
        let cases: &[(&str, Outcome)] = &[
            ("gh api repos/o/r/issues -f body=x", Outcome::Nudge),
            (
                "gh api -X PATCH repos/o/r/pulls/2 -f title=x",
                Outcome::Nudge,
            ),
            ("gh api graphql -f query='mutation { x }'", Outcome::Nudge),
            ("gh repo create o/r -d text --public", Outcome::Nudge),
            ("gh pr merge 3 --subject s", Outcome::Nudge),
            ("gh api repos/o/r", Outcome::Allow),
            // Render-only and state-only requests post no prose
            // (cadence-hooks#1172); a prose field, wherever it sits, does.
            ("gh api /markdown -f text=x", Outcome::Allow),
            ("gh api markdown -f text=x -f mode=gfm", Outcome::Allow),
            ("gh api /markdown/raw -f text=x", Outcome::Allow),
            (
                "gh api -X PATCH repos/o/r/issues/2 -f state=closed",
                Outcome::Allow,
            ),
            (
                "gh api -X PATCH repos/o/r/pulls/2 -f state=closed -f base=main",
                Outcome::Allow,
            ),
            (
                "gh api -X PUT repos/o/r/issues/2/labels -f 'labels[]=bug'",
                Outcome::Allow,
            ),
            (
                "gh api -X PATCH repos/o/r/issues/2 -f state=closed -f body=x",
                Outcome::Nudge,
            ),
            (
                "gh api repos/o/r/issues/2/comments -f body=x",
                Outcome::Nudge,
            ),
            (
                "gh api -X PATCH repos/o/r/pulls/2 -f state=closed -F body=@f.md",
                Outcome::Nudge,
            ),
            (
                "gh api -X PATCH repos/o/r/gists/1 -f description=x",
                Outcome::Nudge,
            ),
            ("gh api -X POST repos/o/r/issues -f title=x", Outcome::Nudge),
            (
                "gh api -X PUT repos/o/r/contents/f.md -f message=x -f content=Zm9v",
                Outcome::Nudge,
            ),
            (
                "gh api -X PUT 'repos/o/r/contents/f.md' -f 'commit[message]=x'",
                Outcome::Nudge,
            ),
            (
                "gh api -X PATCH 'repos/o/r/issues/2?title=x'",
                Outcome::Nudge,
            ),
            ("gh api repos/o/r/issues --input req.json", Outcome::Nudge),
            ("gh api -X POST markdown/other -f text=x", Outcome::Nudge),
            (
                "gh api -X POST repos/o/r/markdown -f text=x",
                Outcome::Nudge,
            ),
            (
                "gh api -X PATCH repos/o/r/issues/2 -f state=closed; gh pr create -t x",
                Outcome::Nudge,
            ),
            (
                "gh api -X POST graphql -f query='mutation { x }'",
                Outcome::Nudge,
            ),
            ("gh api graphql -f query='query { x }'", Outcome::Allow),
        ];
        for (cmd, want) in cases {
            assert_eq!(run(&make_bash(cmd)).outcome, *want, "{cmd}");
        }
    }

    #[test]
    fn quoted_mention_of_posting_verb_does_not_nudge() {
        // The EXTERNAL_POST arm quote-strips each segment, mirroring the
        // redact gate — a QUOTED mention of a posting command is prose.
        assert_eq!(
            run(&make_bash("echo 'docs: gh pr comment usage'")).outcome,
            Outcome::Allow
        );
    }

    #[test]
    fn unquoted_mention_still_nudges_accepted_imprecision() {
        // Pins the documented precision caveat: an UNQUOTED prose mention
        // trips the gate (same over-trigger the old token arm had for
        // `echo git commit foo`). Advisory nudge — accepted cost, and this
        // test is the tripwire if anyone later claims full mention-immunity.
        assert_eq!(
            run(&make_bash("echo run gh pr comment 5 later")).outcome,
            Outcome::Nudge
        );
    }

    #[test]
    fn bypass_silences_bash_trigger() {
        assert_eq!(
            run_bypassed(&make_bash("git push origin main")).outcome,
            Outcome::Allow
        );
    }

    #[test]
    fn bypass_only_when_value_is_one() {
        // Only literal "1" bypasses — any other value still nudges.
        let result = run_with_env(&make_bash("git push origin main"), Some("true"), None);
        assert_eq!(result.outcome, Outcome::Nudge);
    }

    // --- Write/Edit happy path ---

    #[test]
    fn field_report_write_nudges() {
        let result = run(&make_write(
            "/Users/c/proj/docs/field-reports/foo.md",
            "report content",
        ));
        assert_eq!(result.outcome, Outcome::Nudge);
    }

    #[test]
    fn field_report_edit_nudges() {
        let result = run(&make_edit(
            "/Users/c/proj/docs/field-reports/foo.md",
            "old",
            "new",
        ));
        assert_eq!(result.outcome, Outcome::Nudge);
    }

    #[test]
    fn bypass_silences_field_report_write() {
        let result = run_bypassed(&make_write(
            "/Users/c/proj/docs/field-reports/foo.md",
            "report",
        ));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn vault_path_skips_audit() {
        let result = run_with_vault(
            &make_write("/Users/c/vault/docs/field-reports/foo.md", "report"),
            "/Users/c/vault",
        );
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn empty_vault_env_does_not_skip() {
        // Empty OBSIDIAN_VAULT would match every path with starts_with("");
        // we explicitly guard against that.
        let result = run_with_vault(
            &make_write("/Users/c/proj/docs/field-reports/foo.md", "report"),
            "",
        );
        assert_eq!(result.outcome, Outcome::Nudge);
    }

    #[test]
    fn retrospective_blog_path_allows_via_default_fallthrough() {
        // No longer an exemption (cadence-hooks#329) — this allows because
        // it isn't a field-report path, same as any other non-field-report,
        // non-vault Write/Edit target.
        let result = run(&make_write(
            "/Users/c/proj/docs/blog/2026-06-02-foo-retrospective.md",
            "blog post",
        ));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn retro_blog_path_allows_via_default_fallthrough() {
        // No longer an exemption (cadence-hooks#329) — this allows because
        // it isn't a field-report path, same as any other non-field-report,
        // non-vault Write/Edit target.
        let result = run(&make_write(
            "/Users/c/proj/docs/blog/2026-06-05-foo-retro.md",
            "blog post",
        ));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn non_retro_blog_path_allows() {
        // A blog post NOT a retro doesn't match the field-report trigger
        // either, so it allows.
        let result = run(&make_write(
            "/Users/c/proj/docs/blog/2026-06-01-announcement.md",
            "blog post",
        ));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn retro_named_path_under_field_reports_marker_nudges() {
        // Highest-signal case: a path that would have matched the (now
        // removed) retro exemption AND the field-reports marker. With the
        // exemption gone this must fall through to the field-report check
        // and nudge, not exempt-allow. (cadence-hooks#329)
        let result = run(&make_write(
            "/Users/c/proj/docs/blog/notes/docs/field-reports/foo-retro.md",
            "report content",
        ));
        assert_eq!(result.outcome, Outcome::Nudge);
    }

    // --- Edge cases ---

    #[test]
    fn quoted_git_push_in_echo_allowed() {
        // `echo 'git push'`: split on whitespace the tokens keep their quote
        // characters, so the two words are not side by side (word-pair arm), and
        // the quoted text is one argument of `echo`, never a command word, so
        // the parsed reader finds no push either.
        let result = run(&make_bash("echo 'git push' >> notes.txt"));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn branch_name_with_substring_allowed() {
        let result = run(&make_bash("git checkout feature/git-push-experiments"));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn gh_pr_view_allowed() {
        assert_eq!(run(&make_bash("gh pr view 42")).outcome, Outcome::Allow);
    }

    #[test]
    fn gh_pr_list_allowed() {
        assert_eq!(run(&make_bash("gh pr list")).outcome, Outcome::Allow);
    }

    #[test]
    fn gh_issue_view_allowed() {
        assert_eq!(run(&make_bash("gh issue view 1")).outcome, Outcome::Allow);
    }

    #[test]
    fn git_status_allowed() {
        assert_eq!(run(&make_bash("git status")).outcome, Outcome::Allow);
    }

    #[test]
    fn compound_command_with_git_commit_alone_is_silent() {
        // Was `compound_command_with_git_commit_nudges`: `cd foo && git commit`
        // holds no push and no post (cadence-hooks#1636).
        let result = run(&make_bash("cd foo && git commit -m bar"));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    // --- A commit never reminds; the push or post in the same command does
    // (cadence-hooks#1636) ---

    #[test]
    fn a_commit_that_never_spells_push_is_silent() {
        for cmd in [
            "git commit",
            "git commit -m x",
            "git commit -m 'add feature'",
            "git commit -m \"two words\"",
            "git commit -F msg.txt -- a.rs b.rs",
            "git commit --amend --no-edit",
            "git commit -am 'wip'",
            "cd other && git commit -m x",
            "cd other; git commit -m x",
            "git add -A && git commit -m x",
            "git add a.rs && git commit -m x && git status",
            "git -C other commit -m x",
            "git -c user.name=x commit -m x",
            "git --git-dir=other/.git commit -m x",
            "git --work-tree=other commit -m x",
            "git commit -m \"$(cat msg.txt)\"",
            "git commit -m \"$(printf '%s' x)\"",
            "git commit -m \"`cat msg.txt`\"",
            "git commit -m \"a \\\"b\\\"\"",
            "git commit -F - <<'EOF'\nmsg\nEOF",
            "git commit -m \"$(cat <<'EOF'\nsubject\n\nbody\nEOF\n)\"",
            "git commit -m x > out.txt",
            "git commit -m x # note",
            "git commit -m x | tee out.txt",
            "git commit -m x || true",
            "git commit -m x; git status",
            "git commit -m x &",
            "git commit -m $MSG",
            "FOO=1 git commit -m x",
            "env FOO=1 git commit -m x",
            "command git commit -m x",
            "(git commit -m x)",
            "git \"commit\" -m x",
            "git commit -m x && make deploy",
            "git commit -m x && echo done",
        ] {
            assert_eq!(run(&make_bash(cmd)).outcome, Outcome::Allow, "{cmd}");
        }
    }

    #[test]
    fn an_unquoted_git_push_mention_still_reminds_accepted_imprecision() {
        // Arm 3 is `main`'s exact word pair, so the two words side by side remind
        // wherever they sit unquoted, as on `main`: after an `echo`, in a comment.
        // A tripwire if anyone later removes the over-trigger without meaning to.
        for cmd in [
            "echo git push",
            "echo run git push later",
            "git commit -m x # git push",
        ] {
            assert_eq!(run(&make_bash(cmd)).outcome, Outcome::Nudge, "{cmd}");
        }
    }

    /// Spellings of a push (and one commit that merely mentions the word) that
    /// no parser has to read: a commit reminds whenever its command text
    /// contains `push` (arm 4). Collected from three review rounds: a quoted
    /// remote push, with `&&echo ok`, a pipe or a redirect glued to `push`
    /// inside the quotes, an unquoted `git push>/dev/null`, a container exec, a
    /// remote shell and `time -p` carrying a git global option, `parallel`, a
    /// heredoc body, `make push`, an interpreter one-liner.
    const PUSH_SPELLINGS_AFTER_A_COMMIT: &[&str] = &[
        "git commit -m x && ssh host 'git push'",
        "git commit -m x && ssh host \"git push origin main\"",
        "git commit -m x && ssh host 'git push&&echo ok'",
        "git commit -m x && ssh host 'git push|cat'",
        "git commit -m x && ssh host \"git push>/dev/null\"",
        "git commit -m x && ssh host 'cd r;git push'",
        "git commit -m x && git push>/dev/null",
        "git commit -m x && docker exec c git -C d push",
        "git commit -m x && ssh host git -C d push",
        "git commit -m x && time -p git -C d push",
        "git commit -m x && parallel git -C {} push ::: a b",
        "git commit -m x && bash <<'EOF'\ngit -C d push\nEOF",
        "git commit -m x && make push",
        "git commit -m x && ruby -e 'system \"git push\"'",
        "git commit -m \"fix: push hangs\"",
        "git commit -m x -m \"push the button\"",
        "cd sub && git -C d commit -m y && make push",
    ];

    #[test]
    fn a_commit_with_the_word_push_anywhere_reminds() {
        for cmd in PUSH_SPELLINGS_AFTER_A_COMMIT {
            assert_eq!(run(&make_bash(cmd)).outcome, Outcome::Nudge, "{cmd}");
        }
    }

    #[test]
    fn each_arm_of_the_push_trigger_carries_pushes_the_others_miss() {
        use cadence_hooks_core::shell::command_segments;
        let parsed = |cmd: &str| carries_parsed_git_push(&command_segments(cmd));
        // Only the parsed reader sees these: a git global option sits between the
        // two words, or `push` is fused to a separator, a quote or a `$(`.
        for cmd in [
            "git -C dir push",
            "git -c k=v push",
            "git --no-pager push",
            "git push;",
            "(git push)",
            "git push|cat",
            "git push&&true",
            "{ git push; }",
            "bash -c 'git push'",
            "eval 'git push'",
            "echo $(git push)",
        ] {
            assert!(parsed(cmd), "parsed arm: {cmd}");
            assert!(!carries_git_push_word_pair(cmd), "word pair: {cmd}");
        }
        // Only the word pair sees these: the parsed reader does not know the
        // runner, the quoted remote command or the heredoc body.
        for cmd in [
            "time -p git push",
            "ssh host git push",
            "ssh host 'cd /srv/r && git push origin main'",
            "docker exec c git push",
            "parallel git push ::: a b",
            "bash <<'EOF'\ngit push\nEOF",
            "echo git push",
        ] {
            assert!(carries_git_push_word_pair(cmd), "word pair: {cmd}");
            assert!(!parsed(cmd), "parsed arm: {cmd}");
        }
        // Arm 4 holds for every spelling in the commit table, whatever the other
        // arms read of it (it is the one arm that needs no parser).
        for cmd in PUSH_SPELLINGS_AFTER_A_COMMIT {
            let segments = command_segments(cmd);
            assert!(is_commit_that_spells_push(cmd, &segments), "arm 4: {cmd}");
        }
        // And it holds for no command that never spells the word.
        for cmd in ["git commit -m x", "git commit -m x && make deploy"] {
            let segments = command_segments(cmd);
            assert!(!is_commit_that_spells_push(cmd, &segments), "arm 4: {cmd}");
        }
    }

    /// `main`'s trigger, copied from `b4dfd75b`, as the reference the guarantee
    /// is measured against: the two-word match, or any segment the redact
    /// engine's full posting gate reads (a commit among them) that is not a
    /// `gh api` write with no prose field.
    fn main_trigger(command: &str) -> bool {
        use cadence_hooks_core::shell::command_segments;

        let tokens: Vec<&str> = command.split_whitespace().collect();
        let push_hit = tokens.windows(2).any(|w| w[0] == "git" && w[1] == "push");
        if push_hit {
            return true;
        }
        command_segments(command).iter().any(|seg| {
            crate::redact_external_content::is_external_post(seg)
                && !crate::redact_external_content::api_posts_no_prose(seg)
        })
    }

    #[test]
    fn every_command_that_reminded_on_main_and_is_silent_now_is_a_commit_without_push() {
        use cadence_hooks_core::shell::command_segments;

        let prefixes = [
            "",
            "cd sub && ",
            "git add -A && ",
            "FOO=1 ",
            "cd /r; ",
            "true && ",
            "git status && ",
            "make test && ",
            "echo go; ",
            "ls | wc -l && ",
        ];
        let commits = [
            "git commit -m x",
            "git -C d commit -m x",
            "git commit -F m.txt -- a b",
            "git commit --amend --no-edit",
            "git commit -m \"$(cat m)\"",
            "git -c user.name=x commit -m x",
            "git --git-dir=d/.git commit -m x",
            "git commit -am wip",
            "git commit -m 'a b'",
            "command git commit -m x",
            // Not commits: `main` reminds on these only through a push or a post,
            // so they are where the parsed reader can add reminders.
            "git status",
            "make build",
        ];
        let tails: &[(&str, bool)] = &[
            ("", false),
            (" && git push", false),
            (" && git -C d push", false),
            (" && ssh host 'git push'", false),
            (" && ssh host 'git push&&echo ok'", false),
            (" && ssh host \"git push>/dev/null\"", false),
            (" && git push>/dev/null", false),
            (" && docker exec c git -C d push", false),
            (" && make push", false),
            (" && make deploy", false),
            (" && echo done", false),
            (" && gh pr create -t t", true),
            (" && time -p git -C d push", false),
            (" && parallel git -C {} push ::: a b", false),
            (" | tee log", false),
        ];

        let (mut went_silent, mut gained, mut total) = (0, 0, 0);
        for prefix in prefixes {
            for commit in commits {
                for &(tail, is_post_tail) in tails {
                    let cmd = format!("{prefix}{commit}{tail}");
                    total += 1;
                    let (old, new) = (main_trigger(&cmd), bash_overshare_rule(&cmd).is_some());
                    if is_post_tail {
                        assert!(new, "post-bearing tail must always remind: {cmd}");
                    }
                    if old && !new {
                        went_silent += 1;
                        let segs = command_segments(&cmd);
                        // The guarantee: main read a commit segment (not a
                        // gh/tea post), and the command never carries `push`.
                        assert!(
                            segs.iter().any(|s| {
                                crate::redact_external_content::is_external_post(s)
                                    && !crate::redact_external_content::is_external_post_beyond_commit(s)
                            }),
                            "silent now but no commit segment matched: {cmd}"
                        );
                        assert!(
                            !segs.iter().any(|s| {
                                crate::redact_external_content::is_external_post_beyond_commit(s)
                                    && !crate::redact_external_content::api_posts_no_prose(s)
                            }),
                            "silent now despite a non-commit post segment: {cmd}"
                        );
                        assert!(!cmd.contains("push"), "silent now but spells push: {cmd}");
                    }
                    if new && !old {
                        gained += 1;
                        // Only the parsed reader adds reminders.
                        assert!(
                            carries_parsed_git_push(&command_segments(&cmd)),
                            "reminds now but main did not, and no parsed push: {cmd}"
                        );
                    }
                }
            }
        }
        assert_eq!(total, 1800);
        // Not vacuous: the list holds commands that went silent and commands
        // that started reminding.
        assert!(went_silent > 100, "went silent: {went_silent}");
        assert!(gained >= 10, "gained: {gained}");
    }

    /// Every spelling of a push the hook must read. The parsed reader's: git's
    /// global options between `git` and `push`, `push` ending at a separator or
    /// a `)`, a push inside a subshell, a group, a `sh -c` script, an `eval` or a
    /// substitution, and the runner prefixes it peels. The word pair's, which
    /// `main` matched and the parsed reader does not read: a runner it does not
    /// know, an unquoted pair inside a quoted remote command, a heredoc body.
    const PUSH_FORMS: &[&str] = &[
        "git push",
        "git push origin main",
        "git push --force-with-lease origin feat/x",
        "git -C dir push",
        "git -C dir push origin main",
        "git -c k=v push",
        "git -c color.ui=false push origin main",
        "git --git-dir=x push",
        "git --git-dir x push",
        "git --work-tree=x push",
        "git --no-pager push",
        "git --no-pager -C dir push origin main",
        "git\tpush origin main",
        "git push;",
        "git push; git status",
        "(git push)",
        "git push&&true",
        "git push && git status",
        "git push|cat",
        "git push || true",
        "git push\ngit status",
        "git push &",
        "(cd x && git commit -m y && git push)",
        "{ git push; }",
        "{ cd x && git push; }",
        "cd sub && git push",
        "sudo git push",
        "env FOO=1 git push",
        "command git push",
        "time git push",
        "if true; then git push; fi",
        "for d in a b; do git -C $d push; done",
        "git commit -m x&&git push",
        "bash -c 'git push'",
        "bash -c 'cd repo && git push origin main'",
        "sh -c \"git -C d push\"",
        "bash -lc 'cd ~/repo && git push origin main'",
        "eval 'git push'",
        "echo $(git push)",
        "echo `git push`",
        "time -p git push",
        "ssh host git push",
        "ssh host 'cd /srv/r && git push origin main'",
        "docker exec c git push",
        "parallel git push ::: a b",
        "bash <<'EOF'\ngit push\nEOF",
    ];

    #[test]
    fn every_spelling_of_a_push_reminds_alone_and_after_a_commit() {
        for form in PUSH_FORMS {
            assert_eq!(
                run(&make_bash(form)).outcome,
                Outcome::Nudge,
                "alone: {form}"
            );
            let with_commit = format!("git commit -m x && {form}");
            assert_eq!(
                run(&make_bash(&with_commit)).outcome,
                Outcome::Nudge,
                "after a commit: {with_commit}"
            );
        }
    }

    #[test]
    fn a_word_that_is_not_the_push_subcommand_stays_silent() {
        for cmd in [
            "git push-something",
            "git push-something origin",
            "git pushd",
            "git pusher",
            "git stash push",
            "git stash push -m wip",
            "git log push",
            "git log --oneline push..HEAD",
            "git branch push",
            "git checkout push",
            "git remote set-url --push origin https://example.test/r.git",
            "git config remote.pushDefault origin",
            "git config --get remote.origin.push",
            "git -C dir stash push",
            "git -c k=v log push",
            "git pull && git push-hook-test",
            "bash -c 'git stash push'",
            "echo 'git push'",
            "echo \"git push\" >> notes.txt",
            "grep -rn 'git push' docs",
            "bash -c 'echo \"git push\"'",
            // A `gh api` write with no prose field is silent on `main`, and
            // must stay so when `push` sits in its path: arm 4 keeps main's
            // `api_posts_no_prose` exclusion.
            "gh api -X PATCH repos/o/r/branches/push-fix -f state=x",
        ] {
            assert_eq!(run(&make_bash(cmd)).outcome, Outcome::Allow, "{cmd}");
        }
    }

    #[test]
    fn a_commit_with_a_push_or_a_post_reminds() {
        for cmd in [
            "git commit -m x && git push",
            "git commit -m x && git push origin HEAD",
            "git add -A && git commit -m x && git push -u origin feat/x",
            "cd other && git commit -m x && git push",
            "git commit -m x; git push",
            "git commit -m x\ngit push",
            "git push && git commit -m x",
            "git commit -m x && gh pr create --title t --body b",
            "git commit -m x && gh pr comment 3 --body b",
            "git commit -m x && gh issue create --title t",
            "git commit -m x && gh pr edit 3 --body b",
            "git commit -m x && gh release create v1 --notes n",
            "git commit -m x && gh api repos/o/r/issues -f body=x",
            "git commit -m x && tea pr create --title t",
            "git commit -m \"$(cat msg.txt)\" && git push",
        ] {
            assert_eq!(run(&make_bash(cmd)).outcome, Outcome::Nudge, "{cmd}");
        }
    }

    #[test]
    fn the_reminder_keeps_its_prefix_and_its_skip_switch_and_stays_short() {
        let text = nudge_text();
        assert!(text.starts_with("Pre-ship audit:"));
        assert!(text.contains("overshare"));
        assert!(text.contains(BYPASS_ENV));
        assert!(text.chars().count() < 300, "{} chars", text.chars().count());
    }

    #[test]
    fn the_reminder_names_the_categories_the_spec_requires() {
        // openspec/specs/external-content: the reminder asks the model to check
        // for health, relationships and non-technical biography. A later
        // shortening must not drop one unnoticed.
        let text = nudge_text();
        for word in ["health", "relationships", "non-technical biography"] {
            assert!(text.contains(word), "reminder lost {word:?}: {text}");
        }
    }
}
