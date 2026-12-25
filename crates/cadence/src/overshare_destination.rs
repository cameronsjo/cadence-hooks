//! Where a `warn-overshare` command sends its text, when that can be read
//! exactly.
//!
//! The overshare reminder fires once per session per destination. Two earlier
//! tries went wrong the same way: a reminder for one repository silenced a
//! later post to another (cadence-hooks#1636, #1753). So this reader is an
//! allowlist of plain shapes, and everything else is `None`, which the hook
//! answers by reminding, as it always did.

use cadence_hooks_core::gh_bodies::{BodyRead, BodySource, extract_body_reads};
use cadence_hooks_core::gitstate::GitState;
use cadence_hooks_core::markers::scrub_digest;
use cadence_hooks_core::push::{PushUrlResolution, push_locations, resolve_push_url};
use cadence_hooks_core::shell::{
    GH_DEFAULT_HOST, GhRepoFlag, LocatedSegment, UNRESOLVABLE_DIR, command_segments, command_word,
    executable_tokens, forge_host, gh_repo_flags, gh_repo_value_parts, git_push_segments,
    origin_triple, resolve_cd_target, segment_work_dirs, skip_git_global_options,
};
use std::path::Path;

/// Most top-level segments read. Each push costs git spawns, and an everyday
/// command has a handful; a longer one reminds.
const MAX_SEGMENTS: usize = 32;

/// `gh pr|issue` verbs that write to a thread that already has a number.
const THREAD_VERBS: &[&str] = &["comment", "edit", "review", "reopen", "merge"];

/// git subcommands that leave the checked-out branch, its tracking and the
/// remotes alone, so what the hook resolves before the command runs still holds
/// when the later push runs. `merge` adds commits to the branch, as `commit`
/// does.
const SETTLED_GIT_SUBCOMMANDS: &[&str] = &[
    "add",
    "commit",
    "diff",
    "fetch",
    "log",
    "ls-remote",
    "merge",
    "merge-base",
    "push",
    "rev-list",
    "rev-parse",
    "show",
    "status",
];

/// Every destination `command` sends text to, as opaque keys, or `None` when
/// any part of it cannot be read exactly.
///
/// - A push, or a commit whose command text spells `push`, is keyed on the
///   repository its remote names.
/// - A `gh pr|issue` write to a thread named by URL, or by number with `-R`,
///   is keyed on that thread, on its arguments (title, subject, inline body),
///   and on the content of each body file, so any new text is a new key.
/// - A create (the thread has no number yet), a number with no `-R`, `gh api`,
///   a release, a gist, a wrapper (`ssh`, `bash -c`), a variable, and a body
///   from standard input or another command are all `None`.
pub(crate) fn destinations(command: &str, cwd: &str) -> Option<Vec<String>> {
    // A `GIT_DIR=`, `GH_REPO=` or `GH_HOST=` moves the destination from
    // outside the words read here.
    if command.contains("GIT_") || command.contains("GH_") || !heredocs_only_fill_text(command) {
        return None;
    }
    let segments = segment_work_dirs(command, cwd);
    if segments.len() > MAX_SEGMENTS {
        return None;
    }
    let commit_reminds = command.contains("push");
    let mut keys = Vec::new();
    let mut has_commit = false;
    let mut stray_push = false;
    for (at, LocatedSegment { raw, dir }) in segments.iter().enumerate() {
        let before = &segments[..at];
        match read_segment(raw, dir, before)? {
            Sends::Nothing => stray_push |= raw.contains("push"),
            Sends::Commit(_) if !commit_reminds => {}
            Sends::Commit(key) => {
                has_commit = true;
                keys.push(key?);
            }
            Sends::To(found) => keys.extend(found),
        }
    }
    // `git commit -m x && make push`: the reminder is for a push this reader
    // cannot place.
    if keys.is_empty() || (has_commit && stray_push) {
        return None;
    }
    keys.sort();
    keys.dedup();
    Some(keys)
}

/// What one top-level segment sends.
enum Sends {
    Nothing,
    /// A commit, with the repository it belongs to when that can be read. Only
    /// a command that spells `push` reminds for its commit, so the caller
    /// decides whether an unread one matters.
    Commit(Option<String>),
    To(Vec<String>),
}

/// Read one segment; `None` when it would remind and its destination is not
/// exact.
fn read_segment(raw: &str, dir: &str, before: &[LocatedSegment]) -> Option<Sends> {
    let text = raw.trim();
    let argv = executable_tokens(text);
    // The segment has to start with the program itself: a runner, a group, a
    // loop keyword or an assignment in front is not a plain shape.
    let program = ["git", "gh"]
        .into_iter()
        .find(|p| text.split_whitespace().next() == Some(*p));
    let subcommand = match program {
        Some("git") => skip_git_global_options(argv.get(1..)?)
            .first()
            .map(String::as_str),
        _ => None,
    };
    if !matches!(subcommand, Some("push" | "commit")) && !super::warn_overshare::reminds_alone(text)
    {
        return Some(Sends::Nothing);
    }
    if dir == UNRESOLVABLE_DIR || !substitutions_only_fill_text(text) {
        return None;
    }
    match (program, subcommand) {
        (Some("git"), Some("push")) => push_key(text, dir, before).map(|key| Sends::To(vec![key])),
        (Some("git"), Some("commit")) => Some(Sends::Commit(commit_key(&argv, dir, before))),
        (Some("gh"), _) => thread_keys(text, &argv, dir, before).map(Sends::To),
        _ => None,
    }
}

/// The repository a plain `git push` segment publishes to.
fn push_key(segment: &str, dir: &str, before: &[LocatedSegment]) -> Option<String> {
    let pushes = push_locations(segment, dir);
    let [push] = pushes.as_slice() else {
        return None;
    };
    let exact = git_push_segments(segment).len() == 1
        && !push.unresolved
        && !push.via_alias
        && !push.destination_unreadable
        && push.config_destinations.is_empty()
        && push.config_remotes.is_empty();
    if !exact || !before.iter().all(keeps_destination) {
        return None;
    }
    let remote = push.repository.as_deref();
    if remote.is_some_and(|r| r.contains(['$', '`', '*', '~'])) {
        return None;
    }
    if let Some(repo) = remote.and_then(origin_triple) {
        return Some(format!("repo:{repo}"));
    }
    match resolve_push_url(&push.work_dir, remote) {
        PushUrlResolution::Url(url) => repo_key(&url, &push.work_dir),
        PushUrlResolution::Failed | PushUrlResolution::TimedOut => None,
    }
}

/// The repository a plain `git commit` belongs to: where a bare push from it
/// would go, else the local repository when it has no remote.
fn commit_key(argv: &[String], dir: &str, before: &[LocatedSegment]) -> Option<String> {
    let mut work_dir = dir.to_string();
    let mut words = argv.get(1..)?.iter();
    loop {
        match words.next()?.as_str() {
            "commit" => break,
            "--no-pager" => {}
            "-C" => {
                let target = words.next()?;
                if target.contains(['$', '`', '*']) {
                    return None;
                }
                work_dir = resolve_cd_target(target, &work_dir);
            }
            _ => return None,
        }
    }
    if !before.iter().all(keeps_destination) {
        return None;
    }
    match resolve_push_url(&work_dir, None) {
        PushUrlResolution::Url(url) => repo_key(&url, &work_dir),
        PushUrlResolution::Failed => local_repo(&work_dir).map(|repo| format!("local:{repo}")),
        PushUrlResolution::TimedOut => None,
    }
}

/// The thread a `gh pr|issue <verb> <number or URL>` segment writes to, plus
/// a key for its arguments and one per body it posts.
///
/// The thread has to come right after the verb. No flag sits in front of it
/// there, so it cannot be some flag's value.
fn thread_keys(
    segment: &str,
    argv: &[String],
    dir: &str,
    before: &[LocatedSegment],
) -> Option<Vec<String>> {
    let [_, group, verb, selector, rest @ ..] = argv else {
        return None;
    };
    if !matches!(group.as_str(), "pr" | "issue") || !THREAD_VERBS.contains(&verb.as_str()) {
        return None;
    }
    // `gh issue edit 23 34` writes to both.
    if rest
        .first()
        .is_some_and(|word| word.starts_with(|c: char| c.is_ascii_digit() || c == '#'))
        || rest.iter().any(|word| word.starts_with("https://"))
    {
        return None;
    }
    let thread = match thread_url(selector) {
        Some(thread) => thread,
        None => {
            let number: u64 = selector.parse().ok()?;
            let repo = match gh_repo_flags(argv).resolve() {
                GhRepoFlag::Target(value) if !value.contains(['$', '`']) => {
                    let (host, slug) = gh_repo_value_parts(&value)?;
                    let host = forge_host(host.unwrap_or_else(|| GH_DEFAULT_HOST.to_string()));
                    format!("{host}/{slug}")
                }
                // With no `-R`, gh picks the base repository from `gh repo
                // set-default` or an upstream remote, which can change between
                // calls without the checkout changing (#1753). Not exact.
                _ => return None,
            };
            format!("{repo}#{number}")
        }
    };
    // A variable or backtick in the text means the same spelling can post new
    // text, so the spelling is no record of what was reminded about.
    if expands_text(segment) {
        return None;
    }
    // Every word after the thread, as gh receives it: a new title, subject,
    // inline body or any other changed argument is new content, however the
    // body reader would have parsed it (`gh pr merge -m --body x`).
    let args = scrub_digest(rest.join("\u{1f}").as_bytes());
    let mut keys = vec![format!("thread:{thread}"), format!("args:{thread}:{args}")];
    let bodies = extract_body_reads(segment, dir);
    // A body file the reader did not come back with (`gh pr merge -m -F b.md`,
    // where `-m` is a switch the reader took for a value) is content unseen.
    let names_body_file = argv.iter().any(|w| {
        w == "-F" || w == "--body-file" || w.starts_with("--body-file=") || w.starts_with("-F")
    });
    if names_body_file
        && !bodies
            .iter()
            .any(|b| matches!(b, BodyRead::Text(_, BodySource::File)))
    {
        return None;
    }
    for body in bodies {
        match body {
            BodyRead::Text(text, source) => {
                // The hook reads a body file before the command runs, so
                // nothing ahead of the post may be able to rewrite it.
                if source == BodySource::File && !before.iter().all(leaves_files_alone) {
                    return None;
                }
                let digest = scrub_digest(text.as_bytes());
                keys.push(format!("body:{thread}:{digest}"));
            }
            BodyRead::Stdin | BodyRead::Unread { .. } => return None,
        }
    }
    Some(keys)
}

/// `https://HOST/OWNER/REPO/pull|issues/N` as `host/owner/repo#N`. GitHub
/// numbers pull requests and issues from one sequence.
fn thread_url(word: &str) -> Option<String> {
    let parts: Vec<&str> = word.strip_prefix("https://")?.split('/').collect();
    let [host, owner, repo, "pull" | "issues", number] = parts.as_slice() else {
        return None;
    };
    let number: u64 = number.parse().ok()?;
    let (host, slug) = gh_repo_value_parts(&format!("{host}/{owner}/{repo}"))?;
    Some(format!("{}/{slug}#{number}", forge_host(host?)))
}

/// The key for a remote URL. One with no host and owner (a local path, which
/// may be relative) means something only inside the checkout that names it.
fn repo_key(url: &str, dir: &str) -> Option<String> {
    match origin_triple(url) {
        Some(repo) => Some(format!("repo:{repo}")),
        None => Some(format!("local:{}:{url}", local_repo(dir)?)),
    }
}

/// The repository `dir` is in, the same for every linked worktree of it.
fn local_repo(dir: &str) -> Option<String> {
    let state = GitState::resolve(Path::new(dir))?;
    Some(state.git_common_dir.to_string_lossy().into_owned())
}

/// Can nothing in this earlier segment change where a later push goes? Any git
/// command outside [`SETTLED_GIT_SUBCOMMANDS`] might (`checkout`, `remote`,
/// `config`), and so might `gh pr checkout`, `gh repo` and a command named by
/// a variable.
fn keeps_destination(segment: &LocatedSegment) -> bool {
    command_segments(&segment.raw).iter().all(|text| {
        let argv = executable_tokens(text);
        let Some(program) = argv.first() else {
            return true;
        };
        match command_word(program).as_ref() {
            "git" => skip_git_global_options(&argv[1..])
                .first()
                .is_some_and(|sub| SETTLED_GIT_SUBCOMMANDS.contains(&sub.as_str())),
            "gh" => !argv
                .iter()
                .any(|word| matches!(word.as_str(), "checkout" | "co" | "repo")),
            "eval" | "source" | "." => false,
            name => !name.contains(['$', '`']),
        }
    })
}

/// Can nothing in this earlier segment write a file? Only a `cd`, a settled git
/// command or a `gh` command, with no redirect. `git merge` keeps a push's
/// destination but rewrites the files in the checkout, so it is refused here.
fn leaves_files_alone(segment: &LocatedSegment) -> bool {
    let argv = executable_tokens(&segment.raw);
    let known = argv
        .first()
        .is_some_and(|program| matches!(program.as_str(), "cd" | "git" | "gh"));
    known
        && !segment.raw.contains(['>', '`', '|'])
        && keeps_destination(segment)
        && !command_segments(&segment.raw)
            .iter()
            .any(|text| merges(text))
}

/// Is this one command a `git merge`?
fn merges(text: &str) -> bool {
    let argv = executable_tokens(text);
    argv.split_first().is_some_and(|(program, rest)| {
        command_word(program).as_ref() == "git"
            && skip_git_global_options(rest)
                .first()
                .is_some_and(|sub| sub == "merge")
    })
}

/// Is every heredoc in the command the `"$(cat <<'EOF' …)"` that fills in a
/// message? Any other may feed a shell or write a file.
fn heredocs_only_fill_text(command: &str) -> bool {
    command
        .match_indices("<<")
        .all(|(at, _)| command[..at].trim_end().ends_with("$(cat"))
}

/// Could the shell put text into this segment that its spelling does not show:
/// a variable, a backtick, or a heredoc whose delimiter is not quoted? The body
/// of a quoted heredoc (`<<'EOF'`) is literal, so it is skipped, and so is the
/// `$(cat` that wraps it.
fn expands_text(segment: &str) -> bool {
    let mut outside = String::new();
    let mut rest = segment;
    while let Some(at) = rest.find("<<") {
        outside.push_str(&rest[..at]);
        let after = rest[at + 2..].trim_start_matches('-').trim_start();
        let quoted = after.starts_with(['\'', '"']);
        let delimiter: String = after
            .trim_start_matches(['\'', '"'])
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let Some(newline) = after.find('\n') else {
            return true;
        };
        if !quoted || delimiter.is_empty() {
            return true;
        }
        let body = &after[newline + 1..];
        let mut end = None;
        let mut offset = 0;
        for line in body.split_inclusive('\n') {
            offset += line.len();
            if line.trim() == delimiter {
                end = Some(offset);
                break;
            }
        }
        let Some(end) = end else {
            return true;
        };
        outside.push_str(&after[..newline]);
        rest = &body[end..];
    }
    outside.push_str(rest);
    outside.replace("$(cat", "").contains(['$', '`'])
}

/// Is every `$(…)` in the segment a heredoc message ([`heredocs_only_fill_text`])?
/// Text from any other command (`--body "$(cat b.md)"`) cannot be seen here.
fn substitutions_only_fill_text(segment: &str) -> bool {
    segment.match_indices("$(").all(|(at, _)| {
        segment[at + 2..]
            .strip_prefix("cat")
            .is_some_and(|rest| rest.trim_start().starts_with("<<"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::git_fixtures::{git_in, init_repo};

    /// A repository whose `origin` is `github.com/own/<name>`.
    fn repo(name: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        init_repo(dir.path());
        let url = format!("https://github.com/own/{name}.git");
        git_in(dir.path(), &["remote", "add", "origin", &url]);
        dir
    }

    fn keys(command: &str, dir: &tempfile::TempDir) -> Option<Vec<String>> {
        destinations(command, dir.path().to_str().unwrap())
    }

    #[test]
    fn a_push_is_keyed_on_the_repository_it_reaches() {
        let a = repo("a");
        let b = repo("b");
        let expected = Some(vec!["repo:github.com/own/a".to_string()]);
        let into_b = format!("git -C {} push", b.path().display());
        let cd_b = format!("cd {} && git push", b.path().display());
        for command in [
            "git push",
            "git push origin main",
            "git push -u origin HEAD 2>&1 | tail -3",
            "git add -A && git commit -m x && git push",
            "git commit -m 'fix: push hangs'",
            "git commit -m \"$(cat <<'EOF'\nfix: git push hangs\n\nbody\nEOF\n)\"",
            "npm test && git push",
            "git push https://github.com/own/a.git main",
        ] {
            assert_eq!(keys(command, &a), expected, "{command}");
        }
        for command in [into_b.as_str(), cd_b.as_str()] {
            assert_eq!(
                keys(command, &a),
                Some(vec!["repo:github.com/own/b".to_string()]),
                "{command}"
            );
        }
        // Two repositories in one command are two destinations.
        assert_eq!(
            keys(&format!("git push && {into_b}"), &a).map(|k| k.len()),
            Some(2)
        );
    }

    #[test]
    fn a_second_remote_is_another_destination() {
        let a = repo("a");
        git_in(
            a.path(),
            &["remote", "add", "fork", "git@github.com:other/a.git"],
        );
        assert_eq!(
            keys("git push fork main", &a),
            Some(vec!["repo:github.com/other/a".to_string()])
        );
    }

    #[test]
    fn a_relative_remote_is_told_apart_by_its_checkout() {
        let (a, b) = (repo("a"), repo("b"));
        for dir in [&a, &b] {
            git_in(dir.path(), &["remote", "set-url", "origin", "../r.git"]);
        }
        assert!(keys("git push", &a).is_some());
        assert_ne!(keys("git push", &a), keys("git push", &b));
    }

    #[test]
    fn a_thread_is_keyed_on_its_repository_and_number() {
        let a = repo("a");
        let thread = "thread:github.com/own/a#12".to_string();
        for command in [
            "gh pr edit 12 -R own/a --title t",
            "gh pr comment 12 --body hi --repo Own/A",
            "gh issue comment https://github.com/own/a/issues/12 --body hi",
            "gh pr comment https://github.com/own/a/pull/12 --body hi",
        ] {
            assert!(
                keys(command, &a).is_some_and(|k| k.contains(&thread)),
                "{command}"
            );
        }
        // The same text to the same thread is the same set of keys.
        assert_eq!(
            keys(
                "gh issue comment https://github.com/own/a/issues/12 --body hi",
                &a
            ),
            keys(
                "gh pr comment https://github.com/own/a/pull/12 --body hi",
                &a
            )
        );
        for other in [
            "gh pr edit 13 -R own/a --title t",
            "gh pr edit 12 -R own/b --title t",
        ] {
            assert!(
                keys(other, &a).is_some_and(|k| !k.contains(&thread)),
                "{other}"
            );
        }
    }

    #[test]
    fn a_quoted_heredoc_is_literal() {
        let a = repo("a");
        let post =
            "gh pr comment 12 -R own/a --body \"$(cat <<'EOF'\nuse `make ci`, costs $5\nEOF\n)\"";
        assert!(keys(post, &a).is_some());
    }

    #[test]
    fn an_inline_body_is_keyed_on_its_text() {
        let a = repo("a");
        let one = keys("gh pr comment 12 -R own/a --body one", &a).unwrap();
        let two = keys("gh pr comment 12 -R own/a --body two", &a).unwrap();
        assert!(one.contains(&"thread:github.com/own/a#12".to_string()));
        assert_ne!(one, two);
        let heredoc = "gh pr comment 12 -R own/a --body \"$(cat <<'EOF'\nnew prose\nEOF\n)\"";
        assert!(keys(heredoc, &a).is_some_and(|k| k != one));
    }

    #[test]
    fn a_destination_it_cannot_read_is_none() {
        let a = repo("a");
        std::fs::write(a.path().join("b.md"), "text").unwrap();
        for command in [
            // No thread number yet, or one it cannot see.
            "gh pr create --title t --body b",
            "gh issue create --title t",
            "gh pr edit --body-file b.md",
            // gh picks the repository from `gh repo set-default` or an
            // upstream remote, which can change between calls (#1753).
            "gh pr edit 12 --title t",
            "gh pr comment 12 --body hi",
            "gh pr comment $PR --body hi",
            "gh pr comment 5 -R $REPO --body hi",
            "gh issue edit 23 34 --body hi",
            "for n in 1 2; do gh pr comment $n --body hi; done",
            // Other posts.
            "gh api repos/own/a/issues -f body=x",
            "gh release create v1 --notes n",
            "gh repo edit own/x --description d",
            // The destination comes from somewhere else.
            "export GH_REPO=own/b && gh pr comment 5 --body hi",
            "GIT_DIR=/x/.git git push",
            "git push \"$REMOTE\" main",
            "git -C \"$D\" push",
            "cd \"$D\" && git push",
            "git -c remote.origin.url=https://github.com/o/z push origin main",
            "git checkout other && git push",
            "git remote set-url origin https://github.com/o/z && git push origin main",
            // Wrappers.
            "ssh host git push",
            "bash -c 'git push'",
            "(git push)",
            "bash <<'EOF'\ngit push\nEOF",
            "git push && ssh host 'cd r && git push'; ssh host git push",
            "git commit -m x && make push",
            "git commit -m x && ssh host 'git push'",
            // A body it cannot see, or that the command writes first.
            "gh pr edit 12 -R own/a --body-file -",
            "gh pr merge 12 -R own/a -m -F b.md",
            // Text the spelling does not show.
            "gh pr comment 12 -R own/a --body \"$MSG\"",
            "gh pr comment 12 -R own/a --body \"see `date`\"",
            "gh pr comment 12 -R own/a --body \"$(cat <<EOF\nhi $USER\nEOF\n)\"",
            "gh pr comment 12 -R own/a --body-file - <<<\"$MSG\"",
            "gh pr edit 12 -R own/a --body-file missing.md",
            "gh pr edit 12 -R own/a --body \"$(cat b.md)\"",
            "sed -i s/a/b/ b.md && gh pr edit 12 -R own/a --body-file b.md",
            "gh pr view 1 > b.md && gh pr edit 12 -R own/a --body-file b.md",
            "git checkout x -- b.md && gh pr edit 12 -R own/a --body-file b.md",
        ] {
            assert_eq!(keys(command, &a), None, "{command}");
        }
        // The control: the last shape is readable without the write in front.
        assert!(keys("cd . && gh pr edit 12 -R own/a --body-file b.md", &a).is_some());
    }
}
