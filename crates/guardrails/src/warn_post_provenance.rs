//! Nudge when a PR or issue body carries its provenance block in the wrong
//! format (cameronsjo/cadence-hooks#1966).
//!
//! A GitHub body hides the block in a `<!-- provenance … -->` comment. Two
//! mistakes put it on the page instead: the commit-trailer form (bare
//! `Session-Id:` lines) and the Linear form (`>>> Provenance`). When a body has
//! one of them, this check prints the right block, already filled in.
//!
//! Reads `gh pr create`, `gh issue create`, `gh pr edit`, `gh issue edit` and
//! the matching `gh api` POST and PATCH calls. It says nothing about a body
//! with no provenance at all, about a repo that is not in
//! `CADENCE_ALLOWED_OWNERS` or `CADENCE_ALLOWED_REPOS`, or about a body it
//! cannot read.
//!
//! A PR in a repo whose squash commits take the PR body (`PR_BODY`) is the
//! exception: there bare lines are right, because they become the commit's
//! trailers. That setting is asked from GitHub, once, only after a PR body
//! already looks wrong. When GitHub does not answer, bare lines draw no nudge.
//!
//! Advisory only, and fails open on every error (ADR-0001).

use cadence_hooks_core::config::{
    default_host, env_allow_entries, env_extra_hosts, is_allowed_with_extra_hosts,
};
use cadence_hooks_core::gh_bodies::{ApiField, parse_gh_api, read_body_file};
use cadence_hooks_core::shell::{
    GhRepoFlag, command_segments, command_segments_with_dirs, gh_command_path, gh_repo_flags,
    gh_selector_url_targets, git_command, host_and_repo_from_url, parse_gh_repo_value,
    strip_group_wrappers,
};
use cadence_hooks_core::{Check, CheckResult, HookInput};
use std::path::PathBuf;

use crate::body_args::{BodyArg, body_written_earlier, last_body_flag, same_command_heredoc_body};
use crate::bounded_tool::BoundedGhRunner;
use crate::guard_gh_write::gh_argv;
use crate::warn_unreviewed_ready_flip::GhRunner;

/// A repository a post goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Repo {
    host: String,
    owner: String,
    name: String,
}

/// One body about to be posted.
#[derive(Debug, PartialEq, Eq)]
struct Post {
    /// The body belongs to a PR, or may: the REST issues endpoint also edits
    /// PRs, so a numbered `issues/N` counts.
    maybe_pr: bool,
    body: BodyArg,
    /// The repository the command itself names, if it names one.
    named: Option<Repo>,
}

/// What is wrong with a body's provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// `Session-Id:` lines a reader sees.
    BareLines,
    /// Linear's `>>> Provenance` section.
    LinearForm,
}

/// The provenance mistake in `body`, or `None`. Text in an HTML comment or a
/// code block is skipped: a comment is where the block belongs, and a code
/// block quotes it.
fn provenance_fault(body: &str) -> Option<Fault> {
    let mut fence: Option<(char, usize)> = None;
    let mut in_comment = false;
    for raw in body.lines() {
        // A double-quoted `--body` escapes its backticks.
        let line = raw.replace("\\`", "`");
        if !in_comment {
            let trimmed = line.trim_start();
            let mark = trimmed.chars().next().filter(|c| matches!(c, '`' | '~'));
            let run = mark.map_or(0, |m| trimmed.chars().take_while(|c| *c == m).count());
            match fence {
                Some((open, len)) => {
                    let closes = mark == Some(open)
                        && run >= len
                        && trimmed.trim_end().chars().all(|c| c == open);
                    if closes {
                        fence = None;
                    }
                    continue;
                }
                None if run >= 3 => {
                    fence = mark.map(|m| (m, run));
                    continue;
                }
                None => {}
            }
        }
        let visible = outside_comments(&line, &mut in_comment);
        // Four spaces or a tab make a code block.
        if visible.starts_with("    ") || visible.starts_with('\t') {
            continue;
        }
        let text = visible.trim();
        if let Some(rest) = text.strip_prefix(">>>")
            && rest.trim_start().starts_with("Provenance")
        {
            return Some(Fault::LinearForm);
        }
        if let Some(id) = text.strip_prefix("Session-Id:") {
            // One word after it is an id; more is prose about the field.
            if id.split_whitespace().count() == 1 {
                return Some(Fault::BareLines);
            }
        }
    }
    None
}

/// `line` without its HTML-comment parts. `in_comment` carries an open comment
/// from one line to the next.
fn outside_comments(line: &str, in_comment: &mut bool) -> String {
    let mut out = String::new();
    let mut rest = line;
    loop {
        let (end, len) = if *in_comment { ("-->", 3) } else { ("<!--", 4) };
        let Some(at) = rest.find(end) else {
            if !*in_comment {
                out.push_str(rest);
            }
            return out;
        };
        if !*in_comment {
            out.push_str(&rest[..at]);
        }
        rest = &rest[at + len..];
        *in_comment = !*in_comment;
    }
}

/// Read `argv` (`gh` at index 0) as a post of a PR or issue body.
fn read_post(segment: &str, argv: &[String]) -> Option<Post> {
    let maybe_pr = match gh_command_path(argv, 2).as_slice() {
        ["pr", "create" | "new" | "edit"] => true,
        ["issue", "create" | "new" | "edit"] => false,
        ["api", ..] => return read_api_post(argv),
        _ => return None,
    };
    let body = last_body_flag(segment)?;
    let named = match gh_repo_flags(argv).resolve() {
        // Readings that disagree name no one repo, so say nothing.
        GhRepoFlag::Ambiguous => return None,
        GhRepoFlag::Target(value) | GhRepoFlag::TargetOrAbsent(value) => Some(repo_value(&value)?),
        GhRepoFlag::Absent => None,
    };
    // gh reads a URL argument before `-R`.
    let named = match gh_selector_url_targets(argv).into_iter().next() {
        Some((host, slug)) => Some(repo_from_slug(host, &slug)?),
        None => named,
    };
    Some(Post {
        maybe_pr,
        body,
        named,
    })
}

/// A `gh api` call that creates or edits a PR or issue with a `body` field.
fn read_api_post(argv: &[String]) -> Option<Post> {
    let request = parse_gh_api(argv)?;
    let path: Vec<&str> = request.endpoint_path().split('/').collect();
    let (owner, name, kind, number) = match path.as_slice() {
        ["repos", owner, name, kind] => (*owner, *name, *kind, None),
        ["repos", owner, name, kind, number] => (*owner, *name, *kind, Some(*number)),
        _ => return None,
    };
    let maybe_pr = match (kind, number.is_some(), request.effective_method().as_str()) {
        ("pulls", false, "POST") | ("pulls" | "issues", true, "PATCH") => true,
        ("issues", false, "POST") => false,
        _ => return None,
    };
    let body = match request.body.clone()? {
        ApiField::Literal(text) => BodyArg::Inline(text),
        ApiField::File(path) => BodyArg::File(path),
        ApiField::Stdin => return None,
    };
    // gh fills `{owner}/{repo}` from the checkout.
    let placeholder = owner.starts_with(['{', ':']) || name.starts_with(['{', ':']);
    let named = (!placeholder).then(|| Repo {
        host: default_host(),
        owner: owner.to_string(),
        name: name.to_string(),
    });
    Some(Post {
        maybe_pr,
        body,
        named,
    })
}

fn repo_value(value: &str) -> Option<Repo> {
    let spec = parse_gh_repo_value(value)?;
    Some(Repo {
        host: spec.host.unwrap_or_else(default_host),
        owner: spec.owner,
        name: spec.name,
    })
}

fn repo_from_slug(host: String, slug: &str) -> Option<Repo> {
    let (owner, name) = slug.split_once('/')?;
    Some(Repo {
        host,
        owner: owner.to_string(),
        name: name.to_string(),
    })
}

/// The repo gh would use when the command names none: `GH_REPO`, else the
/// checkout's `origin`.
fn default_repo(dir: &str) -> Option<Repo> {
    if let Ok(value) = std::env::var("GH_REPO")
        && !value.is_empty()
    {
        return repo_value(&value);
    }
    let url = git_command(dir, &["remote", "get-url", "origin"])?;
    let (host, slug) = host_and_repo_from_url(&url)?;
    repo_from_slug(host, &slug)
}

/// Whether this machine counts `repo` as owned, by the lists `guard-gh-write`
/// reads.
fn is_owned(repo: &Repo) -> bool {
    is_allowed_with_extra_hosts(
        &repo.host,
        &repo.owner,
        &repo.name,
        &env_allow_entries("CADENCE_ALLOWED_OWNERS"),
        &env_allow_entries("CADENCE_ALLOWED_REPOS"),
        &env_extra_hosts(),
    )
}

/// The text `post` sends, or `None` when it cannot be read exactly. A body file
/// the same command writes is stale on disk, so only a plain heredoc is read.
fn body_text(post: &Post, command: &str, segment: &str, dir: &str) -> Option<String> {
    let path = match &post.body {
        BodyArg::Inline(text) => return Some(text.clone()),
        BodyArg::File(path) if path == "-" => return None,
        BodyArg::File(path) => path,
    };
    let segments = command_segments(command);
    if body_written_earlier(&segments, segment, path) {
        same_command_heredoc_body(&segments, segment, path, command)
    } else {
        read_body_file(path, dir).ok()
    }
}

/// `squash_merge_commit_message` of `repo`: `PR_BODY`, `COMMIT_MESSAGES` or
/// `BLANK`. `None` when GitHub does not say, which includes an account that
/// may not see the setting.
fn squash_message(repo: &Repo, gh: &dyn GhRunner) -> Option<String> {
    let plain = |part: &str| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    if !plain(&repo.owner) || !plain(&repo.name) {
        return None;
    }
    let endpoint = format!("repos/{}/{}", repo.owner, repo.name);
    let answer = gh.run(&["api", &endpoint, "--jq", ".squash_merge_commit_message"])?;
    matches!(answer.as_str(), "PR_BODY" | "COMMIT_MESSAGES" | "BLANK").then_some(answer)
}

/// The nudge for `fault`, or `None` when the body is right for this repo.
/// `squash` is asked only for a PR.
fn judge(
    fault: Fault,
    maybe_pr: bool,
    squash: impl FnOnce() -> Option<String>,
    lines: impl FnOnce() -> Vec<String>,
) -> Option<String> {
    let squash = if maybe_pr { squash() } else { None };
    let trailers = squash.as_deref() == Some("PR_BODY");
    let problem = match fault {
        Fault::BareLines if maybe_pr && (trailers || squash.is_none()) => return None,
        Fault::BareLines => {
            "this body shows its provenance lines (`Session-Id:` and the rest) on the page"
        }
        Fault::LinearForm => {
            "this body uses `>>> Provenance`, which is Linear's format; GitHub shows it as a quote"
        }
    };
    let lines = lines().join("\n");
    let (place, block) = if trailers {
        (
            "This repo's squash commits take the PR body, so end the body with bare lines",
            lines,
        )
    } else {
        (
            "On GitHub the block goes in a hidden comment at the end of the body",
            format!("<!-- provenance\n{lines}\n-->"),
        )
    };
    Some(format!(
        "warn-post-provenance: {problem}. {place}:\n\n{block}\n\n\
         The post is not blocked. If it went through, edit the body to replace the old block."
    ))
}

/// Nudges when a PR or issue body carries its provenance in the wrong format.
pub struct WarnPostProvenance;

impl Check for WarnPostProvenance {
    fn name(&self) -> &str {
        "warn-post-provenance"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        let Some(command) = input.command() else {
            return CheckResult::allow();
        };
        if !command.contains("gh") {
            return CheckResult::allow();
        }
        let cwd = input.cwd.as_deref().unwrap_or(".");
        for (segment, dir) in command_segments_with_dirs(command, cwd) {
            let segment = strip_group_wrappers(&segment);
            let Some(post) = gh_argv(segment).and_then(|argv| read_post(segment, &argv)) else {
                continue;
            };
            let Some(fault) =
                body_text(&post, command, segment, &dir).and_then(|text| provenance_fault(&text))
            else {
                continue;
            };
            let Some(repo) = post.named.clone().or_else(|| default_repo(&dir)) else {
                continue;
            };
            if !is_owned(&repo) {
                continue;
            }
            let gh = BoundedGhRunner {
                cwd: PathBuf::from(&*dir),
                env: vec![("GH_HOST".to_string(), repo.host.clone())],
            };
            if let Some(message) = judge(
                fault,
                post.maybe_pr,
                || squash_message(&repo, &gh),
                || cadence_hooks_session::warn_commit_provenance::provenance_lines(input),
            ) {
                return CheckResult::nudge(message);
            }
        }
        CheckResult::allow()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINES: &str = "Session-Id: 8af8d1e7-b3c0\nModel: m\nHarness: h\nMachine: 0123456789ab";

    fn fault(body: &str) -> Option<Fault> {
        provenance_fault(body)
    }

    #[test]
    fn the_hidden_block_and_plain_bodies_are_clean() {
        for body in [
            "Goal\n\nText.",
            &format!("Goal\n\n<!-- provenance\n{LINES}\n-->"),
            &format!("Goal\n<!-- provenance {LINES} -->\ntail"),
            &format!("Goal\n\n```\n{LINES}\n```\n"),
            &format!("Goal\n\n\\`\\`\\`text\n{LINES}\n\\`\\`\\`\n"),
            &format!("~~~~\n```\n{LINES}\n~~~\n~~~~"),
            "    Session-Id: abc",
            "The `Session-Id:` line is missing.",
            "Session-Id: the header we add to commits",
            "Session-Id:",
            ">>> Something else",
            "",
        ] {
            assert_eq!(fault(body), None, "{body}");
        }
    }

    #[test]
    fn visible_blocks_are_faults() {
        assert_eq!(fault(&format!("Goal\n\n{LINES}\n")), Some(Fault::BareLines));
        assert_eq!(
            fault(&format!("Goal\r\n\r\n{}", LINES.replace('\n', "\r\n"))),
            Some(Fault::BareLines)
        );
        assert_eq!(
            fault(&format!("Goal\n\n>>> Provenance\n\n{LINES}")),
            Some(Fault::LinearForm)
        );
        // A closed comment or code block does not hide what follows it.
        assert_eq!(
            fault(&format!("<!-- note -->\n```\nx\n```\n{LINES}")),
            Some(Fault::BareLines)
        );
        assert_eq!(
            fault(&format!("```\n<!--\n```\n{LINES}")),
            Some(Fault::BareLines)
        );
    }

    fn post(command: &str) -> Option<Post> {
        read_post(command, &gh_argv(command)?)
    }

    fn slug(post: &Post) -> Option<String> {
        post.named
            .as_ref()
            .map(|r| format!("{}/{}/{}", r.host, r.owner, r.name))
    }

    #[test]
    fn posting_commands_are_read() {
        for (command, maybe_pr, named) in [
            ("gh pr create -t t -b x", true, None),
            ("gh pr edit 5 --body x", true, None),
            ("gh issue create -t t --body=x", false, None),
            ("gh issue edit 5 -R o/r -b x", false, Some("github.com/o/r")),
            (
                "gh pr edit https://github.com/o/r/pull/5 -b x",
                true,
                Some("github.com/o/r"),
            ),
            (
                "gh api repos/o/r/issues -f title=t -f body=x",
                false,
                Some("github.com/o/r"),
            ),
            (
                "gh api -X PATCH repos/o/r/pulls/5 -f body=x",
                true,
                Some("github.com/o/r"),
            ),
            (
                "gh api -X PATCH repos/o/r/issues/5 -f body=x",
                true,
                Some("github.com/o/r"),
            ),
            (
                "gh api 'repos/{owner}/{repo}/pulls' -f body=x -f head=h",
                true,
                None,
            ),
        ] {
            let post = post(command).unwrap_or_else(|| panic!("not read: {command}"));
            assert_eq!(post.maybe_pr, maybe_pr, "{command}");
            assert_eq!(slug(&post).as_deref(), named, "{command}");
            assert_eq!(post.body, BodyArg::Inline("x".into()), "{command}");
        }
        for command in [
            "gh pr view 5",
            "gh pr create --fill",
            "gh pr comment 5 -b x",
            "gh issue close 5",
            "gh pr merge 5 --body x",
            "gh api repos/o/r/issues/5/comments -f body=x",
            "gh api repos/o/r/issues",
            "gh api -X PATCH repos/o/r/issues/5 -F body=@-",
            "gh api graphql -f query=x",
            "git commit -m x",
        ] {
            assert_eq!(post(command), None, "{command}");
        }
    }

    fn message(fault: Fault, maybe_pr: bool, squash: Option<&str>) -> Option<String> {
        judge(
            fault,
            maybe_pr,
            || {
                assert!(maybe_pr, "an issue never asks GitHub");
                squash.map(String::from)
            },
            || LINES.lines().map(String::from).collect(),
        )
    }

    #[test]
    fn the_right_block_follows_the_repo_setting() {
        let hidden = format!("<!-- provenance\n{LINES}\n-->");
        for fault in [Fault::BareLines, Fault::LinearForm] {
            for squash in ["COMMIT_MESSAGES", "BLANK"] {
                let got = message(fault, true, Some(squash)).expect("nudges");
                assert!(got.contains(&hidden), "{got}");
            }
            assert!(message(fault, false, None).unwrap().contains(&hidden));
        }
        // Bare lines are right in a PR_BODY repo, and unknown stays quiet.
        assert_eq!(message(Fault::BareLines, true, Some("PR_BODY")), None);
        assert_eq!(message(Fault::BareLines, true, None), None);
        // The Linear form is wrong everywhere; only the fix differs.
        let got = message(Fault::LinearForm, true, Some("PR_BODY")).expect("nudges");
        assert!(got.contains(LINES) && !got.contains("<!--"), "{got}");
        assert!(
            message(Fault::LinearForm, true, None)
                .unwrap()
                .contains(&hidden)
        );
    }

    struct FakeGh(Option<&'static str>);
    impl GhRunner for FakeGh {
        fn run(&self, args: &[&str]) -> Option<String> {
            assert_eq!(args[..2], ["api", "repos/o/r"]);
            self.0.map(String::from)
        }
    }

    #[test]
    fn the_setting_is_read_only_from_a_known_answer() {
        let repo = |owner: &str, name: &str| Repo {
            host: "github.com".into(),
            owner: owner.into(),
            name: name.into(),
        };
        let ask = |answer| squash_message(&repo("o", "r"), &FakeGh(answer));
        assert_eq!(ask(Some("PR_BODY")).as_deref(), Some("PR_BODY"));
        assert_eq!(ask(Some("null")), None);
        assert_eq!(ask(Some("")), None);
        assert_eq!(ask(None), None);
        // A name that would change the endpoint is never sent.
        assert_eq!(squash_message(&repo("o", ".."), &FakeGh(None)), None);
        assert_eq!(squash_message(&repo("o", "r?x"), &FakeGh(None)), None);
    }
}
