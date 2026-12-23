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
//! trailers. That setting is asked from GitHub only after a PR body already
//! looks wrong. When GitHub does not answer, bare lines draw no nudge. A REST
//! edit of `issues/N` may be either kind, so GitHub is asked which it is first.
//!
//! It also stays silent when the command picks its own host or repo by
//! `GH_HOST=`, `GH_REPO=` or `--hostname`, and in a fork checkout, where gh may
//! post to the parent. A body on standard input is read only from a literal
//! heredoc on the `gh pr` or `gh issue` command itself, not from a pipe or a
//! `gh api` field. A `gh api --input` file is not read.
//!
//! Advisory only, and fails open on every error (ADR-0001).

use cadence_hooks_core::config::{
    default_host, env_allow_entries, env_extra_hosts, is_allowed_with_extra_hosts,
};
use cadence_hooks_core::gh_bodies::{ApiField, parse_gh_api, read_body_file};
use cadence_hooks_core::shell::{
    GhRepoFlag, command_segments, command_segments_with_dirs, gh_command_path, gh_repo_flags,
    gh_selector_url_targets, git_command, host_and_repo_from_url, parse_gh_repo_value,
    strip_group_wrappers, tokenize,
};
use cadence_hooks_core::{Check, CheckResult, HookInput};
use regex::Regex;
use std::path::PathBuf;
use std::sync::LazyLock;

use crate::body_args::{
    BodyArg, body_written_earlier, last_body_flag, same_command_heredoc_body, stdin_heredoc_body,
};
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

/// What a body belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Pr,
    Issue,
    /// A REST edit of `issues/N`, which reaches PR N too.
    Numbered(String),
}

/// One body about to be posted.
#[derive(Debug, PartialEq, Eq)]
struct Post {
    kind: Kind,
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
                // A backtick fence's info string holds no backtick, so
                // "```x``` is it" is text, not a fence.
                None if run >= 3 && !(mark == Some('`') && trimmed[run..].contains('`')) => {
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
    let kind = match gh_command_path(argv, 2).as_slice() {
        ["pr", "create" | "new" | "edit"] => Kind::Pr,
        ["issue", "create" | "new" | "edit"] => Kind::Issue,
        ["api", ..] => return read_api_post(argv),
        _ => return None,
    };
    let body = body_source(last_body_flag(segment)?);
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
    Some(Post { kind, body, named })
}

/// A `gh api` call that creates or edits a PR or issue with a `body` field.
fn read_api_post(argv: &[String]) -> Option<Post> {
    let request = parse_gh_api(argv)?;
    // A full URL names its own host.
    if request.endpoint.contains("://") {
        return None;
    }
    let path: Vec<&str> = request.endpoint_path().split('/').collect();
    let (owner, name, kind, number) = match path.as_slice() {
        ["repos", owner, name, kind] => (*owner, *name, *kind, None),
        ["repos", owner, name, kind, number] => (*owner, *name, *kind, Some(*number)),
        _ => return None,
    };
    let kind = match (kind, number, request.effective_method().as_str()) {
        ("pulls", None, "POST") | ("pulls", Some(_), "PATCH") => Kind::Pr,
        ("issues", None, "POST") => Kind::Issue,
        ("issues", Some(number), "PATCH") => Kind::Numbered(number.to_string()),
        _ => return None,
    };
    let body = match request.body.clone()? {
        ApiField::Literal(text) => body_source(BodyArg::Inline(text)),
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
    Some(Post { kind, body, named })
}

/// `$(cat FILE)` or `$(<FILE)` as a whole body, with a literal path.
static CAT_BODY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^\$\(\s*(?:cat\s+|<\s*)["']?([^\s"'$`|;&<>()\\*?-][^\s"'$`|;&<>()\\*?]*)["']?\s*\)$"#,
    )
    .expect("cat body pattern compiles")
});

/// `body`, read as its file when it is only a `$(cat FILE)`.
fn body_source(body: BodyArg) -> BodyArg {
    if let BodyArg::Inline(text) = &body
        && let Some(found) = CAT_BODY.captures(text.trim())
    {
        return BodyArg::File(found[1].to_string());
    }
    body
}

/// Whether `command` sets the host or repo gh uses, by `GH_HOST=`, `GH_REPO=`
/// or `--hostname`. A quoted body is one word, so it does not count. A heredoc
/// line that starts a word with one does, which only costs a nudge.
fn picks_its_own_target(command: &str) -> bool {
    tokenize(command).iter().any(|word| {
        word == "--hostname"
            || ["--hostname=", "GH_HOST=", "GH_REPO="]
                .iter()
                .any(|p| word.starts_with(p))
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
/// checkout's `origin`. `None` in a checkout where gh may pick another remote:
/// it prefers `upstream` and `github` to `origin`, unless `gh repo set-default`
/// marked one.
fn default_repo(dir: &str) -> Option<Repo> {
    if let Ok(value) = std::env::var("GH_REPO")
        && !value.is_empty()
    {
        return repo_value(&value);
    }
    let remotes = git_command(
        dir,
        &["config", "--get-regexp", r"^remote\..*\.(url|gh-resolved)$"],
    )?;
    if !gh_uses_origin(&remotes) {
        return None;
    }
    let url = git_command(dir, &["remote", "get-url", "origin"])?;
    let (host, slug) = host_and_repo_from_url(&url)?;
    repo_from_slug(host, &slug)
}

/// Whether gh resolves to `origin`, from `git config --get-regexp` lines
/// (`remote.<name>.<key> <value>`). Pure.
fn gh_uses_origin(remotes: &str) -> bool {
    let mut preferred = false;
    let mut resolved = Vec::new();
    for line in remotes.lines() {
        let (key, value) = line.split_once(' ').unwrap_or((line, ""));
        // Remote names keep their case in git config; gh ranks them without it.
        let key = key.to_ascii_lowercase();
        preferred |= key == "remote.upstream.url" || key == "remote.github.url";
        if key.ends_with(".gh-resolved") {
            resolved.push((key, value));
        }
    }
    match resolved.as_slice() {
        [] => !preferred,
        [(key, value)] => key == "remote.origin.gh-resolved" && *value == "base",
        _ => false,
    }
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
        BodyArg::File(path) if path == "-" => return stdin_heredoc_body(segment, command),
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
    let endpoint = repo_endpoint(repo)?;
    let answer = gh.run(&["api", &endpoint, "--jq", ".squash_merge_commit_message"])?;
    matches!(answer.as_str(), "PR_BODY" | "COMMIT_MESSAGES" | "BLANK").then_some(answer)
}

/// Whether `number` is a PR in `repo`. `None` when GitHub does not say.
fn is_pr(repo: &Repo, number: &str, gh: &dyn GhRunner) -> Option<bool> {
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let endpoint = format!("{}/issues/{number}", repo_endpoint(repo)?);
    gh.run(&["api", &endpoint, "--jq", r#"has("pull_request")"#])?
        .parse()
        .ok()
}

/// `repos/OWNER/NAME`, or `None` for a name that would change the endpoint.
fn repo_endpoint(repo: &Repo) -> Option<String> {
    let plain = |part: &str| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    if !plain(&repo.owner) || !plain(&repo.name) {
        return None;
    }
    Some(format!("repos/{}/{}", repo.owner, repo.name))
}

/// The nudge for `fault`, or `None` when the body is right for this repo.
/// `is_pr` is `None` when it could not be told; `squash` is asked only for a PR.
fn judge(
    fault: Fault,
    is_pr: Option<bool>,
    squash: impl FnOnce() -> Option<String>,
    lines: impl FnOnce() -> Vec<String>,
) -> Option<String> {
    let squash = if is_pr == Some(true) { squash() } else { None };
    let trailers = squash.as_deref() == Some("PR_BODY");
    let problem = match fault {
        Fault::BareLines if is_pr != Some(false) && (trailers || squash.is_none()) => {
            return None;
        }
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
        let mut own_target = None;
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
            if *own_target.get_or_insert_with(|| picks_its_own_target(command)) {
                return CheckResult::allow();
            }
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
            let is_pr = match &post.kind {
                Kind::Pr => Some(true),
                Kind::Issue => Some(false),
                Kind::Numbered(number) => is_pr(&repo, number, &gh),
            };
            if let Some(message) = judge(
                fault,
                is_pr,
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
            &format!("```x``` is it\n\n```\n{LINES}\n```"),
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
        // `default_host` reads GH_HOST, which other tests set.
        crate::with_env(&[("GH_HOST", None)], || {
            read_post(command, &gh_argv(command)?)
        })
    }

    fn slug(post: &Post) -> Option<String> {
        post.named
            .as_ref()
            .map(|r| format!("{}/{}/{}", r.host, r.owner, r.name))
    }

    #[test]
    fn posting_commands_are_read() {
        for (command, kind, named) in [
            ("gh pr create -t t -b x", Kind::Pr, None),
            ("gh pr edit 5 --body x", Kind::Pr, None),
            ("gh issue create -t t --body=x", Kind::Issue, None),
            (
                "gh issue edit 5 -R o/r -b x",
                Kind::Issue,
                Some("github.com/o/r"),
            ),
            (
                "gh pr edit https://github.com/o/r/pull/5 -b x",
                Kind::Pr,
                Some("github.com/o/r"),
            ),
            (
                "gh api repos/o/r/issues -f title=t -f body=x",
                Kind::Issue,
                Some("github.com/o/r"),
            ),
            (
                "gh api -X PATCH repos/o/r/pulls/5 -f body=x",
                Kind::Pr,
                Some("github.com/o/r"),
            ),
            (
                "gh api -X PATCH repos/o/r/issues/5 -f body=x",
                Kind::Numbered("5".into()),
                Some("github.com/o/r"),
            ),
            (
                "gh api 'repos/{owner}/{repo}/pulls' -f body=x -f head=h",
                Kind::Pr,
                None,
            ),
        ] {
            let post = post(command).unwrap_or_else(|| panic!("not read: {command}"));
            assert_eq!(post.kind, kind, "{command}");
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
            "gh api https://ghe.corp/api/v3/repos/o/r/issues -f body=x",
            "git commit -m x",
        ] {
            assert_eq!(post(command), None, "{command}");
        }
    }

    #[test]
    fn a_cat_substitution_is_read_as_its_file() {
        for text in ["$(cat b.md)", "$(cat 'b.md')", "$(<b.md)", "$(< b.md )"] {
            assert_eq!(
                body_source(BodyArg::Inline(text.into())),
                BodyArg::File("b.md".into()),
                "{text}"
            );
        }
        for text in [
            "$(cat $F)",
            "$(cat a b)",
            "x $(cat b.md)",
            "$(cat -)",
            "$(cat <<'EOF'\nx\nEOF\n)",
        ] {
            let body = BodyArg::Inline(text.into());
            assert_eq!(body_source(body.clone()), body, "{text}");
        }
    }

    #[test]
    fn a_command_that_picks_its_target_is_seen() {
        for command in [
            "GH_HOST=ghe.corp gh pr create -b x",
            "export GH_REPO=o/r; gh pr create -b x",
            "gh api --hostname ghe.corp repos/o/r/issues -f body=x",
            "gh api --hostname=ghe.corp repos/o/r/issues -f body=x",
        ] {
            assert!(picks_its_own_target(command), "{command}");
        }
        assert!(!picks_its_own_target("gh pr create -b 'set GH_REPO=o/r'"));
    }

    #[test]
    fn origin_is_used_only_where_gh_uses_it() {
        let origin = "remote.origin.url u";
        for (extra, uses) in [
            ("", true),
            ("remote.fork.url u", true),
            ("remote.upstream.url u", false),
            ("remote.github.url u", false),
            ("remote.Upstream.url u", false),
            (
                "remote.upstream.url u\nremote.origin.gh-resolved base",
                true,
            ),
            (
                "remote.upstream.url u\nremote.upstream.gh-resolved base",
                false,
            ),
            ("remote.origin.gh-resolved canon/app", false),
        ] {
            assert_eq!(
                gh_uses_origin(&format!("{origin}\n{extra}")),
                uses,
                "{extra}"
            );
        }
    }

    fn message(fault: Fault, is_pr: Option<bool>, squash: Option<&str>) -> Option<String> {
        judge(
            fault,
            is_pr,
            || {
                assert_eq!(is_pr, Some(true), "only a PR asks for the setting");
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
                let got = message(fault, Some(true), Some(squash)).expect("nudges");
                assert!(got.contains(&hidden), "{got}");
            }
            assert!(message(fault, Some(false), None).unwrap().contains(&hidden));
        }
        // Bare lines are right in a PR_BODY repo, and unknown stays quiet.
        assert_eq!(message(Fault::BareLines, Some(true), Some("PR_BODY")), None);
        assert_eq!(message(Fault::BareLines, Some(true), None), None);
        // A number that could be either is quiet, and never told bare lines.
        assert_eq!(message(Fault::BareLines, None, None), None);
        assert!(
            message(Fault::LinearForm, None, None)
                .unwrap()
                .contains(&hidden)
        );
        // The Linear form is wrong everywhere; only the fix differs.
        let got = message(Fault::LinearForm, Some(true), Some("PR_BODY")).expect("nudges");
        assert!(got.contains(LINES) && !got.contains("<!--"), "{got}");
        assert!(
            message(Fault::LinearForm, Some(true), None)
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
