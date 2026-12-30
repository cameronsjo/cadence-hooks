//! Block a `gh pr merge`, or the REST merge call it wraps (`gh api -X PUT
//! repos/<owner>/<repo>/pulls/<N>/merge`), when forgectl's last snapshot of
//! the PR says the merge is not safe yet (cadence-ecosystem ADR-0046,
//! amendment 2026-11-27).
//!
//! The facts come from `forgectl events state <owner/repo#N> --json`, which
//! the forgectl poller keeps: the PR's head, the check rollup at that head,
//! the cadence-review markers at that head (the operator's own login only),
//! and the CITL label. The guard blocks only on a fact it read:
//!
//! - checks at the head are not `SUCCESS` (a PR with no checks has none to fail);
//! - no cadence-review marker counts at the head, or one says `crit` > 0 or
//!   `imp` > 0 (see [`Imp`]);
//! - the PR carries `CITL` (its last step needs the operator's hands);
//! - `--match-head-commit` (or the REST call's `sha` field) names a SHA (7 to
//!   40 hex digits) the PR's head does not start with.
//!
//! The snapshot does not name the reviewers, and nothing in this repo decides
//! which ones a PR needs, so a missing security review is not a fact here.
//!
//! Confirm tier: the first attempt blocks and names each fact, and an
//! identical retry passes once (recorded as `confirmed`).
//!
//! **Allows, per ADR-0046 rule 3**, whenever a fact cannot be read: a merge
//! the shared matcher cannot pin to one PR in origin's github.com repo
//! ([`merge_target`]), which includes a bare `gh pr merge` that names no PR
//! (the current branch's PR is not resolved), a `--repo` or URL naming another
//! repository, `--auto` (GitHub waits for required checks itself), a `gh api`
//! merge whose repo or number is not literal ([`api_merge`]), no forgectl on
//! PATH or no snapshot of the PR (silent), or a PR that is not
//! open. When forgectl answers with a snapshot the guard cannot use (older
//! than [`STALE_SECS`], or unreadable), the allow carries a nudge that names
//! the command that would let the guard check.

use cadence_hooks_core::gh_bodies::{ApiField, parse_gh_api};
use cadence_hooks_core::shell::{
    command_segments, executable_tokens, gh_pr_subcommand, git_command, pr_flip_segments,
    skip_transparent_prefixes, unescape_word,
};
use cadence_hooks_core::time::{now_unix_seconds, rfc3339_unix_seconds};
use cadence_hooks_core::{Check, CheckResult, HookInput};
use serde::Deserialize;

use crate::bounded_tool::run_tool;
use crate::verify_pr_autoclose::{MergeTarget, merge_target, parse_remote};
use crate::warn_unreviewed_ready_flip::{
    QueryRepo, ScopedGhRunner, findings_are_open, session_cwd,
};

/// A snapshot older than this is not read as a fact: checks may have gone
/// green since. The poller runs every 90 seconds by default.
pub const STALE_SECS: i64 = 10 * 60;

/// Blocks `gh pr merge` on facts forgectl read about the PR.
pub struct GuardGhMerge;

/// The part of `forgectl events state --json` this guard reads.
#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct Snapshot {
    pub repo: String,
    pub number: u64,
    pub state: String,
    #[serde(default)]
    pub head: Option<String>,
    #[serde(default)]
    pub checks: Option<String>,
    #[serde(default)]
    pub review: Option<Review>,
    #[serde(default)]
    pub citl: bool,
    pub polled_at: String,
}

/// cadence-review markers at the head, as forgectl sums them.
#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct Review {
    pub at_head: u32,
    pub crit: u32,
    #[serde(default)]
    pub imp: u32,
}

/// Whether the important findings a snapshot counts are open.
///
/// The snapshot's sum cannot settle it, whatever `at_head` says. forgectl adds
/// up every marker it counted, one its reviewer has since replaced included; it
/// does not count a joined marker (`pr-reviewer+security-reviewer`), so a
/// re-review posted as one is missing; and a marker posted since the last poll
/// is missing too. So the guard asks GitHub which marker is each reviewer's
/// newest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Imp {
    /// No important finding, or each was cleared by its reviewer.
    Clear,
    /// A reviewer's newest marker still reports findings.
    Open,
    /// The sum is above zero and the markers could not be read.
    Unread,
}

/// Read [`Imp`] from a snapshot. `ask` answers whether findings are open at
/// the head, `None` when it cannot say. It runs only when `imp` is above zero
/// and `crit`, which blocks on the sum alone, is not.
fn read_imp(review: Option<&Review>, ask: impl FnOnce() -> Option<bool>) -> Imp {
    if !review.is_some_and(|r| r.at_head > 0 && r.imp > 0 && r.crit == 0) {
        return Imp::Clear;
    }
    match ask() {
        Some(true) => Imp::Open,
        Some(false) => Imp::Clear,
        None => Imp::Unread,
    }
}

/// What the guard concluded from a snapshot.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every fact read is fine, or the PR is not open.
    Clear,
    /// Facts that make the merge unsafe, one line each.
    Unsafe(Vec<String>),
    /// Nothing else is wrong, but a marker at the head reports important
    /// findings and the guard could not read whether they are still open.
    ImpUnread,
    /// The snapshot cannot be used: why.
    Unknown(String),
}

fn is_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A `--match-head-commit` value the guard can compare: 7 to 40 hex digits.
/// Anything else was not read exactly, so it is skipped (ADR-0046 rule 3).
fn is_sha_prefix(s: &str) -> bool {
    (7..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Judge one snapshot. `now` is unix seconds. `ask` is [`read_imp`]'s, called
/// only for a fresh snapshot of an open PR.
pub fn judge(
    snap: &Snapshot,
    match_head: Option<&str>,
    now: i64,
    ask: impl FnOnce(&str) -> Option<bool>,
) -> Verdict {
    // A PR that is not open has nothing left to gate, however old the read.
    if snap.state != "OPEN" {
        return Verdict::Clear;
    }
    let Some(at) = rfc3339_unix_seconds(&snap.polled_at) else {
        return Verdict::Unknown("forgectl's snapshot has no readable time".into());
    };
    let age = now - at;
    if !(-60..=STALE_SECS).contains(&age) {
        return Verdict::Unknown(format!(
            "forgectl's snapshot is {} minutes old",
            age.max(0) / 60
        ));
    }
    let Some(head) = snap.head.as_deref().filter(|h| is_sha(h)) else {
        // Every fact below is about the head; without one none was read.
        return Verdict::Unknown("forgectl's snapshot names no head".into());
    };
    let mut problems = Vec::new();
    if let Some(want) = match_head
        && is_sha_prefix(want)
        && !head.starts_with(&want.to_ascii_lowercase())
    {
        problems.push(format!(
            "the head moved: this merge names {}, the PR is at {}",
            short(want),
            short(head)
        ));
    }
    match snap.checks.as_deref() {
        None | Some("SUCCESS") => {}
        Some(other @ ("FAILURE" | "ERROR" | "PENDING" | "EXPECTED")) => {
            problems.push(format!("checks at the head are {other}"));
        }
        Some(_) => {
            return Verdict::Unknown("forgectl's snapshot has an unknown check state".into());
        }
    }
    let imp = read_imp(snap.review.as_ref(), || ask(head));
    match &snap.review {
        Some(r) if r.at_head > 0 && r.crit > 0 => {
            problems.push(format!(
                "the review at the head found crit={} imp={}",
                r.crit, r.imp
            ));
        }
        Some(r) if r.at_head > 0 => {
            // No count: the sum can include a marker that was replaced.
            if imp == Imp::Open {
                problems.push("a review at the head has open important findings".into());
            }
        }
        _ => problems.push("no cadence-review marker from your login counts at the head".into()),
    }
    if snap.citl {
        problems.push("the PR carries CITL: its last step is the operator's".into());
    }
    if !problems.is_empty() {
        Verdict::Unsafe(problems)
    } else if imp == Imp::Unread {
        Verdict::ImpUnread
    } else {
        Verdict::Clear
    }
}

fn short(sha: &str) -> &str {
    sha.get(..7).unwrap_or(sha)
}

/// The merge segment's `--match-head-commit` value and whether it asks for
/// `--auto` (or `--disable-auto`).
fn merge_flags(command: &str) -> (Option<String>, bool) {
    let mut head = None;
    let mut auto = false;
    for tokens in pr_flip_segments(command) {
        if gh_pr_subcommand(&tokens) != Some("merge") {
            continue;
        }
        let mut it = tokens.iter();
        while let Some(t) = it.next() {
            if t == "--auto" || t == "--disable-auto" {
                auto = true;
            } else if t == "--match-head-commit" {
                head = it.next().cloned();
            } else if let Some(v) = t.strip_prefix("--match-head-commit=") {
                head = Some(v.to_string());
            }
        }
    }
    (head, auto)
}

/// A REST merge call this guard read exactly.
#[derive(Debug, PartialEq, Eq)]
struct ApiMerge {
    /// `owner/repo` as the endpoint spells it, or `None` for gh's own
    /// `{owner}/{repo}` placeholders, which name origin's repo.
    slug: Option<String>,
    number: u64,
    /// The `sha` field: GitHub refuses the merge unless the head equals it.
    sha: Option<String>,
}

/// The one `gh api -X PUT repos/<owner>/<repo>/pulls/<N>/merge` in `command`.
///
/// `None` unless exactly one segment is such a call and every part that picks
/// the PR is literal. A command that names a host (`--hostname`, `GH_HOST`, a
/// full URL endpoint) or sets `GH_REPO` is `None` too: the call may reach a
/// server or repo forgectl does not watch. So is `--help`, which merges
/// nothing.
fn api_merge(command: &str) -> Option<ApiMerge> {
    // Cheap prefilter: the endpoint has to be spelled out to be read.
    if !command.contains("/merge") || command.contains("GH_HOST") || command.contains("GH_REPO") {
        return None;
    }
    let mut found = None;
    for segment in command_segments(command) {
        let tokens = executable_tokens(&segment);
        let argv = skip_transparent_prefixes(&tokens);
        let Some(req) = parse_gh_api(argv) else {
            continue;
        };
        if req.effective_method() != "PUT" {
            continue;
        }
        let endpoint = unescape_word(&req.endpoint).into_owned();
        let path = endpoint.trim_start_matches('/');
        let ["repos", owner, repo, "pulls", number, "merge"] =
            path.split('/').collect::<Vec<_>>()[..]
        else {
            continue;
        };
        let redirected = argv
            .iter()
            .any(|t| t == "--help" || t == "-h" || t.starts_with("--hostname"));
        if redirected || found.is_some() {
            return None;
        }
        let slug = match (owner, repo) {
            ("{owner}", "{repo}") => None,
            _ if is_name(owner) && is_name(repo) => Some(format!("{owner}/{repo}")),
            _ => return None,
        };
        let sha = req.fields.iter().rev().find_map(|(key, value)| {
            match (unescape_word(key).as_ref(), value) {
                ("sha", ApiField::Literal(v)) => Some(v.clone()),
                _ => None,
            }
        });
        found = Some(ApiMerge {
            slug,
            number: number.parse().ok()?,
            sha,
        });
    }
    found
}

/// A literal GitHub owner or repo name.
fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The PR a command merges, and the head it expects.
struct Target {
    slug: String,
    number: u64,
    match_head: Option<String>,
}

/// The one PR `command` merges, by either spelling. `None` whenever a part of
/// it could not be read (ADR-0046 rule 3).
fn target(command: &str, cwd: &str) -> Option<Target> {
    let origin = || {
        let dir = cadence_hooks_core::target_repo::command_repo_dir(command, cwd)?;
        // github.com only: forgectl's poller reads nothing else.
        let remote = git_command(&dir, &["remote", "get-url", "origin"])?;
        match parse_remote(&remote)? {
            (None, slug) => Some(slug),
            _ => None,
        }
    };
    if let Some(api) = api_merge(command) {
        return Some(Target {
            slug: match api.slug {
                Some(slug) => slug,
                None => origin()?,
            },
            number: api.number,
            match_head: api.sha,
        });
    }
    let (match_head, auto) = merge_flags(command);
    if auto {
        return None;
    }
    let slug = origin()?;
    match merge_target(command, "github.com", &slug.to_ascii_lowercase()) {
        MergeTarget::Number(number) => Some(Target {
            slug,
            number,
            match_head,
        }),
        _ => None,
    }
}

/// Parse forgectl's answer. `None` when it is not a snapshot of `want`.
pub fn parse_snapshot(stdout: &str, want_repo: &str, want_number: u64) -> Option<Snapshot> {
    let snap: Snapshot = serde_json::from_str(stdout).ok()?;
    (snap.repo.eq_ignore_ascii_case(want_repo) && snap.number == want_number).then_some(snap)
}

fn block_message(pr: &str, problems: &[String]) -> String {
    let mut msg =
        format!("guard-gh-merge: forgectl's last read of {pr} says this merge is not safe yet:");
    for p in problems {
        msg.push_str("\n- ");
        msg.push_str(p);
    }
    msg.push_str(
        "\nFix what it names and wait for the next poll (`forgectl events state` shows it), or \
         stop and tell the operator in chat.",
    );
    msg
}

impl Check for GuardGhMerge {
    fn name(&self) -> &str {
        "guard-gh-merge"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        let Some(command) = input.command() else {
            return CheckResult::allow();
        };
        let cwd = input.cwd.as_deref().unwrap_or(".");
        let Some(Target {
            slug,
            number,
            match_head,
        }) = target(command, cwd)
        else {
            return CheckResult::allow();
        };
        let pr = format!("{slug}#{number}");
        let Some(stdout) = run_tool(
            "forgectl",
            &["events", "state", &pr, "--json"],
            std::path::Path::new(cwd),
            &[],
        ) else {
            // No forgectl, no snapshot (exit 3), or a timeout: nothing read.
            return CheckResult::allow();
        };
        let verdict = match parse_snapshot(&stdout, &slug, number) {
            Some(snap) => judge(&snap, match_head.as_deref(), now_unix_seconds(), |head| {
                let (owner, name) = slug.split_once('/')?;
                let gh = ScopedGhRunner::bounded(
                    session_cwd(input).into(),
                    // forgectl reads github.com only, so ask the same server.
                    vec![("GH_HOST".into(), "github.com".into())],
                );
                let repo = QueryRepo::Named {
                    owner: owner.into(),
                    name: name.into(),
                };
                findings_are_open(&gh, &repo, number, head)
            }),
            None => Verdict::Unknown("forgectl's answer did not parse".into()),
        };
        match verdict {
            Verdict::Clear => CheckResult::allow(),
            Verdict::ImpUnread => CheckResult::nudge(format!(
                "guard-gh-merge: a cadence-review marker at the head of {pr} reports important \
                 findings, and the PR's reviews could not be matched to that head to see whether \
                 they were cleared. Before merging, run `forgectl events poll --once` and check \
                 that each reviewer's newest marker says `crit=0 imp=0`."
            )),
            Verdict::Unknown(why) => CheckResult::nudge(format!(
                "guard-gh-merge: {why}, so checks and review at the head were not checked before \
                 this merge. Run `forgectl events poll --once`, then merge again."
            )),
            Verdict::Unsafe(problems) => cadence_hooks_core::confirm::confirm_block(
                input,
                Check::name(self),
                &format!(
                    "{pr}\u{1f}{}",
                    cadence_hooks_core::confirm::whole_command_action(command)
                ),
                &block_message(&pr, &problems),
                cadence_hooks_core::confirm::Retry::SameCommand,
                None,
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const POLLED: &str = "2026-11-27T12:00:00Z";
    /// A minute after the poll.
    const NOW: i64 = 1_795_780_800 + 60;

    fn snap() -> Snapshot {
        Snapshot {
            repo: "o/r".into(),
            number: 7,
            state: "OPEN".into(),
            head: Some(HEAD.into()),
            checks: Some("SUCCESS".into()),
            review: Some(Review {
                at_head: 1,
                crit: 0,
                imp: 0,
            }),
            citl: false,
            polled_at: POLLED.into(),
        }
    }

    /// [`judge`] for a snapshot the guard must not need GitHub for.
    fn judged(s: &Snapshot, match_head: Option<&str>, now: i64) -> Verdict {
        judge(s, match_head, now, |_| panic!("asked GitHub"))
    }

    fn reviewed(at_head: u32, crit: u32, imp: u32) -> Snapshot {
        let mut s = snap();
        s.review = Some(Review { at_head, crit, imp });
        s
    }

    #[test]
    fn an_important_finding_counts_only_while_it_is_open() {
        // One marker too: its replacement may be joined or newer than the poll.
        for at_head in [1, 2] {
            let s = reviewed(at_head, 0, 1);
            let ask = |answer| {
                judge(&s, None, NOW, move |head| {
                    assert_eq!(head, HEAD);
                    answer
                })
            };
            assert_eq!(
                problems(ask(Some(true))),
                ["a review at the head has open important findings"]
            );
            assert_eq!(ask(Some(false)), Verdict::Clear);
            assert_eq!(ask(None), Verdict::ImpUnread);
        }
    }

    #[test]
    fn an_unread_finding_does_not_hide_another_problem() {
        let mut s = reviewed(2, 0, 1);
        s.checks = Some("FAILURE".into());
        assert_eq!(
            problems(judge(&s, None, NOW, |_| None)),
            ["checks at the head are FAILURE"]
        );
    }

    #[test]
    fn github_is_not_asked_about_a_closed_or_stale_pr() {
        let mut s = reviewed(2, 0, 1);
        assert!(matches!(
            judged(&s, None, NOW + STALE_SECS + 1),
            Verdict::Unknown(_)
        ));
        s.state = "MERGED".into();
        assert_eq!(judged(&s, None, NOW), Verdict::Clear);
        // `crit` blocks on the sum alone, as before.
        assert_eq!(problems(judged(&reviewed(2, 1, 1), None, NOW)).len(), 1);
    }

    fn problems(v: Verdict) -> Vec<String> {
        match v {
            Verdict::Unsafe(p) => p,
            other => panic!("expected Unsafe, got {other:?}"),
        }
    }

    #[test]
    fn the_fixed_clock_is_a_minute_after_the_poll() {
        assert_eq!(rfc3339_unix_seconds(POLLED), Some(NOW - 60));
    }

    #[test]
    fn green_reviewed_pr_is_clear() {
        assert_eq!(judged(&snap(), None, NOW), Verdict::Clear);
        assert_eq!(judged(&snap(), Some(HEAD), NOW), Verdict::Clear);
    }

    #[test]
    fn each_unsafe_fact_is_named() {
        let mut s = snap();
        s.checks = Some("FAILURE".into());
        assert_eq!(
            problems(judged(&s, None, NOW)),
            ["checks at the head are FAILURE"]
        );

        let mut s = snap();
        s.review = None;
        assert!(problems(judged(&s, None, NOW))[0].contains("no cadence-review marker"));

        let mut s = snap();
        s.review = Some(Review {
            at_head: 0,
            crit: 0,
            imp: 0,
        });
        assert!(problems(judged(&s, None, NOW))[0].contains("no cadence-review marker"));

        let mut s = snap();
        s.review = Some(Review {
            at_head: 2,
            crit: 1,
            imp: 0,
        });
        assert_eq!(
            problems(judged(&s, None, NOW)),
            ["the review at the head found crit=1 imp=0"]
        );

        let mut s = snap();
        s.citl = true;
        assert!(problems(judged(&s, None, NOW))[0].contains("CITL"));

        let moved = "b".repeat(40);
        assert!(problems(judged(&snap(), Some(&moved), NOW))[0].starts_with("the head moved"));
    }

    #[test]
    fn a_closed_pr_is_clear_even_when_its_read_is_old() {
        let mut s = snap();
        s.state = "MERGED".into();
        s.polled_at = "2020-01-01T00:00:00Z".into();
        assert_eq!(judged(&s, None, NOW), Verdict::Clear);
    }

    #[test]
    fn a_snapshot_with_no_head_is_unknown() {
        let mut s = snap();
        s.head = None;
        assert!(matches!(judged(&s, None, NOW), Verdict::Unknown(_)));
    }

    #[test]
    fn an_abbreviated_head_is_compared_as_a_prefix() {
        assert_eq!(judged(&snap(), Some("aaaaaaa"), NOW), Verdict::Clear);
        assert_eq!(judged(&snap(), Some("AAAAAAAAAA"), NOW), Verdict::Clear);
        assert!(problems(judged(&snap(), Some("bbbbbbb"), NOW))[0].starts_with("the head moved"));
    }

    #[test]
    fn a_head_value_it_cannot_read_is_skipped() {
        // Too short, or not hex: not read exactly, so not a fact (rule 3).
        for want in ["aaaa", "HEAD", "main", "$SHA"] {
            assert_eq!(judged(&snap(), Some(want), NOW), Verdict::Clear, "{want}");
        }
    }

    #[test]
    fn no_checks_is_not_a_failure() {
        let mut s = snap();
        s.checks = None;
        assert_eq!(judged(&s, None, NOW), Verdict::Clear);
    }

    #[test]
    fn stale_or_unreadable_snapshot_is_unknown_not_a_block() {
        let mut s = snap();
        s.checks = Some("FAILURE".into());
        assert!(matches!(
            judged(&s, None, NOW - 60 + STALE_SECS + 1),
            Verdict::Unknown(_)
        ));
        s.polled_at = "yesterday".into();
        assert!(matches!(judged(&s, None, NOW), Verdict::Unknown(_)));
        let mut s = snap();
        s.checks = Some("GREEN".into());
        assert!(matches!(judged(&s, None, NOW), Verdict::Unknown(_)));
    }

    #[test]
    fn closed_or_merged_pr_is_clear() {
        let mut s = snap();
        s.state = "MERGED".into();
        s.checks = Some("FAILURE".into());
        assert_eq!(judged(&s, None, NOW), Verdict::Clear);
    }

    #[test]
    fn parse_snapshot_checks_which_pr_it_is() {
        let json = format!(
            r#"{{"repo":"O/R","number":7,"state":"OPEN","draft":false,"head":"{HEAD}","checks":"SUCCESS","review":{{"at_head":1,"stale":0,"crit":0,"imp":0}},"citl":false,"merge_methods":["merge"],"polled_at":"2026-11-27T12:00:00Z"}}"#
        );
        assert!(parse_snapshot(&json, "o/r", 7).is_some());
        assert!(parse_snapshot(&json, "o/r", 8).is_none());
        assert!(parse_snapshot(&json, "o/other", 7).is_none());
        assert!(parse_snapshot("not json", "o/r", 7).is_none());
    }

    #[test]
    fn merge_flags_reads_head_and_auto() {
        assert_eq!(
            merge_flags(&format!("gh pr merge 7 --merge --match-head-commit {HEAD}")),
            (Some(HEAD.to_string()), false)
        );
        assert_eq!(
            merge_flags(&format!("gh pr merge 7 --match-head-commit={HEAD}")),
            (Some(HEAD.to_string()), false)
        );
        assert_eq!(merge_flags("gh pr merge 7 --auto --squash"), (None, true));
        assert_eq!(merge_flags("gh pr view 7"), (None, false));
    }

    fn api(slug: Option<&str>, number: u64, sha: Option<&str>) -> Option<ApiMerge> {
        Some(ApiMerge {
            slug: slug.map(str::to_string),
            number,
            sha: sha.map(str::to_string),
        })
    }

    #[test]
    fn api_merge_reads_the_rest_call() {
        for cmd in [
            "gh api -X PUT repos/o/r/pulls/7/merge",
            "gh api repos/o/r/pulls/7/merge -X PUT",
            "gh api --method PUT /repos/o/r/pulls/7/merge -f merge_method=squash",
            "gh api --method=put 'repos/o/r/pulls/7/merge' --jq .sha",
            "gh api -XPUT repos/o/r/pulls/7/merge | jq .merged",
            "cd /x && gh api -X PUT repos/o/r/pulls/7/merge",
            "GH_TOKEN=x gh api -X PUT repos/o/r/pulls/7/merge",
            "/opt/homebrew/bin/gh api -X PUT repos/o/r/pulls/7/merge",
        ] {
            assert_eq!(api_merge(cmd), api(Some("o/r"), 7, None), "{cmd}");
        }
        assert_eq!(
            api_merge(&format!(
                "gh api -X PUT repos/o/r/pulls/7/merge -f merge_method=merge -f sha={HEAD}"
            )),
            api(Some("o/r"), 7, Some(HEAD))
        );
        assert_eq!(
            api_merge("gh api -X PUT 'repos/{owner}/{repo}/pulls/7/merge'"),
            api(None, 7, None)
        );
    }

    #[test]
    fn api_merge_skips_what_is_not_a_merge_it_can_read() {
        for cmd in [
            // Reads, and other writes under the same PR.
            "gh api repos/o/r/pulls/7/merge",
            "gh api repos/o/r/pulls/7",
            "gh api -X PUT repos/o/r/pulls/7/update-branch",
            "gh api -X POST repos/o/r/merges -f base=main -f head=x",
            "gh api -X PUT repos/o/r/pulls/7/ccr/auto_merge -f merge_method=squash",
            // The PR is not literal.
            "gh api -X PUT repos/o/r/pulls/$n/merge",
            "gh api -X PUT repos/$REPO/pulls/7/merge",
            "gh api -X \"$M\" repos/o/r/pulls/7/merge",
            // Another server or repo.
            "gh api --hostname ghe.example.com -X PUT repos/o/r/pulls/7/merge",
            "GH_HOST=ghe.example.com gh api -X PUT repos/o/r/pulls/7/merge",
            "gh api -X PUT https://ghe.example.com/api/v3/repos/o/r/pulls/7/merge",
            "GH_REPO=x/y gh api -X PUT 'repos/{owner}/{repo}/pulls/7/merge'",
            // Two merges, help, and prose.
            "gh api -X PUT repos/o/r/pulls/7/merge; gh api -X PUT repos/o/r/pulls/8/merge",
            "gh api -X PUT repos/o/r/pulls/7/merge --help",
            "git commit -m 'gh api -X PUT repos/o/r/pulls/7/merge'",
            "echo gh api -X PUT repos/o/r/pulls/7/merge",
        ] {
            assert_eq!(api_merge(cmd), None, "{cmd}");
        }
    }

    #[test]
    fn a_rest_merge_is_judged_whatever_cli_merge_sits_beside_it() {
        let rest = "gh api -X PUT repos/o/r/pulls/7/merge";
        for cmd in [
            format!("gh pr merge 7 --squash || {rest}"),
            format!("GH_TOKEN=x gh pr merge 7 || {rest}"),
            format!("(gh pr merge 7) || {rest}"),
            format!("if ! gh pr merge 7 --squash; then {rest}; fi"),
            format!("gh pr merge --squash || {rest}"),
            format!("gh pr merge $PR || {rest}"),
            format!("gh pr merge 9 && {rest}"),
        ] {
            let judged = target(&cmd, ".").map(|t| (t.slug, t.number));
            assert_eq!(judged, Some(("o/r".into(), 7)), "{cmd}");
        }
    }

    #[test]
    fn block_message_lists_every_fact() {
        let msg = block_message("o/r#7", &["a".into(), "b".into()]);
        assert!(msg.starts_with("guard-gh-merge: forgectl's last read of o/r#7"));
        assert!(msg.contains("\n- a\n- b\n"));
    }

    #[test]
    fn non_merge_commands_allow() {
        use cadence_hooks_core::Outcome;
        use cadence_hooks_core::test_builders::make_bash;
        for cmd in ["git status", "gh pr view 7", "gh pr merge 7 --auto --merge"] {
            assert_eq!(
                GuardGhMerge.run(&make_bash(cmd)).outcome,
                Outcome::Allow,
                "{cmd}"
            );
        }
    }
}
