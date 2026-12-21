//! Shared closing-keyword detection for GitHub issue references.
//!
//! Both `warn_pr_issue_link` (boolean: does the PR body link an issue?) and
//! `verify_pr_autoclose` (extraction: which issues does it close?) recognize
//! the same GitHub closing keywords. One regex serves both so the pattern
//! cannot drift between checks, and one scanner ([`strip_not_prose`]) decides
//! which text of a body is prose. Raw command text is the one exception:
//! there backticks are shell syntax, so [`has_closing_keyword`] reads it as
//! is, and only body text goes through the scanner.

use cadence_hooks_core::display::sanitize_field;
use cadence_hooks_core::gh_bodies::extract_bodies;
use cadence_hooks_core::shell::{
    GhRepoFlag, command_segments, command_word, gh_command_path, gh_repo_flags,
    gh_selector_url_targets, host_and_repo_from_url, parse_gh_repo_value, tokenize,
};
use regex::Regex;
use std::sync::LazyLock;

/// Regex for issue-closing keywords followed by a `#<number>` ref.
///
/// Matches: closes, closed, close, fixes, fixed, fix, resolves, resolved, resolve.
/// Case-insensitive. Captures the digit string after `#` as `num`, and an
/// optional cross-repo `owner/repo` prefix as `repo`. Cross-repo
/// `owner/repo#N` is recognized (URL form and `GH-N` remain out of scope).
static CLOSING_KW_RE: LazyLock<Regex> = LazyLock::new(|| {
    // Word boundaries keep substring hits ("discloses", "prefixes") from
    // counting as closing keywords.
    Regex::new(r"(?i)\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\b\s+(?P<repo>[A-Za-z0-9._-]+/[A-Za-z0-9._-]+)?#(?P<num>[0-9]+)\b")
        .expect("pattern should compile")
});

/// True when `text` contains at least one closing-keyword issue reference.
/// Reads `text` as is: use it on shell command text, where backticks are
/// command substitution. For a PR body use [`body_has_closing_keyword`].
pub fn has_closing_keyword(text: &str) -> bool {
    CLOSING_KW_RE.is_match(text)
}

/// True when the prose of a PR `body` has a closing-keyword reference:
/// HTML comments and code are skipped, as [`extract_refs`] skips them.
pub fn body_has_closing_keyword(body: &str) -> bool {
    CLOSING_KW_RE.is_match(&strip_not_prose(body, true))
}

/// How many closing-keyword issue references `text` contains.
pub fn count_closing_keywords(text: &str) -> usize {
    CLOSING_KW_RE.find_iter(text).count()
}

/// Extract sorted, deduplicated issue numbers from closing-keyword references.
///
/// Finds all `closes #N`, `fixes #N`, `resolves #N` (and inflected variants),
/// case-insensitively. Returns issue numbers sorted ascending with duplicates removed.
///
/// HTML comments, fenced code and inline code spans are skipped: GitHub
/// does not read a closing keyword there, so a template comment or a code
/// example never names an issue to verify or close (#1924).
pub fn extract_refs(text: &str) -> Vec<u64> {
    let prose = strip_not_prose(text, true);
    let mut nums: Vec<u64> = CLOSING_KW_RE
        .captures_iter(&prose)
        // Same-repo only: a cross-repo `owner/repo#N` number would be closed
        // against the PR's own repo, closing the wrong repo's issue.
        .filter(|cap| cap.name("repo").is_none())
        .filter_map(|cap| cap.name("num")?.as_str().parse::<u64>().ok())
        .collect();
    nums.sort_unstable();
    nums.dedup();
    nums
}

/// Stands in for each skipped region. Neither whitespace nor a word or ref
/// character, so a keyword before the region and a `#N` after it never join
/// into one reference ("Fixes `x` #12" names no issue).
const SKIPPED: char = '\u{FFFC}';

/// The text of `text` that GitHub reads as prose, with each skipped region
/// replaced by [`SKIPPED`]. Skips fenced code blocks (backtick or tilde, closed
/// by a fence of the same character at least as long, or running to the end),
/// inline code spans (closed by a backtick run of the same length; an
/// unmatched run is literal), and, when `comments` is set, HTML comments (an
/// unterminated one runs to the end).
pub(crate) fn strip_not_prose(text: &str, comments: bool) -> String {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let run_of = |at: usize, c: u8| bytes[at..].iter().take_while(|&&b| b == c).count();
    let line_end = |at: usize| text[at..].find('\n').map_or(len, |r| at + r);
    // A fence opener or closer at `at`: up to three spaces, then a run of
    // three or more backticks or tildes. Returns (char, run length).
    let fence_at = |at: usize| -> Option<(u8, usize)> {
        let indent = bytes[at..]
            .iter()
            .take(4)
            .take_while(|&&b| b == b' ')
            .count();
        if indent > 3 {
            return None;
        }
        let c = *bytes.get(at + indent)?;
        if c != b'`' && c != b'~' {
            return None;
        }
        let n = run_of(at + indent, c);
        (n >= 3).then_some((c, n))
    };

    let mut out = String::with_capacity(len);
    let mut i = 0;
    while i < len {
        if comments && text[i..].starts_with("<!--") {
            i = text[i + 4..].find("-->").map_or(len, |r| i + 4 + r + 3);
            out.push(SKIPPED);
            continue;
        }
        if (i == 0 || bytes[i - 1] == b'\n')
            && let Some((c, n)) = fence_at(i)
        {
            let mut end = len;
            let mut cursor = line_end(i);
            while cursor < len {
                let next = cursor + 1;
                if next < len
                    && let Some((c2, n2)) = fence_at(next)
                {
                    let close_end = line_end(next);
                    let rest = text[next..close_end].trim_start_matches(' ');
                    if c2 == c && n2 >= n && rest[n2..].trim().is_empty() {
                        end = close_end;
                        break;
                    }
                }
                cursor = line_end(next.min(len));
                if next >= len {
                    break;
                }
            }
            out.push(SKIPPED);
            i = end;
            continue;
        }
        if bytes[i] == b'`' {
            let n = run_of(i, b'`');
            let mut j = i + n;
            let mut closed = None;
            while j < len {
                if bytes[j] == b'`' {
                    let m = run_of(j, b'`');
                    if m == n {
                        closed = Some(j + m);
                        break;
                    }
                    j += m;
                } else {
                    j += 1;
                }
            }
            match closed {
                Some(end) => {
                    out.push(SKIPPED);
                    i = end;
                }
                None => {
                    out.push_str(&text[i..i + n]);
                    i += n;
                }
            }
            continue;
        }
        let ch = text[i..].chars().next().expect("in bounds");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// A bare `#N`: not glued to a word, path, `#`, `&` (an HTML entity), `.` or `-`
/// before it, so `owner/repo#N` never matches. One to five digits, so a
/// six-digit hex colour (`#123456`) is not read as an issue number.
static BARE_REF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^\w/#&.\-])#(?P<num>[0-9]{1,5})\b").expect("pattern should compile")
});

/// Sorted, deduplicated bare `#N` references in the prose of `body`
/// (cameronsjo/cadence-hooks#150).
pub fn bare_refs(body: &str) -> Vec<u64> {
    let prose = strip_not_prose(body, false);
    let mut nums: Vec<u64> = BARE_REF_RE
        .captures_iter(&prose)
        .filter_map(|cap| cap.name("num")?.as_str().parse().ok())
        .collect();
    nums.sort_unstable();
    nums.dedup();
    nums
}

/// Nudge text when a `gh` issue/PR write targets a repo other than the
/// checkout's own (via a PR/issue URL selector argument or `-R <repo>`), and
/// its body carries a bare `#N`.
///
/// A bare `#N` resolves against the repo the body is posted to, so a
/// reference typed for the checkout's repo dangles or, worse, points at an
/// unrelated issue there. A PR/issue URL selector takes precedence over `-R`,
/// matching gh (cameronsjo/cadence-hooks#1529). Local only
/// (cameronsjo/cadence-hooks#150, option b): no network, no `gh api` — the
/// only outside reading is the checkout's `origin` slug, handed in as
/// `origin_slug` and asked for lazily, so a command with no bare ref pays
/// nothing. An unreadable origin, an unreadable or ambiguous `-R` value, and
/// a target naming the checkout's own repo are all silent: advisory only, and
/// never a guess.
pub fn cross_repo_bare_ref_nudge(
    command: &str,
    base_dir: &str,
    origin_slug: &dyn Fn() -> Option<String>,
) -> Option<String> {
    for segment in command_segments(command) {
        let tokens = tokenize(&segment);
        let Some(start) = tokens.iter().position(|t| command_word(t) == "gh") else {
            continue;
        };
        let argv = &tokens[start..];
        let is_posting = matches!(
            gh_command_path(argv, 2).as_slice(),
            ["issue", "create" | "edit" | "comment"]
                | ["pr", "create" | "edit" | "comment" | "review"]
        );
        if !is_posting {
            continue;
        }
        let url_targets = gh_selector_url_targets(argv);
        let targets: Vec<String> = if !url_targets.is_empty() {
            url_targets.into_iter().map(|(_host, repo)| repo).collect()
        } else {
            let GhRepoFlag::Target(value) = gh_repo_flags(argv).resolve() else {
                continue;
            };
            let Some(spec) = parse_gh_repo_value(&value) else {
                continue;
            };
            vec![format!("{}/{}", spec.owner, spec.name)]
        };
        let mut refs: Vec<u64> = extract_bodies(&segment, base_dir)
            .iter()
            .flat_map(|body| bare_refs(body))
            .collect();
        refs.sort_unstable();
        refs.dedup();
        if refs.is_empty() {
            continue;
        }
        let Some(origin) = origin_slug() else {
            continue;
        };
        let Some(target) = targets
            .into_iter()
            .find(|t| !origin.eq_ignore_ascii_case(t))
        else {
            continue;
        };
        let shown: Vec<String> = refs.iter().take(5).map(|n| format!("#{n}")).collect();
        let target = sanitize_field(&target, 80);
        return Some(format!(
            "This body is posted to {target}, not to this checkout's repo, but it contains a bare {refs}. \
             A bare `#N` resolves against {target}. If you mean an issue in another repo, write \
             `owner/repo#N` so the reference survives.",
            refs = shown.join(", "),
        ));
    }
    None
}

/// The `owner/repo` slug of `dir`'s `origin` remote, from local git config.
pub fn origin_slug_of(dir: &str) -> Option<String> {
    let url = cadence_hooks_core::shell::git_command(dir, &["remote", "get-url", "origin"])?;
    host_and_repo_from_url(&url).map(|(_host, slug)| slug)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_closing_keyword_matches_all_variants() {
        for text in [
            "Closes #1",
            "closed #2",
            "close #3",
            "Fixes #4",
            "fixed #5",
            "fix #6",
            "Resolves #7",
            "resolved #8",
            "resolve #9",
        ] {
            assert!(has_closing_keyword(text), "should match: {text}");
        }
    }

    #[test]
    fn has_closing_keyword_rejects_bare_refs() {
        assert!(!has_closing_keyword("see #9 for context"));
        assert!(!has_closing_keyword("no reference at all"));
    }

    #[test]
    fn does_not_match_keyword_inside_larger_word() {
        // "discloses", "prefixes", "unresolves" contain closing keywords as
        // substrings — they are not closing references.
        assert!(!has_closing_keyword("this discloses #2 publicly"));
        assert!(!has_closing_keyword("prefixes #3 with a dash"));
        assert!(extract_refs("discloses #2 and prefixes #3").is_empty());
    }

    #[test]
    fn extract_refs_skips_code_and_html_comments() {
        assert!(extract_refs("Example: `Closes #12`").is_empty());
        assert!(extract_refs("<!-- e.g. Closes #123 -->").is_empty());
        assert!(extract_refs("<!--\nFixes #4\n-->").is_empty());
        assert!(extract_refs("```\nFixes #12\n```").is_empty());
        assert_eq!(
            extract_refs("<!-- Closes #1 --> Closes #2 `fixes #3`\n```\nfix #4\n```\nresolves #5"),
            vec![2, 5]
        );
    }

    #[test]
    fn has_closing_keyword_matches_cross_repo() {
        assert!(has_closing_keyword("Closes cameronsjo/cadence#308"));
        assert!(has_closing_keyword("Fixes owner/repo#5"));
        assert!(has_closing_keyword("resolves a-b/c.d_e#7"));
    }

    #[test]
    fn extract_refs_skips_cross_repo() {
        assert!(extract_refs("Closes owner/repo#5").is_empty());
        assert_eq!(extract_refs("Closes #3 and closes owner/repo#5"), vec![3]);
    }

    #[test]
    fn skipped_regions_never_join_a_keyword_to_a_later_ref() {
        assert!(extract_refs("Fixes `memory-guard` #12 regression").is_empty());
        assert!(extract_refs("Fix <!-- note --> #13").is_empty());
        assert!(!body_has_closing_keyword("Fixes `x` #12"));
    }

    #[test]
    fn every_code_form_is_skipped() {
        for body in [
            "~~~\nFixes #4\n~~~",
            "````\n```\nFixes #5\n```\n````",
            "``a ` Fixes #6``",
            "<!-- unterminated Fixes #7",
            "```\nunterminated fence\nFixes #8",
        ] {
            assert!(extract_refs(body).is_empty(), "{body}");
            assert!(!body_has_closing_keyword(body), "{body}");
        }
        // An unmatched backtick is literal; prose after it still counts.
        assert_eq!(extract_refs("a ` b, Closes #9"), vec![9]);
        assert_eq!(extract_refs("```\ncode\n```\nCloses #10"), vec![10]);
    }

    #[test]
    fn extract_refs_and_body_has_closing_keyword_agree() {
        for body in [
            "Closes #12 and fixes #3",
            "related to #4",
            "<!-- Closes #1 -->",
            "`Fixes #2`",
            "```\nfix #4\n```",
            "Example `x` then Closes #5",
        ] {
            assert_eq!(
                body_has_closing_keyword(body),
                !extract_refs(body).is_empty(),
                "{body}"
            );
        }
    }

    #[test]
    fn extract_refs_and_has_closing_keyword_agree() {
        // The boolean and the extraction views of the same regex must agree.
        let with_refs = "Closes #12 and fixes #3";
        let without = "related to #4";
        assert_eq!(
            has_closing_keyword(with_refs),
            !extract_refs(with_refs).is_empty()
        );
        assert_eq!(
            has_closing_keyword(without),
            !extract_refs(without).is_empty()
        );
    }
}
