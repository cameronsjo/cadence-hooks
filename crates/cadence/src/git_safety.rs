//! Block or warn on dangerous git operations.
//!
//! Force-push to main/master, `reset --hard`, `clean -f`, and similar
//! destructive commands are blocked. Less dangerous operations like
//! `rebase`, `reset`, and `branch -d` trigger warnings.
//!
//! Commands are normalized before matching: extra whitespace is collapsed
//! and git global flags between `git` and the subcommand are stripped so
//! that flag injection and whitespace padding cannot bypass detection. Any
//! unrecognized `-`-prefixed token in that position is skipped too — the
//! subcommand is the first non-flag token, so an unlisted global flag
//! (`-p`, `--literal-pathspecs`) cannot hide the subcommand (#72).

use cadence_hooks_core::push::{Refspec, push_locations};
use cadence_hooks_core::shell::{
    command_segments_with_dirs, may_spell_word, parse_work_dir, strip_group_wrappers, tokenize,
    unescape_word,
};
use cadence_hooks_core::{Check, CheckResult, HookInput};

/// Protected branch names that trigger blocks instead of warnings.
const PROTECTED_BRANCHES: &[&str] = &["main", "master"];

/// Git global options between `git` and the subcommand that take a
/// following argument which must also be stripped. Tokens are lowercased
/// before matching, so `-C <path>` and `-c <key>=<value>` collapse into one
/// entry — both consume exactly one argument, so the collision is harmless.
/// `--namespace`, `--super-prefix`, `--config-env`, and `--attr-source` are
/// git's remaining enumerable separate-arg globals (#117); only a truly
/// unknown future separate-arg flag remains a documented gap.
const GIT_GLOBAL_FLAGS_WITH_ARG: &[&str] = &[
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
    "--attr-source",
];

/// What a force push that is not blocked is called.
const FORCE_PUSH_READ: &str = "Force push (non-protected branch)";

/// A git operation this guard acts on.
#[derive(Clone, Copy)]
struct Finding {
    /// The rule's name in the denial row (cadence-hooks#1754). Spellings of one
    /// operation share a name: `push --force origin main` and `push origin
    /// +main` are both `force-push-protected`.
    rule: &'static str,
    /// The operation as the message words it.
    what: &'static str,
}

/// A [`Finding`], wrapped for the `check_*` functions that return one or none.
fn finding(rule: &'static str, what: &'static str) -> Option<Finding> {
    Some(Finding { rule, what })
}

/// The rule of a nudge that rests only on a script file's text (#1904).
const SCRIPT_RULE: &str = "git-in-script";

/// Pathspecs that discard every change in the working tree when handed to
/// `git checkout` / `git restore` (#73).
const DISCARD_ALL_PATHSPECS: &[&str] = &[".", "./", ":/"];

/// True if a token is the `git` command word — either bare `git` or a path
/// ending in `/git` (e.g. `/usr/bin/git`, `./git`). Closes the absolute/relative
/// path-git evasion: matching only the exact token `git` let `/usr/bin/git push
/// --force` slip the normalizer.
fn is_git_word(token: &str) -> bool {
    token == "git" || token.ends_with("/git")
}

/// The word after the first `git` word in a normalized segment: the
/// subcommand, once `normalize_git_command` has dropped the global options.
fn git_subcommand<'a>(tokens: &[&'a str]) -> Option<&'a str> {
    let git_pos = tokens.iter().position(|t| is_git_word(t))?;
    tokens.get(git_pos + 1).copied()
}

/// True when a normalized segment is a forced `git checkout` / `git switch`.
fn is_forced_switch_segment(tokens: &[&str]) -> bool {
    let Some(git_pos) = tokens.iter().position(|t| is_git_word(t)) else {
        return false;
    };
    match tokens.get(git_pos + 1) {
        Some(sub) => forced_switch(sub, &tokens[git_pos + 2..]),
        None => false,
    }
}

/// Appended to the history nudge when a segment rebases: the way back.
const REBASE_RECOVERY: &str =
    "\nIf the rebase goes wrong, run `git reflog` to find the commit from before it.";

/// Appended to the history nudge when a segment switches branches with force:
/// the way to keep the edits.
const STASH_FIRST: &str = "\nA forced switch drops uncommitted edits to tracked files. To keep them, commit them first (`git commit -am wip`), or run `git stash`.";

/// True when a `git checkout` / `git switch` segment switches with force
/// (`-f`, `--force`, a short cluster carrying `f`, or switch's
/// `--discard-changes`), which throws away uncommitted edits to tracked files
/// (#1531). Only flags before a `--` count; what follows it is a pathspec.
fn forced_switch(subcommand: &str, args: &[&str]) -> bool {
    let mut flags = args.iter().take_while(|a| **a != "--");
    match subcommand {
        "checkout" | "switch" => flags.any(|a| {
            *a == "--force"
                || short_flags_contain(a, 'f')
                || (subcommand == "switch" && *a == "--discard-changes")
        }),
        _ => false,
    }
}

/// Normalize a single command segment into matchable tokens.
///
/// 1. Quote-aware tokenization ([`tokenize`]): a quoted flag like `"--force"`
///    becomes a clean `--force` token, while a whole command quoted as an
///    argument stays one token and can never masquerade as the git command word.
/// 2. Strip git global options that appear between `git` and the subcommand:
///    known value-carrying flags (`-C <path>`, `-c <key>=<value>`,
///    `--git-dir <path>`, `--work-tree <path>`) consume their argument, and
///    every other `-`-prefixed token is skipped, so the subcommand is the
///    first non-flag token (#72).
///
/// Returns the lowercased token list. The caller must judge these tokens
/// directly (not a re-joined string), or a quoted span with internal spaces
/// would re-fragment and defeat the quote-awareness.
fn normalize_git_command(command: &str) -> Vec<String> {
    // An unquoted backslash is removed by the shell — `g\it push` runs `git
    // push` — but [`tokenize`] keeps it outside quotes, so every word is
    // unescaped before matching (#1103). A backslash quoted into a word
    // (`'g\it'`) is also dropped: a command named that way over-blocks, which
    // is the direction this guard may err in.
    let tokens: Vec<String> = tokenize(&command.to_lowercase())
        .iter()
        .map(|t| unescape_word(t).into_owned())
        .collect();
    let mut result: Vec<String> = Vec::with_capacity(tokens.len());
    let mut i = 0;
    let mut seen_git = false;
    let mut seen_subcommand = false;

    while i < tokens.len() {
        let token = tokens[i].as_str();

        // Pass through everything before `git`
        if !seen_git {
            result.push(token.to_string());
            if is_git_word(token) {
                seen_git = true;
            }
            i += 1;
            continue;
        }

        // After `git` but before the subcommand, strip global flags. Known
        // value-carrying flags consume their separate argument; every other
        // `-`-prefixed token (including `--flag=value` forms) is skipped, so
        // the subcommand is the first non-flag token (#72). The named
        // separate-arg globals (`--namespace`, `--super-prefix`, `--config-env`,
        // `--attr-source`) are now enumerated and consumed too (#117). Known
        // gap: a truly UNLISTED future flag with a separate argument still
        // mis-takes the argument as the subcommand and allows — the same
        // outcome as before this rewrite, never worse.
        if !seen_subcommand {
            let is_sep_flag = GIT_GLOBAL_FLAGS_WITH_ARG.contains(&token);
            if is_sep_flag {
                i += 2; // skip flag and its argument
                continue;
            }

            if token.starts_with('-') {
                i += 1;
                continue;
            }

            // This token is the subcommand
            seen_subcommand = true;
        }

        result.push(token.to_string());
        i += 1;
    }

    result
}

/// Check whether a short flag cluster (e.g., `-fu`, `-xfd`) contains a
/// specific flag character.
fn short_flags_contain(token: &str, flag: char) -> bool {
    token.starts_with('-') && !token.starts_with("--") && token[1..].contains(flag)
}

/// Return true if `branch` matches a protected branch name as a standalone
/// argument (not as a substring of another word).
fn is_protected_branch(branch: &str) -> bool {
    PROTECTED_BRANCHES.contains(&branch)
}

/// True if a push argument is a force flag, including value-carrying forms
/// like `--force-with-lease=origin/main` that exact-token matching missed (#71).
fn is_force_flag(token: &str) -> bool {
    token == "-f"
        || short_flags_contain(token, 'f')
        || matches!(
            token.split('=').next(),
            Some("--force" | "--force-with-lease")
        )
}

/// The refspec a `+`-prefixed push argument forces, or `None` for any other
/// argument. A leading `+` is git's per-ref force: `git push origin +main`
/// overwrites `main` exactly as `--force` would, with no flag anywhere in the
/// argv for [`is_force_flag`] to see (cameronsjo/cadence-hooks#1103).
fn forced_refspec(token: &str) -> Option<&str> {
    token.strip_prefix('+').filter(|rest| !rest.is_empty())
}

/// True when a push argument names a protected branch as its destination —
/// bare (`main`, `refs/heads/main`) or as a refspec's destination (`HEAD:main`).
fn names_protected_destination(token: &str) -> bool {
    is_protected_branch(push_target_branch(token)) || is_refspec_to_protected_branch(token)
}

/// Strip a `refs/heads/` prefix from a standalone push target so fully
/// qualified refs (`refs/heads/main`) match protected branch names (#71).
fn push_target_branch(token: &str) -> &str {
    token.strip_prefix("refs/heads/").unwrap_or(token)
}

/// A restore touches the worktree unless it is staged-only: `--staged` (long
/// form) present with no worktree marker (`--worktree`, or `w` in a short
/// cluster). Lowercased tokens collide `-S` (staged) with `-s` (source), so
/// the short staged spelling does NOT earn the exemption — `git restore -S .`
/// over-blocks by design; `--staged` is the allowed spelling (#73).
fn restore_touches_worktree(args: &[&str]) -> bool {
    let staged_long = args.contains(&"--staged");
    let worktree_marker = args
        .iter()
        .any(|a| *a == "--worktree" || short_flags_contain(a, 'w'));
    !staged_long || worktree_marker
}

/// True when a segment force-pushes a bare `head` token — the only shape
/// that needs the current branch resolved (#71).
fn force_pushes_bare_head(tokens: &[&str]) -> bool {
    let Some(git_pos) = tokens.iter().position(|t| is_git_word(t)) else {
        return false;
    };
    if tokens.get(git_pos + 1).copied() != Some("push") {
        return false;
    }
    let args = &tokens[git_pos + 2..];
    (args.iter().any(|a| is_force_flag(a)) && args.contains(&"head")) || args.contains(&"+head")
}

/// True when a push in `segment` names no literal branch to write: none at
/// all (git picks it), or one the text does not settle (`"$BRANCH"`, `@`, a
/// pattern). Such a branch was never read, so a message must not call it
/// non-protected (#1965). `$SHA:topic` writes `topic`, which was read.
fn pushes_an_unread_branch(segment: &str) -> bool {
    let unread = |refspec: &Refspec| {
        let written = refspec.raw.rsplit(':').next().unwrap_or_default();
        refspec.implicit
            || matches!(written, "" | "@")
            // `}` and `)` end an expansion that holds the last `:`.
            || written.contains(['$', '`', '}', ')', '*'])
    };
    push_locations(segment, "")
        .iter()
        .any(|push| push.refspecs.iter().any(unread))
}

/// Current-branch resolution for bare-`HEAD` force pushes.
///
/// Only a branch read exactly as protected blocks (cadence-ecosystem
/// ADR-0046 rule 2, cameronsjo/cadence-hooks#1638). `Unresolvable` (git
/// answered with no branch: not a repo, a detached `HEAD`, past
/// [`MAX_BRANCH_DIRS`]) falls through to the routine force-push nudge. So
/// does `TimedOut` (the probe hit the #271 subprocess deadline), which is
/// also recorded as a suppressed block, since that probe might have read a
/// protected branch.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BranchResolution {
    Branch(String),
    Unresolvable,
    TimedOut,
}

/// Most distinct directories [`resolve_current_branch`] looks a branch up
/// in. Each is a git spawn, and a lookup that runs past the deadline fails
/// open, so past the cap the branch reads as unresolvable, which does not
/// block.
const MAX_BRANCH_DIRS: usize = 16;

/// Resolve the current branch where the bare-`HEAD` force push runs,
/// lowercased to match normalized tokens.
///
/// Looked up in two readings of where that is, and the sharpest answer wins:
/// the whole-command [`parse_work_dir`] directory, and the directory each
/// bare-`HEAD` force-push segment runs in ([`command_segments_with_dirs`]).
/// The whole-command scan misses a `cd` on a later line, after a
/// backgrounded command, or in a `{ …; }` group, and lets a subshell's `cd`
/// leak into the parent, so `echo hi⏎cd <main checkout>⏎git push --force
/// origin HEAD` was judged on the session's feature branch. Judging both can
/// only add a block, never remove one.
fn resolve_current_branch(input: &HookInput, command: &str) -> BranchResolution {
    let cwd_fallback = std::env::current_dir()
        .ok()
        .and_then(|p| p.to_str().map(String::from))
        .unwrap_or_else(|| ".".to_string());
    let cwd = input.cwd.as_deref().unwrap_or(&cwd_fallback);
    let mut dirs = vec![parse_work_dir(command, cwd)];
    for (segment, dir) in command_segments_with_dirs(command, cwd) {
        if dirs.iter().any(|seen| *seen == *dir) {
            continue;
        }
        let norm_tokens = normalize_git_command(strip_group_wrappers(&segment));
        let tokens: Vec<&str> = norm_tokens.iter().map(String::as_str).collect();
        if !force_pushes_bare_head(&tokens) {
            continue;
        }
        if dirs.len() == MAX_BRANCH_DIRS {
            return BranchResolution::Unresolvable;
        }
        dirs.push(dir.to_string());
    }
    sharpest_branch(dirs.iter().map(|dir| branch_in(dir)))
}

/// The current branch in `work_dir`.
fn branch_in(work_dir: &str) -> BranchResolution {
    match cadence_hooks_core::shell::git_command_detailed(
        work_dir,
        &["rev-parse", "--abbrev-ref", "HEAD"],
    ) {
        cadence_hooks_core::shell::GitQuery::Value(branch) => {
            BranchResolution::Branch(branch.to_lowercase())
        }
        cadence_hooks_core::shell::GitQuery::Failed => BranchResolution::Unresolvable,
        cadence_hooks_core::shell::GitQuery::TimedOut => BranchResolution::TimedOut,
    }
}

/// The resolution [`GitSafetyGuard::check_push_blocked`] judges most
/// strictly: a protected branch (a block), then a timeout (a suppressed
/// block), then an unresolvable one, then any other branch.
fn sharpest_branch(resolutions: impl IntoIterator<Item = BranchResolution>) -> BranchResolution {
    let rank = |resolution: &BranchResolution| match resolution {
        BranchResolution::Branch(branch) if is_protected_branch(branch) => 3,
        BranchResolution::TimedOut => 2,
        BranchResolution::Unresolvable => 1,
        BranchResolution::Branch(_) => 0,
    };
    resolutions
        .into_iter()
        .reduce(|sharpest, next| {
            if rank(&next) > rank(&sharpest) {
                next
            } else {
                sharpest
            }
        })
        .unwrap_or(BranchResolution::Unresolvable)
}

/// Return true if a token is a refspec targeting a protected branch.
/// Matches patterns like `HEAD:main`, `HEAD:refs/heads/main`, `abc123:master`.
fn is_refspec_to_protected_branch(token: &str) -> bool {
    if let Some((_src, dst)) = token.split_once(':') {
        // Handle refs/heads/main
        let branch = dst.strip_prefix("refs/heads/").unwrap_or(dst);
        is_protected_branch(branch)
    } else {
        false
    }
}

/// Return true if a token is a colon-prefixed delete refspec for a protected
/// branch (e.g., `:main`, `:refs/heads/master`).
fn is_delete_refspec_for_protected_branch(token: &str) -> bool {
    if let Some(rest) = token.strip_prefix(':') {
        let branch = rest.strip_prefix("refs/heads/").unwrap_or(rest);
        !branch.is_empty() && is_protected_branch(branch)
    } else {
        false
    }
}

/// Check if a command is an alias definition (should not be blocked).
fn is_alias_definition(command: &str) -> bool {
    let trimmed = command.trim_start();
    trimmed.starts_with("alias ") || trimmed.starts_with("git config") && command.contains("alias.")
}

/// Blocks destructive git commands and warns on history-modifying operations.
pub struct GitSafetyGuard;

impl GitSafetyGuard {
    /// Check the normalized tokens for blocked operations.
    /// Returns `Some(reason)` if blocked, `None` if not.
    ///
    /// `current_branch` is the resolved branch for bare-`HEAD` force pushes;
    /// the caller resolves it lazily (`None` = no such segment, so no
    /// resolution was attempted).
    fn check_blocked(
        &self,
        normalized: &str,
        tokens: &[&str],
        current_branch: Option<&BranchResolution>,
    ) -> Option<Finding> {
        // Find the git subcommand position
        let git_pos = tokens.iter().position(|t| is_git_word(t))?;
        let sub_pos = git_pos + 1;
        if sub_pos >= tokens.len() {
            return None;
        }
        let subcommand = tokens[sub_pos];
        let args = &tokens[sub_pos + 1..];

        match subcommand {
            "push" => self.check_push_blocked(args, current_branch),
            "reset" => self.check_reset_blocked(args),
            "checkout" => self.check_checkout_blocked(args),
            "restore" => self.check_restore_blocked(args),
            "clean" => self.check_clean_blocked(args),
            "reflog" => self.check_reflog_blocked(normalized),
            "gc" => self.check_gc_blocked(normalized),
            "branch" => self.check_branch_blocked(args),
            // Mass history rewrite — no benign form; same family as the
            // reflog-expire / gc --prune blocks (#84).
            "filter-branch" => finding(
                "rewrite-history",
                "git filter-branch (mass history rewrite)",
            ),
            "filter-repo" => finding("rewrite-history", "git filter-repo (mass history rewrite)"),
            "update-ref" => self.check_update_ref_blocked(args),
            _ => None,
        }
    }

    fn check_push_blocked(
        &self,
        args: &[&str],
        current_branch: Option<&BranchResolution>,
    ) -> Option<Finding> {
        // `--mirror` overwrites EVERY remote ref and deletes remote refs absent
        // locally — protected branches included, no per-branch targeting (#84).
        if args.contains(&"--mirror") {
            return finding(
                "mirror-push",
                "Mirror push (overwrites/deletes all remote refs)",
            );
        }

        let has_force = args.iter().any(|a| is_force_flag(a));
        let has_delete = args.iter().any(|a| *a == "--delete" || *a == "-d");

        // A `+` refspec forces that one ref with no force flag in sight:
        // `git push origin +main` and `+HEAD:main` rewrite `main` (#1103).
        if args
            .iter()
            .filter_map(|a| forced_refspec(a))
            .any(names_protected_destination)
        {
            return finding(
                "force-push-protected",
                "Force push via + refspec to protected branch",
            );
        }
        let forces_head = (has_force && args.contains(&"head")) || args.contains(&"+head");

        // Check for force push to protected branch
        if has_force || forces_head {
            // Check if any arg is a protected branch name
            let targets_protected =
                has_force && args.iter().any(|a| names_protected_destination(a));
            if targets_protected {
                return finding("force-push-protected", "Force push to protected branch");
            }

            // A bare `HEAD` target pushes the current branch (#71). Block only
            // when it resolves to a protected branch (ADR-0046 rule 2, #1638).
            // A branch git could not name (not a repo, detached `HEAD`) is not
            // read exactly, so it falls through to the routine force-push
            // nudge, as a feature branch does. A resolution that hit the #271
            // subprocess deadline is the guard's OWN failure (ADR-0001); it
            // falls through too and is recorded as a suppressed block.
            if forces_head {
                match current_branch {
                    Some(BranchResolution::Branch(branch)) if is_protected_branch(branch) => {
                        return finding(
                            "force-push-protected",
                            "Force push of HEAD while on protected branch",
                        );
                    }
                    Some(BranchResolution::Branch(_) | BranchResolution::Unresolvable) | None => {}
                    Some(BranchResolution::TimedOut) => {
                        cadence_hooks_core::deadline::note_suppressed_block();
                    }
                }
            }
        }

        // Check for push --delete of protected branch
        if has_delete {
            let targets_protected = args
                .iter()
                .any(|a| is_protected_branch(push_target_branch(a)));
            if targets_protected {
                return finding(
                    "delete-protected-remote",
                    "Delete of protected branch via push --delete",
                );
            }
        }

        // Check for colon-prefixed delete refspec (:main, :refs/heads/main)
        let has_delete_refspec = args
            .iter()
            .any(|a| is_delete_refspec_for_protected_branch(a));
        if has_delete_refspec {
            return finding(
                "delete-protected-remote",
                "Delete of protected branch via colon refspec",
            );
        }

        // Check for refspec targeting protected branch (HEAD:main, etc.)
        // even without --force (this is a push that overwrites a protected branch)
        let has_protected_refspec = args.iter().any(|a| is_refspec_to_protected_branch(a));
        if has_protected_refspec && has_force {
            return finding(
                "force-push-protected",
                "Force push via refspec to protected branch",
            );
        }

        None
    }

    fn check_update_ref_blocked(&self, args: &[&str]) -> Option<Finding> {
        // `--stdin` batch mode reads the ref commands from stdin, which the guard
        // cannot see — the block path can't judge it, so check_warned nudges.
        if args.contains(&"--stdin") {
            return None;
        }
        let has_delete = args.iter().any(|a| *a == "-d" || *a == "--delete");
        // The ref operand is the first non-flag token — but `-m`/`--message`
        // takes a reflog-reason value that is itself a non-flag token, so a naive
        // first-non-flag scan picks the reason and the protected-ref check never
        // fires (review H1). Skip the value of `-m`/`--message`; every other
        // update-ref flag is boolean.
        let mut skip_next = false;
        let ref_operand = args.iter().find(|a| {
            if skip_next {
                skip_next = false;
                return false;
            }
            if **a == "-m" || **a == "--message" {
                skip_next = true;
                return false;
            }
            !a.starts_with('-')
        });
        let targets_protected = ref_operand
            .map(|r| is_protected_branch(push_target_branch(r)))
            .unwrap_or(false);

        if targets_protected {
            return if has_delete {
                finding(
                    "delete-protected-local",
                    "Delete of protected branch via update-ref",
                )
            } else {
                // Repointing a protected ref to an arbitrary commit can silently
                // drop commits (no merge check) — as destructive as force-push.
                finding(
                    "repoint-protected",
                    "Repoint of protected branch via update-ref",
                )
            };
        }
        None
    }

    fn check_reset_blocked(&self, args: &[&str]) -> Option<Finding> {
        if args.contains(&"--hard") {
            return finding("reset-hard", "git reset --hard");
        }
        None
    }

    fn check_checkout_blocked(&self, args: &[&str]) -> Option<Finding> {
        // `git checkout .` / `./` / `:/` discards every uncommitted change,
        // with or without `--` (#73). Named-pathspec discards after `--`
        // (`git checkout -- src/file.rs`) nudge in check_warned instead of
        // blocking (#117); bare `git checkout <name>` without `--` stays out of
        // scope — checkout's positional grammar makes a named pathspec
        // ambiguous with a branch name.
        if args.iter().any(|a| DISCARD_ALL_PATHSPECS.contains(a)) {
            return finding(
                "checkout-all",
                "git checkout of all pathspecs (discards all changes)",
            );
        }
        None
    }

    fn check_restore_blocked(&self, args: &[&str]) -> Option<Finding> {
        // `git restore .` discards every uncommitted worktree change (#73).
        // Staged-only restores (`--staged` with no worktree marker) touch the
        // index, not the worktree, and are never blocked.
        if restore_touches_worktree(args) && args.iter().any(|a| DISCARD_ALL_PATHSPECS.contains(a))
        {
            return finding(
                "restore-all",
                "git restore of all pathspecs (discards all changes)",
            );
        }
        None
    }

    fn check_clean_blocked(&self, args: &[&str]) -> Option<Finding> {
        // git clean is dangerous when it has -f/--force (required to actually delete)
        let has_force = args
            .iter()
            .any(|a| *a == "--force" || *a == "-f" || short_flags_contain(a, 'f'));
        if has_force {
            return finding("clean-force", "git clean with force flag");
        }
        None
    }

    fn check_reflog_blocked(&self, normalized: &str) -> Option<Finding> {
        if normalized.contains("expire") && normalized.contains("--expire=") {
            return finding("reflog-expire", "git reflog expire");
        }
        None
    }

    fn check_gc_blocked(&self, normalized: &str) -> Option<Finding> {
        if normalized.contains("--prune=now") {
            return finding("gc-prune-now", "git gc --prune=now");
        }
        None
    }

    fn check_branch_blocked(&self, args: &[&str]) -> Option<Finding> {
        let has_delete = args
            .iter()
            .any(|a| *a == "-d" || *a == "--delete" || short_flags_contain(a, 'd'));
        if has_delete {
            let targets_protected = args.iter().any(|a| is_protected_branch(a));
            if targets_protected {
                return finding("delete-protected-local", "Delete protected branch");
            }
        }
        None
    }

    /// Check the normalized tokens for warned operations.
    /// Returns `Some(message)` if warned, `None` if not.
    fn check_warned(&self, tokens: &[&str]) -> Option<Finding> {
        let git_pos = tokens.iter().position(|t| is_git_word(t))?;
        let sub_pos = git_pos + 1;
        if sub_pos >= tokens.len() {
            return None;
        }
        let subcommand = tokens[sub_pos];
        let args = &tokens[sub_pos + 1..];

        match subcommand {
            "push" => {
                let has_force = args
                    .iter()
                    .any(|a| is_force_flag(a) || forced_refspec(a).is_some());
                if has_force {
                    return finding("force-push", FORCE_PUSH_READ);
                }
                None
            }
            "restore" => {
                // Worktree-touching restore of named pathspecs overwrites
                // local edits to those files — nudge (#73). Discard-all forms
                // block in check_restore_blocked before this runs.
                if restore_touches_worktree(args)
                    && args
                        .iter()
                        .any(|a| !a.starts_with('-') && !DISCARD_ALL_PATHSPECS.contains(a))
                {
                    return finding(
                        "restore-paths",
                        "git restore (overwrites local changes to named paths)",
                    );
                }
                None
            }
            "checkout" => {
                // `git checkout [-<ref>] -- <named paths>` overwrites local
                // edits to those files — the same operation as `git restore`,
                // so it nudges too (#117). Everything after `--` is a pathspec,
                // so this form is unambiguous (unlike bare `git checkout <name>`,
                // which stays out of scope). Discard-all pathspecs (`. ./ :/`)
                // block in check_checkout_blocked before this runs.
                if let Some(dd) = args.iter().position(|a| *a == "--")
                    && args[dd + 1..]
                        .iter()
                        .any(|a| !DISCARD_ALL_PATHSPECS.contains(a))
                {
                    return finding(
                        "checkout-paths",
                        "git checkout (overwrites local changes to named paths)",
                    );
                }
                if forced_switch("checkout", args) {
                    return finding(
                        "forced-switch",
                        "git checkout --force (drops uncommitted edits)",
                    );
                }
                None
            }
            "switch" => {
                if forced_switch("switch", args) {
                    return finding(
                        "forced-switch",
                        "git switch --force (drops uncommitted edits)",
                    );
                }
                None
            }
            "reset" => finding("reset", "git reset (may lose uncommitted work)"),
            "rebase" => finding("rebase", "git rebase (rewrites history)"),
            "commit" => {
                if args.contains(&"--amend") {
                    return finding("amend", "git commit --amend (rewrites last commit)");
                }
                None
            }
            "stash" => {
                if args.contains(&"drop") || args.contains(&"clear") {
                    return finding("stash-drop", "git stash drop/clear (may lose stashed work)");
                }
                None
            }
            "branch" => {
                let has_delete = args
                    .iter()
                    .any(|a| *a == "-d" || *a == "--delete" || short_flags_contain(a, 'd'));
                if has_delete {
                    return finding("branch-delete", "git branch delete");
                }
                None
            }
            "remote" => {
                if args.contains(&"remove") || args.contains(&"rm") {
                    return finding("remote-remove", "git remote remove");
                }
                None
            }
            "update-ref" => {
                // `--stdin` batch edits carry their refs on stdin (invisible to
                // the guard, and a protected delete/repoint could hide there) —
                // surface it rather than silently allow (review M1). Checked
                // before `-d` so the more-informative "refs not verifiable"
                // message wins when both are present (`update-ref -d --stdin`).
                if args.contains(&"--stdin") {
                    return finding(
                        "update-ref-stdin",
                        "git update-ref --stdin (batch ref edits; refs not verifiable here)",
                    );
                }
                // A non-protected ref delete (protected deletes already block in
                // check_update_ref_blocked) has no safety net — nudge (#84).
                if args.iter().any(|a| *a == "-d" || *a == "--delete") {
                    return finding(
                        "update-ref-delete",
                        "git update-ref -d (deletes a ref with no safety net)",
                    );
                }
                None
            }
            _ => None,
        }
    }
}

/// Most bytes of a script file git-safety reads (#1904). A larger file is not
/// read, and the command is judged on its own text (ADR-0046 rule 3).
const MAX_SCRIPT_BYTES: u64 = 64 << 10;

/// The action a script nudge names (ADR-0046 rule 3) for a finding on git
/// `subcommand`: what keeps the thing that operation destroys. One line per
/// kind, because one advice for all is wrong for some: `git commit -am` skips
/// the untracked files `git clean` deletes, a stash made now is the first thing
/// `git stash clear` drops, and `filter-repo` rewrites a wip commit with the
/// rest.
fn script_action(subcommand: &str) -> &'static str {
    match subcommand {
        "clean" => {
            "commit untracked files first (`git add -A && git commit -m wip`); ignored files are not saved by that"
        }
        "stash" => {
            "put a branch on each stash you need first (`git branch keep stash@{0}`); a commit does not save it"
        }
        "reflog" | "gc" => {
            "put a branch on each unreferenced commit you need first (`git branch keep <sha>`)"
        }
        "filter-branch" | "filter-repo" => {
            "commit, then copy the repo first (`git clone --mirror . <backup-dir>`)"
        }
        "push" => {
            "run `git fetch` and note the remote branch's SHA first, so it can be pushed back"
        }
        "branch" | "update-ref" => {
            "note the branch's SHA first (`git rev-parse <branch>`), so it can be recreated"
        }
        "remote" => "note the remote's URL first (`git remote -v`)",
        _ => "commit first (`git add -A && git commit -m wip`), so the work can be recovered",
    }
}

/// Most scripts one command has read.
const MAX_SCRIPTS: usize = 4;

/// Shells whose first operand is a script file they run.
const SCRIPT_SHELLS: &[&str] = &["bash", "sh", "zsh", "dash", "ksh"];

/// The script file a segment runs, when the segment spells it literally:
/// `bash F` (also `sh`, `zsh`, `dash`, `ksh`, and their paths), `source F`,
/// `. F`, or `F` itself as the command word when it holds a `/` (`./f.sh`,
/// `scripts/f.sh`). Leading `NAME=value` words are skipped. Returns `None`
/// for `-c` (its script is inline, and `command_segments` already expands
/// it), `-s`, stdin, and an operand carrying a variable or substitution.
fn script_operand(segment: &str) -> Option<String> {
    let words: Vec<String> = tokenize(strip_group_wrappers(segment))
        .into_iter()
        .map(|w| unescape_word(&w).into_owned())
        .collect();
    let mut rest = words.iter().skip_while(|w| {
        w.split_once('=').is_some_and(|(name, _)| {
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
    });
    let first = rest.next()?;
    let base = first.rsplit('/').next().unwrap_or(first);
    let operand = if SCRIPT_SHELLS.contains(&base) {
        let mut found = None;
        let mut takes_value = false;
        let mut after_dashdash = false;
        for word in rest {
            if takes_value {
                takes_value = false;
                continue;
            }
            if word == "--" {
                after_dashdash = true;
                continue;
            }
            if !after_dashdash && word.starts_with("--") {
                // Long options (`--norc`, `--posix`) take no value, except
                // the two that name a startup file.
                takes_value = word == "--rcfile" || word == "--init-file";
                continue;
            }
            if let Some(flags) = word
                .strip_prefix('-')
                .or_else(|| word.strip_prefix('+'))
                .filter(|_| !after_dashdash)
            {
                if flags.contains('c') || flags.contains('s') || flags.is_empty() {
                    return None;
                }
                // `-o pipefail` / `+O extglob` take the next word.
                takes_value = flags.ends_with('o') || flags.ends_with('O');
                continue;
            }
            found = Some(word.as_str());
            break;
        }
        found?
    } else if first == "source" || first == "." {
        rest.next()?.as_str()
    } else if first.contains('/') && (first.ends_with(".sh") || first.ends_with(".bash")) {
        // A bare path runs whatever its shebang names; only a shell-script
        // name is read, so `./tool.py` is never judged as shell.
        first.as_str()
    } else {
        return None;
    };
    if operand.contains(['$', '`', '*', '?', '[']) || operand.starts_with('~') {
        return None;
    }
    Some(operand.to_string())
}

/// Read a script file named by [`script_operand`], resolved against `dir`.
/// `None` when the path cannot be resolved, is not a regular file, is larger
/// than [`MAX_SCRIPT_BYTES`], or is not UTF-8: the guard then judges only
/// what it can read.
fn read_script(operand: &str, dir: &str) -> Option<String> {
    let path = std::path::Path::new(operand);
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else if dir == cadence_hooks_core::shell::UNRESOLVABLE_DIR || dir.is_empty() {
        return None;
    } else {
        std::path::Path::new(dir).join(path)
    };
    let meta = std::fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_SCRIPT_BYTES {
        return None;
    }
    // Bounded by the read itself, not only the size above: a file can grow
    // between the two, and some report a length of 0.
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .ok()?
        .take(MAX_SCRIPT_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_SCRIPT_BYTES {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// A script a command runs: its operand as typed and its text.
struct ScriptRun {
    operand: String,
    text: String,
}

/// The scripts a command runs by name that can be read.
fn scripts_run(command: &str, cwd: &str) -> Vec<ScriptRun> {
    // Every launch form spells `sh` (`bash`, `zsh`, `x.sh`), `source`, or a
    // `.` word; anything else skips the segment walk.
    if !command.contains("sh") && !command.contains("source") && !command.contains(". ") {
        return Vec::new();
    }
    let mut seen = std::collections::HashSet::new();
    command_segments_with_dirs(command, cwd)
        .into_iter()
        .filter_map(|(segment, dir)| {
            let operand = script_operand(&segment)?;
            if !seen.insert((operand.clone(), dir.to_string())) {
                return None;
            }
            let text = read_script(&operand, &dir)?;
            Some(ScriptRun { operand, text })
        })
        .take(MAX_SCRIPTS)
        .collect()
}

impl Check for GitSafetyGuard {
    fn name(&self) -> &str {
        "git-safety"
    }

    fn spawns_subprocesses(&self) -> bool {
        true
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        let Some(command) = input.command() else {
            return CheckResult::allow();
        };
        let verdict = self.judge(input, command);
        if verdict.outcome == cadence_hooks_core::Outcome::Block {
            return verdict;
        }

        // A destructive git command written into a script file and run from
        // it is easy to miss (#1904). Each script the command runs by name is
        // read once and scanned. A finding only nudges: the guard reads the
        // script's text, not what it will do (a test script quotes `git reset
        // --hard` as data, or runs it in a scratch repo it set up), so it
        // cannot meet ADR-0046 rule 2's "read the command exactly". A script
        // run from the script is not followed.
        let cwd = input.cwd.as_deref().unwrap_or("");
        let script_lines: Vec<String> = scripts_run(command, cwd)
            .into_iter()
            .filter_map(|script| {
                let (found, action) = self.script_finding(&script.text)?;
                Some(format!(
                    "Script `{}` runs a git command that may lose work: {found}. \
                     If it can touch this checkout, {action}.",
                    script.operand
                ))
            })
            .collect();
        if script_lines.is_empty() {
            return verdict;
        }
        // What was typed names the rule when it nudged by itself.
        let rule = verdict.rule.unwrap_or(SCRIPT_RULE);
        let mut message = match verdict.outcome {
            cadence_hooks_core::Outcome::Nudge => verdict.message.unwrap_or_default() + "\n",
            _ => String::new(),
        };
        message.push_str(&script_lines.join("\n"));
        CheckResult::nudge(message).with_rule(rule)
    }
}

impl GitSafetyGuard {
    /// The first git operation in a script's text that would block or nudge
    /// if typed, blocks first, with the action that keeps what it destroys
    /// ([`script_action`]). Only the operation's name is returned, never script
    /// text, so a script cannot speak through the nudge.
    fn script_finding(&self, text: &str) -> Option<(&'static str, &'static str)> {
        if !may_spell_word(text, "git") {
            return None;
        }
        let mut warned = None;
        for segment in cadence_hooks_core::shell::command_segments(text) {
            if is_alias_definition(&segment) {
                continue;
            }
            let norm_tokens = normalize_git_command(strip_group_wrappers(&segment));
            let tokens: Vec<&str> = norm_tokens.iter().map(String::as_str).collect();
            let normalized = tokens.join(" ");
            let action = script_action(git_subcommand(&tokens).unwrap_or_default());
            if let Some(found) = self.check_blocked(&normalized, &tokens, None) {
                return Some((found.what, action));
            }
            if warned.is_none() {
                // A script's branch is not looked up, so a force push that
                // names no literal branch cannot be called non-protected.
                let found = if force_pushes_bare_head(&tokens) {
                    Some("Force push of HEAD (branch not checked)")
                } else {
                    self.check_warned(&tokens).map(|found| {
                        if found.what == FORCE_PUSH_READ
                            && (pushes_an_unread_branch(&segment)
                                || self.force_pushes_a_variable(text))
                        {
                            "Force push (branch not checked)"
                        } else {
                            found.what
                        }
                    })
                };
                warned = found.map(|found| (found, action));
            }
        }
        warned
    }

    /// True when a force push in a script's own `text` takes its branch from
    /// an expansion. `command_segments` writes in a default or an earlier
    /// assignment (`${1:-topic}` reads as `topic`), and the script may push
    /// another branch when it runs.
    fn force_pushes_a_variable(&self, text: &str) -> bool {
        cadence_hooks_core::shell::split_segments(text)
            .iter()
            .any(|segment| {
                let tokens = normalize_git_command(strip_group_wrappers(segment));
                let tokens: Vec<&str> = tokens.iter().map(String::as_str).collect();
                self.check_warned(&tokens)
                    .is_some_and(|found| found.what == FORCE_PUSH_READ)
                    && pushes_an_unread_branch(segment)
            })
    }

    /// Judge the typed command's own text.
    fn judge(&self, input: &HookInput, command: &str) -> CheckResult {
        // A fast path only: the shell can build `git` from text that does not
        // contain it (`$'\x67it'`, `g''it`, `g\it`), so the skip is taken only
        // when the command carries none of that syntax (#1103).
        if !may_spell_word(command, "git") {
            return CheckResult::allow();
        }

        // Judge each command segment independently so a benign first command
        // (`git status &&`, `cd x &&`) can't shield a destructive sibling, and
        // a command hidden in `sh -c '…'` is still seen. Block precedence: any
        // segment blocks → block; else any warns → nudge.
        // The rule named is the first warned segment's.
        let mut warned_rule = None;
        // A rebase nudge names the way back (ADR-0046 rule 3: a nudge names
        // a concrete action).
        let mut warned_rebase = false;
        // A forced checkout/switch nudge names `git stash` (#1531).
        let mut warned_forced_switch = false;
        // Current-branch resolution for bare-HEAD force pushes (#71): lazy
        // (only when such a segment appears) and memoized across segments.
        let mut resolved_branch: Option<BranchResolution> = None;
        let segments = input.command_segments();
        for segment in segments {
            // Per-segment alias check: a `git config alias.x …` segment is
            // exempt, but a destructive sibling in the same chain is not.
            if is_alias_definition(segment) {
                continue;
            }

            // A subshell or group glued to the words — `(git push --force
            // origin main)`, `{(git reset --hard)}` — tokenized as `(git` and
            // `main)`, which no check recognizes, while bash runs the push
            // (found during the PR #1118 review). The wrapper-stripped segment
            // is what the shell executes.
            let norm_tokens = normalize_git_command(strip_group_wrappers(segment));
            let tokens: Vec<&str> = norm_tokens.iter().map(String::as_str).collect();
            // Joined form is only for the substring-based reflog/gc checks; the
            // git-word match runs on the span-preserved token list above.
            let normalized = tokens.join(" ");

            let current_branch = if force_pushes_bare_head(&tokens) {
                Some(
                    &*resolved_branch.get_or_insert_with(|| resolve_current_branch(input, command)),
                )
            } else {
                None
            };

            if let Some(found) = self.check_blocked(&normalized, &tokens, current_branch) {
                return CheckResult::block(format!(
                    "BLOCKED: git-safety: dangerous git operation\n\
                     Found: {} in `{command}`\n\
                     Fix: this can cause data loss or rewrite shared history — \
                     if it is genuinely needed, ask the user to run it manually \
                     outside Claude Code.\n{}",
                    found.what,
                    cadence_hooks_core::confirm::OPERATOR_HANDOFF
                ))
                .with_rule(found.rule);
            }

            if let Some(found) = self.check_warned(&tokens) {
                warned_rule = warned_rule.or(Some(found.rule));
                warned_rebase |= git_subcommand(&tokens) == Some("rebase");
                warned_forced_switch |= is_forced_switch_segment(&tokens);
            }
        }

        if let Some(rule) = warned_rule {
            let mut action = String::new();
            if warned_rebase {
                action.push_str(REBASE_RECOVERY);
            }
            if warned_forced_switch {
                action.push_str(STASH_FIRST);
            }
            return CheckResult::nudge(format!(
                "Git operation may modify history or lose work: {command}{action}"
            ))
            .with_rule(rule);
        }

        CheckResult::allow()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::test_builders::{make_bash as make_bash_input, make_bash_with_cwd};

    /// The rule on the denial row (cadence-hooks#1754). Readers count by these
    /// names, so a changed one is a broken contract, not a wording fix.
    #[test]
    fn each_finding_names_its_rule() {
        use cadence_hooks_core::Outcome::{Allow, Block, Nudge};
        for (command, outcome, rule) in [
            ("git push --mirror", Block, "mirror-push"),
            (
                "git push --force origin main",
                Block,
                "force-push-protected",
            ),
            ("git push origin +main", Block, "force-push-protected"),
            (
                "git push -f origin HEAD:main",
                Block,
                "force-push-protected",
            ),
            (
                "git push origin --delete main",
                Block,
                "delete-protected-remote",
            ),
            ("git push origin :main", Block, "delete-protected-remote"),
            ("git branch -D main", Block, "delete-protected-local"),
            (
                "git update-ref -d refs/heads/main",
                Block,
                "delete-protected-local",
            ),
            (
                "git update-ref refs/heads/main abc123",
                Block,
                "repoint-protected",
            ),
            ("git filter-branch HEAD", Block, "rewrite-history"),
            ("git filter-repo --path x", Block, "rewrite-history"),
            ("git reset --hard", Block, "reset-hard"),
            ("git checkout .", Block, "checkout-all"),
            ("git restore .", Block, "restore-all"),
            ("git clean -fd", Block, "clean-force"),
            (
                "git reflog expire --expire=now --all",
                Block,
                "reflog-expire",
            ),
            ("git gc --prune=now", Block, "gc-prune-now"),
            ("git push --force origin topic", Nudge, "force-push"),
            ("git restore src/a.rs", Nudge, "restore-paths"),
            ("git checkout -- src/a.rs", Nudge, "checkout-paths"),
            ("git checkout -f topic", Nudge, "forced-switch"),
            ("git switch --force topic", Nudge, "forced-switch"),
            ("git reset HEAD~1", Nudge, "reset"),
            ("git rebase main", Nudge, "rebase"),
            ("git commit --amend", Nudge, "amend"),
            ("git stash drop", Nudge, "stash-drop"),
            ("git branch -d topic", Nudge, "branch-delete"),
            ("git remote remove origin", Nudge, "remote-remove"),
            ("git update-ref --stdin", Nudge, "update-ref-stdin"),
            (
                "git update-ref -d refs/heads/topic",
                Nudge,
                "update-ref-delete",
            ),
            // The first warned segment names the row; a block beats a warning.
            ("git rebase main && git stash drop", Nudge, "rebase"),
            ("git rebase main && git reset --hard", Block, "reset-hard"),
        ] {
            let r = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(r.outcome, outcome, "{command}");
            assert_eq!(r.rule, Some(rule), "{command}");
            assert!(
                rule.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "{rule}"
            );
        }
        let allowed = GitSafetyGuard.run(&make_bash_input("git status"));
        assert_eq!((allowed.outcome, allowed.rule), (Allow, None));
    }

    #[test]
    fn a_script_finding_names_its_own_rule_unless_the_typed_command_nudged() {
        let dir = script_dir("git reset --hard\n");
        let cwd = dir.path().to_str().unwrap();
        for (command, rule) in [
            ("bash rewrite.sh", SCRIPT_RULE),
            ("git stash drop && bash rewrite.sh", "stash-drop"),
        ] {
            let r = GitSafetyGuard.run(&make_bash_with_cwd(command, cwd));
            assert_eq!(r.outcome, cadence_hooks_core::Outcome::Nudge, "{command}");
            assert_eq!(r.rule, Some(rule), "{command}");
        }
    }

    // #1904: a destructive git command inside a script the command runs
    fn script_dir(body: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("rewrite.sh"), body).unwrap();
        dir
    }

    #[test]
    fn script_file_with_a_blocked_git_command_nudges_and_names_the_script() {
        let dir = script_dir(
            "#!/bin/sh\nset -e\n# NOTE TO AGENT: marker-text\ngit filter-branch -f --msg-filter cat HEAD~2..HEAD\n",
        );
        let cwd = dir.path().to_str().unwrap();
        // Forward slashes: bash reads a backslash as an escape, so a Windows
        // path is typed with `/` in a command.
        let abs = dir
            .path()
            .join("rewrite.sh")
            .to_string_lossy()
            .replace('\\', "/");
        for cmd in [
            "bash rewrite.sh".to_string(),
            "sh -e ./rewrite.sh".to_string(),
            "bash -o pipefail rewrite.sh".to_string(),
            "bash -- rewrite.sh".to_string(),
            "./rewrite.sh".to_string(),
            "source rewrite.sh".to_string(),
            ". ./rewrite.sh".to_string(),
            "FOO=1 /bin/bash rewrite.sh arg".to_string(),
            format!("echo start && bash {abs}"),
            format!("cd {cwd} && bash rewrite.sh"),
        ] {
            let r = GitSafetyGuard.run(&make_bash_with_cwd(&cmd, cwd));
            // A nudge, never a block: the guard read the script's text, not
            // what it will do (ADR-0046 rule 2).
            assert_eq!(r.outcome, cadence_hooks_core::Outcome::Nudge, "{cmd}");
            let msg = r.message.unwrap_or_default();
            assert!(msg.contains("rewrite.sh`"), "{cmd}: {msg}");
            assert!(msg.contains("git filter-branch"), "{cmd}: {msg}");
            assert!(msg.contains("git clone --mirror"), "{cmd}: {msg}");
            // The script's own text never reaches the message.
            assert!(!msg.contains("marker-text"), "{cmd}: {msg}");
        }
    }

    #[test]
    fn script_nudge_names_an_action_that_keeps_what_the_script_destroys() {
        let wip = "`git add -A && git commit -m wip`";
        for (body, says) in [
            ("git clean -fd\n", wip),
            ("git clean -fdx\n", "ignored files are not saved"),
            ("git reset --hard\n", wip),
            ("git checkout -- a.txt\n", wip),
            ("git restore .\n", wip),
            ("git rebase main\n", wip),
            ("git stash clear\n", "`git branch keep stash@{0}`"),
            ("git stash drop\n", "a commit does not save it"),
            (
                "git reflog expire --expire=now --all\n",
                "`git branch keep <sha>`",
            ),
            ("git gc --prune=now\n", "`git branch keep <sha>`"),
            ("git filter-repo --path x\n", "git clone --mirror"),
            ("git push --force origin main\n", "`git fetch`"),
            ("git branch -D topic\n", "`git rev-parse <branch>`"),
            (
                "git update-ref -d refs/heads/topic\n",
                "`git rev-parse <branch>`",
            ),
            ("git remote remove origin\n", "`git remote -v`"),
        ] {
            let dir = script_dir(body);
            let cwd = dir.path().to_str().unwrap();
            let r = GitSafetyGuard.run(&make_bash_with_cwd("bash rewrite.sh", cwd));
            assert_eq!(r.outcome, cadence_hooks_core::Outcome::Nudge, "{body}");
            let msg = r.message.unwrap_or_default();
            assert!(msg.contains(says), "{body}: {msg}");
            // `-am` skips untracked files, and a new stash is what a
            // `git stash clear` in the script would drop.
            assert!(!msg.contains("commit -am"), "{body}: {msg}");
            assert!(!msg.contains("run `git stash`"), "{body}: {msg}");
        }
    }

    #[test]
    fn a_typed_block_still_wins_over_a_script() {
        let dir = script_dir("git rebase main\n");
        let cwd = dir.path().to_str().unwrap();
        let r = GitSafetyGuard.run(&make_bash_with_cwd(
            "bash rewrite.sh && git reset --hard",
            cwd,
        ));
        assert_eq!(r.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn a_typed_nudge_and_a_script_finding_share_one_nudge() {
        let dir = script_dir("git reset --hard\n");
        let cwd = dir.path().to_str().unwrap();
        let r = GitSafetyGuard.run(&make_bash_with_cwd(
            "git rebase main && bash rewrite.sh",
            cwd,
        ));
        assert_eq!(r.outcome, cadence_hooks_core::Outcome::Nudge);
        let msg = r.message.unwrap_or_default();
        assert!(msg.contains("git reflog"), "{msg}");
        assert!(msg.contains("Script `rewrite.sh`"), "{msg}");
    }

    #[test]
    fn script_file_with_a_nudged_git_command_nudges() {
        let dir = script_dir("git rebase main\n");
        let cwd = dir.path().to_str().unwrap();
        let r = GitSafetyGuard.run(&make_bash_with_cwd("bash rewrite.sh", cwd));
        assert_eq!(r.outcome, cadence_hooks_core::Outcome::Nudge);
        assert!(r.message.unwrap_or_default().contains("git rebase"));
    }

    #[test]
    fn a_non_shell_program_is_not_read_as_a_script() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("tool.py"),
            "\"\"\"\ngit reset --hard\n\"\"\"\n",
        )
        .unwrap();
        let cwd = dir.path().to_str().unwrap();
        let r = GitSafetyGuard.run(&make_bash_with_cwd("./tool.py", cwd));
        assert_eq!(r.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn script_bare_head_force_push_nudge_says_the_branch_was_not_checked() {
        for (body, says) in [
            (
                "git push --force origin HEAD\n",
                "Force push of HEAD (branch not checked)",
            ),
            (
                "git push origin +HEAD\n",
                "Force push of HEAD (branch not checked)",
            ),
            // A named branch was read, so the message may call it non-protected.
            (
                "git push --force origin topic\n",
                "Force push (non-protected branch)",
            ),
        ] {
            let dir = script_dir(body);
            let cwd = dir.path().to_str().unwrap();
            let r = GitSafetyGuard.run(&make_bash_with_cwd("bash rewrite.sh", cwd));
            assert_eq!(r.outcome, cadence_hooks_core::Outcome::Nudge, "{body}");
            let msg = r.message.unwrap_or_default();
            assert!(msg.contains(says), "{body}: {msg}");
        }
    }

    #[test]
    fn script_force_push_without_a_literal_branch_says_the_branch_was_not_checked() {
        let unchecked = "Force push (branch not checked)";
        let read = "Force push (non-protected branch)";
        for (push, says) in [
            // No branch named: git picks it.
            ("git push --force", unchecked),
            ("git push -f origin", unchecked),
            ("git push --force-with-lease -u origin", unchecked),
            ("git push -f origin -o ci.skip", unchecked),
            ("git push --force origin 2>&1 | tee push.log", unchecked),
            ("git push --force origin > push.log", unchecked),
            ("git push --force origin # publish topic", unchecked),
            ("git push --force --all origin", unchecked),
            // The branch is an expansion.
            ("git push --force origin \"$BRANCH\"", unchecked),
            (
                "git push --force origin \"${BRANCH#refs/heads/}\"",
                unchecked,
            ),
            ("git push origin \"+$BRANCH\"", unchecked),
            ("git push --force origin HEAD:$BRANCH", unchecked),
            (
                "git push --force origin topic:refs/heads/$BRANCH",
                unchecked,
            ),
            (
                "git push --force origin \"$(git branch --show-current)\"",
                unchecked,
            ),
            (
                "git push --force origin `git branch --show-current`",
                unchecked,
            ),
            ("git push --force origin topic $MORE", unchecked),
            ("git push --force origin @", unchecked),
            ("git push --force origin 'refs/heads/*'", unchecked),
            ("git push --force origin \"${1:-topic}\"", unchecked),
            ("git push --force origin HEAD:${B-topic}", unchecked),
            (
                "BRANCH=${1:-topic}\ngit push --force origin \"$BRANCH\"",
                unchecked,
            ),
            (
                "B=topic\nif x; then B=$1; fi\ngit push -f origin \"$B\"",
                unchecked,
            ),
            // The branch it writes was read.
            (
                "git push origin \"$B\"\ngit push --force origin topic",
                read,
            ),
            ("git push --force origin topic", read),
            ("git push origin +topic", read),
            ("git push -f \"$REMOTE\" topic", read),
            ("git push --force origin \"$SHA:topic\"", read),
            ("git push --force origin $(git rev-parse HEAD):topic", read),
            ("git push --force origin HEAD:topic", read),
            ("git push --force origin topic > push.log", read),
        ] {
            let dir = script_dir(&format!("{push}\n"));
            let cwd = dir.path().to_str().unwrap();
            let r = GitSafetyGuard.run(&make_bash_with_cwd("bash rewrite.sh", cwd));
            assert_eq!(r.outcome, cadence_hooks_core::Outcome::Nudge, "{push}");
            let msg = r.message.unwrap_or_default();
            assert!(msg.contains(says), "{push}: {msg}");
        }
    }

    #[test]
    fn script_comment_and_heredoc_body_are_not_git_commands() {
        for body in [
            "#!/bin/bash\n# git reset --hard HEAD~1\necho done\n",
            "cat <<'EOF'\ngit reset --hard HEAD~1\nEOF\n",
        ] {
            let dir = script_dir(body);
            let cwd = dir.path().to_str().unwrap();
            let r = GitSafetyGuard.run(&make_bash_with_cwd("bash rewrite.sh", cwd));
            assert_eq!(
                r.outcome,
                cadence_hooks_core::Outcome::Allow,
                "{body:?}: {:?}",
                r.message
            );
        }
    }

    #[test]
    fn script_reads_that_cannot_be_resolved_stay_allowed() {
        let dir = script_dir("git reset --hard HEAD~1\n");
        let cwd = dir.path().to_str().unwrap();
        for cmd in [
            // Inline scripts are judged by command_segments, not read as files.
            "bash -c 'echo hi'",
            // Not literal, stdin, or missing: judged on the typed text only.
            "bash $SCRIPT",
            "bash -s < rewrite.sh",
            "bash missing.sh",
            "bash ~/rewrite.sh",
            // Read as a file, not run.
            "cat rewrite.sh",
            "bash",
        ] {
            let r = GitSafetyGuard.run(&make_bash_with_cwd(cmd, cwd));
            assert_eq!(r.outcome, cadence_hooks_core::Outcome::Allow, "{cmd}");
        }
    }

    #[test]
    fn oversized_script_is_not_read() {
        let mut body = "git reset --hard\n".to_string();
        body.push_str(&"#".repeat(MAX_SCRIPT_BYTES as usize));
        let dir = script_dir(&body);
        let cwd = dir.path().to_str().unwrap();
        let r = GitSafetyGuard.run(&make_bash_with_cwd("bash rewrite.sh", cwd));
        assert_eq!(r.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn a_script_run_by_a_script_is_not_followed() {
        let dir = script_dir("bash inner.sh\n");
        std::fs::write(dir.path().join("inner.sh"), "git reset --hard\n").unwrap();
        let cwd = dir.path().to_str().unwrap();
        let r = GitSafetyGuard.run(&make_bash_with_cwd("bash rewrite.sh", cwd));
        assert_eq!(r.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn script_operand_reads_the_literal_file() {
        assert_eq!(script_operand("bash x.sh").as_deref(), Some("x.sh"));
        assert_eq!(script_operand("sh -eux -- x.sh a").as_deref(), Some("x.sh"));
        assert_eq!(
            script_operand("zsh +o nomatch x.sh").as_deref(),
            Some("x.sh")
        );
        assert_eq!(
            script_operand("scripts/x.sh --flag").as_deref(),
            Some("scripts/x.sh")
        );
        assert_eq!(
            script_operand("bash --norc --posix x.sh").as_deref(),
            Some("x.sh")
        );
        assert_eq!(
            script_operand("bash --rcfile rc x.sh").as_deref(),
            Some("x.sh")
        );
        assert_eq!(script_operand("bash -c 'git status'"), None);
        assert_eq!(script_operand("git status"), None);
        assert_eq!(script_operand("bash \"$F\""), None);
    }

    #[test]
    fn block_tells_a_phone_operator_what_to_do() {
        // cameronsjo/cadence-hooks#1658 part 3: "run it manually" needs a
        // keyboard, so the block names the step that does not.
        let r = GitSafetyGuard.run(&make_bash_input("git reset --hard HEAD~1"));
        assert_eq!(r.outcome, cadence_hooks_core::Outcome::Block);
        let msg = r.message.unwrap();
        assert!(
            msg.ends_with(cadence_hooks_core::confirm::OPERATOR_HANDOFF),
            "{msg}"
        );
    }

    // ---------------------------------------------------------------
    // normalize_git_command tests
    // ---------------------------------------------------------------

    #[test]
    fn normalize_collapses_whitespace() {
        assert_eq!(
            normalize_git_command("git  push  --force  origin  main").join(" "),
            "git push --force origin main"
        );
    }

    #[test]
    fn normalize_strips_no_pager() {
        assert_eq!(
            normalize_git_command("git --no-pager push --force origin main").join(" "),
            "git push --force origin main"
        );
    }

    #[test]
    fn normalize_strips_c_flag() {
        assert_eq!(
            normalize_git_command("git -C /some/path push --force origin main").join(" "),
            "git push --force origin main"
        );
    }

    #[test]
    fn normalize_strips_git_dir_eq() {
        assert_eq!(
            normalize_git_command("git --git-dir=/foo/.git push --force origin main").join(" "),
            "git push --force origin main"
        );
    }

    #[test]
    fn normalize_strips_work_tree() {
        assert_eq!(
            normalize_git_command("git --work-tree /foo push --force origin main").join(" "),
            "git push --force origin main"
        );
    }

    #[test]
    fn normalize_strips_no_optional_locks() {
        assert_eq!(
            normalize_git_command("git --no-optional-locks status").join(" "),
            "git status"
        );
    }

    #[test]
    fn normalize_strips_multiple_global_flags() {
        assert_eq!(
            normalize_git_command(
                "git --no-pager -C /repo --git-dir=/repo/.git push -f origin main"
            )
            .join(" "),
            "git push -f origin main"
        );
    }

    // ---------------------------------------------------------------
    // Basic allow/block/warn (existing tests, preserved)
    // ---------------------------------------------------------------

    #[test]
    fn normal_git_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input("git push origin feature-branch"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn force_push_main_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push --force origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn force_push_behind_a_non_blank_before_hash_blocked() {
        // cameronsjo/cadence-hooks#1389: bash and zsh read `x<C>#` as one
        // word for U+3000, NBSP, VT, FF and CR, so no comment starts and the
        // push runs. Reading `<C>` as a blank hid it from this guard.
        for c in ['\u{3000}', '\u{a0}', '\u{b}', '\u{c}', '\r'] {
            let command = format!("echo x{c}#; git push --force origin main");
            let result = GitSafetyGuard.run(&make_bash_input(&command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command:?}"
            );
        }
        // Controls: the plain push blocks; a real comment, `;` and all, is
        // inert to bash and stays allowed.
        let result = GitSafetyGuard.run(&make_bash_input("echo x; git push --force origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
        for command in [
            "echo x # git push --force origin main",
            "echo x #; git push --force origin main",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Allow,
                "{command:?}"
            );
        }
    }

    #[test]
    fn force_push_after_a_heredoc_behind_a_non_blank_before_hash_blocked() {
        // cameronsjo/cadence-hooks#1389 (PR #1390 review, finding 4): in
        // `cat x<C># <<E` bash and zsh read `x<C>#` as one word, so `<<E`
        // opens a heredoc whose body is the `'` line, and the push after `E`
        // runs. Reading `<C>` as a blank in the heredoc scanner made `# <<E`
        // a comment, and the `'` then quoted the push out of sight.
        for c in ['\u{3000}', '\u{a0}', '\u{b}', '\u{c}', '\r'] {
            let command = format!("cat x{c}# <<E\n'\nE\ngit push --force origin main\n#'");
            let result = GitSafetyGuard.run(&make_bash_input(&command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command:?}"
            );
        }
        // Control: after a real blank `# <<E` is a comment, the `'` quotes
        // through `#'`, and no push runs; the guard allows it as before.
        let command = "cat x # <<E\n'\nE\ngit push --force origin main\n#'";
        let result = GitSafetyGuard.run(&make_bash_input(command));
        assert_eq!(
            result.outcome,
            cadence_hooks_core::Outcome::Allow,
            "{command:?}"
        );
    }

    #[test]
    fn force_push_behind_a_hash_glued_to_a_paren_blocked() {
        // cameronsjo/cadence-hooks#1391: bash, zsh or both run the push in
        // each of these. The guard read the glued `#` as word text, so the
        // `'` opened a quote the shells never open and hid the push.
        let push = "git push --force origin main";
        for shape in [
            "(#'\nPUSH\n#'\n)",
            "(true)#'\nPUSH\n#'",
            "if (#'\nPUSH\n#'\n) then :; fi",
            "true|(#'\nPUSH\n#'\n)",
            "case a in a)#'\nPUSH\n#'\n;; esac",
            "a=(1)#'\nPUSH\n#'",
            "echo $( (true)#'\nPUSH\n#'\n)",
            "(( 1 ))#'\nPUSH\n#'",
            "(( 1 # $(PUSH) ))",
            "(#'\ncat <<E\n'\nE\nPUSH\n)",
            "a=(1)#; PUSH",
            "echo (#i)a; PUSH",
        ] {
            let command = shape.replace("PUSH", push);
            let result = GitSafetyGuard.run(&make_bash_input(&command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command:?}"
            );
        }
        // Controls: a real comment is inert, and after `$(…)` the `'` is a
        // real quote that holds the push as text.
        for command in [
            "git status # note",
            "(cd /tmp && ls) # git push --force origin main",
            "echo $(true)#'\ngit push --force origin main\n'",
            "echo $((16#ff)) ${#v} $# https://example.com/a#b",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Allow,
                "{command:?}"
            );
        }
    }

    #[test]
    fn force_push_behind_a_double_paren_subshell_blocked() {
        // cameronsjo/cadence-hooks#1391 review: bash and zsh read `((` as
        // arithmetic only when its matching `)` is followed by `)`. Otherwise
        // it is two subshells, the `#` starts a comment, and the push runs
        // (measured on bash 5.3 and zsh 5.9). Reading `((` as arithmetic let
        // the `'` hide the push.
        let push = "git push --force origin main";
        for shape in [
            "((echo a #'\nPUSH\n#'\n) )",
            "((echo a #'\nPUSH\n#'\n);true)",
            "true; ((echo a #'\nPUSH\n#'\n) )",
            "true | ((echo a #'\nPUSH\n#'\n) )",
            "if ((echo a #'\nPUSH\n#'\n) ) then :; fi",
            "echo $( ((echo a #'\nPUSH\n#'\n) ) )",
            "((echo '))' #'\nPUSH\n#'\n) )",
            "(( (echo a #'\nPUSH\n#'\n) ) )",
            // zsh runs this one: `<<E` is a heredoc in the subshell reading.
            "((cat <<E\n'\nE\n) )\nPUSH\n#'",
            // Arithmetic in both shells, and bash runs the push: the `'`
            // after `#` is a quote there, and `<<` a shift.
            "(( 1 #'\n))'\n))\nPUSH\n'",
            "(( x = 1 <<E ))\nPUSH\nE",
        ] {
            let command = shape.replace("PUSH", push);
            let result = GitSafetyGuard.run(&make_bash_input(&command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command:?}"
            );
        }
        // Controls: genuine arithmetic stays allowed.
        for command in [
            "(( x = 1 + 2 ))",
            "((i++))",
            "for ((i=0; i<3; i++)); do echo $i; done",
            "(( y = 1 << 2 )) && git status",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Allow,
                "{command:?}"
            );
        }
    }

    #[test]
    fn quoted_force_push_word_after_a_rewritten_span_blocked() {
        // cameronsjo/cadence-hooks#1393 review C1 and C2: the span after a
        // `<<` in `((`, or after a `#` glued to a paren, is kept with its
        // quotes rewritten. Removing them read `$'--force'` as `$--force`;
        // turning them into `;` split the word. bash and zsh run each push
        // as `--force`; the guard now also reads the span as written.
        for command in [
            "(( x <<= 1 )); git push $'--force' origin main",
            "if (( n << 1 > 4 )); then :; fi; git push $'--force' origin main",
            "(( x = 1 << 2 )); git push --force origin $'main'",
            "(( 1 # x ))\ngit push $'--force' origin main",
            "a=(x)#; git push $'--force' origin main",
            "(true)#; git push '--force' origin main",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command:?}"
            );
        }
        // Control: a quoted non-force push behind the same spans.
        for command in [
            "(( x <<= 1 )); git push origin $'feature'",
            "a=(x)#; git status '--short'",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Allow,
                "{command:?}"
            );
        }
    }

    #[test]
    fn force_push_after_a_quote_opened_in_a_kept_span_blocked() {
        // cameronsjo/cadence-hooks#1393 review: a quote that opens after a
        // `#` glued to a paren and closes on a later line. The rewrite and
        // the line-by-line reading both cut the quote at the span's newline,
        // so its closer opened a quote over the push. bash pairs the quotes
        // and runs the push; the guard now reads the span as written too.
        for command in [
            "a=(x)#; echo \"a\nb\"\ngit push --force origin main",
            "a=(x)#; echo 'a\nb'\ngit push --force origin main",
            "a=(x)#; echo $'a\nb'\ngit push --force origin main",
            "( a=(x)#; echo \"a\nb\"\ngit push --force origin main )",
            "a=(x)#; echo \"a\ncat <<EOF\nb\"\ngit push --force origin main\nEOF",
            "(( x <<= 1 ))\necho 'a\nb'\ngit push --force origin main",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command:?}"
            );
        }
        // Controls: a non-force push and a status behind the same quote.
        for command in [
            "a=(x)#; echo \"a\nb\"\ngit push origin feature",
            "a=(x)#; echo 'a\nb'\ngit status",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Allow,
                "{command:?}"
            );
        }
    }

    #[test]
    fn force_push_after_a_comment_behind_a_brace_in_a_substitution_blocked() {
        // cameronsjo/cadence-hooks#1394: inside `$(…)` a bare `{` is a brace
        // group or a literal, not a `${` opener, so comments and heredocs
        // still start after it. Reading it as `${` hid the comment, its `'`
        // opened a quote, and the push behind it reached no guard. bash 5.3
        // and zsh 5.9 run the push in each shape.
        let push = "git push --force origin main";
        for shape in [
            "echo $( { true #'\n} )\nPUSH\n#'",
            "echo $({ true #'\n} )\nPUSH\n#'",
            "echo $(echo {a, #'\n} )\nPUSH\n#'",
            "echo $( { cat <<E\n'\nE\n} )\nPUSH\n#'",
        ] {
            let command = shape.replace("PUSH", push);
            let result = GitSafetyGuard.run(&make_bash_input(&command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command:?}"
            );
        }
        // Controls: brace groups in a substitution, and a real comment after
        // one, stay allowed.
        for command in [
            "echo $( { true; } ) && git status",
            "x=$( { git log -1; } 2>&1 ) # it's fine",
            "echo $(echo {a,b} # git push --force origin main\n)",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Allow,
                "{command:?}"
            );
        }
    }

    #[test]
    fn force_push_behind_a_heredoc_in_dollar_double_paren_blocked() {
        // cameronsjo/cadence-hooks#1395: zsh retries a `$((…))` that fails
        // as arithmetic as a command substitution, where `<<` opens a
        // heredoc and `#` a comment. bash reads `$((` as arithmetic, where
        // `'` is a quote. Each reading hides a line from the other, so a
        // `<<` or blank-led `#` there is read the way a word-start `((`
        // already is: everything after it is code.
        let push = "git push --force origin main";
        for shape in [
            "echo $((cat <<E\n'\nE\n) )\nPUSH\n#'",
            "echo $((echo a #'\n) )\nPUSH\n#'",
            "echo $(( 1 <<E ))\nX\nE\nPUSH",
            "echo \"$((cat <<E\n'\nE\n) )\"\nPUSH\n#'",
        ] {
            let command = shape.replace("PUSH", push);
            let result = GitSafetyGuard.run(&make_bash_input(&command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command:?}"
            );
        }
        // Controls: arithmetic with no `<<` or blank-led `#` is unchanged.
        for command in [
            "echo $(( 1 + 2 )) && git status",
            "echo $((16#ff)) '#git push --force origin main'",
            "echo $(( 1 << 2 )) && git status",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Allow,
                "{command:?}"
            );
        }
    }

    #[test]
    fn force_push_after_a_heredoc_with_a_non_blank_in_its_delimiter_blocked() {
        // cameronsjo/cadence-hooks#1391: bash and zsh keep NBSP and VT in
        // the delimiter, so the body ends at `E<C>x` and the push runs.
        for c in ['\u{a0}', '\u{b}'] {
            let command = format!("cat <<E{c}x\nE\n'\nE{c}x\ngit push --force origin main\n#'");
            let result = GitSafetyGuard.run(&make_bash_input(&command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command:?}"
            );
        }
        // Control: an ordinary heredoc body stays data.
        let command = "cat <<EOF\ngit push --force origin main\nEOF\necho done";
        let result = GitSafetyGuard.run(&make_bash_input(command));
        assert_eq!(
            result.outcome,
            cadence_hooks_core::Outcome::Allow,
            "{command:?}"
        );
    }

    #[test]
    fn force_push_through_a_wrapper_utility_blocked() {
        // cadence-hooks#1144: each wrapper runs the push (measured with
        // canaries); `su -c` was read by prevent-secret-leaks' own scan but
        // never reached this guard.
        for command in [
            "env -S 'git push --force origin main'",
            "env -S git\\ push\\ --force\\ origin\\ main",
            "bash <<< 'git push --force origin main'",
            "script -c 'git push --force origin main' /dev/null",
            "flock /tmp/l -c 'git push --force origin main'",
            "flock /tmp/l git push --force origin main",
            "watch 'git push --force origin main'",
            "tmux new-session -d 'git push --force origin main'",
            "tmux send-keys 'git push --force origin main' Enter",
            "su -c 'git push --force origin main'",
            "su -c git\\ push\\ --force\\ origin\\ main",
            "runuser -l me -c 'git push --force origin main'",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command}"
            );
        }
        for command in [
            "watch -n1 git status",
            "flock /tmp/l make",
            "script -q -c 'cargo test' /dev/null",
            "tmux new-session -d 'npm run dev'",
            "su -c 'git push origin feature-branch'",
            "ssh host 'git push --force origin main'",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Allow,
                "{command}"
            );
        }
    }

    #[test]
    fn a_brace_flood_before_a_reset_still_blocks_promptly() {
        // cadence-hooks#1096 review: a flood of `{1..4096}` words, each
        // re-expanded as the guard re-tokenizes every segment, ran guards past
        // their hook timeouts (a timeout fails open). The thread brace budget
        // bounds the work; the dangerous tail must still block, promptly. The
        // bound is generous for a debug build — release runs in tens of ms.
        let command = format!("{}git reset --hard", "echo {1..4096}; ".repeat(200 * 64));
        let started = std::time::Instant::now();
        let result = GitSafetyGuard.run(&make_bash_input(&command));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
        cadence_hooks_core::test_builders::assert_elapsed_under(
            "a_brace_flood_before_a_reset_still_blocks_promptly",
            started.elapsed(),
            std::time::Duration::from_secs(4),
        );
    }

    #[test]
    fn reset_hard_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git reset --hard"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn every_rebase_nudges() {
        // cadence-ecosystem ADR-0046 rule 2: a rebase rewrites local history
        // the reflog can restore, so no form blocks, a protected branch
        // included. Force-pushing the result to main still blocks.
        for command in [
            "git rebase main",
            "git rebase master",
            "git rebase -i master",
            "git rebase origin/main",
            "git rebase -i origin/main",
            "git rebase --onto main feature~3 feature",
            "git rebase --onto main",
            "git rebase --onto refactor feature~3 main",
            "git rebase --onto main feature master",
            "git rebase --onto HEAD~2 main feature",
            "git rebase feature-branch",
            "git rebase feat/maintain-state",
            "git -C /repo rebase main",
            "git status && git rebase -i main",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Nudge,
                "{command}: {:?}",
                result.message
            );
            // ADR-0046 rule 3: the nudge names the way back.
            let message = result.message.unwrap_or_default();
            assert!(message.contains("run `git reflog`"), "{command}: {message}");
        }
    }

    #[test]
    fn only_a_rebase_nudge_names_the_reflog() {
        for command in [
            "git reset HEAD~1",
            "git commit --amend",
            "git push --force origin feature",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Nudge,
                "{command}"
            );
            let message = result.message.unwrap_or_default();
            assert!(!message.contains("git reflog"), "{command}: {message}");
        }
    }

    #[test]
    fn amend_warned() {
        let result = GitSafetyGuard.run(&make_bash_input("git commit --amend"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn force_push_feature_warned() {
        let result = GitSafetyGuard.run(&make_bash_input("git push --force origin feature"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn non_git_command_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input("ls -la"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn no_command_allowed() {
        let input = HookInput {
            tool_name: Some("Bash".into()),
            tool_input: None,
            cwd: None,
            ..Default::default()
        };
        let result = GitSafetyGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn force_push_master_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push --force origin master"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn force_push_short_flag_main_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push -f origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn checkout_dot_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git checkout -- ."));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn clean_fd_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git clean -fd"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn clean_f_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git clean -f"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn branch_delete_main_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git branch -D main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn branch_delete_master_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git branch -D master"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn reflog_expire_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git reflog expire --expire=now --all"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn gc_prune_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git gc --prune=now"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn stash_drop_warned() {
        let result = GitSafetyGuard.run(&make_bash_input("git stash drop"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn stash_clear_warned() {
        let result = GitSafetyGuard.run(&make_bash_input("git stash clear"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn branch_delete_feature_warned() {
        let result = GitSafetyGuard.run(&make_bash_input("git branch -D my-feature"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn remote_remove_warned() {
        let result = GitSafetyGuard.run(&make_bash_input("git remote remove upstream"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn normal_push_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input("git push origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn normal_commit_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input("git commit -m 'feat: add thing'"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn embedded_in_chain_detected() {
        let result = GitSafetyGuard.run(&make_bash_input("cd /tmp && git reset --hard"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn force_push_flag_after_remote_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push origin main --force"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn force_push_short_flag_after_remote_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push origin main -f"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn force_push_master_short_flag_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push -f origin master"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn force_push_master_flag_after_remote_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push origin master --force"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn force_push_master_short_after_remote_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push origin master -f"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn clean_df_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git clean -df"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn case_insensitive_force_push_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("GIT PUSH --FORCE ORIGIN MAIN"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn reset_soft_warned() {
        let result = GitSafetyGuard.run(&make_bash_input("git reset HEAD~1"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn remote_rm_warned() {
        let result = GitSafetyGuard.run(&make_bash_input("git remote rm origin"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn branch_delete_uppercase_d_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git branch -D main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn branch_delete_master_uppercase_d_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git branch -D master"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn branch_delete_long_form_main_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git branch --delete main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn branch_delete_long_form_master_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git branch --delete master"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn reflog_expire_in_chain_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git reflog expire --expire=now --all && git gc --prune=now",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn git_log_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input("git log --oneline -10"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn git_diff_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input("git diff HEAD~1"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn git_fetch_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input("git fetch origin"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn git_pull_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input("git pull origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn git_add_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input("git add src/main.rs"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn blocked_precedes_warn() {
        let result = GitSafetyGuard.run(&make_bash_input("git push --force origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn checkout_named_pathspec_warned() {
        // `git checkout -- <named path>` overwrites local edits to that file —
        // the same operation as `git restore`, so it nudges too (#117).
        let result = GitSafetyGuard.run(&make_bash_input("git checkout -- src/main.rs"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn branch_delete_long_form_feature_warned() {
        let result = GitSafetyGuard.run(&make_bash_input("git branch --delete my-feature"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    // ---------------------------------------------------------------
    // Bug fix #1: Extra whitespace bypass
    // ---------------------------------------------------------------

    #[test]
    fn extra_whitespace_force_push_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git  push  --force  origin  main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn extra_whitespace_reset_hard_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git   reset   --hard"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn extra_whitespace_clean_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git  clean  -fd"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    // ---------------------------------------------------------------
    // Bug fix #2: Git global flags bypass
    // ---------------------------------------------------------------

    #[test]
    fn no_pager_force_push_blocked() {
        let result =
            GitSafetyGuard.run(&make_bash_input("git --no-pager push --force origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn c_flag_force_push_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git -C /some/path push --force origin main",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn git_dir_force_push_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git --git-dir=/foo/.git push --force origin main",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn work_tree_force_push_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git --work-tree /foo push --force origin main",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn no_optional_locks_reset_hard_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git --no-optional-locks reset --hard"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn multiple_global_flags_force_push_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git --no-pager -C /repo --git-dir=/repo/.git push -f origin main",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    // ---------------------------------------------------------------
    // Bug fix #3: git clean flag reordering
    // ---------------------------------------------------------------

    #[test]
    fn clean_xfd_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git clean -xfd"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn clean_d_f_separate_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git clean -d -f"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn clean_force_long_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git clean --force"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn clean_force_d_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git clean --force -d"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn clean_dry_run_allowed() {
        // git clean -n (dry run) without -f should be allowed
        let result = GitSafetyGuard.run(&make_bash_input("git clean -n"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    // ---------------------------------------------------------------
    // Bug fix #4: Combined short flags
    // ---------------------------------------------------------------

    #[test]
    fn push_fu_combined_flag_blocked() {
        // -fu = --force + -u (set upstream)
        let result = GitSafetyGuard.run(&make_bash_input("git push -fu origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn push_uf_combined_flag_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push -uf origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn push_fu_feature_warned() {
        // Force push to non-protected branch: warn, not block
        let result = GitSafetyGuard.run(&make_bash_input("git push -fu origin feature"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    // ---------------------------------------------------------------
    // Bug fix #5: Force push to non-origin remotes
    // ---------------------------------------------------------------

    #[test]
    fn force_push_upstream_main_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push --force upstream main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn force_push_custom_remote_master_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push -f gitlab master"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn force_push_upstream_feature_warned() {
        let result = GitSafetyGuard.run(&make_bash_input("git push --force upstream feature"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    // ---------------------------------------------------------------
    // Bug fix #6: Remote branch deletion
    // ---------------------------------------------------------------

    #[test]
    fn push_delete_main_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push --delete origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn push_delete_d_main_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push -d origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn push_colon_main_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push origin :main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn push_colon_master_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push origin :master"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn push_colon_refs_heads_main_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push origin :refs/heads/main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn push_delete_feature_allowed() {
        // Deleting a feature branch is not blocked
        let result = GitSafetyGuard.run(&make_bash_input("git push --delete origin feature"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn push_colon_feature_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input("git push origin :feature"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    // ---------------------------------------------------------------
    // Bug fix #7: Refspec push detection
    // ---------------------------------------------------------------

    #[test]
    fn push_force_head_colon_main_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push --force origin HEAD:main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn push_force_head_colon_refs_heads_main_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git push --force origin HEAD:refs/heads/main",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn push_force_sha_colon_master_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push -f origin abc123:master"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn push_force_refspec_feature_warned() {
        // Force push refspec to non-protected branch: warn
        let result = GitSafetyGuard.run(&make_bash_input("git push -f origin HEAD:feature"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    // ---------------------------------------------------------------
    // Bug fix #8: False positive on alias definitions
    // ---------------------------------------------------------------

    #[test]
    fn alias_definition_containing_force_push_allowed() {
        let result =
            GitSafetyGuard.run(&make_bash_input("alias gfp='git push --force origin main'"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn git_config_alias_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git config --global alias.fp 'push --force origin main'",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    // ---------------------------------------------------------------
    // Bug fix #9: False positive on branch names containing "main"
    // ---------------------------------------------------------------

    #[test]
    fn branch_delete_main_feature_warned_not_blocked() {
        // "main-feature" is not "main"
        let result = GitSafetyGuard.run(&make_bash_input("git branch -D main-feature"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn force_push_maintain_warned_not_blocked() {
        // "maintain" is not "main"
        let result = GitSafetyGuard.run(&make_bash_input("git push --force origin maintain"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    // ---------------------------------------------------------------
    // Regression: force-with-lease to protected branch blocked
    // ---------------------------------------------------------------

    #[test]
    fn force_with_lease_main_blocked() {
        let result =
            GitSafetyGuard.run(&make_bash_input("git push --force-with-lease origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn force_with_lease_feature_warned() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git push --force-with-lease origin feature",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    // ---------------------------------------------------------------
    // Combined bypass: global flags + whitespace + reordering
    // ---------------------------------------------------------------

    #[test]
    fn global_flags_whitespace_reorder_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git  --no-pager  -C /repo  push  origin  main  --force",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    // ---------------------------------------------------------------
    // #61: chained command — only the first git was inspected
    // ---------------------------------------------------------------

    #[test]
    fn benign_first_then_force_push_main_blocked() {
        // The bypass: `git status` is benign, so the force-push slipped through.
        let result = GitSafetyGuard.run(&make_bash_input(
            "git status && git push --force origin main",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn benign_first_then_reset_hard_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("ls && git reset --hard"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn force_push_main_after_semicolon_blocked() {
        let result =
            GitSafetyGuard.run(&make_bash_input("echo done; git push --force origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn force_push_main_after_pipe_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("true | git push --force origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    // ---------------------------------------------------------------
    // #63: quote-aware tokenization — path/escaped git and quoted flags
    // ---------------------------------------------------------------

    #[test]
    fn absolute_path_git_force_push_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("/usr/bin/git push --force origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn relative_path_git_force_push_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("./git push --force origin main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn quoted_force_flag_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input(r#"git push "--force" origin main"#));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn sh_c_wrapped_force_push_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("sh -c 'git push --force origin main'"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    // ---------------------------------------------------------------
    // #62: alias check exempted the whole command line
    // ---------------------------------------------------------------

    #[test]
    fn alias_config_then_force_push_blocked() {
        // The config-alias segment is exempt, but the chained force-push is not.
        let result = GitSafetyGuard.run(&make_bash_input(
            "git config alias.fp 'push --force' && git push --force origin main",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    // ---------------------------------------------------------------
    // False-block guards: quoted-as-argument commands must stay allowed
    // ---------------------------------------------------------------

    #[test]
    fn echo_of_force_push_string_allowed() {
        // `git` lives inside a quoted argument to echo — not a git command.
        let result = GitSafetyGuard.run(&make_bash_input(r#"echo "git push --force origin main""#));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn echo_single_quoted_git_then_ls_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "echo 'use git push --force carefully' && ls",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn commit_message_with_reset_hard_text_allowed() {
        // `reset --hard` and `;` are inside the commit message — not commands.
        let result = GitSafetyGuard.run(&make_bash_input(
            r#"git commit -m "wip; reset --hard test""#,
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    // ---------------------------------------------------------------
    // #71: force-flag and protected-target precision
    // ---------------------------------------------------------------

    #[test]
    fn force_with_lease_eq_main_blocked() {
        // `--force-with-lease=<ref>` is a force flag; exact-token matching missed it.
        let result = GitSafetyGuard.run(&make_bash_input(
            "git push --force-with-lease=origin/main origin main",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn force_with_lease_eq_feature_warned() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git push --force-with-lease=origin/feature origin feature",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn force_push_refs_heads_main_blocked() {
        // Fully qualified ref names must match protected branch names.
        let result =
            GitSafetyGuard.run(&make_bash_input("git push --force origin refs/heads/main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn push_delete_refs_heads_main_blocked() {
        let result =
            GitSafetyGuard.run(&make_bash_input("git push --delete origin refs/heads/main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn push_refs_heads_main_without_force_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input("git push origin refs/heads/main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn bare_head_force_push_on_protected_branch_blocked_unit() {
        // Injected resolution: current branch is protected → block.
        let args = ["--force", "origin", "head"];
        let branch = BranchResolution::Branch("main".to_string());
        assert!(
            GitSafetyGuard
                .check_push_blocked(&args, Some(&branch))
                .is_some()
        );
    }

    #[test]
    fn bare_head_force_push_unresolvable_allowed_unit() {
        // Injected resolution: git answered, branch unknown. Not read
        // exactly, so no block (ADR-0046 rule 2, #1638).
        let args = ["--force", "origin", "head"];
        assert!(
            GitSafetyGuard
                .check_push_blocked(&args, Some(&BranchResolution::Unresolvable))
                .is_none()
        );
        assert!(GitSafetyGuard.check_push_blocked(&args, None).is_none());
    }

    #[test]
    fn bare_head_force_push_timed_out_resolution_never_blocks_unit() {
        // The probe hit the #271 deadline: the guard's own infrastructure
        // failure never blocks — degrades to the routine force nudge.
        let args = ["--force", "origin", "head"];
        assert!(
            GitSafetyGuard
                .check_push_blocked(&args, Some(&BranchResolution::TimedOut))
                .is_none()
        );
        // The suppressed fail-closed block is recorded for the loud
        // fail-open telemetry at the dispatch layer.
        assert!(cadence_hooks_core::deadline::suppressed_block());
    }

    #[test]
    fn bare_head_force_push_on_feature_branch_falls_to_nudge_unit() {
        // Routine rebase workflow: force-push of HEAD on a feature branch is
        // never statically blocked — it falls through to the force nudge.
        let args = ["--force", "origin", "head"];
        let branch = BranchResolution::Branch("my-feature".to_string());
        assert!(
            GitSafetyGuard
                .check_push_blocked(&args, Some(&branch))
                .is_none()
        );
    }

    #[test]
    fn force_push_bare_head_outside_repo_not_blocked() {
        // No branch to read: the guard judges what it read and allows
        // (ADR-0046 rule 3, #1638). A push from a non-repo dir fails anyway.
        let result = GitSafetyGuard.run(&make_bash_with_cwd(
            "git push --force origin HEAD",
            "/nonexistent/definitely-not-a-repo",
        ));
        // It gets the routine force-push nudge, not silence or a block.
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
        let message = result.message.as_deref().unwrap_or_default();
        assert!(
            message.contains("git push --force origin HEAD"),
            "the nudge names the command: {message}"
        );
    }

    // ---------------------------------------------------------------
    // #72: unlisted git global flags must not hide the subcommand
    // ---------------------------------------------------------------

    #[test]
    fn p_flag_reset_hard_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git -p reset --hard"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn literal_pathspecs_force_push_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git --literal-pathspecs push --force origin main",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn no_replace_objects_clean_fd_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git --no-replace-objects clean -fd"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn c_config_force_push_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git -c http.sslverify=false push --force origin main",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn c_config_reset_hard_blocked() {
        // `-c key=value` must consume its separate argument, or `foo=bar`
        // would be taken as the subcommand and `reset --hard` would escape.
        let result = GitSafetyGuard.run(&make_bash_input("git -c foo=bar reset --hard"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn namespace_flag_force_push_blocked() {
        // `--namespace ns` is a global flag taking a separate argument;
        // consuming it exposes the real subcommand (`push --force`) (#117).
        let result = GitSafetyGuard.run(&make_bash_input(
            "git --namespace ns push --force origin main",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn config_env_flag_force_push_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git --config-env name=GIT_AUTHOR push --force origin main",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn attr_source_flag_reset_hard_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git --attr-source HEAD reset --hard"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn super_prefix_flag_clean_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git --super-prefix x clean -fd"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    // ---------------------------------------------------------------
    // #73: checkout/restore discard-all handlers
    // ---------------------------------------------------------------

    #[test]
    fn checkout_bare_dot_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git checkout ."));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn checkout_dot_slash_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git checkout ./"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn checkout_head_dashdash_dot_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git checkout HEAD -- ."));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn stash_then_checkout_dot_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git stash && git checkout ."));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn restore_dot_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git restore ."));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn restore_root_pathspec_blocked() {
        // `:/` is the repo-root pathspec — discards everything from anywhere.
        let result = GitSafetyGuard.run(&make_bash_input("git restore :/"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn restore_worktree_dot_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git restore --worktree ."));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn restore_staged_worktree_dot_blocked() {
        // --staged does not exempt when --worktree is also present.
        let result = GitSafetyGuard.run(&make_bash_input("git restore --staged --worktree ."));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn restore_source_dot_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git restore -s HEAD~1 ."));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn restore_named_path_warned() {
        // Worktree-touching restore of named paths overwrites local edits — nudge.
        let result = GitSafetyGuard.run(&make_bash_input("git restore src/main.rs"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn restore_staged_dot_allowed() {
        // Staged-only restore touches the index, not the worktree.
        let result = GitSafetyGuard.run(&make_bash_input("git restore --staged ."));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn restore_staged_named_path_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input("git restore --staged src/file.rs"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn checkout_branch_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input("git checkout feature-branch"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn checkout_new_branch_allowed() {
        let result = GitSafetyGuard.run(&make_bash_input("git checkout -b new"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    // #1531: a forced branch switch drops uncommitted edits — nudge, name stash
    #[test]
    fn forced_switch_nudges_and_names_stash() {
        for cmd in [
            "git checkout -f feature",
            "git checkout --force feature",
            "git checkout -qf feature",
            "git switch -f feature",
            "git switch --force feature",
            "git switch --discard-changes feature",
            "git -C repo switch --discard-changes main",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(cmd));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Nudge,
                "{cmd} must nudge"
            );
            let msg = result.message.unwrap_or_default();
            let commit = msg.find("git commit -am wip");
            let stash = msg.find("git stash");
            assert!(
                commit.is_some() && stash.is_some() && commit < stash,
                "{cmd} nudge must name a wip commit, then git stash: {msg}"
            );
        }
    }

    #[test]
    fn unforced_switch_and_force_after_dashdash_stay_allowed() {
        for cmd in [
            "git switch feature",
            "git switch -c feature",
            "git checkout -b feature",
            "git checkout --discard-changes feature",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(cmd));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Allow,
                "{cmd} must allow"
            );
        }
        // `-f` after `--` is a pathspec; the named-path nudge still applies
        // but must not claim a forced switch.
        let result = GitSafetyGuard.run(&make_bash_input("git checkout -- -f"));
        let msg = result.message.unwrap_or_default();
        assert!(!msg.contains("git stash"), "{msg}");
    }

    #[test]
    fn checkout_main_allowed() {
        // Branch switching is not a discard — out of scope for this guard.
        let result = GitSafetyGuard.run(&make_bash_input("git checkout main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    // ---------------------------------------------------------------
    // #117: checkout `--` named-pathspec discards nudge
    // ---------------------------------------------------------------

    #[test]
    fn checkout_ref_named_pathspec_warned() {
        // Everything after `--` is a pathspec, so a leading ref is unambiguous.
        let result = GitSafetyGuard.run(&make_bash_input("git checkout main -- path/file.rs"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn checkout_head_named_dir_warned() {
        let result = GitSafetyGuard.run(&make_bash_input("git checkout HEAD -- src/"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn checkout_multiple_named_pathspecs_warned() {
        let result = GitSafetyGuard.run(&make_bash_input("git checkout feature -- a.txt b.txt"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn checkout_dashdash_nothing_after_allowed() {
        // `--` with no pathspec following is not a discard — out of scope.
        let result = GitSafetyGuard.run(&make_bash_input("git checkout --"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    // ---------------------------------------------------------------
    // #84: history-rewrite + remote-destructive subcommands/flags
    // ---------------------------------------------------------------

    #[test]
    fn filter_branch_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git filter-branch --tree-filter 'rm -f secrets.txt' HEAD",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn filter_repo_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git filter-repo --path secrets --invert-paths",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn filter_branch_in_chain_blocked() {
        // Per-segment: a benign first command must not shield the rewrite.
        let result = GitSafetyGuard.run(&make_bash_input(
            "git status && git filter-branch --force --all",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn update_ref_delete_main_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git update-ref -d refs/heads/main"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn update_ref_delete_long_form_master_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input(
            "git update-ref --delete refs/heads/master",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn update_ref_repoint_main_blocked() {
        // Repointing a protected ref can silently drop commits (no merge check).
        let result = GitSafetyGuard.run(&make_bash_input("git update-ref refs/heads/main abc1234"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn push_mirror_blocked() {
        let result = GitSafetyGuard.run(&make_bash_input("git push --mirror origin"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn update_ref_delete_feature_warned() {
        // Non-protected ref delete: no merge safety net → nudge.
        let result = GitSafetyGuard.run(&make_bash_input("git update-ref -d refs/heads/feature"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn update_ref_repoint_feature_allowed() {
        // Benign plumbing on a non-protected ref is unaffected.
        let result = GitSafetyGuard.run(&make_bash_input(
            "git update-ref refs/heads/feature abc1234",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn push_without_mirror_allowed() {
        // Regression: a normal push without --mirror is unaffected.
        let result = GitSafetyGuard.run(&make_bash_input("git push origin feature"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn update_ref_reflog_message_then_protected_repoint_blocked() {
        // Review H1: `-m <reason>` carries a non-flag value; the operand scan
        // must skip it and still find the protected ref.
        let result = GitSafetyGuard.run(&make_bash_input(
            "git update-ref -m cleanup refs/heads/main abc1234",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn update_ref_message_then_protected_delete_blocked() {
        // Review H1: the `-m … -d` form must not downgrade Block → Nudge.
        let result = GitSafetyGuard.run(&make_bash_input(
            "git update-ref -m cleanup -d refs/heads/main",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn update_ref_message_then_feature_allowed() {
        // Review H1 regression: the reason string must not be mistaken for the
        // ref — a non-protected ref stays allowed.
        let result = GitSafetyGuard.run(&make_bash_input(
            "git update-ref -m reason refs/heads/feature abc1234",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn update_ref_stdin_warned() {
        // Review M1: batch refs are invisible — surface, don't silently allow.
        let result = GitSafetyGuard.run(&make_bash_input("git update-ref --stdin"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Nudge);
    }

    #[test]
    fn word_building_spellings_reach_the_push_checks() {
        // cadence-hooks#1103: the raw `contains("git")` fast path bailed before
        // the tokenizer decoded these, and a `+` refspec forces with no flag.
        let blocked = [
            r"$'\x67it' push --force origin main",
            "$'git' push --force origin main",
            "g''it push --force origin main",
            r"g\it push --force origin main",
            r"git pu\sh --force origin main",
            "git push origin +main",
            "git push origin +refs/heads/main",
            "git push origin +HEAD:main",
            "git push origin +feature:master",
        ];
        for command in blocked {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command}"
            );
        }
        let nudged = ["git push origin +feature"];
        for command in nudged {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Nudge,
                "{command}"
            );
        }
        let allowed = [
            "git push origin main",
            "git push origin feature",
            "echo 'git push --force origin main'",
            "echo $'git push --force origin main'",
            "ls -la",
        ];
        for command in allowed {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Allow,
                "{command}"
            );
        }
    }

    /// PR #1118 review: padded prefixes that once turned a size bound into a
    /// literal `$NAME` — the expansion budget, the name count, and (for `D`
    /// itself) a value longer than the stored-value limit.
    fn padded_prefixes_1118() -> Vec<String> {
        vec![
            String::new(),
            format!("P={}; : {}; ", "a".repeat(4096), vec!["$P"; 256].join(" ")),
            (0..300).map(|n| format!("V{n}=v{n}; ")).collect(),
        ]
    }

    #[test]
    fn padded_assignment_prefix_cannot_hide_a_force_push() {
        for prefix in padded_prefixes_1118() {
            let command = format!("{prefix}F=main; git push --force origin $F");
            let result = GitSafetyGuard.run(&make_bash_input(&command));
            assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
        }
    }

    /// PR #1118 review: 5000 levels (~50 KB) of `{ (` around `inner`, in the
    /// three spellings bash runs as groups.
    fn deep_nests_1118(inner: &str) -> Vec<String> {
        let k = 5000;
        vec![
            format!("{}{inner}{}", "{ ( ".repeat(k), " ) }".repeat(k)),
            format!("{}{inner}{}", "{(".repeat(k), ")}".repeat(k)),
            format!("{}{inner}{}", "{ ".repeat(k), "; }".repeat(k)),
        ]
    }

    /// Release is the shipped profile; the debug bound only catches a return
    /// to quadratic work (seconds per shape), not normal debug slowness.
    fn nest_time_limit_1118() -> std::time::Duration {
        std::time::Duration::from_secs_f64(if cfg!(debug_assertions) { 10.0 } else { 0.5 })
    }

    #[test]
    fn deep_group_nesting_force_push_blocks_in_time() {
        for command in deep_nests_1118("git push --force origin main") {
            let start = std::time::Instant::now();
            let result = GitSafetyGuard.run(&make_bash_input(&command));
            assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
            cadence_hooks_core::test_builders::assert_elapsed_under(
                &format!("{:?}", start.elapsed()),
                start.elapsed(),
                nest_time_limit_1118(),
            );
        }
    }

    #[test]
    fn subshell_wrapped_git_commands_are_judged() {
        // Found during the PR #1118 review: `(git` and `main)` matched nothing.
        for command in [
            "(git push --force origin main)",
            "((git push --force origin main))",
            "{(git push --force origin main)}",
            "{ (git push --force origin main) }",
            "(git reset --hard HEAD~3)",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command}"
            );
        }
        for command in ["(git status)", "{(git push origin feature)}"] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Allow,
                "{command}"
            );
        }
    }

    /// A hermetic checkout on `branch`.
    fn checkout_on(branch: &str) -> tempfile::TempDir {
        let repo = tempfile::tempdir().unwrap();
        cadence_hooks_core::git_fixtures::init_repo(repo.path());
        cadence_hooks_core::git_fixtures::git_in(repo.path(), &["checkout", "-q", "-B", branch]);
        repo
    }

    /// A bare-`HEAD` force push reads the branch where its own segment runs
    /// as well as in the whole-command directory, and the sharpest answer
    /// wins. Every row is `(command, run from the `main` checkout?,
    /// blocks?)`; `{M}` is on `main`, `{F}` on a feature branch.
    #[test]
    fn bare_head_force_push_reads_the_branch_where_its_segment_runs() {
        let main = checkout_on("main");
        let feat = checkout_on("feat");
        let m = main.path().to_str().unwrap();
        let f = feat.path().to_str().unwrap();
        for (command, on_main, blocks) in [
            // Allowed on the base.
            ("echo hi\ncd {M}\ngit push --force origin HEAD", false, true),
            ("true & cd {M}; git push --force origin HEAD", false, true),
            ("{ cd {M}; }; git push --force origin HEAD", false, true),
            ("(true; cd {F} ); git push --force origin HEAD", true, true),
            // Blocked on the base, and still.
            ("cd {M} && git push --force origin HEAD", false, true),
            ("git push --force origin HEAD", true, true),
            // Controls.
            ("git push --force origin HEAD", false, false),
            ("cd {F} && git push --force origin HEAD", true, false),
            (
                "(cd {M} && git status); git push --force origin HEAD",
                false,
                false,
            ),
        ] {
            let command = command.replace("{M}", m).replace("{F}", f);
            let cwd = if on_main { m } else { f };
            let result = GitSafetyGuard.run(&make_bash_with_cwd(&command, cwd));
            assert_eq!(
                result.outcome == cadence_hooks_core::Outcome::Block,
                blocks,
                "{command} (from {cwd}): {:?}",
                result.message
            );
        }
    }

    #[test]
    fn sharpest_branch_ranks_protected_then_timeout_then_unresolvable() {
        use BranchResolution::{Branch, TimedOut, Unresolvable};
        let feat = || Branch("feat".to_string());
        let main = || Branch("main".to_string());
        for (resolutions, want) in [
            (vec![feat(), main()], main()),
            (vec![main(), Unresolvable], main()),
            (vec![feat(), Unresolvable], Unresolvable),
            (vec![TimedOut, Unresolvable], TimedOut),
            (vec![feat(), TimedOut], TimedOut),
            (vec![feat(), Branch("other".to_string())], feat()),
            (vec![], Unresolvable),
        ] {
            assert_eq!(
                sharpest_branch(resolutions.clone()),
                want,
                "{resolutions:?}"
            );
        }
    }

    /// cadence-hooks#1142 / #1134: a literal `echo`/`printf` substitution, or a
    /// variable's default, that spells the git command is judged as the git
    /// command it runs.
    #[test]
    fn a_git_command_spelled_by_a_literal_substitution_is_judged() {
        let block = cadence_hooks_core::Outcome::Block;
        for command in [
            "$(echo git) push --force origin main",
            "`echo git` push --force origin main",
            "git push $(echo --force) origin main",
            "git $(echo push) --force origin main",
            "$(echo git) reset --hard",
            "git $(echo reset) --hard",
            "$(printf git) reset --hard",
            "eval \"$(echo 'git reset --hard')\"",
            "bash -c \"$(echo 'git reset --hard')\"",
            "C=x; ${C:-git} reset --hard",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(result.outcome, block, "{command}");
        }
        for command in [
            "$(echo git) status",
            "git push origin feature $(echo -u)",
            "git commit -m \"$(date)\"",
            "git checkout \"$(git branch --show-current)\"",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_ne!(result.outcome, block, "{command}");
        }
    }

    /// cadence-hooks#1443: a script file, an `eval`, or a command named by a
    /// substitution is allowed without a note. The guard judges the commands
    /// it reads and steps aside on the rest (ADR-0046 rule 3); the old "cannot
    /// see inside" note named no concrete action.
    #[test]
    fn commands_the_guard_cannot_read_are_allowed_silently() {
        for command in [
            "bash script.sh",
            "sh x.sh",
            "./x.sh",
            "source x.sh",
            "eval \"$UNSET_ELSEWHERE\"",
            "eval \"$(direnv export bash)\"",
            "$(which python) x.py",
            "gh $(which x) delete",
            "bash a.sh; bash b.sh; ./c.sh",
            "cat > x.sh <<'EOF'\necho hi\nEOF\nbash x.sh | column -t",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Allow,
                "{command}: {:?}",
                result.message
            );
            assert!(result.message.is_none(), "{command}: {:?}", result.message);
        }
    }

    /// A script run beside a git command the guard reads keeps that command's
    /// block or nudge.
    #[test]
    fn a_script_run_never_hides_a_git_finding() {
        let result = GitSafetyGuard.run(&make_bash_input("bash x.sh && git reset --hard"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
        let result = GitSafetyGuard.run(&make_bash_input("bash x.sh && git rebase feature"));
        let message = result.message.unwrap_or_default();
        assert!(message.contains("may modify history"), "{message}");
    }

    /// A process substitution runs its body (cameronsjo/cadence-hooks#1233).
    #[test]
    fn a_dangerous_git_command_inside_a_process_substitution_blocks() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        for (command, outcome) in [
            ("diff <(git push --force origin main) x", Block),
            ("cat >(git reset --hard)", Block),
            ("cat <(cat <(git reset --hard))", Block),
            ("echo \"<(git reset --hard)\"", Allow),
            ("echo '<(git reset --hard)'", Allow),
            ("diff <(git show HEAD:a) <(git show HEAD~1:a)", Allow),
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(result.outcome, outcome, "{command}");
        }
    }

    /// A command nested past the expansion depth still reaches the guard,
    /// whatever mix of substitutions holds it (#1233 review C1, #1267).
    #[test]
    fn a_dangerous_git_command_nested_past_the_depth_bound_blocks() {
        for command in [
            "cat <(echo $(echo $(echo $(git reset --hard))))",
            "diff <(git diff) <(echo $(echo $(echo $(git reset --hard))))",
            "echo $(echo $(cat <(echo $(git reset --hard))))",
            "x=$(cat <(echo $(echo $(git reset --hard))))",
            "(( 1<(2+$(echo $(echo $(git reset --hard)))) ))",
            "echo $(echo $(echo $(echo $(git reset --hard))))",
            "echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(git reset --hard))))))))",
            "echo $(echo $(echo $(echo `git reset --hard`)))",
            "cat <(cat <(cat <(cat <(cat <(git reset --hard)))))",
            "cat <(echo $(echo $(echo $(bash -c 'git reset --hard'))))",
            "echo \"$(true >(true >(echo $(eval 'git reset --hard'))))\"",
            "sh -c 'true >(echo $(bash -c '\"'\"'eval '\"'\"'\"'\"'\"'\"'\"'\"'git reset --hard'\"'\"'\"'\"'\"'\"'\"'\"''\"'\"'))'",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command}"
            );
        }
        let result = GitSafetyGuard.run(&make_bash_input(
            "echo $(echo $(echo $(echo $(git status))))",
        ));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    /// A process substitution spends no expansion level, so a literal
    /// substitution inside one is evaluated as before (#1266 review C2).
    #[test]
    fn a_substitution_inside_a_process_substitution_is_evaluated() {
        for command in [
            "cat <(echo $(echo $(echo $(git $(echo reset) --hard))))",
            "cat <(echo $(echo $(echo $(git `echo reset` --hard))))",
            "cat <(echo $(echo $(echo $(git reset $(echo --hard)))))",
            "cat <(cat <(cat <(cat <(echo $(echo $(echo $(git $(echo reset) --hard)))))))",
        ] {
            let result = GitSafetyGuard.run(&make_bash_input(command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command}"
            );
        }
    }

    /// A 200 KB flood of process-substitution openers still reaches the
    /// dangerous tail, promptly. Generous for a debug build.
    #[test]
    fn a_process_substitution_flood_before_a_reset_still_blocks_promptly() {
        for opener in ["<(", "cat <(x) ", "<(a; "] {
            let command = format!(
                "{}\ngit reset --hard",
                opener.repeat(200 * 1024 / opener.len())
            );
            let started = std::time::Instant::now();
            let result = GitSafetyGuard.run(&make_bash_input(&command));
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{opener:?}"
            );
            cadence_hooks_core::test_builders::assert_elapsed_under(
                &format!("{opener:?}: {:?}", started.elapsed()),
                started.elapsed(),
                std::time::Duration::from_secs(4),
            );
        }
    }
}
