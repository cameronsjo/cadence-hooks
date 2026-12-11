//! Warn when `git worktree add` makes a worktree outside the repo's one
//! worktree home, `<primary>/.claude/worktrees/<slug>`.
//!
//! That is where Claude Code's `--worktree`/`EnterWorktree` and the cadence
//! guards put and look for worktrees, and the git-workflow rule names it. A
//! sibling directory (`<repo>-wt-<slug>`) or one under `/tmp` works for git but
//! is invisible to every tool that looks in the home, so strays pile up.
//!
//! **What is read.** Each `git worktree add` in the command: its path operand
//! (read by the same parse `enforce-worktree` uses,
//! [`crate::enforce_worktree::commit_gaps::worktree_add_path`]), resolved
//! against the payload `cwd` and any `git -C` before the subcommand, and
//! nothing else. The owning repo's primary checkout is the parent of its git
//! common dir (never `--show-toplevel`, which names a linked worktree), read
//! from the filesystem with no git spawn. Both paths are canonicalized, so
//! `/tmp` and `/private/tmp` agree.
//!
//! **Silent** (fail open, ADR-0001) whenever the target cannot be read for
//! certain: an add after a `cd`/`pushd`/`popd` in the command, a `$VAR`, `~`, glob
//! or escape in the path or a `-C` value (plain quotes are removed by the
//! tokenizer, so `"../x"` reads as `../x`), an option the parse does not know,
//! `--git-dir`/`--work-tree` or a `GIT_DIR=`-style prefix, a relative payload
//! `cwd`, no repo, or a common dir not named `.git` (a bare repo, a submodule,
//! `--separate-git-dir`). Also silent when the owning repo sets
//! [`ALLOW_ELSEWHERE_KEY`] truthy in its `.claude/settings.json` or
//! `settings.local.json` env (`~/.dotfiles` keeps `~/.dotfiles-wt/` on
//! purpose). Only this check reads that key.
//!
//! An add typed from inside a home worktree that would nest in it
//! (`.claude/worktrees/b` from `<home>/a`) gets its own wording. The home is
//! canonicalized too, so a symlinked `.claude` still counts.
//!
//! Advisory only and stateless: every misplaced add gets its nudge.

use crate::enforce_worktree::commit_gaps::{literal, worktree_add_path};
use cadence_hooks_core::config::repo_env_flag;
use cadence_hooks_core::display::{MAX_PATH_DISPLAY, sanitize_field};
use cadence_hooks_core::paths::{find_git_root, resolve_git_common_dir};
use cadence_hooks_core::shell::{
    command_word, executable_tokens, skip_git_global_options, skip_transparent_prefixes,
    split_segments_with_ops, unescape_word,
};
use cadence_hooks_core::worktree::is_truthy;
use cadence_hooks_core::{Check, CheckResult, HookInput};
use std::path::{Component, Path, PathBuf};

/// The per-repo switch that silences this check, and nothing else.
pub const ALLOW_ELSEWHERE_KEY: &str = "CADENCE_ALLOW_WORKTREE_ELSEWHERE";

/// Prefix assignments that point git at another repository or work tree.
const GIT_LOCATION_VARS: &[&str] = &["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR"];

/// One `git worktree add` as written: the `-C` values in order, then the path.
#[derive(Debug, PartialEq, Eq)]
struct WorktreeAdd {
    dash_c: Vec<String>,
    path: String,
}

/// What one shell segment is, for this check.
#[derive(Debug, PartialEq, Eq)]
enum Segment {
    /// A directory change: later segments run somewhere this check does not
    /// track, so the whole command is left alone.
    ChangesDir,
    /// A `git worktree add` whose words are all readable.
    Add(WorktreeAdd),
    /// Anything else, including a `worktree add` that cannot be read.
    Other,
}

/// Pure: read one segment.
fn read_segment(segment: &str) -> Segment {
    let tokens = executable_tokens(segment);
    let argv = skip_transparent_prefixes(&tokens);
    let Some(verb) = argv.first() else {
        return Segment::Other;
    };
    let verb = command_word(verb);
    if matches!(verb.as_ref(), "cd" | "pushd" | "popd") {
        return Segment::ChangesDir;
    }
    if verb != "git" {
        return Segment::Other;
    }
    let prefix = &tokens[..tokens.len() - argv.len()];
    if prefix.iter().any(|word| {
        word.split_once('=')
            .is_some_and(|(name, _)| GIT_LOCATION_VARS.contains(&name))
    }) {
        return Segment::Other;
    }
    let after_git = &argv[1..];
    let rest = skip_git_global_options(after_git);
    let globals = &after_git[..after_git.len() - rest.len()];
    let mut dash_c = Vec::new();
    let mut i = 0;
    while let Some(word) = globals.get(i) {
        let word = unescape_word(word);
        if word == "-C" {
            let Some(dir) = globals.get(i + 1) else {
                return Segment::Other;
            };
            dash_c.push(dir.clone());
            i += 2;
            continue;
        }
        if word.starts_with("--git-dir") || word.starts_with("--work-tree") {
            return Segment::Other;
        }
        i += 1;
    }
    let words: Vec<String> = rest.iter().map(|w| unescape_word(w).into_owned()).collect();
    if words.first().map(String::as_str) != Some("worktree")
        || words.get(1).map(String::as_str) != Some("add")
    {
        return Segment::Other;
    }
    match worktree_add_path(&words[2..]) {
        Some(path) => Segment::Add(WorktreeAdd { dash_c, path }),
        None => Segment::Other,
    }
}

/// Pure: every readable `git worktree add` in `command` up to the first
/// directory change. Adds before it run in the payload `cwd`; nothing after
/// it is read.
fn worktree_adds(command: &str) -> Vec<WorktreeAdd> {
    let mut adds = Vec::new();
    for (segment, _) in split_segments_with_ops(command) {
        match read_segment(&segment) {
            Segment::ChangesDir => break,
            Segment::Add(add) => adds.push(add),
            Segment::Other => {}
        }
    }
    adds
}

/// Pure: fold `.` and `..` without touching the filesystem.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Pure: the directory git runs in and the path it creates, from an absolute
/// `cwd`. `None` when a `-C` value or the path is not literal.
fn locate(add: &WorktreeAdd, cwd: &Path) -> Option<(PathBuf, PathBuf)> {
    if !cwd.is_absolute() {
        return None;
    }
    let mut base = cwd.to_path_buf();
    for dir in &add.dash_c {
        if !literal(dir) {
            return None;
        }
        base = base.join(dir);
    }
    if !literal(&add.path) {
        return None;
    }
    let base = lexical_normalize(&base);
    let target = lexical_normalize(&base.join(&add.path));
    Some((base, target))
}

/// Canonicalize a path that may not exist yet: resolve its nearest existing
/// ancestor and put the missing tail back.
fn canonicalize_lenient(path: &Path) -> Option<PathBuf> {
    let mut existing = path;
    let mut tail = Vec::new();
    loop {
        if let Ok(mut resolved) = std::fs::canonicalize(existing) {
            resolved.extend(tail.iter().rev());
            return Some(resolved);
        }
        tail.push(existing.file_name()?);
        existing = existing.parent()?;
    }
}

/// The primary checkout of the repo that owns `dir`: the parent of its git
/// common dir, canonical. `None` when there is no repo or the common dir is not
/// a `.git` directory beside a work tree.
fn primary_checkout(dir: &Path) -> Option<PathBuf> {
    let root = find_git_root(dir.to_str()?)?;
    let common = std::fs::canonicalize(resolve_git_common_dir(&root)?).ok()?;
    if common.file_name()? != ".git" {
        return None;
    }
    common.parent().map(Path::to_path_buf)
}

/// Pure: is `target` inside the worktree home `home`? Both canonical.
fn in_worktree_home(target: &Path, home: &Path) -> bool {
    target != home && target.starts_with(home)
}

/// The existing worktree (a directory holding a `.git` entry) between `home`
/// and `target`, if any: `git worktree add .claude/worktrees/b` typed from
/// inside `<home>/a` nests `b` in worktree `a`. A slug with a slash
/// (`feat/x`) passes through plain directories and stays in the home.
fn enclosing_worktree(target: &Path, home: &Path) -> Option<PathBuf> {
    target
        .ancestors()
        .skip(1)
        .take_while(|dir| *dir != home && dir.starts_with(home))
        .find(|dir| dir.join(".git").exists())
        .map(Path::to_path_buf)
}

/// Where a misplaced target sits relative to the worktree home.
#[derive(Debug, PartialEq, Eq)]
enum Misplaced {
    /// Not under `<primary>/.claude/worktrees/` at all.
    Outside,
    /// The home directory itself, with no slug below it.
    HomeItself,
    /// Below the home, but inside an existing worktree there.
    Nested(PathBuf),
}

/// The nudge text (pinned by test).
fn warn_message(target: &Path, primary: &Path, misplaced: &Misplaced) -> String {
    let shown = |p: &Path| sanitize_field(&p.display().to_string(), MAX_PATH_DISPLAY);
    let target = shown(target);
    let primary = shown(primary);
    let place = match misplaced {
        Misplaced::Outside => format!("is outside {primary}/.claude/worktrees/"),
        Misplaced::HomeItself => {
            format!("is {primary}/.claude/worktrees itself, not a <slug> below it")
        }
        Misplaced::Nested(worktree) => format!(
            "is inside the linked worktree {}, not directly in {primary}/.claude/worktrees/",
            shown(worktree)
        ),
    };
    format!(
        "`git worktree add` target {target} {place} (git-workflow rule). Use \
         {primary}/.claude/worktrees/<slug>. If this repo keeps worktrees elsewhere on purpose, \
         set {ALLOW_ELSEWHERE_KEY}=true in {primary}/.claude/settings.json env."
    )
}

/// The verdict for one add run from `cwd`: the nudge text, or `None`.
fn assess(add: &WorktreeAdd, cwd: &Path) -> Option<String> {
    let (base, _) = locate(add, cwd)?;
    if !base.is_dir() {
        return None;
    }
    let primary = primary_checkout(&base)?;
    if is_truthy(repo_env_flag(&primary, ALLOW_ELSEWHERE_KEY).as_deref()) {
        return None;
    }
    // Resolve the directory git runs in before folding the path's `..`: the
    // kernel resolves `..` against the real directory, not a symlinked spelling.
    let real_base = std::fs::canonicalize(&base).ok()?;
    let target = canonicalize_lenient(&lexical_normalize(&real_base.join(&add.path)))?;
    // The home canonicalized too, so a symlinked `.claude` or
    // `.claude/worktrees` still counts as the home.
    let home = canonicalize_lenient(&primary.join(".claude").join("worktrees"))?;
    let misplaced = if target == home {
        Misplaced::HomeItself
    } else if !in_worktree_home(&target, &home) {
        Misplaced::Outside
    } else {
        Misplaced::Nested(enclosing_worktree(&target, &home)?)
    };
    Some(warn_message(&target, &primary, &misplaced))
}

/// Nudges on a `git worktree add` outside `<primary>/.claude/worktrees/`.
pub struct WarnWorktreeLocation;

impl Check for WarnWorktreeLocation {
    fn name(&self) -> &str {
        "warn-worktree-location"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        let Some(command) = input.command() else {
            return CheckResult::allow();
        };
        if !(command.contains("worktree") && command.contains("add")) {
            return CheckResult::allow();
        }
        let Some(cwd) = input.cwd.as_deref().map(Path::new) else {
            return CheckResult::allow();
        };
        worktree_adds(command)
            .iter()
            .find_map(|add| assess(add, cwd))
            .map_or_else(CheckResult::allow, CheckResult::nudge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Used only by the #[cfg(unix)] fixture tests below; unused imports fail Windows clippy.
    #[cfg(unix)]
    use cadence_hooks_core::Outcome;
    #[cfg(unix)]
    use cadence_hooks_core::git_fixtures::{git_in, init_repo};
    #[cfg(unix)]
    use cadence_hooks_core::test_builders::make_bash_with_cwd;

    // --- the parse (pure) ---

    fn add(dash_c: &[&str], path: &str) -> WorktreeAdd {
        WorktreeAdd {
            dash_c: dash_c.iter().map(|s| (*s).to_string()).collect(),
            path: path.to_string(),
        }
    }

    #[test]
    fn reads_the_path_around_branch_and_detach_options() {
        for (command, path) in [
            (
                "git worktree add .claude/worktrees/x",
                ".claude/worktrees/x",
            ),
            (
                "git worktree add -b feat/x .claude/worktrees/x",
                ".claude/worktrees/x",
            ),
            (
                "git worktree add .claude/worktrees/x -b feat/x",
                ".claude/worktrees/x",
            ),
            ("git worktree add -B feat/x ../sib origin/main", "../sib"),
            ("git worktree add ../sib -B feat/x", "../sib"),
            ("git worktree add --detach ../sib HEAD", "../sib"),
            ("git worktree add ../sib --detach", "../sib"),
            ("git worktree add -q --lock --reason why ../sib", "../sib"),
        ] {
            assert_eq!(worktree_adds(command), [add(&[], path)], "{command}");
        }
    }

    #[test]
    fn reads_dash_c_in_order() {
        assert_eq!(
            worktree_adds("git -C /r -C sub worktree add ../x -b b"),
            [add(&["/r", "sub"], "../x")]
        );
        assert_eq!(
            worktree_adds("git --no-pager -c a.b=c worktree add x"),
            [add(&[], "x")]
        );
    }

    #[test]
    fn unreadable_commands_read_as_nothing() {
        for command in [
            "cd /r && git worktree add ../x",
            "pushd /r; git worktree add ../x",
            "git worktree add --frobnicate ../x",
            "git --git-dir=/r/.git worktree add ../x",
            "git --work-tree /r worktree add ../x",
            "GIT_DIR=/r/.git git worktree add ../x",
            "git worktree add",
            "git worktree list",
            "git worktree remove ../x",
            "echo git worktree add ../x",
        ] {
            assert!(worktree_adds(command).is_empty(), "{command}");
        }
    }

    #[test]
    fn adds_before_a_directory_change_are_still_read() {
        assert_eq!(
            worktree_adds("git worktree add ../x -b x && cd ../x && git worktree add ../y"),
            [add(&[], "../x")]
        );
    }

    #[test]
    fn non_literal_paths_do_not_locate() {
        let cwd = Path::new("/r");
        for a in [
            add(&[], "$D/x"),
            add(&[], "~/x"),
            add(&[], "../x*"),
            add(&["$R"], "../x"),
            add(&["~"], "x"),
        ] {
            assert_eq!(locate(&a, cwd), None, "{a:?}");
        }
        assert_eq!(locate(&add(&[], "x"), Path::new("rel")), None);
    }

    #[cfg(unix)]
    #[test]
    fn locate_folds_dash_c_and_dot_dot() {
        let (base, target) = locate(&add(&["/r", "sub"], "../wt/x"), Path::new("/s")).unwrap();
        assert_eq!(base, Path::new("/r/sub"));
        assert_eq!(target, Path::new("/r/wt/x"));
    }

    #[test]
    fn home_is_a_strict_prefix_by_component() {
        let p = Path::new("/r/.claude/worktrees");
        assert!(in_worktree_home(Path::new("/r/.claude/worktrees/x"), p));
        assert!(in_worktree_home(
            Path::new("/r/.claude/worktrees/feat/x"),
            p
        ));
        assert!(!in_worktree_home(Path::new("/r/.claude/worktrees"), p));
        assert!(!in_worktree_home(Path::new("/r/.claude/worktrees-x"), p));
        assert!(!in_worktree_home(Path::new("/r-wt/x"), p));
        assert!(!in_worktree_home(Path::new("/r/wt/x"), p));
    }

    // --- the check, against real repos ---

    /// A one-commit repo in a fresh tempdir; `primary` is canonical.
    #[cfg(unix)]
    struct Fixture {
        tmp: tempfile::TempDir,
        primary: PathBuf,
    }

    #[cfg(unix)]
    fn fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let primary = std::fs::canonicalize(tmp.path()).unwrap().join("repo");
        std::fs::create_dir(&primary).unwrap();
        init_repo(&primary);
        Fixture { tmp, primary }
    }

    #[cfg(unix)]
    fn verdict(command: &str, cwd: &Path) -> CheckResult {
        WarnWorktreeLocation.run(&make_bash_with_cwd(command, &cwd.to_string_lossy()))
    }

    #[cfg(unix)]
    fn assert_silent(command: &str, cwd: &Path) {
        let r = verdict(command, cwd);
        assert_eq!(
            r.outcome,
            Outcome::Allow,
            "{command} from {cwd:?}: {:?}",
            r.message
        );
        assert!(r.message.is_none(), "{command}: {:?}", r.message);
    }

    #[cfg(unix)]
    fn assert_warns(command: &str, cwd: &Path) -> String {
        let r = verdict(command, cwd);
        assert_eq!(r.outcome, Outcome::Nudge, "{command} from {cwd:?}");
        r.message.expect("a nudge carries its text")
    }

    #[cfg(unix)]
    fn write_settings(primary: &Path, name: &str, json: &str) {
        std::fs::create_dir_all(primary.join(".claude")).unwrap();
        std::fs::write(primary.join(".claude").join(name), json).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sibling_target_warns_with_the_pinned_text() {
        let f = fixture();
        let msg = assert_warns("git worktree add ../repo-wt-x -b feat/x", &f.primary);
        let p = f.primary.display();
        let sib = f.primary.parent().unwrap().join("repo-wt-x");
        assert_eq!(
            msg,
            format!(
                "`git worktree add` target {} is outside {p}/.claude/worktrees/ \
                 (git-workflow rule). Use {p}/.claude/worktrees/<slug>. If this repo keeps \
                 worktrees elsewhere on purpose, set CADENCE_ALLOW_WORKTREE_ELSEWHERE=true in \
                 {p}/.claude/settings.json env.",
                sib.display()
            )
        );
        drop(f.tmp);
    }

    #[cfg(unix)]
    #[test]
    fn home_target_is_silent_from_the_primary() {
        let f = fixture();
        assert_silent("git worktree add .claude/worktrees/x -b feat/x", &f.primary);
        assert_silent(
            &format!(
                "git worktree add {}/.claude/worktrees/x",
                f.primary.display()
            ),
            &f.primary,
        );
        // From a subdirectory, a relative path resolves from there.
        let sub = f.primary.join("src");
        std::fs::create_dir(&sub).unwrap();
        assert_silent("git worktree add ../.claude/worktrees/x", &sub);
        assert_warns("git worktree add .claude/worktrees/x", &sub);
    }

    #[cfg(unix)]
    #[test]
    fn misplaced_targets_warn() {
        let f = fixture();
        for command in [
            "git worktree add ../sib",
            "git worktree add /tmp/wt-x -b x",
            "git worktree add wt/x",
            "git worktree add .claude/x",
        ] {
            assert_warns(command, &f.primary);
        }
    }

    #[cfg(unix)]
    #[test]
    fn branch_and_detach_placements_judge_the_path() {
        let f = fixture();
        for (home, away) in [
            (
                "git worktree add -b feat/x .claude/worktrees/x",
                "git worktree add -b feat/x ../x",
            ),
            (
                "git worktree add .claude/worktrees/x -b feat/x",
                "git worktree add ../x -b feat/x",
            ),
            (
                "git worktree add -B feat/x .claude/worktrees/x main",
                "git worktree add -B feat/x ../x main",
            ),
            (
                "git worktree add .claude/worktrees/x -B feat/x",
                "git worktree add ../x -B feat/x",
            ),
            (
                "git worktree add --detach .claude/worktrees/x HEAD",
                "git worktree add --detach ../x HEAD",
            ),
            (
                "git worktree add .claude/worktrees/x --detach",
                "git worktree add ../x --detach",
            ),
        ] {
            assert_silent(home, &f.primary);
            assert_warns(away, &f.primary);
        }
    }

    #[cfg(unix)]
    #[test]
    fn from_inside_a_linked_worktree_the_primary_owns_the_home() {
        let f = fixture();
        let inside = f.primary.join(".claude/worktrees/a");
        git_in(
            &f.primary,
            &["worktree", "add", &inside.to_string_lossy(), "-b", "a"],
        );
        let p = f.primary.display();
        // An absolute home path, and -C back to the primary: silent.
        assert_silent(
            &format!("git worktree add {p}/.claude/worktrees/b -b b"),
            &inside,
        );
        assert_silent(
            &format!("git -C {p} worktree add .claude/worktrees/b"),
            &inside,
        );
        assert_silent("git worktree add ../b -b b", &inside);

        // The same command typed from inside `a` nests `b` in worktree `a`.
        let nested = assert_warns("git worktree add .claude/worktrees/b -b b", &inside);
        assert!(
            nested.contains(&format!(
                "is inside the linked worktree {}, not directly in {p}/.claude/worktrees/",
                inside.display()
            )),
            "{nested}"
        );
        assert_warns("git worktree add wt/x", &inside);
        // A slug with a slash passes through a plain directory: still home.
        assert_silent("git worktree add ../feat/x -b feat/x", &inside);

        // A linked worktree outside the home: `.claude/worktrees/x` relative to
        // it is not the primary's home, and the message names the primary.
        let sibling = f.primary.parent().unwrap().join("repo-wt-s");
        git_in(
            &f.primary,
            &["worktree", "add", &sibling.to_string_lossy(), "-b", "s"],
        );
        let msg = assert_warns("git worktree add .claude/worktrees/x -b x", &sibling);
        assert!(
            msg.contains(&format!("outside {p}/.claude/worktrees/")),
            "{msg}"
        );
        assert_silent(
            &format!("git worktree add {p}/.claude/worktrees/x"),
            &sibling,
        );
    }

    #[cfg(unix)]
    #[test]
    fn dash_c_resolves_from_outside_the_repo() {
        let f = fixture();
        let outside = f.tmp.path().join("elsewhere");
        std::fs::create_dir(&outside).unwrap();
        let p = f.primary.display();
        assert_silent(
            &format!("git -C {p} worktree add .claude/worktrees/x"),
            &outside,
        );
        assert_warns(&format!("git -C {p} worktree add ../x"), &outside);
        assert_warns("git -C ../repo worktree add ../x", &outside);
        assert_silent("git -C ../repo worktree add .claude/worktrees/x", &outside);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_spellings_canonicalize() {
        let f = fixture();
        let link = f.tmp.path().join("link");
        std::os::unix::fs::symlink(&f.primary, &link).unwrap();
        assert_silent("git worktree add .claude/worktrees/x", &link);
        assert_silent(
            &format!("git worktree add {}/.claude/worktrees/x", link.display()),
            &f.primary,
        );
        let msg = assert_warns("git worktree add ../x", &link);
        // Resolved: the link's parent, named canonically.
        let canonical_tmp = std::fs::canonicalize(f.tmp.path()).unwrap();
        assert!(
            msg.contains(&format!("target {}/x ", canonical_tmp.display())),
            "{msg}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn quoted_paths_are_read_like_plain_ones() {
        let f = fixture();
        assert_warns("git worktree add \"../sib\" -b x", &f.primary);
        assert_silent("git worktree add '.claude/worktrees/x' -b x", &f.primary);
    }

    #[cfg(unix)]
    #[test]
    fn the_home_itself_gets_its_own_wording() {
        let f = fixture();
        let msg = assert_warns("git worktree add .claude/worktrees", &f.primary);
        assert!(
            msg.contains(&format!(
                "is {}/.claude/worktrees itself, not a <slug> below it",
                f.primary.display()
            )),
            "{msg}"
        );
    }

    /// From a symlinked cwd, `..` is the real parent, as the kernel reads it.
    #[cfg(unix)]
    #[test]
    fn dot_dot_from_a_symlinked_cwd_names_the_real_parent() {
        let f = fixture();
        let links = f.tmp.path().join("links");
        std::fs::create_dir(&links).unwrap();
        std::os::unix::fs::symlink(&f.primary, links.join("repo")).unwrap();
        let msg = assert_warns("git worktree add ../sib", &links.join("repo"));
        let real_parent = f.primary.parent().unwrap();
        assert!(
            msg.contains(&format!("target {}/sib ", real_parent.display())),
            "{msg}"
        );
    }

    /// A `.claude` moved elsewhere and linked back is still the home.
    #[cfg(unix)]
    #[test]
    fn symlinked_claude_dir_is_still_the_home() {
        let f = fixture();
        let real = f.tmp.path().join("claude-elsewhere");
        std::fs::create_dir_all(real.join("worktrees")).unwrap();
        std::os::unix::fs::symlink(&real, f.primary.join(".claude")).unwrap();
        assert_silent("git worktree add .claude/worktrees/x -b x", &f.primary);
        assert_warns("git worktree add ../x -b x", &f.primary);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn tmp_and_private_tmp_agree() {
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let name = tmp
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let spelled = Path::new("/tmp").join(&name);
        init_repo(&spelled);
        let private = format!("/private/tmp/{name}");
        assert_silent(
            &format!("git worktree add {private}/.claude/worktrees/x"),
            &spelled,
        );
        assert_silent(
            &format!("git worktree add /tmp/{name}/.claude/worktrees/x"),
            Path::new(&private),
        );
        let msg = assert_warns("git worktree add ../wt-x", &spelled);
        assert!(
            msg.contains(&format!("outside {private}/.claude/worktrees/")),
            "{msg}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_switch_silences_only_when_truthy() {
        for (name, json, silent) in [
            (
                "settings.json",
                r#"{"env":{"CADENCE_ALLOW_WORKTREE_ELSEWHERE":"true"}}"#,
                true,
            ),
            (
                "settings.json",
                r#"{"env":{"CADENCE_ALLOW_WORKTREE_ELSEWHERE":"1"}}"#,
                true,
            ),
            (
                "settings.json",
                r#"{"env":{"CADENCE_ALLOW_WORKTREE_ELSEWHERE":true}}"#,
                true,
            ),
            (
                "settings.local.json",
                r#"{"env":{"CADENCE_ALLOW_WORKTREE_ELSEWHERE":"yes"}}"#,
                true,
            ),
            (
                "settings.json",
                r#"{"env":{"CADENCE_ALLOW_WORKTREE_ELSEWHERE":"false"}}"#,
                false,
            ),
            (
                "settings.json",
                r#"{"env":{"CADENCE_ALLOW_WORKTREE_ELSEWHERE":"0"}}"#,
                false,
            ),
            (
                "settings.json",
                r#"{"env":{"CADENCE_ALLOW_WORKTREE_ELSEWHERE":""}}"#,
                false,
            ),
            (
                "settings.json",
                r#"{"env":{"CADENCE_ALLOW_MAIN":"true"}}"#,
                false,
            ),
        ] {
            let f = fixture();
            write_settings(&f.primary, name, json);
            let r = verdict("git worktree add ../x", &f.primary);
            let want = if silent {
                Outcome::Allow
            } else {
                Outcome::Nudge
            };
            assert_eq!(r.outcome, want, "{name} {json}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_switch_is_read_from_the_owning_repo() {
        // Set in the primary, it silences an add run from a linked worktree.
        let f = fixture();
        write_settings(
            &f.primary,
            "settings.json",
            r#"{"env":{"CADENCE_ALLOW_WORKTREE_ELSEWHERE":"true"}}"#,
        );
        let sibling = f.primary.parent().unwrap().join("repo-wt-s");
        git_in(
            &f.primary,
            &["worktree", "add", &sibling.to_string_lossy(), "-b", "s"],
        );
        assert_silent("git worktree add ../x", &sibling);
        // Set in another repo (the session's), it does not silence this one.
        let other = fixture();
        write_settings(
            &other.primary,
            "settings.json",
            r#"{"env":{"CADENCE_ALLOW_WORKTREE_ELSEWHERE":"true"}}"#,
        );
        let target_repo = fixture();
        assert_warns(
            &format!("git -C {} worktree add ../x", target_repo.primary.display()),
            &other.primary,
        );
    }

    #[cfg(unix)]
    #[test]
    fn unresolvable_and_non_repo_commands_are_silent() {
        let f = fixture();
        for command in [
            "cd .. && git worktree add repo-wt-x",
            "git worktree add $HOME/wt",
            "git worktree add ~/wt",
            "git -C $R worktree add ../x",
            "git worktree add --frobnicate ../x",
            "git worktree list",
        ] {
            assert_silent(command, &f.primary);
        }
        let not_a_repo = f.tmp.path().join("plain");
        std::fs::create_dir(&not_a_repo).unwrap();
        assert_silent("git worktree add ../x", &not_a_repo);
        // A -C into a directory that does not exist: git fails, so silence.
        assert_silent("git -C nowhere worktree add ../x", &f.primary);
    }

    #[cfg(unix)]
    #[test]
    fn no_cwd_and_non_bash_are_silent() {
        let mut input = make_bash_with_cwd("git worktree add ../x", "/");
        input.cwd = None;
        assert_eq!(WarnWorktreeLocation.run(&input).outcome, Outcome::Allow);
        let edit = cadence_hooks_core::test_builders::make_edit("/r/x", "a", "b");
        assert_eq!(WarnWorktreeLocation.run(&edit).outcome, Outcome::Allow);
    }

    #[cfg(unix)]
    #[test]
    fn the_first_misplaced_add_of_several_warns() {
        let f = fixture();
        let msg = assert_warns(
            "git worktree add .claude/worktrees/a -b a && git worktree add ../b -b b",
            &f.primary,
        );
        assert!(msg.contains("/b is outside"), "{msg}");
    }
}
