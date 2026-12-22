//! Nudge to add a `CHANGELOG.md` entry alongside a shipped code change.
//!
//! Fires on the same ship anchors as `nudge_polish_before_pr`
//! ([`is_polish_ship_anchor`]) and diffs the branch against the PR's base
//! branch — resolved from `--base`/`-B` on `gh pr create`, from `gh pr view`
//! on `gh pr ready`/`gh pr merge`, or from the branch's tracked upstream when
//! offline — falling back to `origin/main`/`origin/master` when no stacked base
//! is known (cadence-hooks#1706). Unlike `nudge_polish_before_pr`, this check
//! also reads the tree at the merge base to tell a monorepo apart from a
//! single-changelog repo, because the two owe different things:
//!
//! - **Monorepo-class**: any `plugins/*/CHANGELOG.md` is tracked at the merge
//!   base. Every plugin the branch touched owes its OWN `plugins/<name>/
//!   CHANGELOG.md` entry — a root `CHANGELOG.md` edit never satisfies that
//!   (cameronsjo/cadence's `docs/` root CHANGELOG.md is a session-reflection
//!   artifact, not a plugin's). When a root `changes/README.md` is also
//!   tracked, a new file under `changes/<name>/` pays plugin `<name>` too, and
//!   the nudge names that folder.
//! - **Root-class**: no per-plugin changelog is tracked, but a root
//!   `CHANGELOG.md` is. The branch owes one entry there. When a root
//!   `changes/README.md` is also tracked, the repo keeps entries as files
//!   under `changes/`, so a file the branch adds there pays the entry too, and
//!   the nudge names that folder (CAM-3082).
//! - **Silent**: no changelog at all is tracked anywhere in the repo (the
//!   meta-repo shape) — nothing to nudge toward, so this exemption falls out
//!   of the class inference for free rather than needing a separate check.
//!
//! `plugins/<name>/{docs,scripts}/` changes are exempted from counting as a
//! plugin touch at exactly depth 2 (defense against `git add -f` sneaking
//! non-runtime cruft past the monorepo's own gitignore, cadence-ecosystem's
//! own convention) — but the same segment name deeper in the tree, e.g.
//! `plugins/<name>/skills/<skill>/scripts/`, is real shipped plugin content
//! and DOES count.
//!
//! Nudge-only (never ask/block) and opt-out only via `CADENCE_DISABLE=
//! warn-changelog-entry` — no new config surface. Any git read failing (no
//! merge base, spawn failure, deadline timeout) fails open to
//! [`CheckResult::allow`] (ADR-0001): a check that cannot establish repo class
//! must never manufacture a nudge from missing evidence.

use cadence_hooks_core::branch_diff::{
    changed_files_from_base, merge_base_for, tracked_upstream_base,
};
use cadence_hooks_core::deadline::{self, BudgetState};
use cadence_hooks_core::shell::{
    GitSpawn, PrSelector, command_segments, git_command, host_and_repo_from_url,
    is_polish_ship_anchor, parse_gh_repo_value, parse_work_dir, polish_ship_anchor_for_origin,
    pr_create_base, pr_selector, run_bounded_capped, run_git_bounded, ship_target,
    strip_group_wrappers, tokenize,
};
use cadence_hooks_core::{Check, CheckResult, HookInput};
use std::process::Command;
use std::time::Duration;

/// Cap for a single `gh pr view` metadata lookup, matching guardrails'
/// `bounded_tool::TOOL_CAP`.
const GH_LOOKUP_CAP: Duration = Duration::from_millis(2000);

/// Cap for stdout read from `gh pr view --json baseRefName`.
const GH_MAX_STDOUT: usize = 64 * 1024;

/// A changelog entry the branch owes, inferred from repo class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owed {
    /// `plugins/<name>/CHANGELOG.md` — monorepo-class, one per touched plugin.
    PerPlugin(String),
    /// The repo's root `CHANGELOG.md` — root-class.
    RepoRoot,
    /// A new file under the root `changes/` folder — root-class with a root
    /// `changes/README.md` (CAM-3082).
    Fragment,
    /// A new file under `changes/<name>/` — monorepo-class with a root
    /// `changes/README.md`, one per touched plugin.
    PluginFragment(String),
}

impl Owed {
    /// The path this obligation names, for the nudge message.
    fn path(&self) -> String {
        match self {
            Owed::PerPlugin(name) => format!("plugins/{name}/CHANGELOG.md"),
            Owed::RepoRoot => "CHANGELOG.md".to_string(),
            Owed::Fragment => "a new file under changes/ (see changes/README.md)".to_string(),
            Owed::PluginFragment(name) => {
                format!("a new file under changes/{name}/ (see changes/README.md)")
            }
        }
    }
}

/// Injectable `gh` seam for querying a PR's `baseRefName`, so tests can
/// exercise stacked-PR resolution without hitting the network.
trait GhBaseLookup {
    fn run_gh(&self, dir: &str, args: &[&str], host: Option<&str>) -> Option<String>;
}

/// Live `gh` runner bounded by the shared hook deadline and [`GH_LOOKUP_CAP`].
struct BoundedGhBaseLookup;

impl GhBaseLookup for BoundedGhBaseLookup {
    fn run_gh(&self, dir: &str, args: &[&str], host: Option<&str>) -> Option<String> {
        let timeout = match deadline::state() {
            BudgetState::Armed(remaining) if remaining.is_zero() => {
                deadline::note_hit_by("gh");
                return None;
            }
            BudgetState::Armed(remaining) => remaining.min(GH_LOOKUP_CAP),
            BudgetState::Unarmed(cap) => cap.min(GH_LOOKUP_CAP),
            BudgetState::Disabled => GH_LOOKUP_CAP,
        };
        let mut cmd = Command::new("gh");
        cmd.current_dir(dir).args(args);
        if let Some(h) = host {
            cmd.env("GH_HOST", h);
        }
        let was_hit = deadline::hit();
        let result = run_bounded_capped(&mut cmd, timeout, Some(GH_MAX_STDOUT));
        if !was_hit && deadline::hit() {
            deadline::note_hit_by("gh");
        }
        match result {
            GitSpawn::Completed(out) if out.status.success() => {
                Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
            }
            GitSpawn::Completed(_)
            | GitSpawn::Truncated(_)
            | GitSpawn::SpawnFailed
            | GitSpawn::TimedOut => None,
        }
    }
}

/// Nudges toward a `CHANGELOG.md` entry when a shipped branch touched code
/// but not the changelog its repo class owns.
pub struct WarnChangelogEntry;

impl Check for WarnChangelogEntry {
    fn name(&self) -> &str {
        "warn-changelog-entry"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        run_with(input, &BoundedGhBaseLookup, None)
    }
}

fn run_with(
    input: &HookInput,
    gh: &dyn GhBaseLookup,
    origin_host_override: Option<Option<&str>>,
) -> CheckResult {
    let Some(command) = input.command() else {
        return CheckResult::allow();
    };
    // Deliberately the origin-UNaware form (cadence-hooks#881): this check
    // already resolves `dir` from the cwd for `changed_files` below, so an
    // own-repo `-R` merge that reaches here has to pay for `changed_files`
    // regardless — there is no cheaper-path argument for threading origin
    // through a second, independent predicate. Widening the fix here was
    // ruled out of #881's scope; a `gh pr merge -R <own-repo>` nudges
    // toward `/polish` but not toward a changelog entry until this is
    // revisited.
    if !is_polish_ship_anchor(command) {
        return CheckResult::allow();
    }
    let Some(cwd) = input.cwd.as_deref() else {
        return CheckResult::allow();
    };

    let dir = parse_work_dir(command, cwd);
    let base_branch = resolve_pr_base_branch(command, &dir, gh, origin_host_override);

    let Some(base) = merge_base_for(&dir, base_branch.as_deref()) else {
        return CheckResult::allow();
    };
    let Some(changed) = changed_files_from_base(&dir, &base) else {
        return CheckResult::allow();
    };
    let Some(tracked_changelogs) = tracked_changelog_paths(&dir, &base) else {
        return CheckResult::allow();
    };

    let owed = missing_changelogs(&changed, &tracked_changelogs);
    if owed.is_empty() {
        return CheckResult::allow();
    }

    let mut msg = String::from("📓  Code changed but no changelog entry.\n\n");
    msg.push_str("This branch appears to owe an entry in:\n");
    for item in &owed {
        msg.push_str(&format!("  - {}\n", item.path()));
    }
    CheckResult::nudge(msg)
}

/// Determine the PR's target base branch from the ship command, GitHub PR
/// metadata, or local git upstream tracking. Returns `None` when no stacked
/// base is known, letting the caller fall back to `origin/main`/`origin/master`.
fn resolve_pr_base_branch(
    command: &str,
    dir: &str,
    gh: &dyn GhBaseLookup,
    origin_host_override: Option<Option<&str>>,
) -> Option<String> {
    let segments = command_segments(command);
    let anchor_seg = segments.iter().find(|s| is_polish_ship_anchor(s))?;
    let anchor = polish_ship_anchor_for_origin(anchor_seg, None)?;
    let tokens = tokenize(strip_group_wrappers(anchor_seg));

    if anchor == "create" {
        // `gh pr create` has no existing PR on GitHub yet: `--base`/`-B` is
        // authoritative and offline; without it, GitHub targets the default
        // branch, so return `None` to diff against `origin/main`/`origin/master`.
        return pr_create_base(&tokens);
    }

    // `gh pr ready` or bare `gh pr merge`: ask `gh pr view` for `baseRefName`,
    // falling back to local git upstream tracking when offline or unavailable.
    let origin_host_owned = match origin_host_override {
        Some(h) => h.map(str::to_string),
        None => git_command(dir, &["remote", "get-url", "origin"])
            .and_then(|url| host_and_repo_from_url(&url))
            .map(|(host, _)| host),
    };
    if let Some(base) = lookup_pr_base_via_gh(dir, &tokens, origin_host_owned.as_deref(), gh) {
        return Some(base);
    }
    tracked_upstream_base(dir)
}

/// Query `gh pr view --json baseRefName` for a `ready`/`merge` segment,
/// respecting host safety (only `github.com` or `origin`'s host) and skipping
/// the subprocess when the repo has no remote host and no explicit `-R`/URL.
fn lookup_pr_base_via_gh(
    dir: &str,
    tokens: &[String],
    origin_host: Option<&str>,
    gh: &dyn GhBaseLookup,
) -> Option<String> {
    let ship = ship_target(tokens);
    let selector = pr_selector(tokens);
    if matches!(selector, PrSelector::Unreadable) {
        return None;
    }

    let mut repo_host: Option<String> = None;
    let mut repo_arg: Option<String> = None;
    if !ship.repos.is_empty() {
        let parsed: Vec<_> = ship
            .repos
            .iter()
            .map(|v| parse_gh_repo_value(v))
            .collect::<Option<Vec<_>>>()?;
        let first = parsed.first()?;
        let key = |s: &cadence_hooks_core::shell::GhRepoSpec| {
            (
                s.host.as_deref().map(str::to_ascii_lowercase),
                s.owner.to_ascii_lowercase(),
                s.name.to_ascii_lowercase(),
            )
        };
        if parsed.iter().any(|p| key(p) != key(first)) {
            return None;
        }
        repo_host.clone_from(&first.host);
        repo_arg = Some(match &first.host {
            Some(h) => format!("{h}/{}/{}", first.owner, first.name),
            None => format!("{}/{}", first.owner, first.name),
        });
    }

    let url_host = match &selector {
        PrSelector::Url { host, .. } => Some(host.clone()),
        _ => None,
    };
    let other_url_host = match &selector {
        PrSelector::Other(sel) if sel.contains("://") => Some(host_and_repo_from_url(sel)?.0),
        _ => None,
    };

    let named_hosts: Vec<&str> = [&url_host, &repo_host, &ship.host, &other_url_host]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let hosts_trusted = named_hosts.iter().all(|h| {
        h.eq_ignore_ascii_case("github.com")
            || origin_host.is_some_and(|o| h.eq_ignore_ascii_case(o))
    });
    if !hosts_trusted {
        return None;
    }

    // Fast path for local bare repos (no GitHub/remote host and no explicit
    // `-R` or PR URL): skip spawning `gh`, which would only fail locally.
    if origin_host.is_none() && repo_arg.is_none() && !matches!(selector, PrSelector::Url { .. }) {
        return None;
    }

    let mut args: Vec<String> = vec![
        "pr".into(),
        "view".into(),
        "--json".into(),
        "baseRefName".into(),
    ];
    if !matches!(selector, PrSelector::Url { .. })
        && let Some(repo) = &repo_arg
    {
        args.push("-R".into());
        args.push(repo.clone());
    }
    match &selector {
        PrSelector::None => {}
        PrSelector::Number(n) => {
            args.push("--".into());
            args.push(n.to_string());
        }
        PrSelector::Url {
            host,
            owner,
            repo,
            number,
        } => {
            args.push("--".into());
            args.push(format!("https://{host}/{owner}/{repo}/pull/{number}"));
        }
        PrSelector::Other(sel) => {
            args.push("--".into());
            args.push(sel.clone());
        }
        PrSelector::Unreadable => return None,
    }

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let gh_host = url_host.or(repo_host).or(ship.host);
    let json = gh.run_gh(dir, &arg_refs, gh_host.as_deref())?;
    parse_base_ref_name(&json)
}

/// Extract a non-empty `baseRefName` from `gh pr view --json baseRefName`.
fn parse_base_ref_name(json: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(json).ok()?;
    let name = val.get("baseRefName")?.as_str()?.trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// Every tracked `CHANGELOG.md` path (root or `plugins/*/`) at `base`, plus
/// every tracked path under the root `changes/` folder.
///
/// `None` when the tree read can't be resolved — the same no-evidence contract
/// as [`changed_files_from_base`]. A genuinely changelog-free repo resolves to
/// `Some(vec![])`, never `None`.
fn tracked_changelog_paths(dir: &str, base: &str) -> Option<Vec<String>> {
    if base.is_empty() || base.starts_with('-') {
        return None;
    }

    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(dir)
        .args(["ls-tree", "-r", "--name-only", base]);
    match run_git_bounded(&mut cmd) {
        GitSpawn::Completed(output) if output.status.success() => Some(
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .filter(|l| {
                    l.rsplit('/').next() == Some("CHANGELOG.md") || l.starts_with(CHANGES_DIR)
                })
                .map(str::to_string)
                .collect(),
        ),
        GitSpawn::Completed(_)
        | GitSpawn::Truncated(_)
        | GitSpawn::SpawnFailed
        | GitSpawn::TimedOut => None,
    }
}

/// The root folder a fragment-class repo keeps its entries in.
const CHANGES_DIR: &str = "changes/";

/// The file whose presence at the base marks a repo as fragment-class.
const CHANGES_README: &str = "changes/README.md";

/// True for a tracked `plugins/<name>/CHANGELOG.md` path.
fn is_plugin_changelog(path: &str) -> bool {
    let mut segs = path.split('/');
    matches!(
        (segs.next(), segs.next(), segs.next(), segs.next()),
        (Some("plugins"), Some(name), Some("CHANGELOG.md"), None) if !name.is_empty()
    )
}

/// The plugin a changed path belongs to, or `None` when the path isn't under
/// `plugins/<name>/` at all, or falls under that plugin's `docs/`/`scripts/`
/// at exactly depth 2 (the git-add -f exemption — deeper `scripts`/`docs`
/// segments, e.g. under `skills/<skill>/`, are real shipped content and still
/// count).
fn changed_plugin_name(path: &str) -> Option<String> {
    let segs: Vec<&str> = path.split('/').collect();
    // >= 3: a file directly under plugins/ (e.g. plugins/README.md) has no
    // plugin directory to own — segs[1] would be a filename, not a plugin
    // name, and nudging for plugins/README.md/CHANGELOG.md is an obligation
    // nothing can pay (cameronsjo/cadence-hooks#730 Gate-2 Important 2).
    if segs.len() < 3 || segs[0] != "plugins" || segs[1].is_empty() {
        return None;
    }
    if matches!(segs[2], "docs" | "scripts") {
        return None;
    }
    Some(segs[1].to_string())
}

/// Pure decision: given a branch's changed files and which `CHANGELOG.md`
/// paths are tracked at the merge base, which changelog entries does the
/// branch owe and hasn't paid?
///
/// No I/O — takes the output of `changed_files` and `tracked_changelog_paths`
/// (which also lists the paths under the root `changes/` folder at the base).
pub fn missing_changelogs(changed: &[String], tracked_changelogs: &[String]) -> Vec<Owed> {
    let is_monorepo_class = tracked_changelogs.iter().any(|p| is_plugin_changelog(p));

    let keeps_fragments = tracked_changelogs.iter().any(|p| p == CHANGES_README);
    // A file under `prefix` that the base did not track is a new entry.
    // Edits to the README or to an entry already on the base do not count.
    let added_entry_under = |prefix: &str| {
        changed.iter().any(|f| {
            f.starts_with(prefix) && f.len() > prefix.len() && !tracked_changelogs.contains(f)
        })
    };

    if is_monorepo_class {
        let mut owed = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for f in changed {
            let Some(name) = changed_plugin_name(f) else {
                continue;
            };
            if !seen.insert(name.clone()) {
                continue;
            }
            let expected = format!("plugins/{name}/CHANGELOG.md");
            if changed.iter().any(|c| c == &expected) {
                continue;
            }
            if !keeps_fragments {
                owed.push(Owed::PerPlugin(name));
            } else if !added_entry_under(&format!("{CHANGES_DIR}{name}/")) {
                owed.push(Owed::PluginFragment(name));
            }
        }
        return owed;
    }

    let has_root_changelog = tracked_changelogs.iter().any(|p| p == "CHANGELOG.md");
    if !has_root_changelog {
        // Meta-repo shape: no changelog anywhere in the tree — nothing owed.
        return Vec::new();
    }

    if changed.is_empty() || changed.iter().any(|f| f == "CHANGELOG.md") {
        return Vec::new();
    }
    if keeps_fragments {
        if added_entry_under(CHANGES_DIR) {
            return Vec::new();
        }
        return vec![Owed::Fragment];
    }
    vec![Owed::RepoRoot]
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::test_builders::make_bash;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    // --- Check::run wiring (I/O smoke — no real git repo needed for these) ---

    #[test]
    fn non_ship_command_allowed() {
        let result = WarnChangelogEntry.run(&make_bash("gh pr create --draft"));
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
        let result = WarnChangelogEntry.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn ship_anchor_without_cwd_allowed() {
        let result = WarnChangelogEntry.run(&make_bash("gh pr create --title x"));
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    // --- missing_changelogs: pure function tests ---

    #[test]
    fn monorepo_class_plugin_change_without_changelog_fires() {
        let changed = s(&["plugins/cadence/skills/attune/SKILL.md"]);
        let tracked = s(&["plugins/cadence/CHANGELOG.md", "plugins/other/CHANGELOG.md"]);
        let owed = missing_changelogs(&changed, &tracked);
        assert_eq!(owed, vec![Owed::PerPlugin("cadence".to_string())]);
    }

    #[test]
    fn monorepo_class_root_changelog_edit_never_satisfies_plugin_change() {
        // HARD RULE: a root CHANGELOG.md edit is not a plugin's own changelog.
        let changed = s(&["plugins/cadence/skills/attune/SKILL.md", "CHANGELOG.md"]);
        let tracked = s(&["plugins/cadence/CHANGELOG.md"]);
        let owed = missing_changelogs(&changed, &tracked);
        assert_eq!(owed, vec![Owed::PerPlugin("cadence".to_string())]);
    }

    #[test]
    fn monorepo_class_with_plugin_changelog_present_is_silent() {
        let changed = s(&[
            "plugins/cadence/skills/attune/SKILL.md",
            "plugins/cadence/CHANGELOG.md",
        ]);
        let tracked = s(&["plugins/cadence/CHANGELOG.md"]);
        assert!(missing_changelogs(&changed, &tracked).is_empty());
    }

    #[test]
    fn root_class_code_change_without_root_changelog_fires() {
        let changed = s(&["src/main.rs"]);
        let tracked = s(&["CHANGELOG.md"]);
        assert_eq!(missing_changelogs(&changed, &tracked), vec![Owed::RepoRoot]);
    }

    #[test]
    fn root_class_with_root_changelog_edit_is_silent() {
        let changed = s(&["src/main.rs", "CHANGELOG.md"]);
        let tracked = s(&["CHANGELOG.md"]);
        assert!(missing_changelogs(&changed, &tracked).is_empty());
    }

    #[test]
    fn cadence_lab_shape_no_plugin_changelogs_routes_to_root() {
        // cadence-lab: plugin.json-bearing subdirs but no plugins/*/CHANGELOG.md
        // tracked — falls to root-class, not silent.
        let changed = s(&["vibes/plugin.json", "vibes/commands/vibe.md"]);
        let tracked = s(&["CHANGELOG.md"]);
        assert_eq!(missing_changelogs(&changed, &tracked), vec![Owed::RepoRoot]);
    }

    #[test]
    fn meta_repo_shape_no_root_changelog_is_silent() {
        // No CHANGELOG.md anywhere in the tracked tree — the exemption falls
        // out of class inference for free.
        let changed = s(&["docs/plans/2026-08-19-thing.md", "docs/lore/estate.md"]);
        let tracked: Vec<String> = vec![];
        assert!(missing_changelogs(&changed, &tracked).is_empty());
    }

    #[test]
    fn plugin_skills_scripts_at_depth_four_is_not_exempted() {
        // plugins/<name>/skills/<skill>/scripts/ is tracked, shipped content —
        // "scripts" here sits at depth 4, not the depth-2 docs/scripts
        // exemption meant to defend against `git add -f` sneaking non-runtime
        // cruft past the monorepo's own gitignore.
        let changed = s(&["plugins/cadence/skills/attune/scripts/gen.py"]);
        let tracked = s(&["plugins/cadence/CHANGELOG.md"]);
        assert_eq!(
            missing_changelogs(&changed, &tracked),
            vec![Owed::PerPlugin("cadence".to_string())]
        );
    }

    #[test]
    fn plugin_docs_scripts_at_depth_two_is_exempted() {
        let changed = s(&[
            "plugins/cadence/docs/notes.md",
            "plugins/cadence/scripts/gen.py",
        ]);
        let tracked = s(&["plugins/cadence/CHANGELOG.md"]);
        assert!(missing_changelogs(&changed, &tracked).is_empty());
    }

    #[test]
    fn multiple_touched_plugins_each_owe_their_own() {
        let changed = s(&[
            "plugins/cadence/skills/attune/SKILL.md",
            "plugins/cadence-forge/skills/polish/SKILL.md",
            "plugins/cadence-forge/CHANGELOG.md",
        ]);
        let tracked = s(&[
            "plugins/cadence/CHANGELOG.md",
            "plugins/cadence-forge/CHANGELOG.md",
        ]);
        assert_eq!(
            missing_changelogs(&changed, &tracked),
            vec![Owed::PerPlugin("cadence".to_string())]
        );
    }

    #[test]
    fn empty_diff_owes_nothing() {
        let tracked = s(&["CHANGELOG.md"]);
        assert!(missing_changelogs(&[], &tracked).is_empty());
        let tracked_mono = s(&["plugins/cadence/CHANGELOG.md"]);
        assert!(missing_changelogs(&[], &tracked_mono).is_empty());
    }

    // --- fragment folder: root `changes/README.md` (CAM-3082) ---

    #[test]
    fn fragment_repo_new_entry_file_is_silent() {
        let changed = s(&["src/main.rs", "changes/add-thing.md"]);
        let tracked = s(&["CHANGELOG.md", "changes/README.md"]);
        assert!(missing_changelogs(&changed, &tracked).is_empty());
    }

    #[test]
    fn fragment_repo_new_entry_file_in_subfolder_is_silent() {
        let changed = s(&["src/main.rs", "changes/unreleased/add-thing.md"]);
        let tracked = s(&["CHANGELOG.md", "changes/README.md"]);
        assert!(missing_changelogs(&changed, &tracked).is_empty());
    }

    #[test]
    fn fragment_repo_without_entry_nudges_toward_the_folder() {
        let changed = s(&["src/main.rs"]);
        let tracked = s(&["CHANGELOG.md", "changes/README.md"]);
        let owed = missing_changelogs(&changed, &tracked);
        assert_eq!(owed, vec![Owed::Fragment]);
        assert!(owed[0].path().contains("changes/"), "{}", owed[0].path());
    }

    #[test]
    fn fragment_repo_editing_only_existing_entry_or_readme_still_nudges() {
        // Only a NEW file pays: editing the folder's README or an entry that
        // was already on the base is not this branch's entry.
        let changed = s(&["src/main.rs", "changes/README.md", "changes/old.md"]);
        let tracked = s(&["CHANGELOG.md", "changes/README.md", "changes/old.md"]);
        assert_eq!(missing_changelogs(&changed, &tracked), vec![Owed::Fragment]);
    }

    #[test]
    fn fragment_repo_root_changelog_edit_still_satisfies() {
        let changed = s(&["src/main.rs", "CHANGELOG.md"]);
        let tracked = s(&["CHANGELOG.md", "changes/README.md"]);
        assert!(missing_changelogs(&changed, &tracked).is_empty());
    }

    #[test]
    fn monorepo_fragment_entry_under_plugin_folder_pays_that_plugin() {
        let changed = s(&[
            "plugins/cadence/skills/attune/SKILL.md",
            "changes/cadence/add-thing.md",
        ]);
        let tracked = s(&["plugins/cadence/CHANGELOG.md", "changes/README.md"]);
        assert!(missing_changelogs(&changed, &tracked).is_empty());
    }

    #[test]
    fn monorepo_fragment_repo_without_entry_names_the_plugin_folder() {
        let changed = s(&["plugins/cadence/skills/attune/SKILL.md"]);
        let tracked = s(&["plugins/cadence/CHANGELOG.md", "changes/README.md"]);
        let owed = missing_changelogs(&changed, &tracked);
        assert_eq!(owed, vec![Owed::PluginFragment("cadence".to_string())]);
        assert!(
            owed[0].path().contains("changes/cadence/"),
            "{}",
            owed[0].path()
        );
    }

    #[test]
    fn monorepo_fragment_entry_for_another_plugin_does_not_pay() {
        let changed = s(&[
            "plugins/cadence/skills/attune/SKILL.md",
            "changes/other/add-thing.md",
            "changes/add-thing.md",
        ]);
        let tracked = s(&["plugins/cadence/CHANGELOG.md", "changes/README.md"]);
        assert_eq!(
            missing_changelogs(&changed, &tracked),
            vec![Owed::PluginFragment("cadence".to_string())]
        );
    }

    #[test]
    fn monorepo_fragment_repo_existing_entry_edit_does_not_pay() {
        let changed = s(&[
            "plugins/cadence/skills/attune/SKILL.md",
            "changes/cadence/old.md",
        ]);
        let tracked = s(&[
            "plugins/cadence/CHANGELOG.md",
            "changes/README.md",
            "changes/cadence/old.md",
        ]);
        assert_eq!(
            missing_changelogs(&changed, &tracked),
            vec![Owed::PluginFragment("cadence".to_string())]
        );
    }

    #[test]
    fn monorepo_fragment_repo_plugin_changelog_edit_still_pays() {
        let changed = s(&[
            "plugins/cadence/skills/attune/SKILL.md",
            "plugins/cadence/CHANGELOG.md",
        ]);
        let tracked = s(&["plugins/cadence/CHANGELOG.md", "changes/README.md"]);
        assert!(missing_changelogs(&changed, &tracked).is_empty());
    }

    #[test]
    fn monorepo_without_fragment_readme_ignores_changes_folder() {
        let changed = s(&[
            "plugins/cadence/skills/attune/SKILL.md",
            "changes/cadence/add-thing.md",
        ]);
        let tracked = s(&["plugins/cadence/CHANGELOG.md"]);
        assert_eq!(
            missing_changelogs(&changed, &tracked),
            vec![Owed::PerPlugin("cadence".to_string())]
        );
    }

    #[test]
    fn changes_folder_without_readme_is_not_a_fragment_repo() {
        // A `changes/` folder alone is not the signal; the root README is.
        let changed = s(&["src/main.rs", "changes/add-thing.md"]);
        let tracked = s(&["CHANGELOG.md"]);
        assert_eq!(missing_changelogs(&changed, &tracked), vec![Owed::RepoRoot]);
    }

    #[test]
    fn nested_changes_readme_is_not_a_fragment_repo() {
        let changed = s(&["src/main.rs", "docs/changes/add-thing.md"]);
        let tracked = s(&["CHANGELOG.md", "docs/changes/README.md"]);
        assert_eq!(missing_changelogs(&changed, &tracked), vec![Owed::RepoRoot]);
    }

    #[test]
    fn tracked_paths_at_base_include_the_changes_folder() {
        let work = tempfile::tempdir().unwrap();
        let dir = work.path();
        git_in(dir, &["init", "-q", "-b", "main"]);
        git_in(dir, &["config", "user.email", "t@t"]);
        git_in(dir, &["config", "user.name", "t"]);
        write_file(dir, "CHANGELOG.md", "# c\n");
        write_file(dir, "changes/README.md", "entries\n");
        write_file(dir, "changes/old.md", "- old\n");
        write_file(dir, "src/main.rs", "fn main() {}\n");
        git_in(dir, &["add", "."]);
        git_in(dir, &["commit", "-q", "-m", "init"]);
        let mut paths = tracked_changelog_paths(dir.to_str().unwrap(), "HEAD").unwrap();
        paths.sort();
        assert_eq!(
            paths,
            s(&["CHANGELOG.md", "changes/README.md", "changes/old.md"])
        );
    }

    /// Root-class repo with a root `changes/README.md`, a bare `origin`, and a
    /// `feat` branch that changes code and adds `changes/<slug>.md` when
    /// `with_entry` is set.
    fn init_fragment_repo(with_entry: bool) -> (tempfile::TempDir, tempfile::TempDir) {
        let bare = tempfile::tempdir().unwrap();
        git_in(bare.path(), &["init", "-q", "--bare"]);
        let work = tempfile::tempdir().unwrap();
        let dir = work.path();
        git_in(dir, &["init", "-q", "-b", "main"]);
        git_in(dir, &["config", "user.email", "t@t"]);
        git_in(dir, &["config", "user.name", "t"]);
        git_in(dir, &["config", "core.autocrlf", "false"]);
        git_in(
            dir,
            &["remote", "add", "origin", bare.path().to_str().unwrap()],
        );
        write_file(dir, "CHANGELOG.md", "# Changelog\n");
        write_file(dir, "changes/README.md", "One file per PR.\n");
        write_file(dir, "src/main.rs", "fn main() {}\n");
        git_in(dir, &["add", "."]);
        git_in(dir, &["commit", "-q", "-m", "init"]);
        git_in(dir, &["push", "-q", "-u", "origin", "main"]);
        git_in(dir, &["checkout", "-q", "-b", "feat"]);
        write_file(dir, "src/main.rs", "fn main() { println!(); }\n");
        if with_entry {
            write_file(dir, "changes/print-a-line.md", "- Print a line.\n");
        }
        git_in(dir, &["add", "."]);
        git_in(dir, &["commit", "-q", "-m", "feat"]);
        (work, bare)
    }

    #[test]
    fn fragment_repo_pr_create_with_entry_file_is_silent() {
        let (work, _bare) = init_fragment_repo(true);
        let res = WarnChangelogEntry.run(&bash_in(work.path(), "gh pr create --title t"));
        assert_eq!(
            res.outcome,
            cadence_hooks_core::Outcome::Allow,
            "a new changes/ file is the entry: {:?}",
            res.message
        );
    }

    #[test]
    fn fragment_repo_pr_create_without_entry_names_the_folder() {
        let (work, _bare) = init_fragment_repo(false);
        let res = WarnChangelogEntry.run(&bash_in(work.path(), "gh pr create --title t"));
        assert_eq!(res.outcome, cadence_hooks_core::Outcome::Nudge);
        let msg = res.message.expect("nudge message");
        assert!(msg.contains("changes/"), "{msg}");
    }

    // --- is_plugin_changelog / changed_plugin_name edge cases ---

    #[test]
    fn is_plugin_changelog_requires_exact_shape() {
        assert!(is_plugin_changelog("plugins/cadence/CHANGELOG.md"));
        assert!(!is_plugin_changelog("CHANGELOG.md"));
        assert!(!is_plugin_changelog("plugins/cadence/docs/CHANGELOG.md"));
        assert!(!is_plugin_changelog("plugins/CHANGELOG.md"));
    }

    #[test]
    fn changed_plugin_name_non_plugin_path_is_none() {
        assert_eq!(changed_plugin_name("src/main.rs"), None);
        assert_eq!(changed_plugin_name("README.md"), None);
    }

    #[test]
    fn changed_plugin_name_file_directly_under_plugins_is_none() {
        // plugins/README.md has no plugin directory to own — segs[1] would be
        // a filename ("README.md"), not a plugin name, and nudging for
        // plugins/README.md/CHANGELOG.md is an obligation nothing can pay.
        assert_eq!(changed_plugin_name("plugins/README.md"), None);
        assert_eq!(changed_plugin_name("plugins/.gitkeep"), None);
    }

    #[test]
    fn file_directly_under_plugins_does_not_generate_an_unpayable_nudge() {
        let changed = s(&["plugins/README.md"]);
        let tracked = s(&["plugins/cadence/CHANGELOG.md"]);
        assert!(missing_changelogs(&changed, &tracked).is_empty());
    }

    // --- stacked PR integration tests (cadence-hooks#1706) ---

    struct FakeGh {
        response: Option<String>,
        calls: std::cell::RefCell<Vec<(Vec<String>, Option<String>)>>,
    }

    impl FakeGh {
        fn returning(response: Option<&str>) -> Self {
            Self {
                response: response.map(str::to_string),
                calls: std::cell::RefCell::new(Vec::new()),
            }
        }
    }

    impl GhBaseLookup for FakeGh {
        fn run_gh(&self, _dir: &str, args: &[&str], host: Option<&str>) -> Option<String> {
            self.calls.borrow_mut().push((
                args.iter().map(|s| (*s).to_string()).collect(),
                host.map(str::to_string),
            ));
            self.response.clone()
        }
    }

    fn git_in(dir: &std::path::Path, args: &[&str]) {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn write_file(dir: &std::path::Path, rel: &str, content: &str) {
        let path = dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
    }

    /// Build the exact #1706 reproduction repo with a bare `origin`:
    /// - `main` tracks `plugins/lower/CHANGELOG.md` and `plugins/upper/CHANGELOG.md`
    /// - `stack-base` changes `plugins/lower/skills/l/SKILL.md` WITHOUT a changelog entry (pushed)
    /// - `stack-top` (from `stack-base`) changes `plugins/upper/skills/u/SKILL.md`
    ///   and optionally `plugins/upper/CHANGELOG.md`.
    fn init_stacked_monorepo(
        update_upper_changelog: bool,
        track_stack_base: bool,
    ) -> (tempfile::TempDir, tempfile::TempDir) {
        let bare = tempfile::tempdir().unwrap();
        git_in(bare.path(), &["init", "-q", "--bare"]);

        let work = tempfile::tempdir().unwrap();
        let dir = work.path();
        git_in(dir, &["init", "-q", "-b", "main"]);
        git_in(dir, &["config", "user.email", "t@t"]);
        git_in(dir, &["config", "user.name", "t"]);
        git_in(dir, &["config", "core.autocrlf", "false"]);
        git_in(dir, &["config", "core.safecrlf", "false"]);
        git_in(
            dir,
            &["remote", "add", "origin", bare.path().to_str().unwrap()],
        );

        write_file(dir, "plugins/lower/CHANGELOG.md", "# lower\n");
        write_file(dir, "plugins/upper/CHANGELOG.md", "# upper\n");
        git_in(dir, &["add", "."]);
        git_in(dir, &["commit", "-q", "-m", "init"]);
        git_in(dir, &["push", "-q", "-u", "origin", "main"]);

        // Lower branch: changes plugins/lower/ without updating its changelog.
        git_in(dir, &["checkout", "-q", "-b", "stack-base"]);
        write_file(dir, "plugins/lower/skills/l/SKILL.md", "lower\n");
        git_in(dir, &["add", "."]);
        git_in(dir, &["commit", "-q", "-m", "lower change"]);
        git_in(dir, &["push", "-q", "-u", "origin", "stack-base"]);

        // Upper branch: stacked on stack-base, changes plugins/upper/.
        if track_stack_base {
            git_in(
                dir,
                &[
                    "checkout",
                    "-q",
                    "-b",
                    "stack-top",
                    "--track",
                    "origin/stack-base",
                ],
            );
        } else {
            git_in(dir, &["checkout", "-q", "-b", "stack-top"]);
        }
        write_file(dir, "plugins/upper/skills/u/SKILL.md", "upper\n");
        if update_upper_changelog {
            write_file(dir, "plugins/upper/CHANGELOG.md", "# upper\n- change\n");
        }
        git_in(dir, &["add", "."]);
        git_in(dir, &["commit", "-q", "-m", "upper change"]);

        (work, bare)
    }

    fn bash_in(dir: &std::path::Path, command: &str) -> HookInput {
        let mut input = make_bash(command);
        input.cwd = Some(dir.to_str().unwrap().to_string());
        input
    }

    #[test]
    fn stacked_pr_ready_checks_only_upper_plugin_via_gh_base_ref() {
        let (work, _bare) = init_stacked_monorepo(true, false);
        let gh = FakeGh::returning(Some(r#"{"baseRefName":"stack-base"}"#));
        let input = bash_in(work.path(), "gh pr ready 1");

        let res = run_with(&input, &gh, Some(Some("github.com")));
        assert_eq!(
            res.outcome,
            cadence_hooks_core::Outcome::Allow,
            "upper plugin updated its changelog; lower plugin's omission must not trigger a nudge: {:?}",
            res.message
        );
        let calls = gh.calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].0,
            s(&["pr", "view", "--json", "baseRefName", "--", "1"])
        );
    }

    #[test]
    fn stacked_pr_ready_nudges_only_upper_plugin_when_upper_changelog_missing() {
        let (work, _bare) = init_stacked_monorepo(false, false);
        let gh = FakeGh::returning(Some(r#"{"baseRefName":"stack-base"}"#));
        let input = bash_in(work.path(), "gh pr ready 1");

        let res = run_with(&input, &gh, Some(Some("github.com")));
        assert_eq!(res.outcome, cadence_hooks_core::Outcome::Nudge);
        let msg = res.message.expect("nudge message");
        assert!(msg.contains("plugins/upper/CHANGELOG.md"), "{msg}");
        assert!(
            !msg.contains("plugins/lower/CHANGELOG.md"),
            "lower plugin must not be blamed on the upper PR: {msg}"
        );
    }

    #[test]
    fn stacked_pr_create_with_base_flag_checks_only_upper_without_calling_gh() {
        let (work, _bare) = init_stacked_monorepo(true, false);
        let gh = FakeGh::returning(Some(r#"{"baseRefName":"should-not-be-called"}"#));
        let input = bash_in(work.path(), "gh pr create --base stack-base --title upper");

        let res = run_with(&input, &gh, Some(Some("github.com")));
        assert_eq!(res.outcome, cadence_hooks_core::Outcome::Allow);
        assert!(
            gh.calls.borrow().is_empty(),
            "gh pr create --base must not shell out to gh"
        );
    }

    #[test]
    fn stacked_pr_create_with_base_flag_nudges_only_upper_when_missing() {
        let (work, _bare) = init_stacked_monorepo(false, false);
        let gh = FakeGh::returning(None);
        let input = bash_in(work.path(), "gh pr create -B stack-base --title upper");

        let res = run_with(&input, &gh, Some(Some("github.com")));
        assert_eq!(res.outcome, cadence_hooks_core::Outcome::Nudge);
        let msg = res.message.expect("nudge message");
        assert!(msg.contains("plugins/upper/CHANGELOG.md"), "{msg}");
        assert!(!msg.contains("plugins/lower/CHANGELOG.md"), "{msg}");
    }

    #[test]
    fn stacked_pr_ready_falls_back_to_tracked_upstream_when_offline() {
        // Offline / bare-origin repo where stack-top tracks origin/stack-base.
        let (work, _bare) = init_stacked_monorepo(true, true);
        let input = bash_in(work.path(), "gh pr ready 1");

        // Uses real Check::run (bare origin skips gh spawn, falls back to tracked_upstream_base).
        let res = WarnChangelogEntry.run(&input);
        assert_eq!(
            res.outcome,
            cadence_hooks_core::Outcome::Allow,
            "offline tracked upstream must resolve stack-base and stay silent: {:?}",
            res.message
        );
    }

    #[test]
    fn stacked_pr_merge_uses_gh_base_ref_with_no_selector() {
        let (work, _bare) = init_stacked_monorepo(true, false);
        let gh = FakeGh::returning(Some(r#"{"baseRefName":"stack-base"}"#));
        let input = bash_in(work.path(), "gh pr merge --squash");

        let res = run_with(&input, &gh, Some(Some("github.com")));
        assert_eq!(res.outcome, cadence_hooks_core::Outcome::Allow);
        let calls = gh.calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, s(&["pr", "view", "--json", "baseRefName"]));
    }

    #[test]
    fn stacked_pr_with_unresolvable_base_fails_open() {
        // ADR-0001: if GitHub reports a base branch not present locally, fail
        // open rather than diffing against origin/main and blaming lower PRs.
        let (work, _bare) = init_stacked_monorepo(true, false);
        let gh = FakeGh::returning(Some(r#"{"baseRefName":"not-fetched-locally"}"#));
        let input = bash_in(work.path(), "gh pr ready 1");

        let res = run_with(&input, &gh, Some(Some("github.com")));
        assert_eq!(res.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn untrusted_host_never_calls_gh() {
        let (work, _bare) = init_stacked_monorepo(true, false);
        let gh = FakeGh::returning(Some(r#"{"baseRefName":"stack-base"}"#));
        let input = bash_in(
            work.path(),
            "gh pr ready https://evil.example.com/owner/repo/pull/1",
        );

        let _ = run_with(&input, &gh, Some(Some("github.com")));
        assert!(
            gh.calls.borrow().is_empty(),
            "untrusted host must not trigger a gh request"
        );
    }
}
