//! Deterministic living-plan guards — the mid-execution and PR-boundary
//! nudges the lifecycle shipped without (cadence-hooks#429, the
//! living-plan-guards plan's Task 3; evidence that prose alone fails:
//! cadence#942).
//!
//! Two advisory checks, both bound to the plan doc for the CURRENT branch:
//!
//! - **`nudge-plan-tick` (PostToolUse:Bash).** After a successful `git
//!   commit` in a repo whose current branch has an in-flight plan doc that
//!   neither the last three commits nor the working tree touched, nudge once
//!   per session to tick the plan. cadence-rules § Plan Execution asks for
//!   ticks "as work lands" — not on every commit — so the guard tolerates a
//!   three-commit gap and fires at most once per session (friction canon:
//!   spend friction only where it is load-bearing). Because it lands after
//!   the work commit, the copy names `git commit --amend` for an unpushed
//!   commit, so the tick can join it rather than ride a follow-up
//!   (cameronsjo/cadence-hooks#691).
//! - **`warn-plan-ready-flip` (PreToolUse:Bash).** `gh pr ready` / `gh pr
//!   merge` while the branch's plan still reads `status: in-flight` or
//!   carries unticked checkboxes ⇒ warn. The PR-ready flip is one of the
//!   three consumption points where the index must reconcile against ground
//!   truth (ADR-0038); this is its deterministic backstop.
//!
//! Both warn, never block (friction canon), and fail open on every internal
//! failure (ADR-0001): no cwd, no repo, no plan, an unreadable file, or a
//! failed git spawn all degrade to a silent allow. Plan frontmatter is
//! untrusted committed text — everything rendered into a nudge is either
//! static or passes [`crate::identity::sanitize_field`].
//!
//! A third check, the one guard here that can block:
//!
//! - **`lint-plan-shape` (PreToolUse:ExitPlanMode).** The call-side
//!   plan-shape gate (the plan-shape-gate plan, 2026-08-23). A top-level
//!   `ExitPlanMode` whose plan carries no settled `Panel:` line is blocked
//!   before the operator ever sees it — the persist-time lint
//!   (cadence-hooks#675) runs at PostToolUse, after approval, so it could not
//!   catch a harness-template plan (Context/Changes/Verification, no panel,
//!   no alternatives, no checkbox tasks) presented unasked. A line settles
//!   when it states an outcome; only a missing, pending, trivial or
//!   unfilled-template line blocks ([`plan_scan::panel_line_settled`],
//!   cameronsjo/cadence-hooks#1675). The block is static text carrying only
//!   the fix: the first `Panel:` line is the one judged, and the two
//!   canonical shapes (`Panel: <seats> ran — …`, `Panel: none — <reason>`).
//!   A settled `Panel:` line with other stanzas missing draws one nudge
//!   sentence instead. Subagent-originated calls
//!   (`agent_id` on the payload) allow silently — a planner subagent
//!   produces a pre-panel draft by design — and every internal failure (no
//!   plan text obtainable, unreadable plan-store file) allows (ADR-0001).
//!   The gate enforces the artifact's *shape*, not that attune ran or that
//!   the operator asked; those stay prose-governed — but both allow
//!   outcomes (a stanza nudge, and a reminders-only nudge on a
//!   template-shaped plan) carry two static presentation-time reminders:
//!   subagents stopped, operator asked to see the plan (the
//!   presentation-reminders plan, 2026-08-26; deliberately not
//!   telemetry-driven).

use crate::plan_scan::{self, InFlightPlan};
use cadence_hooks_core::markers::{self, MarkerTarget, resolve_ship_target};
use cadence_hooks_core::shell::{
    PrSelector, basename, carries_undo_flag, command_segments, gh_pr_segments, pr_flip_segments,
    pr_selector, ship_target, tokenize,
};
use cadence_hooks_core::{Check, CheckResult, HookInput};
use std::path::Path;

/// Cap on bytes read from a plan body when counting checkboxes — the same
/// generous bound `persist_plan` applies to idempotency reads.
const PLAN_BODY_READ_CAP_BYTES: u64 = 1024 * 1024;

/// How many recent commits may omit the plan file before the tick nudge
/// fires. One commit rarely warrants a tick; three commits of silence is the
/// "work landed, index went stale" signal ADR-0038's read-time repair exists
/// for.
const TICK_NUDGE_COMMIT_WINDOW: &str = "-3";

/// Session-marker kind for the once-per-session tick-nudge dedupe.
const TICK_NUDGE_MARKER_KIND: &str = "plan-tick-nudge";

/// Nudge after a successful commit that left the branch's in-flight plan
/// untouched (advisory, once per session).
pub struct NudgePlanTick;

impl Check for NudgePlanTick {
    fn name(&self) -> &str {
        "nudge-plan-tick"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        run_nudge_plan_tick(input)
    }
}

/// Warn on `gh pr ready` / `gh pr merge` while the branch's plan is
/// unreconciled (advisory).
pub struct WarnPlanReadyFlip;

impl Check for WarnPlanReadyFlip {
    fn name(&self) -> &str {
        "warn-plan-ready-flip"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        run_warn_plan_ready_flip(input)
    }
}

/// Block `ExitPlanMode` on a plan with no settled `Panel:` line; nudge on
/// other missing template stanzas (the one blocking plan guard).
pub struct LintPlanShape;

impl Check for LintPlanShape {
    fn name(&self) -> &str {
        "lint-plan-shape"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        // Same defense-in-depth as `persist-plan-approval`: this fires on
        // every top-level ExitPlanMode, and a panic here must allow, never
        // block (ADR-0001).
        std::panic::catch_unwind(|| run_lint_plan_shape(input))
            .unwrap_or_else(|_| CheckResult::allow())
    }
}

/// The in-band escape the block names: one line the operator (or Claude, on
/// the operator's say-so) adds to the plan to assert no panel ran. Static
/// text — the block message never carries matched plan content
/// (cameronsjo/cadence-hooks#715).
const PANEL_ESCAPE_TEMPLATE: &str = "Panel: none — <reason>";

/// The canonical shape for a panel that ran, named beside the escape. Static
/// text, like [`PANEL_ESCAPE_TEMPLATE`].
const PANEL_RAN_TEMPLATE: &str = "Panel: <seats> ran — N findings, M folded in, K declined";

/// Presentation-time reminders, carried on every top-level `ExitPlanMode`
/// outcome (the presentation-reminders plan, 2026-08-26). Static text by
/// ruling — deliberately NOT telemetry-driven: `subagents.jsonl` is not
/// reliable enough to gate on, so the guard reminds instead of detecting.
const SUBAGENTS_REMINDER: &str = "Make sure all your subagents have stopped.";

/// The attune presentation-hold doctrine, surfaced at the call that presents.
const OPERATOR_ASK_REMINDER: &str = "Did your operator ask to see the plan?";

pub fn run_lint_plan_shape(input: &HookInput) -> CheckResult {
    if input.tool_name() != Some("ExitPlanMode") {
        return CheckResult::allow();
    }
    // A subagent-originated call: attune's planner-subagent path and the
    // harness's own Plan agent produce pre-panel drafts by design, and the
    // top-level session is the one that presents. (On claude-code 2.1.241 a
    // subagent cannot call ExitPlanMode at all — this arm is defensive.)
    if input.agent_id().is_some() {
        return CheckResult::allow();
    }
    let Some(plan) = plan_text(input) else {
        // ADR-0001 allow, but not a silent one (cameronsjo/cadence-hooks#1256
        // M-3): a `planFilePath` that yields no plan — outside
        // `<config_dir>/plans` (a user-configured plans directory, another
        // CLAUDE_CONFIG_DIR) or unreadable inside it — means the one blocking
        // plan guard judged nothing. Record it in `failopen.jsonl`.
        // No plan text and no `planFilePath` at all is the same miss
        // (#1277 gate-2 m-3).
        log_unjudged(
            match input.plan_file_path() {
                Some(path) => {
                    let root = cadence_hooks_core::paths::claude_config_dir().join("plans");
                    plan_store_miss(Path::new(path), &root)
                }
                None => "no-plan-text",
            },
            input.session_id(),
        );
        return CheckResult::allow();
    };
    judge_plan_shape(&plan)
}

/// Why a `planFilePath` produced no plan to judge — static text only, never
/// the payload's path (the `failopen.jsonl` discipline, cadence-hooks#959).
/// Lexical: the containment-checked read already decided; this only labels.
fn plan_store_miss(path: &Path, plan_store_root: &Path) -> &'static str {
    let inside = path.starts_with(plan_store_root)
        || plan_store_root
            .canonicalize()
            .is_ok_and(|root| path.starts_with(root));
    if inside {
        "plan-store-file-unreadable"
    } else {
        "plan-file-outside-store"
    }
}

/// Record a `lint-plan-shape` allow that judged nothing.
fn log_unjudged(case: &str, session_id: Option<&str>) {
    cadence_hooks_metrics::log_failopen(
        "unjudged",
        Some("session"),
        Some("lint-plan-shape"),
        env!("CARGO_PKG_VERSION"),
        Some(case),
        session_id,
    );
}

/// The plan text to judge: the call-side inline `tool_input.plan` first (what
/// the 2.1.241 PreToolUse payload carries — Task 0 of the plan-shape-gate
/// plan), else a bounded, containment-checked read of the harness plan-store
/// file named by `planFilePath` (the same reader `persist_plan` trusts).
/// `None` when neither yields text — fail open.
fn plan_text(input: &HookInput) -> Option<String> {
    if let Some(inline) = input.tool_input_plan().filter(|p| !p.trim().is_empty()) {
        return Some(inline.to_string());
    }
    input
        .plan_file_path()
        .and_then(crate::persist_plan::read_plan_store_file)
}

/// The pure decision: block on an unsettled `Panel:` line with the fix alone
/// (the first-line rule and the two canonical shapes); nudge on a settled
/// line with other stanzas missing; nudge just the presentation reminders on
/// a template-shaped plan. Both allow paths carry both reminders; the block
/// carries neither, since the re-call's allow nudge does.
fn judge_plan_shape(plan: &str) -> CheckResult {
    let missing = plan_scan::missing_stanzas(plan);
    if missing.is_empty() {
        return CheckResult::nudge(format!(
            "plan-shape gate: {SUBAGENTS_REMINDER} {OPERATOR_ASK_REMINDER}"
        ));
    }
    if missing.contains(&plan_scan::PANEL_STANZA) {
        // Only the `Panel:` line blocks, and the block carries the fix alone:
        // the other stanzas, the template pointer and both presentation
        // reminders come back on the re-call's allow nudge, so repeating them
        // here only lengthens the round trip (cameronsjo/cadence-hooks#1675).
        // The other stanzas are never called mandatory (cadence-hooks#1019).
        // Naming the first-line rule keeps a fix from appending a second
        // `Panel:` line under the unsettled one, which would block again.
        return CheckResult::block(format!(
            "plan-shape gate: no settled Panel: line (the first Panel: line is the one \
             judged; replace it, don't add another). Then re-call ExitPlanMode. \
             Panel ran: `{PANEL_RAN_TEMPLATE}`. No panel: `{PANEL_ESCAPE_TEMPLATE}`."
        ));
    }
    CheckResult::nudge(format!(
        "plan-shape gate: plan lacks {} — advisory, from {}. {SUBAGENTS_REMINDER} \
         {OPERATOR_ASK_REMINDER}",
        missing.join(", "),
        plan_scan::TEMPLATE_POINTER
    ))
}

pub fn run_nudge_plan_tick(input: &HookInput) -> CheckResult {
    // Structural gate, not a substring (security review of this change): a
    // bare `contains("commit")` is satisfied by `cat docs/commit-policy.md`,
    // whose stdout a repo-controlled file could shape into a fake summary
    // line — spending the once-per-session marker and silencing the real
    // nudge. `is_git_commit` parses the command as a git-commit invocation.
    let Some(command) = input.command() else {
        return CheckResult::allow();
    };
    if !cadence_hooks_metrics::common::is_git_commit(command) {
        return CheckResult::allow();
    }
    // The success signal is git's own commit summary line (`[branch abc1234]
    // subject`) in stdout — Bash tool responses carry no exit code, and an
    // aborted commit (hook rejection, empty index) prints no such line, so
    // this doubles as the "commit actually landed" gate the plan requires.
    let Some(stdout) = input.tool_response_stdout() else {
        return CheckResult::allow();
    };
    if !commit_summary_present(stdout) {
        return CheckResult::allow();
    }
    let Some(cwd) = input.cwd.as_deref() else {
        return CheckResult::allow();
    };
    let Some(repo_root) = crate::registry::repo_root(cwd) else {
        return CheckResult::allow();
    };

    // Once per session per repo: a second qualifying commit in the same
    // session stays silent — the operator heard the nudge already.
    let marker = markers::session_marker(input, TICK_NUDGE_MARKER_KIND, repo_root.to_str());
    if marker.exists() {
        return CheckResult::allow();
    }

    let Some(plan) = plan_for_tick_nudge(&repo_root, input.session_id.as_deref()) else {
        return CheckResult::allow();
    };
    let root_str = repo_root.to_string_lossy();

    // The plan was touched recently, or is dirty in the working tree (the
    // operator is mid-edit) — either way the index is being maintained.
    if recent_commits_touch(&root_str, &plan.rel_path)
        || working_tree_touches(&root_str, &plan.rel_path)
    {
        return CheckResult::allow();
    }

    // Atomic claim (`create_new`) BEFORE emitting, so a concurrent double-fire
    // can't nudge twice — the `exists()` above is only the cheap short-circuit;
    // this is the real gate (code review of this change: exists-then-write is
    // a TOCTOU the doc must not oversell). A failed claim from a race means
    // the sibling spoke; any other failure degrades to a possible repeat
    // nudge, never a miss.
    if !claim_marker(&marker) {
        return CheckResult::allow();
    }
    let rel = crate::identity::sanitize_field(&plan.rel_path, crate::identity::MAX_FIELD_DISPLAY);
    CheckResult::nudge(format!(
        "living plan untouched: the last commits didn't tick {rel} — tick completed boxes and \
         bump its updated:/next: (the commit that lands work is the commit that touches the \
         plan; cadence-rules § Plan Execution). If the commit that just landed is unpushed, \
         `git commit --amend` folds the tick into it instead of a follow-up commit. Once per \
         session; already-reconciled plans never see this."
    ))
}

pub fn run_warn_plan_ready_flip(input: &HookInput) -> CheckResult {
    let Some(command) = input.command() else {
        return CheckResult::allow();
    };
    let mut flips = pr_flip_segments(command);
    flips.extend(windowed_flips(command));
    if flips.is_empty() {
        return CheckResult::allow();
    }
    let Some(cwd) = input.cwd.as_deref() else {
        return CheckResult::allow();
    };
    let Some(repo_root) = crate::registry::repo_root(cwd) else {
        return CheckResult::allow();
    };
    let Some(plan) = plan_for_tick_nudge(&repo_root, input.session_id.as_deref()) else {
        return CheckResult::allow();
    };
    // The plan speaks for the cwd's branch only, so a flip aimed anywhere
    // else says nothing about it (cadence-hooks#972).
    let branch = plan.branch.as_deref().unwrap_or_default();
    // Each check resolves the checkout through git, so a flood of flips
    // aimed elsewhere (`gh pr ready 1 -R x/y; ` × 10 000) spawned git per flip
    // and ran seconds past the hook deadline (cadence-hooks#1150). Identical
    // flips are judged once; past the cap, the unjudged remainder counts as a
    // flip of this branch — the advisory's nudge direction.
    flips.sort_unstable();
    flips.dedup();
    if flips.len() <= MAX_JUDGED_FLIPS
        && !flips
            .iter()
            .any(|tokens| flips_the_cwd_branch(tokens, cwd, branch))
    {
        return CheckResult::allow();
    }

    let unticked = unticked_boxes(&plan.path);
    let in_flight = plan.status == "in-flight";
    if !in_flight && unticked == 0 {
        return CheckResult::allow();
    }

    let rel = crate::identity::sanitize_field(&plan.rel_path, crate::identity::MAX_FIELD_DISPLAY);
    let status = crate::identity::sanitize_field(&plan.status, crate::identity::MAX_FIELD_DISPLAY);
    let boxes = match unticked {
        0 => String::new(),
        n => format!(" and {n} unticked checkbox(es)"),
    };
    CheckResult::nudge(format!(
        "ready-flip check: {rel} still shows status: {status}{boxes} — the PR-ready flip is a \
         reconcile point (ADR-0038): tick what shipped, set status:/next:, commit the plan, \
         then flip. Advisory only."
    ))
}

/// How many distinct flips [`run_warn_plan_ready_flip`] resolves against the
/// checkout before it stops judging and nudges. Real commands carry one or
/// two; each judgment can spawn git.
const MAX_JUDGED_FLIPS: usize = 32;

/// Flips the shared matcher does not see because a prefix outside the
/// transparent set sits in front of `gh` (`sudo`, `timeout 60`, `nice -n 5`,
/// `xargs`, `env -u X`, `command -p`, `watch`). This is the guard's original
/// token-window scan, kept beside [`pr_flip_segments`] so moving onto the
/// shared matcher did not lose those spellings (cadence-hooks#1070 review
/// I1). Each hit is returned from its `gh` token on, so
/// [`flips_the_cwd_branch`] still reads its `-R` and selector.
///
/// **Detector direction only**, and advisory: a `gh pr merge` in argument
/// position (`echo gh pr merge`) also matches, which costs at most a
/// spurious nudge. The window is `gh pr <sub>` adjacent, so a global `-R`
/// behind a non-transparent prefix (`sudo gh -R o/r pr ready 1`) is not seen
/// here. A window with an inline `GH_REPO=`/`GH_HOST=` anywhere before its
/// `gh` (`env -u X GH_REPO=o/r gh pr ready 12`) is skipped: the slice would
/// drop the retarget and read the flip as this checkout's.
fn windowed_flips(command: &str) -> Vec<Vec<String>> {
    command_segments(command)
        .into_iter()
        .flat_map(|segment| {
            let tokens = tokenize(&segment);
            // An inline retarget ahead of `gh` would be dropped by the slice
            // below, so no window at or past the first one is read at all.
            let retarget = tokens
                .iter()
                .position(|t| t.starts_with("GH_REPO=") || t.starts_with("GH_HOST="))
                .unwrap_or(tokens.len());
            let starts: Vec<usize> = (0..tokens.len().saturating_sub(2).min(retarget + 1))
                .filter(|&i| {
                    basename(&tokens[i]) == "gh"
                        && tokens[i + 1] == "pr"
                        && matches!(tokens[i + 2].as_str(), "ready" | "merge")
                })
                .collect();
            // A segment the shared matcher reads is left to it: slicing from
            // `gh` here would drop an inline `GH_REPO=` in front of it. Asked
            // only once a window exists: the question re-expands the segment,
            // and asking it of every segment made a wrapper-nested 200 KB
            // command re-expand each of its copies (cadence-hooks#1144 review).
            if starts.is_empty() || !gh_pr_segments(&segment).is_empty() {
                return Vec::new();
            }
            // Linear in the segment (cadence-hooks#1150): the first window
            // carries the whole tail — the argv its `gh` actually receives —
            // and each later one, a `gh pr …` sitting inside that argv, ends
            // where the next begins. Copying the tail for every window made a
            // 200 KB `sudo gh pr ready …` flood quadratic.
            starts
                .iter()
                .enumerate()
                .filter_map(|(n, &i)| {
                    let end = match n {
                        0 => tokens.len(),
                        _ => starts.get(n + 1).copied().unwrap_or(tokens.len()),
                    };
                    let window = &tokens[i..end];
                    (window[2] == "merge" || !carries_undo_flag(&window[3..])).then(|| {
                        let mut flip = window.to_vec();
                        flip[0] = "gh".to_string();
                        flip
                    })
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Does this flip segment act on the PR of the branch checked out in `cwd`
/// (named `branch`)? The plan guard binds to that branch, so it speaks only
/// for a flip of that branch's PR (cadence-hooks#972). The tokens come from
/// [`pr_flip_segments`], the matcher the ready-flip guards share
/// (cadence-hooks#778).
///
/// The target is read from the command text, the way the polish gate reads a
/// ship's ([`resolve_ship_target`]): every `-R`/`--repo`/`GH_REPO=` value
/// must name one of the cwd repo's remotes. A PR URL names its own repo, so
/// it joins that comparison. A branch selector must be `branch` itself.
///
/// Anything this cannot read stays quiet: an unreadable selector, a repo
/// value that is no remote here, or a branch selector naming another branch.
/// A PR **number** in the cwd's own repo still counts as a flip of this
/// branch, as it always has: telling which branch a number belongs to needs
/// a network call this local guard does not make. An exported `GH_REPO`
/// leaves no token behind and is not seen.
fn flips_the_cwd_branch(tokens: &[String], cwd: &str, branch: &str) -> bool {
    let mut target = ship_target(tokens);
    // The polish gate reads a numbered PR from the default branch as
    // "cannot check" (cadence-hooks#1005). This guard's documented reading is
    // the opposite — a number in the cwd's own repo IS a flip of this branch's
    // PR — so it opts out of that rule.
    target.names_pr = false;
    match pr_selector(tokens) {
        PrSelector::None | PrSelector::Number(_) => {}
        PrSelector::Url {
            host, owner, repo, ..
        } => target.repos.push(format!("{host}/{owner}/{repo}")),
        PrSelector::Other(selector) => {
            if selector != branch {
                return false;
            }
        }
        PrSelector::Unreadable => return false,
    }
    matches!(
        resolve_ship_target(&target, Some(cwd)),
        MarkerTarget::Local { .. }
    )
}

/// Atomically claim `path` with `create_new`: `true` means this invocation
/// owns the claim; `AlreadyExists` means a sibling got there first; any other
/// failure (unwritable marker dir) claims anyway — for an advisory nudge the
/// cheap failure is a repeat, never a miss.
fn claim_marker(path: &Path) -> bool {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(_) => true,
    }
}

/// The in-flight plan doc bound to the repo's current branch for guard checks
/// (cadence-hooks#1676).
///
/// Binding is exact `branch:` equality — a plan carrying a stale or absent
/// `branch:` is a silent no-fire. When exactly one committable in-flight plan
/// is bound to the current branch, returns it. When multiple plans share the
/// branch (e.g. shared `main` with several in-flight plans), narrows to a
/// unique plan whose `approved_session_id` matches `session_id`; otherwise
/// returns `None` rather than naming an unrelated plan.
fn plan_for_tick_nudge(repo_root: &Path, session_id: Option<&str>) -> Option<InFlightPlan> {
    let plans = plans_for_current_branch(repo_root);
    if plans.len() <= 1 {
        return plans.into_iter().next();
    }
    let sid = session_id.filter(|s| !s.is_empty())?;
    let mut owned: Vec<InFlightPlan> = plans
        .into_iter()
        .filter(|plan| plan.approved_session_id.as_deref() == Some(sid))
        .collect();
    if owned.len() == 1 { owned.pop() } else { None }
}

/// Every committable in-flight plan bound to the current branch, in scan order.
fn plans_for_current_branch(repo_root: &Path) -> Vec<InFlightPlan> {
    let Some(branch) =
        cadence_hooks_core::gitstate::GitState::resolve(repo_root).and_then(|gs| gs.branch)
    else {
        return Vec::new();
    };
    let plans: Vec<InFlightPlan> = plan_scan::in_flight_plans(repo_root)
        .into_iter()
        .filter(|plan| plan.branch.as_deref() == Some(branch.as_str()))
        .collect();
    if plans.is_empty() {
        return plans;
    }
    let ignored = git_ignored(
        &repo_root.to_string_lossy(),
        plans.iter().map(|p| p.rel_path.as_str()),
    );
    plans
        .into_iter()
        .filter(|plan| !ignored.contains(&plan.rel_path))
        .collect()
}

/// The subset of `rel_paths` git ignores, from one
/// `git check-ignore -z --stdin` spawn bounded by the shared hook deadline
/// ([`cadence_hooks_core::shell::run_git_bounded_input`]). NUL-delimited on
/// both sides (git accepts `-z` only with `--stdin`), so a path holding `"`,
/// `\`, or a control byte is never C-quoted and still matches (#1651). No
/// output, a failed spawn, or a timeout reads as "none ignored", so the
/// guards keep their old behavior when git can't answer.
pub(crate) fn git_ignored<'a>(
    repo_root: &str,
    rel_paths: impl Iterator<Item = &'a str>,
) -> Vec<String> {
    use cadence_hooks_core::shell::{GitSpawn, run_git_bounded_input};

    let mut payload = Vec::new();
    for path in rel_paths {
        payload.extend_from_slice(path.as_bytes());
        payload.push(0);
    }
    if payload.is_empty() {
        return Vec::new();
    }
    let mut cmd = std::process::Command::new("git");
    cmd.args([
        "-C",
        repo_root,
        "-c",
        "core.quotePath=false",
        "check-ignore",
        "-z",
        "--stdin",
    ]);
    match run_git_bounded_input(&mut cmd, Some(payload)) {
        GitSpawn::Completed(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
            .split('\0')
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

/// The plans folders a commit-time check should pass to `git status`,
/// relative to `repo_root` and existing on disk: the repo's configured
/// `CADENCE_PLANS_DIR` and `docs/plans` (cadence#2153).
pub fn plan_status_pathspecs(repo_root: &Path) -> Vec<String> {
    crate::persist_plan::scan_plans_dirs(repo_root)
        .into_iter()
        .filter(|d| crate::persist_plan::plans_dir_path(repo_root, d).is_dir())
        .collect()
}

/// The commit-time pre-arm of the plan tick (cadence-hooks#691): the repo
/// root's `git status --porcelain` says the current branch's in-flight plan
/// is **modified but not staged** — the tick exists and is about to miss the
/// commit. Returns the plan's repo-relative path, sanitized for display.
///
/// Read this against [`run_nudge_plan_tick`], which treats a dirty plan as
/// *maintained* and stays silent: after the commit it is too late to fold the
/// tick in, so a dirty-but-unstaged plan means "maintained" there and "about
/// to miss" here. Deliberately no unticked-box clause — an in-flight plan
/// always has unticked boxes.
///
/// Only the index-clean, worktree-modified state (` M`) counts. A staged plan
/// (`M `, `MM`, `A `) is already in the commit's diff; an untracked plan is
/// already named by the untracked-files warning. The scan is skipped unless a
/// ` M *.md` path in the scanned folders exists, so an ordinary commit pays
/// nothing. Fails open on every input (no repo, no plan): `None`.
///
/// `porcelain` is `git status --porcelain -z` output, whose paths are
/// relative to the repo root and never quoted (plain `--porcelain` puts a
/// path with a space in double quotes, so a plans folder named
/// `Second Brain/...` would never match).
pub fn unstaged_plan_at_commit(cwd: &str, porcelain: &str) -> Option<String> {
    let candidates: Vec<&str> = porcelain_z_entries(porcelain)
        .into_iter()
        .filter_map(|(code, path)| (code == " M").then_some(path))
        .filter(|path| path.ends_with(".md"))
        .collect();
    if candidates.is_empty() {
        return None;
    }
    let repo_root = crate::registry::repo_root(cwd)?;
    // Every plan on the branch, not just the first: with a configured plans
    // folder scanned first, a docs/plans plan must still be caught here.
    plans_for_current_branch(&repo_root)
        .into_iter()
        .find(|plan| candidates.iter().any(|path| *path == plan.rel_path))
        .map(|plan| {
            crate::identity::sanitize_field(&plan.rel_path, crate::identity::MAX_FIELD_DISPLAY)
        })
}

/// Split `git status --porcelain -z` output into `(XY, path)` pairs. Each
/// entry is `XY path`, NUL-terminated; a rename or copy (`R`/`C` in either
/// column) is followed by its source path as a bare entry, which is skipped.
/// A caller whose git runner trimmed the output may have lost the first
/// entry's leading space (` M x` → `M x`); that entry is read as ` M`.
pub fn porcelain_z_entries(output: &str) -> Vec<(String, &str)> {
    let mut entries = Vec::new();
    let mut skip_next = false;
    for (i, entry) in output.split('\0').enumerate() {
        if std::mem::take(&mut skip_next) || entry.is_empty() {
            continue;
        }
        let bytes = entry.as_bytes();
        let parsed = if bytes.get(2) == Some(&b' ') {
            entry.get(..2).map(str::to_string).zip(entry.get(3..))
        } else if i == 0 && bytes.get(1) == Some(&b' ') {
            entry.get(..1).map(|x| format!(" {x}")).zip(entry.get(2..))
        } else {
            None
        };
        let Some((code, path)) = parsed.filter(|(_, path)| !path.is_empty()) else {
            continue;
        };
        if code.contains(['R', 'C']) {
            skip_next = true;
        }
        entries.push((code, path));
    }
    entries
}

/// Does git's commit summary line (`[branch abc1234] subject`) appear in
/// `stdout`? Matched structurally — a line starting with `[`, whose bracketed
/// head ends with a space-separated hex run of ≥7 chars — rather than by
/// substring, so quoted prose about commits can't satisfy it.
fn commit_summary_present(stdout: &str) -> bool {
    stdout.lines().any(|line| {
        let Some(rest) = line.trim_start().strip_prefix('[') else {
            return false;
        };
        let Some(head) = rest.split(']').next() else {
            return false;
        };
        head.rsplit(' ')
            .next()
            .is_some_and(|tail| tail.len() >= 7 && tail.chars().all(|c| c.is_ascii_hexdigit()))
    })
}

/// Did any of the last [`TICK_NUDGE_COMMIT_WINDOW`] commits touch
/// `rel_path`? A failed spawn reads as "touched" — fail-open means never
/// nudging on missing evidence.
///
/// `core.quotePath=false` (cameronsjo/cadence-hooks#1256 M-6): under git's
/// default a non-ASCII name prints C-quoted (`"docs/plans/caf\303\251.md"`)
/// and never equals the raw `rel_path`, so a plan named `café.md` drew a false
/// "living plan untouched" nudge on the very commit that touched it.
fn recent_commits_touch(repo_root: &str, rel_path: &str) -> bool {
    let Some(out) = cadence_hooks_core::shell::git_command(
        repo_root,
        &[
            "-c",
            "core.quotePath=false",
            "log",
            TICK_NUDGE_COMMIT_WINDOW,
            "--format=",
            "--name-only",
        ],
    ) else {
        return true;
    };
    out.lines().any(|line| line.trim() == rel_path)
}

/// Is `rel_path` modified or untracked in the working tree? Empty status
/// output maps to `None` in `git_command` (its empty-stdout-is-failure
/// convention), which correctly reads as "not dirty" here; a genuinely failed
/// spawn also reads "not dirty", which at worst yields one extra advisory
/// nudge — the cheaper failure direction for a nudge.
fn working_tree_touches(repo_root: &str, rel_path: &str) -> bool {
    cadence_hooks_core::shell::git_command(
        repo_root,
        &[
            "status",
            "--porcelain",
            "--untracked-files=all",
            "--",
            rel_path,
        ],
    )
    .is_some_and(|out| !out.trim().is_empty())
}

/// Count of unticked checkboxes in the plan body, bounded by
/// [`PLAN_BODY_READ_CAP_BYTES`] and counted by the shared fence-aware reader
/// ([`plan_scan::checkbox_counts`] — fenced examples never count). Any read
/// failure counts as zero — the guard then decides on `status:` alone rather
/// than inventing boxes.
fn unticked_boxes(path: &Path) -> usize {
    use std::io::Read as _;
    // O_NOFOLLOW | O_NONBLOCK + fstat regular-file check: the symlink filter
    // upstream ran on a path, and a FIFO swapped in after it must not stall
    // the hook (cameronsjo/cadence-hooks#1256).
    let Some(file) = cadence_hooks_core::paths::open_regular_nofollow(path) else {
        return 0;
    };
    let mut buf = Vec::new();
    if file
        .take(PLAN_BODY_READ_CAP_BYTES)
        .read_to_end(&mut buf)
        .is_err()
    {
        return 0;
    }
    let (unticked, _) = plan_scan::checkbox_counts(&String::from_utf8_lossy(&buf));
    unticked
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::{Outcome, ToolInput, ToolResponse};
    use std::fs;
    use tempfile::TempDir;

    // --- lint-plan-shape unjudged allows (cameronsjo/cadence-hooks#1256 M-3) ---

    #[test]
    fn porcelain_z_entries_reads_unquoted_paths() {
        // A trimmed first entry, a space in a path, a rename's source skipped.
        let out = "M Second Brain/p.md\0?? new dir/q.md\0R  a.md\0old.md\0 M b.md";
        let entries = porcelain_z_entries(out);
        let got: Vec<(&str, &str)> = entries.iter().map(|(c, p)| (c.as_str(), *p)).collect();
        assert_eq!(
            got,
            vec![
                (" M", "Second Brain/p.md"),
                ("??", "new dir/q.md"),
                ("R ", "a.md"),
                (" M", "b.md"),
            ]
        );
    }

    #[test]
    fn plan_store_miss_table() {
        let root = Path::new("/cfg/plans");
        let cases = [
            ("/cfg/plans/x.md", "plan-store-file-unreadable"),
            ("/cfg/plans/sub/x.md", "plan-store-file-unreadable"),
            ("/elsewhere/plans/x.md", "plan-file-outside-store"),
            ("/cfg/plans-evil/x.md", "plan-file-outside-store"),
            ("relative/x.md", "plan-file-outside-store"),
        ];
        for (path, want) in cases {
            assert_eq!(plan_store_miss(Path::new(path), root), want, "{path}");
        }
    }

    #[test]
    fn lint_plan_shape_records_a_failopen_row_when_it_judges_nothing() {
        let metrics = TempDir::new().unwrap();
        let input: HookInput = serde_json::from_value(serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "ExitPlanMode",
            "tool_input": {"plan": "", "planFilePath": "/nowhere/custom-plans/p.md"},
        }))
        .unwrap();
        let r = crate::registry::test_metrics_env::with_metrics_dir(metrics.path(), || {
            run_lint_plan_shape(&input)
        });
        assert_eq!(r.outcome, Outcome::Allow);
        let ledger = fs::read_to_string(metrics.path().join("failopen.jsonl")).unwrap();
        assert!(ledger.contains("\"reason\":\"unjudged\""), "{ledger}");
        assert!(ledger.contains("plan-file-outside-store"), "{ledger}");
        assert!(
            !ledger.contains("custom-plans"),
            "no payload text: {ledger}"
        );

        // Empty plan and no planFilePath: still a row (gate-2 m-3).
        let bare = TempDir::new().unwrap();
        let input: HookInput = serde_json::from_value(serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "ExitPlanMode",
            "tool_input": {"plan": "  "},
        }))
        .unwrap();
        let r = crate::registry::test_metrics_env::with_metrics_dir(bare.path(), || {
            run_lint_plan_shape(&input)
        });
        assert_eq!(r.outcome, Outcome::Allow);
        let ledger = fs::read_to_string(bare.path().join("failopen.jsonl")).unwrap();
        assert!(ledger.contains("no-plan-text"), "{ledger}");

        // An inline plan is judged: no row.
        let judged = TempDir::new().unwrap();
        let input: HookInput = serde_json::from_value(serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "ExitPlanMode",
            "tool_input": {"plan": "# T\n", "planFilePath": "/nowhere/p.md"},
        }))
        .unwrap();
        crate::registry::test_metrics_env::with_metrics_dir(judged.path(), || {
            run_lint_plan_shape(&input)
        });
        assert!(!judged.path().join("failopen.jsonl").exists());
    }

    // --- judge_plan_shape message pins ---

    /// The block text pinned whole: the fix alone (cameronsjo/cadence-hooks#1675).
    const BLOCK_MESSAGE: &str = "plan-shape gate: no settled Panel: line (the first Panel: \
        line is the one judged; replace it, don't add another). Then re-call ExitPlanMode. \
        Panel ran: `Panel: <seats> ran — N findings, M folded in, K declined`. \
        No panel: `Panel: none — <reason>`.";

    #[test]
    fn plan_shape_block_message_is_the_fix_alone() {
        let r = judge_plan_shape("# T\n\nprose only\n");
        assert_eq!(r.outcome, Outcome::Block);
        let msg = r.message.unwrap();
        assert_eq!(msg, BLOCK_MESSAGE);
        // What moved off the block: it returns on the re-call's allow nudge.
        for gone in [
            SUBAGENTS_REMINDER,
            OPERATOR_ASK_REMINDER,
            "Also missing",
            "shift-tab",
            "honor",
            "mandatory",
            "a ## Loop section",
        ] {
            assert!(!msg.contains(gone), "the block drops {gone:?}: {msg}");
        }
    }

    #[test]
    fn plan_shape_block_is_the_same_whatever_else_is_missing() {
        // Panel: alone missing, Panel: + Loop missing, Panel: + Workarounds
        // missing: one static block, no stanza list riding along.
        let strip =
            |p: String| p.replace("Panel: r ran — 1 finding, 1 folded in, 0 declined\n\n", "");
        for plan in [
            strip(plan_scan::TEMPLATE_SHAPED_PLAN.to_string()),
            strip(plan_scan::template_shaped_plan_without_loop()),
            strip(plan_scan::template_shaped_plan_without_concessions()),
            "# T\n\nPanel: pending — seats queued\n".to_string(),
        ] {
            let r = judge_plan_shape(&plan);
            assert_eq!(r.outcome, Outcome::Block, "{plan:?}");
            assert_eq!(r.message.as_deref(), Some(BLOCK_MESSAGE), "{plan:?}");
        }
    }

    #[test]
    fn plan_shape_nudge_message_names_stanzas_and_template_home() {
        // Panel settled, everything else missing → nudge, never block.
        let r = judge_plan_shape("# T\n\nPanel: none — trivial change\n\nprose\n");
        assert_eq!(r.outcome, Outcome::Nudge);
        let msg = r.message.unwrap();
        assert!(msg.contains("plan-shape gate: plan lacks "));
        assert!(msg.contains("a ## Loop section"));
        assert!(msg.contains("a ## Workarounds section"));
        assert!(msg.contains("an Alternatives-declined stanza"));
        assert!(msg.contains("a ## Global Constraints section"));
        assert!(msg.contains("an ## Orchestrator block with a Driver: line"));
        assert!(msg.contains("a ## Tasks section"));
        assert!(msg.contains("checkbox tasks"));
        assert!(
            msg.contains(
                "advisory, from the plan template: `cadence:arrange` `references/plan-template.md`."
            ),
            "the nudge names the template's home: {msg}"
        );
        assert!(
            msg.contains(SUBAGENTS_REMINDER) && msg.contains(OPERATOR_ASK_REMINDER),
            "the stanza nudge carries both presentation reminders: {msg}"
        );
    }

    #[test]
    fn plan_shape_missing_only_loop_nudges_and_never_blocks() {
        let r = judge_plan_shape(&plan_scan::template_shaped_plan_without_loop());
        assert_eq!(
            r.outcome,
            Outcome::Nudge,
            "a missing Loop section never blocks"
        );
        let msg = r.message.unwrap();
        assert!(
            msg.contains("plan-shape gate: plan lacks a ## Loop section — advisory, from "),
            "the nudge names only the Loop stanza and marks it advisory: {msg}"
        );
        assert!(
            !msg.contains("no settled Panel: line"),
            "the block wording is for an unsettled Panel: line: {msg}"
        );
        assert!(
            msg.contains(SUBAGENTS_REMINDER) && msg.contains(OPERATOR_ASK_REMINDER),
            "the Loop nudge carries both presentation reminders: {msg}"
        );
    }

    #[test]
    fn plan_shape_missing_only_concessions_nudges_and_never_blocks() {
        let r = judge_plan_shape(&plan_scan::template_shaped_plan_without_concessions());
        assert_eq!(
            r.outcome,
            Outcome::Nudge,
            "a missing Workarounds section never blocks"
        );
        let msg = r.message.unwrap();
        assert!(
            msg.contains("plan-shape gate: plan lacks a ## Workarounds section — advisory, from "),
            "the nudge names only the Workarounds stanza and marks it advisory: {msg}"
        );
        assert!(
            !msg.contains("no settled Panel: line"),
            "the block wording is for an unsettled Panel: line: {msg}"
        );
        assert!(
            msg.contains(SUBAGENTS_REMINDER) && msg.contains(OPERATOR_ASK_REMINDER),
            "the Workarounds nudge carries both presentation reminders: {msg}"
        );
    }

    /// The template's current `## Workarounds` name, end to end through the
    /// gate: a template-shaped plan using it draws the reminders-only nudge
    /// (cameronsjo/cadence-hooks#1675).
    #[test]
    fn plan_shape_workarounds_heading_is_template_shaped() {
        let plan = plan_scan::TEMPLATE_SHAPED_PLAN.replace(
            "## Concessions\n\nConcessions: none — nothing is worked around",
            "## Workarounds\n\nWorkarounds: none — nothing is worked around",
        );
        assert_ne!(
            plan,
            plan_scan::TEMPLATE_SHAPED_PLAN,
            "the fixture must carry the section to rename"
        );
        let r = judge_plan_shape(&plan);
        assert_eq!(r.outcome, Outcome::Nudge);
        let msg = r.message.unwrap();
        assert!(
            !msg.contains("lacks"),
            "a Workarounds plan is template-shaped: {msg}"
        );
        assert!(
            msg.contains(SUBAGENTS_REMINDER) && msg.contains(OPERATOR_ASK_REMINDER),
            "{msg}"
        );
    }

    #[test]
    fn plan_shape_template_shaped_plan_nudges_reminders_only() {
        let r = judge_plan_shape(plan_scan::TEMPLATE_SHAPED_PLAN);
        assert_eq!(r.outcome, Outcome::Nudge);
        let msg = r.message.unwrap();
        assert!(
            msg.contains(SUBAGENTS_REMINDER) && msg.contains(OPERATOR_ASK_REMINDER),
            "the clean-plan nudge carries both presentation reminders: {msg}"
        );
        assert!(
            !msg.contains("lacks"),
            "a template-shaped plan draws no missing-stanza text: {msg}"
        );
    }

    fn init_repo(dir: &Path) {
        let git = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .args(args)
                .current_dir(dir)
                .status()
                .unwrap()
                .success();
            assert!(ok);
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "t@t"]);
        git(&["config", "user.name", "t"]);
    }

    fn commit_all(dir: &Path, msg: &str) {
        let git = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .args(args)
                .current_dir(dir)
                .status()
                .unwrap()
                .success();
            assert!(ok);
        };
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", msg]);
    }

    /// cameronsjo/cadence-hooks#1256 M-6: a committed plan with a non-ASCII
    /// name counts as touched (git's default C-quoting used to hide it).
    #[test]
    fn recent_commits_touch_matches_non_ascii_plan_names() {
        for name in [
            "ascii-plan.md",
            "2026-09-30-caf\u{e9}.md",
            "\u{65e5}\u{672c}.md",
            "sp ace.md",
        ] {
            let tmp = TempDir::new().unwrap();
            init_repo(tmp.path());
            write_plan(tmp.path(), name, "in-flight", "main", "- [ ] a\n");
            commit_all(tmp.path(), "plan");
            let root = tmp.path().to_string_lossy();
            assert!(
                recent_commits_touch(&root, &format!("docs/plans/{name}")),
                "{name}"
            );
            assert!(
                !recent_commits_touch(&root, "docs/plans/other.md"),
                "control: {name}"
            );
        }
    }

    /// cameronsjo/cadence-hooks#1256 M-3: a FIFO or symlink at the plan path
    /// reads as zero boxes without stalling; a regular file still counts.
    #[cfg(unix)]
    #[test]
    fn unticked_boxes_refuses_fifo_and_symlink_without_stalling() {
        let tmp = TempDir::new().unwrap();
        let regular = tmp.path().join("p.md");
        fs::write(&regular, "- [ ] a\n- [ ] b\n- [x] c\n").unwrap();
        let fifo = tmp.path().join("fifo.md");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let link = tmp.path().join("link.md");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        let started = std::time::Instant::now();
        for (path, want) in [(&regular, 2), (&fifo, 0), (&link, 0)] {
            assert_eq!(unticked_boxes(path), want, "{}", path.display());
        }
        cadence_hooks_core::test_builders::assert_elapsed_under(
            "unticked_boxes_refuses_fifo_and_symlink_without_stalling",
            started.elapsed(),
            std::time::Duration::from_secs(2),
        );
    }

    fn write_plan(dir: &Path, name: &str, status: &str, branch: &str, body: &str) {
        let plans = dir.join("docs/plans");
        fs::create_dir_all(&plans).unwrap();
        fs::write(
            plans.join(name),
            format!("---\nstatus: \"{status}\"\nbranch: \"{branch}\"\n---\n\n{body}"),
        )
        .unwrap();
    }

    fn bash_input(session_id: &str, cwd: &Path, command: &str, stdout: &str) -> HookInput {
        HookInput {
            tool_name: Some("Bash".into()),
            session_id: Some(session_id.into()),
            cwd: Some(cwd.to_string_lossy().into_owned()),
            tool_input: Some(ToolInput {
                command: Some(command.into()),
                ..Default::default()
            }),
            tool_response: Some(ToolResponse {
                stdout: Some(stdout.into()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    // --- commit_summary_present ---

    #[test]
    fn commit_summary_matches_real_git_output_only() {
        assert!(commit_summary_present(
            "[main abc1234] fix: the thing\n 1 file changed"
        ));
        assert!(commit_summary_present("[feat/x-1 962e444f] long subject\n"));
        // Prose about commits, an aborted commit, and empty output all fail.
        assert!(!commit_summary_present("run git commit to save your work"));
        assert!(!commit_summary_present(
            "error: pre-commit hook failed\nAborting commit"
        ));
        assert!(!commit_summary_present(""));
        // A bracketed line whose tail is not hex is not a summary.
        assert!(!commit_summary_present("[warn] something happened"));
    }

    // --- nudge-plan-tick ---

    #[test]
    fn tick_nudge_fires_once_when_commits_skip_the_plan() {
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        write_plan(
            tmp.path(),
            "2026-08-11-guards.md",
            "in-flight",
            "main",
            "# G\n\n- [ ] build\n",
        );
        commit_all(tmp.path(), "plan lands");
        // Three commits that never touch the plan again.
        for i in 0..3 {
            fs::write(tmp.path().join(format!("f{i}.txt")), "x").unwrap();
            commit_all(tmp.path(), "work");
        }

        let input = bash_input(
            "tick-session",
            tmp.path(),
            "git commit -m work",
            "[main abc1234] work\n",
        );
        let r = run_nudge_plan_tick(&input);
        assert_eq!(r.outcome, cadence_hooks_core::Outcome::Nudge);
        let msg = r.message.unwrap();
        assert!(msg.contains("2026-08-11-guards.md"));
        // cadence-hooks#691: the nudge lands after the work commit, so it
        // names the escape that lets the tick join that commit.
        assert!(msg.contains("`git commit --amend` folds the tick into it"));

        // Second qualifying commit in the same session: marker holds, silent.
        let r2 = run_nudge_plan_tick(&input);
        assert_eq!(r2.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn tick_nudge_skips_a_plan_in_a_gitignored_plans_folder() {
        // cadence#2153: a repo whose CADENCE_PLANS_DIR is gitignored never
        // commits its plans, so "commit the plan" is the wrong advice.
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        fs::create_dir_all(tmp.path().join(".claude/plans")).unwrap();
        fs::write(tmp.path().join(".gitignore"), ".claude/plans/\n").unwrap();
        fs::write(
            tmp.path().join(".claude/settings.json"),
            r#"{"env":{"CADENCE_PLANS_DIR":".claude/plans"}}"#,
        )
        .unwrap();
        fs::write(
            tmp.path().join(".claude/plans/2026-11-18-local.md"),
            "---\nstatus: \"in-flight\"\nbranch: \"main\"\n---\n\n- [ ] build\n",
        )
        .unwrap();
        commit_all(tmp.path(), "settings");
        for i in 0..3 {
            fs::write(tmp.path().join(format!("f{i}.txt")), "x").unwrap();
            commit_all(tmp.path(), "work");
        }
        let input = bash_input(
            "ignored-plan-session",
            tmp.path(),
            "git commit -m work",
            "[main abc1234] work\n",
        );
        assert_eq!(
            run_nudge_plan_tick(&input).outcome,
            cadence_hooks_core::Outcome::Allow
        );

        // Control: the same plan, once the folder is not ignored, does nudge.
        fs::write(tmp.path().join(".gitignore"), "").unwrap();
        commit_all(tmp.path(), "unignore");
        for i in 3..6 {
            fs::write(tmp.path().join(format!("f{i}.txt")), "x").unwrap();
            commit_all(tmp.path(), "work");
        }
        let control = bash_input(
            "ignored-plan-control",
            tmp.path(),
            "git commit -m work",
            "[main abc1234] work\n",
        );
        assert_eq!(
            run_nudge_plan_tick(&control).outcome,
            cadence_hooks_core::Outcome::Nudge
        );
    }

    #[test]
    fn tick_nudge_stays_silent_when_the_plan_rode_a_recent_commit() {
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        write_plan(
            tmp.path(),
            "2026-08-11-guards.md",
            "in-flight",
            "main",
            "# G\n\n- [x] build\n",
        );
        commit_all(tmp.path(), "plan lands (touches the plan)");

        let input = bash_input(
            "tick-session-2",
            tmp.path(),
            "git commit -m work",
            "[main abc1234] work\n",
        );
        assert_eq!(
            run_nudge_plan_tick(&input).outcome,
            cadence_hooks_core::Outcome::Allow
        );
    }

    #[test]
    fn tick_nudge_no_fires_on_failed_commit_wrong_branch_and_no_plan() {
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        write_plan(
            tmp.path(),
            "2026-08-11-guards.md",
            "in-flight",
            "some-other-branch",
            "# G\n\n- [ ] build\n",
        );
        commit_all(tmp.path(), "plan lands");
        for i in 0..3 {
            fs::write(tmp.path().join(format!("f{i}.txt")), "x").unwrap();
            commit_all(tmp.path(), "work");
        }

        // Aborted commit: no summary line in stdout.
        let aborted = bash_input(
            "tick-session-3",
            tmp.path(),
            "git commit -m work",
            "error: pre-commit hook failed\n",
        );
        assert_eq!(
            run_nudge_plan_tick(&aborted).outcome,
            cadence_hooks_core::Outcome::Allow
        );

        // Branch mismatch (plan bound to another branch): silent.
        let ok = bash_input(
            "tick-session-3",
            tmp.path(),
            "git commit -m work",
            "[main abc1234] work\n",
        );
        assert_eq!(
            run_nudge_plan_tick(&ok).outcome,
            cadence_hooks_core::Outcome::Allow
        );

        // Non-git cwd: silent.
        let non_git = TempDir::new().unwrap();
        let stray = bash_input(
            "tick-session-3",
            non_git.path(),
            "git commit -m work",
            "[main abc1234] work\n",
        );
        assert_eq!(
            run_nudge_plan_tick(&stray).outcome,
            cadence_hooks_core::Outcome::Allow
        );
    }

    #[test]
    fn tick_nudge_stays_silent_while_the_plan_is_dirty_in_the_tree() {
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        write_plan(
            tmp.path(),
            "2026-08-11-guards.md",
            "in-flight",
            "main",
            "# G\n\n- [ ] build\n",
        );
        commit_all(tmp.path(), "plan lands");
        for i in 0..3 {
            fs::write(tmp.path().join(format!("f{i}.txt")), "x").unwrap();
            commit_all(tmp.path(), "work");
        }
        // The operator is mid-edit on the plan: dirty file, no nudge.
        let plan_path = tmp.path().join("docs/plans/2026-08-11-guards.md");
        let mut content = fs::read_to_string(&plan_path).unwrap();
        content.push_str("\n- [x] ticked locally\n");
        fs::write(&plan_path, content).unwrap();

        let input = bash_input(
            "tick-session-4",
            tmp.path(),
            "git commit -m work",
            "[main abc1234] work\n",
        );
        assert_eq!(
            run_nudge_plan_tick(&input).outcome,
            cadence_hooks_core::Outcome::Allow
        );
    }

    // --- warn-plan-ready-flip ---

    #[test]
    fn ready_flip_warns_on_in_flight_plan_with_unticked_boxes() {
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        write_plan(
            tmp.path(),
            "2026-08-11-guards.md",
            "in-flight",
            "main",
            "# G\n\n- [ ] build\n- [ ] wire\n- [x] done\n",
        );
        commit_all(tmp.path(), "plan lands");

        let input = bash_input("flip-session", tmp.path(), "gh pr ready 42", "");
        let r = run_warn_plan_ready_flip(&input);
        assert_eq!(r.outcome, cadence_hooks_core::Outcome::Nudge);
        let msg = r.message.unwrap();
        assert!(msg.contains("2 unticked"));
        assert!(msg.contains("status: in-flight"));
    }

    #[test]
    fn ready_flip_silent_on_ready_undo() {
        // `gh pr ready --undo` flips the PR BACK to draft — it un-ships, the
        // exact retreat from the reconcile point this guard names, so the
        // unticked-box nudge is noise (cadence-hooks#774, sibling of #773).
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        write_plan(
            tmp.path(),
            "2026-08-11-guards.md",
            "in-flight",
            "main",
            "# G\n\n- [ ] build\n- [ ] wire\n",
        );
        commit_all(tmp.path(), "plan lands");

        for cmd in ["gh pr ready --undo", "gh pr ready 42 --undo"] {
            let input = bash_input("flip-undo-session", tmp.path(), cmd, "");
            assert_eq!(
                run_warn_plan_ready_flip(&input).outcome,
                cadence_hooks_core::Outcome::Allow,
                "{cmd} un-ships and must not nudge"
            );
        }
    }

    #[test]
    fn ready_flip_warns_when_a_later_command_carries_the_undo() {
        // The `--undo` scan must stop at the invocation's own segment. A real
        // ship chained ahead of an un-ship (`gh pr ready 42 && gh pr ready
        // --undo`) still owes the nudge — reading the second command's flag as
        // the first command's would be a MISS on a genuine flip, the costly
        // direction for an advisory guard.
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        write_plan(
            tmp.path(),
            "2026-08-11-guards.md",
            "in-flight",
            "main",
            "# G\n\n- [ ] build\n- [ ] wire\n",
        );
        commit_all(tmp.path(), "plan lands");

        for (session, cmd) in [
            ("flip-chain-1", "gh pr ready 42 && gh pr ready --undo"),
            ("flip-chain-2", "gh pr ready 42 ; some-tool --undo"),
        ] {
            let input = bash_input(session, tmp.path(), cmd, "");
            assert_eq!(
                run_warn_plan_ready_flip(&input).outcome,
                cadence_hooks_core::Outcome::Nudge,
                "{cmd} contains a real ready flip"
            );
        }
    }

    #[test]
    fn ready_flip_warns_when_undo_is_a_redirect_target() {
        // The shell eats a redirect target and a here-string word — gh never
        // sees the flag, so these are real ready flips and still owe the nudge.
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        write_plan(
            tmp.path(),
            "2026-08-11-guards.md",
            "in-flight",
            "main",
            "# G\n\n- [ ] build\n- [ ] wire\n",
        );
        commit_all(tmp.path(), "plan lands");

        for (session, cmd) in [
            ("flip-redirect-1", "gh pr ready 42 > --undo"),
            ("flip-redirect-2", "gh pr ready 42 <<< --undo"),
        ] {
            let input = bash_input(session, tmp.path(), cmd, "");
            assert_eq!(
                run_warn_plan_ready_flip(&input).outcome,
                cadence_hooks_core::Outcome::Nudge,
                "{cmd} is a real ready flip"
            );
        }
    }

    #[test]
    fn ready_flip_silent_when_plan_is_done_and_fully_ticked() {
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        write_plan(
            tmp.path(),
            "2026-08-11-guards.md",
            "done",
            "main",
            "# G\n\n- [x] build\n",
        );
        commit_all(tmp.path(), "plan lands");

        let input = bash_input("flip-session-2", tmp.path(), "gh pr merge 42 --squash", "");
        assert_eq!(
            run_warn_plan_ready_flip(&input).outcome,
            cadence_hooks_core::Outcome::Allow
        );
    }

    #[test]
    fn ready_flip_silent_on_unrelated_commands_and_no_plan() {
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        // No commit needed: branch resolution reads HEAD's symbolic ref, and
        // the guard must be silent here regardless.

        // No plan at all.
        let input = bash_input("flip-session-3", tmp.path(), "gh pr ready 42", "");
        assert_eq!(
            run_warn_plan_ready_flip(&input).outcome,
            cadence_hooks_core::Outcome::Allow
        );
        // Unrelated command never reaches the scan.
        let other = bash_input("flip-session-3", tmp.path(), "gh pr view 42", "");
        assert_eq!(
            run_warn_plan_ready_flip(&other).outcome,
            cadence_hooks_core::Outcome::Allow
        );
        // Prose ABOUT the command is one quoted token — never a match
        // (security review: the substring prefilter drew warnings here).
        let prose = bash_input("flip-session-3", tmp.path(), "echo \"gh pr merge\"", "");
        assert_eq!(
            run_warn_plan_ready_flip(&prose).outcome,
            cadence_hooks_core::Outcome::Allow
        );
    }

    /// A repo on `main` with an in-flight plan and an `origin` of
    /// `github.com/me/plans`.
    fn repo_with_plan_and_origin() -> TempDir {
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        write_plan(
            tmp.path(),
            "2026-09-20-work.md",
            "in-flight",
            "main",
            "# W\n\n- [ ] build\n",
        );
        commit_all(tmp.path(), "plan lands");
        let ok = std::process::Command::new("git")
            .args(["remote", "add", "origin", "https://github.com/me/plans.git"])
            .current_dir(tmp.path())
            .status()
            .unwrap()
            .success();
        assert!(ok);
        tmp
    }

    #[test]
    fn ready_flip_stays_quiet_for_a_pr_in_another_repo() {
        // cadence-hooks#972: every one of these flips a PR the cwd's plan has
        // nothing to do with.
        let tmp = repo_with_plan_and_origin();
        for cmd in [
            "gh pr ready 16 -R other/repo",
            "gh pr merge 16 --repo=other/repo --squash",
            "gh -R other/repo pr merge 16",
            "GH_REPO=other/repo gh pr merge 16",
            "gh pr merge https://github.com/other/repo/pull/16",
            "gh pr ready feat/elsewhere",
        ] {
            let input = bash_input("flip-972", tmp.path(), cmd, "");
            assert_eq!(
                run_warn_plan_ready_flip(&input).outcome,
                cadence_hooks_core::Outcome::Allow,
                "{cmd} targets another repo or branch"
            );
        }
    }

    #[test]
    fn ready_flip_still_warns_for_the_cwd_repos_own_pr() {
        let tmp = repo_with_plan_and_origin();
        for cmd in [
            "gh pr ready 16",
            "gh pr ready",
            "gh pr merge 16 -R me/plans",
            "gh pr merge 16 -R github.com/me/plans",
            "gh pr merge https://github.com/me/plans/pull/16",
            "gh pr ready main",
            "gh pr ready 16 -R other/repo && gh pr ready 17",
        ] {
            let input = bash_input("flip-972-own", tmp.path(), cmd, "");
            assert_eq!(
                run_warn_plan_ready_flip(&input).outcome,
                cadence_hooks_core::Outcome::Nudge,
                "{cmd} flips this checkout's PR"
            );
        }
    }

    #[test]
    fn ready_flip_sees_retargeted_and_prefixed_spellings() {
        // cadence-hooks#778: the old matcher demanded `gh pr` adjacent, so a
        // global `-R` or a keyword-led segment never nudged.
        let tmp = repo_with_plan_and_origin();
        for cmd in [
            "gh -R me/plans pr ready 42",
            "gh --repo=me/plans pr merge 42",
            "env GH_TOKEN=x gh pr ready 42",
            "if true; then gh pr ready 42; fi",
        ] {
            let input = bash_input("flip-778", tmp.path(), cmd, "");
            assert_eq!(
                run_warn_plan_ready_flip(&input).outcome,
                cadence_hooks_core::Outcome::Nudge,
                "{cmd} is a ready flip of this checkout's PR"
            );
        }
    }

    #[test]
    fn ready_flip_sees_non_transparent_prefixes() {
        // cadence-hooks#1070 review I1: the old window scan saw these, and the
        // shared matcher alone does not.
        let tmp = repo_with_plan_and_origin();
        for cmd in [
            "sudo gh pr ready 12",
            "timeout 60 gh pr merge 12",
            "nice -n 5 gh pr ready 12",
            "env -u GH_TOKEN gh pr merge 12",
        ] {
            let input = bash_input("flip-1070-i1", tmp.path(), cmd, "");
            assert_eq!(
                run_warn_plan_ready_flip(&input).outcome,
                cadence_hooks_core::Outcome::Nudge,
                "{cmd} is a ready flip of this checkout's PR"
            );
        }
        // The window hit still reads its own target.
        for cmd in [
            "sudo gh pr ready 12 -R other/repo",
            "timeout 60 gh pr ready --undo",
            "env -u X GH_REPO=o/r gh pr ready 12",
            "GH_HOST=x.example sudo gh pr ready 12",
        ] {
            let input = bash_input("flip-1070-i1-quiet", tmp.path(), cmd, "");
            assert_eq!(
                run_warn_plan_ready_flip(&input).outcome,
                cadence_hooks_core::Outcome::Allow,
                "{cmd}"
            );
        }
    }

    #[test]
    fn ready_flip_floods_stay_within_the_hook_deadline() {
        // cadence-hooks#1150: the window scan re-read every earlier token for
        // each index (2.8 s on 200 KB of `a b `), copied the whole tail for
        // every `gh pr` hit, and a flood of flips aimed elsewhere spawned git
        // once per flip (3.2 s in a checkout with a plan). Verdicts are the
        // ones a single copy of each unit draws.
        use cadence_hooks_core::Outcome::{Allow, Nudge};
        let tmp = repo_with_plan_and_origin();
        let flood = |unit: &str| unit.repeat(200 * 1024 / unit.len());
        for (command, want) in [
            (flood("a b "), Allow),
            (flood("a; "), Allow),
            // One `gh` whose selector is the word `gh`: another branch.
            (flood("gh pr ready "), Allow),
            (flood("gh pr ready; "), Nudge),
            (format!("sudo {}", flood("gh pr ready ")), Nudge),
            (flood("sudo gh pr ready; "), Nudge),
            (flood("gh pr ready 1 -R x/y; "), Allow),
            (format!("sudo {}", flood("gh pr ready 1 -R x/y ")), Allow),
            (flood("sudo gh pr ready 1 -R x/y; "), Allow),
        ] {
            let input = bash_input("flip-1150", tmp.path(), &command, "");
            let start = std::time::Instant::now();
            let outcome = run_warn_plan_ready_flip(&input).outcome;
            let elapsed = start.elapsed();
            let head = &command[..24];
            assert_eq!(outcome, want, "{head:?}…");
            // Release is the shipped profile; debug builds get headroom.
            let limit = if cfg!(debug_assertions) { 8.0 } else { 0.5 };
            cadence_hooks_core::test_builders::assert_elapsed_under(
                &format!("{head:?}…"),
                elapsed,
                std::time::Duration::from_secs_f64(limit),
            );
        }
    }

    #[test]
    fn ready_flip_judges_at_most_the_cap_of_distinct_flips() {
        // cadence-hooks#1150: past MAX_JUDGED_FLIPS distinct flips the rest
        // go unjudged and the guard nudges; at or under it, each is judged.
        use cadence_hooks_core::Outcome::{Allow, Nudge};
        let tmp = repo_with_plan_and_origin();
        let elsewhere = |n: usize| {
            (0..n)
                .map(|i| format!("gh pr ready {i} -R other/r{i}"))
                .collect::<Vec<_>>()
                .join("; ")
        };
        for (command, want) in [
            (elsewhere(MAX_JUDGED_FLIPS), Allow),
            (elsewhere(MAX_JUDGED_FLIPS + 1), Nudge),
            // Duplicates collapse before the count.
            (vec!["gh pr ready 1 -R other/r"; 500].join("; "), Allow),
        ] {
            let input = bash_input("flip-1150-cap", tmp.path(), &command, "");
            assert_eq!(run_warn_plan_ready_flip(&input).outcome, want);
        }
    }

    #[test]
    fn ready_flip_with_no_matching_remote_stays_quiet() {
        // No remotes at all: a repo value can name nothing here.
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        write_plan(
            tmp.path(),
            "2026-09-20-work.md",
            "in-flight",
            "main",
            "# W\n\n- [ ] build\n",
        );
        commit_all(tmp.path(), "plan lands");
        let input = bash_input("flip-972-none", tmp.path(), "gh pr ready 1 -R o/r", "");
        assert_eq!(
            run_warn_plan_ready_flip(&input).outcome,
            cadence_hooks_core::Outcome::Allow
        );
    }

    #[test]
    fn ready_flip_ignores_fenced_checkbox_examples() {
        // The shared reader's fence discipline: a plan documenting checklist
        // syntax in a fenced example, real checklist fully ticked → silent
        // when status is done (the polish code-review arm's Critical).
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        write_plan(
            tmp.path(),
            "2026-08-11-guards.md",
            "done",
            "main",
            "# G\n\n- [x] build\n\n```\n- [ ] fenced example, not a task\n```\n",
        );
        commit_all(tmp.path(), "plan lands");
        let input = bash_input("flip-session-4", tmp.path(), "gh pr ready 42", "");
        assert_eq!(
            run_warn_plan_ready_flip(&input).outcome,
            cadence_hooks_core::Outcome::Allow
        );
    }

    #[test]
    fn tick_nudge_requires_a_structural_git_commit_command() {
        // A non-commit command whose stdout carries a fake summary line (a
        // repo-controlled file's contents) must neither nudge nor burn the
        // once-per-session marker (security review: the Important finding).
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        write_plan(
            tmp.path(),
            "2026-08-11-guards.md",
            "in-flight",
            "main",
            "# G\n\n- [ ] build\n",
        );
        commit_all(tmp.path(), "plan lands");
        for i in 0..3 {
            fs::write(tmp.path().join(format!("f{i}.txt")), "x").unwrap();
            commit_all(tmp.path(), "work");
        }
        let spoof = bash_input(
            "tick-session-5",
            tmp.path(),
            "cat docs/commit-policy.md",
            "[main abc1234] looks like a commit\n",
        );
        assert_eq!(
            run_nudge_plan_tick(&spoof).outcome,
            cadence_hooks_core::Outcome::Allow
        );
        // The marker was NOT burned: a real commit right after still nudges.
        let real = bash_input(
            "tick-session-5",
            tmp.path(),
            "git commit -m work",
            "[main abc1234] work\n",
        );
        assert_eq!(
            run_nudge_plan_tick(&real).outcome,
            cadence_hooks_core::Outcome::Nudge
        );
    }

    #[test]
    fn tick_nudge_stays_silent_when_multiple_plans_share_branch_unowned() {
        // #1676: on a shared-main repo with multiple in-flight plans, a session
        // that did not approve any of them must not be nudged with an unrelated
        // plan.
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        write_plan(
            tmp.path(),
            "2026-09-28-old-plan.md",
            "in-flight",
            "main",
            "# Old\n\n- [ ] step\n",
        );
        write_plan(
            tmp.path(),
            "2026-11-25-new-plan.md",
            "in-flight",
            "main",
            "# New\n\n- [ ] step\n",
        );
        commit_all(tmp.path(), "plans land");
        for i in 0..3 {
            fs::write(tmp.path().join(format!("w{i}.txt")), "x").unwrap();
            commit_all(tmp.path(), "work");
        }
        let input = bash_input(
            "unrelated-session",
            tmp.path(),
            "git commit -m work",
            "[main abc1234] work\n",
        );
        assert_eq!(
            run_nudge_plan_tick(&input).outcome,
            cadence_hooks_core::Outcome::Allow
        );
    }

    #[test]
    fn tick_nudge_names_session_owned_plan_on_shared_branch() {
        // #1676: when multiple in-flight plans share `main` and exactly one was
        // approved by this session, the tick nudge names that plan (not the
        // first plan in scan order).
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        write_plan(
            tmp.path(),
            "2026-09-28-old-plan.md",
            "in-flight",
            "main",
            "# Old\n\n- [ ] step\n",
        );
        let owned_dir = tmp.path().join("docs/plans");
        fs::write(
            owned_dir.join("2026-11-25-owned-plan.md"),
            "---\nstatus: in-flight\nbranch: main\napproved_session_id: my-session-1676\n---\n\n# Owned\n\n- [ ] step\n",
        )
        .unwrap();
        commit_all(tmp.path(), "plans land");
        for i in 0..3 {
            fs::write(tmp.path().join(format!("w{i}.txt")), "x").unwrap();
            commit_all(tmp.path(), "work");
        }
        let input = bash_input(
            "my-session-1676",
            tmp.path(),
            "git commit -m work",
            "[main abc1234] work\n",
        );
        let res = run_nudge_plan_tick(&input);
        assert_eq!(res.outcome, cadence_hooks_core::Outcome::Nudge);
        let msg = res.message.unwrap_or_default();
        assert!(msg.contains("2026-11-25-owned-plan.md"), "{msg}");
        assert!(!msg.contains("2026-09-28-old-plan.md"), "{msg}");
    }

    #[test]
    fn ready_flip_skips_gitignored_plan() {
        // #1651: warn-plan-ready-flip skips a plan inside a gitignored
        // CADENCE_PLANS_DIR, matching nudge-plan-tick.
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        fs::write(tmp.path().join(".gitignore"), ".claude/plans/\n").unwrap();
        fs::create_dir_all(tmp.path().join(".claude/plans")).unwrap();
        fs::write(
            tmp.path().join(".claude/settings.json"),
            r#"{"env":{"CADENCE_PLANS_DIR":".claude/plans"}}"#,
        )
        .unwrap();
        fs::write(
            tmp.path().join(".claude/plans/2026-11-25-local.md"),
            "---\nstatus: in-flight\nbranch: main\n---\n\n# Local\n\n- [ ] step\n",
        )
        .unwrap();
        commit_all(tmp.path(), "setup");
        let input = bash_input("s-1651", tmp.path(), "gh pr ready 42", "");
        let res = run_warn_plan_ready_flip(&input);
        assert_eq!(res.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn guards_name_the_docs_plans_plan_beside_a_gitignored_folder_plan() {
        // cadence-hooks#1842: a docs/plans plan sharing the branch with a plan
        // in a gitignored CADENCE_PLANS_DIR still draws both guards. The
        // ignored plan is dropped before a plan is chosen, so it neither
        // shadows the committed one nor makes the pair read as ambiguous.
        let tmp = repo_with_plan_and_origin();
        fs::write(tmp.path().join(".gitignore"), ".claude/plans/\n").unwrap();
        fs::create_dir_all(tmp.path().join(".claude/plans")).unwrap();
        fs::write(
            tmp.path().join(".claude/settings.json"),
            r#"{"env":{"CADENCE_PLANS_DIR":".claude/plans"}}"#,
        )
        .unwrap();
        // Sorts ahead of the docs/plans plan in scan order.
        fs::write(
            tmp.path().join(".claude/plans/2026-01-01-local.md"),
            "---\nstatus: in-flight\nbranch: main\n---\n\n# Local\n\n- [ ] step\n",
        )
        .unwrap();
        commit_all(tmp.path(), "settings");
        for i in 0..3 {
            fs::write(tmp.path().join(format!("w{i}.txt")), "x").unwrap();
            commit_all(tmp.path(), "work");
        }

        let tick = run_nudge_plan_tick(&bash_input(
            "s-1842-tick",
            tmp.path(),
            "git commit -m work",
            "[main abc1234] work\n",
        ));
        assert_eq!(tick.outcome, cadence_hooks_core::Outcome::Nudge);
        let msg = tick.message.unwrap_or_default();
        assert!(msg.contains("docs/plans/2026-09-20-work.md"), "{msg}");
        assert!(!msg.contains("2026-01-01-local.md"), "{msg}");

        let flip =
            run_warn_plan_ready_flip(&bash_input("s-1842-flip", tmp.path(), "gh pr ready", ""));
        assert_eq!(flip.outcome, cadence_hooks_core::Outcome::Nudge);
        let msg = flip.message.unwrap_or_default();
        assert!(msg.contains("docs/plans/2026-09-20-work.md"), "{msg}");
        assert!(!msg.contains("2026-01-01-local.md"), "{msg}");
    }

    // Unix only: Windows forbids `"` and tab in file names, so the fixture
    // cannot be created there.
    #[cfg(unix)]
    #[test]
    fn git_ignored_matches_paths_git_would_quote() {
        // #1651 review: a path with `"` or a tab is C-quoted by plain
        // check-ignore output and would never match. `-z` keeps it raw.
        let tmp = TempDir::new().unwrap();
        init_repo(tmp.path());
        fs::write(tmp.path().join(".gitignore"), ".claude/plans/\n").unwrap();
        fs::create_dir_all(tmp.path().join(".claude/plans")).unwrap();
        let quoted = ".claude/plans/a\"b\tc.md";
        let plain = ".claude/plans/plain.md";
        fs::write(tmp.path().join(quoted), "x").unwrap();
        fs::write(tmp.path().join(plain), "x").unwrap();
        fs::write(tmp.path().join("tracked.md"), "x").unwrap();
        let root = tmp.path().to_string_lossy();
        let got = git_ignored(&root, [quoted, plain, "tracked.md"].into_iter());
        assert_eq!(got, vec![quoted.to_string(), plain.to_string()]);
        assert!(git_ignored(&root, std::iter::empty()).is_empty());
    }

    #[test]
    fn porcelain_z_entries_keeps_leading_space_on_first_entry() {
        // #1651: warn_untracked passes untrimmed `git status --porcelain -z`
        // output whose first entry begins with a leading space (` M x\0`).
        let parsed = porcelain_z_entries(" M docs/plans/p.md\0 M Second Brain/plans/q.md\0");
        assert_eq!(
            parsed,
            vec![
                (" M".to_string(), "docs/plans/p.md"),
                (" M".to_string(), "Second Brain/plans/q.md"),
            ]
        );
    }
}
