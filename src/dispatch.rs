//! Logged dispatch: the binary-level bridge that records a hook's decision
//! (`denials.jsonl`) and wall-clock time (`hooks.jsonl`) between running and
//! exiting.
//!
//! `core` decides (it holds the [`Check`] trait) but cannot reach the metrics
//! crate's writer (metrics depends on core, not the reverse); the binary depends
//! on both **and** is the only layer that knows the canonical registry hook name
//! (`Check::name()` diverges from it — e.g. `terminology-guard` vs the registry
//! `terminology`). So the denial and timing writes live here, calling
//! [`cadence_hooks_metrics::log_denial`] / [`cadence_hooks_metrics::log_timing`]
//! with the name threaded from `main::hook_name`.
//!
//! These wrappers mirror [`cadence_hooks_core::run_check_from_stdin`] /
//! [`cadence_hooks_core::run_logger_from_stdin`] step for step — the
//! interactive-terminal guard, fail-open stdin parse, effort-skip / panic-catch —
//! and add exactly two fail-open side effects (the denial write, then the timing
//! write) sequenced *after* the decision is recorded and *before* the process
//! emits and exits, so the block a guard emits, its exit code, and a logger's
//! output are all byte-for-byte unchanged.
//!
//! One deliberate divergence from core: both wrappers bracket the check/logger
//! call with `main::PANIC_GUARDED` so a panic unwinds into their `catch_unwind`
//! instead of being cut short by the global panic hook's exit
//! (cameronsjo/cadence-hooks#349). Core's `run_check_from_stdin` has no such
//! guard — it is the unlogged path, with no telemetry tail to protect.

use cadence_hooks_core::{
    BypassProvenance, Check, CheckResult, HookEvent, HookInput, Logger, MetricsInput, Outcome,
    decide_check, emit_and_exit, guard_interactive_terminal,
};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

/// Debug-only, env-gated panic source for the dispatch panic-guard tests.
///
/// No check or logger has a CLI-reachable panic trigger — which is exactly why
/// cameronsjo/cadence-hooks#349 (the Check path's missing guard) survived
/// unnoticed: nothing could spawn-test the panic path end to end. This supplies
/// one, from inside the guarded region so it exercises the real
/// `catch_unwind` seam rather than a stand-in.
///
/// `#[cfg(debug_assertions)]` is load-bearing: the trigger does not exist in a
/// release binary, so a shipped build cannot be made to panic through it even
/// with `CADENCE_TEST_PANIC=1` set.
///
/// In a *debug* build it is a real enforcement bypass — it fires ahead of
/// `decide_check`, so every guard degrades to non-enforcing — and this repo runs
/// `./target/debug/cadence-hooks` routinely. So it announces itself on stderr,
/// exactly as `CADENCE_BYPASS=1` does in `main`: suppression always leaves a
/// trace (#89).
#[cfg(debug_assertions)]
fn test_panic_trigger() {
    if std::env::var("CADENCE_TEST_PANIC").as_deref() == Ok("1") {
        eprintln!(
            "⚠️  cadence-hooks: enforcement bypassed — CADENCE_TEST_PANIC=1 is forcing a \
             synthetic panic before this hook can decide (debug builds only)"
        );
        // Guarantee a measurable span. `log_timing` writes only when elapsed
        // strictly exceeds the (zeroed) threshold, so a panic that lands in
        // under 1 ms would leave no `hooks.jsonl` row and the "dispatch
        // resumed" assertion would read an empty ledger (#540). The parent
        // cannot supply this span by stalling stdin: under load the child can
        // start after the stall has already elapsed.
        std::thread::sleep(std::time::Duration::from_millis(5));
        panic!("CADENCE_TEST_PANIC: synthetic panic exercising the dispatch panic guard");
    }
    // `formatted` panics with a runtime `String` payload, the shape that can
    // carry hook data, so a test can prove the ledger row withholds it
    // (cameronsjo/cadence-hooks#959).
    if std::env::var("CADENCE_TEST_PANIC").as_deref() == Ok("formatted") {
        eprintln!(
            "⚠️  cadence-hooks: enforcement bypassed — CADENCE_TEST_PANIC=formatted is forcing a \
             synthetic panic before this hook can decide (debug builds only)"
        );
        panic!(
            "CADENCE_TEST_PANIC formatted: {}",
            std::env::var("CADENCE_TEST_PANIC_TEXT").unwrap_or_default()
        );
    }
}

#[cfg(not(debug_assertions))]
fn test_panic_trigger() {}

/// Sets `main::PANIC_GUARDED` for as long as it is alive, restoring the previous
/// value on drop.
///
/// The flag must be restored on **both** exits from a guarded region — the
/// ordinary return and the unwind — or a later panic outside the region would
/// find a guard that is no longer there and be swallowed instead of taking the
/// fail-open exit. A manual set/clear pair holds that invariant only by virtue
/// of how the two call sites happen to be written today; an `?`, an early
/// return, or a new branch slipped between them would break it silently, with
/// no test to catch it. `Drop` cannot be skipped, and — the point here — it
/// runs *during* the unwind, so the guarded and panicking paths restore the flag
/// through the same line of code.
///
/// Drop restores the value it found rather than clearing it, so guards nest:
/// a `group` member thread guards its whole body, and the per-check guard in
/// [`decide_member`] dropping must not unguard the audit tail that follows.
struct PanicGuard(bool);

impl PanicGuard {
    fn arm() -> Self {
        PanicGuard(crate::PANIC_GUARDED.with(|guarded| guarded.replace(true)))
    }
}

impl Drop for PanicGuard {
    fn drop(&mut self) {
        let previous = self.0;
        crate::PANIC_GUARDED.with(|guarded| guarded.set(previous));
    }
}

/// Sets `main::CURRENT_SESSION_ID` for as long as it is alive, restoring the
/// previous value on drop (including unwind), so a panic row in
/// `failopen.jsonl` records the active payload's `sessionId` (#1755).
struct SessionIdGuard(Option<String>);

impl SessionIdGuard {
    fn arm(session_id: Option<&str>) -> Self {
        let prev = crate::CURRENT_SESSION_ID
            .with(|current| current.replace(session_id.map(str::to_string)));
        SessionIdGuard(prev)
    }
}

impl Drop for SessionIdGuard {
    fn drop(&mut self) {
        let previous = self.0.take();
        crate::CURRENT_SESSION_ID.with(|current| {
            current.replace(previous);
        });
    }
}

/// A hook check and the event it reports under: one row of `main::check_plan`,
/// the table both the standalone and the `group` dispatch read.
pub struct CheckPlan {
    check: Box<dyn Check + Send>,
    event: HookEvent,
    /// A [`Logger`] wrapped by [`LoggerMember`]: it never decides, so it gets
    /// a logger's rows (timing only, event `logger`), not a check's.
    logger: bool,
}

impl CheckPlan {
    /// A check that always reports under `event`.
    pub fn new(check: Box<dyn Check + Send>, event: HookEvent) -> Self {
        Self {
            check,
            event,
            logger: false,
        }
    }

    /// A logger that can join a `group`. `event` only picks the envelope a
    /// group falls back to when the payload's event is not modelled (SessionEnd
    /// has no `HookEvent`); a logger never emits anything of its own.
    pub fn logger(logger: Box<dyn Logger + Send>, event: HookEvent) -> Self {
        Self {
            check: Box::new(LoggerMember(logger)),
            event,
            logger: true,
        }
    }

    /// The event this check is wired on.
    pub fn event(&self) -> HookEvent {
        self.event
    }

    /// Whether an unparseable JSON payload must block (exit 2) while this
    /// check is armed.
    pub fn fails_closed_on_parse_error(&self) -> bool {
        self.check.fails_closed_on_parse_error()
    }
}

/// Output captured from an in-process hook or group run (used by `antigravity`).
#[derive(Debug, Default)]
pub(crate) struct InProcessOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// A [`Logger`] run as a group member. A group parses one [`HookInput`], so
/// this hands the logger the fields of it that a [`MetricsInput`] shares. Only
/// loggers that read nothing beyond these (`log-session-start`, `end`,
/// `backstop-record`) may join a group; `main::group_logger_plan` is the list.
struct LoggerMember(Box<dyn Logger + Send>);

impl Check for LoggerMember {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        self.0.run(&MetricsInput {
            session_id: input.session_id.clone(),
            transcript_path: input.transcript_path.clone(),
            hook_event_name: input.hook_event_name.clone(),
            cwd: input.cwd.clone(),
            source: input.source.clone(),
            model: input.model.clone(),
            reason: input.reason.clone(),
            ..Default::default()
        });
        CheckResult::allow()
    }

    // Loggers spawn git (heartbeat, backstop) and write state files.
    fn spawns_subprocesses(&self) -> bool {
        true
    }
}

/// What one check decided, once its audit writes are done.
enum MemberVerdict {
    /// Nothing to emit: effort-skipped, or a duplicate nudge another process
    /// already delivered (see [`claim_emission`]).
    Silent,
    /// The check panicked. The panic hook already printed the breadcrumb and
    /// wrote the `panic` failopen row, and the dispatch tail has been emitted.
    Panicked,
    /// A decided result to emit under the given event. Boxed: a
    /// `CheckResult` is large next to the empty variants.
    Emit(Box<CheckResult>, HookEvent),
}

/// Run a single check from stdin, record its decision to `denials.jsonl` and its
/// wall-clock time to `hooks.jsonl`, then emit and exit exactly as
/// [`cadence_hooks_core::run_check_from_stdin`] would.
///
/// `hook` is the canonical registry name from `main::hook_name`; when `None`
/// (e.g. a subcommand with no registry mapping) it falls back to `check.name()`.
pub fn run_logged_plan(plan: CheckPlan, hook: Option<&str>) -> ! {
    let started = Instant::now();
    // Arm the shared subprocess deadline before any guard logic can spawn git
    // (cadence-hooks#271): probes abandon at the internal budget so the guard
    // decides and self-reports instead of being killed by the external
    // hooks.json timeout, which is unloggable.
    cadence_hooks_core::deadline::arm();
    guard_interactive_terminal(plan.check.name(), Some(plan.event), None);
    // Hoisted above the stdin parse so both the parse-failure arm and the
    // decided-result arm below can record against the same canonical name.
    let hook_name = hook.unwrap_or_else(|| plan.check.name());
    let fail_closed = plan.fails_closed_on_parse_error();
    let (input, expanded_inputs) = parse_or_exit(&[hook_name], fail_closed);
    let normalized_inputs = expanded_inputs
        .as_deref()
        .unwrap_or(std::slice::from_ref(&input));
    let rewake = crate::registry::is_async_rewake(hook_name);
    match decide_member(&plan, hook_name, &input, normalized_inputs, started, None) {
        MemberVerdict::Silent => process::exit(Outcome::Allow.code()),
        // An async-rewake hook wakes Claude on exit 2 and on nothing else, so
        // its own fault exits 0: the panic row is already written, and a
        // fault must never wake Claude.
        MemberVerdict::Panicked if rewake => process::exit(0),
        MemberVerdict::Emit(result, _) if rewake => {
            let (stderr, code) = rewake_output(&result);
            if let Some(err) = stderr {
                eprint!("{err}");
            }
            process::exit(code)
        }
        // Exit 1, not 0. Neither code blocks — `Outcome::code` maps every
        // non-Block outcome to 0 — so the *user's* operation proceeds
        // either way, and this arm does not need 0 to fail open. What 1
        // buys is DETECTABILITY: Claude Code surfaces a hook's stderr on a
        // non-zero, non-2 exit and discards it on 0. At 0, a check that
        // panics on every invocation — total enforcement failure for a
        // block-capable guard like `guard-gh-write` — is indistinguishable
        // in real time from one that works, with the panic breadcrumb
        // written to stderr and thrown away and the only record a
        // `failopen.jsonl` row nobody reads until they run `doctor`.
        // A panic is the loudest thing this binary can notice about itself;
        // it keeps the louder exit.
        MemberVerdict::Panicked => process::exit(1),
        MemberVerdict::Emit(result, event) => emit_and_exit(&result, event),
    }
}

/// Run a single `<namespace> <hook>` invocation in-process against `payload`,
/// mirroring `main` + [`run_logged_plan`] / [`run_logged_logger`] without
/// spawning a child `cadence-hooks` process.
pub(crate) fn run_single_in_process(
    namespace: &str,
    hook: &str,
    payload: &[u8],
) -> InProcessOutput {
    use cadence_hooks_core::bypass::{self, BypassState};

    if bypass::bypass_engaged() && !crate::is_bypass_exempt(Some(namespace), Some(hook)) {
        let label = format!("{namespace} {hook}");
        crate::record_global_gate(
            cadence_hooks_core::BypassKind::GlobalBypass,
            "CADENCE_BYPASS=1",
            Some(&label),
        );
        return InProcessOutput {
            code: 0,
            stdout: String::new(),
            stderr: "⚠️  cadence-hooks: all enforcement bypassed (CADENCE_BYPASS=1)\n".to_string(),
        };
    }

    let Some(cmd) = crate::parse_plain_hook_command(namespace, hook) else {
        return InProcessOutput {
            code: 1,
            stdout: String::new(),
            stderr: format!("cadence-hooks: '{namespace}/{hook}' is not a known hook.\n"),
        };
    };
    let canonical_hook = crate::hook_name(&cmd);
    // Attribute panics inside single-hook in-process runs (such as Antigravity
    // single-member dispatch) to the running hook rather than argv.
    struct CurrentHookGuard(Option<(&'static str, &'static str)>);
    impl Drop for CurrentHookGuard {
        fn drop(&mut self) {
            crate::CURRENT_HOOK.with(|current| current.set(self.0));
        }
    }
    let _current_hook = canonical_hook.map(|name| {
        let ns = crate::registry::namespace_of(name).unwrap_or("unknown");
        let prev = crate::CURRENT_HOOK.with(|current| current.replace(Some((ns, name))));
        CurrentHookGuard(prev)
    });
    let mut pre_stderr = String::new();

    if let Some(name) = canonical_hook {
        match bypass::resolve(name) {
            BypassState::Disabled => {
                crate::record_global_gate(
                    cadence_hooks_core::BypassKind::GlobalDisable,
                    "CADENCE_DISABLE",
                    Some(name),
                );
                return InProcessOutput {
                    code: 0,
                    stdout: String::new(),
                    stderr: format!("⚠️  cadence-hooks: '{name}' disabled via CADENCE_DISABLE\n"),
                };
            }
            BypassState::DisableRefused => {
                pre_stderr.push_str(&format!(
                    "⚠️  cadence-hooks: refusing to disable protected guard '{name}' \
                     via CADENCE_DISABLE (it still runs). Use CADENCE_BYPASS=1 for a \
                     blanket maintenance bypass.\n"
                ));
            }
            BypassState::Bypassed => {
                pre_stderr.push_str(&format!(
                    "⚠️  cadence-hooks: '{name}' is exempt from CADENCE_BYPASS by argv but is \
                     not in bypass::BYPASS_EXEMPT_HOOKS — running it anyway. The two lists \
                     disagree; fix them so this notice stops.\n"
                ));
            }
            BypassState::Enforced => {}
        }
        match crate::registry::remote_gate(name, cadence_hooks_core::remote::is_remote()) {
            None | Some(crate::registry::RemotePolicy::Run) => {}
            Some(crate::registry::RemotePolicy::SelfDisable) => {
                return InProcessOutput {
                    code: 0,
                    stdout: String::new(),
                    stderr: pre_stderr,
                };
            }
            Some(crate::registry::RemotePolicy::BlockWithReason(reason)) => {
                pre_stderr.push_str(&format!(
                    "cadence-hooks: {name} is blocked in cloud sessions: {reason}\n"
                ));
                return InProcessOutput {
                    code: 2,
                    stdout: String::new(),
                    stderr: pre_stderr,
                };
            }
        }
    }

    if let Some(plan) = crate::check_plan(&cmd) {
        return run_logged_plan_bytes(plan, canonical_hook, payload, pre_stderr);
    }
    if let Some(logger) = crate::standalone_logger(&cmd) {
        return run_logged_logger_bytes(logger.as_ref(), canonical_hook, payload, pre_stderr);
    }
    InProcessOutput {
        code: 1,
        stdout: String::new(),
        stderr: pre_stderr,
    }
}

fn run_logged_plan_bytes(
    plan: CheckPlan,
    hook: Option<&str>,
    payload: &[u8],
    mut stderr: String,
) -> InProcessOutput {
    let started = Instant::now();
    cadence_hooks_core::deadline::arm();
    let hook_name = hook.unwrap_or_else(|| plan.check.name());
    let fail_closed = plan.fails_closed_on_parse_error();
    let (input, expanded_inputs) = match parse_payload_bytes(payload, &[hook_name], fail_closed) {
        Ok(parsed) => parsed,
        Err(mut early) => {
            if !stderr.is_empty() {
                stderr.push_str(&early.stderr);
                early.stderr = stderr;
            }
            return early;
        }
    };
    let normalized_inputs = expanded_inputs
        .as_deref()
        .unwrap_or(std::slice::from_ref(&input));
    let rewake = crate::registry::is_async_rewake(hook_name);
    match decide_member(&plan, hook_name, &input, normalized_inputs, started, None) {
        MemberVerdict::Silent => InProcessOutput {
            code: Outcome::Allow.code(),
            stdout: String::new(),
            stderr,
        },
        MemberVerdict::Panicked if rewake => InProcessOutput {
            code: 0,
            stdout: String::new(),
            stderr,
        },
        MemberVerdict::Emit(result, _) if rewake => {
            let (err, code) = rewake_output(&result);
            if let Some(err) = err {
                stderr.push_str(&err);
            }
            InProcessOutput {
                code,
                stdout: String::new(),
                stderr,
            }
        }
        MemberVerdict::Panicked => InProcessOutput {
            code: 1,
            stdout: String::new(),
            stderr,
        },
        MemberVerdict::Emit(result, event) => {
            let (out, err, code) = cadence_hooks_core::render_result_with_code(&result, event);
            if let Some(err) = err {
                stderr.push_str(&err);
            }
            InProcessOutput {
                code,
                stdout: out.unwrap_or_default(),
                stderr,
            }
        }
    }
}

fn run_logged_logger_bytes(
    logger: &dyn Logger,
    hook: Option<&str>,
    payload: &[u8],
    stderr: String,
) -> InProcessOutput {
    let started = Instant::now();
    cadence_hooks_core::deadline::arm();
    let namespace = crate::registry::namespace_of(hook.unwrap_or(""));
    let mut session_id: Option<String> = None;
    match MetricsInput::from_slice(payload) {
        Ok(input) => {
            session_id = input.session_id.clone();
            let _session_guard = SessionIdGuard::arm(session_id.as_deref());
            log_schema_drift(
                &input.schema_drift,
                input.tool_name.as_deref(),
                namespace,
                hook,
                session_id.as_deref(),
            );
            let _guard = PanicGuard::arm();
            let _ = catch_unwind(AssertUnwindSafe(|| {
                test_panic_trigger();
                logger.run(&input)
            }));
        }
        Err(e) => {
            cadence_hooks_metrics::log_failopen(
                "parse",
                namespace,
                hook,
                env!("CARGO_PKG_VERSION"),
                Some(&e),
                None,
            );
        }
    }
    log_deadline_degradation(
        hook.unwrap_or("unknown"),
        namespace,
        false,
        session_id.as_deref(),
    );
    cadence_hooks_metrics::log_timing(
        hook.unwrap_or("unknown"),
        namespace,
        "logger",
        started.elapsed().as_millis(),
        session_id.as_deref(),
    );
    InProcessOutput {
        code: 0,
        stdout: String::new(),
        stderr,
    }
}

/// What an async-rewake hook ([`crate::registry::ASYNC_REWAKE_HOOKS`]) writes
/// and exits with: a message (a nudge, or a block) goes to stderr, clamped to
/// one hook's budget, with exit 2, which Claude Code turns into a reminder
/// that wakes Claude. No message is a silent exit 0. The feedback footer is
/// left off: this is a report, not a guard refusing something.
fn rewake_output(result: &CheckResult) -> (Option<String>, i32) {
    let message = result
        .message
        .as_deref()
        .filter(|m| !m.is_empty() && matches!(result.outcome, Outcome::Nudge | Outcome::Block));
    match message {
        Some(msg) => {
            let mut text = cadence_hooks_core::display::clamp_hook_output(
                msg,
                cadence_hooks_core::display::HOOK_OUTPUT_BUDGET_UTF16 - 1,
                None,
            )
            .into_owned();
            text.push('\n');
            (Some(text), 2)
        }
        None => (None, 0),
    }
}

/// True when any hook this process serves is security-critical.
fn any_security_critical(hook_names: &[&str]) -> bool {
    hook_names
        .iter()
        .any(|name| crate::registry::is_security_critical(name))
}

/// The block message for an `apply_patch` body whose targets cannot be listed.
const UNENUMERABLE_PATCH_MESSAGE: &str = "cadence-hooks: blocked because security-critical patch \
targets could not be enumerated. Review the patch and retry with a parseable operation, or apply \
it yourself.";

/// Format a block response for a payload no guard could judge: `message` on
/// stderr, then the batch line every PreToolUse block carries (#1792), and
/// exit code 2.
fn format_unjudged_block(
    mut stderr: String,
    message: &str,
    hook_names: &[&str],
    payload_event: Option<&str>,
) -> InProcessOutput {
    stderr.push_str(message);
    stderr.push('\n');
    let event = payload_event.and_then(HookEvent::from_name).or_else(|| {
        let first = hook_names.first()?;
        crate::registry::HOOKS
            .iter()
            .find(|hook| hook.name == *first)?
            .event()
    });
    if event == Some(HookEvent::PreToolUse) {
        stderr.push_str(cadence_hooks_core::BATCH_NOTE);
        stderr.push('\n');
    }
    InProcessOutput {
        code: 2,
        stdout: String::new(),
        stderr,
    }
}

/// Parse the stdin payload once and normalize it, or exit.
fn parse_or_exit(
    hook_names: &[&str],
    fail_closed_on_parse_error: bool,
) -> (HookInput, Option<Vec<HookInput>>) {
    use std::io::Read as _;
    let mut raw = Vec::new();
    if let Err(e) = std::io::stdin().read_to_end(&mut raw) {
        let msg = format!("Failed to read stdin: {e}");
        eprintln!("cadence-hooks: {msg}");
        for hook_name in hook_names {
            cadence_hooks_metrics::log_failopen(
                "parse",
                crate::registry::namespace_of(hook_name),
                Some(hook_name),
                env!("CARGO_PKG_VERSION"),
                Some(&msg),
                None,
            );
        }
        if fail_closed_on_parse_error {
            let out = format_unjudged_block(
                String::new(),
                "BLOCKED: obsidian-vault-git-guard could not parse hook input JSON while a \
                 vault is configured. Retry with a valid hook JSON payload.",
                hook_names,
                None,
            );
            eprint!("{}", out.stderr);
            process::exit(out.code);
        }
        process::exit(0);
    }
    match parse_payload_bytes(&raw, hook_names, fail_closed_on_parse_error) {
        Ok(parsed) => parsed,
        Err(out) => {
            if !out.stderr.is_empty() {
                eprint!("{}", out.stderr);
            }
            process::exit(out.code);
        }
    }
}

/// Parse `raw` payload bytes once and normalize them, or return the exit/stderr
/// [`InProcessOutput`] to emit.
///
/// A parse or normalization failure is recorded against **every** hook in
/// `hook_names` (one for a standalone hook, one per member for a `group`), so
/// the failopen ledger counts exactly what separate processes would have
/// counted. The fail-closed arm fires when any of them is security-critical
/// (for unenumerable patches / nesting depth) or explicitly fails closed on
/// malformed JSON when armed (`obsidian/vault-git-guard` with a configured vault).
fn parse_payload_bytes(
    raw: &[u8],
    hook_names: &[&str],
    fail_closed_on_parse_error: bool,
) -> Result<(HookInput, Option<Vec<HookInput>>), InProcessOutput> {
    let mut input = match HookInput::from_slice_detailed(raw) {
        Ok(input) => input,
        Err(e) => {
            let unenumerable_patch = e.patch_targets_unenumerable;
            let nesting_depth_exceeded = e.nesting_depth_exceeded;
            let e = e.message;
            let stderr = format!("cadence-hooks: {e}\n");
            for hook_name in hook_names {
                cadence_hooks_metrics::log_failopen(
                    "parse",
                    crate::registry::namespace_of(hook_name),
                    Some(hook_name),
                    env!("CARGO_PKG_VERSION"),
                    Some(&e),
                    None,
                );
            }
            if unenumerable_patch && any_security_critical(hook_names) {
                return Err(format_unjudged_block(
                    stderr,
                    UNENUMERABLE_PATCH_MESSAGE,
                    hook_names,
                    None,
                ));
            }
            if nesting_depth_exceeded && any_security_critical(hook_names) {
                return Err(format_unjudged_block(
                    stderr,
                    "cadence-hooks: blocked because hook input JSON exceeded the \
                     nesting depth limit and could not be inspected by a \
                     security-critical guard. Retry with a shallower payload.",
                    hook_names,
                    None,
                ));
            }
            if fail_closed_on_parse_error {
                return Err(format_unjudged_block(
                    stderr,
                    "BLOCKED: obsidian-vault-git-guard could not parse hook input JSON while a \
                     vault is configured. Retry with a valid hook JSON payload.",
                    hook_names,
                    None,
                ));
            }
            return Err(InProcessOutput {
                code: 0,
                stdout: String::new(),
                stderr,
            });
        }
    };
    if let Some(first) = hook_names.first() {
        log_schema_drift(
            &input.schema_drift,
            input.tool_name.as_deref(),
            crate::registry::namespace_of(first),
            Some(first),
            input.session_id(),
        );
    }
    let unreadable = input.unreadable_operation_fields();
    if !unreadable.is_empty() && any_security_critical(hook_names) {
        let fields = unreadable.join(", ");
        for hook_name in hook_names {
            cadence_hooks_metrics::log_failopen(
                "unreadable_input",
                crate::registry::namespace_of(hook_name),
                Some(hook_name),
                env!("CARGO_PKG_VERSION"),
                Some(&format!("wrong type: {fields}")),
                input.session_id(),
            );
        }
        return Err(format_unjudged_block(
            String::new(),
            &unreadable_operation_message(&unreadable),
            hook_names,
            input.hook_event_name.as_deref(),
        ));
    }
    let mut expanded_inputs = match input.normalized_inputs_if_expanded() {
        Ok(inputs) => inputs,
        Err(error) => {
            for hook_name in hook_names {
                cadence_hooks_metrics::log_failopen(
                    "parse",
                    crate::registry::namespace_of(hook_name),
                    Some(hook_name),
                    env!("CARGO_PKG_VERSION"),
                    Some(&error),
                    input.session_id(),
                );
            }
            let stderr = format!("cadence-hooks: {error}\n");
            if any_security_critical(hook_names) {
                return Err(format_unjudged_block(
                    stderr,
                    UNENUMERABLE_PATCH_MESSAGE,
                    hook_names,
                    input.hook_event_name.as_deref(),
                ));
            }
            return Err(InProcessOutput {
                code: 0,
                stdout: String::new(),
                stderr,
            });
        }
    };
    input.resolve_dir_variables_in_place();
    if let Some(inputs) = expanded_inputs.as_mut() {
        for item in inputs {
            item.resolve_dir_variables_in_place();
        }
    }
    Ok((input, expanded_inputs))
}

/// The block message for a payload whose operation could not be read
/// (cadence-hooks#1087). `fields` are static key names, so nothing from the
/// payload is echoed.
fn unreadable_operation_message(fields: &[&'static str]) -> String {
    format!(
        "cadence-hooks: blocked because the tool input could not be read \
         ({} present with the wrong type), so a security-critical guard cannot \
         check this operation. Retry with a well-formed tool call.",
        fields.join(", ")
    )
}

/// Decide one check against an already-parsed payload and write its audit rows
/// (`denials.jsonl`, `bypasses.jsonl`, `hooks.jsonl`), returning what to emit.
///
/// Shared by the standalone and the `group` dispatch, so a hook records the
/// same rows either way. `started` is when this check's own timing began.
fn decide_member(
    plan: &CheckPlan,
    hook_name: &str,
    input: &HookInput,
    normalized_inputs: &[HookInput],
    started: Instant,
    batch: Option<&cadence_hooks_metrics::BatchTelemetry>,
) -> MemberVerdict {
    let event = plan.event;
    if plan.logger {
        return decide_logger_member(plan, hook_name, input, started, batch);
    }
    // A panicking check must not skip the telemetry writes or reach the user as
    // a hard exit. `PANIC_GUARDED` tells the global panic hook (src/main.rs) to
    // *return* instead of calling `process::exit` — a panic hook runs before
    // unwinding begins, so its exit would kill the process and this
    // `catch_unwind` would never regain control (cameronsjo/cadence-hooks#349).
    // The guard lives here rather than inside `core::decide_check` because core
    // can reach neither the metrics crate nor the canonical registry hook name
    // (see this module's header).
    // The deadline + timing writes that close out every dispatch, shared by the
    // decided arm and the panic arm so a future edit to the tail cannot land in
    // one and drift in the other. `enforced` is the only thing that differs: a
    // panic stopped nothing, so it always passes `false`.
    let _session_guard = SessionIdGuard::arm(input.session_id());
    let emit_telemetry_tail = |enforced: bool| {
        let namespace = crate::registry::namespace_of(hook_name);
        log_deadline_degradation(hook_name, namespace, enforced, input.session_id());
        let elapsed_ms = started.elapsed().as_millis();
        match batch {
            Some(b) => {
                b.record_timing(
                    hook_name,
                    namespace,
                    event.name(),
                    elapsed_ms,
                    input.session_id(),
                );
            }
            None => cadence_hooks_metrics::log_timing(
                hook_name,
                namespace,
                event.name(),
                elapsed_ms,
                input.session_id(),
            ),
        }
    };
    let decided = {
        let _guard = PanicGuard::arm();
        catch_unwind(AssertUnwindSafe(|| {
            test_panic_trigger();
            let mut results = Vec::new();
            // Loaded at most once, and only when a suppressible hook actually
            // nudges: the common path (no nudge) never touches the config file.
            let mut nudges: Option<cadence_hooks_core::nudges::NudgesConfig> = None;
            for target in normalized_inputs {
                let Some(result) = decide_check(plan.check.as_ref(), target) else {
                    continue;
                };
                let result = if result.outcome == Outcome::Nudge
                    && crate::registry::is_suppressible(hook_name)
                {
                    let config = nudges.get_or_insert_with(|| load_nudges_for(target));
                    apply_nudge_config(result, hook_name, config, target)
                } else {
                    result
                };
                results.push(result);
            }
            aggregate_results(results)
        }))
    };
    let decided = match decided {
        Ok(decided) => decided,
        Err(_) => {
            // The panic hook already printed the breadcrumb and wrote the
            // `panic` failopen row (a literal message, or "panic message
            // withheld (formatted, N chars)", plus the source location) — one
            // row per panic. What is lost without this arm is the rest of the dispatch
            // tail, so emit it before leaving.
            emit_telemetry_tail(false);
            return MemberVerdict::Panicked;
        }
    };
    match decided {
        // Effort-skipped → silent Allow, nothing to record.
        None => MemberVerdict::Silent,
        Some(Aggregated {
            result,
            outcomes,
            bypasses,
        }) => {
            // The audit writes run once per hook invocation, against the payload
            // the harness actually sent. Writing them inside the per-target loop
            // made denial volume proportional to the patch body — one
            // `apply_patch` with N operations wrote up to N rows per
            // security-critical hook into an uncapped `denials.jsonl`.
            //
            // But one row must not mean one decision *remembered*. `log_denial`
            // takes every target's outcome and tallies them, so a mixed
            // invocation (one Block, eleven Nudges) still records that eleven
            // nudges fired — collapsing those into the winner would silently
            // delete the denominator of every adherence rate. Bypasses are
            // deduped rather than aggregated: they are a different event class
            // with no strictest-wins ordering, and losing one loses the only
            // record that a guardrail was stepped outside of.
            let fire =
                cadence_hooks_metrics::log_denial(hook_name, event, input, &outcomes, result.rule);
            match batch {
                Some(b) => {
                    b.observe_guard_outcome(hook_name, event, input, fire.as_ref());
                    if result.outcome == Outcome::Allow {
                        b.record_allow(hook_name);
                    }
                    b.observe_block_verdict(hook_name, input, result.outcome, !bypasses.is_empty());
                }
                None => {
                    // Settle the fires this call answers, then follow this one (#1602).
                    cadence_hooks_metrics::guard_outcome::observe(
                        hook_name,
                        event,
                        input,
                        fire.as_ref(),
                    );
                    if result.outcome == Outcome::Allow {
                        cadence_hooks_metrics::allow_counts::record(hook_name);
                    }
                    // Settle or open this hook's pending block, so a later run can say
                    // whether the block was a catch or a false alarm (#1737).
                    cadence_hooks_metrics::block_verdict::observe(
                        hook_name,
                        input,
                        result.outcome,
                        !bypasses.is_empty(),
                    );
                }
            }
            for provenance in &bypasses {
                cadence_hooks_metrics::log_bypass(cadence_hooks_metrics::BypassEvent::used(
                    hook_name, input, provenance,
                ));
            }
            // A Block/Ask outcome stopped the operation, so a timed-out probe
            // did not degrade to fail-open — don't emit the plain deadline row
            // (Allow/Nudge let the tool proceed, so those still do).
            let enforced = matches!(result.outcome, Outcome::Block | Outcome::Ask);
            emit_telemetry_tail(enforced);
            // Sits AFTER the telemetry tail on purpose: a suppressed duplicate
            // is still a decision this hook made, so it stays counted in
            // `denials.jsonl` and `hooks.jsonl`. Only the operator-facing
            // emission is dropped.
            if !claim_emission(&result, input, event, hook_name) {
                return MemberVerdict::Silent;
            }
            MemberVerdict::Emit(Box::new(result), event)
        }
    }
}

/// Run a logger member the way [`run_logged_logger`] runs a standalone one: a
/// panic is caught (the panic hook already wrote its row), a deadline hit is a
/// fail-open degradation, and the only audit row is the timing row, under the
/// event name `logger`. A logger never decides, so it never emits.
fn decide_logger_member(
    plan: &CheckPlan,
    hook_name: &str,
    input: &HookInput,
    started: Instant,
    batch: Option<&cadence_hooks_metrics::BatchTelemetry>,
) -> MemberVerdict {
    let _session_guard = SessionIdGuard::arm(input.session_id());
    let ran = {
        let _guard = PanicGuard::arm();
        catch_unwind(AssertUnwindSafe(|| {
            test_panic_trigger();
            plan.check.run(input)
        }))
    };
    let namespace = crate::registry::namespace_of(hook_name);
    log_deadline_degradation(hook_name, namespace, false, input.session_id());
    let elapsed_ms = started.elapsed().as_millis();
    match batch {
        Some(b) => b.record_timing(
            hook_name,
            namespace,
            "logger",
            elapsed_ms,
            input.session_id(),
        ),
        None => cadence_hooks_metrics::log_timing(
            hook_name,
            namespace,
            "logger",
            elapsed_ms,
            input.session_id(),
        ),
    }
    match ran {
        Ok(_) => MemberVerdict::Silent,
        Err(_) => MemberVerdict::Panicked,
    }
}

/// The repo's `nudges` config, resolved from the payload's `cwd` (else the
/// target file's directory). Empty — suppress nothing — when there is no repo,
/// no file, or a malformed one (cameronsjo/cadence-hooks#216; `doctor` reports
/// the malformed case, this path stays silent and fails toward MORE nudging).
fn load_nudges_for(input: &HookInput) -> cadence_hooks_core::nudges::NudgesConfig {
    let start = input
        .cwd
        .clone()
        .or_else(|| input.file_path())
        .unwrap_or_default();
    match cadence_hooks_core::paths::find_git_root(&start) {
        Some(root) => cadence_hooks_core::nudges::load_nudges(&root).config,
        None => Default::default(),
    }
}

/// Silence a `Nudge` the repo config asked to silence, or return it unchanged.
///
/// Only a `Nudge` is ever rewritten, so a `Block` or `Ask` reaches the caller
/// untouched whatever the config says, and the caller has already checked the
/// registry's `suppressible` field. The rewrite is a plain `Allow`, carrying any
/// bypass provenance the guard itself attached. It is deliberately not recorded
/// in `bypasses.jsonl`: a per-repo config entry is configured structure, like
/// `Exemption` and `EffortSkip` (see `BypassKind`), not an operator stepping
/// outside a guard, and a recurring nudge would write a row per tool call.
fn apply_nudge_config(
    result: CheckResult,
    hook_name: &str,
    config: &cadence_hooks_core::nudges::NudgesConfig,
    target: &HookInput,
) -> CheckResult {
    if result.outcome != Outcome::Nudge || !crate::registry::is_suppressible(hook_name) {
        return result;
    }
    let rel = target.file_path().and_then(|file| {
        let cwd = target.cwd.as_deref()?;
        let root = cadence_hooks_core::paths::find_git_root(cwd)?;
        // A relative path is relative to the payload cwd, not the repo root.
        let absolute = if file.starts_with('/') || std::path::Path::new(&file).is_absolute() {
            file
        } else {
            format!("{cwd}/{file}")
        };
        cadence_hooks_core::nudges::repo_relative(&root, &absolute)
    });
    if !config.suppresses(hook_name, rel.as_deref()) {
        return result;
    }
    CheckResult {
        bypass: result.bypass,
        ..CheckResult::allow()
    }
}

/// One member of a `group` run: its canonical registry name and its check.
pub struct GroupMember {
    pub hook: &'static str,
    pub plan: CheckPlan,
    /// The one `hook_event_name` this member runs on, for a lifecycle logger
    /// ([`crate::group::lifecycle_event`]); `None` runs on any event.
    pub only_on: Option<&'static str>,
}

/// Slack on top of a member's git budget before `group` stops waiting: the
/// bounded spawn's post-exit drain (up to ~800ms) plus margin, so a member
/// whose probe times out still decides and reports in time.
const GROUP_COLLECT_SLACK: Duration = Duration::from_millis(1000);

/// How long `group` waits when `CADENCE_HOOK_DEADLINE_MS=0` disables the git
/// budget. Standalone hooks then have no internal bound at all; a group still
/// needs one to emit what it has before the hooks.json timeout kills it.
const GROUP_COLLECT_UNBOUNDED: Duration = Duration::from_secs(9);

/// How long `group` waits for its members, counted from process start.
fn group_collect_budget() -> Duration {
    cadence_hooks_core::deadline::configured_budget().map_or(GROUP_COLLECT_UNBOUNDED, |budget| {
        budget + GROUP_COLLECT_SLACK
    })
}

/// Debug builds only: stall every `group` member for `CADENCE_TEST_GROUP_STALL_MS`
/// before it decides, so a test can make the group miss its deadline without
/// depending on how fast the machine is. Like `CADENCE_TEST_PANIC`, the trigger
/// does not exist in a release binary. Debug builds announce it on stderr,
/// since a stalled member past the deadline fails open.
#[cfg(debug_assertions)]
fn test_group_stall() {
    if let Some(ms) = std::env::var("CADENCE_TEST_GROUP_STALL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        eprintln!(
            "⚠️  cadence-hooks: CADENCE_TEST_GROUP_STALL_MS={ms} is stalling this group member \
             (debug builds only); past the deadline it fails open. Unset it outside tests."
        );
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

/// Run several checks against **one** stdin payload in **one** process, then
/// emit the single response Claude Code reads from a hook process.
///
/// The point is latency: Claude Code spawns one process per hooks.json entry,
/// and on a Write that was a dozen processes whose checks each took well under
/// a millisecond. Process launch was nearly all of the cost.
///
/// It keeps what separate processes gave each check:
/// - **Its own thread, run in parallel.** A slow member cannot delay another.
/// - **Its own git budget and degradation flags.** Both are per thread
///   ([`cadence_hooks_core::deadline`]), so an earlier member's slow `git` can
///   no longer leave a later guard no budget and turn its block into an allow.
/// - **Its own panic guard.** One member's panic is caught for that member.
/// - **Its own audit rows.** Every member runs the same [`decide_member`] a
///   standalone run uses, so `denials.jsonl`, `bypasses.jsonl`, and
///   `hooks.jsonl` get the same rows under the same names.
///
/// What a group adds is a deadline on the whole: after
/// [`group_collect_budget`] it emits whatever has been decided, blocks
/// included, instead of being killed by the hooks.json timeout with nothing
/// said. A member still running then fails open for this call, logged as
/// `group_deadline`, which is what its own process would have done at its own
/// timeout. Members merge the way separate processes would
/// ([`merge_group_output`]).
///
/// The envelope's `hookEventName` is the payload's own event when this binary
/// models it, else the first member's. Every member runs whatever its wired
/// event, as a standalone run of it would.
///
/// `notices` are problems found while resolving the members (an unknown hook,
/// a duplicate). They ride the merged output so they stay visible.
pub fn run_logged_group(members: Vec<GroupMember>, notices: Vec<String>) -> ! {
    use std::io::Read as _;
    guard_interactive_terminal("group", members.first().map(|m| m.plan.event), None);
    let mut raw = Vec::new();
    if let Err(e) = std::io::stdin().read_to_end(&mut raw) {
        let names: Vec<&'static str> = members.iter().map(|m| m.hook).collect();
        let fail_closed = members.iter().any(|m| m.plan.fails_closed_on_parse_error());
        let msg = format!("Failed to read stdin: {e}");
        eprintln!("cadence-hooks: {msg}");
        for hook_name in &names {
            cadence_hooks_metrics::log_failopen(
                "parse",
                crate::registry::namespace_of(hook_name),
                Some(hook_name),
                env!("CARGO_PKG_VERSION"),
                Some(&msg),
                None,
            );
        }
        if fail_closed {
            let out = format_unjudged_block(
                String::new(),
                "BLOCKED: obsidian-vault-git-guard could not parse hook input JSON while a \
                 vault is configured. Retry with a valid hook JSON payload.",
                &names,
                None,
            );
            eprint!("{}", out.stderr);
            process::exit(out.code);
        }
        process::exit(0);
    }
    let output = run_logged_group_bytes(members, notices, &raw, String::new());
    if !output.stdout.is_empty() {
        cadence_hooks_core::outln!("{}", output.stdout);
    }
    if !output.stderr.is_empty() {
        eprint!("{}", output.stderr);
    }
    process::exit(output.code);
}

/// Shared core of [`run_logged_group`] and `group::run_in_process`: executes a
/// resolved `group` against `raw` payload bytes and returns the merged output.
pub(crate) fn run_logged_group_bytes(
    members: Vec<GroupMember>,
    notices: Vec<String>,
    raw: &[u8],
    mut pre_stderr: String,
) -> InProcessOutput {
    let started = Instant::now();
    // Share `find_git_root`, `GitState::resolve`, and `.claude/cadence.json`
    // lookups across all members of this single-shot group process.
    cadence_hooks_core::repo_cache::enable();
    let names: Vec<&'static str> = members.iter().map(|m| m.hook).collect();
    let fail_closed = members.iter().any(|m| m.plan.fails_closed_on_parse_error());
    let (input, expanded_inputs) = match parse_payload_bytes(raw, &names, fail_closed) {
        Ok(parsed) => parsed,
        Err(mut early) => {
            if !pre_stderr.is_empty() {
                pre_stderr.push_str(&early.stderr);
                early.stderr = pre_stderr;
            }
            return early;
        }
    };
    let mut degraded = notices;
    let payload_event = input.hook_event_name.as_deref();
    let members: Vec<GroupMember> = members
        .into_iter()
        .filter(|m| {
            let runs = crate::group::runs_on(m.only_on, payload_event);
            if let (false, Some(wanted)) = (runs, m.only_on) {
                degraded.push(crate::group::wrong_event_notice(
                    m.hook,
                    wanted,
                    payload_event,
                ));
            }
            runs
        })
        .collect();
    let names: Vec<&'static str> = members.iter().map(|m| m.hook).collect();
    let event = input
        .hook_event_name
        .as_deref()
        .and_then(HookEvent::from_name)
        .unwrap_or_else(|| {
            members
                .first()
                .map_or(HookEvent::PreToolUse, |m| m.plan.event)
        });
    let batch = Arc::new(cadence_hooks_metrics::BatchTelemetry::new(&input));
    let shared = Arc::new((input, expanded_inputs));
    let mut verdicts: Vec<Option<MemberVerdict>> = names.iter().map(|_| None).collect();

    // Debug-build stall trigger forces threaded execution so deadline tests
    // can observe group_deadline fail-open behavior on any member.
    #[cfg(debug_assertions)]
    let force_threads = std::env::var_os("CADENCE_TEST_GROUP_STALL_MS").is_some();
    #[cfg(not(debug_assertions))]
    let force_threads = false;

    let mut inline_members: Vec<(usize, GroupMember)> = Vec::new();
    let mut threaded_count = 0usize;
    let (tx, rx) = mpsc::channel::<(usize, MemberVerdict)>();

    for (index, member) in members.into_iter().enumerate() {
        if !force_threads && !member.plan.check.spawns_subprocesses() {
            inline_members.push((index, member));
            continue;
        }
        let tx = tx.clone();
        let thread_shared = Arc::clone(&shared);
        let thread_batch = Arc::clone(&batch);
        let hook = member.hook;
        let spawned = std::thread::Builder::new()
            .name(format!("group:{hook}"))
            .spawn(move || {
                let namespace = crate::registry::namespace_of(hook).unwrap_or("unknown");
                crate::CURRENT_HOOK.with(|current| current.set(Some((namespace, hook))));
                // Guard the whole member, audit tail included. `decide_member`
                // guards only the check itself; an unguarded panic after it
                // (a denial or telemetry write) would reach the global panic
                // hook's exit and end the process, dropping every other
                // member's block. Caught here, it costs only this member.
                let _guard = PanicGuard::arm();
                let verdict = catch_unwind(AssertUnwindSafe(|| {
                    cadence_hooks_core::deadline::arm();
                    #[cfg(debug_assertions)]
                    test_group_stall();
                    let (input, expanded_inputs) = &*thread_shared;
                    let normalized = expanded_inputs
                        .as_deref()
                        .unwrap_or(std::slice::from_ref(input));
                    decide_member(
                        &member.plan,
                        hook,
                        input,
                        normalized,
                        Instant::now(),
                        Some(&thread_batch),
                    )
                }))
                .unwrap_or(MemberVerdict::Panicked);
                let _ = tx.send((index, verdict));
            });
        if spawned.is_ok() {
            threaded_count += 1;
        } else {
            // The thread never existed, so nothing will report for it. A
            // process launch for it would have failed the same way.
            log_member_failopen("group_spawn", hook, shared.0.session_id());
            degraded.push(format!(
                "cadence-hooks: '{hook}' could not start (no thread available) and did not \
                 run; see failopen.jsonl"
            ));
        }
    }
    drop(tx);

    // Run pure in-memory checks inline on the main thread while any
    // subprocess-spawning members execute in parallel on their threads.
    if !inline_members.is_empty() {
        let (input, expanded_inputs) = &*shared;
        let normalized = expanded_inputs
            .as_deref()
            .unwrap_or(std::slice::from_ref(input));
        for (index, member) in inline_members {
            let hook = member.hook;
            let namespace = crate::registry::namespace_of(hook).unwrap_or("unknown");
            let prev = crate::CURRENT_HOOK.with(|current| current.replace(Some((namespace, hook))));
            let _guard = PanicGuard::arm();
            let verdict = catch_unwind(AssertUnwindSafe(|| {
                cadence_hooks_core::deadline::arm();
                decide_member(
                    &member.plan,
                    hook,
                    input,
                    normalized,
                    Instant::now(),
                    Some(&batch),
                )
            }))
            .unwrap_or(MemberVerdict::Panicked);
            crate::CURRENT_HOOK.with(|current| current.set(prev));
            verdicts[index] = Some(verdict);
        }
    }

    let budget = group_collect_budget();
    if threaded_count > 0 {
        loop {
            let remaining = budget.saturating_sub(started.elapsed());
            match rx.recv_timeout(remaining) {
                Ok((index, verdict)) => verdicts[index] = Some(verdict),
                // Every sender is gone (all reported), or the budget ran out.
                Err(_) => break,
            }
        }
    }

    batch.flush(shared.0.session_id());

    let mut decided: Vec<CheckResult> = Vec::new();
    for (hook, verdict) in names.iter().zip(verdicts) {
        match verdict {
            Some(MemberVerdict::Silent) => {}
            Some(MemberVerdict::Panicked) => degraded.push(format!(
                "cadence-hooks: '{hook}' hit an internal error (panic) and did not block; \
                 see failopen.jsonl"
            )),
            Some(MemberVerdict::Emit(result, _)) => decided.push(*result),
            None => {
                log_member_failopen("group_deadline", hook, shared.0.session_id());
                degraded.push(format!(
                    "cadence-hooks: '{hook}' did not finish within {} ms and did not block; \
                     see failopen.jsonl",
                    budget.as_millis()
                ));
            }
        }
    }
    let output = merge_group_output(event, &decided, &degraded);
    if let Some(err) = output.stderr {
        pre_stderr.push_str(&err);
    }
    InProcessOutput {
        code: output.code,
        stdout: output.stdout.unwrap_or_default(),
        stderr: pre_stderr,
    }
}

/// A `failopen.jsonl` row for a group member that produced no decision.
fn log_member_failopen(reason: &str, hook: &str, session_id: Option<&str>) {
    cadence_hooks_metrics::log_failopen(
        reason,
        crate::registry::namespace_of(hook),
        Some(hook),
        env!("CARGO_PKG_VERSION"),
        None,
        session_id,
    );
}

/// What a `group` run writes and its exit code.
#[derive(Debug, Default, PartialEq, Eq)]
struct GroupOutput {
    stdout: Option<String>,
    stderr: Option<String>,
    code: i32,
}

/// Clamp each part to an equal share of one hook's output budget, then join.
///
/// Claude Code caps the output of each hook *process*, and a group is one
/// process, so the members share one budget. Equal shares keep one long
/// message from crowding out the rest: every part is guaranteed its head.
fn join_within_budget(parts: &[&str]) -> String {
    join_within(parts, cadence_hooks_core::display::HOOK_OUTPUT_BUDGET_UTF16)
}

/// [`join_within_budget`] for a caller that has reserved part of the budget.
fn join_within(parts: &[&str], budget: usize) -> String {
    use cadence_hooks_core::display::clamp_hook_output;
    if parts.is_empty() {
        return String::new();
    }
    // Leave room for the "\n\n" separators, two UTF-16 units each.
    let separators = 2 * (parts.len() - 1);
    let share = budget.saturating_sub(separators) / parts.len();
    parts
        .iter()
        .map(|part| clamp_hook_output(part, share, None).into_owned())
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Pure: merge the members' results into one hook response, the way Claude
/// Code would have combined separate processes.
///
/// - **Any `Block`** exits 2. Stderr carries every blocker's message, each
///   rendered as its own process would have rendered it, then any nudges and
///   degraded notices. Exit 2 discards stdout, so a nudge that fired on this
///   call (and may have spent a once-per-session marker) rides stderr rather
///   than being dropped.
/// - **Otherwise** one exit-0 envelope carries every `Ask` reason as the
///   `permissionDecisionReason` (Claude Code shows one prompt either way) and
///   every nudge, plus the degraded notices, as `additionalContext`.
/// - **Nothing to say but degraded notices** exits 1 with them on stderr, the
///   code a standalone panic or version mismatch exits with, so the problem
///   still shows up in real time.
///
/// Every field is clamped with [`join_within_budget`], since Claude Code caps
/// the output of each hook process, not of each check.
fn merge_group_output(
    event: HookEvent,
    results: &[CheckResult],
    degraded: &[String],
) -> GroupOutput {
    // Messages for `outcome`. An `Ask` or `Nudge` with no message renders
    // nothing standalone ([`cadence_hooks_core::render_result`]), so it is
    // dropped here too; an empty-but-present message still counts.
    let messages = |outcome: Outcome| -> Vec<&str> {
        results
            .iter()
            .filter(|r| r.outcome == outcome)
            .filter_map(|r| r.message.as_deref())
            .collect()
    };
    let nudges: Vec<&str> = messages(Outcome::Nudge)
        .into_iter()
        .filter(|m| !m.is_empty())
        .collect();
    let mut context = nudges.clone();
    context.extend(degraded.iter().map(String::as_str));

    // An output rewrite (cameronsjo/cadence-hooks#776) from any member. On
    // PostToolUse it survives a sibling Block: the tool already ran, so exit 2
    // would discard stdout and hand the model the raw output. The block's
    // reason rides `additionalContext` in the exit-0 envelope — never as
    // `decision: "block"` beside the rewrite, a pairing that is undocumented.
    // First one wins; each rewriter sees the original output.
    let rewrite = results.iter().find_map(|r| r.updated_tool_output.as_ref());
    if event == HookEvent::PostToolUse
        && let Some(output) = rewrite
        && results.iter().any(|r| r.outcome == Outcome::Block)
    {
        let mut parts: Vec<&str> = results
            .iter()
            .filter(|r| r.outcome == Outcome::Block)
            .filter_map(|r| r.message.as_deref())
            .collect();
        parts.extend(context.iter().copied());
        let ctx = (!parts.is_empty()).then(|| join_within_budget(&parts));
        return GroupOutput {
            stdout: Some(cadence_hooks_core::updated_tool_output_json(
                event,
                output,
                ctx.as_deref(),
            )),
            stderr: None,
            code: 0,
        };
    }
    if results.iter().any(|r| r.outcome == Outcome::Block) {
        let blocks: Vec<String> = results
            .iter()
            .filter(|r| r.outcome == Outcome::Block)
            .filter_map(|r| cadence_hooks_core::render_result(r, event).1)
            // Each block renders the batch line; one process says it once
            // (#1792). It is taken out of every block and appended after the
            // clamp below, which then cannot cut it from a block's tail.
            .map(|text| {
                let note = cadence_hooks_core::BATCH_NOTE;
                text.replace(&format!("\n{note}"), "").replace(note, "")
            })
            .collect();
        let mut parts: Vec<&str> = blocks.iter().map(|b| b.trim_end()).collect();
        parts.extend(context.iter().copied());
        // Only the line's own length is reserved. As one more equal share it
        // would halve what a lone block may say.
        let batch = (event == HookEvent::PreToolUse).then_some(cadence_hooks_core::BATCH_NOTE);
        let reserved = batch.map_or(0, |note| {
            cadence_hooks_core::display::utf16_len(note) + 2 // its "\n\n" separator
        });
        let members = join_within(
            &parts,
            cadence_hooks_core::display::HOOK_OUTPUT_BUDGET_UTF16.saturating_sub(reserved),
        );
        let text = (!parts.is_empty())
            .then_some(members.as_str())
            .into_iter()
            .chain(batch)
            .collect::<Vec<_>>()
            .join("\n\n");
        return GroupOutput {
            stdout: None,
            stderr: (!text.is_empty()).then(|| format!("{text}\n")),
            code: Outcome::Block.code(),
        };
    }
    let asks = messages(Outcome::Ask);
    if asks.is_empty() && nudges.is_empty() && rewrite.is_none() {
        return if degraded.is_empty() {
            GroupOutput::default()
        } else {
            GroupOutput {
                stdout: None,
                stderr: Some(format!("{}\n", degraded.join("\n"))),
                code: 1,
            }
        };
    }
    let mut specific = serde_json::Map::new();
    specific.insert("hookEventName".into(), event.name().into());
    if !asks.is_empty() {
        specific.insert("permissionDecision".into(), "ask".into());
        specific.insert(
            "permissionDecisionReason".into(),
            join_within_budget(&asks).into(),
        );
    }
    if !context.is_empty() {
        specific.insert(
            "additionalContext".into(),
            join_within_budget(&context).into(),
        );
    }
    if let Some(output) = rewrite {
        specific.insert("updatedToolOutput".into(), output.clone());
    }
    GroupOutput {
        stdout: Some(serde_json::json!({ "hookSpecificOutput": specific }).to_string()),
        stderr: None,
        code: 0,
    }
}

/// Should this decision's advisory context actually reach the operator?
///
/// One `hooks.json` can register the same command several times under one
/// matcher with overlapping `if:` globs, so a single tool call spawns N
/// identical hook processes that each print the same advisory
/// (claude-configurations#472). Every one of them sees the same payload, so
/// they claim the same key and only the first emits.
///
/// **Only `Nudge` is gated, and only with a non-empty message.** A `Block` or
/// `Ask` stops the operation, so suppressing its message would leave the
/// operator staring at a halted tool call with no reason given — an advisory
/// heard twice is noise, an enforcement heard zero times is a broken guard.
/// `Allow` has nothing to say. The message is part of the key, so two hooks
/// with genuinely different things to report both still speak.
///
/// **And only for a hook in `markers::DEDUPE_ELIGIBLE_HOOKS`** — the handful of
/// commands actually registered more than once in a single matcher block. Every
/// other hook reaches the operator unconditionally, whatever the key says.
fn claim_emission(
    result: &CheckResult,
    input: &HookInput,
    event: HookEvent,
    hook_name: &str,
) -> bool {
    if result.outcome != Outcome::Nudge {
        return true;
    }
    let Some(message) = result.message.as_deref().filter(|m| !m.is_empty()) else {
        return true;
    };
    cadence_hooks_core::markers::claim_tool_event_nudge(input, event, hook_name, message)
}

/// One invocation's decision, plus the two things the audit writes need that the
/// winning [`CheckResult`] cannot carry.
///
/// The winner answers "what happened to the tool call", which is the only
/// question `emit_and_exit` asks. The ledger asks two more — *which decisions
/// were made* and *which guardrails were stepped outside of* — and both are
/// properties of the whole target set. Folding them into the winner is what lost
/// them: a Block winner discards the sibling Nudges (a different event class,
/// and the denominator for every adherence rate) and every bypass ridden by a
/// target that did not win.
struct Aggregated {
    /// The strictest result: what the tool call actually gets.
    result: CheckResult,
    /// Every judged target's outcome, in judge order. The denial row's
    /// per-decision tally is computed from this, never from the winner alone.
    outcomes: Vec<Outcome>,
    /// Every DISTINCT bypass ridden across targets — one row per distinct
    /// provenance, bounded by the dismissals the user has already armed and
    /// never by patch size. Distinct rather than per-target so the ledger keeps
    /// the volume cap that moved these writes out of the loop: N targets riding
    /// one dismissal produce N identical provenances and one row.
    ///
    /// The bound is armed dismissals, not mechanisms — equality spans
    /// `reason`/`expires_at`/`armed_by_session` too, so a patch touching N repos
    /// that each carry their own armed snooze does yield N rows. Those are N
    /// genuinely distinct events a per-target ledger would also have recorded,
    /// and none of it is attacker-chosen the way target count was.
    bypasses: Vec<BypassProvenance>,
}

fn aggregate_results(mut results: Vec<CheckResult>) -> Option<Aggregated> {
    if results.is_empty() {
        return None;
    }
    let outcomes: Vec<Outcome> = results.iter().map(|result| result.outcome).collect();
    let outcome = outcomes
        .iter()
        .fold(Outcome::Allow, |merged, other| merged.merge(*other));
    let mut messages = Vec::new();
    let mut block_metadata = None;
    let mut winning_bypass = None;
    let mut updated_tool_output = None;
    let mut system_message = None;
    let mut rule = None;
    let mut bypasses: Vec<BypassProvenance> = Vec::new();
    for result in &mut results {
        // Harvested from EVERY result, not just the winners: a bypass ridden by
        // a target whose Allow lost to a sibling Block is still a guardrail that
        // was stepped outside of, and the row recording it is the whole point of
        // `bypasses.jsonl`.
        // An output rewrite is harvested from EVERY result too: on PostToolUse
        // the tool already ran, so a sibling's Block must not discard the
        // masking (the renderer carries it beside the block). First one wins;
        // each rewriter sees the original output, so two cannot be chained.
        if updated_tool_output.is_none() {
            updated_tool_output = result.updated_tool_output.take();
        }
        if let Some(bypass) = result.bypass.take() {
            if result.outcome == outcome && winning_bypass.is_none() {
                winning_bypass = Some(bypass.clone());
            }
            if !bypasses.contains(&bypass) {
                bypasses.push(bypass);
            }
        }
        if result.outcome != outcome {
            continue;
        }
        if let Some(message) = result.message.take() {
            messages.push(message);
        }
        if system_message.is_none() {
            system_message = result.system_message.take();
        }
        if block_metadata.is_none() {
            block_metadata = result.block_metadata.take();
        }
        // The rule of the outcome that won; the first target's when several won.
        rule = rule.or(result.rule);
    }
    Some(Aggregated {
        result: CheckResult {
            outcome,
            message: (!messages.is_empty()).then(|| messages.join("\n\n")),
            block_metadata,
            // Unchanged from before: the winner carries a winner's bypass, so
            // every existing consumer of this field sees what it always did.
            bypass: winning_bypass,
            updated_tool_output,
            system_message,
            rule,
        },
        outcomes,
        bypasses,
    })
}

/// Run a fire-and-forget logger from stdin, record its wall-clock time to
/// `hooks.jsonl`, then **always exit 0** — exactly as
/// [`cadence_hooks_core::run_logger_from_stdin`] would.
///
/// Replicates the core wrapper faithfully (interactive-terminal guard →
/// `MetricsInput::from_stdin` → panic-caught `logger.run`) and adds exactly one
/// fail-open side effect (the timing write) before `process::exit(0)`. Logger
/// semantics are unchanged: a parse error, a missing field, or a panicking
/// implementation still degrades to a no-op exit 0.
///
/// `hook` is the canonical registry name from `main::hook_name`; `event` is
/// recorded as the constant `"logger"` since loggers react to `hook_event_name`
/// in the payload rather than a fixed [`HookEvent`].
pub fn run_logged_logger(
    logger: &dyn Logger,
    sample_override: Option<&str>,
    hook: Option<&str>,
) -> ! {
    let started = Instant::now();
    // Same arming as run_logged_plan: loggers spawn git too (heartbeat,
    // backstop) and must decide inside the external hooks.json budget.
    cadence_hooks_core::deadline::arm();
    guard_interactive_terminal(logger.name(), None, sample_override);
    let namespace = crate::registry::namespace_of(hook.unwrap_or(""));
    // Capture the session id (when the payload carries one) for the timing row;
    // a parse failure leaves it `None`, matching core's fail-open-to-exit-0 path.
    let mut session_id: Option<String> = None;
    match MetricsInput::from_stdin() {
        Ok(input) => {
            session_id = input.session_id.clone();
            let _session_guard = SessionIdGuard::arm(session_id.as_deref());
            log_schema_drift(
                &input.schema_drift,
                input.tool_name.as_deref(),
                namespace,
                hook,
                session_id.as_deref(),
            );
            // A panicking logger must not skip the timing write or the exit-0
            // below. Catch the unwind so the contract holds even on a buggy
            // implementation. `AssertUnwindSafe` is required because
            // `&dyn Logger` is not `UnwindSafe`; we exit immediately
            // afterward, so there is no post-panic state to corrupt.
            //
            // `PANIC_GUARDED` is what makes this reachable at all: without it
            // the global panic hook exits the process before unwinding starts,
            // so the documented always-exit-0 contract did not actually hold
            // (cameronsjo/cadence-hooks#349).
            let _guard = PanicGuard::arm();
            // The `Err` is deliberately discarded: no `log_failopen` belongs
            // here, because the panic hook already wrote the `panic` row with
            // what this site never had: a literal message, or "panic message
            // withheld (formatted, N chars)", plus the source location. One
            // row per panic. A logger has no result to report either way.
            //
            // Unlike the check path above, a panicking logger still exits 0 —
            // that is `run_logged_logger`'s documented contract, and a logger
            // enforces nothing, so there is no enforcement failure to make
            // visible.
            let _ = catch_unwind(AssertUnwindSafe(|| {
                test_panic_trigger();
                logger.run(&input)
            }));
        }
        Err(e) => {
            cadence_hooks_metrics::log_failopen(
                "parse",
                namespace,
                hook,
                env!("CARGO_PKG_VERSION"),
                Some(&e),
                None,
            );
        }
    }
    // Loggers never block, so a deadline hit here is always a fail-open degradation.
    log_deadline_degradation(
        hook.unwrap_or("unknown"),
        namespace,
        false,
        session_id.as_deref(),
    );
    cadence_hooks_metrics::log_timing(
        hook.unwrap_or("unknown"),
        namespace,
        "logger",
        started.elapsed().as_millis(),
        session_id.as_deref(),
    );
    process::exit(0);
}

/// One `schema_drift` row in `failopen.jsonl` per payload key whose
/// value failed its typed shape (cadence-hooks#364). The degradation to `None`
/// already happened and is unchanged; this only makes a drift-shaped mismatch
/// observable. `drift` holds static key and field names from
/// `core::schema_drift`, and `toolName` passes [`drift_tool_label`], so the
/// row carries no payload content. `toolName` and `field` are what make a row
/// diagnosable: the attributed hook is only the first one wired on the
/// matcher, not the tool that drifted. Silent on stderr: nothing failed for
/// the user, and a real drift fires on every matching call.
///
/// At most once per process: every dispatch path parses stdin once, and the
/// latch keeps a second caller from repeating the same rows.
fn log_schema_drift(
    drift: &[cadence_hooks_core::SchemaDrift],
    tool_name: Option<&str>,
    namespace: Option<&str>,
    hook: Option<&str>,
    session_id: Option<&str>,
) {
    static LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if drift.is_empty() || LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let tool = tool_name.map(drift_tool_label);
    for entry in drift {
        cadence_hooks_metrics::log_failopen_with(
            "schema_drift",
            namespace,
            hook,
            env!("CARGO_PKG_VERSION"),
            Some(&format!(
                "{}: value did not match its typed shape",
                entry.key
            )),
            session_id,
            &[("toolName", tool), ("field", Some(entry.field))],
        );
    }
}

/// Longest tool name [`drift_tool_label`] records as-is. Native names are
/// short PascalCase words (`Bash`, `ExitPlanMode`); 64 leaves room for growth.
const MAX_DRIFT_TOOL_NAME: usize = 64;

/// The `toolName` a `schema_drift` row records: the payload's tool name when
/// it is 1 to [`MAX_DRIFT_TOOL_NAME`] ASCII letters, digits or `_`, and
/// `"other"` for anything else. The name is payload-supplied, so this charset
/// check is what keeps the row free of arbitrary text. Pure.
fn drift_tool_label(name: &str) -> &str {
    let plain = !name.is_empty()
        && name.len() <= MAX_DRIFT_TOOL_NAME
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if plain { name } else { "other" }
}

/// Emit the loud fail-open row + stderr breadcrumb when this process's git
/// probes hit the internal deadline (cadence-hooks#271). Two tiers, sharper
/// one wins: a suppressed fail-closed block (`deadline_block_suppressed`)
/// means enforcement was actually bypassed; a plain `deadline` means git-backed
/// checks degraded to their ordinary fail-open arms.
///
/// **Both tiers require `!enforced`.** `enforced` is true when the guard's
/// final outcome was `Block` or `Ask` — the operation was stopped (exit 2) or
/// gated on the user (who then sees the prompt), so nothing silently proceeded.
/// A *silent* bypass — the only thing worth a loud row — happens exactly when
/// the tool runs anyway (Allow/Nudge). A fail-closed arm can set the sticky
/// `suppressed_block` flag on one segment's timed-out probe while a *later*,
/// purely-static check legitimately blocks the whole command (e.g.
/// `git push --force origin HEAD; git push --force origin main` — segment 1's
/// branch probe times out, segment 2 blocks with no spawn). Reporting
/// `deadline_block_suppressed` there is a false positive on the very signal
/// Phase 1.5 reads as "an ownership block was bypassed", so both tiers gate on
/// the final outcome, not just the sticky flag.
///
/// Both writes are fully fail-open and never perturb the verdict or exit code.
fn log_deadline_degradation(
    hook_name: &str,
    namespace: Option<&'static str>,
    enforced: bool,
    session_id: Option<&str>,
) {
    use cadence_hooks_core::deadline;
    let probe = deadline::hit_tool().unwrap_or("git");
    if deadline::suppressed_block() && !enforced {
        cadence_hooks_metrics::log_failopen(
            "deadline_block_suppressed",
            namespace,
            Some(hook_name),
            env!("CARGO_PKG_VERSION"),
            // A deadline is a timeout, not a failure carrying a message —
            // `reason` already says everything there is to say.
            None,
            session_id,
        );
        eprintln!(
            "cadence-hooks: {hook_name}: {probe} probe deadline exceeded; a fail-closed block was degraded to allow (see failopen.jsonl)"
        );
    } else if deadline::hit() && !enforced {
        cadence_hooks_metrics::log_failopen(
            "deadline",
            namespace,
            Some(hook_name),
            env!("CARGO_PKG_VERSION"),
            None,
            session_id,
        );
        eprintln!(
            "cadence-hooks: {hook_name}: {probe} probe deadline exceeded; {probe}-backed checks degraded to fail-open"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewake_output_puts_a_message_on_stderr_with_exit_two() {
        let (stderr, code) = rewake_output(&CheckResult::nudge("closed 1 straggler"));
        assert_eq!((stderr.as_deref(), code), (Some("closed 1 straggler\n"), 2));
        let (stderr, code) = rewake_output(&CheckResult::allow());
        assert_eq!((stderr, code), (None, 0));
        let (stderr, code) = rewake_output(&CheckResult::nudge(""));
        assert_eq!((stderr, code), (None, 0), "an empty message wakes nobody");
        let long = "x".repeat(cadence_hooks_core::display::HOOK_OUTPUT_BUDGET_UTF16 * 2);
        let (stderr, _) = rewake_output(&CheckResult::nudge(long));
        assert!(
            stderr.is_some_and(|s| cadence_hooks_core::display::utf16_len(&s)
                <= cadence_hooks_core::display::HOOK_OUTPUT_BUDGET_UTF16),
            "clamped to one hook's budget"
        );
    }

    #[test]
    fn drift_tool_label_keeps_plain_names_and_folds_the_rest() {
        for plain in ["Bash", "ExitPlanMode", "apply_patch", "A1"] {
            assert_eq!(drift_tool_label(plain), plain);
        }
        let long = "A".repeat(MAX_DRIFT_TOOL_NAME + 1);
        for odd in ["", "Bash; rm", "mcp__x-y", "Tool\n", "Bäsh", long.as_str()] {
            assert_eq!(drift_tool_label(odd), "other", "{odd:?}");
        }
    }

    #[test]
    fn panic_guards_nest_without_unguarding_the_outer_region() {
        let flag = || crate::PANIC_GUARDED.with(std::cell::Cell::get);
        assert!(!flag());
        {
            let _outer = PanicGuard::arm();
            {
                let _inner = PanicGuard::arm();
                assert!(flag());
            }
            assert!(
                flag(),
                "dropping the inner guard must leave the outer one armed"
            );
        }
        assert!(
            !flag(),
            "dropping the outer guard restores the unguarded state"
        );
    }

    // --- group output merge ---

    fn parse_stdout(out: &GroupOutput) -> serde_json::Value {
        serde_json::from_str(out.stdout.as_deref().expect("stdout envelope")).unwrap()
    }

    #[test]
    fn group_all_allow_is_silent_exit_zero() {
        let out = merge_group_output(
            HookEvent::PreToolUse,
            &[CheckResult::allow(), CheckResult::allow()],
            &[],
        );
        assert_eq!(out, GroupOutput::default());
    }

    #[test]
    fn group_block_wins_and_keeps_every_blocker_message() {
        let results = [
            CheckResult::nudge("a nudge"),
            CheckResult::block("first blocker"),
            CheckResult::block("second blocker"),
        ];
        let out = merge_group_output(HookEvent::PreToolUse, &results, &["degraded".into()]);
        assert_eq!(out.code, 2);
        assert!(
            out.stdout.is_none(),
            "exit 2 discards stdout, so write none"
        );
        let err = out.stderr.expect("blockers on stderr");
        assert!(err.contains("first blocker") && err.contains("second blocker"));
        let first = err.find("first blocker").unwrap();
        let nudge = err
            .find("a nudge")
            .expect("a nudge that fired rides stderr on a block");
        assert!(first < nudge, "blockers come first");
        assert!(err.contains("degraded"));
    }

    #[test]
    fn group_block_stderr_stays_within_one_hook_budget() {
        use cadence_hooks_core::display::HOOK_OUTPUT_BUDGET_UTF16;
        // A real block message: the verdict line first, then detail lines.
        let long = |tag: &str| {
            CheckResult::block(format!("{tag}: blocked\n{}", "detail line\n".repeat(700)))
        };
        let results = [long("alpha"), long("beta"), long("gamma")];
        let err = merge_group_output(HookEvent::PreToolUse, &results, &[])
            .stderr
            .unwrap();
        assert!(err.trim_end().encode_utf16().count() <= HOOK_OUTPUT_BUDGET_UTF16);
        for tag in ["alpha", "beta", "gamma"] {
            assert!(err.contains(tag), "every blocker keeps its head: {tag}");
        }
    }

    #[test]
    fn group_one_long_nudge_cannot_crowd_out_another() {
        use cadence_hooks_core::display::HOOK_OUTPUT_BUDGET_UTF16;
        let results = [
            CheckResult::nudge("x".repeat(HOOK_OUTPUT_BUDGET_UTF16)),
            CheckResult::nudge("the short one"),
        ];
        let v = parse_stdout(&merge_group_output(HookEvent::PreToolUse, &results, &[]));
        let ctx = v["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap();
        assert!(ctx.contains("the short one"));
    }

    #[test]
    fn group_ask_with_an_empty_reason_still_asks() {
        let v = parse_stdout(&merge_group_output(
            HookEvent::PreToolUse,
            &[CheckResult::ask("")],
            &[],
        ));
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "ask");
    }

    #[test]
    fn group_block_stderr_matches_a_standalone_block() {
        let block = CheckResult::block("only blocker");
        let alone = cadence_hooks_core::render_result(&block, HookEvent::PreToolUse).1;
        let out = merge_group_output(HookEvent::PreToolUse, &[block], &[]);
        // The group says the batch line once, after the members (#1792), so it
        // sits after the footer rather than before it; the rest matches.
        let note = cadence_hooks_core::BATCH_NOTE;
        let strip = |s: Option<&str>| {
            s.map(|s| {
                s.replace(note, "")
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            })
        };
        assert_eq!(strip(out.stderr.as_deref()), strip(alone.as_deref()));
        assert_eq!(out.stderr.unwrap().matches(note).count(), 1);
    }

    #[test]
    fn group_of_two_blocks_says_the_batch_line_once() {
        let results = [CheckResult::block("first"), CheckResult::block("second")];
        let out = merge_group_output(HookEvent::PreToolUse, &results, &[]);
        let stderr = out.stderr.expect("a block writes stderr");
        assert_eq!(
            stderr.matches(cadence_hooks_core::BATCH_NOTE).count(),
            1,
            "{stderr}"
        );
        assert!(
            stderr.contains("first") && stderr.contains("second"),
            "{stderr}"
        );
    }

    /// The batch line costs a lone block only its own length, not half the
    /// budget: 8,000 units of block text arrive whole.
    #[test]
    fn group_of_one_long_block_keeps_its_full_text() {
        use cadence_hooks_core::display::{HOOK_OUTPUT_BUDGET_UTF16, utf16_len};
        let long: String = (0..400).map(|n| format!("detail line {n:07}\n")).collect();
        assert_eq!(utf16_len(&long), 8_000);
        let out = merge_group_output(HookEvent::PreToolUse, &[CheckResult::block(&long)], &[]);
        let stderr = out.stderr.expect("a block writes stderr");
        assert!(stderr.contains(long.trim_end()), "{stderr}");
        assert_eq!(stderr.matches(cadence_hooks_core::BATCH_NOTE).count(), 1);
        assert!(utf16_len(stderr.trim_end()) <= HOOK_OUTPUT_BUDGET_UTF16);
    }

    /// Several blocks near the budget each get a small share of it; the batch
    /// line is added after the clamp, which cannot cut it from a block's tail.
    #[test]
    fn group_of_large_blocks_keeps_the_batch_line() {
        let big = "x ".repeat(5_000);
        let results: Vec<CheckResult> = (0..5).map(|_| CheckResult::block(big.clone())).collect();
        let out = merge_group_output(HookEvent::PreToolUse, &results, &[]);
        let stderr = out.stderr.expect("a block writes stderr");
        assert_eq!(stderr.matches(cadence_hooks_core::BATCH_NOTE).count(), 1);
    }

    #[test]
    fn group_nudges_join_into_one_additional_context() {
        let results = [CheckResult::nudge("one"), CheckResult::nudge("two")];
        let out = merge_group_output(HookEvent::PreToolUse, &results, &[]);
        assert_eq!(out.code, 0);
        let v = parse_stdout(&out);
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert_eq!(v["hookSpecificOutput"]["additionalContext"], "one\n\ntwo");
        assert!(v["hookSpecificOutput"].get("permissionDecision").is_none());
    }

    #[test]
    fn group_single_nudge_matches_a_standalone_nudge() {
        let nudge = CheckResult::nudge("just me");
        let alone = cadence_hooks_core::render_result(&nudge, HookEvent::PostToolUse).0;
        let out = merge_group_output(HookEvent::PostToolUse, &[nudge], &[]);
        assert_eq!(out.stdout, alone);
    }

    #[test]
    fn output_rewrite_rides_group_and_aggregate_and_matches_standalone() {
        let out = serde_json::json!({
            "stdout": "masked", "stderr": "", "interrupted": false, "isImage": false,
        });
        let rewrite = || CheckResult::rewrite_output(out.clone());
        // Standalone and a one-member group render the same envelope.
        let alone = cadence_hooks_core::render_result(&rewrite(), HookEvent::PostToolUse).0;
        let group = merge_group_output(HookEvent::PostToolUse, &[rewrite()], &[]);
        assert_eq!(group.code, 0);
        assert_eq!(group.stdout, alone);
        let v = parse_stdout(&group);
        assert_eq!(v["hookSpecificOutput"]["updatedToolOutput"], out);
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PostToolUse");
        // Alongside a nudge, both ride one envelope.
        let v = parse_stdout(&merge_group_output(
            HookEvent::PostToolUse,
            &[CheckResult::nudge("note"), rewrite()],
            &[],
        ));
        assert_eq!(v["hookSpecificOutput"]["updatedToolOutput"], out);
        assert_eq!(v["hookSpecificOutput"]["additionalContext"], "note");
        // A sibling Block on PostToolUse keeps the rewrite: exit 0, the block
        // reason in additionalContext, no `decision` (exit 2 would hand the
        // model the raw output).
        let blocked = merge_group_output(
            HookEvent::PostToolUse,
            &[CheckResult::block("no"), rewrite()],
            &[],
        );
        assert_eq!(blocked.code, 0);
        let v = parse_stdout(&blocked);
        assert!(
            v.get("decision").is_none(),
            "no undocumented decision beside a rewrite"
        );
        assert_eq!(v["hookSpecificOutput"]["additionalContext"], "no");
        assert_eq!(v["hookSpecificOutput"]["updatedToolOutput"], out);
        // PreToolUse has no output to rewrite: a block stays exit 2.
        let pre = merge_group_output(
            HookEvent::PreToolUse,
            &[CheckResult::block("no"), rewrite()],
            &[],
        );
        assert_eq!(pre.code, 2);
        // The per-target aggregate keeps the rewrite whichever outcome wins,
        // and the standalone renderer carries it beside a Block with exit 0.
        let kept = aggregate_results(vec![rewrite()]).expect("aggregate");
        assert_eq!(kept.result.updated_tool_output, Some(out.clone()));
        let beside_block =
            aggregate_results(vec![rewrite(), CheckResult::block("b")]).expect("aggregate");
        assert_eq!(beside_block.result.outcome, Outcome::Block);
        assert_eq!(beside_block.result.updated_tool_output, Some(out.clone()));
        let (stdout, stderr) =
            cadence_hooks_core::render_result(&beside_block.result, HookEvent::PostToolUse);
        let v: serde_json::Value = serde_json::from_str(&stdout.expect("stdout")).unwrap();
        assert!(v.get("decision").is_none());
        assert!(
            v["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .is_some_and(|c| c.starts_with('b'))
        );
        assert_eq!(v["hookSpecificOutput"]["updatedToolOutput"], out);
        assert_eq!(stderr, None);
        // A plain allow still renders nothing.
        let plain =
            cadence_hooks_core::render_result(&CheckResult::allow(), HookEvent::PostToolUse);
        assert_eq!(plain, (None, None));
    }

    #[test]
    fn group_ask_carries_nudges_alongside() {
        let results = [CheckResult::nudge("context"), CheckResult::ask("confirm?")];
        let v = parse_stdout(&merge_group_output(HookEvent::PreToolUse, &results, &[]));
        let spec = &v["hookSpecificOutput"];
        assert_eq!(spec["permissionDecision"], "ask");
        assert_eq!(spec["permissionDecisionReason"], "confirm?");
        assert_eq!(spec["additionalContext"], "context");
    }

    #[test]
    fn group_degraded_notice_rides_output_or_exits_one() {
        let notice = vec!["member panicked".to_string()];
        let with_nudge =
            merge_group_output(HookEvent::PreToolUse, &[CheckResult::nudge("n")], &notice);
        let v = parse_stdout(&with_nudge);
        assert_eq!(
            v["hookSpecificOutput"]["additionalContext"],
            "n\n\nmember panicked"
        );
        let alone = merge_group_output(HookEvent::PreToolUse, &[CheckResult::allow()], &notice);
        assert_eq!(
            alone.code, 1,
            "a lone degradation keeps the standalone panic exit"
        );
        assert_eq!(alone.stderr.as_deref(), Some("member panicked\n"));
    }

    #[test]
    fn group_context_is_clamped_to_one_hook_budget() {
        use cadence_hooks_core::display::HOOK_OUTPUT_BUDGET_UTF16;
        let big = "x".repeat(HOOK_OUTPUT_BUDGET_UTF16);
        let results = [CheckResult::nudge(big.clone()), CheckResult::nudge(big)];
        let v = parse_stdout(&merge_group_output(HookEvent::PreToolUse, &results, &[]));
        let ctx = v["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap();
        assert!(ctx.encode_utf16().count() <= HOOK_OUTPUT_BUDGET_UTF16);
    }
    use cadence_hooks_core::{BlockMetadata, BypassKind};

    #[test]
    fn aggregate_keeps_the_winning_blocks_message_and_metadata() {
        let result = aggregate_results(vec![
            CheckResult::nudge("advisory"),
            CheckResult::block_structured(
                "blocked",
                BlockMetadata {
                    rule_id: "test-rule".to_string(),
                    fix: "--safe".to_string(),
                    allowed_owners: Vec::new(),
                    severity: "error",
                },
            ),
        ])
        .expect("aggregate");

        assert_eq!(result.result.outcome, Outcome::Block);
        assert_eq!(result.result.message.as_deref(), Some("blocked"));
        assert_eq!(
            result
                .result
                .block_metadata
                .as_ref()
                .map(|metadata| metadata.fix.as_str()),
            Some("--safe")
        );
        // Every judged target's outcome survives, in judge order — the denial
        // ledger tallies from this, so a losing Nudge must still be here.
        assert_eq!(result.outcomes, vec![Outcome::Nudge, Outcome::Block]);
    }

    /// The denial row's `rule` belongs to its `decision`: a losing nudge's rule
    /// beside a `deny` would name the wrong one.
    #[test]
    fn aggregate_keeps_the_winning_outcomes_rule() {
        let rule = |results| aggregate_results(results).expect("aggregate").result.rule;
        let nudge = || CheckResult::nudge("n").with_rule("soft");
        let block = |name| CheckResult::block("b").with_rule(name);
        assert_eq!(
            rule(vec![nudge(), block("first"), block("second")]),
            Some("first")
        );
        assert_eq!(rule(vec![nudge(), CheckResult::block("b")]), None);
        assert_eq!(rule(vec![CheckResult::allow(), nudge()]), Some("soft"));
    }

    #[test]
    fn aggregate_returns_none_when_every_target_is_effort_skipped() {
        assert!(aggregate_results(Vec::new()).is_none());
    }

    /// A bypass ridden by a target whose Allow LOST to a sibling Block must
    /// still reach the ledger. Harvesting only from winners dropped it: the
    /// aggregate is Block, the Allow is skipped, and the only record that a
    /// guardrail was stepped outside of is gone.
    #[test]
    fn aggregate_harvests_a_bypass_from_a_losing_target() {
        let mut allowed = CheckResult::allow();
        allowed.bypass = Some(BypassProvenance {
            kind: BypassKind::Dismissal,
            mechanism: "dismiss-prevent-secret-writes".to_string(),
            reason: Some("rotating the fixture".to_string()),
            expires_at: None,
            armed_by_session: None,
        });

        let aggregated =
            aggregate_results(vec![allowed, CheckResult::block("blocked")]).expect("aggregate");

        assert_eq!(aggregated.result.outcome, Outcome::Block);
        assert_eq!(
            aggregated
                .bypasses
                .iter()
                .map(|provenance| provenance.mechanism.as_str())
                .collect::<Vec<_>>(),
            ["dismiss-prevent-secret-writes"],
            "a losing target's bypass must survive aggregation"
        );
    }

    /// Deduped, not accumulated: N targets riding ONE dismissal are one event,
    /// so the write keeps the volume cap that moved it out of the per-target
    /// loop. Two distinct mechanisms are two events and both survive.
    #[test]
    fn aggregate_dedupes_identical_bypasses_but_keeps_distinct_ones() {
        let provenance = |mechanism: &str| BypassProvenance {
            kind: BypassKind::Dismissal,
            mechanism: mechanism.to_string(),
            reason: None,
            expires_at: None,
            armed_by_session: None,
        };
        let carrying = |mechanism: &str| {
            let mut result = CheckResult::allow();
            result.bypass = Some(provenance(mechanism));
            result
        };

        let aggregated = aggregate_results(vec![
            carrying("dismiss-main-branch"),
            carrying("dismiss-main-branch"),
            carrying("dismiss-main-branch"),
            carrying("CADENCE_ALLOW_MAIN"),
        ])
        .expect("aggregate");

        assert_eq!(
            aggregated
                .bypasses
                .iter()
                .map(|provenance| provenance.mechanism.as_str())
                .collect::<Vec<_>>(),
            ["dismiss-main-branch", "CADENCE_ALLOW_MAIN"],
            "three rides of one dismissal are one event; a second mechanism is another"
        );
    }

    // --- claim_emission (the per-tool-event advisory dedupe gate, #472) ---

    /// The payload every process of one fan-out sees: same session, same
    /// command, same everything.
    fn fanout_input(command: &str) -> HookInput {
        HookInput {
            session_id: Some("sid-472".into()),
            ..cadence_hooks_core::test_builders::make_bash(command)
        }
    }

    #[test]
    fn dedupe_suppresses_a_repeat_nudge() {
        let tmp = tempfile::tempdir().unwrap();
        cadence_hooks_core::test_builders::with_marker_dir(tmp.path(), || {
            cadence_hooks_core::markers::with_test_dedupe_hook("warn-overshare", || {
                let input = fanout_input("git push");
                let nudge = CheckResult::nudge("mind the overshare");

                assert!(
                    claim_emission(&nudge, &input, HookEvent::PreToolUse, "warn-overshare"),
                    "the first process of the fan-out must emit"
                );
                assert!(
                    !claim_emission(&nudge, &input, HookEvent::PreToolUse, "warn-overshare"),
                    "a second identical registration must stay silent"
                );
                assert!(
                    claim_emission(
                        &CheckResult::nudge("a different advisory"),
                        &input,
                        HookEvent::PreToolUse,
                        "warn-overshare"
                    ),
                    "a genuinely different message is different information and must reach the operator"
                );
            });
        });
    }

    #[test]
    fn dedupe_never_suppresses_a_block() {
        let tmp = tempfile::tempdir().unwrap();
        cadence_hooks_core::test_builders::with_marker_dir(tmp.path(), || {
            cadence_hooks_core::markers::with_test_dedupe_hook("git-safety", || {
                let input = fanout_input("git push --force origin main");
                let block = CheckResult::block("blocked");
                let ask = CheckResult {
                    outcome: Outcome::Ask,
                    message: Some("confirm?".to_string()),
                    block_metadata: None,
                    bypass: None,
                    updated_tool_output: None,
                    system_message: None,
                    rule: None,
                };

                for _ in 0..3 {
                    assert!(
                        claim_emission(&block, &input, HookEvent::PreToolUse, "git-safety"),
                        "an enforcement message must never be deduped away"
                    );
                    assert!(
                        claim_emission(&ask, &input, HookEvent::PreToolUse, "git-safety"),
                        "an Ask gates the operator and must always carry its reason"
                    );
                }
            });
        });
    }

    /// The #472 regression fixture: one multi-command Bash call, registered
    /// under overlapping `if:` globs that each match a different segment
    /// (`git commit`, `git push`, `gh pr create`), spawns three processes with
    /// identical payloads — and must produce exactly ONE emission. The fixture
    /// hook is `warn-overshare` — a hook still on `DEDUPE_ELIGIBLE_HOOKS` with
    /// genuinely overlapping registrations (`nudge-polish-before-pr` left the
    /// list when cadence#912 consolidated its wiring).
    #[test]
    fn dedupe_collapses_a_multi_command_fan_out_to_one_emission() {
        let tmp = tempfile::tempdir().unwrap();
        cadence_hooks_core::test_builders::with_marker_dir(tmp.path(), || {
            cadence_hooks_core::markers::with_test_dedupe_hook("warn-overshare", || {
                let input =
                    fanout_input("git commit -m 'ship it' && git push && gh pr create --fill");
                let nudge = CheckResult::nudge("possible overshare in the outgoing content");

                let emissions = (0..3)
                    .filter(|_| {
                        claim_emission(&nudge, &input, HookEvent::PreToolUse, "warn-overshare")
                    })
                    .count();

                assert_eq!(
                    emissions, 1,
                    "three overlapping registrations of one tool event must nudge once"
                );
            });
        });
    }

    /// The narrowing that makes the gate safe: a hook that is NOT a known
    /// fan-out offender is never gated, so two same-event nudges from it both
    /// reach the operator even when their payload fingerprints identically.
    ///
    /// Shaped after `warn-empty-answers` / `warn-recommended-option`, which fire
    /// per *question* within one `AskUserQuestion` call — same session, same
    /// tool payload, genuinely different things to say.
    #[test]
    fn non_allowlisted_hook_is_never_gated() {
        let tmp = tempfile::tempdir().unwrap();
        cadence_hooks_core::test_builders::with_marker_dir(tmp.path(), || {
            cadence_hooks_core::markers::with_test_dedupe_hook("warn-overshare", || {
                let input = fanout_input("irrelevant — the payload is identical either way");
                let nudge = CheckResult::nudge("that answer set looks empty");

                for _ in 0..5 {
                    assert!(
                        claim_emission(&nudge, &input, HookEvent::PreToolUse, "warn-empty-answers"),
                        "a hook outside DEDUPE_ELIGIBLE_HOOKS must never be suppressed, \
                         however identical the event looks"
                    );
                }

                // Positive control: the same identical repeat IS collapsed for an
                // allowlisted hook, so the assertion above proves the allowlist and
                // not a dead gate.
                assert!(claim_emission(
                    &nudge,
                    &input,
                    HookEvent::PreToolUse,
                    "warn-overshare"
                ));
                assert!(
                    !claim_emission(&nudge, &input, HookEvent::PreToolUse, "warn-overshare"),
                    "the gate must still collapse a real fan-out"
                );
            });
        });
    }

    // --- apply_nudge_config (#216) ---

    fn nudges(json: &str) -> cadence_hooks_core::nudges::NudgesConfig {
        serde_json::from_str(json).unwrap()
    }

    /// A payload writing `rel` inside a fresh repo whose root is `root`.
    fn write_in(root: &std::path::Path, rel: &str) -> HookInput {
        let mut input = cadence_hooks_core::test_builders::make_bash("true");
        input.cwd = Some(root.to_string_lossy().into_owned());
        input.tool_input = Some(cadence_hooks_core::ToolInput {
            file_path: Some(format!("{}/{rel}", root.display())),
            ..Default::default()
        });
        input
    }

    fn repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        dir
    }

    /// Suppression never touches a Block or Ask, for a suppressible hook, a
    /// protected one, and one with a matching config entry alike; and it never
    /// touches a hook the registry does not mark suppressible, Nudge included.
    #[test]
    fn config_suppresses_only_a_nudge_of_a_suppressible_hook() {
        let dir = repo();
        let input = write_in(dir.path(), "docs/a.md");
        let config = nudges(
            r#"{"warn-overshare":{"suppress":true},"git-safety":{"suppress":true},
                "enforce-worktree":{"suppress":true},"terminology":{"suppress":true}}"#,
        );
        let mk = |outcome: Outcome| match outcome {
            Outcome::Allow => CheckResult::allow(),
            Outcome::Nudge => CheckResult::nudge("n"),
            Outcome::Block => CheckResult::block("b"),
            Outcome::Ask => CheckResult::ask("a"),
        };
        let rows: &[(&str, Outcome, Outcome)] = &[
            ("warn-overshare", Outcome::Nudge, Outcome::Allow),
            ("warn-overshare", Outcome::Block, Outcome::Block),
            ("warn-overshare", Outcome::Ask, Outcome::Ask),
            ("warn-overshare", Outcome::Allow, Outcome::Allow),
            ("git-safety", Outcome::Nudge, Outcome::Nudge),
            ("git-safety", Outcome::Block, Outcome::Block),
            ("enforce-worktree", Outcome::Nudge, Outcome::Nudge),
            ("terminology", Outcome::Nudge, Outcome::Nudge),
            ("terminology", Outcome::Block, Outcome::Block),
            ("no-such-hook", Outcome::Nudge, Outcome::Nudge),
        ];
        for (hook, before, after) in rows {
            let got = apply_nudge_config(mk(*before), hook, &config, &input);
            assert_eq!(got.outcome, *after, "{hook} {before:?}");
            if *after == Outcome::Allow && *before == Outcome::Nudge {
                assert!(
                    got.message.is_none(),
                    "{hook}: a silenced nudge keeps no text"
                );
            }
        }
    }

    #[test]
    fn config_path_globs_scope_the_suppression() {
        let dir = repo();
        let config = nudges(r#"{"warn-overshare":{"suppress":["docs/**","*.md"]}}"#);
        for (rel, want) in [
            ("docs/a/b.txt", Outcome::Allow),
            ("README.md", Outcome::Allow),
            ("src/a.rs", Outcome::Nudge),
            ("mydocs/a.txt", Outcome::Nudge),
        ] {
            let input = write_in(dir.path(), rel);
            let got =
                apply_nudge_config(CheckResult::nudge("n"), "warn-overshare", &config, &input);
            assert_eq!(got.outcome, want, "{rel}");
        }
        // No file path (a Bash-shaped call): a glob list cannot match.
        let mut bash = cadence_hooks_core::test_builders::make_bash("git push");
        bash.cwd = Some(dir.path().to_string_lossy().into_owned());
        let got = apply_nudge_config(CheckResult::nudge("n"), "warn-overshare", &config, &bash);
        assert_eq!(got.outcome, Outcome::Nudge);
        // A path outside the repo root never matches a glob.
        let mut outside = write_in(dir.path(), "docs/a.md");
        outside.tool_input.as_mut().unwrap().file_path = Some("/elsewhere/docs/a.md".into());
        let got = apply_nudge_config(CheckResult::nudge("n"), "warn-overshare", &config, &outside);
        assert_eq!(got.outcome, Outcome::Nudge);
    }

    /// The guard's own bypass provenance survives a config rewrite.
    #[test]
    fn config_suppression_keeps_the_guards_own_provenance() {
        let dir = repo();
        let input = write_in(dir.path(), "a.md");
        let mut nudge = CheckResult::nudge("n");
        nudge.bypass = Some(BypassProvenance::env_switch("CADENCE_SKIP_OVERSHARE_AUDIT"));
        let config = nudges(r#"{"warn-overshare":{"suppress":true}}"#);
        let got = apply_nudge_config(nudge, "warn-overshare", &config, &input);
        assert_eq!(got.outcome, Outcome::Allow);
        assert_eq!(
            got.bypass.map(|b| b.mechanism).as_deref(),
            Some("CADENCE_SKIP_OVERSHARE_AUDIT")
        );
    }

    #[test]
    fn load_nudges_for_reads_the_repo_config_and_fails_open() {
        let dir = repo();
        let input = write_in(dir.path(), "a.md");
        assert!(!load_nudges_for(&input).suppresses("warn-overshare", None));
        std::fs::create_dir_all(dir.path().join(".claude")).unwrap();
        let cfg = dir.path().join(".claude/cadence.json");
        std::fs::write(&cfg, r#"{"nudges":{"warn-overshare":{"suppress":true}}}"#).unwrap();
        assert!(load_nudges_for(&input).suppresses("warn-overshare", None));
        std::fs::write(&cfg, "{broken").unwrap();
        assert!(!load_nudges_for(&input).suppresses("warn-overshare", None));
    }
}
