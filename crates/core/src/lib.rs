//! Core protocol for Claude Code hooks.
//!
//! All hooks receive JSON on stdin describing the tool invocation
//! and exit with a status code:
//! - 0: allow / nudge (operation proceeds, stdout included in transcript)
//! - 2: block (operation prevented, stderr fed back to Claude)
//!
//! Run from an interactive terminal (stdin is a TTY) instead of a pipe, hook
//! entry points print usage guidance and exit 1 rather than blocking on a
//! read that would never see EOF.

pub mod acknowledged_switches;
pub mod branch_diff;
pub mod bypass;
pub mod capability;
pub mod config;
pub mod confirm;
pub mod deadline;
pub mod dir_variables;
pub mod display;
pub mod gh_bodies;
pub mod gitstate;
pub mod markers;
pub mod nesting;
pub mod nudges;
pub mod patch;
pub mod pathclass;
pub mod paths;
pub mod plans_dir;
/// Salted machine digest (cadence#248): committed provenance and ledger `machineId`.
pub mod provenance;
pub mod push;
pub mod remote;
pub mod repo_cache;
pub mod shell;
pub mod stdout;
pub mod target_repo;
pub mod time;
pub mod transcript;
pub mod worktree;

// Also compiled for this crate's own `#[cfg(test)]` modules, which share the
// marker-dir env helper it carries — one global, one lock, one helper (#446).
#[cfg(any(test, feature = "test-builders"))]
pub mod test_builders;

// Git-fixture builders (a `target/`-rooted `Scratch` plus `git_in`/`init_repo`)
// live separately from `test_builders`'s `HookInput` builders — the two have
// nothing in common beyond both being test-only, and folding fixtures that
// spawn `git` subprocesses into the `HookInput`-builder module would make
// every consumer of `make_bash`/`make_edit` compile that code too.
#[cfg(any(test, feature = "test-builders"))]
pub mod git_fixtures;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{IsTerminal, Read};
use std::process;

// Every panic guard in the workspace — the binary's `src/dispatch.rs` seam,
// the logger wrapper below, and the per-check ones (`persist-plan-approval`,
// `lint-plan-shape`, the guardrails wrapper) — relies on panics unwinding. Under
// `panic = "abort"` (a common binary-size setting) each `catch_unwind` stops
// catching and a guard's own bug kills the hook instead of failing open
// (ADR-0001), with no test going red: cargo builds tests with unwind
// regardless of the profile. Refuse to compile that configuration instead
// (cameronsjo/cadence-hooks#762).
#[cfg(panic = "abort")]
compile_error!(
    "cadence-hooks requires panic = \"unwind\": its fail-open panic guards use catch_unwind, which abort disables"
);

/// The hook event type determines output format for nudges.
///
/// PreToolUse and PostToolUse use different JSON structures in the
/// Claude Code hook protocol. The event type must be passed to
/// [`run_check`] so nudge messages are formatted correctly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookEvent {
    /// PreToolUse — fires before a tool executes.
    PreToolUse,
    /// PostToolUse — fires after a tool executes.
    PostToolUse,
    /// SessionStart — fires when a session begins (startup/resume/clear/compact).
    /// Nudges inject context via `hookSpecificOutput.additionalContext`.
    SessionStart,
    /// UserPromptSubmit — fires when the user (or the harness, on an
    /// approve-and-clear plan re-injection) submits a prompt. Nudges inject
    /// context via `hookSpecificOutput.additionalContext`, same as SessionStart.
    UserPromptSubmit,
    /// PostModelSwitch — fires after the session's model changes (a requested
    /// switch, an automatic fallback, `opusplan` entering or leaving plan mode,
    /// or the model Claude Code restores when a session resumes). Requires
    /// Claude Code 2.1.251 or later. It cannot block — the model has already
    /// changed — so the only output it accepts is
    /// `hookSpecificOutput.additionalContext`, delivered with the next request.
    PostModelSwitch,
    /// PreModelSwitch — fires before Claude Code applies a switch the operator
    /// requested (`/model <id>`, the `/model` picker, or an SDK `set_model`).
    /// Requires Claude Code 2.1.251 or later. It can block the switch, and
    /// `Outcome::Ask` renders as `permissionDecision: "ask"`, which the TUI
    /// shows as a "Switch model?" confirm. **Measured on 2.1.285
    /// (cameronsjo/cadence-hooks#989): with no human attached (`source: "sdk"`)
    /// an `ask` is refused exactly like a `deny`** — so a check that means to
    /// confirm, never block, must ask only on an interactive `source`.
    PreModelSwitch,
    /// Stop — fires when the main agent is about to finish its turn. A
    /// `Block` (exit 2) sends it back with stderr as the reason; a hook that
    /// hits its external timeout lets the stop through with no message. A
    /// message that must not send it back is
    /// [`CheckResult::system_message`], never a nudge.
    Stop,
}

impl HookEvent {
    /// The event name as it appears in the Claude Code hook protocol
    /// (`hookEventName`, hooks.json matchers).
    pub fn name(&self) -> &'static str {
        match self {
            HookEvent::PreToolUse => "PreToolUse",
            HookEvent::PostToolUse => "PostToolUse",
            HookEvent::SessionStart => "SessionStart",
            HookEvent::UserPromptSubmit => "UserPromptSubmit",
            HookEvent::PostModelSwitch => "PostModelSwitch",
            HookEvent::PreModelSwitch => "PreModelSwitch",
            HookEvent::Stop => "Stop",
        }
    }

    /// The inverse of [`Self::name`]: resolve a payload's `hook_event_name`
    /// into a modeled event. `None` for an event this binary does not model —
    /// callers treat that as "do nothing", never as a default event.
    pub fn from_name(name: &str) -> Option<HookEvent> {
        match name {
            "PreToolUse" => Some(HookEvent::PreToolUse),
            "PostToolUse" => Some(HookEvent::PostToolUse),
            "SessionStart" => Some(HookEvent::SessionStart),
            "UserPromptSubmit" => Some(HookEvent::UserPromptSubmit),
            "PostModelSwitch" => Some(HookEvent::PostModelSwitch),
            "PreModelSwitch" => Some(HookEvent::PreModelSwitch),
            "Stop" => Some(HookEvent::Stop),
            _ => None,
        }
    }

    /// A minimal valid payload for this event, used by the interactive-terminal
    /// guidance and the `try` subcommand. Each sample must deserialize as
    /// [`HookInput`] — enforced by unit test.
    pub fn sample_payload(&self) -> &'static str {
        match self {
            HookEvent::PreToolUse => {
                r#"{"tool_name":"Bash","tool_input":{"command":"git status"}}"#
            }
            HookEvent::PostToolUse => {
                r#"{"tool_name":"Edit","tool_input":{"file_path":"src/main.rs"},"tool_response":{"stdout":"ok"}}"#
            }
            HookEvent::SessionStart => r#"{"session_id":"test","source":"startup"}"#,
            HookEvent::UserPromptSubmit => r#"{"prompt":"test prompt"}"#,
            HookEvent::PostModelSwitch => {
                r#"{"session_id":"test","hook_event_name":"PostModelSwitch","from_model":"claude-opus-5","to_model":"claude-sonnet-5","source":"command"}"#
            }
            HookEvent::PreModelSwitch => {
                r#"{"session_id":"test","hook_event_name":"PreModelSwitch","from_model":"claude-opus-5-5","to_model":"claude-sonnet-5-5","requested_model":"claude-sonnet-5-5","source":"command"}"#
            }
            HookEvent::Stop => {
                r#"{"session_id":"test","hook_event_name":"Stop","stop_hook_active":false}"#
            }
        }
    }
}

/// Exit codes matching Claude Code's hook contract.
///
/// Claude Code recognises two exit codes:
///   0 — success (stdout included in transcript)
///   2 — block  (stderr fed back to Claude, tool call prevented)
/// Any other code is a non-blocking error (stderr shown only in verbose mode).
///
/// `Nudge` exits 0 so its message lands in the transcript as context
/// without interrupting the operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Operation allowed, no message.
    Allow,
    /// Operation allowed, contextual message shown in transcript (exit 0, stdout).
    Nudge,
    /// Operation blocked, error message shown (exit 2, stderr).
    Block,
    /// Surface the interactive permission prompt (exit 0). Emits a PreToolUse
    /// `permissionDecision: "ask"` envelope on stdout. Per Claude Code's
    /// precedence (`deny` > `defer` > `ask` > `allow`, most-restrictive-wins),
    /// an `ask` decision prompts the user *even when a settings `allow` rule
    /// would otherwise auto-approve* — so a guard can force a confirmation on an
    /// operation it can neither prove safe (Allow) nor prove dangerous (Block).
    /// PreToolUse and PreModelSwitch only (the latter renders the TUI's
    /// "Switch model?" confirm); never emitted by a PostToolUse hook.
    Ask,
}

impl Outcome {
    pub fn code(self) -> i32 {
        match self {
            Outcome::Allow => 0,
            Outcome::Nudge => 0,
            Outcome::Ask => 0,
            Outcome::Block => 2,
        }
    }

    /// Merge two outcomes, keeping the more severe one.
    ///
    /// Severity, most-to-least: `Block` > `Ask` > `Nudge` > `Allow`. `Ask`
    /// outranks `Nudge` (a prompt is a stronger intervention than a silent
    /// context line) but yields to `Block`.
    pub fn merge(self, other: Outcome) -> Outcome {
        match (self, other) {
            (Outcome::Block, _) | (_, Outcome::Block) => Outcome::Block,
            (Outcome::Ask, _) | (_, Outcome::Ask) => Outcome::Ask,
            (Outcome::Nudge, _) | (_, Outcome::Nudge) => Outcome::Nudge,
            _ => Outcome::Allow,
        }
    }
}

/// Normalize a file path for consistent matching:
/// - Replace backslashes with forward slashes (Windows compatibility)
/// - Strip null bytes (C string truncation attack prevention)
/// - Trim trailing slashes and whitespace
///
/// Exposed so guards that compare an env-sourced path (e.g. an Obsidian vault
/// root) against hook-supplied paths can normalize **both sides** before a
/// string prefix test — otherwise a `C:\vault` env value never matches a
/// `C:/vault` hook path on Windows.
pub fn normalize_path(path: &str) -> String {
    let cleaned: String = path
        .replace('\\', "/")
        .replace('\0', "")
        .trim()
        .trim_end_matches('/')
        .to_string();
    cleaned
}

/// True when any token is a case-insensitive substring of the model id.
///
/// The one matching rule shared by every model-aware check: `opus` matches
/// `claude-opus-4-8`, the full id `claude-opus-4-8` matches only itself, and a
/// `[1m]` context-window suffix on the resolved id is tolerated because a
/// substring test never reaches it. Lifted out of `guard-read-model`.
///
/// **An empty token matches every model**, since every string contains `""`.
/// The one caller cannot supply one: `config::env_list` drops empty entries,
/// so this is left as the
/// substring rule's plain consequence rather than a special case. A future
/// caller building tokens from another source owes that filter.
pub fn model_matches<S: AsRef<str>>(resolved: &str, models: &[S]) -> bool {
    let lowered = resolved.to_lowercase();
    models
        .iter()
        .any(|token| lowered.contains(&token.as_ref().to_lowercase()))
}

/// The JSON structure Claude Code sends to PreToolUse/PostToolUse hooks on stdin.
///
/// `session_id`, `source`, and `model` are top-level fields the `SessionStart`
/// payload carries (and which tool events can include too). They
/// deserialize to `None` when absent, so existing Pre/Post hooks are unaffected.
/// `Default` is derived so call sites can construct partial inputs via
/// `..Default::default()`.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct HookInput {
    pub tool_name: Option<String>,
    /// The harness-neutral view of [`Self::tool_name`], derived at parse time by
    /// [`Self::from_json`] — never deserialized from the payload.
    ///
    /// A Codex `exec_command` and a Claude `Bash` are the same operation as far
    /// as a guard is concerned, and so are `mcp__filesystem__write_file` and
    /// `Write`. Guards that gate on *what the operation does* read this via
    /// [`Self::normalized_tool_name`]; guards that gate on *which tool the
    /// harness actually named* keep reading [`Self::tool_name`].
    ///
    /// Kept as a SEPARATE field rather than overwriting `tool_name`, because
    /// overwriting silently unhooked `guard-browser-device`: it matches
    /// `mcp__claude-in-chrome__*`, and four of those names (`read_page`,
    /// `read_console_messages`, `read_network_requests`, `tabs_create_mcp`)
    /// classify as `Read`/`Write`, so the rewritten name no longer matched the
    /// prefix and the first browser action of a session ran against an
    /// unconfirmed device. Preserving the literal name is the durable shape:
    /// it holds even if Codex later grows a Claude-in-Chrome route, which a
    /// harness gate on the rewrite would not.
    ///
    /// `#[serde(skip)]` is load-bearing. This field steers enforcement, so a
    /// payload must not be able to supply it — a hand-set `"normalized_tool":
    /// "Read"` on a write payload would talk every content guard out of
    /// scanning. It is derived, or it is `None`.
    #[serde(skip)]
    pub normalized_tool: Option<String>,
    #[serde(default, deserialize_with = "lenient_option")]
    pub tool_input: Option<ToolInput>,
    /// The tool response (stdout, stderr) from the tool execution.
    /// Available in PostToolUse hooks — absent in PreToolUse and SessionStart.
    /// Shape varies by tool; a mismatch degrades to `None` (see `lenient_option`).
    #[serde(default, deserialize_with = "lenient_option")]
    pub tool_response: Option<ToolResponse>,
    pub cwd: Option<String>,
    /// Absolute path to the session transcript (`.jsonl`). A documented common
    /// field present on every hook event — PreToolUse included — so a guard can
    /// scan what already happened this session (e.g. did `/polish` run before
    /// this `gh pr create`?). Deserializes to `None` when absent, so existing
    /// hooks are unaffected.
    pub transcript_path: Option<String>,
    /// Claude Code session id — present on `SessionStart`.
    pub session_id: Option<String>,
    /// Name of the event that fired (`SessionStart`, `PostModelSwitch`, …) — a
    /// documented common input field on every hook event. Carried so a hook
    /// wired on more than one event can tell which half it is running as; it
    /// never gates an enforcement decision. Mirrors [`MetricsInput::hook_event_name`].
    #[serde(default, deserialize_with = "lenient_option")]
    pub hook_event_name: Option<String>,
    /// The trigger that fired this event. **The value set is event-specific**:
    /// on `SessionStart` it is `startup` | `resume` | `clear` | `compact` |
    /// `fork` (the last since Claude Code 2.1.214, which reported `resume`
    /// before that); on `PreModelSwitch` it is `command` | `picker` | `sdk`,
    /// and `PostModelSwitch` adds `auto` (a change Claude Code made on its own)
    /// and `resume` (the model restored when a session resumes). Read it only
    /// alongside the event that produced it — and note the two events give
    /// `resume` different meanings.
    pub source: Option<String>,
    /// Model id (e.g. `claude-opus-4-8`), when supplied. On `SessionStart` it is
    /// the session's, and not always sent. Tool events carry it since Claude Code
    /// 2.1.345, and there it is the caller's own: a subagent's call names the
    /// subagent's model. The model-switch events carry [`Self::from_model`] / [`Self::to_model`] instead.
    pub model: Option<String>,
    /// Model id the session switched **from** — `PreModelSwitch` /
    /// `PostModelSwitch` only. Lenient: an absent or wrong-typed value
    /// degrades to `None` rather than failing the whole parse, so a payload
    /// shape change can never turn this field into a hard error.
    #[serde(default, deserialize_with = "lenient_option")]
    pub from_model: Option<String>,
    /// Model id the session switched **to** — `PreModelSwitch` /
    /// `PostModelSwitch` only. The event's hooks.json matcher is evaluated
    /// against this model's canonical name (with a `[1m]` context suffix
    /// stripped), so the raw value here can still carry the suffix. Lenient,
    /// like [`Self::from_model`].
    #[serde(default, deserialize_with = "lenient_option")]
    pub to_model: Option<String>,
    /// Subagent id for a dispatched agent, when the payload carries it. Mirrors
    /// [`MetricsInput::agent_id`]; deserializes to `None` on the main thread and
    /// on payloads that omit it. Carried so the denial audit log can attribute a
    /// guard fire to the subagent that triggered it.
    pub agent_id: Option<String>,
    /// The id of the tool call this event belongs to (`toolu_…`), sent on
    /// `PreToolUse` and `PostToolUse`. Every hook process one tool call spawns
    /// sees the same value, and a retry of the call gets a new one, which is
    /// what lets the confirm tier ([`confirm`]) tell a sibling process of the
    /// blocked call from a deliberate second attempt. Lenient: an absent or
    /// wrong-typed value degrades to `None`, and the confirm tier then blocks
    /// as a plain guard does.
    #[serde(default, deserialize_with = "lenient_option")]
    pub tool_use_id: Option<String>,
    /// The submitted prompt text — present on `UserPromptSubmit`, absent on
    /// every other event. Deserializes to `None` when absent, so existing
    /// PreToolUse/PostToolUse/SessionStart hooks are unaffected.
    pub prompt: Option<String>,
    /// Present on `Stop`: true when the agent is already continuing because a
    /// Stop hook sent it back. An unreadable value reads as `true`
    /// ([`lenient_bool`]), so a retry count carries on instead of restarting.
    #[serde(default, deserialize_with = "lenient_bool")]
    pub stop_hook_active: Option<bool>,
    /// Present on `Stop` and `SubagentStop`: the session's in-flight background
    /// tasks, empty when there are none. Untyped, because a hook only needs to
    /// know whether there is one ([`Self::has_background_task`]).
    pub background_tasks: Option<serde_json::Value>,
    /// SessionEnd exit reason (`clear`, `prompt_input_exit`, `other`, ...),
    /// absent on every other event. Mirrors [`MetricsInput::reason`], so a
    /// logger run as a `group` member sees it too (#1928).
    pub reason: Option<String>,
    /// Payload keys whose value was a JSON *object* that still failed its typed
    /// shape, and so degraded to `None` through `lenient_option`, each with the
    /// first field to blame ([`SchemaDrift`]). Derived by
    /// [`schema_drift`], never deserialized — see that function for why this is
    /// the drift-shaped half of the degradation (cadence-hooks#364).
    #[serde(skip)]
    pub schema_drift: Vec<SchemaDrift>,
    /// `tool_input` keys that were present but failed their typed shape, and
    /// so were dropped while the rest of `tool_input` was kept (see
    /// [`salvage_tool_input`], cadence-hooks#1087). `"tool_input"` means the
    /// object could not be salvaged at all. Derived, never deserialized.
    #[serde(skip)]
    pub mistyped_tool_input: Vec<&'static str>,
    /// `tool_response` keys that were present but failed their typed shape,
    /// and so were dropped while the rest of `tool_response` was kept (see
    /// [`salvage_tool_response`], Linear CAM-2687). Before this salvage one
    /// mistyped field turned the whole response into `None`, which hid an
    /// `ExitPlanMode` approval's `isAgent` and plan. Derived, never
    /// deserialized.
    #[serde(skip)]
    pub mistyped_tool_response: Vec<&'static str>,
    /// True when `tool_input` was present and non-null but not a JSON object
    /// (a string, array, number, or bool). Derived, never deserialized.
    #[serde(skip)]
    pub tool_input_non_object: bool,
    /// Top-level payload keys that were present but failed their typed shape,
    /// and so were dropped while the rest of the payload parsed (see
    /// [`salvage_top_level`]). Derived, never deserialized.
    #[serde(skip)]
    pub mistyped_top_level: Vec<&'static str>,
    /// An MCP call's `tool_input` exactly as the payload sent it, captured by
    /// [`Self::from_json`] before the per-field salvage drops anything that
    /// fails [`ToolInput`]'s typed shape (Linear CAM-714, cameronsjo/cadence-hooks#1623)
    /// and before [`drop_foreign_args`] removes a non-string `args`. A
    /// third-party server's `content` can be an array of blocks or its
    /// `description` an object, and the salvage would remove either from the
    /// typed view; a guard that must read every string the call publishes
    /// reads this instead. `None` for non-MCP tools. Derived, never
    /// deserialized, so a payload cannot supply a sanitized copy of itself.
    #[serde(skip)]
    pub mcp_tool_input: Option<serde_json::Value>,
    /// True once [`with_resolved_dir_variables`] / [`Self::resolve_dir_variables_in_place`]
    /// has already run on this input, so `group` members don't re-run it per check.
    #[serde(skip)]
    #[doc(hidden)]
    pub dir_vars_resolved: bool,
    /// Lazily cached [`shell::command_segments`] for `self.command()`, shared
    /// across checks in a `group` run.
    #[serde(skip)]
    #[doc(hidden)]
    pub cached_command_segments: std::sync::OnceLock<Vec<String>>,
}

/// Strict-typed mirror of [`HookInput`] used for the fast-path single-pass
/// `serde_json::from_str` parse in [`HookInput::from_json_detailed`].
///
/// Unlike [`HookInput`], `tool_input`, `tool_response`, and the string fields
/// do **not** use `lenient_option`: any non-object `tool_input`/`tool_response`
/// or mistyped field fails deserialization immediately and falls back to the
/// `serde_json::Value` + [`schema_drift`] + salvage path.
#[derive(Deserialize)]
struct StrictHookInput {
    tool_name: Option<String>,
    tool_input: Option<ToolInput>,
    tool_response: Option<ToolResponse>,
    cwd: Option<String>,
    transcript_path: Option<String>,
    session_id: Option<String>,
    hook_event_name: Option<String>,
    source: Option<String>,
    model: Option<String>,
    from_model: Option<String>,
    to_model: Option<String>,
    agent_id: Option<String>,
    tool_use_id: Option<String>,
    prompt: Option<String>,
    stop_hook_active: Option<bool>,
    background_tasks: Option<serde_json::Value>,
    reason: Option<String>,
}

impl From<StrictHookInput> for HookInput {
    fn from(s: StrictHookInput) -> Self {
        Self {
            tool_name: s.tool_name,
            normalized_tool: None,
            tool_input: s.tool_input,
            tool_response: s.tool_response,
            cwd: s.cwd,
            transcript_path: s.transcript_path,
            session_id: s.session_id,
            hook_event_name: s.hook_event_name,
            source: s.source,
            model: s.model,
            from_model: s.from_model,
            to_model: s.to_model,
            agent_id: s.agent_id,
            tool_use_id: s.tool_use_id,
            prompt: s.prompt,
            stop_hook_active: s.stop_hook_active,
            background_tasks: s.background_tasks,
            reason: s.reason,
            schema_drift: Vec::new(),
            mistyped_tool_input: Vec::new(),
            mistyped_tool_response: Vec::new(),
            tool_input_non_object: false,
            mistyped_top_level: Vec::new(),
            mcp_tool_input: None,
            dir_vars_resolved: false,
            cached_command_segments: std::sync::OnceLock::new(),
        }
    }
}

/// `tool_input` keys that carry the operation a guard judges, for a
/// command-running tool. Anything else on a Bash payload (`file_path: 5`) is
/// unrelated, and the salvaged command is judged on its own merits.
const COMMAND_OPERATION_KEYS: &[&str] = &["command", "cmd", "tool_input"];

/// `tool_input` keys that carry the operation a guard judges, for every other
/// Claude Code tool: the target path(s), the written content, and the edit
/// shape that the content guards simulate.
const FILE_OPERATION_KEYS: &[&str] = &[
    "file_path",
    "path",
    "source",
    "sourcePath",
    "from",
    "destination",
    "destinationPath",
    "to",
    "command",
    "cmd",
    "patch",
    "operation",
    "content",
    "new_string",
    "old_string",
    "edits",
    "notebook_path",
    "new_source",
    "tool_input",
];

/// Tools whose `tool_input` Claude Code always sends as an object, so a
/// non-object value there cannot be ordinary per-tool variance.
const OBJECT_INPUT_TOOLS: &[&str] = &["Bash", "Write", "Edit", "MultiEdit", "NotebookEdit"];

/// Tools whose `tool_input` a logger reads a row from and Claude Code always
/// sends as an object. Any other shape is drift: `log-skill` would write a row
/// with a null `skill`, and `log-ask-user-question` none, with nothing to say
/// why. The guarded tools in [`OBJECT_INPUT_TOOLS`] are not here, because a
/// guard already records an unreadable input for them.
const LOGGED_OBJECT_INPUT_TOOLS: &[&str] = &["AskUserQuestion", "Skill"];

/// Tool-specific fields from the hook input.
///
/// `Serialize` is derived so the dedupe gate can fingerprint a whole tool
/// payload rather than a hand-maintained field list — a modeled field added
/// here is then part of the key for free, and [`Self::extra`] covers the
/// unmodeled rest.
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
pub struct ToolInput {
    pub file_path: Option<String>,
    pub path: Option<String>,
    #[serde(alias = "sourcePath", alias = "from")]
    pub source: Option<String>,
    #[serde(alias = "destinationPath", alias = "to")]
    pub destination: Option<String>,
    pub command: Option<String>,
    /// Codex unified-exec/function form; normalized to `command` at parse time.
    pub cmd: Option<String>,
    /// Codex `apply_patch` freeform body; expanded into per-target HookInputs
    /// by [`HookInput::normalized_inputs`].
    pub patch: Option<String>,
    /// Harness-neutral operation kind for adapters that need deletion or
    /// rename semantics beyond the legacy Write/Edit tool name.
    pub operation: Option<String>,
    pub content: Option<String>,
    pub new_string: Option<String>,
    pub old_string: Option<String>,
    /// Edit tool: replace every occurrence of `old_string` (default: first only).
    /// Lenient: see [`lenient_bool`].
    #[serde(default, deserialize_with = "lenient_bool")]
    pub replace_all: Option<bool>,
    /// MultiEdit tool: sequence of edit operations applied in order.
    pub edits: Option<Vec<EditOperation>>,
    /// NotebookEdit tool: the notebook it writes. Read it through
    /// [`HookInput::notebook_path`]; [`HookInput::file_path`] does not see it.
    pub notebook_path: Option<String>,
    /// NotebookEdit tool: the cell's whole new source.
    pub new_source: Option<String>,
    /// NotebookEdit tool: the cell to change, or to insert after. Lenient: it
    /// only finds the text being replaced, so a mistyped one never blocks.
    #[serde(default, deserialize_with = "lenient_option")]
    pub cell_id: Option<String>,
    /// NotebookEdit tool: `replace` (the default), `insert` or `delete`.
    /// Lenient: an unreadable mode reads as `replace`, which is still scanned.
    #[serde(default, deserialize_with = "lenient_option")]
    pub edit_mode: Option<String>,
    /// AskUserQuestion tool: the questions being asked, each with its options.
    pub questions: Option<Vec<AskQuestion>>,
    /// Agent/Task tool: which subagent type the dispatch spawns. Absent for a
    /// fork-yourself dispatch (`subagent_type` omitted). Carried for diagnostics
    /// only — guards do not branch on the value.
    pub subagent_type: Option<String>,
    /// Agent/Task tool: isolation mode for the spawned subagent. `Some("worktree")`
    /// means the spawn gets a fresh agent-owned worktree; absent means the
    /// subagent inherits the spawning session's working directory.
    pub isolation: Option<String>,
    /// Agent/Task tool: the dispatch prompt (the subagent's brief). Live-probed
    /// on the PreToolUse wire payload (claude-code 2.1.271, cadence-hooks#374).
    /// Untrusted free text: never echo it into a hook message.
    pub prompt: Option<String>,
    /// Agent/Task tool: the short dispatch label (`description`). Untrusted.
    pub description: Option<String>,
    /// Agent/Task tool: the model override for the spawn. Absent means the
    /// subagent inherits (or its agent definition decides).
    pub model: Option<String>,
    /// Agent/Task tool: optional teammate/roster name (`name`). Under agent
    /// teams, a named dispatch returns its result as an idle notification only.
    pub name: Option<String>,
    /// Skill tool: the invoked skill id (e.g. `cadence:attune`).
    pub skill: Option<String>,
    /// Skill tool: the skill's argument string. NEVER logged raw — only a
    /// non-reversible hash of it is recorded (see `log_skill`). Typed for
    /// Skill only: another tool's non-string `args` (Workflow's is any JSON
    /// value) is removed before parsing by [`drop_foreign_args`], so it is
    /// neither drift nor a mistyped field (cadence-hooks#1895).
    pub args: Option<String>,
    /// ExitPlanMode tool: the plan's markdown body as carried on the CALL
    /// side. The current harness fills this at call time (live-verified
    /// 2026-08-11, claude-code 2.1.227 — cadence-hooks#672), where the
    /// 2.1.220-era probe found it EMPTY with the plan only in
    /// `tool_response.plan`. Both sources stay modeled; consumers try the
    /// response first (the historically reliable field), then this.
    pub plan: Option<String>,
    /// ExitPlanMode tool: path to the harness's own plan-store copy
    /// (`~/.claude/plans/<slug>.md`), carried on the call side alongside
    /// `plan` (cadence-hooks#672). Last-resort plan source when both inline
    /// fields are absent.
    #[serde(rename = "planFilePath")]
    pub plan_file_path: Option<String>,
    /// Every `tool_input` key this struct does not model, captured verbatim.
    ///
    /// Guards never read it. It exists so a *whole-payload* fingerprint — the
    /// dedupe gate's key (`markers::claim_tool_event_nudge`) — cannot collapse
    /// two genuinely different tool calls that happen to differ only in a field
    /// the parser has not modeled yet. `BTreeMap` (not `HashMap`) because that
    /// key must be byte-stable across the separate hook processes of one
    /// fan-out, and only an ordered map serializes deterministically.
    ///
    /// NEVER logged, and never a guard input: an attacker-supplied key here
    /// would otherwise be a free channel into whatever read it. The one
    /// exception reads it only to match against a fixed term list, never to
    /// echo it: `redact-external-content` scans every string of an MCP call,
    /// and falls back to this struct's serialized form when
    /// [`HookInput::mcp_tool_input`] is absent (a hand-built input).
    #[serde(flatten)]
    pub extra: std::collections::BTreeMap<String, serde_json::Value>,
}

/// A single edit operation within a MultiEdit tool call.
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
pub struct EditOperation {
    pub old_string: Option<String>,
    pub new_string: Option<String>,
    /// Lenient: see [`lenient_bool`].
    #[serde(default, deserialize_with = "lenient_bool")]
    pub replace_all: Option<bool>,
}

/// A single AskUserQuestion question and its answer options.
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AskQuestion {
    pub question: Option<String>,
    pub header: Option<String>,
    #[serde(default, deserialize_with = "lenient_bool")]
    pub multi_select: Option<bool>,
    pub options: Option<Vec<AskOption>>,
}

/// A single answer option within an AskUserQuestion question.
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
pub struct AskOption {
    pub label: Option<String>,
    pub description: Option<String>,
}

/// The parts of an `.ipynb` file [`HookInput::notebook_replaced_source`]
/// reads. Outputs and metadata are skipped, not kept.
#[derive(Deserialize)]
struct Notebook {
    cells: Vec<NotebookCell>,
}

#[derive(Deserialize)]
struct NotebookCell {
    id: Option<String>,
    source: Option<CellSource>,
}

/// A cell's source: one string, or a list of lines that keep their newlines.
#[derive(Deserialize)]
#[serde(untagged)]
enum CellSource {
    Text(String),
    Lines(Vec<String>),
}

/// Apply a single old→new replacement to a document.
fn apply_edit(doc: &str, old: &str, new: &str, replace_all: bool) -> String {
    if replace_all {
        doc.replace(old, new)
    } else {
        doc.replacen(old, new, 1)
    }
}

/// The tool response, available in PostToolUse hooks.
///
/// Claude Code sends the tool's stdout (and optionally stderr) back in the
/// hook payload so post-processing hooks can inspect the result without
/// re-running the command.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct ToolResponse {
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    /// Bash tool: the command was interrupted. Carried so a PostToolUse
    /// output rewrite can return the full Bash output object
    /// (cameronsjo/cadence-hooks#776).
    pub interrupted: Option<bool>,
    /// Bash tool: stdout is an image payload. Same reason as `interrupted`.
    #[serde(rename = "isImage")]
    pub is_image: Option<bool>,
    /// AskUserQuestion tool: answers keyed by question text. Values are strings
    /// (multiSelect = comma-joined) or null when unanswered. Present only on the
    /// PostToolUse payload for AskUserQuestion.
    pub answers: Option<HashMap<String, serde_json::Value>>,
    /// ExitPlanMode tool: the approved plan's full markdown body. Present on
    /// same-session plan approval (`PostToolUse:ExitPlanMode`) — live-verified
    /// 2026-07-25 (cadence-hooks#396) that on this path `tool_input.plan` is
    /// EMPTY and this is the only field carrying the plan text.
    pub plan: Option<String>,
    /// ExitPlanMode tool: the app's own plans-store copy path, when the client
    /// wrote one. Carried for parity with the documented payload shape; not
    /// consulted by any check today.
    #[serde(rename = "filePath")]
    pub file_path: Option<String>,
    /// ExitPlanMode tool: true when the approving turn ran inside a subagent
    /// rather than the top-level session. `persist-plan-approval` skips these —
    /// only a top-level session's own approval persists a plan doc.
    #[serde(rename = "isAgent")]
    pub is_agent: Option<bool>,
    /// ExitPlanMode tool: true when the approving turn's tool set included the
    /// Agent/Task tool. Carried for parity with the documented payload shape;
    /// not consulted by any check today.
    #[serde(rename = "hasTaskTool")]
    pub has_task_tool: Option<bool>,
}

/// Deserialize an optional typed field leniently: a present value whose JSON
/// shape does not match `T` degrades to `None` instead of failing the entire
/// payload parse. Claude Code's `tool_input`/`tool_response` shapes vary by
/// tool — a plain string for `Read`, an array for `Glob`, a Bash-style object
/// for `Bash` — and one mismatched field must not blind an enforcement guard or
/// silently drop a metrics row for the rest of the payload (cadence-hooks#356).
///
/// The degradation itself is **silent**: the common case is expected per-tool
/// variance, and logging it would reintroduce the ~242/week failopen noise this
/// fix removes (it fires on every non-Bash tool call). The drift-shaped subset
/// — an *object* whose declared fields mismatch — is surfaced separately by
/// [`schema_drift`] (cadence-hooks#364).
fn lenient_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value.and_then(|v| serde_json::from_value(v).ok()))
}

/// Remove a non-string `tool_input.args` from any tool but `Skill`
/// (cadence-hooks#1895).
///
/// [`ToolInput::args`] is the Skill tool's argument string, but other tools
/// name an input `args` too: Workflow's is any JSON value, usually an object.
/// Left in place, that object failed the `String` type, so every Workflow call
/// wrote a `schema_drift` row and named `args` as a mistyped field, though the
/// payload was valid and nothing reads another tool's `args`. The value is
/// dropped, not moved into [`ToolInput::extra`], so raw args still reach no
/// row. A Skill payload is untouched, so a non-string Skill `args` is still
/// drift. Runs before [`schema_drift`] and the salvage on both parse paths,
/// and after [`HookInput::mcp_tool_input`] is captured, so an MCP call's
/// object `args` still reaches the guards that scan that snapshot.
fn drop_foreign_args(value: &mut serde_json::Value) {
    let is_skill = value.get("tool_name").and_then(serde_json::Value::as_str) == Some("Skill");
    if is_skill {
        return;
    }
    if let Some(serde_json::Value::Object(map)) = value.get_mut("tool_input")
        && map.get("args").is_some_and(|v| !v.is_string())
    {
        map.remove("args");
    }
}

/// Payload keys whose value is a JSON object that fails its typed shape, each
/// with the first field to blame ([`SchemaDrift`]) — the drift-shaped half of
/// `lenient_option`'s degradation (cadence-hooks#364).
///
/// A non-object `tool_input`/`tool_response` (a `Read` string, a `Glob` array)
/// is expected per-tool variance and is not reported, except a `tool_input` for
/// one of [`LOGGED_OBJECT_INPUT_TOOLS`] (cadence-hooks#1697). An object only fails on
/// a wrong-typed *declared* field, since neither struct denies unknown fields,
/// so that case is what a Claude Code rename or reshape looks like. MCP tools
/// (`mcp__*`) are skipped: their input and response shapes belong to
/// third-party servers, not to Claude Code's schema, so a mismatch there says
/// nothing about drift. Only key and field names are returned, never values.
fn schema_drift(value: &serde_json::Value) -> Vec<SchemaDrift> {
    let is_mcp = value
        .get("tool_name")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|name| name.starts_with("mcp__"));
    if is_mcp {
        return Vec::new();
    }
    let logged_tool = value
        .get("tool_name")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|name| LOGGED_OBJECT_INPUT_TOOLS.contains(&name));
    let mut drift = Vec::new();
    match value.get("tool_input") {
        Some(v @ serde_json::Value::Object(map)) if ToolInput::deserialize(v).is_err() => {
            drift.push(SchemaDrift {
                key: "tool_input",
                field: first_mistyped::<ToolInput>(map, TOOL_INPUT_KEYS, "tool_input"),
            });
        }
        Some(v) if logged_tool && !v.is_object() && !v.is_null() => {
            drift.push(SchemaDrift {
                key: "tool_input",
                field: "tool_input",
            });
        }
        _ => {}
    }
    if let Some(v @ serde_json::Value::Object(map)) = value.get("tool_response")
        && ToolResponse::deserialize(v).is_err()
    {
        drift.push(SchemaDrift {
            key: "tool_response",
            field: first_mistyped::<ToolResponse>(map, TOOL_RESPONSE_KEYS, "tool_response"),
        });
    }
    drift
}

/// One payload key whose object value failed its typed shape, as reported by
/// [`schema_drift`] (cadence-hooks#364). Both names are static, so a drift row
/// built from this carries no payload content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaDrift {
    /// The payload key: `"tool_input"` or `"tool_response"`.
    pub key: &'static str,
    /// The alphabetically first modeled field whose value fails its typed
    /// shape on its own, from [`TOOL_INPUT_KEYS`] or [`TOOL_RESPONSE_KEYS`].
    /// Equals [`Self::key`] when every field passes alone and only their
    /// combination fails (duplicate aliases such as `source` + `sourcePath`),
    /// or when the value is not an object ([`LOGGED_OBJECT_INPUT_TOOLS`]).
    pub field: &'static str,
}

/// The field [`SchemaDrift::field`] names, found the same way
/// [`salvage_tool_input`] finds the fields it drops, on a copy so the caller's
/// payload is untouched. Runs only after the whole object already failed.
/// "First" is alphabetical because [`salvage_fields`] sorts its result; a
/// change to that sort changes which field a drift row names.
fn first_mistyped<T: serde::de::DeserializeOwned>(
    map: &serde_json::Map<String, serde_json::Value>,
    known: &[&'static str],
    whole: &'static str,
) -> &'static str {
    salvage_fields::<T>(&mut map.clone(), known, whole)
        .into_iter()
        .find(|name| *name != whole)
        .unwrap_or(whole)
}

/// Every key [`ToolResponse`] models with a typed shape, as static names, so
/// [`schema_drift`] can name a drifted response field without carrying a
/// payload-supplied string.
const TOOL_RESPONSE_KEYS: &[&str] = &[
    "stdout",
    "stderr",
    "interrupted",
    "isImage",
    "answers",
    "plan",
    "filePath",
    "isAgent",
    "hasTaskTool",
];

/// Every key [`ToolInput`] models, aliases included, as static names.
///
/// A key that fails [`ToolInput`]'s typed shape can only be one of these, since
/// unmodeled keys land in [`ToolInput::extra`] as raw JSON and never fail. The
/// static list is what lets [`HookInput::mistyped_tool_input`] name a field
/// without carrying a payload-supplied string anywhere.
const TOOL_INPUT_KEYS: &[&str] = &[
    "file_path",
    "path",
    "source",
    "sourcePath",
    "from",
    "destination",
    "destinationPath",
    "to",
    "command",
    "cmd",
    "patch",
    "operation",
    "content",
    "new_string",
    "old_string",
    "replace_all",
    "edits",
    "notebook_path",
    "new_source",
    "questions",
    "subagent_type",
    "isolation",
    "prompt",
    "description",
    "model",
    "name",
    "skill",
    "args",
    "plan",
    "planFilePath",
];

/// Salvage a `tool_input` object that fails its typed shape, field by field
/// (cadence-hooks#1087).
///
/// Before this, one wrong-typed field anywhere in `tool_input` degraded the
/// WHOLE struct to `None` through `lenient_option`, so `{"command": "git reset
/// --hard", "file_path": 5}` hid a readable command from every guard. Here each
/// key is tried on its own; a key that fails alone is removed, and the rest
/// parse normally. The removed keys are returned as static names so the caller
/// can decide whether the operation is still judgeable.
///
/// When every key passes alone but the object still fails (duplicate aliases
/// such as `source` + `sourcePath`), the whole object is unreadable: it is
/// left in place to degrade to `None` as before, and `"tool_input"` is returned
/// so the caller does not mistake that for an absent input.
///
/// Runs only on the failure path, and a non-object `tool_input` is untouched.
fn salvage_tool_input(value: &mut serde_json::Value) -> Vec<&'static str> {
    let Some(serde_json::Value::Object(map)) = value.get_mut("tool_input") else {
        return Vec::new();
    };
    for key in ["command", "cmd"] {
        if let Some(field) = map.get_mut(key)
            && let Some(joined) = join_argv(field)
        {
            *field = serde_json::Value::String(joined);
        }
    }
    salvage_fields::<ToolInput>(map, TOOL_INPUT_KEYS, "tool_input")
}

/// Salvage a `tool_response` object whose modeled field is mistyped, the
/// response-side twin of [`salvage_tool_input`] (Linear CAM-2687): each key
/// that fails [`ToolResponse`]'s typed shape on its own is dropped and named,
/// and the rest parses. Without it one drifted field (an `ExitPlanMode`
/// `filePath` object, say) degraded the whole response to `None`, and
/// `persist-plan-approval` lost the `isAgent` and `plan` it needs, so the
/// approval went unrecorded with nothing but a `schema_drift` row to show.
///
/// Runs only on the failure path; a non-object `tool_response` (a `Read`
/// string, a `Glob` array) is untouched and still degrades to `None`.
fn salvage_tool_response(value: &mut serde_json::Value) -> Vec<&'static str> {
    let Some(serde_json::Value::Object(map)) = value.get_mut("tool_response") else {
        return Vec::new();
    };
    salvage_fields::<ToolResponse>(map, TOOL_RESPONSE_KEYS, "tool_response")
}

/// Drop every key of `map` whose value fails `T`'s typed shape on its own,
/// returning the dropped keys as static names from `known` (`whole` for a key
/// outside it). When the map still fails with nothing left to drop (duplicate
/// aliases), `whole` is returned too. A map that already parses is untouched.
fn salvage_fields<T: serde::de::DeserializeOwned>(
    map: &mut serde_json::Map<String, serde_json::Value>,
    known: &[&'static str],
    whole: &'static str,
) -> Vec<&'static str> {
    if T::deserialize(&serde_json::Value::Object(map.clone())).is_ok() {
        return Vec::new();
    }
    let mut mistyped = Vec::new();
    map.retain(|key, field| {
        let alone = serde_json::json!({ key.as_str(): field });
        if T::deserialize(&alone).is_ok() {
            return true;
        }
        mistyped.push(
            known
                .iter()
                .copied()
                .find(|name| *name == key)
                .unwrap_or(whole),
        );
        false
    });
    if T::deserialize(&serde_json::Value::Object(map.clone())).is_err() {
        mistyped.push(whole);
    }
    mistyped.sort_unstable();
    mistyped.dedup();
    mistyped
}

/// Join an argv array (`["git", "reset", "--hard"]`) into the one shell string
/// that reproduces it, or `None` when `field` is not a non-empty array of
/// strings. Codex's historical `shell` tool sent its command this way.
///
/// Each element is kept bare only when every character is one a shell never
/// treats specially (`[A-Za-z0-9_@%+=:,./-]`); anything else, the empty string
/// included, is single-quoted ([`display::shell_single_quote`]), so a shell
/// splits the result back into exactly the same words and expands nothing.
/// The guards then read what the harness would have executed. An array holding
/// any non-string element is not joined, and stays unreadable.
fn join_argv(field: &serde_json::Value) -> Option<String> {
    let items = field.as_array()?;
    if items.is_empty() {
        return None;
    }
    let words: Option<Vec<&str>> = items.iter().map(serde_json::Value::as_str).collect();
    let quoted: Vec<String> = words?
        .into_iter()
        .map(|word| {
            let bare = !word.is_empty()
                && word
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
            if bare {
                word.to_string()
            } else {
                display::shell_single_quote(word)
            }
        })
        .collect();
    Some(quoted.join(" "))
}

/// Every top-level payload key [`HookInput`] models with a typed, non-lenient
/// shape, as static names for [`HookInput::mistyped_top_level`].
const HOOK_INPUT_KEYS: &[&str] = &[
    "tool_name",
    "tool_input",
    "tool_response",
    "cwd",
    "transcript_path",
    "session_id",
    "hook_event_name",
    "source",
    "model",
    "from_model",
    "to_model",
    "agent_id",
    "prompt",
    "reason",
];

/// Top-level keys whose loss leaves the operation unjudgeable: without a
/// readable `tool_name`, a guard cannot tell a Bash call from anything else.
const TOP_LEVEL_OPERATION_KEYS: &[&str] = &["tool_name", "payload"];

/// Salvage a top-level payload object whose modeled field is mistyped
/// (`"cwd": 5`, `"session_id": {}`), so the parse no longer fails whole and
/// exits 0 with the command unjudged (cadence-hooks#1087 review N4).
fn salvage_top_level<T: serde::de::DeserializeOwned>(
    value: &mut serde_json::Value,
) -> Vec<&'static str> {
    let Some(map) = value.as_object_mut() else {
        return Vec::new();
    };
    salvage_fields::<T>(map, HOOK_INPUT_KEYS, "payload")
}

/// Deserialize an optional bool leniently (cadence-hooks#1087 review I2).
///
/// A JSON bool is taken as is and `"true"`/`"false"` (any case, trimmed) as the
/// bool they spell. Any other value is read as `true`: for `replace_all` that
/// is the worst case for the content simulation (every occurrence replaced),
/// so an unreadable flag can widen what a content guard scans but never
/// narrow it, and never blocks the edit outright. Null or absent is `None`.
fn lenient_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match value {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Bool(b)) => Some(b),
        Some(serde_json::Value::String(s)) if s.trim().eq_ignore_ascii_case("false") => Some(false),
        Some(_) => Some(true),
    })
}

/// JSON nesting depth limit matching `serde_json`'s default recursion limit.
/// Any payload reaching this depth fails to parse in `serde_json`; on
/// security-critical guards that failure must block rather than fail open
/// (cameronsjo/cadence-hooks#1624).
const JSON_MAX_NESTING_DEPTH: usize = 128;

/// True when `raw` nests JSON containers (`{` / `[`) to at least `limit`
/// levels outside string literals. Linear-time, allocation-free byte scan.
fn exceeds_json_nesting_depth(raw: &str, limit: usize) -> bool {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for b in raw.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth >= limit {
                    return true;
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    false
}

/// True when a `serde_json` parse error came from exceeding the JSON nesting
/// depth limit. Checks both the container-depth scan (independent of serde's
/// wording) and serde's own recursion-limit syntax error (in case serde's
/// default limit is ever lowered). Neither exposes payload text.
fn is_nesting_depth_error(e: &serde_json::Error, raw: &str) -> bool {
    exceeds_json_nesting_depth(raw, JSON_MAX_NESTING_DEPTH)
        || (e.classify() == serde_json::error::Category::Syntax
            && e.to_string().contains("recursion limit exceeded"))
}

/// Describe a JSON nesting-depth parse failure without echoing any payload text.
fn json_nesting_failure(e: &serde_json::Error, raw: &str) -> String {
    let bytes = raw.len();
    if e.line() != 0 {
        format!(
            "Failed to parse hook JSON: nesting depth limit exceeded at line {} column {} ({bytes} bytes)",
            e.line(),
            e.column()
        )
    } else {
        format!("Failed to parse hook JSON: nesting depth limit exceeded ({bytes} bytes)")
    }
}

/// Describe a hook-payload parse failure without echoing any of the payload.
///
/// serde's `Display` is not safe to record: a data error quotes the offending
/// value (``invalid type: integer `424242` ``, `invalid type: string "…"`), and
/// that text reaches the durable `failopen.jsonl` ledger (cadence-hooks#959).
/// So the message is built only from the error's *shape* — its category, its
/// line and column, and the payload's byte length — and the error is never
/// formatted.
///
/// A `from_value` data error has no position (`line() == 0`), because a
/// `serde_json::Value` carries no source offsets. `relocate` recovers one by
/// re-parsing the raw text straight into the target type; it runs only on this
/// error path. When it finds nothing, the message says a field had the wrong
/// type or value, still without naming the value.
fn json_parse_failure(
    e: &serde_json::Error,
    raw: &str,
    relocate: impl FnOnce() -> Option<(usize, usize)>,
) -> String {
    let kind = match e.classify() {
        serde_json::error::Category::Io => "io",
        serde_json::error::Category::Syntax => "syntax",
        serde_json::error::Category::Data => "data",
        serde_json::error::Category::Eof => "eof",
    };
    let bytes = raw.len();
    let position = if e.line() == 0 {
        relocate().filter(|(line, _)| *line != 0)
    } else {
        Some((e.line(), e.column()))
    };
    match position {
        Some((line, column)) => format!(
            "Failed to parse hook JSON: {kind} error at line {line} column {column} ({bytes} bytes)"
        ),
        None => format!(
            "Failed to parse hook JSON: {kind} error (a field has the wrong type or value; {bytes} bytes)"
        ),
    }
}

/// Resolve every supported `apply_patch` body envelope without letting one
/// recognized field shadow another. `patch` is the already-normalized internal
/// form; retaining it here preserves existing compatibility while subjecting it
/// to the same conflict check as external harness envelopes.
fn resolve_apply_patch_body(value: &serde_json::Value) -> Result<Option<&str>, &'static str> {
    let tool_input = value.get("tool_input");
    let candidates = [
        tool_input.and_then(serde_json::Value::as_str),
        tool_input
            .and_then(|input| input.get("command"))
            .and_then(serde_json::Value::as_str),
        tool_input
            .and_then(|input| input.get("input"))
            .and_then(serde_json::Value::as_str),
        tool_input
            .and_then(|input| input.get("patch"))
            .and_then(serde_json::Value::as_str),
        value.get("input").and_then(serde_json::Value::as_str),
    ];
    let mut candidates = candidates.into_iter().flatten();
    let Some(first) = candidates.next() else {
        return Ok(None);
    };
    if candidates.any(|candidate| candidate != first) {
        return Err("apply_patch payload contains conflicting patch bodies");
    }
    Ok(Some(first))
}

/// Why a hook payload failed to parse, and whether the failure was specifically
/// an `apply_patch` body whose targets could not be enumerated.
///
/// The distinction is load-bearing, not cosmetic: an unenumerable patch on a
/// security-critical hook fails **closed** (the guard cannot prove the operation
/// safe), while ordinary malformed JSON fails **open** per ADR-0001. Carrying it
/// as a typed field rather than by matching on `message` is deliberate — this
/// binary already has one war story about a stderr substring match deciding a
/// verdict (see `stale_signature` in the hook launcher).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseFailure {
    /// This binary's own diagnostic. Never contains payload or patch content:
    /// a JSON failure is described by [`json_parse_failure`] from the error's
    /// category, position, and the payload's byte length alone, never from
    /// serde's `Display`, which quotes the offending value.
    pub message: String,
    /// True when an `apply_patch` body was present but could not be resolved to
    /// a set of targets.
    pub patch_targets_unenumerable: bool,
    /// True when the payload failed to parse because its JSON nesting exceeded
    /// the parser's recursion depth limit (cameronsjo/cadence-hooks#1624).
    pub nesting_depth_exceeded: bool,
}

impl std::fmt::Display for ParseFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ParseFailure {}

impl HookInput {
    /// Read and parse hook input from stdin.
    pub fn from_stdin() -> Result<Self, String> {
        Self::from_stdin_detailed().map_err(|e| e.message)
    }

    /// [`HookInput::from_stdin`], keeping the [`ParseFailure`] classification.
    pub fn from_stdin_detailed() -> Result<Self, ParseFailure> {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| ParseFailure {
                message: format!("Failed to read stdin: {e}"),
                patch_targets_unenumerable: false,
                nesting_depth_exceeded: false,
            })?;
        Self::from_json_detailed(&buf)
    }

    /// Parse a hook payload from raw bytes without reading process stdin.
    pub fn from_slice_detailed(raw: &[u8]) -> Result<Self, ParseFailure> {
        let buf = std::str::from_utf8(raw).map_err(|e| ParseFailure {
            message: format!("Failed to read stdin: {e}"),
            patch_targets_unenumerable: false,
            nesting_depth_exceeded: false,
        })?;
        Self::from_json_detailed(buf)
    }

    /// Parse a hook payload and normalize harness aliases.
    ///
    /// Raw inputs are never retained beyond this value. In particular, a patch
    /// body is parsed in memory and is not included in parse diagnostics.
    pub fn from_json(raw: &str) -> Result<Self, String> {
        Self::from_json_detailed(raw).map_err(|e| e.message)
    }

    /// [`HookInput::from_json`], keeping the [`ParseFailure`] classification.
    pub fn from_json_detailed(raw: &str) -> Result<Self, ParseFailure> {
        // Fast path: single-pass strict deserialization directly from `raw`,
        // avoiding the `serde_json::Value` DOM tree and 4× deserializations
        // when the payload is well-formed and neither `apply_patch` nor
        // `mcp__*`. Any mistyped field, non-object `tool_input`/`tool_response`,
        // or parse error falls back to the full `Value` + drift + salvage path.
        if let Ok(strict) = serde_json::from_str::<StrictHookInput>(raw) {
            let needs_value_path = strict
                .tool_name
                .as_deref()
                .is_some_and(|n| n == "apply_patch" || n.starts_with("mcp__"));
            if !needs_value_path {
                let mut input = HookInput::from(strict);
                input.normalize_aliases();
                return Ok(input);
            }
        }

        let plain = |message: String| ParseFailure {
            message,
            patch_targets_unenumerable: false,
            nesting_depth_exceeded: false,
        };
        let mut value: serde_json::Value = serde_json::from_str(raw).map_err(|e| {
            if is_nesting_depth_error(&e, raw) {
                ParseFailure {
                    message: json_nesting_failure(&e, raw),
                    patch_targets_unenumerable: false,
                    nesting_depth_exceeded: true,
                }
            } else {
                plain(json_parse_failure(&e, raw, || None))
            }
        })?;
        let tool_name = value
            .get("tool_name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        if tool_name == "apply_patch" {
            let patch = resolve_apply_patch_body(&value)
                .map_err(|e| ParseFailure {
                    message: e.to_string(),
                    patch_targets_unenumerable: true,
                    nesting_depth_exceeded: false,
                })?
                .map(str::to_string);
            if let Some(patch) = patch {
                value["tool_input"] = serde_json::json!({"patch": patch});
            }
        }
        // Before `drop_foreign_args` and the salvage below can drop a field
        // from it: an MCP call's object `args` still reaches the guards that
        // read every string the call publishes.
        let mcp_tool_input = tool_name
            .starts_with("mcp__")
            .then(|| value.get("tool_input").cloned())
            .flatten()
            .filter(|v| !v.is_null());
        drop_foreign_args(&mut value);
        let drift = schema_drift(&value);
        let tool_input_non_object = value
            .get("tool_input")
            .is_some_and(|v| !v.is_null() && !v.is_object());
        let mistyped = salvage_tool_input(&mut value);
        let mistyped_response = salvage_tool_response(&mut value);
        let mistyped_top_level = salvage_top_level::<HookInput>(&mut value);
        let mut input: HookInput = serde_json::from_value(value).map_err(|e| {
            plain(json_parse_failure(&e, raw, || {
                serde_json::from_str::<HookInput>(raw)
                    .err()
                    .map(|e| (e.line(), e.column()))
            }))
        })?;
        input.schema_drift = drift;
        input.mistyped_tool_input = mistyped;
        input.mistyped_tool_response = mistyped_response;
        input.mistyped_top_level = mistyped_top_level;
        input.tool_input_non_object = tool_input_non_object;
        input.mcp_tool_input = mcp_tool_input;
        input.normalize_aliases();
        Ok(input)
    }

    /// Normalize harness aliases (`cmd` → `command`, Codex tool names, MCP
    /// filesystem tool names) in place after deserialization.
    fn normalize_aliases(&mut self) {
        if let Some(tool_input) = self.tool_input.as_mut()
            && tool_input.command.is_none()
        {
            tool_input.command = tool_input.cmd.take();
        }
        // Every alias below writes `normalized_tool`, never `tool_name` — see
        // that field's doc comment for why the literal name has to survive.
        if matches!(
            self.tool_name.as_deref(),
            Some("exec_command" | "unified_exec" | "shell")
        ) {
            self.normalized_tool = Some("Bash".to_string());
        }
        if matches!(
            self.tool_name.as_deref(),
            Some("spawn_agent" | "spawn_agents_on_csv" | "multi_agents")
        ) {
            self.normalized_tool = Some("Agent".to_string());
        }
        if let Some(name) = self.tool_name.as_deref()
            && name.starts_with("mcp__")
        {
            let lower = name.to_ascii_lowercase();
            let operation = if lower.contains("delete") || lower.contains("remove") {
                Some(("Edit", "delete"))
            } else if lower.contains("write") || lower.contains("create") {
                Some(("Write", "create"))
            } else if lower.contains("edit") || lower.contains("update") {
                Some(("Edit", "update"))
            } else if lower.contains("move") || lower.contains("rename") {
                Some(("Edit", "rename"))
            } else if lower.contains("read")
                || lower.contains("get_file")
                || lower.contains("fetch_file")
                || lower.contains("load_file")
            {
                Some(("Read", "read"))
            } else if lower.contains("grep")
                || lower.contains("search")
                || lower.contains("find_file")
            {
                Some(("Grep", "search"))
            } else {
                None
            };
            if let Some((tool, operation)) = operation {
                self.normalized_tool = Some(tool.to_string());
                if let Some(tool_input) = self.tool_input.as_mut() {
                    tool_input.operation = Some(operation.to_string());
                }
            }
        }
    }

    /// Expand a Codex `apply_patch` (or rename) payload into one Claude-shaped
    /// input per target operation, returning `Ok(None)` without cloning on the
    /// common single-input path.
    pub fn normalized_inputs_if_expanded(&self) -> Result<Option<Vec<Self>>, String> {
        if self.tool_name() != Some("apply_patch") {
            if self.operation() == Some("rename")
                && let Some(tool_input) = self.tool_input.as_ref()
                && let (Some(source), Some(destination)) =
                    (tool_input.source.clone(), tool_input.destination.clone())
            {
                return Ok(Some(vec![
                    self.file_operation("Edit", "rename-source", source, None, None),
                    self.file_operation(
                        "Write",
                        "rename-destination",
                        destination,
                        None,
                        tool_input.content.clone(),
                    ),
                ]));
            }
            return Ok(None);
        }
        let patch = self
            .tool_input
            .as_ref()
            .and_then(|tool_input| tool_input.patch.as_deref())
            .ok_or_else(|| "apply_patch payload omitted patch body".to_string())?;
        let operations =
            patch::parse(patch).map_err(|error| format!("apply_patch schema rejected: {error}"))?;
        let mut inputs = Vec::new();
        for operation in operations {
            match operation {
                patch::Operation::Create { path, content } => {
                    inputs.push(self.file_operation("Write", "create", path, None, Some(content)));
                }
                patch::Operation::Update {
                    path,
                    old,
                    new,
                    move_to,
                } => {
                    let operation = if move_to.is_some() {
                        "rename-source"
                    } else {
                        "update"
                    };
                    inputs.push(self.file_operation(
                        "Edit",
                        operation,
                        path.clone(),
                        old,
                        new.clone(),
                    ));
                    if let Some(destination) = move_to {
                        inputs.push(self.file_operation(
                            "Write",
                            "rename-destination",
                            destination,
                            None,
                            new,
                        ));
                    }
                }
                patch::Operation::Delete { path } => {
                    inputs.push(self.file_operation(
                        "Edit",
                        "delete",
                        path,
                        None,
                        Some(String::new()),
                    ));
                }
            }
        }
        if inputs.is_empty() {
            return Err("apply_patch contained no file operations".to_string());
        }
        Ok(Some(inputs))
    }

    /// Expand a Codex `apply_patch` payload into one Claude-shaped input per
    /// target operation. Non-patch payloads return a single clone.
    pub fn normalized_inputs(&self) -> Result<Vec<Self>, String> {
        match self.normalized_inputs_if_expanded()? {
            Some(inputs) => Ok(inputs),
            None => Ok(vec![self.clone()]),
        }
    }

    fn file_operation(
        &self,
        tool_name: &str,
        operation: &str,
        path: String,
        old: Option<String>,
        new: Option<String>,
    ) -> Self {
        let mut result = self.clone();
        // The synthesized per-target view is a *normalized* one — the literal
        // harness tool is still `apply_patch` (or the MCP rename tool), and the
        // denial ledger records that rather than a shape this binary invented.
        result.normalized_tool = Some(tool_name.to_string());
        result.tool_input = Some(ToolInput {
            file_path: Some(path),
            operation: Some(operation.to_string()),
            old_string: old,
            new_string: if tool_name == "Edit" {
                new.clone()
            } else {
                None
            },
            content: if tool_name == "Write" { new } else { None },
            ..ToolInput::default()
        });
        result
    }

    /// Resolved file path — checks file_path first, then path.
    /// Returns a normalized path (trimmed, slashes normalized, null bytes removed).
    pub fn file_path(&self) -> Option<String> {
        self.tool_input
            .as_ref()
            .and_then(|ti| ti.file_path.as_deref().or(ti.path.as_deref()))
            .map(normalize_path)
    }

    /// The write target EXACTLY as the harness sent it (`file_path`, else
    /// `path`) — no trimming or slash normalization. This is the path
    /// [`Self::effective_content`] reads when it simulates an edit, so a guard
    /// comparing the resulting document against the on-disk "before" must read
    /// the same file, not the [`Self::file_path`] view (a trailing space would
    /// otherwise make the before-read miss and every violation look introduced).
    pub fn literal_file_path(&self) -> Option<&str> {
        self.tool_input
            .as_ref()
            .and_then(|ti| ti.file_path.as_deref().or(ti.path.as_deref()))
    }

    /// Harness-neutral operation kind supplied by Codex adapters.
    pub fn operation(&self) -> Option<&str> {
        self.tool_input.as_ref()?.operation.as_deref()
    }

    /// The bash command, if this is a Bash tool invocation.
    pub fn command(&self) -> Option<&str> {
        self.tool_input
            .as_ref()
            .and_then(|ti| ti.command.as_deref())
    }

    /// Cached [`shell::command_segments`] for [`Self::command`], computed at
    /// most once per [`HookInput`] so `group` members on `PreToolUse:Bash`
    /// parse the command once instead of repeating it per check.
    pub fn command_segments(&self) -> &[String] {
        self.cached_command_segments.get_or_init(|| {
            self.command()
                .map(shell::command_segments)
                .unwrap_or_default()
        })
    }

    /// Resolve literal directory variables in [`Self::command`] once in place
    /// and mark this input resolved so per-member [`decide_check`] calls in a
    /// `group` skip repeating [`with_resolved_dir_variables`].
    pub fn resolve_dir_variables_in_place(&mut self) {
        if self.dir_vars_resolved {
            return;
        }
        if let Some(command) = self.command()
            && let std::borrow::Cow::Owned(resolved) =
                dir_variables::resolve_literal_dir_variables(command)
            && let Some(tool_input) = self.tool_input.as_mut()
        {
            tool_input.command = Some(resolved);
            let _ = self.cached_command_segments.take();
        }
        self.dir_vars_resolved = true;
    }

    /// Is this an MCP tool's call? Keyed on the literal name the harness sent,
    /// never the derived [`Self::normalized_tool`], which classifies `mcp__*`
    /// names as Write/Edit and so cannot tell them apart from Claude Code's
    /// own tools.
    pub fn is_mcp(&self) -> bool {
        self.tool_name
            .as_deref()
            .is_some_and(|name| name.starts_with("mcp__"))
    }

    /// The subagent isolation mode for an Agent/Task spawn, if set.
    ///
    /// `Some("worktree")` means the spawn already gets a fresh agent-owned
    /// worktree (so it is confined); `None` means the subagent inherits the
    /// spawning session's working directory.
    pub fn isolation(&self) -> Option<&str> {
        self.tool_input
            .as_ref()
            .and_then(|ti| ti.isolation.as_deref())
    }

    /// The subagent type for an Agent/Task spawn, if set (`None` for a
    /// fork-yourself dispatch). Diagnostics only.
    pub fn subagent_type(&self) -> Option<&str> {
        self.tool_input
            .as_ref()
            .and_then(|ti| ti.subagent_type.as_deref())
    }

    /// The dispatch prompt of an Agent/Task spawn, if carried
    /// (cadence-hooks#374). Untrusted free text: read it, never echo it.
    pub fn agent_prompt(&self) -> Option<&str> {
        self.tool_input.as_ref().and_then(|ti| ti.prompt.as_deref())
    }

    /// The short dispatch label (`description`) of an Agent/Task spawn, if
    /// carried. Untrusted free text.
    pub fn agent_description(&self) -> Option<&str> {
        self.tool_input
            .as_ref()
            .and_then(|ti| ti.description.as_deref())
    }

    /// The `model` override of an Agent/Task spawn, if set.
    pub fn agent_model(&self) -> Option<&str> {
        self.tool_input.as_ref().and_then(|ti| ti.model.as_deref())
    }

    /// The teammate `name` of an Agent/Task spawn, if set (cadence-hooks#1566).
    pub fn agent_name(&self) -> Option<&str> {
        self.tool_input.as_ref().and_then(|ti| ti.name.as_deref())
    }

    /// The content being written (Write tool) or the replacement text (Edit tool).
    ///
    /// For Edit, this is the replacement *fragment*, not the resulting document.
    /// Checks that validate whole-document structure (frontmatter, etc.) must
    /// use [`Self::effective_content`] instead.
    pub fn content(&self) -> Option<&str> {
        self.tool_input
            .as_ref()
            .and_then(|ti| ti.content.as_deref().or(ti.new_string.as_deref()))
    }

    /// The `(introduced, removed)` text-fragment pairs a tool call carries, so a
    /// content guard can inspect *what the edit introduces* uniformly across
    /// Write, Edit, and MultiEdit:
    ///
    /// - Write (`content`) → one pair `(content, "")` — no removed fragment.
    /// - Edit (`new_string`/`old_string`) → one pair.
    /// - MultiEdit (`edits[]`) → one pair per element.
    ///
    /// `None` when the payload carries no editable text (e.g. Read, Bash).
    ///
    /// Fragments are kept SEPARATE (not concatenated) so a phrase pattern can't
    /// match across an edit boundary, and so each edit's removed-context
    /// subtraction stays scoped to that edit. Use this — not [`Self::content`],
    /// which is `None` for MultiEdit — for fragment-scanning guards that must
    /// also see `edits[]` (#83); use [`Self::effective_content`] only when the
    /// whole resulting document matters.
    pub fn edit_fragments(&self) -> Option<Vec<(String, String)>> {
        let ti = self.tool_input.as_ref()?;

        if let Some(new) = ti.content.as_deref().or(ti.new_string.as_deref()) {
            let old = ti.old_string.as_deref().unwrap_or_default().to_string();
            return Some(vec![(new.to_string(), old)]);
        }

        if let Some(edits) = ti.edits.as_ref() {
            let pairs: Vec<(String, String)> = edits
                .iter()
                .map(|e| {
                    (
                        e.new_string.as_deref().unwrap_or_default().to_string(),
                        e.old_string.as_deref().unwrap_or_default().to_string(),
                    )
                })
                .collect();
            return (!pairs.is_empty()).then_some(pairs);
        }

        None
    }

    /// The `tool_input` of a NotebookEdit call, `None` for any other tool.
    fn notebook_input(&self) -> Option<&ToolInput> {
        (self.normalized_tool_name() == Some("NotebookEdit"))
            .then_some(self.tool_input.as_ref())
            .flatten()
    }

    /// The notebook a NotebookEdit call writes, exactly as the harness sent it.
    ///
    /// Kept apart from [`Self::file_path`] so only a guard that asks for
    /// notebooks judges them.
    pub fn notebook_path(&self) -> Option<&str> {
        self.notebook_input()?.notebook_path.as_deref()
    }

    /// The cell text a NotebookEdit call writes. `None` for a `delete`, which
    /// writes none of its `new_source`.
    pub fn notebook_new_source(&self) -> Option<&str> {
        let ti = self.notebook_input()?;
        if ti.edit_mode.as_deref() == Some("delete") {
            return None;
        }
        ti.new_source.as_deref()
    }

    /// The on-disk source of the cell a NotebookEdit call replaces, so a guard
    /// can tell introduced text from text the cell already held. The payload
    /// carries only the new source.
    ///
    /// The cell is found by its `id`, else by the `cell-<index>` name Claude
    /// Code gives a cell without one. `None` for an insert or a delete, and
    /// when the notebook or the cell cannot be read.
    pub fn notebook_replaced_source(&self) -> Option<String> {
        let ti = self.notebook_input()?;
        if matches!(ti.edit_mode.as_deref(), Some("insert" | "delete")) {
            return None;
        }
        let cell_id = ti.cell_id.as_deref()?;
        let raw = std::fs::read_to_string(ti.notebook_path.as_deref()?).ok()?;
        let mut cells = serde_json::from_str::<Notebook>(&raw).ok()?.cells;
        let index = cells
            .iter()
            .position(|cell| cell.id.as_deref() == Some(cell_id))
            .or_else(|| cell_id.strip_prefix("cell-")?.parse().ok())
            .filter(|index| *index < cells.len())?;
        Some(match cells.swap_remove(index).source? {
            CellSource::Text(text) => text,
            CellSource::Lines(lines) => lines.concat(),
        })
    }

    /// The full document the tool call will produce.
    ///
    /// - Write (`content` present) → the content as-is.
    /// - Edit (`old_string`/`new_string` present) → reads the **literal**
    ///   `file_path` (falling back to `path`) from disk — *not* the
    ///   `normalize_path`-processed value — applies the replacement (honoring
    ///   `replace_all`), returns the result. Simulating against the literal
    ///   write target keeps a guard validating the same file Claude Code will
    ///   actually write, even when the path carries a trailing space/backslash
    ///   or null byte.
    /// - MultiEdit (`edits[]` present) → reads the file, applies each edit in order.
    /// - File unreadable, missing, or non-UTF-8 for Edit/MultiEdit → `None`
    ///   (fail open, ADR-0001). A future *blocking* content-security guard that
    ///   adopts this helper must supply its own fail-closed default rather than
    ///   treating `None` as "allow".
    pub fn effective_content(&self) -> Option<String> {
        let ti = self.tool_input.as_ref()?;

        // Write: content is already the whole document.
        if let Some(content) = ti.content.as_deref() {
            return Some(content.to_string());
        }

        // Edit / MultiEdit: simulate the edit against the on-disk file, reading
        // the LITERAL write target (not the normalized path) so the simulation
        // matches the exact file Claude Code will write.
        let path = ti.file_path.as_deref().or(ti.path.as_deref())?;
        let on_disk = std::fs::read_to_string(path).ok()?;

        if let (Some(old), Some(new)) = (ti.old_string.as_deref(), ti.new_string.as_deref()) {
            return Some(apply_edit(
                &on_disk,
                old,
                new,
                ti.replace_all.unwrap_or(false),
            ));
        }

        if let Some(edits) = ti.edits.as_ref() {
            let mut doc = on_disk;
            for edit in edits {
                let (Some(old), Some(new)) =
                    (edit.old_string.as_deref(), edit.new_string.as_deref())
                else {
                    continue;
                };
                doc = apply_edit(&doc, old, new, edit.replace_all.unwrap_or(false));
            }
            return Some(doc);
        }

        None
    }

    /// The tool name **exactly as the harness sent it** (`Write`, `Edit`,
    /// `Bash`, `exec_command`, `mcp__claude-in-chrome__read_page`, …).
    ///
    /// Use this when the guard's question is "which tool is this?" — a
    /// fully-qualified MCP name, a Claude-only tool with no Codex counterpart
    /// (`AskUserQuestion`, `ExitPlanMode`, `CronCreate`), or an audit record of
    /// what actually ran. Use [`Self::normalized_tool_name`] when the question
    /// is "what does this operation do?".
    pub fn tool_name(&self) -> Option<&str> {
        self.tool_name.as_deref()
    }

    /// The harness-neutral tool name: [`Self::normalized_tool`] when the parse
    /// derived one, otherwise [`Self::tool_name`] unchanged.
    ///
    /// Under Claude Code the two agree for every native tool, so a guard that
    /// switches to this reads identically there; under Codex (and for MCP
    /// filesystem servers on either harness) it is what lets a `Write` gate see
    /// `mcp__filesystem__write_file`. Every guard gating on a Claude tool name
    /// — `Bash`, `Agent`/`Task`, `Edit`/`Write`/`MultiEdit`/`NotebookEdit`,
    /// `Read`, `Grep` — wants this one.
    pub fn normalized_tool_name(&self) -> Option<&str> {
        self.normalized_tool
            .as_deref()
            .or(self.tool_name.as_deref())
    }

    /// The operation-bearing `tool_input` fields this payload carried in a
    /// shape no guard can read (cadence-hooks#1087). Empty means every guard
    /// sees the operation the harness would run.
    ///
    /// Non-empty is not a guard bug (ADR-0001's fail-open case): the payload is
    /// partly unreadable, so a guard cannot prove the operation safe. The
    /// dispatch layer blocks a security-critical hook on it rather than letting
    /// the missing field read as "no command" and allow.
    ///
    /// Scoped so ordinary variance never reaches it:
    /// - MCP tools (`mcp__*`) are skipped, like [`schema_drift`] skips them:
    ///   their shapes belong to third-party servers (an array `content` is a
    ///   normal MCP shape), so a mismatch says nothing about the operation.
    /// - A mistyped field unrelated to the tool is ignored: on a Bash payload
    ///   only `command`/`cmd` count, since the salvaged command is judged anyway.
    /// - A non-object `tool_input` counts only for tools Claude Code always
    ///   sends an object for ([`OBJECT_INPUT_TOOLS`]).
    pub fn unreadable_operation_fields(&self) -> Vec<&'static str> {
        if self
            .tool_name
            .as_deref()
            .is_some_and(|name| name.starts_with("mcp__"))
        {
            return Vec::new();
        }
        let tool = self.normalized_tool_name();
        let relevant = if tool == Some("Bash") {
            COMMAND_OPERATION_KEYS
        } else {
            FILE_OPERATION_KEYS
        };
        let mut fields: Vec<&'static str> = self
            .mistyped_tool_input
            .iter()
            .copied()
            .filter(|field| relevant.contains(field))
            .collect();
        if self.tool_input_non_object && tool.is_some_and(|t| OBJECT_INPUT_TOOLS.contains(&t)) {
            fields.push("tool_input");
        }
        fields.extend(
            self.mistyped_top_level
                .iter()
                .copied()
                .filter(|field| TOP_LEVEL_OPERATION_KEYS.contains(field)),
        );
        fields
    }

    /// The Claude Code session id, if present (SessionStart and some payloads).
    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    /// Whether a `Stop` payload lists a background task still in flight, so the
    /// session is pausing rather than finished.
    pub fn has_background_task(&self) -> bool {
        self.background_tasks
            .as_ref()
            .and_then(serde_json::Value::as_array)
            .is_some_and(|tasks| !tasks.is_empty())
    }

    /// The absolute path to the session transcript (`.jsonl`), if present.
    /// A documented common field on every hook event (PreToolUse included).
    pub fn transcript_path(&self) -> Option<&str> {
        self.transcript_path.as_deref()
    }

    /// The SessionStart trigger source (startup/resume/clear/compact), if present.
    pub fn source(&self) -> Option<&str> {
        self.source.as_deref()
    }

    /// The model id, if present (the caller's own on a tool event).
    pub fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }

    /// The subagent id, if the payload carried one (`None` on the main thread).
    pub fn agent_id(&self) -> Option<&str> {
        self.agent_id.as_deref()
    }

    /// The tool call id, if the payload carried a non-empty one.
    pub fn tool_use_id(&self) -> Option<&str> {
        self.tool_use_id.as_deref().filter(|id| !id.is_empty())
    }

    /// The submitted prompt text, if present (`UserPromptSubmit` only).
    pub fn prompt(&self) -> Option<&str> {
        self.prompt.as_deref()
    }

    /// The stdout from the tool response (PostToolUse only).
    pub fn tool_response_stdout(&self) -> Option<&str> {
        self.tool_response
            .as_ref()
            .and_then(|tr| tr.stdout.as_deref())
    }

    /// The `ExitPlanMode` plan text from a `PostToolUse` `tool_response.plan`
    /// payload — present on same-session plan approval, where `tool_input.plan`
    /// is empty (cadence-hooks#396).
    pub fn tool_response_plan(&self) -> Option<&str> {
        self.tool_response
            .as_ref()
            .and_then(|tr| tr.plan.as_deref())
    }

    /// The `ExitPlanMode` plan text from the CALL side (`tool_input.plan`) —
    /// filled by the current harness at call time (cadence-hooks#672), empty
    /// in the 2.1.220-era payloads. Fallback source after
    /// [`Self::tool_response_plan`].
    pub fn tool_input_plan(&self) -> Option<&str> {
        self.tool_input.as_ref().and_then(|ti| ti.plan.as_deref())
    }

    /// The harness plan-store path for an `ExitPlanMode` call, preferring the
    /// response-side `filePath` over the call-side `planFilePath`
    /// (cadence-hooks#672). Last-resort plan source when both inline plan
    /// fields are absent.
    pub fn plan_file_path(&self) -> Option<&str> {
        self.tool_response
            .as_ref()
            .and_then(|tr| tr.file_path.as_deref())
            .or_else(|| {
                self.tool_input
                    .as_ref()
                    .and_then(|ti| ti.plan_file_path.as_deref())
            })
    }

    /// The AskUserQuestion questions carried by this tool call, if any.
    pub fn ask_questions(&self) -> Option<&[AskQuestion]> {
        self.tool_input
            .as_ref()
            .and_then(|ti| ti.questions.as_deref())
    }
}

/// The JSON Claude Code sends to fire-and-forget metrics loggers.
///
/// A superset of [`HookInput`]: it carries the session, transcript, and
/// subagent context that *logging* needs but *enforcement* does not. Every
/// field is optional — absent keys deserialize to `None`, mirroring the
/// `// null` defaults the bash hooks used. Reacts to `PreToolUse`,
/// `PostToolUse`, `SubagentStart`, and `SubagentStop`; the originating event
/// is read from `hook_event_name` rather than the static [`HookEvent`] enum.
#[derive(Debug, Default, Deserialize)]
pub struct MetricsInput {
    pub session_id: Option<String>,
    pub transcript_path: Option<String>,
    pub hook_event_name: Option<String>,
    pub cwd: Option<String>,
    #[serde(default, deserialize_with = "lenient_option")]
    pub tool_input: Option<ToolInput>,
    pub agent_id: Option<String>,
    pub agent_type: Option<String>,
    pub duration_ms: Option<u64>,
    /// SessionEnd exit reason (e.g. `other`, `prompt_input_exit`, `resume`),
    /// when the payload carries it. Recorded on the `sessions.jsonl` row so a
    /// session's terminal cause is greppable; deserializes to `None` when absent.
    pub reason: Option<String>,
    /// Model id for the session (e.g. `claude-opus-4-8`), when the payload
    /// carries it (SessionStart and some Pre/PostToolUse payloads). Mirrors
    /// [`HookInput::model`]; deserializes to `None` when absent.
    pub model: Option<String>,
    /// The tool that fired this event (e.g. `EnterPlanMode`, `ExitPlanMode`,
    /// `Bash`). Mirrors [`HookInput::tool_name`]; deserializes to `None` when
    /// absent. Powers event-derivation loggers like `log-ask-user-question`
    /// that key off which tool ran rather than a fixed `hook_event_name`.
    pub tool_name: Option<String>,
    /// The tool response, available in PostToolUse payloads. Mirrors
    /// [`HookInput::tool_response`]; deserializes to `None` on PreToolUse and
    /// other events that carry no response. Additive — every existing logger
    /// ignores it. Shape varies by tool; a mismatch degrades to `None` rather
    /// than failing the whole payload parse (see `lenient_option`).
    #[serde(default, deserialize_with = "lenient_option")]
    pub tool_response: Option<ToolResponse>,
    /// Why a `SessionStart` fired (`startup`, `resume`, `clear`, `compact`).
    /// Mirrors [`HookInput::source`]; a non-string value reads as `None`
    /// rather than failing the parse.
    #[serde(default, deserialize_with = "lenient_option")]
    pub source: Option<String>,
    /// The submitted prompt text (`UserPromptSubmit` only). Mirrors
    /// [`HookInput::prompt`]; a non-string value reads as `None` rather than
    /// failing the parse.
    #[serde(default, deserialize_with = "lenient_option")]
    pub prompt: Option<String>,
    /// Top-level keys present in the raw payload. Populated by [`Self::from_json`],
    /// not deserialized — powers the `CADENCE_METRICS_DEBUG` `_keys` field that
    /// surfaces schema additions across Claude Code releases.
    #[serde(skip)]
    pub raw_keys: Vec<String>,
    /// Mirrors [`HookInput::schema_drift`]: keys whose object value failed its
    /// typed shape, with the field to blame. Populated by [`Self::from_json`],
    /// not deserialized.
    #[serde(skip)]
    pub schema_drift: Vec<SchemaDrift>,
}

impl MetricsInput {
    /// Read and parse metrics input from stdin.
    pub fn from_stdin() -> Result<Self, String> {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("Failed to read stdin: {e}"))?;
        Self::from_json(&buf)
    }

    /// Parse metrics input from raw bytes without reading process stdin.
    pub fn from_slice(raw: &[u8]) -> Result<Self, String> {
        let buf = std::str::from_utf8(raw).map_err(|e| format!("Failed to read stdin: {e}"))?;
        Self::from_json(buf)
    }

    /// Parse metrics input from a JSON string, capturing the raw top-level keys.
    pub fn from_json(s: &str) -> Result<Self, String> {
        let mut value: serde_json::Value =
            serde_json::from_str(s).map_err(|e| json_parse_failure(&e, s, || None))?;
        drop_foreign_args(&mut value);
        let drift = schema_drift(&value);
        // Same per-field salvage as `HookInput` (cadence-hooks#1087), so one
        // mistyped field does not cost a logger the whole `tool_input`.
        salvage_tool_input(&mut value);
        let raw_keys: Vec<String> = value
            .as_object()
            .map(|obj| obj.keys().cloned().collect())
            .unwrap_or_default();
        let mut input: MetricsInput = serde_json::from_value(value).map_err(|e| {
            json_parse_failure(&e, s, || {
                serde_json::from_str::<MetricsInput>(s)
                    .err()
                    .map(|e| (e.line(), e.column()))
            })
        })?;
        input.raw_keys = raw_keys;
        input.schema_drift = drift;
        Ok(input)
    }

    /// The bash command, if this event carries a Bash tool invocation.
    pub fn command(&self) -> Option<&str> {
        self.tool_input
            .as_ref()
            .and_then(|ti| ti.command.as_deref())
    }
}

/// Structured metadata attached to a hard block, so Claude self-corrects from
/// a machine-parseable payload instead of re-parsing prose. Renders into the
/// PreToolUse JSON envelope as `additionalContext` (and as a parallel JSON
/// fragment inside `permissionDecisionReason`, so it survives whichever field
/// Claude Code surfaces on `deny`).
///
/// `severity` is a `&'static str` because every call site picks a constant
/// (`"error"`, `"warn"`) — making it an enum would force serde glue without
/// adding value.
#[derive(Debug, Clone, Serialize)]
pub struct BlockMetadata {
    /// Stable identifier for the rule that fired — e.g. `gh-write-unauthorized-target`.
    /// Names a rule, not a hook subcommand, so a hook with multiple branches can
    /// expose them distinctly to downstream tooling.
    pub rule_id: String,

    /// Concrete fragment the user (or Claude) can apply verbatim on retry.
    /// Typically a flag + value (e.g. `-R cameronsjo/cadence`), not a full
    /// reconstructed command — full reconstruction is fragile and rarely needed.
    pub fix: String,

    /// Currently-configured allowlist, serialized as display strings. Empty
    /// when no allowlist is configured (the unconfigured fail-safe block).
    pub allowed_owners: Vec<String>,

    /// `"error"` for blocking violations, `"warn"` for advisory blocks.
    pub severity: &'static str,
}

/// Why a guard allowed an operation it would otherwise have acted on.
///
/// Distinguishes a time-bounded `dismiss-*` snooze, a per-guard environment
/// switch, and the two process-wide gates in `main.rs` (`CADENCE_BYPASS`,
/// `CADENCE_DISABLE`), which short-circuit before the dispatch seam and so are
/// recorded at the gate itself rather than through [`CheckResult::bypass`].
/// `Exemption` and `EffortSkip` remain unreserved: they are configured
/// structure, not an operator stepping outside a guard (cadence-hooks#223).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassKind {
    /// A `cadence-hooks guardrails dismiss-*` snooze marker was active.
    Dismissal,
    /// A per-guard environment switch (e.g. `CADENCE_ALLOW_MAIN`,
    /// `CADENCE_NO_ENFORCE_WORKTREE`) suppressed the guard.
    EnvSwitch,
    /// `CADENCE_BYPASS=1` skipped enforcement process-wide (recorded in `main.rs`).
    GlobalBypass,
    /// `CADENCE_DISABLE` named this hook and switched it off (recorded in `main.rs`).
    GlobalDisable,
    /// A `cd`'d command fell under two repos' configs that judged it
    /// differently, and the guard nudged instead of blocking
    /// (cameronsjo/cadence-hooks#225).
    ConfigDisagreement,
    /// A confirm-tier guard blocked an action, and a deliberate second attempt
    /// at the same action in the same session and agent passed
    /// (cameronsjo/cadence-hooks#1658, [`confirm`]).
    Confirmed,
    /// A committed exceptions list (e.g. `.cadence/secret-name-exceptions`)
    /// spared a path that would otherwise have blocked
    /// (cameronsjo/cadence-hooks#1803).
    ExceptionList,
}

impl BypassKind {
    /// Stable snake_case wire token, so the metrics record shape doesn't couple
    /// to the Rust variant spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            BypassKind::Dismissal => "dismissal",
            BypassKind::EnvSwitch => "env_switch",
            BypassKind::GlobalBypass => "global_bypass",
            BypassKind::GlobalDisable => "global_disable",
            BypassKind::ConfigDisagreement => "config_disagreement",
            BypassKind::Confirmed => "confirmed",
            BypassKind::ExceptionList => "exception_list",
        }
    }
}

/// Attribution for a bypass-allow: *why* a guard let an operation through that
/// its own invariant would otherwise have blocked or nudged. Rides on
/// [`CheckResult::bypass`] so the dispatch seam can record the ride-through
/// (in `src/dispatch.rs`) without a new [`Outcome`] variant.
///
/// **Privacy contract (inherited from the denial log):** carries only the
/// mechanism, a user-authored `reason`, the arming session, and the expiry —
/// never a command, path, or edited content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BypassProvenance {
    /// Which kind of bypass: a dismissal, an env switch, a confirmed retry,
    /// or one of the other [`BypassKind`] variants.
    pub kind: BypassKind,
    /// The concrete mechanism, e.g. `dismiss-enforce-worktree` or
    /// `CADENCE_ALLOW_MAIN`.
    pub mechanism: String,
    /// The user-authored `--reason` from a `dismiss-*` snooze, when present.
    /// Always `None` for an env-switch (there is nowhere to author one).
    pub reason: Option<String>,
    /// Unix epoch seconds when the dismissal expires, when known.
    pub expires_at: Option<i64>,
    /// The session id that armed the dismissal, when the sidecar recorded it.
    pub armed_by_session: Option<String>,
}

impl BypassProvenance {
    /// Provenance for a per-guard environment switch named `mechanism`
    /// (e.g. `CADENCE_ALLOW_BRANCH_INTENT`). No reason, expiry, or arming
    /// session: an env var has nowhere to author them.
    pub fn env_switch(mechanism: impl Into<String>) -> Self {
        Self {
            kind: BypassKind::EnvSwitch,
            mechanism: mechanism.into(),
            reason: None,
            expires_at: None,
            armed_by_session: None,
        }
    }

    /// Provenance for a committed exceptions list named `mechanism`
    /// (e.g. `.cadence/secret-name-exceptions`).
    pub fn exception_list(mechanism: impl Into<String>) -> Self {
        Self {
            kind: BypassKind::ExceptionList,
            mechanism: mechanism.into(),
            reason: None,
            expires_at: None,
            armed_by_session: None,
        }
    }
}

/// Result of running a single check.
pub struct CheckResult {
    pub outcome: Outcome,
    pub message: Option<String>,
    /// Structured payload attached to hard blocks. Always `None` for
    /// `Allow`, `Nudge`, and `Ask` (their delivery shapes don't carry it).
    /// When `Some`, its `fix` is folded into the block's stderr
    /// message (exit 2 surfaces stderr only — see [`render_output`]).
    pub block_metadata: Option<BlockMetadata>,
    /// Attribution when the guard allowed *because a bypass was active* — a
    /// snooze marker or an env switch — rather than because the operation was
    /// fine on its own. `None` for a normal allow/nudge/block. When `Some`, the
    /// dispatch seam records a `used` line in `bypasses.jsonl`.
    pub bypass: Option<BypassProvenance>,
    /// A replacement for the tool's output, emitted as PostToolUse
    /// `hookSpecificOutput.updatedToolOutput` (cameronsjo/cadence-hooks#776).
    /// Only ever set on an `Allow` by [`CheckResult::rewrite_output`]; must be
    /// the tool's **full** output object (for Bash:
    /// `{stdout, stderr, interrupted, isImage}`) — Claude Code silently ignores
    /// a wrong shape. `None` everywhere else: an identity rewrite would compete
    /// last-write-wins with a sibling hook's real rewrite.
    pub updated_tool_output: Option<serde_json::Value>,
    /// Text for the person watching, emitted as a top-level `systemMessage`.
    /// Only ever set on an `Allow` by [`CheckResult::system_message`], for an
    /// event such as `Stop` where context for the agent would itself change
    /// what happens. A `group` does not render it; no hook that sets it can
    /// join one.
    pub system_message: Option<String>,
    /// Which rule of the hook decided, recorded in the `rule` field of its
    /// `denials.jsonl` row (cameronsjo/cadence-hooks#1754). A short kebab-case
    /// name, unique within the hook: readers count by it, so renaming one
    /// splits its history. `&'static str` keeps it a string in the source; it
    /// must never be built from the payload, which the ledger does not record.
    /// `None` for an allow, and for a hook that names no rules yet.
    pub rule: Option<&'static str>,
}

impl CheckResult {
    pub fn allow() -> Self {
        Self {
            outcome: Outcome::Allow,
            message: None,
            block_metadata: None,
            bypass: None,
            updated_tool_output: None,
            system_message: None,
            rule: None,
        }
    }

    pub fn nudge(message: impl Into<String>) -> Self {
        Self {
            outcome: Outcome::Nudge,
            message: Some(message.into()),
            block_metadata: None,
            bypass: None,
            updated_tool_output: None,
            system_message: None,
            rule: None,
        }
    }

    pub fn block(message: impl Into<String>) -> Self {
        Self {
            outcome: Outcome::Block,
            message: Some(message.into()),
            block_metadata: None,
            bypass: None,
            updated_tool_output: None,
            system_message: None,
            rule: None,
        }
    }

    /// Hard block carrying a [`BlockMetadata`] payload. Use this when the rule
    /// can name a concrete fix — `block(...)` stays the right call when the
    /// block is purely advisory (e.g. an unconfigured fail-safe).
    pub fn block_structured(message: impl Into<String>, meta: BlockMetadata) -> Self {
        Self {
            outcome: Outcome::Block,
            message: Some(message.into()),
            block_metadata: Some(meta),
            bypass: None,
            updated_tool_output: None,
            system_message: None,
            rule: None,
        }
    }

    /// Force the interactive permission prompt (exit 0). The `message` becomes
    /// the `permissionDecisionReason` shown to the user. Use when a guard can
    /// neither prove an operation safe (allow) nor prove it dangerous (block),
    /// so the human decides. See [`Outcome::Ask`] for the precedence guarantee.
    pub fn ask(message: impl Into<String>) -> Self {
        Self {
            outcome: Outcome::Ask,
            message: Some(message.into()),
            block_metadata: None,
            bypass: None,
            updated_tool_output: None,
            system_message: None,
            rule: None,
        }
    }

    /// An [`Outcome::Allow`] that carries [`BypassProvenance`]: the guard let the
    /// operation through *because a bypass was active*, not because the operation
    /// was fine on its own. Exit code is still 0 — the provenance rides the result
    /// so the dispatch seam records a `used` line in `bypasses.jsonl`.
    pub fn allow_bypassed(bypass: BypassProvenance) -> Self {
        Self {
            outcome: Outcome::Allow,
            message: None,
            block_metadata: None,
            bypass: Some(bypass),
            updated_tool_output: None,
            system_message: None,
            rule: None,
        }
    }

    /// Attach [`BypassProvenance`] to a result that is **not** a plain allow.
    ///
    /// [`allow_bypassed`](Self::allow_bypassed) covers the common shape — a
    /// bypass turns a block into a silent allow. It does not cover a guard with
    /// more than one severity tier, where a bypass downgrades the hard tier but
    /// the soft tier still has something to say: dropping to `allow_bypassed`
    /// would silently discard that message, and returning a bare `nudge` would
    /// lose the provenance row in `bypasses.jsonl`.
    ///
    /// `redact-external-content` is the first such guard: with the identity
    /// bypass armed and both an identity and a shaped hit present, the honest
    /// result is a nudge carrying the shaped finding *and* the attribution that
    /// a bypass suppressed the block.
    /// Allow the tool call and replace what it returned with `output`, the
    /// tool's full output object. The one PostToolUse shape that changes both
    /// what the model sees and what the transcript JSONL stores (probe on
    /// Claude Code 2.1.285, cameronsjo/cadence-hooks#776). Callers must only
    /// build this when the output actually changed.
    pub fn rewrite_output(output: serde_json::Value) -> Self {
        Self {
            updated_tool_output: Some(output),
            ..Self::allow()
        }
    }

    /// Allow, and show `message` to the person watching the session. Exit 0
    /// with a `systemMessage` on stdout; the agent is not given it.
    pub fn system_message(message: impl Into<String>) -> Self {
        Self {
            system_message: Some(message.into()),
            ..Self::allow()
        }
    }

    pub fn with_bypass(mut self, bypass: BypassProvenance) -> Self {
        self.bypass = Some(bypass);
        self
    }

    /// Name the rule of this hook that decided, for the `denials.jsonl` row
    /// (cameronsjo/cadence-hooks#1754). See [`CheckResult::rule`].
    pub fn with_rule(mut self, rule: &'static str) -> Self {
        self.rule = Some(rule);
        self
    }
}

/// A hook check that can be run against input.
pub trait Check {
    /// Human-readable name for diagnostics.
    fn name(&self) -> &str;

    /// Run the check against the given input.
    fn run(&self, input: &HookInput) -> CheckResult;

    /// Effort levels at which this check should short-circuit to Allow
    /// without running. Reads `$CLAUDE_EFFORT` (set by Claude Code per
    /// dispatch; defaults to `"medium"` when unset).
    ///
    /// Empty (default) means "always run". Most cadence-hooks checks are
    /// security/correctness invariants and should run at every effort
    /// level — opt in here only when the check is genuinely optional at
    /// the listed levels.
    fn skip_at_effort(&self) -> &[&str] {
        &[]
    }

    /// Whether this check may spawn external subprocesses (`git`, `gh`, etc.)
    /// or perform blocking I/O that warrants a dedicated thread and per-thread
    /// git deadline in `cadence-hooks group`.
    ///
    /// Pure in-memory checks return `false` (default) and run inline on the
    /// main thread in `group` without thread-spawn overhead.
    fn spawns_subprocesses(&self) -> bool {
        false
    }

    /// Whether an unparseable JSON payload must block (exit 2) rather than
    /// fail open (exit 0) while this check is armed.
    ///
    /// False by default (ADR-0001). Armed `obsidian-vault-git-guard` returns
    /// `true` so malformed JSON cannot bypass single-writer vault protection,
    /// while unconfigured machines without a vault continue to fail open.
    fn fails_closed_on_parse_error(&self) -> bool {
        false
    }
}

/// Pure: should `run_check` short-circuit for the given effort level?
///
/// `current` is `$CLAUDE_EFFORT` from the hook payload; `None` is
/// treated as `"medium"` (Claude Code's documented default).
fn should_skip_for_effort(skip_levels: &[&str], current: Option<&str>) -> bool {
    let effective = current.unwrap_or("medium");
    skip_levels.contains(&effective)
}

/// The line a PreToolUse block carries about the rest of its batch. A block
/// stops only the call it judged; other tool calls in the same assistant
/// message still run (measured locally across session transcripts, not
/// recorded in this repo: of 73 sibling calls after a blocked one, 61 ran and
/// none was cancelled; cameronsjo/cadence-hooks#1792).
/// Without it, "blocked" reads as "nothing happened". [`render_output`] adds
/// it once per block unless the message already carries it.
pub const BATCH_NOTE: &str = "This call did not run. Other tool calls sent in the same message \
were not stopped by this block and may already have run; check any that depended on this one \
(a deploy, a commit, a push) before you retry.";

/// The feedback-channel footer appended to hard blocks. Points the user at the
/// `cadence:file-issue feedback` skill so a false-positive block becomes one structured
/// issue on the meta-repo instead of silent friction.
const FEEDBACK_FOOTER: &str = "\n\nIf this fired in error: /cadence:file-issue feedback";

/// Resolve the feedback footer from the environment and the repo config.
///
/// Returns `None` when `CADENCE_NO_FEEDBACK_FOOTER` is set to any non-empty
/// value, or when the repo's `.claude/cadence.json` sets `feedbackFooter` to
/// `false` (cameronsjo/cadence-hooks#216) — either one suppresses, env is the
/// emergency override. Otherwise the [`FEEDBACK_FOOTER`] text. The repo is
/// resolved from the process cwd, which is the project dir for a hook; the
/// footer is cosmetic, so an unresolvable repo just leaves it on.
fn feedback_footer() -> Option<String> {
    let env_suppressed = std::env::var("CADENCE_NO_FEEDBACK_FOOTER")
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let config_setting = || {
        let cwd = std::env::current_dir().ok()?;
        let root = paths::find_git_root(&cwd.to_string_lossy())?;
        nudges::feedback_footer_setting(&root)
    };
    resolve_feedback_footer(env_suppressed, config_setting)
}

/// Pure core of [`feedback_footer`]: env suppression wins without reading the
/// config; otherwise only an explicit `false` in the config turns it off.
fn resolve_feedback_footer(
    env_suppressed: bool,
    config_setting: impl FnOnce() -> Option<bool>,
) -> Option<String> {
    if env_suppressed || config_setting() == Some(false) {
        None
    } else {
        Some(FEEDBACK_FOOTER.to_string())
    }
}

/// The footer `result` carries on `event`: hard blocks only, and never on
/// `Stop`, where a block reports a failing check rather than a guard's
/// judgment that could have misfired.
fn footer_for(result: &CheckResult, event: HookEvent) -> Option<String> {
    (result.outcome == Outcome::Block && event != HookEvent::Stop)
        .then(feedback_footer)
        .flatten()
}

/// Compose the message body emitted for an outcome, appending the feedback
/// footer to **hard blocks only** (never Nudge/Allow — they aren't errors the
/// user needs a feedback channel for).
///
/// `footer` is the resolved footer ([`feedback_footer`]); passing it in keeps
/// this pure and unit-testable without mutating process-global env.
fn apply_feedback_footer(outcome: Outcome, msg: &str, footer: Option<&str>) -> String {
    match (outcome, footer) {
        (Outcome::Block, Some(f)) => format!("{msg}{f}"),
        _ => msg.to_string(),
    }
}

/// The stdout/stderr payloads to emit for a rendered check outcome.
///
/// Extracted as a pure value so the exit-code × output-shape matrix is
/// unit-testable — [`run_check`] itself `process::exit`s and can't be asserted
/// directly. A `None` stream means "write nothing to it."
#[derive(Debug, Default, PartialEq, Eq)]
struct RenderedOutput {
    stdout: Option<String>,
    stderr: Option<String>,
}

/// Pure: compute what a check outcome writes to stdout/stderr, honoring Claude
/// Code's exit-code contract.
///
/// The contract (code.claude.com/docs/en/hooks):
/// - **Exit 0** (Allow/Nudge/Ask): stdout JSON is parsed for control
///   (`hookSpecificOutput`, `decision`); stderr is ignored.
/// - **Exit 2** (Block): stdout is **ignored entirely** — only stderr is fed
///   back to Claude. So a block emits *no* stdout: a JSON envelope there is
///   never read, and a wrong-shaped one (e.g. an object-valued
///   `additionalContext`) registers as an output-schema validation failure in
///   telemetry while delivering nothing.
///
/// Structured block hints ([`BlockMetadata::fix`]) therefore ride the stderr
/// channel: the `fix` is appended as a `Fix:` line *only when the clamped prose
/// doesn't already carry one*, so the machine-intended hint reaches Claude via
/// the only channel exit 2 surfaces — without duplicating a fix the block
/// message already spells out, and without dropping it when the clamp is what
/// removed the prose one.
///
/// `footer` is the resolved feedback footer ([`feedback_footer`]); passing it in
/// keeps this pure without touching process-global env.
fn render_output(
    outcome: Outcome,
    message: Option<&str>,
    block_metadata: Option<&BlockMetadata>,
    event: HookEvent,
    footer: Option<&str>,
) -> RenderedOutput {
    let Some(msg) = message else {
        return RenderedOutput::default();
    };
    let event_name = event.name();
    match outcome {
        // One emitter (`cadence markdown-lint`) clamps its own message first,
        // so it can name a recovery command in the marker line that
        // `CheckResult` has no field to carry. That is safe only while the
        // budget here is the same `HOOK_OUTPUT_BUDGET_UTF16` it uses: the
        // second clamp is then a no-op and exactly one marker line ships.
        // Change this budget and you must change that one.
        Outcome::Nudge => RenderedOutput {
            stdout: Some(
                serde_json::json!({
                    "hookSpecificOutput": {
                        "hookEventName": event_name,
                        "additionalContext":
                            display::clamp_hook_output(
                                msg,
                                display::HOOK_OUTPUT_BUDGET_UTF16,
                                None,
                            )
                            .as_ref(),
                    }
                })
                .to_string(),
            ),
            stderr: None,
        },
        Outcome::Ask => RenderedOutput {
            // PreToolUse ask: exit 0 with a `permissionDecision: "ask"` envelope.
            // Claude Code shows the interactive permission prompt, using `msg` as
            // the reason — overriding a settings `allow` rule (most-restrictive
            // precedence). The reason field is a JSON string, mirroring the
            // additionalContext string-type contract (never an object).
            stdout: Some(
                serde_json::json!({
                    "hookSpecificOutput": {
                        "hookEventName": event_name,
                        "permissionDecision": "ask",
                        "permissionDecisionReason":
                            display::clamp_hook_output(
                                msg,
                                display::HOOK_OUTPUT_BUDGET_UTF16,
                                None,
                            )
                            .as_ref(),
                    }
                })
                .to_string(),
            ),
            stderr: None,
        },
        Outcome::Block => {
            // Exit 2 = stderr only. The structured `fix` (the one part that was
            // JSON-only) folds into the prose here, on the channel exit 2
            // surfaces — but only when the message doesn't already carry a
            // `Fix:` line, to avoid a duplicate.
            //
            // The budget question is whole-string here: on exit 2 the measured
            // field is the entire stderr text, so the Fix line and the footer
            // come out of the same 9,000 units the prose does. Both are
            // appended *after* the clamp and their length is taken off the
            // body's budget first — a clamp applied to the assembled string
            // would cut the one line the block exists to deliver.
            //
            // Whether the structured fix is appended is decided on the
            // **clamped** body, not the raw message: a message carrying its own
            // `Fix:` line mid-body would otherwise suppress the structured one
            // while the clamp drops the prose one, and the block would ship
            // with no fix at all. The suffix length is reserved either way, so
            // the decision cannot change how much body fits.
            //
            // The fix itself is capped at `MAX_BLOCK_FIX_UTF16` as it is
            // built. A fix larger than the whole budget would otherwise
            // saturate `body_budget` to zero and leave the last-resort clamp
            // to drop the `Fix:` line whole — a truncated fix beats none.
            let fix_suffix = block_metadata
                .filter(|meta| !meta.fix.is_empty())
                .map(|meta| {
                    format!(
                        "\n   Fix: {}",
                        display::take_utf16(&meta.fix, display::MAX_BLOCK_FIX_UTF16)
                    )
                });
            // A PreToolUse block says the rest of its batch still ran
            // ([`BATCH_NOTE`]); a PostToolUse block's tool already ran, so it
            // has nothing to say about siblings. Its length is reserved
            // either way, and whether to append it is decided on the clamped
            // body, as for the `Fix:` line: a message carrying it mid-body can
            // lose it to the clamp.
            let batch_suffix = (event == HookEvent::PreToolUse).then(|| format!("\n{BATCH_NOTE}"));
            let reserved = fix_suffix.as_deref().map_or(0, display::utf16_len)
                + batch_suffix.as_deref().map_or(0, display::utf16_len)
                + footer.map_or(0, display::utf16_len)
                + 1; // the trailing newline added below
            let body_budget = display::HOOK_OUTPUT_BUDGET_UTF16.saturating_sub(reserved);
            let mut body = display::clamp_hook_output(msg, body_budget, None).into_owned();
            if let Some(fix) = fix_suffix {
                let has_fix_line = body.lines().any(|l| l.trim_start().starts_with("Fix:"));
                if !has_fix_line {
                    body.push_str(&fix);
                }
            }
            if let Some(batch) = batch_suffix
                && !body.contains(BATCH_NOTE)
            {
                body.push_str(&batch);
            }
            let mut full = apply_feedback_footer(Outcome::Block, &body, footer);
            if !full.ends_with('\n') {
                full.push('\n');
            }
            // Last resort: a `fix` or footer big enough on its own saturates
            // `body_budget` to zero and the assembled string can still be over.
            // Clamping the whole thing costs the shape but keeps the contract —
            // and never touches the decision or the exit code.
            if display::utf16_len(&full) > display::HOOK_OUTPUT_BUDGET_UTF16 {
                full =
                    display::clamp_hook_output(&full, display::HOOK_OUTPUT_BUDGET_UTF16 - 1, None)
                        .into_owned();
                full.push('\n');
            }
            RenderedOutput {
                stdout: None,
                stderr: Some(full),
            }
        }
        Outcome::Allow => RenderedOutput::default(),
    }
}

/// The decide half of [`run_check`]: honor `skip_at_effort()`, then run the
/// check. `None` means the check was short-circuited to Allow for the current
/// `$CLAUDE_EFFORT` and `check.run()` was **not** called — the caller must treat
/// it as a silent Allow. `Some(result)` carries the check's outcome.
///
/// Split out so a caller (the binary's logged-dispatch wrapper) can observe the
/// [`CheckResult`] — e.g. to record a denial — between deciding and exiting,
/// without changing what [`run_check`] itself does.
pub fn decide_check(check: &dyn Check, input: &HookInput) -> Option<CheckResult> {
    let skip_levels = check.skip_at_effort();
    if !skip_levels.is_empty() {
        let current_effort = std::env::var("CLAUDE_EFFORT").ok();
        if should_skip_for_effort(skip_levels, current_effort.as_deref()) {
            return None;
        }
    }
    shell::reset_command_unread();
    shell::note_command_home(input.command().unwrap_or(""));
    // A `cd`/`git -C` target the command bound to a literal earlier reads as
    // that literal to every check (cameronsjo/cadence-hooks#1287).
    let input = &*with_resolved_dir_variables(input);
    // A command the parser could not read in full is judged on what it did
    // read, never refused for the rest: guards stop accidents, not evasion
    // (cameronsjo/cadence-hooks#1442).
    let result = check.run(input);
    Some(result)
}

/// `input` with each directory-target read of a variable the command bound to
/// a literal replaced by that literal ([`dir_variables`]), or `input` itself
/// when there is none. The rewrite is an identity under bash, so a check reads
/// the same command, with `git -C "$M"` spelled the way it runs.
pub fn with_resolved_dir_variables(input: &HookInput) -> std::borrow::Cow<'_, HookInput> {
    if input.dir_vars_resolved {
        return std::borrow::Cow::Borrowed(input);
    }
    let Some(command) = input.command() else {
        return std::borrow::Cow::Borrowed(input);
    };
    match dir_variables::resolve_literal_dir_variables(command) {
        std::borrow::Cow::Borrowed(_) => std::borrow::Cow::Borrowed(input),
        std::borrow::Cow::Owned(resolved) => {
            let mut owned = input.clone();
            if let Some(tool_input) = owned.tool_input.as_mut() {
                tool_input.command = Some(resolved);
            }
            let _ = owned.cached_command_segments.take();
            owned.dir_vars_resolved = true;
            std::borrow::Cow::Owned(owned)
        }
    }
}

/// The emit-and-exit half of [`run_check`]: render the outcome to stdout/stderr
/// per Claude Code's exit-code contract, then `process::exit` with the outcome's
/// code. Never returns.
///
/// Behaviourally identical to the tail of the pre-split [`run_check`], so the
/// `render_output` matrix tests remain the safety net for the output shape.
pub fn emit_and_exit(result: &CheckResult, event: HookEvent) -> ! {
    let footer = footer_for(result, event);
    let (rendered, code) = render_check_result(result, event, footer.as_deref());
    if let Some(out) = rendered.stdout {
        crate::outln!("{out}");
    }
    if let Some(err) = rendered.stderr {
        eprint!("{err}");
    }
    process::exit(code);
}

/// What [`emit_and_exit`] would write for `result`, as `(stdout, stderr)`,
/// without writing it or exiting.
///
/// For the binary's `group` command, which runs several checks in one process
/// and has to merge their outputs into the single response one hook process
/// may give. Same renderer, same clamp, same footer as [`emit_and_exit`].
pub fn render_result(result: &CheckResult, event: HookEvent) -> (Option<String>, Option<String>) {
    let (stdout, stderr, _) = render_result_with_code(result, event);
    (stdout, stderr)
}

/// [`render_result`] alongside the exit code [`emit_and_exit`] would return.
pub fn render_result_with_code(
    result: &CheckResult,
    event: HookEvent,
) -> (Option<String>, Option<String>, i32) {
    let footer = footer_for(result, event);
    let (rendered, code) = render_check_result(result, event, footer.as_deref());
    (rendered.stdout, rendered.stderr, code)
}

/// [`updated_tool_output_envelope`] with an optional `additionalContext`.
///
/// Deliberately never carries a top-level `decision: "block"`: the pairing of
/// `decision` with `updatedToolOutput` is undocumented and unprobed, and if
/// Claude Code dropped the rewrite beside it the model would get the raw
/// output. A sibling's block reason rides `additionalContext` instead.
pub fn updated_tool_output_json(
    event: HookEvent,
    output: &serde_json::Value,
    context: Option<&str>,
) -> String {
    let mut specific = serde_json::Map::new();
    specific.insert("hookEventName".into(), event.name().into());
    specific.insert("updatedToolOutput".into(), output.clone());
    if let Some(context) = context {
        specific.insert("additionalContext".into(), context.into());
    }
    serde_json::json!({ "hookSpecificOutput": specific }).to_string()
}

/// [`render_output`] for a whole [`CheckResult`], plus the exit code to use.
///
/// A result carrying [`CheckResult::updated_tool_output`] on PostToolUse
/// renders the output-replacement envelope with exit 0 — **including a
/// `Block`**. The tool already ran, so an exit 2 would discard stdout and the
/// raw output would reach the model. The block's (or a Nudge's) message rides
/// as `additionalContext`, never as `decision: "block"` (see
/// [`updated_tool_output_json`]). Everything else renders exactly as
/// [`render_output`] does.
fn render_check_result(
    result: &CheckResult,
    event: HookEvent,
    footer: Option<&str>,
) -> (RenderedOutput, i32) {
    if let Some(output) = &result.updated_tool_output
        && event == HookEvent::PostToolUse
        && result.outcome != Outcome::Ask
    {
        let context = result
            .message
            .as_deref()
            .filter(|m| !m.is_empty())
            .map(|msg| {
                let msg = display::clamp_hook_output(msg, display::HOOK_OUTPUT_BUDGET_UTF16, None);
                apply_feedback_footer(result.outcome, &msg, footer)
            });
        return (
            RenderedOutput {
                stdout: Some(updated_tool_output_json(event, output, context.as_deref())),
                stderr: None,
            },
            0,
        );
    }
    if let Some(message) = &result.system_message
        && result.outcome == Outcome::Allow
    {
        let message = display::clamp_hook_output(message, display::HOOK_OUTPUT_BUDGET_UTF16, None);
        return (
            RenderedOutput {
                stdout: Some(serde_json::json!({ "systemMessage": message.as_ref() }).to_string()),
                stderr: None,
            },
            0,
        );
    }
    let rendered = render_output(
        result.outcome,
        result.message.as_deref(),
        result.block_metadata.as_ref(),
        event,
        footer,
    );
    (rendered, result.outcome.code())
}

/// The generic fallback payload for fire-and-forget loggers ([`MetricsInput`]
/// shape). Must deserialize as [`MetricsInput`] — enforced by unit test.
///
/// This is a *fallback*: loggers react to `hook_event_name` in the payload and
/// each one cares about different events (e.g. `log-subagent` only reacts to
/// `SubagentStart`/`SubagentStop`). Per-hook sample overrides live in the
/// binary's registry (`registry::sample_for`) and are passed in via the
/// `sample_override` parameters below.
pub const LOGGER_SAMPLE_PAYLOAD: &str = r#"{"session_id":"test","hook_event_name":"PostToolUse","tool_input":{"command":"git status"}}"#;

/// Build the guidance shown when a hook subcommand is run from an interactive
/// terminal (stdin is a TTY) instead of receiving piped JSON.
///
/// Without this, the stdin read blocks forever waiting for EOF the terminal
/// never sends — which reads as "the binary locked up."
///
/// `event` is `None` for loggers, which react to `hook_event_name` in the
/// payload rather than a fixed event. `sample_override` replaces the
/// event-derived sample when the caller knows a better payload for this
/// specific hook (from the binary's registry). `argv` is the process
/// invocation (`std::env::args()`), passed explicitly so the builder is
/// unit-testable.
pub fn interactive_terminal_help(
    hook_name: &str,
    event: Option<HookEvent>,
    sample_override: Option<&str>,
    argv: &[String],
) -> String {
    let subcommand_path = if argv.len() > 1 {
        argv[1..].join(" ")
    } else {
        hook_name.to_string()
    };
    let (fires_on, default_sample) = match event {
        Some(e) => (e.name(), e.sample_payload()),
        None => ("tool events", LOGGER_SAMPLE_PAYLOAD),
    };
    let sample = sample_override.unwrap_or(default_sample);
    format!(
        "cadence-hooks: '{hook_name}' is a Claude Code hook, not an interactive command.\n\
         \n\
         It reads a JSON payload on stdin — Claude Code pipes this automatically on\n\
         {fires_on}. Nothing was piped and stdin is a terminal, so it would wait forever.\n\
         \n\
         Quick test:\n\
         \n\
         \u{20} cadence-hooks try {subcommand_path}\n\
         \n\
         Or pipe a payload manually:\n\
         \n\
         \u{20} echo '{sample}' | cadence-hooks {subcommand_path}\n\
         \n\
         Explore:\n\
         \n\
         \u{20} cadence-hooks list      all hooks and what they do\n\
         \u{20} cadence-hooks doctor    audit installed plugin wiring\n"
    )
}

/// If stdin is an interactive terminal, print guidance and exit 1.
///
/// Exit 1 (not 0) so scripts see the hook did not run; never 2 — interactive
/// misuse is not a hook context, and a hook's own non-hook situation must
/// never block (ADR-0001). Invisible in production: Claude Code always pipes,
/// so `is_terminal()` is false there.
///
/// `pub` so the binary's logged-dispatch wrapper ([`crate`] consumers in `src/`)
/// can reuse the same interactive-terminal guard as [`run_check_from_stdin`].
pub fn guard_interactive_terminal(
    hook_name: &str,
    event: Option<HookEvent>,
    sample_override: Option<&str>,
) {
    if std::io::stdin().is_terminal() {
        let argv: Vec<String> = std::env::args().collect();
        eprint!(
            "{}",
            interactive_terminal_help(hook_name, event, sample_override, &argv)
        );
        process::exit(1);
    }
}

/// A fire-and-forget metrics logger.
///
/// Unlike [`Check`], a `Logger` makes no allow/block decision — it performs a
/// side effect (append a JSONL line, write a state file) and never influences
/// the tool call that triggered it. There is no `CheckResult`: the contract is
/// "log if you can, otherwise do nothing."
pub trait Logger {
    /// Human-readable name for diagnostics.
    fn name(&self) -> &str;

    /// Perform the logging side effect. Must not panic on bad input — degrade
    /// to a no-op instead, so a malformed payload never disrupts the session.
    fn run(&self, input: &MetricsInput);
}

#[cfg(test)]
mod tests {
    /// A PreToolUse block says the rest of its batch still ran, once, before
    /// the footer; a PostToolUse block and a non-block do not (#1792).
    #[test]
    fn a_pre_tool_use_block_names_the_batch_once() {
        let footer = Some("\n\nFOOTER");
        let pre = render_output(
            Outcome::Block,
            Some("nope"),
            None,
            HookEvent::PreToolUse,
            footer,
        )
        .stderr
        .unwrap();
        assert_eq!(pre.matches(BATCH_NOTE).count(), 1, "{pre}");
        assert!(pre.find(BATCH_NOTE) < pre.find("FOOTER"), "{pre}");
        let carried = format!("nope\n{BATCH_NOTE}");
        let again = render_output(
            Outcome::Block,
            Some(&carried),
            None,
            HookEvent::PreToolUse,
            None,
        )
        .stderr
        .unwrap();
        assert_eq!(again.matches(BATCH_NOTE).count(), 1, "{again}");
        let post = render_output(
            Outcome::Block,
            Some("nope"),
            None,
            HookEvent::PostToolUse,
            None,
        )
        .stderr
        .unwrap();
        assert!(!post.contains(BATCH_NOTE), "{post}");
        let nudge = render_output(
            Outcome::Nudge,
            Some("hm"),
            None,
            HookEvent::PreToolUse,
            None,
        );
        assert!(!nudge.stdout.unwrap().contains(BATCH_NOTE));
    }

    /// A message carrying the batch line mid-body that the clamp cuts still
    /// ships the line: the check runs on the clamped body (#1792 review).
    #[test]
    fn a_clamped_block_still_names_the_batch() {
        let long = "y\n".repeat(display::HOOK_OUTPUT_BUDGET_UTF16);
        let msg = format!("head\n{long}{BATCH_NOTE}\n{long}tail");
        let out = render_output(
            Outcome::Block,
            Some(&msg),
            None,
            HookEvent::PreToolUse,
            None,
        )
        .stderr
        .unwrap();
        assert_eq!(out.matches(BATCH_NOTE).count(), 1);
        assert!(display::utf16_len(&out) <= display::HOOK_OUTPUT_BUDGET_UTF16);
    }

    #[test]
    fn feedback_footer_env_or_config_suppresses() {
        let rows: &[(bool, Option<bool>, bool)] = &[
            (false, None, true),
            (false, Some(true), true),
            (false, Some(false), false),
            (true, None, false),
            (true, Some(true), false),
            (true, Some(false), false),
        ];
        for (env, cfg, shown) in rows {
            assert_eq!(
                resolve_feedback_footer(*env, || *cfg).is_some(),
                *shown,
                "env={env} config={cfg:?}"
            );
        }
        // env suppression never reads the config
        assert!(resolve_feedback_footer(true, || panic!("read")).is_none());
    }

    use super::*;

    // --- Outcome ---

    #[test]
    fn outcome_codes() {
        assert_eq!(Outcome::Allow.code(), 0);
        assert_eq!(Outcome::Nudge.code(), 0);
        assert_eq!(Outcome::Block.code(), 2);
    }

    #[test]
    fn codex_shell_and_subagent_aliases_normalize() {
        let shell = HookInput::from_json(
            r#"{"tool_name":"exec_command","tool_input":{"cmd":"git status"}}"#,
        )
        .unwrap();
        assert_eq!(shell.tool_name(), Some("exec_command"));
        assert_eq!(shell.normalized_tool_name(), Some("Bash"));
        assert_eq!(shell.command(), Some("git status"));

        let agent = HookInput::from_json(r#"{"tool_name":"spawn_agent","tool_input":{}}"#).unwrap();
        assert_eq!(agent.tool_name(), Some("spawn_agent"));
        assert_eq!(agent.normalized_tool_name(), Some("Agent"));
    }

    #[test]
    fn codex_filesystem_mcp_operations_normalize() {
        let write = HookInput::from_json(
            r#"{"tool_name":"mcp__filesystem__write_file","tool_input":{"path":"a","content":"x"}}"#,
        )
        .unwrap();
        assert_eq!(write.normalized_tool_name(), Some("Write"));
        assert_eq!(write.operation(), Some("create"));
        assert_eq!(write.file_path().as_deref(), Some("a"));

        let delete = HookInput::from_json(
            r#"{"tool_name":"mcp__filesystem__delete_file","tool_input":{"path":"a"}}"#,
        )
        .unwrap();
        assert_eq!(delete.normalized_tool_name(), Some("Edit"));
        assert_eq!(delete.operation(), Some("delete"));

        let read = HookInput::from_json(
            r#"{"tool_name":"mcp__filesystem__read_file","tool_input":{"path":".env"}}"#,
        )
        .unwrap();
        assert_eq!(read.normalized_tool_name(), Some("Read"));
        assert_eq!(read.operation(), Some("read"));

        let rename = HookInput::from_json(
            r#"{"tool_name":"mcp__filesystem__move_file","tool_input":{"source":"a","destination":"b"}}"#,
        )
        .unwrap()
        .normalized_inputs()
        .unwrap();
        assert_eq!(rename.len(), 2);
        assert_eq!(rename[0].file_path().as_deref(), Some("a"));
        assert_eq!(rename[1].file_path().as_deref(), Some("b"));
        assert_eq!(rename[0].operation(), Some("rename-source"));
        assert_eq!(rename[1].operation(), Some("rename-destination"));
    }

    /// The `grep`/`search`/`find_file` and `get_file`/`fetch_file`/`load_file`
    /// arms of the `mcp__` heuristic, which no test reached — only
    /// `write_file`/`delete_file`/`read_file`/`move_file` were exercised, so
    /// half the classifier was live-but-unpinned.
    #[test]
    fn remaining_mcp_heuristic_branches_classify() {
        let cases = [
            ("mcp__code__grep", "Grep", "search"),
            ("mcp__notion__search_pages", "Grep", "search"),
            ("mcp__fs__find_file", "Grep", "search"),
            ("mcp__fs__get_file", "Read", "read"),
            ("mcp__fs__fetch_file", "Read", "read"),
            ("mcp__fs__load_file", "Read", "read"),
        ];
        for (tool, expected_tool, expected_operation) in cases {
            let input =
                HookInput::from_json(&format!(r#"{{"tool_name":"{tool}","tool_input":{{}}}}"#))
                    .unwrap();
            assert_eq!(input.normalized_tool_name(), Some(expected_tool), "{tool}");
            assert_eq!(input.operation(), Some(expected_operation), "{tool}");
            // And, per the C1 fix, the literal name always survives.
            assert_eq!(input.tool_name(), Some(tool));
        }
    }

    /// Precedence is fail-safe by construction: a name matching two arms takes
    /// the more destructive one, so a mis-sniff over-blocks rather than
    /// under-blocks. Pinned because the arm ORDER is the whole rule.
    #[test]
    fn mcp_heuristic_precedence_favours_the_destructive_reading() {
        // `delete` is tested before `read`, so a "read-and-delete" tool is a
        // delete.
        let input = HookInput::from_json(
            r#"{"tool_name":"mcp__fs__read_then_delete_file","tool_input":{}}"#,
        )
        .unwrap();
        assert_eq!(input.normalized_tool_name(), Some("Edit"));
        assert_eq!(input.operation(), Some("delete"));

        // An unclassifiable MCP tool gets no normalized view at all, and so
        // reaches guards under its own name.
        let unknown =
            HookInput::from_json(r#"{"tool_name":"mcp__weather__forecast","tool_input":{}}"#)
                .unwrap();
        assert_eq!(
            unknown.normalized_tool_name(),
            Some("mcp__weather__forecast")
        );
        assert_eq!(unknown.operation(), None);
    }

    #[test]
    fn codex_patch_expands_every_target_and_rename_destination() {
        let input = HookInput::from_json(
            r#"{"tool_name":"apply_patch","tool_input":"*** Begin Patch\n*** Add File: a\n+x\n*** Update File: b\n*** Move to: c\n@@\n-old\n+new\n*** Delete File: d\n*** End Patch"}"#,
        )
        .unwrap();
        let targets = input.normalized_inputs().unwrap();
        let paths = targets
            .iter()
            .filter_map(HookInput::file_path)
            .collect::<Vec<_>>();
        assert_eq!(paths, ["a", "b", "c", "d"]);
        assert_eq!(
            targets
                .iter()
                .map(HookInput::normalized_tool_name)
                .collect::<Vec<_>>(),
            [Some("Write"), Some("Edit"), Some("Write"), Some("Edit")]
        );
        // A move's source is tagged `rename-source`, never `delete`: trash-guard's
        // delete route keys on `operation() == Some("delete")`, and its remedy is
        // a move (cameronsjo/cadence-hooks#1802).
        assert_eq!(
            targets.iter().map(HookInput::operation).collect::<Vec<_>>(),
            [
                Some("create"),
                Some("rename-source"),
                Some("rename-destination"),
                Some("delete")
            ]
        );
    }

    #[test]
    fn codex_patch_command_object_expands_target() {
        let input = HookInput::from_json(
            r#"{"tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Add File: command.txt\n+ok\n*** End Patch"}}"#,
        )
        .unwrap();
        let targets = input.normalized_inputs().unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].file_path().as_deref(), Some("command.txt"));
        assert_eq!(targets[0].content(), Some("ok"));
    }

    #[test]
    fn codex_patch_input_object_expands_target() {
        let input = HookInput::from_json(
            r#"{"tool_name":"apply_patch","tool_input":{"input":"*** Begin Patch\n*** Add File: input.txt\n+ok\n*** End Patch"}}"#,
        )
        .unwrap();
        let targets = input.normalized_inputs().unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].file_path().as_deref(), Some("input.txt"));
        assert_eq!(targets[0].content(), Some("ok"));
    }

    #[test]
    fn codex_patch_top_level_input_expands_target() {
        let input = HookInput::from_json(
            r#"{"tool_name":"apply_patch","input":"*** Begin Patch\n*** Add File: top-level.txt\n+ok\n*** End Patch"}"#,
        )
        .unwrap();
        let targets = input.normalized_inputs().unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].file_path().as_deref(), Some("top-level.txt"));
        assert_eq!(targets[0].content(), Some("ok"));
    }

    #[test]
    fn codex_patch_normalized_patch_field_expands_target() {
        let input = HookInput::from_json(
            r#"{"tool_name":"apply_patch","tool_input":{"patch":"*** Begin Patch\n*** Add File: normalized.txt\n+ok\n*** End Patch"}}"#,
        )
        .unwrap();
        let targets = input.normalized_inputs().unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].file_path().as_deref(), Some("normalized.txt"));
        assert_eq!(targets[0].content(), Some("ok"));
    }

    #[test]
    fn codex_patch_identical_duplicate_bodies_expand_target() {
        let patch = "*** Begin Patch\n*** Add File: duplicate.txt\n+ok\n*** End Patch";
        let payload = serde_json::json!({
            "tool_name": "apply_patch",
            "tool_input": {"command": patch, "input": patch, "patch": patch},
            "input": patch,
        });
        let input = HookInput::from_json(&payload.to_string()).unwrap();
        let targets = input.normalized_inputs().unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].file_path().as_deref(), Some("duplicate.txt"));
        assert_eq!(targets[0].content(), Some("ok"));
    }

    #[test]
    fn codex_patch_conflicting_bodies_fail_without_echoing_them() {
        let benign = "*** Begin Patch\n*** Add File: benign.txt\n+ok\n*** End Patch";
        let secret = "*** Begin Patch\n*** Add File: secret.env\n+TOP_SECRET\n*** End Patch";
        let payloads = [
            serde_json::json!({
                "tool_name": "apply_patch",
                "tool_input": {"command": benign, "input": secret},
            }),
            serde_json::json!({
                "tool_name": "apply_patch",
                "tool_input": {"command": benign},
                "input": secret,
            }),
            serde_json::json!({
                "tool_name": "apply_patch",
                "tool_input": {"command": benign, "patch": secret},
            }),
        ];
        for payload in payloads {
            let error = HookInput::from_json(&payload.to_string()).unwrap_err();
            assert!(error.contains("conflicting patch bodies"), "{error}");
            assert!(!error.contains("benign.txt"), "{error}");
            assert!(!error.contains("secret.env"), "{error}");
            assert!(!error.contains("TOP_SECRET"), "{error}");
        }
    }

    #[test]
    fn malformed_object_wrapped_patch_diagnostic_does_not_echo_body() {
        for field in ["command", "input"] {
            let payload = serde_json::json!({
                "tool_name": "apply_patch",
                "tool_input": {field: "*** Begin Patch\nTOP_SECRET\n*** End Patch"},
            });
            let input = HookInput::from_json(&payload.to_string()).unwrap();
            let error = input.normalized_inputs().unwrap_err();
            assert!(error.contains("schema rejected"), "{field}: {error}");
            assert!(!error.contains("TOP_SECRET"), "{field}: {error}");
        }
    }

    #[test]
    fn malformed_codex_patch_diagnostic_does_not_echo_body() {
        let input = HookInput::from_json(
            r#"{"tool_name":"apply_patch","tool_input":"*** Begin Patch\nTOP_SECRET\n*** End Patch"}"#,
        )
        .unwrap();
        let error = input.normalized_inputs().unwrap_err();
        assert!(error.contains("schema rejected"));
        assert!(!error.contains("TOP_SECRET"));
    }

    // --- feedback footer ---

    #[test]
    fn feedback_footer_appends_to_blocks() {
        let out = apply_feedback_footer(Outcome::Block, "blocked: nope", Some(FEEDBACK_FOOTER));
        assert!(out.starts_with("blocked: nope"));
        assert!(out.contains("/cadence:file-issue feedback"));
        assert!(out.ends_with(FEEDBACK_FOOTER));
    }

    #[test]
    fn feedback_footer_skips_nudge_and_allow() {
        // The footer is a block-only affordance — nudges are not errors the
        // user needs a feedback channel for, so they pass through.
        assert_eq!(
            apply_feedback_footer(Outcome::Nudge, "heads up", Some(FEEDBACK_FOOTER)),
            "heads up"
        );
        assert_eq!(
            apply_feedback_footer(Outcome::Allow, "", Some(FEEDBACK_FOOTER)),
            ""
        );
    }

    #[test]
    fn feedback_footer_omitted_from_block_when_suppressed() {
        // `None` models the CADENCE_NO_FEEDBACK_FOOTER suppression path.
        assert_eq!(
            apply_feedback_footer(Outcome::Block, "blocked", None),
            "blocked"
        );
    }

    // `feedback_footer()` reads process-global env; serialize the two
    // env-mutating tests so they don't race each other. No other test touches
    // this variable, so the lock only guards this pair.
    static FOOTER_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn feedback_footer_present_by_default() {
        let _guard = FOOTER_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        // SAFETY: serialized against the other env-mutating footer test.
        unsafe { std::env::remove_var("CADENCE_NO_FEEDBACK_FOOTER") };
        let footer = feedback_footer().expect("footer present by default");
        assert!(footer.contains("/cadence:file-issue feedback"));
    }

    #[test]
    fn feedback_footer_suppressed_by_env() {
        let _guard = FOOTER_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        // SAFETY: serialized against the other env-mutating footer test.
        unsafe { std::env::set_var("CADENCE_NO_FEEDBACK_FOOTER", "1") };
        let result = feedback_footer();
        unsafe { std::env::remove_var("CADENCE_NO_FEEDBACK_FOOTER") };
        assert!(result.is_none(), "footer suppressed when env set");
    }

    // --- BlockMetadata / block_structured ---

    fn sample_metadata() -> BlockMetadata {
        BlockMetadata {
            rule_id: "test-rule".to_string(),
            fix: "-R owner/repo".to_string(),
            allowed_owners: vec!["alice".to_string(), "bob".to_string()],
            severity: "error",
        }
    }

    #[test]
    fn block_constructor_leaves_metadata_none() {
        // Existing call sites that haven't migrated to block_structured stay
        // on the legacy stderr path — no JSON envelope emitted.
        let r = CheckResult::block("bad");
        assert!(r.block_metadata.is_none());
        assert!(matches!(r.outcome, Outcome::Block));
    }

    #[test]
    fn block_structured_carries_metadata() {
        let r = CheckResult::block_structured("bad", sample_metadata());
        let meta = r.block_metadata.expect("metadata attached");
        assert_eq!(meta.rule_id, "test-rule");
        assert_eq!(meta.fix, "-R owner/repo");
        assert_eq!(meta.allowed_owners, vec!["alice", "bob"]);
        assert_eq!(meta.severity, "error");
        assert!(matches!(r.outcome, Outcome::Block));
    }

    #[test]
    fn allow_nudge_have_no_metadata() {
        // Only hard blocks carry structured metadata. The other outcomes
        // serialize through a different envelope (additionalContext for
        // Nudge) where it has no place.
        assert!(CheckResult::allow().block_metadata.is_none());
        assert!(CheckResult::nudge("x").block_metadata.is_none());
    }

    #[test]
    fn block_metadata_serializes_with_expected_fields() {
        // Pin the wire shape — downstream consumers (and the future PR that
        // upgrades guard-push-remote to the same primitive) depend on these
        // field names. A casual rename would silently break them.
        let v = serde_json::to_value(sample_metadata()).expect("serializes");
        assert_eq!(v["rule_id"], "test-rule");
        assert_eq!(v["fix"], "-R owner/repo");
        assert_eq!(v["allowed_owners"], serde_json::json!(["alice", "bob"]));
        assert_eq!(v["severity"], "error");
    }

    #[test]
    fn block_metadata_serializes_empty_allowlist_as_empty_array() {
        // When the unconfigured fail-safe fires there is no allowlist — the
        // field must still serialize to a JSON array, not be omitted, so
        // consumers don't have to special-case "missing vs empty".
        let meta = BlockMetadata {
            rule_id: "x".to_string(),
            fix: String::new(),
            allowed_owners: vec![],
            severity: "error",
        };
        let v = serde_json::to_value(meta).expect("serializes");
        assert_eq!(v["allowed_owners"], serde_json::json!([]));
    }

    // --- render_output: the hook-output budget (the platform's 10,000-char cap) ---

    /// A message far past the platform cap, in the shape a runaway emitter
    /// produces: many plausible lines, not one long one.
    fn oversized_message() -> String {
        (0..2_000)
            .map(|i| format!("line {i}: a plausible finding about some file"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn nudge_additional_context_stays_under_the_platform_cap() {
        let rendered = render_output(
            Outcome::Nudge,
            Some(&oversized_message()),
            None,
            HookEvent::SessionStart,
            None,
        );
        let stdout = rendered.stdout.expect("nudge writes stdout");
        let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
        let field = v["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .expect("additionalContext is a string");
        assert!(
            display::utf16_len(field) <= display::HOOK_OUTPUT_BUDGET_UTF16,
            "additionalContext is {} UTF-16 units",
            display::utf16_len(field)
        );
        assert!(
            field.contains(display::CLAMP_MARKER_PREFIX),
            "marker present"
        );
    }

    #[test]
    fn ask_permission_reason_stays_under_the_platform_cap() {
        let rendered = render_output(
            Outcome::Ask,
            Some(&oversized_message()),
            None,
            HookEvent::PreToolUse,
            None,
        );
        let stdout = rendered.stdout.expect("ask writes stdout");
        let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
        let field = v["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .expect("reason is a string");
        assert!(
            display::utf16_len(field) <= display::HOOK_OUTPUT_BUDGET_UTF16,
            "reason is {} UTF-16 units",
            display::utf16_len(field)
        );
    }

    #[test]
    fn block_stderr_stays_under_the_cap_with_the_fix_line_and_footer_intact() {
        // The whole stderr string is the measured field on exit 2, so the Fix
        // line and the feedback footer come out of the same budget — and both
        // must still survive the clamp.
        let rendered = render_output(
            Outcome::Block,
            Some(&oversized_message()),
            Some(&sample_metadata()),
            HookEvent::PreToolUse,
            Some(FEEDBACK_FOOTER),
        );
        let stderr = rendered.stderr.expect("block writes stderr");
        assert!(
            display::utf16_len(&stderr) <= display::HOOK_OUTPUT_BUDGET_UTF16,
            "stderr is {} UTF-16 units",
            display::utf16_len(&stderr)
        );
        assert!(
            stderr.contains("Fix: -R owner/repo"),
            "the Fix line survives the clamp"
        );
        assert!(
            stderr.contains("/cadence:file-issue feedback"),
            "the footer survives"
        );
        assert!(
            stderr.contains(display::CLAMP_MARKER_PREFIX),
            "marker present"
        );
    }

    /// Every line of `s` that reads as a `Fix:` line to the same test the
    /// renderer applies.
    fn fix_lines(s: &str) -> Vec<&str> {
        s.lines()
            .filter(|l| l.trim_start().starts_with("Fix:"))
            .collect()
    }

    #[test]
    fn a_prose_fix_line_the_clamp_keeps_is_not_duplicated_by_the_structured_one() {
        // The prose carries its own Fix: line at line 5 of 2,000 — well inside
        // the head the clamp keeps, so the prose line survives and the
        // structured fix must NOT be appended on top of it.
        let mut lines: Vec<String> = (0..2_000)
            .map(|i| format!("line {i}: a plausible finding about some file"))
            .collect();
        lines[4] = "   Fix: run the prose-suggested command".to_string();
        let rendered = render_output(
            Outcome::Block,
            Some(&lines.join("\n")),
            Some(&sample_metadata()),
            HookEvent::PreToolUse,
            Some(FEEDBACK_FOOTER),
        );
        let stderr = rendered.stderr.expect("block writes stderr");
        assert!(
            display::utf16_len(&stderr) <= display::HOOK_OUTPUT_BUDGET_UTF16,
            "stderr is {} UTF-16 units",
            display::utf16_len(&stderr)
        );
        assert_eq!(
            fix_lines(&stderr).len(),
            1,
            "exactly one Fix: line ships: {:?}",
            fix_lines(&stderr)
        );
    }

    #[test]
    fn a_fix_line_the_clamp_cuts_away_is_restored_from_the_metadata() {
        // The prose's own Fix: line sits deep in the middle, where the clamp
        // drops it. Deciding on the UNCLAMPED message would suppress the
        // structured fix too and ship a block with no Fix: line at all.
        let mut lines: Vec<String> = (0..2_000)
            .map(|i| format!("line {i}: a plausible finding about some file"))
            .collect();
        lines[900] = "   Fix: run the prose-suggested command".to_string();
        let rendered = render_output(
            Outcome::Block,
            Some(&lines.join("\n")),
            Some(&sample_metadata()),
            HookEvent::PreToolUse,
            Some(FEEDBACK_FOOTER),
        );
        let stderr = rendered.stderr.expect("block writes stderr");
        assert!(
            display::utf16_len(&stderr) <= display::HOOK_OUTPUT_BUDGET_UTF16,
            "stderr is {} UTF-16 units",
            display::utf16_len(&stderr)
        );
        assert_eq!(
            fix_lines(&stderr).len(),
            1,
            "exactly one Fix: line ships: {:?}",
            fix_lines(&stderr)
        );
        assert!(
            stderr.contains("Fix: -R owner/repo"),
            "the structured fix is what survives: {stderr}"
        );
    }

    #[test]
    fn a_fix_longer_than_the_whole_budget_cannot_push_stderr_past_the_cap() {
        // Fix line plus footer alone reach the budget: the body's budget
        // saturates to zero and the assembled string must still be clamped.
        // A truncated fix beats none, so the fix is capped when the suffix is
        // built and a `Fix:` line still ships alongside the footer.
        let meta = BlockMetadata {
            rule_id: "x".to_string(),
            fix: "f".repeat(9_500),
            allowed_owners: vec![],
            severity: "error",
        };
        let rendered = render_output(
            Outcome::Block,
            Some(&oversized_message()),
            Some(&meta),
            HookEvent::PreToolUse,
            Some(FEEDBACK_FOOTER),
        );
        assert!(rendered.stdout.is_none(), "a block still writes no stdout");
        let stderr = rendered.stderr.expect("block writes stderr");
        assert!(
            display::utf16_len(&stderr) <= display::HOOK_OUTPUT_BUDGET_UTF16,
            "stderr is {} UTF-16 units",
            display::utf16_len(&stderr)
        );
        assert_eq!(
            fix_lines(&stderr).len(),
            1,
            "a truncated Fix: line still ships: {stderr}"
        );
        assert!(
            stderr.contains("/cadence:file-issue feedback"),
            "the footer survives: {stderr}"
        );
    }

    #[test]
    fn an_emitter_that_pre_clamps_with_a_hint_is_not_clamped_twice() {
        // markdown-lint clamps its own message so it can name a recovery
        // command in the marker; render_output's Nudge clamp then has to be a
        // no-op. One marker, and the hint still there.
        let hint = "Run `markdownlint x.md` for the full list.";
        let pre = display::clamp_hook_output(
            &oversized_message(),
            display::HOOK_OUTPUT_BUDGET_UTF16,
            Some(hint),
        )
        .into_owned();
        let rendered = render_output(
            Outcome::Nudge,
            Some(&pre),
            None,
            HookEvent::PostToolUse,
            None,
        );
        let stdout = rendered.stdout.expect("nudge writes stdout");
        let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
        let field = v["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .expect("string");
        assert_eq!(
            field.matches(display::CLAMP_MARKER_PREFIX).count(),
            1,
            "exactly one marker: {field}"
        );
        assert!(field.contains(hint), "the recovery hint survives");
    }

    #[test]
    fn an_under_budget_message_is_unchanged_by_the_clamp() {
        let rendered = render_output(
            Outcome::Nudge,
            Some("a short nudge"),
            None,
            HookEvent::SessionStart,
            None,
        );
        let stdout = rendered.stdout.expect("nudge writes stdout");
        let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
        assert_eq!(
            v["hookSpecificOutput"]["additionalContext"],
            serde_json::json!("a short nudge")
        );
    }

    #[test]
    fn an_emoji_heavy_message_is_measured_in_utf16_units() {
        // 8,000 astral chars are 8,000 Rust chars but 16,000 UTF-16 units — a
        // char-counted budget would pass this straight through.
        let rendered = render_output(
            Outcome::Nudge,
            Some(&"🚀".repeat(8_000)),
            None,
            HookEvent::SessionStart,
            None,
        );
        let stdout = rendered.stdout.expect("nudge writes stdout");
        let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
        let field = v["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .expect("string");
        assert!(
            display::utf16_len(field) <= display::HOOK_OUTPUT_BUDGET_UTF16,
            "{} UTF-16 units",
            display::utf16_len(field)
        );
    }

    // --- render_output: exit-code × output-shape matrix (#165) ---

    #[test]
    fn render_block_emits_no_stdout() {
        // THE anti-regression assertion: a hard block (exit 2) must never write
        // stdout. Claude Code ignores stdout on exit 2; a JSON envelope there is
        // pure liability (#165 — 99 output-schema validation failures from one
        // guard emitting an object-valued additionalContext on this ignored path).
        let rendered = render_output(
            Outcome::Block,
            Some("🚫 blocked: target you don't own"),
            Some(&sample_metadata()),
            HookEvent::PreToolUse,
            None,
        );
        assert_eq!(rendered.stdout, None, "block must emit no stdout");
        let stderr = rendered.stderr.expect("block writes stderr");
        assert!(stderr.contains("target you don't own"));
    }

    #[test]
    fn render_block_folds_fix_into_stderr_when_prose_lacks_one() {
        // The structured `fix` was the only JSON-only datum; it must reach Claude
        // via the exit-2-honored channel (stderr), appended as a Fix: line when
        // the prose doesn't already carry one. This mirrors the reproduced #165
        // case (`disallowed_message`, which has no prose Fix line).
        let rendered = render_output(
            Outcome::Block,
            Some("🚫 blocked: no fix line here"),
            Some(&sample_metadata()), // fix = "-R owner/repo"
            HookEvent::PreToolUse,
            None,
        );
        let stderr = rendered.stderr.expect("block writes stderr");
        assert!(
            stderr.contains("Fix: -R owner/repo"),
            "fix folded into stderr: {stderr}"
        );
    }

    #[test]
    fn render_block_does_not_duplicate_existing_fix_line() {
        // When the prose already spells out a Fix:, the metadata fix is NOT
        // re-appended — exactly one Fix line survives.
        let rendered = render_output(
            Outcome::Block,
            Some("🚫 blocked\n   Fix: add `-R owner/repo`"),
            Some(&sample_metadata()),
            HookEvent::PreToolUse,
            None,
        );
        let stderr = rendered.stderr.expect("block writes stderr");
        let fix_lines = stderr
            .lines()
            .filter(|l| l.trim_start().starts_with("Fix:"))
            .count();
        assert_eq!(fix_lines, 1, "exactly one Fix line: {stderr}");
    }

    #[test]
    fn render_block_without_metadata_is_stderr_only() {
        let rendered = render_output(
            Outcome::Block,
            Some("plain block"),
            None,
            HookEvent::PreToolUse,
            None,
        );
        assert_eq!(rendered.stdout, None);
        assert!(rendered.stderr.expect("stderr").contains("plain block"));
    }

    #[test]
    fn render_block_stderr_ends_with_newline() {
        let rendered = render_output(
            Outcome::Block,
            Some("no trailing newline"),
            None,
            HookEvent::PreToolUse,
            None,
        );
        assert!(rendered.stderr.expect("stderr").ends_with('\n'));
    }

    #[test]
    fn render_block_appends_feedback_footer_when_present() {
        let rendered = render_output(
            Outcome::Block,
            Some("blocked"),
            None,
            HookEvent::PreToolUse,
            Some(FEEDBACK_FOOTER),
        );
        assert!(
            rendered
                .stderr
                .expect("stderr")
                .contains("/cadence:file-issue feedback")
        );
    }

    #[test]
    fn render_nudge_stdout_additional_context_is_string() {
        // Locks the field TYPE: additionalContext must be a JSON string (schema
        // requires a string, capped 10k chars), never a struct/object.
        let rendered = render_output(
            Outcome::Nudge,
            Some("heads up: editing on main"),
            None,
            HookEvent::PreToolUse,
            None,
        );
        assert_eq!(rendered.stderr, None, "nudge writes no stderr");
        let json: serde_json::Value =
            serde_json::from_str(&rendered.stdout.expect("nudge writes stdout"))
                .expect("valid JSON");
        assert!(
            json["hookSpecificOutput"]["additionalContext"].is_string(),
            "additionalContext must be a string, got {}",
            json["hookSpecificOutput"]["additionalContext"]
        );
        assert_eq!(json["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    }

    #[test]
    fn render_allow_and_empty_message_emit_nothing() {
        assert_eq!(
            render_output(Outcome::Allow, None, None, HookEvent::PreToolUse, None),
            RenderedOutput::default()
        );
        // A None message on any outcome emits nothing (the skip/allow path).
        assert_eq!(
            render_output(Outcome::Block, None, None, HookEvent::PreToolUse, None),
            RenderedOutput::default()
        );
    }

    // --- Ask outcome: exit code, render shape, merge severity (#261) ---

    #[test]
    fn ask_exits_zero() {
        // Ask is a prompt, not a hard block — it must exit 0 so the JSON on
        // stdout is parsed for the permissionDecision (exit 2 would discard it).
        assert_eq!(Outcome::Ask.code(), 0);
    }

    #[test]
    fn render_ask_emits_permission_decision_ask_on_stdout() {
        // THE Ask contract: a PreToolUse `permissionDecision: "ask"` envelope on
        // stdout, no stderr. The reason must be a JSON string (mirroring the
        // additionalContext string-type contract), never an object.
        let rendered = render_output(
            Outcome::Ask,
            Some("rm target could not be proven safe — confirm?"),
            None,
            HookEvent::PreToolUse,
            None,
        );
        assert_eq!(rendered.stderr, None, "ask writes no stderr");
        let json: serde_json::Value =
            serde_json::from_str(&rendered.stdout.expect("ask writes stdout")).expect("valid JSON");
        assert_eq!(json["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert_eq!(json["hookSpecificOutput"]["permissionDecision"], "ask");
        assert!(
            json["hookSpecificOutput"]["permissionDecisionReason"].is_string(),
            "permissionDecisionReason must be a string, got {}",
            json["hookSpecificOutput"]["permissionDecisionReason"]
        );
        assert_eq!(
            json["hookSpecificOutput"]["permissionDecisionReason"],
            "rm target could not be proven safe — confirm?"
        );
    }

    #[test]
    fn render_ask_does_not_append_feedback_footer() {
        // The feedback footer is a hard-block affordance; an Ask is a routine
        // prompt, so the footer must not leak into the reason.
        let rendered = render_output(
            Outcome::Ask,
            Some("confirm?"),
            None,
            HookEvent::PreToolUse,
            Some(FEEDBACK_FOOTER),
        );
        let json: serde_json::Value =
            serde_json::from_str(&rendered.stdout.expect("ask writes stdout")).expect("valid JSON");
        assert_eq!(
            json["hookSpecificOutput"]["permissionDecisionReason"], "confirm?",
            "no footer folded into an ask reason"
        );
    }

    #[test]
    fn render_ask_with_none_message_emits_nothing() {
        // A None message short-circuits before the match, like every outcome.
        assert_eq!(
            render_output(Outcome::Ask, None, None, HookEvent::PreToolUse, None),
            RenderedOutput::default()
        );
    }

    #[test]
    fn outcome_merge_ask_below_block_above_nudge() {
        // Block > Ask > Nudge > Allow.
        assert_eq!(Outcome::Block.merge(Outcome::Ask), Outcome::Block);
        assert_eq!(Outcome::Ask.merge(Outcome::Block), Outcome::Block);
        assert_eq!(Outcome::Ask.merge(Outcome::Nudge), Outcome::Ask);
        assert_eq!(Outcome::Nudge.merge(Outcome::Ask), Outcome::Ask);
        assert_eq!(Outcome::Ask.merge(Outcome::Allow), Outcome::Ask);
        assert_eq!(Outcome::Allow.merge(Outcome::Ask), Outcome::Ask);
    }

    #[test]
    fn check_result_ask() {
        let r = CheckResult::ask("confirm this rm");
        assert_eq!(r.outcome, Outcome::Ask);
        assert_eq!(r.message.as_deref(), Some("confirm this rm"));
        assert!(r.block_metadata.is_none());
        assert!(r.bypass.is_none());
    }

    #[test]
    fn session_start_fields_deserialize() {
        let json = r#"{"session_id":"s1","source":"startup","model":"claude-opus-4-8"}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(input.session_id(), Some("s1"));
        assert_eq!(input.source(), Some("startup"));
        assert_eq!(input.model(), Some("claude-opus-4-8"));
    }

    #[test]
    fn session_fields_absent_are_none() {
        let input: HookInput = serde_json::from_str(r#"{"tool_name":"Write"}"#).unwrap();
        assert_eq!(input.session_id(), None);
        assert_eq!(input.source(), None);
        assert_eq!(input.model(), None);
    }

    #[test]
    fn pre_tool_use_payload_carries_transcript_path() {
        // The real PreToolUse payload shape (per the Claude Code hooks docs):
        // transcript_path is a common field present on every event. A guard that
        // scans the session transcript depends on this deserializing.
        let json = r#"{"session_id":"abc123","transcript_path":"/home/u/.claude/projects/x/t.jsonl","cwd":"/repo","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"gh pr create"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(
            input.transcript_path(),
            Some("/home/u/.claude/projects/x/t.jsonl")
        );
        assert_eq!(input.command(), Some("gh pr create"));
    }

    #[test]
    fn transcript_path_absent_is_none() {
        // Backward compatibility: payloads without the field (older clients, or
        // synthetic test inputs) deserialize to None, never an error.
        let input: HookInput = serde_json::from_str(r#"{"tool_name":"Bash"}"#).unwrap();
        assert_eq!(input.transcript_path(), None);
    }

    #[test]
    fn outcome_merge_block_wins() {
        assert_eq!(Outcome::Block.merge(Outcome::Allow), Outcome::Block);
        assert_eq!(Outcome::Allow.merge(Outcome::Block), Outcome::Block);
        assert_eq!(Outcome::Block.merge(Outcome::Nudge), Outcome::Block);
        assert_eq!(Outcome::Nudge.merge(Outcome::Block), Outcome::Block);
        assert_eq!(Outcome::Block.merge(Outcome::Block), Outcome::Block);
    }

    #[test]
    fn outcome_merge_warn_over_allow() {
        assert_eq!(Outcome::Nudge.merge(Outcome::Allow), Outcome::Nudge);
        assert_eq!(Outcome::Allow.merge(Outcome::Nudge), Outcome::Nudge);
        assert_eq!(Outcome::Nudge.merge(Outcome::Nudge), Outcome::Nudge);
    }

    #[test]
    fn outcome_merge_allow_only_when_both_allow() {
        assert_eq!(Outcome::Allow.merge(Outcome::Allow), Outcome::Allow);
    }

    // --- HookInput accessors ---

    fn make_input(
        tool_name: Option<&str>,
        file_path: Option<&str>,
        path: Option<&str>,
        command: Option<&str>,
        content: Option<&str>,
        new_string: Option<&str>,
    ) -> HookInput {
        HookInput {
            tool_name: tool_name.map(String::from),
            tool_input: Some(ToolInput {
                file_path: file_path.map(String::from),
                path: path.map(String::from),
                command: command.map(String::from),
                content: content.map(String::from),
                new_string: new_string.map(String::from),
                ..Default::default()
            }),
            cwd: None,
            ..Default::default()
        }
    }

    #[test]
    fn file_path_prefers_file_path_over_path() {
        let input = make_input(None, Some("/a.rs"), Some("/b.rs"), None, None, None);
        assert_eq!(input.file_path().as_deref(), Some("/a.rs"));
    }

    #[test]
    fn file_path_falls_back_to_path() {
        let input = make_input(None, None, Some("/b.rs"), None, None, None);
        assert_eq!(input.file_path().as_deref(), Some("/b.rs"));
    }

    #[test]
    fn file_path_none_when_both_absent() {
        let input = make_input(None, None, None, None, None, None);
        assert!(input.file_path().is_none());
    }

    #[test]
    fn file_path_none_when_no_tool_input() {
        let input = HookInput {
            tool_name: None,
            tool_input: None,
            cwd: None,
            ..Default::default()
        };
        assert!(input.file_path().is_none());
    }

    #[test]
    fn command_accessor() {
        let input = make_input(None, None, None, Some("git push"), None, None);
        assert_eq!(input.command(), Some("git push"));
    }

    #[test]
    fn command_none_when_absent() {
        let input = make_input(None, None, None, None, None, None);
        assert_eq!(input.command(), None);
    }

    #[test]
    fn content_prefers_content_over_new_string() {
        let input = make_input(None, None, None, None, Some("content"), Some("new_string"));
        assert_eq!(input.content(), Some("content"));
    }

    #[test]
    fn content_falls_back_to_new_string() {
        let input = make_input(None, None, None, None, None, Some("replacement"));
        assert_eq!(input.content(), Some("replacement"));
    }

    #[test]
    fn content_none_when_both_absent() {
        let input = make_input(None, None, None, None, None, None);
        assert_eq!(input.content(), None);
    }

    // --- edit_fragments (#83) ---

    #[test]
    fn edit_fragments_write_single_pair_no_old() {
        let input = make_input(Some("Write"), Some("/a.rs"), None, None, Some("doc"), None);
        assert_eq!(
            input.edit_fragments(),
            Some(vec![("doc".to_string(), String::new())])
        );
    }

    #[test]
    fn edit_fragments_edit_pairs_new_and_old() {
        let input = HookInput {
            tool_name: Some("Edit".into()),
            tool_input: Some(ToolInput {
                file_path: Some("/a.rs".into()),
                new_string: Some("new".into()),
                old_string: Some("old".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            input.edit_fragments(),
            Some(vec![("new".to_string(), "old".to_string())])
        );
    }

    #[test]
    fn edit_fragments_multi_edit_one_pair_per_edit() {
        // The MultiEdit case content() returns None for — one (new, old) pair
        // per edits[] element, in order.
        let input = HookInput {
            tool_name: Some("MultiEdit".into()),
            tool_input: Some(ToolInput {
                file_path: Some("/a.rs".into()),
                edits: Some(vec![
                    EditOperation {
                        old_string: Some("o1".into()),
                        new_string: Some("n1".into()),
                        replace_all: None,
                    },
                    EditOperation {
                        old_string: Some("o2".into()),
                        new_string: Some("n2".into()),
                        replace_all: None,
                    },
                ]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(input.content(), None, "content() is blind to MultiEdit");
        assert_eq!(
            input.edit_fragments(),
            Some(vec![
                ("n1".to_string(), "o1".to_string()),
                ("n2".to_string(), "o2".to_string()),
            ])
        );
    }

    #[test]
    fn notebook_accessors_read_only_a_notebook_edit() {
        use crate::test_builders::make_notebook_edit;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.ipynb");
        std::fs::write(
            &path,
            r#"{"cells":[{"id":"c1","source":["a\n","b"]},{"source":"c"},{"metadata":{}}]}"#,
        )
        .unwrap();
        let path = path.to_str().unwrap();
        let replaced =
            |cell, mode| make_notebook_edit(path, cell, mode, "x").notebook_replaced_source();
        assert_eq!(replaced(Some("c1"), "replace").as_deref(), Some("a\nb"));
        assert_eq!(replaced(Some("cell-1"), "replace").as_deref(), Some("c"));
        for cell in [None, Some("cell-2"), Some("cell-9"), Some("nope")] {
            assert_eq!(replaced(cell, "replace"), None, "{cell:?}");
        }
        assert_eq!(replaced(Some("c1"), "insert"), None);
        assert_eq!(
            make_notebook_edit("/nonexistent/a.ipynb", Some("c1"), "replace", "x")
                .notebook_replaced_source(),
            None
        );

        let edit = make_notebook_edit(path, Some("c1"), "replace", "x");
        assert_eq!(edit.notebook_path(), Some(path));
        assert_eq!(edit.notebook_new_source(), Some("x"));
        assert_eq!(edit.file_path(), None);
        assert_eq!(
            make_notebook_edit(path, Some("c1"), "delete", "x").notebook_new_source(),
            None
        );

        let mut other = edit;
        other.tool_name = Some("mcp__jupyter__edit_cell".into());
        assert_eq!(other.notebook_path(), None);
        assert_eq!(other.notebook_new_source(), None);
    }

    #[test]
    fn mistyped_notebook_fields_are_unreadable_only_where_judged() {
        let unreadable = |field: &str| {
            HookInput::from_json(&format!(
                r#"{{"tool_name":"NotebookEdit","tool_input":{{"notebook_path":"/a.ipynb","new_source":"x",{field}}}}}"#
            ))
            .unwrap()
            .unreadable_operation_fields()
        };
        // A mistyped cell or mode still leaves the text judgeable.
        assert!(unreadable(r#""cell_id":3,"edit_mode":3"#).is_empty());
        let source = r#"{"tool_name":"NotebookEdit","tool_input":{"notebook_path":"/a.ipynb","new_source":["x"]}}"#;
        assert_eq!(
            HookInput::from_json(source)
                .unwrap()
                .unreadable_operation_fields(),
            ["new_source"]
        );
    }

    #[test]
    fn edit_fragments_none_for_bash() {
        let input = make_input(Some("Bash"), None, None, Some("ls"), None, None);
        assert_eq!(input.edit_fragments(), None);
    }

    // --- effective_content ---

    fn make_disk_edit(path: &str, old: &str, new: &str, replace_all: Option<bool>) -> HookInput {
        HookInput {
            tool_name: Some("Edit".into()),
            tool_input: Some(ToolInput {
                file_path: Some(path.into()),
                old_string: Some(old.into()),
                new_string: Some(new.into()),
                replace_all,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn apply_edit_replaces_first_occurrence_only() {
        assert_eq!(apply_edit("a b a", "a", "x", false), "x b a");
    }

    #[test]
    fn apply_edit_replace_all_replaces_every_occurrence() {
        assert_eq!(apply_edit("a b a", "a", "x", true), "x b x");
    }

    #[test]
    fn effective_content_write_returns_content() {
        let input = make_input(Some("Write"), Some("/a.md"), None, None, Some("doc"), None);
        assert_eq!(input.effective_content().as_deref(), Some("doc"));
    }

    #[test]
    fn effective_content_edit_simulates_against_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("doc.md");
        std::fs::write(&path, "line one\nline two\nline three\n").unwrap();

        let input = make_disk_edit(path.to_str().unwrap(), "line two", "line 2", None);
        assert_eq!(
            input.effective_content().as_deref(),
            Some("line one\nline 2\nline three\n")
        );
    }

    #[test]
    fn effective_content_edit_honors_replace_all() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("doc.md");
        std::fs::write(&path, "x x x").unwrap();

        let input = make_disk_edit(path.to_str().unwrap(), "x", "y", Some(true));
        assert_eq!(input.effective_content().as_deref(), Some("y y y"));
    }

    #[test]
    fn effective_content_edit_missing_file_is_none() {
        let input = make_disk_edit("/nonexistent/path/doc.md", "a", "b", None);
        assert_eq!(input.effective_content(), None);
    }

    #[test]
    fn effective_content_edit_reads_literal_not_normalized_path() {
        // A path with a trailing space: normalize_path() would trim it and read
        // a *different* (nonexistent) file. effective_content() must read the
        // LITERAL write target so a guard validates the same file Claude Code
        // actually writes (#129).
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("doc.md ");
        std::fs::write(&path, "line one\nline two\n").unwrap();

        let literal = path.to_str().unwrap();
        assert!(
            literal.ends_with(' '),
            "test path must retain its trailing space, got {literal:?}"
        );
        // The normalized form trims the space and points at a nonexistent file.
        assert_ne!(normalize_path(literal), literal);

        let input = make_disk_edit(literal, "line two", "line 2", None);
        assert_eq!(
            input.effective_content().as_deref(),
            Some("line one\nline 2\n"),
            "should simulate against the literal trailing-space path, not the trimmed one"
        );
    }

    #[test]
    fn effective_content_multi_edit_applies_sequentially() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("doc.md");
        std::fs::write(&path, "alpha beta gamma").unwrap();

        let input = HookInput {
            tool_name: Some("MultiEdit".into()),
            tool_input: Some(ToolInput {
                file_path: Some(path.to_str().unwrap().into()),
                edits: Some(vec![
                    EditOperation {
                        old_string: Some("alpha".into()),
                        new_string: Some("one".into()),
                        replace_all: None,
                    },
                    EditOperation {
                        old_string: Some("gamma".into()),
                        new_string: Some("three".into()),
                        replace_all: None,
                    },
                ]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(input.effective_content().as_deref(), Some("one beta three"));
    }

    #[test]
    fn effective_content_none_without_content_or_edit_fields() {
        let input = make_input(Some("Read"), Some("/a.md"), None, None, None, None);
        assert_eq!(input.effective_content(), None);
    }

    #[test]
    fn deserialize_edit_with_replace_all() {
        let json = r#"{"tool_name":"Edit","tool_input":{"file_path":"/a.md","old_string":"a","new_string":"b","replace_all":true}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(input.tool_input.as_ref().unwrap().replace_all, Some(true));
    }

    #[test]
    fn deserialize_multi_edit_payload() {
        let json = r#"{"tool_name":"MultiEdit","tool_input":{"file_path":"/a.md","edits":[{"old_string":"a","new_string":"b"},{"old_string":"c","new_string":"d","replace_all":true}]}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        let edits = input.tool_input.as_ref().unwrap().edits.as_ref().unwrap();
        assert_eq!(edits.len(), 2);
        assert_eq!(edits[0].old_string.as_deref(), Some("a"));
        assert_eq!(edits[1].replace_all, Some(true));
    }

    #[test]
    fn tool_name_accessor() {
        let input = make_input(Some("Bash"), None, None, None, None, None);
        assert_eq!(input.tool_name(), Some("Bash"));
    }

    #[test]
    fn tool_name_none_when_absent() {
        let input = HookInput {
            tool_name: None,
            tool_input: None,
            cwd: None,
            ..Default::default()
        };
        assert_eq!(input.tool_name(), None);
    }

    // --- CheckResult constructors ---

    #[test]
    fn check_result_allow() {
        let r = CheckResult::allow();
        assert_eq!(r.outcome, Outcome::Allow);
        assert!(r.message.is_none());
    }

    #[test]
    fn check_result_warn() {
        let r = CheckResult::nudge("caution");
        assert_eq!(r.outcome, Outcome::Nudge);
        assert_eq!(r.message.as_deref(), Some("caution"));
    }

    #[test]
    fn check_result_block() {
        let r = CheckResult::block("stopped");
        assert_eq!(r.outcome, Outcome::Block);
        assert_eq!(r.message.as_deref(), Some("stopped"));
    }

    #[test]
    fn check_result_accepts_string() {
        let r = CheckResult::nudge(String::from("owned"));
        assert_eq!(r.message.as_deref(), Some("owned"));
    }

    // --- bypass provenance ---

    #[test]
    fn plain_constructors_carry_no_bypass() {
        // Only allow_bypassed sets provenance; every other constructor leaves it
        // None so the dispatch seam records nothing for a normal allow/block.
        assert!(CheckResult::allow().bypass.is_none());
        assert!(CheckResult::nudge("x").bypass.is_none());
        assert!(CheckResult::block("y").bypass.is_none());
    }

    #[test]
    fn allow_bypassed_carries_provenance() {
        let prov = BypassProvenance {
            kind: BypassKind::Dismissal,
            mechanism: "dismiss-enforce-worktree".to_string(),
            reason: Some("dogfooding vault symlink".to_string()),
            expires_at: Some(2_000_000_000),
            armed_by_session: Some("sess-1".to_string()),
        };
        let r = CheckResult::allow_bypassed(prov.clone());
        assert_eq!(r.outcome, Outcome::Allow, "bypass-allow still exits 0");
        assert_eq!(r.bypass.as_ref(), Some(&prov));
    }

    #[test]
    fn bypass_kind_wire_tokens_are_stable() {
        // Metrics records key off these; a rename would silently break greps.
        assert_eq!(BypassKind::Dismissal.as_str(), "dismissal");
        assert_eq!(BypassKind::EnvSwitch.as_str(), "env_switch");
        assert_eq!(BypassKind::GlobalBypass.as_str(), "global_bypass");
        assert_eq!(BypassKind::GlobalDisable.as_str(), "global_disable");
        assert_eq!(
            BypassKind::ConfigDisagreement.as_str(),
            "config_disagreement"
        );
        assert_eq!(BypassKind::Confirmed.as_str(), "confirmed");
        assert_eq!(BypassKind::ExceptionList.as_str(), "exception_list");
    }

    // --- JSON deserialization ---

    #[test]
    fn deserialize_full_input() {
        let json = r#"{"tool_name":"Read","tool_input":{"file_path":"/a.rs","command":null}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(input.tool_name(), Some("Read"));
        assert_eq!(input.file_path().as_deref(), Some("/a.rs"));
    }

    #[test]
    fn deserialize_minimal_input() {
        let json = r#"{}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(input.tool_name(), None);
        assert!(input.file_path().is_none());
    }

    #[test]
    fn deserialize_bash_input() {
        let json = r#"{"tool_name":"Bash","tool_input":{"command":"git status"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(input.command(), Some("git status"));
    }

    #[test]
    fn deserialize_agent_isolation_and_subagent_type() {
        // The Agent tool's input carries snake_case `subagent_type` and
        // `isolation` (confirmed against real session payloads).
        let json = r#"{"tool_name":"Agent","tool_input":{"subagent_type":"general-purpose","isolation":"worktree"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(input.subagent_type(), Some("general-purpose"));
        assert_eq!(input.isolation(), Some("worktree"));
    }

    #[test]
    fn agent_fields_absent_are_none() {
        // A fork-yourself / no-isolation dispatch omits both keys; serde maps
        // the absent fields to None (backward-compatible with every other tool).
        let json = r#"{"tool_name":"Agent","tool_input":{"description":"do x"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(input.subagent_type(), None);
        assert_eq!(input.isolation(), None);
    }

    #[test]
    fn deserialize_agent_prompt_description_model() {
        // Shape captured live from a PreToolUse Agent payload (#374).
        let table = [
            (
                r#"{"tool_name":"Agent","tool_input":{"description":"Ping","prompt":"reply ping","subagent_type":"general-purpose","model":"haiku"}}"#,
                Some("reply ping"),
                Some("Ping"),
                Some("haiku"),
            ),
            (
                r#"{"tool_name":"Agent","tool_input":{"subagent_type":"fork"}}"#,
                None,
                None,
                None,
            ),
            // Wrong-typed values are salvaged to None, not fatal.
            (
                r#"{"tool_name":"Agent","tool_input":{"prompt":5,"model":["x"],"description":"d"}}"#,
                None,
                Some("d"),
                None,
            ),
        ];
        for (json, prompt, description, model) in table {
            let input = HookInput::from_json(json).unwrap();
            assert_eq!(input.agent_prompt(), prompt, "{json}");
            assert_eq!(input.agent_description(), description, "{json}");
            assert_eq!(input.agent_model(), model, "{json}");
        }
        let named = HookInput::from_json(
            r#"{"tool_name":"Agent","tool_input":{"subagent_type":"general-purpose","name":"reviewer"}}"#,
        )
        .unwrap();
        assert_eq!(named.agent_name(), Some("reviewer"));
    }

    // --- Path normalization ---

    #[test]
    fn normalize_strips_trailing_slash() {
        assert_eq!(normalize_path("/project/.env/"), "/project/.env");
    }

    #[test]
    fn normalize_strips_trailing_whitespace() {
        assert_eq!(normalize_path("/project/.env "), "/project/.env");
    }

    #[test]
    fn normalize_strips_leading_whitespace() {
        assert_eq!(normalize_path("  /project/.env"), "/project/.env");
    }

    #[test]
    fn normalize_strips_null_bytes() {
        assert_eq!(normalize_path("/project/.env\0.txt"), "/project/.env.txt");
    }

    #[test]
    fn normalize_converts_backslashes() {
        assert_eq!(normalize_path(r"C:\Users\dev\.env"), "C:/Users/dev/.env");
    }

    #[test]
    fn normalize_combined_attack() {
        assert_eq!(normalize_path(" /project/.env\0/ "), "/project/.env");
    }

    #[test]
    fn normalize_preserves_clean_path() {
        assert_eq!(
            normalize_path("/project/src/main.rs"),
            "/project/src/main.rs"
        );
    }

    #[test]
    fn file_path_normalizes_trailing_slash() {
        let input = make_input(None, Some("/project/.env/"), None, None, None, None);
        assert_eq!(input.file_path().as_deref(), Some("/project/.env"));
    }

    #[test]
    fn file_path_normalizes_backslash() {
        let input = make_input(None, Some(r"C:\Users\.env"), None, None, None, None);
        assert_eq!(input.file_path().as_deref(), Some("C:/Users/.env"));
    }

    // --- effort gating ---

    #[test]
    fn effort_skip_empty_list_runs_at_every_level() {
        assert!(!should_skip_for_effort(&[], Some("low")));
        assert!(!should_skip_for_effort(&[], Some("medium")));
        assert!(!should_skip_for_effort(&[], Some("high")));
        assert!(!should_skip_for_effort(&[], None));
    }

    #[test]
    fn effort_skip_matches_current_level() {
        assert!(should_skip_for_effort(&["low"], Some("low")));
        assert!(should_skip_for_effort(&["low", "medium"], Some("medium")));
        assert!(should_skip_for_effort(&["high", "xhigh"], Some("xhigh")));
    }

    #[test]
    fn effort_skip_does_not_match_other_levels() {
        assert!(!should_skip_for_effort(&["low"], Some("medium")));
        assert!(!should_skip_for_effort(&["low"], Some("high")));
        assert!(!should_skip_for_effort(&["high"], Some("low")));
    }

    #[test]
    fn effort_skip_unset_treats_as_medium() {
        // Claude Code's documented default is "medium" when the field is
        // absent from the payload, so the env var being unset should be
        // equivalent to medium.
        assert!(should_skip_for_effort(&["medium"], None));
        assert!(!should_skip_for_effort(&["low"], None));
        assert!(!should_skip_for_effort(&["high"], None));
    }

    #[test]
    fn check_trait_default_skip_at_effort_is_empty() {
        struct Stub;
        impl Check for Stub {
            fn name(&self) -> &str {
                "stub"
            }
            fn run(&self, _input: &HookInput) -> CheckResult {
                CheckResult::allow()
            }
        }
        assert!(Stub.skip_at_effort().is_empty());
    }

    #[test]
    fn check_trait_skip_at_effort_overridable() {
        struct LowSkip;
        impl Check for LowSkip {
            fn name(&self) -> &str {
                "low-skip"
            }
            fn run(&self, _input: &HookInput) -> CheckResult {
                CheckResult::allow()
            }
            fn skip_at_effort(&self) -> &[&str] {
                &["low"]
            }
        }
        assert_eq!(LowSkip.skip_at_effort(), &["low"]);
    }

    // --- MetricsInput ---

    #[test]
    fn metrics_input_parses_full_payload() {
        let json = r#"{
            "session_id": "s1",
            "transcript_path": "/tmp/t.jsonl",
            "hook_event_name": "PostToolUse",
            "cwd": "/repo",
            "tool_input": {"command": "git commit -m x"},
            "agent_id": "a1",
            "agent_type": "Explore",
            "duration_ms": 1234
        }"#;
        let input = MetricsInput::from_json(json).unwrap();
        assert_eq!(input.session_id.as_deref(), Some("s1"));
        assert_eq!(input.hook_event_name.as_deref(), Some("PostToolUse"));
        assert_eq!(input.command(), Some("git commit -m x"));
        assert_eq!(input.agent_type.as_deref(), Some("Explore"));
        assert_eq!(input.duration_ms, Some(1234));
    }

    #[test]
    fn metrics_input_absent_fields_are_none() {
        let input = MetricsInput::from_json(r#"{"session_id": "s1"}"#).unwrap();
        assert_eq!(input.session_id.as_deref(), Some("s1"));
        assert_eq!(input.transcript_path, None);
        assert_eq!(input.agent_id, None);
        assert_eq!(input.duration_ms, None);
        assert_eq!(input.reason, None);
        assert_eq!(input.command(), None);
    }

    #[test]
    fn metrics_input_parses_session_end_reason() {
        // The SessionEnd payload carries `reason`; it lands on the
        // `sessions.jsonl` row so a session's terminal cause is greppable.
        let json =
            r#"{"session_id":"s1","hook_event_name":"SessionEnd","reason":"prompt_input_exit"}"#;
        let input = MetricsInput::from_json(json).unwrap();
        assert_eq!(input.reason.as_deref(), Some("prompt_input_exit"));
    }

    #[test]
    fn metrics_input_captures_raw_keys() {
        let input = MetricsInput::from_json(r#"{"session_id": "s1", "novel_field": 7}"#).unwrap();
        assert!(input.raw_keys.contains(&"session_id".to_string()));
        assert!(input.raw_keys.contains(&"novel_field".to_string()));
    }

    #[test]
    fn metrics_input_rejects_malformed_json() {
        assert!(MetricsInput::from_json("not json").is_err());
    }

    // --- parse diagnostics carry no payload text (cadence-hooks#959) ---
    //
    // Each canary is a value serde's own `Display` would quote back. The
    // messages below reach the durable `failopen.jsonl` ledger, so none may
    // contain it.

    #[test]
    fn hook_parse_failure_omits_a_mistyped_scalar_and_recovers_its_position() {
        // A mistyped *field* is now salvaged (cadence-hooks#1087 review N4),
        // so the canary is a payload that is not an object at all.
        let error = HookInput::from_json("959424242").unwrap_err();
        assert!(
            !error.contains("959424242"),
            "payload value leaked: {error}"
        );
        assert!(error.starts_with("Failed to parse hook JSON"), "{error}");
        // `from_value` has no position; the relocation re-parse supplies it.
        assert!(
            error.contains("data error at line 1 column"),
            "line and column are recovered for a data error: {error}"
        );
    }

    #[test]
    fn metrics_parse_failure_omits_a_mistyped_string() {
        let error = MetricsInput::from_json(r#"{"duration_ms":"CNRY959ZQ"}"#).unwrap_err();
        assert!(
            !error.contains("CNRY959ZQ"),
            "payload value leaked: {error}"
        );
        assert!(error.contains("data error"), "{error}");
    }

    #[test]
    fn metrics_parse_failure_omits_an_out_of_range_integer() {
        let error = MetricsInput::from_json(r#"{"duration_ms":-959424242}"#).unwrap_err();
        assert!(
            !error.contains("959424242"),
            "payload value leaked: {error}"
        );
        assert!(error.contains("data error"), "{error}");
    }

    #[test]
    fn syntax_failure_keeps_its_locator_and_omits_the_token() {
        let error = HookInput::from_json(r#"{"a":CNRY959ZQ}"#).unwrap_err();
        assert!(
            !error.contains("CNRY959ZQ"),
            "payload token leaked: {error}"
        );
        assert!(error.contains("syntax error at line 1 column"), "{error}");
        assert!(error.contains("(15 bytes)"), "{error}");
    }

    #[test]
    fn json_parse_failure_without_a_position_names_the_shape_only() {
        let e = serde_json::from_value::<u64>(serde_json::json!("CNRY959ZQ")).unwrap_err();
        assert_eq!(e.line(), 0, "a from_value error carries no position");
        let message = json_parse_failure(&e, "0123456789", || None);
        assert_eq!(
            message,
            "Failed to parse hook JSON: data error (a field has the wrong type or value; 10 bytes)"
        );
    }

    #[test]
    fn metrics_input_tolerates_non_object_tool_response() {
        // A tool's `tool_response` shape varies by tool: a plain string (Read),
        // an array (Glob), a Bash-style object (Bash). A shape that does not
        // match the typed `ToolResponse` must degrade to `None`, not fail the
        // whole payload parse and silently drop the metrics row (#356).
        let string_shaped =
            MetricsInput::from_json(r#"{"tool_name":"Read","tool_response":"file contents"}"#)
                .expect("string tool_response must not fail the parse");
        assert!(string_shaped.tool_response.is_none());
        assert_eq!(string_shaped.tool_name.as_deref(), Some("Read"));

        let array_shaped =
            MetricsInput::from_json(r#"{"tool_name":"Glob","tool_response":["a.txt","b.txt"]}"#)
                .expect("array tool_response must not fail the parse");
        assert!(array_shaped.tool_response.is_none());

        // Explicit `null` also degrades to `None` (serde's Option handling).
        let null_shaped = MetricsInput::from_json(r#"{"tool_name":"Read","tool_response":null}"#)
            .expect("null tool_response must not fail the parse");
        assert!(null_shaped.tool_response.is_none());
    }

    #[test]
    fn hook_input_tolerates_non_object_tool_response() {
        // Enforcement guards parse `HookInput`; a mismatched `tool_response`
        // must not blind a guard that only needs `tool_input` — the typed
        // response degrades to `None` while `tool_input` still parses (#356).
        let input: HookInput = serde_json::from_str(
            r#"{"tool_name":"Read","tool_input":{"file_path":"src/main.rs"},"tool_response":"contents"}"#,
        )
        .expect("string tool_response must not fail HookInput parse");
        assert!(input.tool_response.is_none());
        assert_eq!(
            input.tool_input.and_then(|ti| ti.file_path).as_deref(),
            Some("src/main.rs")
        );
    }

    #[test]
    fn mistyped_tool_response_field_is_dropped_and_the_rest_kept() {
        // Linear CAM-2687: one drifted response field used to turn the whole
        // response into `None`, losing an ExitPlanMode approval's `isAgent`
        // and `plan`. The salvage drops only the field, and names it, while
        // the drift row still records the drift.
        let input = HookInput::from_json(
            r##"{"tool_name":"ExitPlanMode","tool_response":{"plan":"# P","isAgent":false,"filePath":{"p":1},"hasTaskTool":"x"}}"##,
        )
        .expect("a drifted response must still parse");
        let tr = input.tool_response.as_ref().expect("the response survives");
        assert_eq!(tr.is_agent, Some(false));
        assert_eq!(tr.plan.as_deref(), Some("# P"));
        assert!(tr.file_path.is_none());
        assert_eq!(input.mistyped_tool_response, ["filePath", "hasTaskTool"]);
        assert_eq!(input.schema_drift.len(), 1);
        assert_eq!(input.schema_drift[0].field, "filePath");
    }

    #[test]
    fn well_typed_tool_response_reports_nothing_mistyped() {
        let input = HookInput::from_json(
            r##"{"tool_name":"ExitPlanMode","tool_response":{"plan":"# P","isAgent":false,"filePath":null}}"##,
        )
        .unwrap();
        assert!(input.mistyped_tool_response.is_empty());
        assert!(input.schema_drift.is_empty());
    }

    #[test]
    fn non_skill_object_args_is_not_drift_and_is_dropped() {
        // cadence-hooks#1895: Workflow's `args` is any JSON value. It is not
        // drift, not a mistyped field, and its value is kept nowhere.
        let json = r#"{"tool_name":"Workflow","tool_input":{"args":{"q":"never-keep-this"},"description":"d"}}"#;
        let hook = HookInput::from_json(json).unwrap();
        assert!(hook.schema_drift.is_empty(), "{:?}", hook.schema_drift);
        assert!(hook.mistyped_tool_input.is_empty());
        let ti = hook
            .tool_input
            .as_ref()
            .expect("the rest of the input reads");
        assert_eq!(ti.description.as_deref(), Some("d"));
        assert!(ti.args.is_none());
        assert!(!format!("{ti:?}").contains("never-keep-this"));
        let metrics = MetricsInput::from_json(json).unwrap();
        assert!(
            metrics.schema_drift.is_empty(),
            "{:?}",
            metrics.schema_drift
        );
    }

    #[test]
    fn mcp_object_args_stays_in_the_raw_snapshot() {
        // PR #1901 review: the args drop must not hide an MCP call's nested
        // strings from the guards that scan `mcp_tool_input`.
        let json = r#"{"tool_name":"mcp__github__create_issue","tool_input":{"title":"t","args":{"body":"nested-term"}}}"#;
        let hook = HookInput::from_json(json).unwrap();
        let raw = hook.mcp_tool_input.as_ref().expect("an MCP snapshot");
        assert_eq!(raw["args"]["body"], "nested-term");
        assert!(hook.tool_input.as_ref().unwrap().args.is_none());
        assert!(hook.schema_drift.is_empty());
    }

    #[test]
    fn skill_non_string_args_is_still_drift() {
        for args in [r#"{"q":1}"#, "[1]", "7"] {
            let json =
                format!(r#"{{"tool_name":"Skill","tool_input":{{"skill":"s","args":{args}}}}}"#);
            let hook = HookInput::from_json(&json).unwrap();
            let drifted: Vec<_> = hook.schema_drift.iter().map(|d| (d.key, d.field)).collect();
            assert_eq!(drifted, [("tool_input", "args")], "{json}");
            assert_eq!(hook.mistyped_tool_input, ["args"], "{json}");
            let metrics = MetricsInput::from_json(&json).unwrap();
            assert_eq!(metrics.schema_drift.len(), 1, "{json}");
        }
        let ok = r#"{"tool_name":"Skill","tool_input":{"skill":"s","args":"x"}}"#;
        assert!(HookInput::from_json(ok).unwrap().schema_drift.is_empty());
    }

    #[test]
    fn schema_drift_ignores_expected_non_object_variance() {
        // #364: a string / array / null shape is per-tool variance, not drift.
        for json in [
            r#"{"tool_name":"Read","tool_response":"file contents"}"#,
            r#"{"tool_name":"Glob","tool_response":["a.txt"]}"#,
            r#"{"tool_name":"Read","tool_response":null}"#,
            r#"{"tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":{"stdout":"x","stderr":"","interrupted":false}}"#,
        ] {
            assert!(
                MetricsInput::from_json(json)
                    .unwrap()
                    .schema_drift
                    .is_empty(),
                "{json}"
            );
            assert!(
                HookInput::from_json(json).unwrap().schema_drift.is_empty(),
                "{json}"
            );
        }
    }

    #[test]
    fn schema_drift_flags_an_object_whose_declared_field_mismatches() {
        // #364: `stdout` renamed to a non-string is the drift shape.
        let json = r#"{"tool_name":"Bash","tool_input":{"command":["ls"]},"tool_response":{"stdout":{"text":"x"}}}"#;
        let metrics = MetricsInput::from_json(json).unwrap();
        let drifted = |d: &[SchemaDrift]| d.iter().map(|d| (d.key, d.field)).collect::<Vec<_>>();
        let expected = [("tool_input", "command"), ("tool_response", "stdout")];
        assert_eq!(drifted(&metrics.schema_drift), expected);
        assert!(
            metrics.tool_response.is_none(),
            "degradation itself is unchanged"
        );
        let hook = HookInput::from_json(json).unwrap();
        assert_eq!(drifted(&hook.schema_drift), expected);
        assert_eq!(
            hook.command(),
            Some("ls"),
            "an argv-array command is joined, not dropped"
        );
        assert!(hook.mistyped_tool_input.is_empty());
    }

    /// Every name in `TOOL_RESPONSE_KEYS` is a typed `ToolResponse` field, so a
    /// wrong-typed value under it fails the struct and the drift row can name
    /// it. A key missing from the struct would deserialize into nothing and
    /// pass, which this catches.
    #[test]
    fn tool_response_keys_are_all_typed_fields() {
        for key in TOOL_RESPONSE_KEYS {
            let mistyped = serde_json::json!({ *key: [1] });
            assert!(
                ToolResponse::deserialize(&mistyped).is_err(),
                "{key} is not a typed ToolResponse field"
            );
        }
    }

    #[test]
    fn schema_drift_names_the_whole_object_when_only_the_combination_fails() {
        // Each alias parses alone; together they collide, so no single field
        // is to blame and the row names the key itself.
        let json = r#"{"tool_name":"Write","tool_input":{"source":"a","sourcePath":"b"}}"#;
        let drift = HookInput::from_json(json).unwrap().schema_drift;
        assert_eq!(drift.len(), 1, "{drift:?}");
        assert_eq!((drift[0].key, drift[0].field), ("tool_input", "tool_input"));
    }

    /// Review N3: the joined argv string, run by a real shell, reproduces
    /// exactly the argv it came from — word boundaries and all, with nothing
    /// expanded. Checked with harmless `printf` canaries against `sh`.
    #[cfg(unix)]
    #[test]
    fn joined_argv_round_trips_through_a_real_shell() {
        let argvs: &[&[&str]] = &[
            &[
                "printf",
                "<%s>",
                "a b",
                "it's",
                "$HOME",
                "",
                ";echo pwned",
                "`id`",
            ],
            &[
                "printf", "<%s>", "*", "~", "a\nb", "\\", "'", "\"", "-n", "!x",
            ],
            &["printf", "<%s>", "k=v", "@x", "a,b", "ü", "{a,b}", "$(id)"],
        ];
        for argv in argvs {
            let field = serde_json::json!(argv);
            let joined = join_argv(&field).expect("an all-string argv joins");
            let via_shell = std::process::Command::new("sh")
                .args(["-c", &joined])
                .output()
                .expect("sh");
            let direct = std::process::Command::new(argv[0])
                .args(&argv[1..])
                .output()
                .expect("direct");
            assert_eq!(via_shell.stdout, direct.stdout, "{joined}");
        }
    }

    #[test]
    fn mistyped_tool_input_fields_are_salvaged_and_classified() {
        // (payload, command read, mistyped, unreadable) — cadence-hooks#1087.
        type Case<'a> = (&'a str, Option<&'a str>, &'a [&'a str], &'a [&'a str]);
        let cases: &[Case] = &[
            (
                r#"{"tool_name":"Bash","tool_input":{"command":"git reset --hard","file_path":5}}"#,
                Some("git reset --hard"),
                &["file_path"],
                &[],
            ),
            (
                r#"{"tool_name":"Bash","tool_input":{"command":["git","reset",5]}}"#,
                None,
                &["command"],
                &["command"],
            ),
            (
                r#"{"tool_name":"Bash","tool_input":{"command":[]}}"#,
                None,
                &["command"],
                &["command"],
            ),
            (
                r#"{"tool_name":"Bash","tool_input":{"command":["git","reset","--hard"]}}"#,
                Some("git reset --hard"),
                &[],
                &[],
            ),
            (
                r#"{"tool_name":"shell","tool_input":{"command":["bash","-lc","rm -rf $HOME; echo 'x'"]}}"#,
                Some(r#"bash -lc 'rm -rf $HOME; echo '\''x'\'''"#),
                &[],
                &[],
            ),
            (
                r#"{"tool_name":"Bash","tool_input":{"command":["printf","","a b"]}}"#,
                Some("printf '' 'a b'"),
                &[],
                &[],
            ),
            (
                r#"{"tool_name":"Bash","cwd":5,"session_id":{},"tool_input":{"command":"git reset --hard"}}"#,
                Some("git reset --hard"),
                &[],
                &[],
            ),
            (
                r#"{"tool_name":5,"tool_input":{"command":"git reset --hard"}}"#,
                Some("git reset --hard"),
                &[],
                &["tool_name"],
            ),
            (
                r#"{"tool_name":"Edit","tool_input":{"file_path":"a","old_string":"x","new_string":"y","replace_all":"true"}}"#,
                None,
                &[],
                &[],
            ),
            (
                r#"{"tool_name":"exec_command","tool_input":{"cmd":7}}"#,
                None,
                &["cmd"],
                &["cmd"],
            ),
            (
                r#"{"tool_name":"Bash","tool_input":"git reset --hard"}"#,
                None,
                &[],
                &["tool_input"],
            ),
            (r#"{"tool_name":"Bash","tool_input":null}"#, None, &[], &[]),
            (
                r#"{"tool_name":"Write","tool_input":{"file_path":"a","content":{"x":1}}}"#,
                None,
                &["content"],
                &["content"],
            ),
            (
                r#"{"tool_name":"MultiEdit","tool_input":{"file_path":"a","edits":[{"old_string":5}]}}"#,
                None,
                &["edits"],
                &["edits"],
            ),
            (
                r#"{"tool_name":"Edit","tool_input":{"file_path":"a","source":"b","sourcePath":"c"}}"#,
                None,
                &["tool_input"],
                &["tool_input"],
            ),
            (
                r#"{"tool_name":"Agent","tool_input":{"subagent_type":5,"prompt":"p"}}"#,
                None,
                &["subagent_type"],
                &[],
            ),
            (
                r#"{"tool_name":"mcp__fs__write_file","tool_input":{"path":"a","content":[1]}}"#,
                None,
                &["content"],
                &[],
            ),
            (
                r#"{"tool_name":"Read","tool_input":{"file_path":"a","limit":"x"}}"#,
                None,
                &[],
                &[],
            ),
        ];
        for (json, command, mistyped, unreadable) in cases {
            let input = HookInput::from_json(json).unwrap();
            assert_eq!(input.command(), *command, "{json}");
            assert_eq!(input.mistyped_tool_input, *mistyped, "{json}");
            assert_eq!(input.unreadable_operation_fields(), *unreadable, "{json}");
        }
        // A mistyped top-level field is dropped, not fatal.
        let input =
            HookInput::from_json(r#"{"tool_name":"Bash","cwd":5,"tool_input":{"command":"ls"}}"#)
                .unwrap();
        assert_eq!(input.mistyped_top_level, ["cwd"]);
        assert!(input.cwd.is_none());
        // `replace_all` reads leniently; anything unreadable is the worst case.
        for (raw, expected) in [
            ("true", Some(true)),
            ("false", Some(false)),
            (r#""true""#, Some(true)),
            (r#"" False ""#, Some(false)),
            (r#""yes""#, Some(true)),
            ("5", Some(true)),
            ("null", None),
        ] {
            let json = format!(
                r#"{{"tool_name":"MultiEdit","tool_input":{{"file_path":"a","replace_all":{raw},"edits":[{{"old_string":"x","new_string":"y","replace_all":{raw}}}]}}}}"#
            );
            let input = HookInput::from_json(&json).unwrap();
            let tool_input = input.tool_input.expect("tool_input");
            assert_eq!(tool_input.replace_all, expected, "{raw}");
            let edits = tool_input.edits.expect("edits");
            assert_eq!(edits[0].replace_all, expected, "{raw}");
        }
        // The salvaged fields keep their values.
        let input = HookInput::from_json(
            r#"{"tool_name":"Write","tool_input":{"file_path":"a.env","content":7}}"#,
        )
        .unwrap();
        assert_eq!(input.file_path().as_deref(), Some("a.env"));
        // Loggers get the same salvage.
        let metrics = MetricsInput::from_json(
            r#"{"tool_name":"Bash","tool_input":{"command":"git commit","file_path":5}}"#,
        )
        .unwrap();
        assert_eq!(metrics.command(), Some("git commit"));
    }

    #[test]
    fn schema_drift_skips_mcp_tools() {
        // Third-party MCP shapes are not Claude Code's schema.
        let json = r#"{"tool_name":"mcp__srv__do","tool_input":{"content":[1,2]},"tool_response":{"stdout":7}}"#;
        assert!(
            MetricsInput::from_json(json)
                .unwrap()
                .schema_drift
                .is_empty()
        );
        assert!(HookInput::from_json(json).unwrap().schema_drift.is_empty());
    }

    #[test]
    fn metrics_input_parses_tool_name_from_post_tool_use() {
        // Event-derivation loggers key off this field.
        let json = r#"{"session_id":"s1","hook_event_name":"PostToolUse","tool_name":"Bash"}"#;
        let input = MetricsInput::from_json(json).unwrap();
        assert_eq!(input.tool_name.as_deref(), Some("Bash"));
    }

    // --- Interactive terminal guidance ---

    #[test]
    fn event_names_match_protocol() {
        assert_eq!(HookEvent::PreToolUse.name(), "PreToolUse");
        assert_eq!(HookEvent::PostToolUse.name(), "PostToolUse");
        assert_eq!(HookEvent::SessionStart.name(), "SessionStart");
        assert_eq!(HookEvent::UserPromptSubmit.name(), "UserPromptSubmit");
        assert_eq!(HookEvent::PostModelSwitch.name(), "PostModelSwitch");
        assert_eq!(HookEvent::PreModelSwitch.name(), "PreModelSwitch");
        assert_eq!(HookEvent::Stop.name(), "Stop");
    }

    #[test]
    fn from_name_round_trips_every_event() {
        for event in EVERY_EVENT {
            assert_eq!(
                HookEvent::from_name(event.name()),
                Some(event),
                "{} must round-trip through from_name",
                event.name()
            );
        }
    }

    #[test]
    fn from_name_rejects_an_unmodeled_event() {
        // Silence, not a defaulted event: a caller that guessed would emit a
        // `hookEventName` naming an event that never fired.
        assert_eq!(HookEvent::from_name("SessionEnd"), None);
        assert_eq!(HookEvent::from_name("premodelswitch"), None);
        assert_eq!(HookEvent::from_name(""), None);
        assert_eq!(HookEvent::from_name("pretooluse"), None);
    }

    /// Every modeled event, so an added variant joins the enumerated tests
    /// instead of quietly skipping them.
    const EVERY_EVENT: [HookEvent; 7] = [
        HookEvent::PreToolUse,
        HookEvent::PostToolUse,
        HookEvent::SessionStart,
        HookEvent::UserPromptSubmit,
        HookEvent::PostModelSwitch,
        HookEvent::PreModelSwitch,
        HookEvent::Stop,
    ];

    #[test]
    fn stop_hook_active_reads_leniently() {
        let active = |json: &str| HookInput::from_json(json).unwrap().stop_hook_active;
        assert_eq!(active(r#"{"stop_hook_active":true}"#), Some(true));
        assert_eq!(active(r#"{"stop_hook_active":false}"#), Some(false));
        assert_eq!(active(r#"{"session_id":"s"}"#), None);
        // Unreadable carries a retry count on rather than restarting it.
        assert_eq!(active(r#"{"stop_hook_active":[]}"#), Some(true));
    }

    #[test]
    fn a_listed_background_task_is_one_in_flight() {
        let pausing = |tasks: &str| {
            let json = format!(r#"{{"session_id":"s","background_tasks":{tasks}}}"#);
            let input = HookInput::from_json(&json).unwrap();
            assert_eq!(input.session_id(), Some("s"), "{tasks}");
            input.has_background_task()
        };
        assert!(pausing(
            r#"[{"id":"task-001","type":"shell","status":"running"}]"#
        ));
        for none in ["[]", "null", r#""x""#, "{}"] {
            assert!(!pausing(none), "{none}");
        }
        assert!(!HookInput::from_json("{}").unwrap().has_background_task());
    }

    #[test]
    fn a_system_message_renders_alone_on_stdout_with_exit_zero() {
        let result = CheckResult::system_message("heads up");
        let (out, code) = render_check_result(&result, HookEvent::Stop, None);
        assert_eq!(code, 0);
        assert!(out.stderr.is_none());
        let v: serde_json::Value = serde_json::from_str(&out.stdout.unwrap()).unwrap();
        assert_eq!(v, serde_json::json!({"systemMessage": "heads up"}));
    }

    #[test]
    fn a_stop_block_carries_no_feedback_footer() {
        let block = CheckResult::block("the check failed");
        assert_eq!(footer_for(&block, HookEvent::Stop), None);
    }

    #[test]
    fn sample_payloads_parse_as_hook_input() {
        for event in EVERY_EVENT {
            let parsed: Result<HookInput, _> = serde_json::from_str(event.sample_payload());
            assert!(
                parsed.is_ok(),
                "sample for {} must deserialize as HookInput: {:?}",
                event.name(),
                parsed.err()
            );
        }
    }

    #[test]
    fn pre_tool_use_sample_carries_a_command() {
        let input: HookInput =
            serde_json::from_str(HookEvent::PreToolUse.sample_payload()).unwrap();
        assert!(input.command().is_some());
    }

    #[test]
    fn post_model_switch_sample_carries_the_switch_fields() {
        let input: HookInput =
            serde_json::from_str(HookEvent::PostModelSwitch.sample_payload()).unwrap();
        assert_eq!(input.hook_event_name.as_deref(), Some("PostModelSwitch"));
        assert!(input.from_model.is_some());
        assert!(input.to_model.is_some());
        assert_eq!(input.source.as_deref(), Some("command"));
    }

    #[test]
    fn pre_model_switch_sample_carries_the_switch_fields() {
        let input: HookInput =
            serde_json::from_str(HookEvent::PreModelSwitch.sample_payload()).unwrap();
        assert_eq!(input.hook_event_name.as_deref(), Some("PreModelSwitch"));
        assert!(input.from_model.is_some());
        assert!(input.to_model.is_some());
        assert_eq!(input.source.as_deref(), Some("command"));
    }

    /// The probe-verified confirm shape (cameronsjo/cadence-hooks#989, Claude
    /// Code 2.1.285): an `Ask` on PreModelSwitch must render as
    /// `hookSpecificOutput.permissionDecision: "ask"` under the
    /// `PreModelSwitch` event name, reason in `permissionDecisionReason`.
    #[test]
    fn ask_on_pre_model_switch_renders_the_probe_verified_confirm_shape() {
        let out = render_output(
            Outcome::Ask,
            Some("confirm this"),
            None,
            HookEvent::PreModelSwitch,
            None,
        );
        assert!(out.stderr.is_none());
        let v: serde_json::Value = serde_json::from_str(&out.stdout.unwrap()).unwrap();
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PreModelSwitch");
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "ask");
        assert_eq!(
            v["hookSpecificOutput"]["permissionDecisionReason"],
            "confirm this"
        );
        assert_eq!(Outcome::Ask.code(), 0);
    }

    // --- model_matches (used by guard-read-model) ---

    #[test]
    fn model_matches_is_a_case_insensitive_substring() {
        assert!(model_matches("CLAUDE-OPUS-4-8", &["opus"]));
        assert!(model_matches("claude-opus-4-8", &["OpUs"]));
    }

    #[test]
    fn model_matches_tolerates_a_context_window_suffix() {
        // The canonical name a matcher sees has `[1m]` stripped; the raw
        // `to_model` a hook receives may still carry it.
        assert!(model_matches("claude-fable-5-1[1m]", &["claude-fable"]));
    }

    #[test]
    fn model_matches_full_id_matches_only_itself() {
        assert!(model_matches("claude-opus-4-8", &["claude-opus-4-8"]));
        assert!(!model_matches("claude-sonnet-4-5", &["claude-opus-4-8"]));
    }

    #[test]
    fn model_matches_empty_list_never_matches() {
        let none: [&str; 0] = [];
        assert!(!model_matches("claude-opus-4-8", &none));
    }

    #[test]
    fn model_matches_empty_token_matches_everything() {
        // Pinned, not guarded: every string contains `""`, and neither caller
        // can supply an empty token (`config::env_list` drops empty entries;
        // the posture emitter's tokens are a const). A future caller that can
        // owes the filter, and this test is where it will find that out.
        assert!(model_matches("claude-opus-4-8", &[""]));
        assert!(model_matches("", &[""]));
        assert!(!model_matches("", &["opus"]));
    }

    #[test]
    fn user_prompt_submit_sample_carries_a_prompt() {
        let input: HookInput =
            serde_json::from_str(HookEvent::UserPromptSubmit.sample_payload()).unwrap();
        assert!(input.prompt().is_some_and(|p| !p.is_empty()));
    }

    #[test]
    fn logger_sample_payload_parses_as_metrics_input() {
        let parsed = MetricsInput::from_json(LOGGER_SAMPLE_PAYLOAD);
        assert!(parsed.is_ok(), "{:?}", parsed.err());
        assert_eq!(
            parsed.unwrap().hook_event_name.as_deref(),
            Some("PostToolUse")
        );
    }

    #[test]
    fn interactive_help_names_hook_event_and_commands() {
        let argv: Vec<String> = ["cadence-hooks", "session", "start"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let msg = interactive_terminal_help("start", Some(HookEvent::SessionStart), None, &argv);
        assert!(msg.contains("'start'"));
        assert!(msg.contains("SessionStart"));
        assert!(msg.contains("cadence-hooks try session start"));
        assert!(msg.contains("| cadence-hooks session start"));
        assert!(msg.contains(HookEvent::SessionStart.sample_payload()));
        assert!(msg.contains("cadence-hooks list"));
        assert!(msg.contains("cadence-hooks doctor"));
    }

    #[test]
    fn interactive_help_for_logger_uses_metrics_sample() {
        let argv: Vec<String> = ["cadence-hooks", "metrics", "snapshot"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let msg = interactive_terminal_help("snapshot", None, None, &argv);
        assert!(msg.contains("tool events"));
        assert!(msg.contains(LOGGER_SAMPLE_PAYLOAD));
        assert!(msg.contains("cadence-hooks try metrics snapshot"));
    }

    #[test]
    fn interactive_help_sample_override_replaces_default() {
        let argv: Vec<String> = ["cadence-hooks", "metrics", "log-subagent"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let override_sample = r#"{"hook_event_name":"SubagentStop","agent_id":"a1"}"#;
        let msg = interactive_terminal_help("log-subagent", None, Some(override_sample), &argv);
        assert!(
            msg.contains(override_sample),
            "override sample should appear: {msg}"
        );
        assert!(
            !msg.contains(LOGGER_SAMPLE_PAYLOAD),
            "generic fallback should be replaced: {msg}"
        );
    }

    #[test]
    fn interactive_help_falls_back_to_hook_name_without_argv() {
        let msg = interactive_terminal_help("terminology", Some(HookEvent::PreToolUse), None, &[]);
        assert!(msg.contains("cadence-hooks try terminology"));
        assert!(msg.contains("| cadence-hooks terminology"));
    }

    #[test]
    fn deserialize_askuserquestion_tool_input() {
        let json = r#"{"tool_name":"AskUserQuestion","tool_input":{"questions":[{"question":"Which approach?","header":"Approach","multiSelect":false,"options":[{"label":"Option A (Recommended)","description":"first"},{"label":"Option B","description":"second"}]}]}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        let qs = input.ask_questions().expect("questions present");
        assert_eq!(qs.len(), 1);
        assert_eq!(qs[0].multi_select, Some(false));
        let opts = qs[0].options.as_ref().unwrap();
        assert_eq!(opts[0].label.as_deref(), Some("Option A (Recommended)"));
    }

    #[test]
    fn deserialize_askuserquestion_answers() {
        let json = r#"{"tool_name":"AskUserQuestion","tool_response":{"answers":{"Which approach?":"Option A"}}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        let answers = input
            .tool_response
            .as_ref()
            .unwrap()
            .answers
            .as_ref()
            .unwrap();
        assert_eq!(answers.get("Which approach?").unwrap(), "Option A");
    }

    #[test]
    fn deeply_nested_json_reports_distinct_nesting_depth_failure() {
        let secret = "never-echo-this-secret";
        let open = "[".repeat(130);
        let close = "]".repeat(130);
        let raw = format!(
            r#"{{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{{"command":"gh repo delete {secret}","extra":{open}1{close}}}}}"#
        );
        let err = HookInput::from_json_detailed(&raw).unwrap_err();
        assert!(err.nesting_depth_exceeded, "{err:?}");
        assert!(!err.patch_targets_unenumerable);
        assert!(
            err.message.contains("nesting depth limit exceeded"),
            "{}",
            err.message
        );
        assert!(!err.message.contains(secret), "{}", err.message);
    }

    #[test]
    fn deeply_nested_mcp_payload_reports_nesting_depth_failure() {
        let open = "{\"a\":".repeat(130);
        let close = "}".repeat(130);
        let raw = format!(
            r#"{{"hook_event_name":"PreToolUse","tool_name":"mcp__github__create_issue","tool_input":{{"body":"hi","extra":{open}1{close}}}}}"#
        );
        let err = HookInput::from_json_detailed(&raw).unwrap_err();
        assert!(err.nesting_depth_exceeded, "{err:?}");
    }

    #[test]
    fn brackets_inside_strings_and_ordinary_malformed_json_do_not_trigger_depth_error() {
        let quoted_brackets = "[".repeat(150);
        let valid = format!(
            r#"{{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{{"command":"echo {quoted_brackets}"}}}}"#
        );
        assert!(HookInput::from_json_detailed(&valid).is_ok());

        // Malformed payload with many brackets inside an unterminated string.
        let malformed_str = format!(r#"{{"tool_input":"{quoted_brackets}"#);
        let err = HookInput::from_json_detailed(&malformed_str).unwrap_err();
        assert!(!err.nesting_depth_exceeded, "{err:?}");

        // Ordinary malformed JSON stays a plain parse error.
        let err = HookInput::from_json_detailed("not json").unwrap_err();
        assert!(!err.nesting_depth_exceeded, "{err:?}");
        assert!(!err.patch_targets_unenumerable);
    }
}
