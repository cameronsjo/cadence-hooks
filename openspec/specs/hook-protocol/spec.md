# hook-protocol Specification

## Purpose
The contract every hook subcommand (`cadence-hooks <ns> <hook>`) follows with Claude Code: how it reads its stdin payload and answers, how it fails open, how the `CADENCE_BYPASS`, `CADENCE_DISABLE`, `CADENCE_HOOK_DEADLINE_MS` and `CLAUDE_CODE_REMOTE` variables change a run, the audit ledgers it writes, `cadence-hooks guardrails enforcement-status`, and `cadence-hooks group`.

## Requirements

### Requirement: Payload in, verdict out
A hook subcommand SHALL read one JSON payload on stdin and answer with one verdict. Allow MUST exit 0 with no output, or only a `systemMessage`. A nudge MUST exit 0 with a stdout `hookSpecificOutput` envelope carrying `hookEventName` and `additionalContext`. An ask MUST exit 0 with `permissionDecision: "ask"` and a `permissionDecisionReason`. A block MUST exit 2 with its reason on stderr and nothing on stdout. Messages SHALL be clamped to the per-hook output budget without changing the verdict.

#### Scenario: Block goes to stderr only
- **WHEN** `cadence-hooks cadence git-safety` receives a Bash payload for `git reset --hard`
- **THEN** it exits 2, stdout is empty, and stderr starts with `BLOCKED: git-safety`

#### Scenario: Fix hint rides the block
- **WHEN** a block carries a structured fix hint and its message has no `Fix:` line
- **THEN** the hint is appended to stderr as a `Fix:` line

#### Scenario: Nudge is an envelope on stdout
- **WHEN** a SessionStart payload reaches `cadence-hooks guardrails enforcement-status` with `CADENCE_BYPASS=1` set
- **THEN** it exits 0 and stdout is one JSON object whose `hookSpecificOutput.additionalContext` carries the report

#### Scenario: Ordinary command is silent
- **WHEN** `cadence-hooks cadence git-safety` receives a Bash payload for `git status`
- **THEN** it exits 0 with no stdout and no stderr

#### Scenario: Allow with a message for the person watching
- **WHEN** `cadence-hooks session stop-check` lets a worker stop on a check it gave up on
- **THEN** it exits 0 and stdout is one JSON object whose only key is `systemMessage`

### Requirement: Not run by hand
A hook subcommand whose stdin is a terminal SHALL print a `cadence-hooks try <ns> <hook>` hint with a sample payload and MUST exit 1 without waiting. A bare `cadence-hooks`, or a namespace with no hook, MUST exit 1 saying hooks are invoked by Claude Code plugins. An unknown subcommand or flag MUST exit 1, never 2, saying a plugin likely expects a newer cadence-hooks, and SHALL record a `version_mismatch` row in `failopen.jsonl`; a hook's same-day repeat of an unknown subcommand exits 0 silently.

#### Scenario: Bare run in a terminal
- **WHEN** an operator runs `cadence-hooks cadence git-safety` at a terminal with nothing piped
- **THEN** it prints the `cadence-hooks try` hint to stderr and exits 1

#### Scenario: Plugin newer than the binary
- **WHEN** a plugin runs `cadence-hooks future-ns hook` for the first time that day
- **THEN** the exit status is 1, stderr says `unrecognized subcommand or arguments`, and the tool call proceeds

### Requirement: Fail open on the binary's own failure
Per ADR-0001 a hook's own failure MUST NOT block. Invalid JSON input SHALL exit 0 with `Failed to parse hook JSON` on stderr and a `parse` row in `failopen.jsonl`, except an armed `obsidian vault-git-guard` (exit 2). A check panic SHALL print `This hook will not block your operation.` to stderr, log a `panic` row withholding the message (keeping length and source location), and exit 1. A logger MUST exit 0.

#### Scenario: Malformed payload
- **WHEN** `not json` is piped to `cadence-hooks cadence git-safety`
- **THEN** it exits 0 and `failopen.jsonl` gains a row with `"reason":"parse"` and `"subcommand":"git-safety"`

#### Scenario: Panic does not block
- **WHEN** a check panics while deciding
- **THEN** the hook exits 1, not 2, and the operation proceeds

### Requirement: Unreadable operation fields
When the payload parses but a field a guard judges is present with the wrong type, the readable fields SHALL be salvaged, and a command given as an array of strings SHALL be joined and judged. A security-critical guard whose judged field cannot be read MUST block, naming the field and never its value, and SHALL write an `unreadable_input` row. A non-critical hook MUST run on the salvaged input. A patch whose file targets cannot be enumerated MUST block on a security-critical guard.

#### Scenario: Argv-array command
- **WHEN** `tool_input.command` is `["git","reset","--hard"]` for `cadence git-safety`
- **THEN** the command is judged as `git reset --hard` and blocked

#### Scenario: Object-valued command
- **WHEN** `tool_input.command` is a JSON object for `cadence git-safety`
- **THEN** it exits 2 and stderr contains `command present with the wrong type`

#### Scenario: Advisory hook ignores the mistype
- **WHEN** `tool_input.command` is `["ls"]` for `guardrails warn-main-branch`
- **THEN** it exits 0

### Requirement: Deeply nested JSON blocks on security-critical guards
When a payload fails to parse because its JSON nesting exceeds the parser's depth limit, the failure SHALL be reported as a nesting-depth error without echoing payload text and logged as a `parse` row in `failopen.jsonl`. A security-critical guard, or a `group` containing one, MUST block (exit 2) naming the depth limit; a non-critical hook MUST fail open (exit 0). Ordinary malformed JSON MUST still fail open.

#### Scenario: Deeply nested payload on a security-critical guard
- **WHEN** a Bash payload for `guardrails guard-gh-dangerous` carries an extra field nested 130 levels deep
- **THEN** it exits 2, stderr names the nesting depth limit without payload text, and `failopen.jsonl` gains a `parse` row

#### Scenario: Deeply nested payload on a non-critical hook
- **WHEN** a Bash payload for `guardrails warn-main-branch` carries an extra field nested 130 levels deep
- **THEN** it exits 0 and `failopen.jsonl` gains a `parse` row

### Requirement: Git probe deadline
A hook SHALL bound the subprocess probes it spawns by an internal budget so it decides before Claude Code's external timeout. The budget MUST default to 3000 ms. `CADENCE_HOOK_DEADLINE_MS` SHALL clamp a positive value into 1000 to 4500 ms, fall back to the default when unparseable, and disable the budget at `0`. A probe that runs out of budget MUST degrade to the check's fail-open arm.

#### Scenario: Out-of-range override
- **WHEN** `CADENCE_HOOK_DEADLINE_MS=50` is set
- **THEN** the budget is 1000 ms

#### Scenario: Disabled budget
- **WHEN** `CADENCE_HOOK_DEADLINE_MS=0` is set
- **THEN** probes run unbounded

### Requirement: Deadline degradation is reported
When a probe ran out of budget and the final verdict is allow or nudge, the hook SHALL print a `probe deadline exceeded` line on stderr and write a `deadline` row to `failopen.jsonl`, or a `deadline_block_suppressed` row when a would-be block was lost. A run whose final verdict is block or ask MUST NOT write either row. Neither write SHALL change the verdict or exit code.

#### Scenario: Probe timeout on an allowed command
- **WHEN** a git probe exceeds the budget and the check then allows
- **THEN** the exit status is 0 and `failopen.jsonl` gains a `deadline` row naming the hook

#### Scenario: Probe timeout on a blocked command
- **WHEN** one segment's probe times out but a later segment blocks without a probe
- **THEN** the hook exits 2 and writes no deadline row

### Requirement: Cloud session policy
Every registered hook SHALL declare a remote policy of `run`, `self-disable` or `block-with-reason`. When `CLAUDE_CODE_REMOTE` is exactly `true`, a `self-disable` hook MUST exit 0 with no output before reading stdin, a `block-with-reason` hook MUST exit 2 with `is blocked in cloud sessions` and its reason, and a `run` hook SHALL behave as locally. Any other value, including `1` or `TRUE`, MUST NOT count as a cloud session.

#### Scenario: Worktree guard in the cloud
- **WHEN** `CLAUDE_CODE_REMOTE=true` and `guardrails enforce-worktree` receives any payload
- **THEN** it exits 0 with no output and does not read stdin

#### Scenario: Security guard in the cloud
- **WHEN** `CLAUDE_CODE_REMOTE=true` and `cadence git-safety` receives `git reset --hard`
- **THEN** it blocks exactly as it does locally

#### Scenario: Not the exact value
- **WHEN** `CLAUDE_CODE_REMOTE=1` and `guardrails enforce-worktree` runs
- **THEN** it runs its normal checks

#### Scenario: Machine-local hooks self-disable
- **WHEN** `CLAUDE_CODE_REMOTE=true` and a metrics logger, `guardrails warn-subagent-worktree` or `session persist-plan-approval` runs
- **THEN** it exits 0 with no output

### Requirement: Blanket bypass
When `CADENCE_BYPASS` is exactly `1`, every hook subcommand SHALL exit 0 before reading stdin, print `all enforcement bypassed (CADENCE_BYPASS=1)` to stderr, and append a `global_bypass` row to `bypasses.jsonl`. Any other value MUST NOT bypass. The exemption MUST go by subcommand position, not by any argument: the CLI commands and the `guardrails enforcement-status` hook MUST still run, and so MUST the `antigravity` adapter, whose hooks each apply the bypass themselves.

#### Scenario: Bypassed guard
- **WHEN** `CADENCE_BYPASS=1` and `cadence git-safety` receives `git reset --hard`
- **THEN** it exits 0 and stderr carries the bypass line

#### Scenario: Truthy but not 1
- **WHEN** `CADENCE_BYPASS=yes` and `cadence git-safety` receives `git reset --hard`
- **THEN** it blocks

#### Scenario: Exempt commands
- **WHEN** `CADENCE_BYPASS=1` and `list`, `manifest`, `configure`, `doctor`, `try`, `migrate-config`, `session declare|status|plans`, `metrics grade|price|rotate|cat` or `antigravity` runs
- **THEN** it runs normally, though each hook `antigravity` runs is still bypassed

#### Scenario: Argument that names a CLI command
- **WHEN** `CADENCE_BYPASS=1` and `cadence-hooks metrics log-commit --prices try` runs
- **THEN** it is bypassed, because `try` is not in the subcommand position

### Requirement: Selective disable
`CADENCE_DISABLE` SHALL be read per invocation as a list of exact hook names separated by commas or whitespace. A named hook that is not protected MUST exit 0 before reading stdin, print `'<hook>' disabled via CADENCE_DISABLE` to stderr, and append a `global_disable` row to `bypasses.jsonl`. A named protected guard MUST still run and SHALL print `refusing to disable protected guard '<hook>'` to stderr.

#### Scenario: Protected guard keeps running
- **WHEN** `CADENCE_DISABLE=git-safety` and `cadence git-safety` receives `git reset --hard`
- **THEN** stderr carries the refusal line and the exit status is 2

#### Scenario: Advisory hook switched off
- **WHEN** `CADENCE_DISABLE=warn-main-branch` and `guardrails warn-main-branch` runs
- **THEN** it exits 0 without reading stdin and `bypasses.jsonl` gains a `global_disable` row

#### Scenario: The protected set
- **WHEN** `CADENCE_DISABLE` names `prevent-secret-leaks`, `prevent-secret-writes`, `prevent-secret-push`, `redact-external-content`, `git-safety`, `guard-gh-dangerous`, `guard-gh-write`, `redact-secret-output`, `guard-op-vault-scan`, `guard-sops-decrypt`, `guard-runbook-scrub`, `guard-browser-device`, `guard-dotfiles`, `guard-read-model`, `trash-guard` or `enforcement-status`
- **THEN** that hook still runs

#### Scenario: Masking survives a disable
- **WHEN** `CADENCE_DISABLE=redact-secret-output`, neither `CADENCE_ALLOW_SECRET_OUTPUT` nor `CADENCE_BYPASS=1` is set, and a Bash result prints a credential token
- **THEN** `cadence redact-secret-output` still returns the output with the token masked

#### Scenario: Space-separated list
- **WHEN** `CADENCE_DISABLE="warn-main-branch enforce-worktree"` and `guardrails warn-main-branch` runs
- **THEN** it exits 0 without reading stdin, as with the comma-separated form

### Requirement: Session-start enforcement report
`cadence-hooks guardrails enforcement-status` SHALL run at SessionStart, MUST NOT block, and neither switch can silence it. It SHALL nudge with a report prefixed `[cadence-hooks enforcement-status]` when `CADENCE_BYPASS=1` is set, when `CADENCE_DISABLE` names a protected guard, or when an armed allow-switch is non-empty, and SHALL stay silent otherwise. It MUST print the `CADENCE_DISABLE` value only when it is a plain hook-name list of at most 120 characters, else `(value withheld)`.

#### Scenario: Bypass is reported
- **WHEN** a session starts with `CADENCE_BYPASS=1`
- **THEN** the context names every protected guard as switched off and says to check `.claude/settings.json`

#### Scenario: Armed allow-switches
- **WHEN** any of `CADENCE_ALLOW_SENSITIVE_TERMS`, `CADENCE_ALLOW_SECRET_OUTPUT`, `CADENCE_ALLOW_MAIN`, `CADENCE_NO_ENFORCE_WORKTREE`, `CADENCE_BYPASS`, `CADENCE_DISABLE`, `CADENCE_MARKER_DIR` or `CADENCE_METRICS_DIR` is non-empty
- **THEN** one line names each armed switch, except an acknowledged `CADENCE_ALLOW_MAIN`

#### Scenario: Normal session
- **WHEN** a session starts with no `CADENCE_*` switch set, outside a cloud session
- **THEN** it exits 0 with no output

### Requirement: Cloud enforcement status line
In a cloud session `enforcement-status` SHALL add `cadence-hooks: ARMED v<version>` when `CADENCE_ALLOWED_OWNERS` is non-blank, else `cadence-hooks: INERT (allowed owners not configured)`. It MUST omit that line under `CADENCE_BYPASS=1`, where the bypass report already says every guard is off.

#### Scenario: Cloud session without owners
- **WHEN** a session starts with `CLAUDE_CODE_REMOTE=true` and no `CADENCE_ALLOWED_OWNERS`
- **THEN** the context includes `cadence-hooks: INERT (allowed owners not configured)`

#### Scenario: Cloud session under the bypass
- **WHEN** a session starts with `CLAUDE_CODE_REMOTE=true`, `CADENCE_ALLOWED_OWNERS=me` and `CADENCE_BYPASS=1`
- **THEN** the context carries the bypass report and no `ARMED` line

### Requirement: Audit ledgers
Hooks SHALL append JSONL rows under the metrics directory (`CADENCE_METRICS_DIR` when non-empty, else `<config_dir>/cadence/metrics`, or an existing legacy `<config_dir>/metrics`). `denials.jsonl` gets a row per deny, ask or nudge; `bypasses.jsonl` a row when a switch or escape let an operation through (`CADENCE_ALLOW_MAIN` deduped as below); `failopen.jsonl` a row per fail-open; `hooks.jsonl` a row for a hook slower than `CADENCE_HOOK_TIMING_THRESHOLD_MS` (default 1000).

#### Scenario: Denial row
- **WHEN** `cadence git-safety` blocks `git reset --hard` in a session whose id is a UUID
- **THEN** `denials.jsonl` gains a row with `"hook":"git-safety"` and `"decision":"deny"`

#### Scenario: Session id that is not a UUID
- **WHEN** the same call carries `"session_id":"probe-1"`
- **THEN** the row goes to `denials.testrows.jsonl` instead (`metrics` spec, "Test-row side file")

#### Scenario: Nudge rows opted out
- **WHEN** `CADENCE_LOG_NUDGES=0` is set and a hook nudges
- **THEN** no `denials.jsonl` row is written for the nudge

#### Scenario: Env switch used twice in one session
- **WHEN** `CADENCE_ALLOW_MAIN` lets two commits through `enforce-worktree` in one session
- **THEN** `bypasses.jsonl` gains one `used` row for that session, hook, mechanism, working-directory repo, agent and tool; a secret-class switch such as `CADENCE_ALLOW_SECRET_PUSH` keeps a row per use

#### Scenario: Fail-open reasons
- **WHEN** a hook fails open
- **THEN** the `failopen.jsonl` row's `reason` is one of `parse`, `panic`, `version_mismatch`, `unreadable_input`, `schema_drift`, `deadline`, `deadline_block_suppressed`, `group_deadline`, `group_spawn`, `unjudged` or `ledger_write_failed`

### Requirement: Ledgers stay private and harmless
Ledger rows MUST name the hook, event, tool and repo, but MUST NOT contain command text, file paths or edited content. A failed ledger write MUST NOT change any verdict, message or exit code.

#### Scenario: Denial row carries no payload
- **WHEN** `cadence git-safety` blocks `git reset --hard`
- **THEN** the `denials.jsonl` row does not contain `reset`

#### Scenario: Read-only metrics directory
- **WHEN** the metrics directory cannot be written and a guard blocks
- **THEN** the guard still exits 2 with its unchanged stderr

### Requirement: Closed stdout
On Unix the binary SHALL restore the default SIGPIPE disposition before writing anything, so a write to a closed pipe ends the process by SIGPIPE instead of a panic, and MUST NOT write a `panic` row for it. A real write failure, such as a full disk, SHALL still panic and record a `panic` row.

#### Scenario: Output piped to head
- **WHEN** an operator runs `cadence-hooks list | head -1`
- **THEN** one line prints, no panic message appears, and `failopen.jsonl` gains no row

### Requirement: Group membership
`cadence-hooks group <ns>/<hook>...` SHALL run each listed check against one stdin payload in one process, each member on its own thread with its own git budget, panic guard, `CADENCE_DISABLE`, remote policy and audit rows. PreToolUse, PostToolUse and SessionStart checks MAY join, and so MAY the loggers `log-session-start`, `end` and `backstop-record`, which never block or emit. An unknown member, another logger, a CLI action, or a duplicate MUST be skipped with a notice while the others run.

#### Scenario: Bad members do not stop the rest
- **WHEN** `group cadence/git-safety cadence/nope metrics/snapshot` receives `ls`
- **THEN** git-safety runs, stderr carries one notice each for `cadence/nope` and `metrics/snapshot`, and the exit status is 1

#### Scenario: Unknown member is logged
- **WHEN** a group lists `cadence/nope`
- **THEN** `failopen.jsonl` gains a `version_mismatch` row for it

#### Scenario: Malformed payload
- **WHEN** a group of two members receives a payload that is not JSON
- **THEN** it exits 0 and writes one `parse` row per member

#### Scenario: SessionStart group
- **WHEN** `group cadence/platform-drift=<baseline> session/start metrics/log-session-start` receives a SessionStart payload for a repo
- **THEN** the session is registered, `state/<session_id>.start` is written, and one envelope carries the drift nudge and the start disclosures a separate run of each would print

#### Scenario: SessionEnd group
- **WHEN** `group session/end session/backstop-record` receives a SessionEnd payload
- **THEN** the session's registry record is removed and nothing is printed

### Requirement: Group refuses asyncRewake hooks
A hook listed in `registry::ASYNC_REWAKE_HOOKS` (today `verify-pr-autoclose-wait`) MUST NOT join a group. A group runs its members in the foreground and never renders the exit-2 stderr that wakes Claude, so such a member SHALL be skipped with a notice to wire it on its own with `asyncRewake: true`, while the others run.

#### Scenario: asyncRewake hook in a group
- **WHEN** `group guardrails/verify-pr-autoclose-wait guardrails/verify-pr-autoclose` receives a `gh pr merge 7` payload
- **THEN** only `verify-pr-autoclose` runs, and the notice for `verify-pr-autoclose-wait` says to wire it on its own with `asyncRewake: true`

### Requirement: Group member option
A group member MAY carry its one path option as `<ns>/<hook>=<value>`: `cadence/platform-drift=<path>` is `--baseline <path>`, `cadence/guard-held-close=<path>` is `--ledger <path>`, and `obsidian/vault-git-guard=<path>` is `--vault <path>`. The same `=<value>` on any other member MUST skip that member with a notice.

#### Scenario: Baseline through a group
- **WHEN** a group lists `cadence/platform-drift=<drifted baseline>`
- **THEN** it nudges as `platform-drift --baseline <drifted baseline>` does

#### Scenario: Option on a member that takes none
- **WHEN** a group lists `session/start=/x`
- **THEN** that member is skipped with a notice and the others run

### Requirement: Group results merge like separate processes
A group SHALL merge member verdicts as separate processes would: any block exits 2 with every blocker's message, then nudges and notices, on stderr; otherwise one exit-0 envelope carries every ask reason and every nudge; notices alone exit 1 on stderr. On PostToolUse an output rewrite SHALL survive a sibling block. After the git budget plus one second (9 s with the budget disabled) the group MUST emit what was decided, failing open for any member still running.

#### Scenario: One blocker among members
- **WHEN** `group cadence/git-safety cadence/terminology` receives `git reset --hard`
- **THEN** the exit status is 2 and stderr carries the git-safety block

#### Scenario: Slow member
- **WHEN** one member is still deciding when the group deadline passes
- **THEN** the group emits the other members' verdicts, logs `group_deadline` for the slow one, and adds a notice that it did not block

### Requirement: Confirm tier
A confirm-tier guard SHALL block the first attempt at an action (exit 2) with its reason and a line beginning `Are you sure?`, and SHALL allow the next attempt at the same action from the same `session_id` and `agent_id` within ten minutes, once. The pair is keyed by hook and an action the guard names: what it read, or the whole command normalized for spacing. A pass MUST write a `bypasses.jsonl` `used` row with kind `confirmed` and mechanism `confirm-retry`.

#### Scenario: Second attempt passes once
- **WHEN** a confirm-tier guard blocks an action in session S1, and S1 attempts the same action again in a new tool call within ten minutes
- **THEN** the second attempt is allowed and `bypasses.jsonl` gains a `used` row with `"kind":"confirmed"`; a third attempt blocks again

#### Scenario: Nothing else inherits the pass
- **WHEN** after a first attempt in S1, another session, a subagent of S1 (same `session_id`, its own `agent_id`), or S1 with a different action makes an attempt
- **THEN** each blocks with the `Are you sure?` line

#### Scenario: Expired attempt
- **WHEN** the retry comes more than ten minutes after the blocked attempt
- **THEN** it blocks and starts a new ten-minute window

#### Scenario: Several processes of one tool call
- **WHEN** a guard wired twice under one matcher runs twice for the blocked call, and twice for the retry
- **THEN** both processes of the blocked call block, both processes of the retry allow, and `bypasses.jsonl` gains one row

#### Scenario: A whole-command guard names the retry
- **WHEN** a guard keyed on the whole command arms a confirmation
- **THEN** its armed line says to run the identical command again, and that extra spaces or tabs between words are ignored

### Requirement: One confirmed row per confirmation
A confirmation SHALL write exactly one `confirmed` row, however many processes of the hook run for the passing call. The row records that the confirm-tier guard let the action through, not that the call ran: another hook on the same call MAY still block it, and the confirmation is spent either way; for `enforce-worktree` the 30-minute snooze is armed by then too.

#### Scenario: Two processes of the retry at once
- **WHEN** two processes of the retry start together and both read the blocked attempt's marker before either records the pass
- **THEN** both allow, and `bypasses.jsonl` gains one row

#### Scenario: Another hook blocks the confirmed call
- **WHEN** a confirm-tier guard passes a retry and another hook blocks the same tool call
- **THEN** the `confirmed` row stays, and the next attempt at the action blocks with the `Are you sure?` line

#### Scenario: Another hook blocks a confirmed enforce-worktree retry
- **WHEN** `enforce-worktree` passes a confirmed retry and another hook blocks the same tool call
- **THEN** the checkout's 30-minute snooze stays armed

### Requirement: Confirm tier fail directions
A confirm-tier block SHALL NOT pass, and SHALL end with `A second attempt will be blocked too:` and the reason, when the payload has no `session_id` or no usable `tool_use_id`, when the marker directory is not private, or when the marker cannot be written. An unreadable, malformed, symlinked, expired or future-stamped marker MUST count as absent, never as a confirmation.

#### Scenario: No session id
- **WHEN** a confirm-tier guard blocks a payload with no `session_id`, and the same payload is sent again
- **THEN** both attempts block with `A second attempt will be blocked too`

#### Scenario: Marker write fails
- **WHEN** the confirmation cannot be recorded
- **THEN** the guard blocks with `the confirmation could not be recorded`, and no attempt passes until a write succeeds

### Requirement: Phone-usable hard blocks
A hard block whose own escape needs the operator at a keyboard SHALL end with the sentence telling the model to stop and tell the operator in chat what was blocked, why, and what they can approve: `git-safety`'s dangerous-operation block, `prevent-secret-writes`' file blocks, `prevent-secret-push`'s found-secret block, `guard-sops-decrypt`, `guard-runbook-scrub`, `guard-gh-dangerous`'s repo delete, and `guard-gh-write`'s URL-argument fix. What these guards block is unchanged.

#### Scenario: Dangerous git operation
- **WHEN** `cadence git-safety` blocks `git reset --hard HEAD~1`
- **THEN** stderr ends with `tell them in chat what was blocked, why, and what they can approve.`

### Requirement: Schema drift rows name the tool and field
Each `schema_drift` row in `failopen.jsonl` SHALL carry `toolName` and `field`. `toolName` MUST be the payload's `tool_name` when it is 1 to 64 ASCII letters, digits or `_`, `"other"` for any other value, and `null` when the payload has none. `field` MUST be the alphabetically first modeled field of the drifted key whose value fails its typed shape on its own, or the key itself when every field passes alone. Both MUST be static or charset-checked names, never payload values.

#### Scenario: Mistyped tool_input field
- **WHEN** a Bash payload's `tool_input.description` is an object
- **THEN** the `schema_drift` row has `toolName` `Bash` and `field` `description`, and does not contain the object's text

#### Scenario: Unplain tool name
- **WHEN** a drifted payload's `tool_name` is `Bash; rm -rf ~`
- **THEN** the row's `toolName` is `other`

#### Scenario: Matching payload
- **WHEN** a Bash payload's `tool_input` matches its typed shape
- **THEN** no `schema_drift` row is written

### Requirement: Mistyped tool response fields are salvaged
When a payload's `tool_response` is an object and one of its modeled fields has the wrong type, that field SHALL be dropped and the rest of the response kept, the same way `tool_input` fields are salvaged. A non-object `tool_response` SHALL still read as absent. The `schema_drift` fail-open row SHALL still be written.

#### Scenario: Mistyped response field
- **WHEN** an `ExitPlanMode` `tool_response` carries `isAgent: false`, a plan, and a `filePath` that is a JSON object
- **THEN** the parsed response keeps `isAgent` and the plan, drops `filePath`, and a `schema_drift` row naming `filePath` is still written

### Requirement: Only a Skill call's args is typed
`tool_input.args` SHALL be typed as a string only when `tool_name` is `Skill`. A non-string `args` on any other tool SHALL be dropped from the typed input before the schema drift check, SHALL NOT write a `schema_drift` row, and its value MUST NOT be logged. For an MCP call (`mcp__*`) the value SHALL stay in the raw `tool_input` snapshot that the external-posting content guards scan.

#### Scenario: Workflow args object
- **WHEN** a `Workflow` payload's `tool_input.args` is a JSON object
- **THEN** no `schema_drift` row is written, and the parsed input has no `args`

#### Scenario: Skill args object
- **WHEN** a `Skill` payload's `tool_input.args` is a JSON object
- **THEN** the `schema_drift` row has `toolName` `Skill` and `field` `args`, and does not contain the object's text

#### Scenario: MCP args object
- **WHEN** an `mcp__github__create_issue` payload's `tool_input.args` is a JSON object holding a string
- **THEN** no `schema_drift` row is written, the typed input has no `args`, and the raw MCP `tool_input` snapshot still holds the nested string

### Requirement: Version-mismatch notice once a day
The notice for an unknown subcommand run with a hook payload on stdin, and for an unknown `group` member, SHALL show once per UTC day for each binary version, namespace and hook. A repeat that day MUST NOT print it: a standalone run exits 0 with no stderr, and a group drops the notice. The `version_mismatch` row is unchanged. A group's notice SHALL say the member did not run and name `cadence-hooks doctor` for the update command. An unreadable or unwritable marker MUST show the notice again.

#### Scenario: The same unknown hook again that day
- **WHEN** a plugin runs `cadence-hooks future-ns hook` a second time the same day
- **THEN** the exit status is 0 and stderr is empty

#### Scenario: Unknown member again that day
- **WHEN** a group that lists only `cadence/nope` runs a second time the same day
- **THEN** it exits 0 with no stderr

#### Scenario: Another unknown hook the same day
- **WHEN** `cadence-hooks future-ns other` runs after `future-ns hook` was named today
- **THEN** it exits 1 with its own notice

### Requirement: A hand-run typo fails every time
An unknown flag, or an unknown subcommand run without a hook payload on stdin (JSON with a non-empty `hook_event_name`), MUST exit 1 with the version-mismatch notice every time. It MUST NOT be silenced by the daily limit, so a caller that reads exit 0 with empty stderr as success never mistakes a run that did not happen for a clean one.

#### Scenario: A CLI typo run twice
- **WHEN** someone runs `cadence-hooks cadence redact-scan --no-such-flag` twice the same day
- **THEN** both runs exit 1 with the notice

### Requirement: Argument parse errors fail open
On a hook invocation, every argument parse error MUST exit 1, never 2, except `--help`, `--version` and a same-day repeat of an unknown subcommand. This covers a missing or invalid option value, a non-UTF-8 or missing argument, and an unknown subcommand or flag. Stderr SHALL then name the error, and `failopen.jsonl` SHALL gain a `version_mismatch` row naming its kind. A CLI action (not a hook, such as `cadence redact-scan`) exits 1 on an unknown subcommand or flag and 2 on any other usage error.

#### Scenario: Option value missing
- **WHEN** a plugin runs `cadence-hooks cadence platform-drift --baseline` with no value
- **THEN** the exit status is 1, stderr says the hook will not block, and `failopen.jsonl` gains a `version_mismatch` row with error `InvalidValue`

#### Scenario: Group with no members
- **WHEN** a plugin runs `cadence-hooks group` with no member
- **THEN** the exit status is 1 and `failopen.jsonl` gains a `version_mismatch` row with error `MissingRequiredArgument`

### Requirement: A PreToolUse block names the rest of its batch
Every PreToolUse block (exit 2) SHALL say once in its stderr that this call did not run and that other tool calls sent in the same message were not stopped and may already have run. A standalone block puts the line before the feedback footer. A `group` puts it last, reserving only the line's own length from the members' output budget. A PostToolUse block, a nudge and an ask MUST NOT carry it.

#### Scenario: Any guard blocks a call
- **WHEN** a guard blocks a PreToolUse call
- **THEN** stderr says other tool calls sent in the same message were not stopped by this block

#### Scenario: Two blockers in one group
- **WHEN** two members of a group block the same PreToolUse call
- **THEN** stderr carries that line once

#### Scenario: Payload no guard could read
- **WHEN** a security-critical guard blocks a PreToolUse payload it could not judge (unreadable patch targets, JSON nested too deep, a mistyped operation field)
- **THEN** stderr carries that line once

#### Scenario: One long block in a group
- **WHEN** one member of a group blocks a PreToolUse call with 8,000 UTF-16 units of text
- **THEN** stderr carries the whole text and that line

#### Scenario: PostToolUse block
- **WHEN** a hook blocks on PostToolUse
- **THEN** stderr carries no line about other tool calls

### Requirement: A logged tool's non-object input is drift
A `Skill` or `AskUserQuestion` payload whose `tool_input` is a string, array, number or boolean SHALL write a `schema_drift` row whose `field` is `tool_input`, because a logger reads its row from that object. A non-object `tool_input` of any other tool MUST NOT write a `schema_drift` row.

#### Scenario: Skill input is a string
- **WHEN** a `Skill` payload's `tool_input` is a string and `metrics log-skill` runs
- **THEN** the `skills.jsonl` row has a null `skill`, and `failopen.jsonl` gains a `schema_drift` row with `toolName` `Skill` that does not contain the string

#### Scenario: Read input is a string
- **WHEN** a `Read` payload's `tool_input` is a string
- **THEN** no `schema_drift` row is written

### Requirement: Denial rows name their rule
Each `denials.jsonl` row SHALL have a `rule` field holding the name of the rule that produced its `decision`, or null when the hook names none. A name SHALL be short kebab-case, unique within its hook, and a fixed string in the source; it MUST NOT be built from the payload. `git-safety` and `warn-overshare` SHALL name a rule on every block and nudge.

#### Scenario: Block by a named rule
- **WHEN** `cadence git-safety` blocks `git push --force origin main` or `git push origin +main`
- **THEN** the row has `"decision":"deny"` and `"rule":"force-push-protected"`

#### Scenario: Several rules in one command
- **WHEN** `cadence git-safety` judges `git rebase main && git reset --hard`
- **THEN** the row has the block's rule, `reset-hard`

#### Scenario: Several targets
- **WHEN** one call has several targets and they get different decisions
- **THEN** the row has the rule of the decision that won

#### Scenario: Hook that names no rules
- **WHEN** `cadence prevent-secret-leaks` blocks `cat .env`
- **THEN** the row has `"rule":null`

### Requirement: Acknowledged allow-main switch
`enforcement-status` SHALL leave `CADENCE_ALLOW_MAIN` out of the armed-switch line when `.config/cadence/acknowledged-switches`, under the home the account database names, has the line `<absolute path> CADENCE_ALLOW_MAIN` and that path equals the payload's `cwd` after symlinks are resolved. Blank lines and `#` comments are ignored. No environment variable, `HOME` and `CLAUDE_PROJECT_DIR` included, SHALL move the file or name the folder. Every other switch MUST always be reported.

#### Scenario: Acknowledged folder
- **WHEN** the file lists `/p/notes` and a session starts in `/p/notes` with only `CADENCE_ALLOW_MAIN` set
- **THEN** it exits 0 with no output

#### Scenario: Any other folder
- **WHEN** the file lists `/p/notes` and a session with `CADENCE_ALLOW_MAIN` set starts in another repository, in `/p/notes/sub`, in a linked worktree of `/p/notes`, or with no `cwd`
- **THEN** the armed-switch line names `CADENCE_ALLOW_MAIN`

#### Scenario: Another switch in the acknowledged folder
- **WHEN** a session starts in `/p/notes` with `CADENCE_ALLOW_MAIN` and `CADENCE_BYPASS=1` set
- **THEN** the bypass report and an armed-switch line naming `CADENCE_BYPASS` both show

#### Scenario: Repository redirects the home
- **WHEN** a repository's settings set `HOME` to a folder that holds its own `.config/cadence/acknowledged-switches`
- **THEN** that file is not read, and the armed-switch line names `CADENCE_ALLOW_MAIN`

### Requirement: Untrusted acknowledgement file
An acknowledgement file SHALL acknowledge nothing when it is missing, a symlink, not a regular file, unreadable, over 64 KiB, not UTF-8, owned by another user, writable by group or others, or has any line that is not a comment, blank, or an absolute path with no `.`, `..` or trailing slash followed by `CADENCE_ALLOW_MAIN`. On a platform with no unix owner and mode it MUST acknowledge nothing.

#### Scenario: Group-writable file
- **WHEN** the file lists the session's folder and has mode `0660`
- **THEN** the armed-switch line names `CADENCE_ALLOW_MAIN`

#### Scenario: Entry for another switch
- **WHEN** the file lists the session's folder correctly and has a second line `/p/notes CADENCE_BYPASS`
- **THEN** the whole file is refused, and the armed-switch line names `CADENCE_ALLOW_MAIN`
