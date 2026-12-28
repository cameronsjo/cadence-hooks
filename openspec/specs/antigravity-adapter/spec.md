# antigravity-adapter Specification

## Purpose

How `cadence-hooks antigravity` runs the hooks for Google Antigravity: the payload and answer translation, the event it picks, and what it answers when something fails.

## Requirements

### Requirement: Hooks run on an Antigravity payload
`cadence-hooks antigravity [--event <EVENT>] <namespace>/<hook>...` SHALL read one Antigravity hook payload on stdin, run the named hooks on its Claude Code equivalent, and answer with the verdict those hooks give Claude Code. Ledger rows SHALL carry the harness `antigravity`. The transcript path MUST NOT be passed on, since its format is not Claude Code's. The hooks SHALL see `CLAUDE_PROJECT_DIR` set to the first of the payload's `workspacePaths`, else its `cwd`.

#### Scenario: Dangerous command
- **WHEN** `cadence-hooks antigravity cadence/git-safety` receives a `run_command` with `CommandLine` `git reset --hard`
- **THEN** stdout is `{"decision":"deny","reason":…}` whose reason holds `BLOCKED: git-safety`, and the exit status is 0

### Requirement: Tool translation
`run_command` SHALL be read as `Bash` in its own `Cwd` when it names one; `view_file` and `read_file` as `Read`; `write_to_file` and `write_file` as `Write`; `replace_file_content`, `multi_replace_file_content` and `edit_file` as `Edit`; and `grep_search` as `Grep`. Any other tool SHALL keep its name and arguments. Arguments of the wrong type SHALL reach the hooks as such, so a security-critical hook refuses them as it does for Claude Code.

#### Scenario: Secret file
- **WHEN** `cadence-hooks antigravity cadence/prevent-secret-leaks` receives a `view_file` with `AbsolutePath` `/repo/.env`
- **THEN** the decision is `deny`

#### Scenario: Renamed argument
- **WHEN** a mapped tool other than `grep_search` arrives without the command or file path its guards read
- **THEN** stderr says the guards could not judge the call

### Requirement: Event selection
The event SHALL be `--event` when given, else the payload's `hookEventName`, else `PreToolUse`. `PreInvocation` and `PostInvocation` SHALL run no hook and answer `{}`.

#### Scenario: Release that sends no event name
- **WHEN** the payload has no `hookEventName` and `--event Stop` is given
- **THEN** the hooks run as a `Stop` event

### Requirement: Answers in Antigravity's shape
On `PreToolUse` the answer SHALL always carry a `decision`: `deny` for a block, `force_ask` for an ask, `allow` otherwise, with the hook's message as `reason`. On `PostToolUse` a rewritten command output SHALL be returned as `overwriteResult`, and any message SHALL go to stderr. On `SessionStart` context SHALL be returned as an `injectSteps` system message. On `Stop` a block SHALL be returned as `decision: "continue"` with its reason. Otherwise the answer SHALL be `{}`.

#### Scenario: Nothing to say
- **WHEN** a `PreToolUse` hook allows `git status`
- **THEN** stdout is `{"decision":"allow"}`

#### Scenario: Secret in command output
- **WHEN** `cadence/redact-secret-output` receives a `PostToolUse` `run_command` whose `result` holds a GitHub token
- **THEN** `overwriteResult` holds the output with the token masked

#### Scenario: Result that is not text
- **WHEN** a `PostToolUse` `run_command` arrives whose `result` is present, not null and not a string
- **THEN** stderr says the output could not be read or redacted

### Requirement: The adapter always answers
Given a payload on stdin, the adapter SHALL exit 0 with one JSON object on stdout on every path. An unknown hook, arguments that do not parse, a payload that is not JSON, a hook that fails, and `CADENCE_BYPASS=1` MUST answer as an allow. The answer SHALL be printed before any note on stderr. JSON nested too deeply to inspect SHALL be denied when a security-critical hook is named, as it is for Claude Code.

#### Scenario: Unknown hook
- **WHEN** `cadence-hooks antigravity cadence/no-such-hook` receives a `PreToolUse` payload
- **THEN** stdout is `{"decision":"allow"}`, stderr names the hook, and the exit status is 0

#### Scenario: Maintenance bypass
- **WHEN** `CADENCE_BYPASS=1` is set and the command is `git reset --hard`
- **THEN** stdout is `{"decision":"allow"}`

### Requirement: Stop state is not overstated
On `Stop`, `stop_hook_active` SHALL be passed on only when the payload's `continuationActive` is `true`, because a release that never sets it would otherwise restart `stop-check`'s failure count on every stop. `fullyIdle: false` SHALL be read as a running background task.

#### Scenario: Continuation flag stuck at false
- **WHEN** the payload has `continuationActive: false`
- **THEN** the hook sees no `stop_hook_active`, and its failure count carries on
