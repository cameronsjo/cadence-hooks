# Running hooks in Google Antigravity

Antigravity (`agy`) sends hooks a different payload than Claude Code and reads a different answer. `cadence-hooks antigravity` translates both, so the same guards run there with the same verdicts:

```
cadence-hooks antigravity [--event <EVENT>] <namespace>/<hook>...
```

It reads Antigravity's JSON on stdin, runs the named hooks as Claude Code would (several share one process, as with [`group`](hooks.md#grouped-wiring-several-checks-one-process)), and prints Antigravity's answer.

## Wiring

Add entries to `.agents/hooks.json` in a workspace, or to `~/.gemini/config/hooks.json` for every workspace:

```json
{
  "cadence-guards": {
    "SessionStart": [
      { "type": "command", "timeout": 10,
        "command": "cadence-hooks antigravity --event SessionStart guardrails/enforcement-status" }
    ],
    "PreToolUse": [
      { "matcher": "run_command",
        "hooks": [{ "type": "command", "timeout": 10,
          "command": "cadence-hooks antigravity --event PreToolUse cadence/git-safety cadence/prevent-secret-leaks cadence/prevent-secret-writes" }] },
      { "matcher": "view_file|read_file|grep_search",
        "hooks": [{ "type": "command", "timeout": 10,
          "command": "cadence-hooks antigravity --event PreToolUse cadence/prevent-secret-leaks" }] },
      { "matcher": "write_to_file|write_file|replace_file_content|multi_replace_file_content|edit_file",
        "hooks": [{ "type": "command", "timeout": 10,
          "command": "cadence-hooks antigravity --event PreToolUse cadence/prevent-secret-writes" }] }
    ],
    "PostToolUse": [
      { "matcher": "run_command",
        "hooks": [{ "type": "command", "timeout": 10,
          "command": "cadence-hooks antigravity --event PostToolUse cadence/redact-secret-output" }] }
    ]
  }
}
```

Always pass `--event`: older Antigravity releases do not name the event in the payload. Without either, the event is read as `PreToolUse`.

## What is translated

| Antigravity | Claude Code |
|---|---|
| `run_command` (`CommandLine`, `Cwd`) | `Bash` |
| `view_file`, `read_file` | `Read` |
| `write_to_file`, `write_file` | `Write` |
| `replace_file_content`, `multi_replace_file_content`, `edit_file` | `Edit` |
| `grep_search` | `Grep` |
| any other tool | passed on under its own name |

| Hook verdict | Antigravity answer |
|---|---|
| `PreToolUse` block | `{"decision":"deny","reason":…}` |
| `PreToolUse` ask | `{"decision":"force_ask","reason":…}` |
| `PreToolUse` allow | `{"decision":"allow"}`, with a nudge as its `reason` |
| `PostToolUse` rewritten output | `{"overwriteResult":…}` |
| `SessionStart` context | `{"injectSteps":[{"systemMessage":{"systemMessage":…}}]}` |
| `Stop` block | `{"decision":"continue","reason":…}` |
| anything else | `{}` |

The command always exits 0 and always prints an answer. Some Antigravity releases deny a tool call when its hook exits non-zero or prints nothing, so a failure of the hook itself answers allow. Antigravity's docs say `allow` hands the call on to its normal permission checks. `CADENCE_BYPASS` and `CADENCE_DISABLE` work as usual.

## Limits

- **An older release may skip its own permission prompt on `allow`.** An October 2026 copy of Antigravity's hook docs said `allow` approves the call outright. Before relying on this, run a command your settings would prompt for and check that the prompt still appears.
- **`PostToolUse` messages do not reach the model.** Antigravity has no field for them, so a nudge or block there goes to stderr. Replacing a command's output needs a release that sends the tool's `result` as text (CLI 1.5.22 or later). Any other kind of result is not redacted, and stderr says so.
- **`PreInvocation` and `PostInvocation` run no hook.** Claude Code has no matching event.
- **Hooks do not see the session transcript.** Antigravity's has another format, so its path is not passed on. A hook that needs it says nothing, except `guard-read-model` with `CADENCE_READ_MODEL_GUARD_ON_UNKNOWN=block`: it finds the model only there, so it would deny every read. Do not wire it.
- **Checked against published descriptions of the contract, not a live `agy`.** If a guard stays silent, look for "no command this adapter can read" in the hook's stderr.
- **MCP calls are not mapped** to Claude Code's `mcp__server__tool` names.
- **There is no `if:` filter.** Each entry runs on every call its `matcher` selects.
