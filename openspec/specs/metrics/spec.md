# metrics Specification

## Purpose
Metrics is the local telemetry layer: fire-and-forget loggers that append JSONL ledgers (`cadence-hooks metrics snapshot`, `cadence-hooks metrics log-commit`, `cadence-hooks metrics log-subagent`, `cadence-hooks metrics log-session`, `cadence-hooks metrics log-session-start`, `cadence-hooks metrics log-polish-nudge`, `cadence-hooks metrics log-ask-user-question`, `cadence-hooks metrics log-skill`), a SessionStart staleness alarm (`cadence-hooks metrics warn-stale`), two CLI actions that read a transcript (`cadence-hooks metrics grade`, `cadence-hooks metrics price`), and two that keep the ledgers' history (`cadence-hooks metrics rotate`, `cadence-hooks metrics cat`).

## Requirements

### Requirement: Metrics directory resolution
Every metrics ledger SHALL live in one directory: `CADENCE_METRICS_DIR` when set and non-empty; else `<config_dir>/cadence/metrics` if it exists; else `<config_dir>/metrics` if it exists, resolved through any symlink; else `<config_dir>/cadence/metrics`, created on first write. `<config_dir>` MUST honor `CLAUDE_CONFIG_DIR`, falling back to `~/.claude`. Session markers SHALL live in its `state/` subdirectory, and the audit ledgers other hooks write MUST resolve to the same directory.

#### Scenario: Explicit override
- **WHEN** `CADENCE_METRICS_DIR=/tmp/m` and a commit lands
- **THEN** the row is appended to `/tmp/m/commits.jsonl`

#### Scenario: Unmigrated install
- **WHEN** `CADENCE_METRICS_DIR` is unset, `~/.claude/metrics/` exists, and `~/.claude/cadence/metrics/` does not
- **THEN** ledgers are read and appended under `~/.claude/metrics/`

#### Scenario: Fresh install
- **WHEN** neither metrics root exists
- **THEN** the first write creates `~/.claude/cadence/metrics/`

#### Scenario: Shared audit ledgers
- **WHEN** a guard denies a call, a bypass is used, a hook fails open, or a hook runs slow
- **THEN** the row lands in `denials.jsonl`, `bypasses.jsonl`, `failopen.jsonl`, or `hooks.jsonl` in that same directory

### Requirement: Ledger files are private, append-only lines
Each ledger write SHALL append exactly one compact JSON object followed by a newline in a single write. A ledger MUST be created with mode `0600` on Unix, and an existing ledger with group or other permission bits SHALL have those bits cleared on its next write. A ledger path that is a symlink MUST NOT be written through; the row is skipped instead.

#### Scenario: Permissive existing ledger
- **WHEN** `commits.jsonl` exists with mode `0644` and a commit row is written
- **THEN** the file's mode becomes `0600` and the row is appended

#### Scenario: Symlinked ledger
- **WHEN** `subagents.jsonl` is a symlink and a SubagentStart event arrives
- **THEN** nothing is written through the symlink and the hook exits 0

### Requirement: Loggers never block and stay silent
The eight loggers MUST exit 0 with no stdout on every input, including an unparseable payload, a missing field, an unwritable directory, or a panic inside the logger, and MUST NOT block or change any tool call. A logger that cannot complete SHALL skip its row. In a cloud session (`CLAUDE_CODE_REMOTE=true`) the loggers and `warn-stale` SHALL self-disable: exit 0 without reading stdin or writing anything.

#### Scenario: Garbage payload
- **WHEN** `cadence-hooks metrics log-skill` receives stdin that is not JSON
- **THEN** it exits 0 and writes no `skills.jsonl` row (the parse failure is recorded in `failopen.jsonl`)

#### Scenario: Cloud session
- **WHEN** `CLAUDE_CODE_REMOTE=true` and a `git commit` lands
- **THEN** `snapshot` and `log-commit` exit 0 and no ledger or marker is written

### Requirement: Commit detection and snapshot
`snapshot` SHALL, on a PreToolUse Bash command that runs `git commit` (or `git -C <dir> commit`, but not `git commit-tree`), write HEAD's SHA to `state/<session_id>.before`. `log-commit` SHALL, after such a command, read and delete that marker and append a `commits.jsonl` row only when HEAD moved. Only the process that takes the marker SHALL write the row. Both MUST no-op when the session id is empty or holds anything but ASCII letters, digits, `-`, and `_`.

#### Scenario: Nothing to commit
- **WHEN** `git commit` runs and HEAD does not move
- **THEN** no row is written and the `.before` marker is removed

#### Scenario: Ordinary command is ignored
- **WHEN** the Bash command is `git status`
- **THEN** neither logger writes anything

#### Scenario: Path-like session id
- **WHEN** the session id is `../../etc/passwd`
- **THEN** no marker or row is written

#### Scenario: Two entries match one command
- **WHEN** two `log-commit` processes run for the same commit
- **THEN** one row is written

### Requirement: One process takes the commit marker
`log-commit` SHALL take the `.before` marker by locking it and emptying it before the delete. Where the filesystem supports locks, a successful delete alone MUST NOT count as taking it. A process that finds the marker locked or empty SHALL write no row, and MUST NOT wait for the lock.

#### Scenario: Both deletes succeed
- **WHEN** two `log-commit` processes run for the same commit and the filesystem reports both deletes as successful
- **THEN** one row is written

### Requirement: Commit repo follows a leading cd
When a commit's unconditional leading `cd` chain, its `git -C <dir>`, or both land in a repo inside the session's tree, `snapshot` SHALL read HEAD there; with neither, in its `cwd`. The `.before` marker's second line SHALL name that directory, and `log-commit` SHALL read HEAD, `branch` and `repo` from it.

#### Scenario: A persisted cd into a nested repo
- **WHEN** `cd inner && git commit -m two` runs from repo `R`, the commit lands in `R/inner`, and the PostToolUse `cwd` is `R/inner`
- **THEN** one row records `inner`'s old HEAD as `commitHashBefore`, its new HEAD as `commitHashAfter`, and `repo` `inner`

#### Scenario: A cd that did not persist
- **WHEN** the same commit lands but the PostToolUse `cwd` is still `R`
- **THEN** one row is written with `inner`'s before and after HEADs

#### Scenario: A cd commit that lands nothing
- **WHEN** `cd inner && git commit -m two` commits nothing and the PostToolUse `cwd` is `R/inner`
- **THEN** no row is written

#### Scenario: A cd outside the session's tree
- **WHEN** the command `cd`s into a repo outside the session's tree
- **THEN** `snapshot` reads HEAD from its own `cwd` and marks the marker `unresolved`

#### Scenario: git -C into a nested repo
- **WHEN** `git -C inner commit -m two` runs from repo `R` and the commit lands in `R/inner`
- **THEN** one row is written with `inner`'s before and after HEADs and `repo` `inner`

### Requirement: Cost per commit
A `commits.jsonl` row SHALL carry `commitHashBefore`, `commitHashAfter`, `branch`, `repo`, `tokens`, `byModel`, `unpricedModels`, `costUsd`, `lastMessageId`, and `sinceMarker`, pricing only transcript usage since the session's previous row. `sinceMarker` MUST be that previous row's `lastMessageId`, or `session-start` for the session's first commit.

#### Scenario: First commit of a session
- **WHEN** `git commit -m x` moves HEAD from `aaa` to `bbb` in a session with no earlier row
- **THEN** one row records `commitHashBefore` `aaa`, `commitHashAfter` `bbb`, and `sinceMarker` `session-start`

#### Scenario: Second commit
- **WHEN** the same session commits again
- **THEN** the new row's `sinceMarker` is the first row's `lastMessageId` and only usage after it is priced

### Requirement: Price table resolution
Cost SHALL be computed per model from the table at `CADENCE_METRICS_PRICES` when set and non-empty, else at `--prices <path>` (on `log-commit`, `log-session`, `grade`, and `price`), else the table embedded in the binary. For the loggers and `grade`, an unreadable or invalid override MUST fall back silently to the embedded table. A model missing from the table MUST be listed in `unpricedModels`, never priced as zero.

#### Scenario: Environment beats flag
- **WHEN** `CADENCE_METRICS_PRICES=/a.json` and `log-session --prices /b.json` runs
- **THEN** costs are computed from `/a.json`

#### Scenario: Broken override
- **WHEN** `--prices` names a file that does not parse and `log-commit` writes a row
- **THEN** the row is priced from the embedded table

#### Scenario: Override without a 1-hour cache rate
- **WHEN** an override entry gives `inputPerMTok`, `outputPerMTok`, `cacheWritePerMTok`, and `cacheReadPerMTok` but no `cacheWrite1hPerMTok`
- **THEN** the override still loads and is used

### Requirement: Subagent lifecycle
`log-subagent` SHALL append a `subagents.jsonl` row for each `SubagentStart` and each `SubagentStop` that names an agent type, with `event`, the session and agent ids, `cwd`, `transcriptPath`, and `durationMs`. A Stop with no payload `durationMs` SHALL take it from the Start. A Stop SHALL add `model`, `tokens`, `byModel`, `unpricedModels`, `costUsd` from `<parent transcript stem>/subagents/agent-<agentId>.jsonl`, `null` if missing, unreadable, not a regular file, or without usage.

#### Scenario: Read-only reviewer finishes
- **WHEN** a `SubagentStop` arrives and the agent's transcript has usage
- **THEN** the row carries a numeric `costUsd`

#### Scenario: Agent transcript not flushed
- **WHEN** a `SubagentStop` arrives and the agent's transcript does not exist
- **THEN** the row is written with `costUsd` `null`, not `0`

#### Scenario: Oversized agent transcript
- **WHEN** a `SubagentStop` arrives and the agent's transcript is over 256 MiB
- **THEN** the row's cost covers the whole lines in the first 256 MiB and the row carries `transcriptPartial` `true`

#### Scenario: Harness side agent
- **WHEN** a `SubagentStop` arrives with an empty or absent agent type
- **THEN** no row is written

#### Scenario: Duration from the Start
- **WHEN** a typed `SubagentStart` and later its `SubagentStop` arrive and the Stop carries no `duration_ms`
- **THEN** the Stop row's `durationMs` is the milliseconds between them and the Start marker is removed

#### Scenario: Unrelated event
- **WHEN** `log-subagent` receives a `SessionEnd` payload
- **THEN** it writes nothing

### Requirement: Per-session cost
`log-session-start` SHALL, on `SessionStart`, write the UTC time to `state/<session_id>.start`, and on `startup` or `clear` create an empty `state/commits/<session_id>/count`. `log-session` SHALL, on `SessionEnd`, consume the marker, scan the transcript, append a `sessions.jsonl` row with `repo`, `branch`, `reason`, `startTs`, `endTs`, `durationMs`, model costs, the commit count (`count`'s bytes, else `commits.jsonl`), and `grading`. Both MUST ignore other events and unsafe ids.

#### Scenario: Session ends after two commits
- **WHEN** a session with a start marker and two `commits.jsonl` rows ends
- **THEN** its row carries a `durationMs`, a commit count of 2, and a `grading` object, and the start marker is removed

#### Scenario: Counter outranks the ledger
- **WHEN** a session started with a commit counter ends with no commits and the ledger holds rows for its id
- **THEN** its row's commit count is 0 and `state/commits/<session>/` is removed

#### Scenario: Resumed after SessionEnd
- **WHEN** a session that already ended resumes (`source` `resume`) and ends again
- **THEN** no counter was created and its commit count comes from its `commits.jsonl` rows

#### Scenario: No start marker
- **WHEN** a session ends that has no `.start` marker
- **THEN** the row is written with `startTs` and `durationMs` null

#### Scenario: Wrong event
- **WHEN** `log-session` receives a `SessionStart` payload
- **THEN** it writes nothing

### Requirement: Polish nudge denominator
`log-polish-nudge` SHALL, after a Bash command whose first ship anchor is `gh pr ready`, a non-draft `gh pr create`, or `gh pr merge`, append a `polish_nudges.jsonl` row with `anchor`, `branch`, `repo`, `polished`, `markerPresent`, and `markerTarget`. `polished` MUST reflect a `cadence-forge:polish` run in the parent or any subagent transcript and be false when none is readable. A draft create or a command with no ship anchor MUST NOT be logged.

#### Scenario: Ready flip without polish
- **WHEN** `gh pr ready` runs and no polish run appears in the transcripts
- **THEN** a row is written with the ready anchor and `polished` false

#### Scenario: Draft create
- **WHEN** `gh pr create --draft` runs
- **THEN** no row is written

#### Scenario: One ship cannot be checked
- **WHEN** a command ships twice and one target's polish marker cannot be looked up
- **THEN** the row's `markerTarget` is `cannot_check` and `markerPresent` is false

### Requirement: AskUserQuestion stance and answers
`log-ask-user-question` SHALL append to `askuserquestion.jsonl` an `asked` row on PreToolUse with `stance` (`recommended`, `declared_no_rec`, or `silent`, classified as `warn-recommended-option` classifies it), `multiSelect`, `nQuestions`, `nOptions`, and `sessionId`, and an `answered` row on PostToolUse holding each answer verbatim with its `header` and `matchedRecommended`. A call with no questions, or no answers, MUST write nothing.

#### Scenario: Silent question asked
- **WHEN** an AskUserQuestion with two unlabeled options is about to run
- **THEN** an `asked` row with `stance` `silent` and `nOptions` 2 is appended

#### Scenario: Recommended option picked
- **WHEN** the user selects the option labeled `Use X (Recommended)`
- **THEN** the `answered` entry has `matchedRecommended` true

#### Scenario: Free-text answer mentions the marker
- **WHEN** the answer is the Other text `not the (Recommended) one`
- **THEN** the entry records that text verbatim with `matchedRecommended` false

### Requirement: Skill invocations without raw arguments
`log-skill` SHALL append a `skills.jsonl` row for each PostToolUse `Skill` call and each `UserPromptSubmit` prompt starting with `/name` or `/plugin:name` (excluding built-in slash commands), marking slash rows `source: "slash"`. Rows carry `event` `skill`, `sessionId`, `repo`, `skill`, `argsHash`, `agentId`, and `agentType`. Raw arguments MUST NOT be written; `argsHash` is 16 hex digits or `null`. Other events write nothing.

#### Scenario: Skill with arguments
- **WHEN** a `Skill` call for `cadence:capture` carries args `secret idea`
- **THEN** the row's `argsHash` is 16 hex digits and the text `secret idea` appears nowhere in `skills.jsonl`

#### Scenario: Skill without arguments
- **WHEN** a `Skill` call carries no args
- **THEN** the row's `argsHash` is `null`

#### Scenario: Slash-command skill with arguments
- **WHEN** a `UserPromptSubmit` prompt is `/cadence:attune plan secret-feature`
- **THEN** `log-skill` appends a row with `skill` `cadence:attune`, `source` `slash`, a 16-hex-digit `argsHash`, and `secret-feature` appears nowhere in `skills.jsonl`

#### Scenario: Built-in slash command or file path is ignored
- **WHEN** a `UserPromptSubmit` prompt is `/compact` or `/Users/cameron/file.md`
- **THEN** `log-skill` writes nothing to `skills.jsonl`

### Requirement: Payload key debugging
When `CADENCE_METRICS_DEBUG` is exactly `1`, `log-subagent`, `log-skill`, and `log-ask-user-question` SHALL add a `_keys` array of the raw payload's top-level keys to each row they write. Any other value MUST leave rows without `_keys`.

#### Scenario: Debug enabled
- **WHEN** `CADENCE_METRICS_DEBUG=1` and a `SubagentStart` arrives
- **THEN** the `subagents.jsonl` row includes `_keys`

### Requirement: Telemetry staleness verdicts
`warn-stale` SHALL, at SessionStart, check the top-level `*.jsonl` files in the metrics directory plus `<config_dir>/cadence/insights.jsonl` against `CADENCE_METRICS_STALE_DAYS` days (default 4; zero or junk means 4). If all are older, it SHALL nudge that telemetry is stale. If one is fresh but `commits.jsonl`, `sessions.jsonl`, `skills.jsonl`, or `subagents.jsonl` is older, it SHALL nudge that telemetry has partially flatlined, naming them. Each nudge MUST name `cadence-hooks doctor`.

#### Scenario: Whole subsystem quiet
- **WHEN** the newest watched file was written 6 days ago and the threshold is 4
- **THEN** the hook nudges `cadence-metrics telemetry is stale` and names that file and `6d`

#### Scenario: One collector died
- **WHEN** `sessions.jsonl` was written today and `commits.jsonl` 10 days ago
- **THEN** the hook nudges that `commits.jsonl (10d)` stopped writing while `sessions.jsonl` wrote

#### Scenario: Event-sparse ledger is quiet
- **WHEN** only `denials.jsonl` is older than the threshold and every continuous stream is fresh
- **THEN** the hook is silent

### Requirement: Staleness alarm fails open and fires once a day per verdict
`warn-stale` MUST NOT block. A missing or empty metrics directory, files dated more than five minutes in the future, and every read error MUST be silent, and file names MUST be sanitized before they reach the nudge. Each verdict SHALL fire at most once per UTC day, recorded in `state/stale_warn.date`; a different verdict, such as a newly stopped stream, MAY fire again the same day.

#### Scenario: Fresh install
- **WHEN** the metrics directory does not exist
- **THEN** the hook is silent

#### Scenario: Repeat the same day
- **WHEN** the same verdict already fired today
- **THEN** the hook is silent

#### Scenario: Another stream stops later that day
- **WHEN** a flatline naming `commits.jsonl` fired this morning and `skills.jsonl` has since crossed the threshold
- **THEN** the hook nudges again naming both streams

### Requirement: Session grade CLI
`cadence-hooks metrics grade` SHALL print one transcript's grading as pretty JSON. The transcript SHALL be `--transcript <path>`, else the single `<id>.jsonl` under the config directory's `projects/*/` for `--session-id <uuid>` or `$CLAUDE_CODE_SESSION_ID`. It MUST exit 1 with a `metrics grade:` reason on stderr when no transcript is named, the id is not UUID-shaped, zero or several transcripts match, or the file is unreadable. `CADENCE_BYPASS=1` MUST NOT stop it.

#### Scenario: Grade by session id
- **WHEN** `cadence-hooks metrics grade --session-id <uuid>` runs and exactly one project directory holds `<uuid>.jsonl`
- **THEN** stdout holds JSON with `wallClockMs`, `gaps`, `coldRestartUsdTotal`, `peakContextTokens`, `compactions`, `turnsPerPrompt`, `flags`, and `config`, and the exit status is 0

#### Scenario: Nothing to grade
- **WHEN** `metrics grade` runs with no flags and `CLAUDE_CODE_SESSION_ID` unset
- **THEN** the exit status is 1 and stderr names `--transcript` and `--session-id`

#### Scenario: Ambiguous session id
- **WHEN** two project directories both hold `<uuid>.jsonl`
- **THEN** the exit status is 1 and no grading is printed

### Requirement: Transcript price CLI
`cadence-hooks metrics price --transcript <path>` SHALL print one JSON line with `costUsd`, `byModel`, and `unpricedModels`, matching a `sessions.jsonl` row for that transcript, and exit 0 on a readable transcript. It MUST exit 1 with a `metrics price:` reason on stderr when the file is missing, unreadable, not a regular file, or over 512 MiB, or when a named price table is invalid. `CADENCE_BYPASS=1` MUST NOT stop it.

#### Scenario: Unknown model
- **WHEN** the transcript uses a model absent from the price table
- **THEN** the exit status is 0 and that model is listed in `unpricedModels`

#### Scenario: Broken price table is not ignored
- **WHEN** `CADENCE_METRICS_PRICES` names a file that does not parse
- **THEN** the exit status is 1 and no cost is printed

#### Scenario: Path is a FIFO
- **WHEN** `--transcript` names a named pipe
- **THEN** the command exits 1 promptly with a reason that it is not a regular file

#### Scenario: Transcript with no usage
- **WHEN** the transcript holds no assistant usage
- **THEN** it prints `costUsd` 0 with empty lists and exits 0

### Requirement: Ledgers rotate past a size cap
A ledger write that finds its `<metrics_dir>/*.jsonl` ledger at or past the cap SHALL move it to `<name>.<YYYYMMDDTHHMMSSZ>-<NNN>.jsonl` beside it (`<NNN>` counts earlier rotations that second) and append to a fresh `0600` file. The move MUST NOT replace an existing file. The cap is `CADENCE_METRICS_MAX_BYTES` bytes (16 MiB default; `0` is off; empty, unparsable or under 1 MiB keeps the default). Unix only. A history reader SHALL read segments in name order, then the live file.

#### Scenario: Ledger at the cap
- **WHEN** `denials.jsonl` holds at least the cap and a denial row is written
- **THEN** the old content is in one `denials.<stamp>-000.jsonl` segment, `denials.jsonl` holds only the new row, and both files are mode `0600`

#### Scenario: Every generation kept
- **WHEN** `denials.jsonl` rotates three times within one second
- **THEN** three segments exist (`<stamp>-000`, `<stamp>-001`, `<stamp>-002`), each holding its own generation, and reading the ledger returns every row oldest first

#### Scenario: Older generation replaced
- **WHEN** a segment from an earlier rotation exists and `denials.jsonl` rotates again
- **THEN** the earlier segment is unchanged (no generation is ever replaced) and a new segment holds the rotated content

#### Scenario: Segment name already taken
- **WHEN** a file already exists at the segment name a rotation would use
- **THEN** that file is unchanged and the rotation uses the next sequence number

#### Scenario: Rotation off
- **WHEN** `CADENCE_METRICS_MAX_BYTES=0` and a ledger is far past 16 MiB
- **THEN** the row is appended and no segment appears

### Requirement: Rotation is safe for concurrent writers and never blocks a hook
The rotator MUST take a non-blocking `flock` on the live file and move it only when the path still names the file it holds, so concurrent writers lose no row and never rotate a fresh ledger out from under a newer generation. A rotation error MUST NOT fail or block the hook: it is recorded as a `ledger_rotate_failed` row in `failopen.jsonl` (never for `failopen.jsonl` itself) and the row is still appended.

#### Scenario: Rotation fails
- **WHEN** the move cannot happen (every segment name for the stamp is taken)
- **THEN** the hook exits 0 as usual, the row is appended to the live ledger, and `failopen.jsonl` gains a `ledger_rotate_failed` row naming the ledger

#### Scenario: A writer holding the old file
- **WHEN** a process opened the ledger before another rotated it and then finds it past the cap
- **THEN** it does not move the fresh ledger aside, and appends to the live file

#### Scenario: Concurrent writers across a rotation
- **WHEN** eight writers append 250 rows each and the ledger crosses the cap several times
- **THEN** every row is in a segment or the live file exactly once, and every line parses

### Requirement: Per-session state is cleared at SessionEnd
`log-session` SHALL remove `<state>/subagents/<session>/` and `<state>/bypass/<session>/` at `SessionEnd` for a session id safe in a path, and leave every other session's state alone.

#### Scenario: Session ends with markers
- **WHEN** a session with a pending subagent Start marker and a bypass claim ends
- **THEN** both directories for that session are gone and another session's markers remain

### Requirement: Segments past retention are archived, never dropped
`cadence-hooks metrics rotate` SHALL move every rotated segment older than its window (by segment stamp: `denials` 90 days; every other ledger 180 days, the never-dropped `commits`, `sessions` and `plan-links` included) into `archive/<ledger>.<YYYY-MM>.jsonl.gz`, the month of the stamp. It MUST NOT drop a row or touch a live `*.jsonl` file. It SHALL hold an exclusive non-blocking `flock` on `state/rotate.lock`; a run that loses it prints a skip line and exits 0.

#### Scenario: Window boundaries
- **WHEN** `denials` segments stamped 89 and 91 days ago and `commits` segments stamped 179 and 181 days ago exist
- **THEN** only the 91-day and 181-day segments move to their monthly archives, and the row multiset across archives and segments is unchanged

#### Scenario: Second run
- **WHEN** `metrics rotate` runs again with nothing new past its window
- **THEN** it archives nothing and every archive and rollup is byte-identical

#### Scenario: Lock held
- **WHEN** another run holds `state/rotate.lock`
- **THEN** the run changes nothing and exits 0

### Requirement: Archive moves survive a crash
Before each move `metrics rotate` SHALL write `state/rotate-manifest.json` naming the segment, archive, row count, sha256 and archive length. The archive MUST grow only by a temp file holding its old bytes plus a new gzip member, fsynced and renamed over it. The segment SHALL be deleted only after that member decodes to its bytes, then the manifest. A run SHALL first finish or roll back a leftover manifest and MUST NOT archive a segment twice.

#### Scenario: Killed after the archive rename
- **WHEN** a run stops after renaming the new archive and before deleting the segment, and `metrics rotate` runs again
- **THEN** the segment is deleted without a second append, and every row is stored exactly once

#### Scenario: Killed before the archive rename
- **WHEN** a run stops after writing the manifest or the temp archive
- **THEN** the next run removes the temp file and manifest, archives the segment once, and loses no row

### Requirement: Denial rollups
Before archiving rows of a `denials` segment, `metrics rotate` SHALL append to `rollups/denials-daily.jsonl` one row per (day, hook, repo, decision) with its `count`, the `segment` name and the moved byte range (`movedSha256`, `movedLen`), in one write. Only rows past a recorded range that is a prefix of the bytes moved SHALL be rolled up; a row with no range covers the whole segment.

#### Scenario: Killed after the rollup
- **WHEN** a run stops after appending a segment's rollup rows and `metrics rotate` runs again
- **THEN** the segment is archived and its rows are counted in the rollup once

#### Scenario: One segment moved twice
- **WHEN** a move leaves a row appended during it in the segment, and a later run archives that row
- **THEN** the rollup counts equal the rows archived

#### Scenario: Killed after the rollup, then appended to
- **WHEN** a run stops after the rollup, a row is appended to the segment, and `metrics rotate` runs again
- **THEN** the rollup counts equal the rows archived

### Requirement: Stale per-session state is swept
`metrics rotate` SHALL remove `state/subagents/<session>/`, `state/bypass/<session>/`, `state/commits/<session>/` and `state/outcomes/<session>/` when the newest entry inside is older than 7 days. It MUST only remove real directories whose name passes the session-id check, under parents that are real directories, and MUST NOT follow a symlink.

#### Scenario: A session that never ended
- **WHEN** `state/subagents/<id>/` was last written 8 days ago and `state/subagents/<other>/` 6 days ago
- **THEN** the first is removed and the second stays

#### Scenario: Symlinked state
- **WHEN** `state/bypass/<id>` or `state/commits` is a symlink to a directory with old entries
- **THEN** nothing the symlink points at is removed

### Requirement: Rotate success marker, failures and file modes
`metrics rotate` SHALL write the UTC time to `state/rotate.last-success` only after a complete run. Any failure SHALL append a `metrics_rotate_failed` row to `failopen.jsonl` and exit 1. Files it creates MUST be `0600` and directories `0700`, opened without following a symlink; a symlinked `archive/`, `rollups/` or `state/` is a failure, never written through.

#### Scenario: Symlinked archive directory
- **WHEN** `archive/` is a symlink and a segment is past its window
- **THEN** the run exits 1, `failopen.jsonl` gains a `metrics_rotate_failed` row, and nothing is written through the symlink

### Requirement: Daily archive at SessionStart
`metrics log-session-start` SHALL run the archive at most once per UTC day. It writes `state/rotate.day` before the run, so a failed or skipped run waits for the next day. It SHALL stop between segments after 2 seconds and skip segments over twice the rotation cap, leaving both for a later run. A run that stops early or skips a segment MUST NOT write `state/rotate.last-success`. It MUST fail open: a failure is a `failopen.jsonl` row and never changes the hook's exit.

#### Scenario: Second session the same day
- **WHEN** a second session starts on the same UTC day
- **THEN** no archive run happens

#### Scenario: A segment over the bound
- **WHEN** the SessionStart run finds a 9 MiB segment past its window beside a small one
- **THEN** the small one is archived, the large one stays for `metrics rotate`, and `state/rotate.last-success` is not written

### Requirement: Test-row quarantine
`metrics rotate --quarantine-test-rows` SHALL move `denials` rows whose `sessionId` is absent, null or not a UUID out of the live file and its segments into `archive/denials.testrows.jsonl.gz`, where `cat --include-test-rows` still reads them. It MUST move the live file aside first under the rotation `flock`, rewrite each segment under its own name through a temp file, and use the manifest discipline. Every real run SHALL write `state/quarantine-<date>.json`. `--dry-run` changes nothing.

#### Scenario: Quarantine run
- **WHEN** the live file and two segments hold three non-UUID rows among UUID rows
- **THEN** the three rows are in the test-row archive, the UUID rows stay in their segments, and the record names the host, per-file counts and source sha256

#### Scenario: Dry run
- **WHEN** `--quarantine-test-rows --dry-run` runs
- **THEN** it prints the counts and every file is byte-identical

#### Scenario: Concurrent appender
- **WHEN** hooks append denial rows while the quarantine runs
- **THEN** every appended row is stored exactly once, and a second run moves nothing it already moved

#### Scenario: Nothing to move
- **WHEN** a quarantine run finds no test rows
- **THEN** it still writes its record

### Requirement: Ledger cat
`cadence-hooks metrics cat <ledger>` SHALL print the ledger's monthly archives in month order, then its segments in name order, then the live file, one row per line. A segment whose bytes a leftover manifest shows already archived MUST print once. `--since` keeps rows whose `ts` is at or after it. `--include-test-rows` prints the ledger's test rows first. A name other than letters, digits, `-` and `_` exits 2.

#### Scenario: History in order
- **WHEN** a ledger has two monthly archives, two segments and a live file
- **THEN** `metrics cat` prints the January archive, the February archive, the segments, then the live rows

#### Scenario: Half-done move
- **WHEN** a crash left a manifest whose archive already holds its segment
- **THEN** `metrics cat` prints that segment's rows once

#### Scenario: Test rows on request
- **WHEN** `hooks.testrows.jsonl` holds a row
- **THEN** `metrics cat hooks` does not print it, and `metrics cat hooks --include-test-rows` prints it before the rows of `hooks.jsonl`

#### Scenario: Quarantined and side-file rows
- **WHEN** `denials` has a quarantine archive and a side file with archives and segments
- **THEN** `--include-test-rows` prints the quarantine archive, the side file's archives, its segments, its live file, then the ledger

### Requirement: A damaged archive is never appended to
Before growing an archive, `metrics rotate` and `--quarantine-test-rows` SHALL decode it to the end. When that fails, the move MUST fail with a `metrics_rotate_failed` row naming the archive, the source segment MUST stay, and the archive MUST be left byte-identical. The message SHALL give commands that save the intact members under the archive's name, quote every path as one word, and stop without moving anything when `<name>.damaged` exists.

#### Scenario: Truncated monthly archive
- **WHEN** `archive/denials.2026-07.jsonl.gz` ends in a truncated member and a July segment is past its window
- **THEN** the run exits 1, the segment and the archive are unchanged, and no manifest is left

#### Scenario: Salvage
- **WHEN** the operator runs the commands the message gives and then `metrics rotate`
- **THEN** every row of the intact members is kept, no partial row is, and the segment is archived

#### Scenario: Hostile name
- **WHEN** the archive name holds a quote, a `$(…)` substitution, a space and a leading `-`
- **THEN** the commands parse, run nothing from the name, and write only inside the archive directory

#### Scenario: Second salvage
- **WHEN** the commands run again while `<name>.damaged` exists
- **THEN** they exit non-zero and the first `.damaged` copy is byte-identical

### Requirement: Cat reads under the rotate lock
`metrics cat` SHALL hold a shared `flock` on `state/rotate.lock` for its whole read, waiting for a running move to finish. A rotate that starts while it reads SHALL find the exclusive lock unavailable and skip, so no row prints twice or goes missing.

#### Scenario: Rotate starts mid-read
- **WHEN** a rotate starts while `metrics cat` is printing an archive and a segment of that month is past its window
- **THEN** the rotate skips and `metrics cat` prints every row once

### Requirement: Rotate runs only on Unix
Off Unix, `metrics rotate` and `--quarantine-test-rows` SHALL exit 1 with a message and change nothing, and the SessionStart run SHALL do nothing, until a run lock exists there.

#### Scenario: Windows
- **WHEN** `metrics rotate` runs on Windows
- **THEN** it exits 1 and no file under the metrics directory changes

### Requirement: Denials archive waits for the quarantine
`metrics rotate` MUST NOT archive a `denials` segment until a `state/quarantine-*.json` record exists. Such segments SHALL count as waiting: the run is partial, writes no `state/rotate.last-success`, and the CLI prints one line naming `--quarantine-test-rows`. Other ledgers archive as usual.

#### Scenario: Before and after the quarantine
- **WHEN** a `denials` segment and a `commits` segment are past their windows and no quarantine record exists
- **THEN** only the `commits` segment is archived; after a quarantine run, the next run archives the `denials` segment

### Requirement: Cat reports read failures
`metrics cat` SHALL treat only an absent `archive/` as empty; any other error listing it MUST fail naming the directory. Every read error SHALL name its file. When the lock file cannot be opened or created for lack of permission or a read-only filesystem, `cat` SHALL print a stderr note and read unlocked.

#### Scenario: Unreadable archive directory
- **WHEN** `archive/` cannot be listed
- **THEN** `metrics cat` exits 1 naming `archive/`

#### Scenario: Read-only state directory
- **WHEN** `state/` is not writable and holds no lock file
- **THEN** `metrics cat` prints every row

### Requirement: Recovery checks what a manifest names
Recovery and `metrics cat` SHALL share one judgement of a leftover manifest. An `archive` manifest must name its segment's own month, and its member must decode to the segment's first `source_len` bytes. A `quarantine` manifest must name a `denials` segment and the test-row archive, and its member must be exactly those bytes' test rows. An unproven manifest MUST change nothing on disk, and `cat` SHALL print that segment as it is.

#### Scenario: Forged quarantine manifest
- **WHEN** a `quarantine` manifest names a `sessions` segment and the test-row archive
- **THEN** the run exits 1 and the segment is byte-identical

#### Scenario: Tail is another segment's content
- **WHEN** an `archive` manifest's archive tail decodes to rows that are not its segment's
- **THEN** the run exits 1, the segment is byte-identical, and `metrics cat` prints its rows once

#### Scenario: Unrelated test-row member
- **WHEN** a `quarantine` manifest on a `denials` segment points at a test-row member holding other rows
- **THEN** the run exits 1, no row is stripped, and `metrics cat` prints every row of the segment

### Requirement: Rows appended after an archive read stay
When a proven move's segment has grown past `source_len`, recovery SHALL leave only the appended bytes in the segment (after the kept rows for a quarantine) and clear the manifest. Before that, `metrics cat` SHALL print the archived member and only the appended bytes.

#### Scenario: Append after the archive rename
- **WHEN** a run stops after renaming the new archive, a row is appended to the segment, and `metrics rotate` runs again
- **THEN** the manifest is cleared, the appended row is kept, and every row is stored and printed once

### Requirement: No salvage commands for names that display differently
When a damaged archive's name or directory changes under `display_safe`, the message MUST give no commands and SHALL say to rename the file to a plain name by hand.

#### Scenario: Zero-width character in the name
- **WHEN** a damaged archive's name holds U+200B
- **THEN** the displayed message holds no `mv` command and names the rename-by-hand step

### Requirement: A rewritten segment is recorded first
Before a move replaces or empties a segment that keeps bytes, the manifest SHALL record the sha256 and length of exactly what the segment will hold, durably. A segment equal to that record SHALL read as finished, so a crash after the rewrite never blocks a later run. Both forward moves SHALL finish through the same judgement as recovery, re-reading the segment.

#### Scenario: Killed inside recovery
- **WHEN** recovery of a move with a late append is killed after recording, after the temp file, or after the rewrite
- **THEN** `metrics cat` prints every row once, and the next run finishes and clears the manifest

### Requirement: Only whole rows move
A move SHALL hold back a last row with no newline only while its segment changed within the last minute or up to a day in the future; an older segment's last row SHALL move with the rest, closed with a newline, and bytes appended after that read SHALL stay as their own fragment. A quarantine whose moved prefix ends mid-row and has bytes after it MUST be unproven. A writer still holding the file open after the move re-reads it loses its later writes.

#### Scenario: Last row half written
- **WHEN** a fresh segment is read while its last row is half written, and the writer appends the rest by path before the move re-reads it
- **THEN** the row is whole, parses, and is stored in exactly one place

#### Scenario: Old segment ends mid-row
- **WHEN** a segment past retention, unchanged for over a minute, ends in a fragment with no newline
- **THEN** one run archives it whole, the segment is gone, and `metrics cat` prints the fragment once

#### Scenario: Old fragment finished after the read
- **WHEN** the writer of an old segment's fragment appends its end after the move read the segment
- **THEN** the run completes, the archive holds the fragment as read, the end stays in the segment as its own fragment, and `metrics cat` prints each once

#### Scenario: A segment dated over a day ahead
- **WHEN** a segment past retention ends in a fragment and its mtime is a year in the future
- **THEN** one run archives it whole and the segment is gone

### Requirement: Sessions record Code Mode
A `sessions.jsonl` row SHALL carry `codeMode`. It MUST be `true` when the transcript has a row with `type` `repl-mode` and `replMode` `true`, `null` when it has no such row but contains a `REPL` tool call, and `false` otherwise. It MUST be read from the transcript `log-session` already scanned, with no second read.

#### Scenario: Code Mode session
- **WHEN** a session whose transcript holds `{"type":"repl-mode","replMode":true}` ends
- **THEN** its `sessions.jsonl` row has `codeMode` `true`

#### Scenario: Ordinary session
- **WHEN** a session whose transcript has no `repl-mode` row and no `REPL` tool call ends
- **THEN** its row has `codeMode` `false`

#### Scenario: Row format moved
- **WHEN** a transcript has a `REPL` tool call but no `repl-mode` row
- **THEN** the row has `codeMode` `null`

### Requirement: Synthetic records are not priced
The transcript token scan SHALL add nothing to `tokens`, `byModel`, `unpricedModels` or `costUsd` for assistant records whose `model` is `<synthetic>`. Such a record MUST still count as scanned and MAY be `lastMessageId`, so a range holding only synthetic records yields a zero-token row rather than none. A marker naming a synthetic record MUST resolve.

#### Scenario: Code Mode commit
- **WHEN** a commit's range holds priced assistant records and `<synthetic>` records
- **THEN** the `commits.jsonl` row's `unpricedModels` does not list `<synthetic>`

#### Scenario: Second commit in one Code Mode turn
- **WHEN** a commit's range after the previous marker holds only `<synthetic>` records
- **THEN** a `commits.jsonl` row is still written, with zero tokens and an empty `byModel`

### Requirement: A message's usage counts once
The transcript token scan SHALL count each usage field of an assistant message once per message id, at the largest value any of its lines in the scanned range carries, however many lines repeat it. Later lines of a commit's marker message MUST add no tokens, whether the scan starts at byte 0 or resumes at the marker line, and MUST still count as scanned and MAY be `lastMessageId`.

#### Scenario: Message written as several lines
- **WHEN** a transcript holds three lines of one message with output counts 1, 1 and 7
- **THEN** the row's `tokens.output` is 7 and its other fields hold one line's values

#### Scenario: Commit made in the middle of a message
- **WHEN** a commit's marker is a message whose later lines follow the marker line, and the scan resumes at the marker's byte offset
- **THEN** the next `commits.jsonl` row holds none of that message's tokens, and is written with zero tokens when only those lines follow

### Requirement: Token rows state how tokens were counted
`commits`, `sessions` and `SubagentStop` rows SHALL carry `schemaVersion` `3`. A Claude Code row with a lower version, or with none, counted a message once per transcript line, and its tokens and cost MUST NOT be added to those of a version 3 row.

#### Scenario: Subagent stop
- **WHEN** a dispatched subagent stops
- **THEN** its `subagents.jsonl` row has `schemaVersion` `3`, with or without a transcript

### Requirement: A request over a prompt-size bound bills at its tier
For a model whose price table row carries `overPrompt`, the token scan SHALL put each assistant message whose prompt (input plus cache-write plus cache-read tokens) is over `overPrompt.tokens` in a `byModel` bucket named `<model>@over-<tokens>`, priced at the `overPrompt` rates. A message at or under the bound MUST stay in the `<model>` bucket, and the row's `model` MUST carry no tier suffix.

#### Scenario: Haiku 5.5 long prompt
- **WHEN** a transcript holds a `claude-haiku-5-5` message with a 100,001-token prompt
- **THEN** the row's `byModel` holds a `claude-haiku-5-5@over-100000` bucket for it, priced at the over-100,000 rates

#### Scenario: Price table without that tier
- **WHEN** an override price table has no `overPrompt` for the model, or a different bound
- **THEN** the tier bucket is listed in `unpricedModels`, never billed at the lower tier

### Requirement: Hidden legacy root alarm
With `CADENCE_METRICS_DIR` unset or empty, `warn-stale` SHALL nudge at SessionStart when both metrics roots exist and do not resolve to the same directory, the new root holds no `.legacy-merge.json`, and the legacy root holds a non-empty top-level `*.jsonl` file. The nudge MUST give that file count, name `python3 scripts/migrate-config-dir.py --merge --apply`, and name no path read from disk.

#### Scenario: Legacy history hidden
- **WHEN** both roots exist and the legacy root holds a non-empty `denials.jsonl`
- **THEN** the hook nudges that 1 ledger file is hidden and names the `--merge --apply` command

#### Scenario: History already merged
- **WHEN** both roots exist and the new root holds `.legacy-merge.json`
- **THEN** the hook is silent

#### Scenario: Migration compat symlink
- **WHEN** `<config_dir>/metrics` is a symlink to `<config_dir>/cadence/metrics`
- **THEN** the hook is silent

#### Scenario: Explicit metrics directory
- **WHEN** `CADENCE_METRICS_DIR` is set and non-empty
- **THEN** the hook is silent about the legacy root

### Requirement: Hidden legacy alarm fires once a day on its own marker
The hidden-legacy alarm SHALL fire at most once per UTC day, recorded in `state/legacy_root_warn.date`, apart from the staleness marker. When both alarms fire, one nudge MUST carry both messages. Every read error MUST be silent, and the alarm MUST NOT block.

#### Scenario: Repeat the same day
- **WHEN** the hidden-legacy nudge already fired today
- **THEN** the hook is silent about the legacy root

#### Scenario: Both alarms fire
- **WHEN** telemetry is stale and legacy history is hidden
- **THEN** one nudge carries the staleness message and the hidden-legacy message

### Requirement: Telemetry health verdict
`warn-stale` SHALL judge telemetry health over the last 7 days as `warn` on: a `sessions.jsonl`, `commits.jsonl` or `subagents.jsonl` row below the binary's token-record `schemaVersion` whose `ts` is later than that ledger's newest current-version row; a `schema_drift` row in `failopen.jsonl` on this binary's version; or a row's `unpricedModels` entry the current price table cannot price. Older rows before the newest current-version row and `version_mismatch` rows MUST NOT raise the status.
#### Scenario: Finished upgrade
- **WHEN** `sessions.jsonl` holds five rows at the previous schema version from 2 days ago and two rows at the current version from today
- **THEN** the status is `ok` and the hook adds no health line

#### Scenario: Writer still on old code
- **WHEN** `sessions.jsonl` holds a current-version row followed by a later row at the previous schema version
- **THEN** the status is `warn` and the nudge line names `sessions` and `cadence-hooks doctor`

#### Scenario: Price added by an upgrade
- **WHEN** an older row lists a model under `unpricedModels` that the current price table prices
- **THEN** that model does not count as unpriced

#### Scenario: Hand-typed unknown subcommand
- **WHEN** the only finding is a `version_mismatch` row on this binary's version
- **THEN** the status is `ok`

### Requirement: Telemetry health snapshot and notice
`warn-stale` SHALL append at most one health snapshot row per 24h to `health.jsonl` (gated by `state/health.last`) once a token ledger or `failopen.jsonl` exists. It SHALL judge health at most once per 24h (gated by `state/health_warn.last`, written on every judgment) and on `warn` add one nudge line that names `cadence-hooks doctor` and no upgrade command. With both gates closed it MUST read no ledger. `health.jsonl` MUST NOT count toward the staleness verdicts, and errors MUST be silent.

#### Scenario: Notice names doctor
- **WHEN** the status is `warn` and no health line fired in the last 24h
- **THEN** the nudge carries one line naming `cadence-hooks doctor` and no `brew` command

#### Scenario: The health snapshot is not liveness
- **WHEN** every collector was written 6 days ago and `health.jsonl` was written today
- **THEN** the hook nudges `cadence-metrics telemetry is stale` and does not name `health.jsonl`

### Requirement: Sessions record what they produced
A `sessions.jsonl` row SHALL carry `outcomes`, an object of counts read from the transcript `log-session` already scanned: `pushes`, `prsOpened`, `prsMerged`, `issuesFiled` and `filesWritten`. The row MUST NOT name any path, repo or title.

#### Scenario: A session that shipped
- **WHEN** a session's transcript has a `git push` call, a `gh pr create` call and two `Edit` calls on one file
- **THEN** its row has `outcomes` with `pushes` 1, `prsOpened` 1 and `filesWritten` 1

#### Scenario: A read-only session
- **WHEN** a session's transcript has only `Read` and `git status` calls
- **THEN** every count in its row's `outcomes` is 0

### Requirement: Outcome counts are tool calls that tried the action
`pushes` SHALL count Bash calls that run `git push`; `prsOpened`, `prsMerged` and `issuesFiled` SHALL count `gh pr create`, `gh pr merge` and `gh issue create` Bash calls plus MCP `create_pull_request`, `merge_pull_request` and `create_issue` calls. `filesWritten` SHALL count distinct paths given to `Write`, `Edit`, `MultiEdit` or `NotebookEdit`. Each kind MUST count once per call and each call id once.

#### Scenario: Two pushes in one call
- **WHEN** one Bash call runs `git push && git push origin feat`
- **THEN** `pushes` counts 1 for that call

#### Scenario: A repeated call id
- **WHEN** a resumed transcript holds the same `tool_use` id twice
- **THEN** that call counts once

### Requirement: Sessions keep their PR links
A `sessions.jsonl` row SHALL carry `prLinks`: the distinct `prUrl` values of the transcript's `pr-link` rows, sorted. A value that is not a plain `https://<host>/<owner>/<repo>/pull/<number>` URL MUST be left out.

#### Scenario: A session that linked a PR twice
- **WHEN** a transcript holds two `pr-link` rows for `https://github.com/o/r/pull/7`
- **THEN** its row has `prLinks` `["https://github.com/o/r/pull/7"]`

#### Scenario: A link that is not a PR
- **WHEN** a `pr-link` row's `prUrl` names an issue
- **THEN** `prLinks` leaves it out

### Requirement: Sessions count interrupts
A `sessions.jsonl` row SHALL carry `interrupts`: the number of user rows whose content, or one of whose text blocks, starts with `[Request interrupted by user`. Text that only contains the phrase MUST NOT count.

#### Scenario: Two interrupts
- **WHEN** a transcript has one interrupt notice as plain content and one as a text block
- **THEN** its row has `interrupts` 2

### Requirement: Workflow agents are priced from their run's transcript
When the agent transcript at `<parent>/subagents/agent-<id>.jsonl` is not a file, `log-subagent` SHALL price a `SubagentStop` from the first (by path order) `<parent>/subagents/workflows/<run>/agent-<id>.jsonl` that is. The plain path MUST win when it exists.

#### Scenario: A workflow's agent stops
- **WHEN** an agent's transcript exists only under `subagents/workflows/run-1/`
- **THEN** its `SubagentStop` row carries the `model`, `byModel` and `costUsd` from that transcript

#### Scenario: A plain agent stops
- **WHEN** the agent's transcript exists at `subagents/agent-<id>.jsonl`
- **THEN** that file is priced, whatever a workflow run holds

### Requirement: Rows name their machine
Ledger rows written by `cadence-hooks-metrics` (sessions, commits, denials, bypasses, failopen, hooks, block verdicts, subagents, polish nudges, ask-user-question, guard nudges, sweeps, parse skips, diagnostics) SHALL carry `machineId` and `harness`. `machineId` MUST be `CADENCE_MACHINE_ID` (1–32 of `A-Za-z0-9._-`), else the salted 12-hex machine digest, else null; never the raw host name. `harness` SHALL normalize `AI_AGENT` (`claude-code_*` → `claude`), defaulting to `claude`.

#### Scenario: A label is set
- **WHEN** `CADENCE_MACHINE_ID` is `laptop-1` and a session ends
- **THEN** its row has `machineId` `laptop-1`

#### Scenario: No label
- **WHEN** `CADENCE_MACHINE_ID` is unset or holds a space
- **THEN** `machineId` is the 12-hex machine digest, and the row does not contain the host name

#### Scenario: Denial rows carry harness and machineId
- **WHEN** a guard blocks with `AI_AGENT=codex_0-2-0_agent` and `CADENCE_MACHINE_ID=box-1`
- **THEN** `metrics cat denials` prints a row with `harness` `codex` and `machineId` `box-1`

### Requirement: Sessions split their time
A `sessions.jsonl` row SHALL carry `assistantExecMs` and `humanSteeringMs`. A prompt is a main-thread user row with string content that is not `isMeta`. Each prompt's turn MUST run to the last timestamped record before the next prompt, and `assistantExecMs` is the sum of those spans. `humanSteeringMs` MUST be the sum of the waits from each turn's last record to the next prompt, each wait capped at 30 minutes. Records before the first prompt MUST count toward neither.

#### Scenario: Two turns and a long break
- **WHEN** a prompt's turn lasts 3 minutes, the next prompt comes 5 minutes later, its turn lasts 2 minutes, and the third prompt comes 109 minutes after that
- **THEN** `humanSteeringMs` is 35 minutes, and `assistantExecMs` counts only the turns

#### Scenario: Tool results are not prompts
- **WHEN** a user row carries a `tool_result` block or `isMeta` true
- **THEN** it opens no turn

### Requirement: Sessions record their startup tokens
A `sessions.jsonl` row SHALL carry `startupTokens` with `input`, `cacheCreate`, `cacheRead` and `total`, read from the earliest timestamped main-thread assistant turn. `total` MUST be the sum of the other three. A sidechain turn MUST NOT count. With no such turn the key MUST be absent.

#### Scenario: A cold start
- **WHEN** turn 1 used 3 input, 40000 cache-create and 0 cache-read tokens
- **THEN** the row has `startupTokens` `{"input":3,"cacheCreate":40000,"cacheRead":0,"total":40003}`

#### Scenario: No assistant turn
- **WHEN** the transcript has no timestamped assistant turn
- **THEN** the row has no `startupTokens`

### Requirement: Subagent rows record their startup tokens
A `SubagentStop` row in `subagents.jsonl` SHALL carry `startupTokens` with `input`, `cacheCreate`, `cacheRead` and `total`, read from the earliest timestamped assistant turn in the agent's own transcript, sidechain rows included. `total` MUST be the sum of the other three. With no such turn, or no readable transcript, the key MUST be absent.

#### Scenario: An agent's first turn
- **WHEN** an agent transcript's first assistant turn used 3 input, 12000 cache-create and 20000 cache-read tokens
- **THEN** its `SubagentStop` row has `startupTokens` `{"input":3,"cacheCreate":12000,"cacheRead":20000,"total":32003}`

### Requirement: Sessions roll up hook time
Every hook run with a safe session id SHALL record its hook name, event and milliseconds in that session's state, unless `CADENCE_HOOK_TIMING_ROLLUP` is `0`. At `SessionEnd`, `log-session` SHALL write them to the row as `hookTime` (`calls`, `totalMs`, and per hook `event`, `calls`, `totalMs`, `p50Ms`, `p95Ms`, `maxMs`) and remove the state. No command or path MAY be recorded, and a failed write MUST NOT change a verdict.

#### Scenario: No recorded run
- **WHEN** a session ends with no hook-time state
- **THEN** its row has no `hookTime`

#### Scenario: Two logger runs
- **WHEN** `log-subagent` runs twice in session `s` and the session then ends
- **THEN** its row has `hookTime.byHook["log-subagent"].calls` 2 with event `logger`, and the session's hook-time state is gone

#### Scenario: Opted out
- **WHEN** `CADENCE_HOOK_TIMING_ROLLUP` is `0`
- **THEN** no hook-time state is written and the row has no `hookTime`

### Requirement: The hook-time rollup has stated limits
`log-session` itself SHALL NOT be recorded, and a hook that finishes after the `SessionEnd` fold is not in that row. With `CADENCE_HOOK_TIMING_ROLLUP` at `0` at `SessionEnd`, the row MUST have no `hookTime` even when earlier runs were recorded. The state SHALL be readable only by its owner.

#### Scenario: Turned off mid-session
- **WHEN** runs were recorded and `CADENCE_HOOK_TIMING_ROLLUP` is `0` at `SessionEnd`
- **THEN** the row has no `hookTime`

#### Scenario: Private state
- **WHEN** a run is recorded on Unix
- **THEN** its session directory is mode `0700` and its `times` file is mode `0600`

### Requirement: Blocks get a verdict
After a hook blocks or asks in a session, its next allowed or nudged run in that session SHALL append one row to `block-verdicts.jsonl` with `hook`, `verdict`, `sessionId` and `afterMs`. The verdict MUST be `changed` when the tool input differs from the blocked one, `false-alarm` when it is the same and a bypass was ridden, and `unclear` when it is the same with no bypass. A repeat block MUST NOT write a row.

#### Scenario: The session reworks a blocked call
- **WHEN** `prevent-secret-writes` blocks an edit to `.env` and the session's next call to it edits another file
- **THEN** `block-verdicts.jsonl` gains one row with verdict `changed`

### Requirement: Verdicts carry no content
A verdict row MUST NOT hold the command, path, content or any digest of them. The pending digest MUST stay in local state and be removed when its verdict is written or the session ends.

#### Scenario: A blocked secret path
- **WHEN** a block on `.env` is settled
- **THEN** neither the verdict row nor any ledger names `.env`, and the pending marker is gone

### Requirement: Fail-open rows carry the session id
Every `failopen.jsonl` row (schema version 2) SHALL carry `sessionId`: the sanitized session id from the hook payload when one was parsed, or `null` when no session id is available (malformed stdin, CLI version mismatch, rotation failure, or a blank id). Control characters and ANSI sequences MUST be stripped from `sessionId` before writing.

#### Scenario: Fail-open with a parsed payload
- **WHEN** a hook fails open (such as `deadline`, `panic`, `schema_drift`, `unreadable_input`, `group_deadline`, or `unjudged`) on a payload with `session_id` `"probe-1"`
- **THEN** the `failopen.jsonl` row has `"sessionId": "probe-1"`

#### Scenario: Fail-open before payload parse
- **WHEN** a hook receives malformed stdin and writes a `parse` row to `failopen.jsonl`
- **THEN** the row carries `"sessionId": null`

### Requirement: Per-hook daily allow counts provide a denominator
When a check returns `Allow`, the dispatch seam SHALL increment a private (`0700`/`0600`, no-symlink) counter at `state/allow-counts/<YYYY-MM-DD>/<hook>` rather than writing a ledger row. When `metrics rotate` runs, it SHALL fold each completed UTC day (`< today`) into `rollups/hook-calls-daily.jsonl` (`schemaVersion`, `day`, `hook`, `allows`), deduplicated by `(day, hook)`, and remove that state directory after `sync_all()`. Every step MUST fail open and record no command, path, or session id.

#### Scenario: Concurrent allows increment atomically
- **WHEN** multiple invocations of `git-safety` return `Allow` on the same UTC day
- **THEN** every increment is preserved in `state/allow-counts/<YYYY-MM-DD>/git-safety`

#### Scenario: Rotate rolls up completed days and keeps today live
- **WHEN** `metrics rotate` runs with counters from yesterday and today
- **THEN** yesterday's counts are appended to `rollups/hook-calls-daily.jsonl`, yesterday's state directory is removed, and today's live state directory stays in place

### Requirement: Version-mismatch rows are limited to one per version pair per day
`failopen.jsonl` SHALL gain at most one `version_mismatch` row per (binary version, namespace, subcommand) per UTC day. A repeat the same day MUST write no row. The row limit MUST NOT change the exit code or the stderr notice, which follow their own once-a-day rule (hook-protocol, Version-mismatch notice once a day). A marker under `state/` records each pair, and a marker that cannot be written MUST NOT suppress the row. Other `reason` values are not limited.

#### Scenario: Same unknown subcommand called repeatedly
- **WHEN** `cadence-hooks future-plugin some-hook` runs three times in one UTC day with a hook payload on stdin
- **THEN** `failopen.jsonl` holds one `version_mismatch` row for it, the first run exits 1 with the stderr notice, and the other two exit 0 silently

#### Scenario: A second pair
- **WHEN** `cadence-hooks future-plugin other-hook` runs the same day
- **THEN** it writes its own row

#### Scenario: A later day
- **WHEN** the pair's marker names an earlier UTC day
- **THEN** the pair writes a row again

### Requirement: hooks.jsonl is a slow-run list
`hooks.jsonl` SHALL hold only hook runs whose wall-clock time exceeds `CADENCE_HOOK_TIMING_THRESHOLD_MS` (default 1000), so its row count MUST NOT be read as a count of runs. Every run with a session ID is counted in the `hookTime` block of the `sessions.jsonl` row, and `rollups/hook-calls-daily.jsonl` holds completed-day allow counts, not counts of every run.

#### Scenario: A fast hook
- **WHEN** a hook finishes under the threshold
- **THEN** it writes no `hooks.jsonl` row, and its run is still in the session's `hookTime`

### Requirement: Transcript reads are bounded and refuse non-regular files
The metrics loggers SHALL open a transcript only when its path resolves to a regular file, and SHALL treat a FIFO, device, directory, or symlink to one as absent without blocking. One scan SHALL read at most 512 MiB (`log-subagent`: 256 MiB). Past the cap, the scan SHALL stop at the last whole line inside it, and the row MUST carry `transcriptPartial` `true`; a row read whole MUST NOT carry it.

#### Scenario: Transcript path is a named pipe
- **WHEN** a `SessionEnd` payload's `transcript_path` names a FIFO with no writer
- **THEN** `log-session` returns promptly and writes no `sessions.jsonl` row

#### Scenario: Subagent child is a directory
- **WHEN** a ship anchor runs and `<parent stem>/subagents/agent-x.jsonl` is a directory
- **THEN** `log-polish-nudge` skips it and the row's `polished` reflects the other transcripts

#### Scenario: Transcript past the cap
- **WHEN** a session's transcript is larger than 512 MiB
- **THEN** its `sessions.jsonl` row prices the whole lines in the first 512 MiB and carries `transcriptPartial` `true`

#### Scenario: Commit marker past the cap
- **WHEN** `log-commit` has no usable offset hint and the previous commit's marker message sits more than 512 MiB into the transcript
- **THEN** it scans the last 512 MiB: with the marker there, the row prices the range after it in full; with no marker there, the row prices that window and carries `transcriptPartial` `true`

#### Scenario: Normal transcript
- **WHEN** a session's transcript is under the cap
- **THEN** its row is the same as before and has no `transcriptPartial` key

### Requirement: Stale version-mismatch markers are pruned
`metrics rotate` SHALL remove `state/failopen-version-mismatch-<16 hex>` markers last modified more than 7 days ago. It MUST only remove regular files directly in `state/` whose name is that exact prefix followed by 16 lowercase hex digits, and MUST NOT remove a symlink, a directory or any other file.

#### Scenario: Old and current markers
- **WHEN** one version-pair marker was last written 8 days ago, another 400 days ago, and a third today
- **THEN** `metrics rotate` removes the first two and keeps the third

#### Scenario: Unrelated state files
- **WHEN** `state/` holds old files named `failopen-version-mismatch`, `failopen-version-mismatch-short`, an uppercase-hex marker name, and a marker-named directory or symlink
- **THEN** `metrics rotate` leaves every one of them, and the symlink's target, in place

### Requirement: A transcript line that is not UTF-8 is skipped
The `log-commit`, `log-session` and `log-subagent` transcript scans SHALL skip a line that is not valid UTF-8, as they skip any other malformed line, and keep scanning. Such a line MUST NOT fail the scan or drop the row. Byte offsets the scan reports SHALL still count the skipped line's bytes. The `metrics grade` and `metrics price` CLI actions still refuse such a file with an error.

#### Scenario: One bad line in a transcript
- **WHEN** a transcript holds two assistant messages with a line of invalid UTF-8 between them
- **THEN** the scan counts both messages and the row is written

### Requirement: Failed ledger writes are recorded
When a row cannot be appended to a ledger in the metrics directory, the writer SHALL append a `ledger_write_failed` row to `failopen.jsonl` with the ledger's file name in `subcommand` and the system error in `error`, about once per ledger per UTC day. It MUST NOT print anything or change the hook's result. The day is claimed under `state/` only after that row lands. When `failopen.jsonl` cannot be written either, nothing is recorded and `doctor` reports it.

#### Scenario: Ledger is a directory
- **WHEN** `skills.jsonl` is a directory and `metrics log-skill` runs three times on one day
- **THEN** each run exits 0 with no output, and `failopen.jsonl` gains one `ledger_write_failed` row with `"subcommand":"skills.jsonl"`

#### Scenario: Guard blocks with a broken ledger
- **WHEN** `denials.jsonl` is a symlink and `cadence git-safety` blocks `git reset --hard`
- **THEN** it exits 2 with its unchanged stderr, nothing is written through the link, and `failopen.jsonl` gains a row naming `denials.jsonl`

### Requirement: A commit whose repo cannot be named writes no cross-repo row
When a commit's `cd` or `git -C` is conditional or leaves the session's tree, `snapshot` SHALL read HEAD in its own `cwd`, MUST NOT run git in the named repo, and SHALL add a third marker line `unresolved`. `log-commit` SHALL then read from its own `cwd`, and SHALL write no row and leave the commit state alone when that is in another repo than the marker's directory. Linked worktrees of one repo count as the same repo.

#### Scenario: A persisted cd outside the session's tree
- **WHEN** the command `cd`s into a repo outside the session's tree and the PostToolUse `cwd` is that repo, whether or not a commit landed
- **THEN** no row is written, and the session's next row prices usage since its previous row

#### Scenario: git -C outside the session's tree
- **WHEN** `git -C ../other commit -m two` names a repo outside the session's tree
- **THEN** `snapshot` does not run git in `other` and no row is written

### Requirement: A removed commit directory writes no row
`log-commit` MUST NOT run git when the directory it would read no longer exists, and SHALL then write no row and leave the commit state alone.

#### Scenario: Worktree removed after the commit
- **WHEN** `git -C wt commit -m x && git worktree remove wt` commits and removes `wt`
- **THEN** no row is written

### Requirement: A commits flatline says script commits are not logged
A flatline nudge that names `commits.jsonl` SHALL say that commits made by a script are not logged, so a quiet `commits.jsonl` can be normal. A flatline that does not name it MUST NOT say so.

#### Scenario: Commits only from scripts
- **WHEN** `sessions.jsonl` was written today and `commits.jsonl` 10 days ago because every commit since ran inside a script
- **THEN** the nudge names `commits.jsonl (10d)` and says commits made by a script are not logged

### Requirement: The session row is the authoritative cost
A session's `sessions.jsonl` row SHALL be its authoritative cost, and its `commits.jsonl` rows a best-effort split of it. A resumed session writes a row per SessionEnd, each covering the whole transcript, so a reader SHALL take the latest and never the sum.

#### Scenario: Resumed session
- **WHEN** a session ends, is resumed, and ends again
- **THEN** its cost is the second row's, which includes the first's

### Requirement: Commit rows bill a message once
`log-commit` SHALL remember the ids of the messages a session's rows billed. A later line of one MUST add no tokens to a later row, MUST still count as scanned, and MAY be `lastMessageId`. Usage that grew after its message was billed MAY be missing from the commit rows.

#### Scenario: Message lines on both sides of a commit
- **WHEN** a transcript holds messages `m1 m2`, a commit, `m1` again and `m3`, and a second commit, all with equal usage
- **THEN** the second row bills only `m3`, and the two rows add up to the session row

#### Scenario: Only repeated lines since the last commit
- **WHEN** every line after a commit belongs to messages already billed, and another commit lands
- **THEN** its row is written with zero tokens

### Requirement: Billed message ids outlive SessionEnd
At `SessionEnd`, `log-session` SHALL keep the ids of the messages the session's commit rows billed, and the transcript offset of the last one, and remove the rest of `state/commits/<session>/`, so a resumed session does not bill them again. The stale-state sweep removes them; where `metrics rotate` does not run, `log-session` does. Keeping them MUST NOT create a commit counter.

#### Scenario: Message repeated after a resume
- **WHEN** a session bills `m1 m2` to a commit, ends, resumes, adds `m1` again and `m3`, and commits
- **THEN** the second row bills only `m3`, and the rows add up to the session's latest row

#### Scenario: Earlier ids unknown
- **WHEN** a session with no kept ids has a row for `m1 m2`, commits after another line of `m1`, and commits again after `m3`
- **THEN** the last row bills only `m3`

### Requirement: Test-row side file
A ledger row whose `sessionId` is present and not a UUID SHALL be appended to `<ledger>.testrows.jsonl` in the same directory instead of `<ledger>.jsonl`. A row whose `sessionId` is null or absent MUST stay in the live ledger. The side file SHALL have the private mode, the cap rotation and the archive age of an ordinary ledger, and its rows MUST NOT reach the `denials` rollup. `failopen.jsonl` keeps every row.

#### Scenario: Hand-piped denial
- **WHEN** a payload with `"session_id":"probe-1"` makes `cadence git-safety` block
- **THEN** the hook exits 2 as before, `denials.testrows.jsonl` gains the row, and `denials.jsonl` does not

#### Scenario: Payload without a session id
- **WHEN** a payload with no `session_id` makes `cadence git-safety` block
- **THEN** `denials.jsonl` gains a row with a null `sessionId`

#### Scenario: Resumed session with a non-UUID id
- **WHEN** such a session has no commit counter and its earlier commits are in `commits.testrows.jsonl`
- **THEN** `log-commit` prices from its last row there, and `log-session` counts those commits

### Requirement: Guard fires get an outcome
After a hook writes a `denials.jsonl` row for a payload with a session id, a tool name and a `tool_use_id`, the next PreToolUse call of the same session and agent that any hook sees SHALL append one row to `guard-outcomes.jsonl`. Its `denialTs`, `hook`, `event`, `decision`, `rule`, `tool`, `sessionId` and `agentId` MUST equal the denial row's. The row SHALL also carry `outcome`, `nextTool` and `afterMs`.

#### Scenario: Nudge followed by another command
- **WHEN** `git-safety` nudges on `git commit --amend` and the session's next call is `git log`
- **THEN** `guard-outcomes.jsonl` gains one row with `"decision":"nudge"`, `"outcome":"changed"` and `"nextTool":"Bash"`

#### Scenario: Several hooks see the next call
- **WHEN** 16 hooks run at once on the next call
- **THEN** one row is written for the fire

#### Scenario: Nudge kept out of the denial log
- **WHEN** `CADENCE_LOG_NUDGES=0` is set and a hook nudges
- **THEN** no `guard-outcomes.jsonl` row is written for it

### Requirement: Outcome values
`outcome` MUST be `none` when the next call came more than 30 minutes after the fire, else `different-tool` for another tool, `retried-same` for the same command (or the same input, for a tool without one), and `changed` otherwise.

#### Scenario: Same command, other description
- **WHEN** a nudged Bash command is sent again with a different `description`
- **THEN** the outcome is `retried-same`

### Requirement: Only a later call settles a fire
Another hook of the call that fired, a call the transcript shows was sent in the same assistant message, and a call from another agent MUST NOT settle a fire. When the transcript shows the fired call but not the new one, the new call SHALL settle the fire only if the fired call's result is there too. When it does not show the fired call, the new call SHALL settle it.

#### Scenario: Parallel calls
- **WHEN** one message sends two Bash calls, the first is nudged, and the next message sends a third
- **THEN** the third call settles the nudge

### Requirement: Fires left over are closed
At SessionEnd `log-session` SHALL append a row with `outcome` `none` and null `afterMs` and `nextTool` for each fire still waiting, then remove the session's markers. With `CLAUDE_CODE_REMOTE=true`, where `log-session` does nothing, no such row is written. `metrics rotate` SHALL remove the markers of a session untouched for 7 days and write no row for them.

#### Scenario: The session ends after a block
- **WHEN** `git-safety` blocks `git reset --hard` and the session ends with no further call
- **THEN** one row has `"decision":"deny"` and `"outcome":"none"`, and the session's marker directory is gone

### Requirement: Outcomes carry no content
A `guard-outcomes.jsonl` row MUST NOT hold a command, path, content, tool call id or any digest of them. The pending digest MUST stay in local state and be removed when the fire is settled.

#### Scenario: A nudged command
- **WHEN** a nudge on `git commit --amend` is settled
- **THEN** the row does not contain `commit` or a digest of the command

### Requirement: One process settles a guard fire
A process SHALL take a fire's marker by locking it and emptying it before the delete, both on the next call and at SessionEnd. Where the filesystem supports locks, a successful delete alone MUST NOT count as taking it. A process that finds the marker locked or empty SHALL write no row for that fire, and MUST NOT wait for the lock.

#### Scenario: Several deletes succeed
- **WHEN** two hooks of the next call settle one fire and the filesystem reports both deletes as successful
- **THEN** one row is written
