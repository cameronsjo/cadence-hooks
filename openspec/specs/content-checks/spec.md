# content-checks Specification

## Purpose
Write-time content checks that judge the text a Write, Edit or MultiEdit puts on disk: `cadence-hooks cadence terminology`, `cadence memory-guard`, `cadence warn-live-memory-write`, `rules validate-frontmatter` and `rules security-patterns`. All run on PreToolUse except `security-patterns` (PostToolUse), and all run unchanged in a cloud session.

## Requirements

### Requirement: Terminology advisory nudge
`cadence terminology` SHALL nudge (exit 0 with `Terminology nudge` as additional context, never block) on a Write, Edit or MultiEdit introducing a flagged term, matched case-insensitively at a word boundary (excluding unrelated words such as `slavery`). The message MUST name the file when present and suggest alternatives. Calls with no editable text or no introduced flagged term MUST be allowed.

#### Scenario: Flagged term in a new file
- **WHEN** a Write to `src/acl.rs` carries a flagged term
- **THEN** the hook exits 0 with a `Terminology nudge` naming the term and its alternative

#### Scenario: Ordinary content is allowed
- **WHEN** a Write to `src/main.rs` carries content with no flagged term
- **THEN** the hook exits 0 with no output

#### Scenario: Historical prose word is allowed
- **WHEN** a Write to `notes/folklore.md` contains `slavery`
- **THEN** the hook exits 0 with no output

### Requirement: Terminology judges only introduced text
`terminology` SHALL judge each edit fragment on its own and MUST drop a term that also appears in that fragment's `old_string`, so a term carried through an Edit never fires. For a Write overwriting an existing regular file on disk (up to 2 MiB), it MUST also drop terms already present on disk so whole-file rewrites do not re-flag untouched content.

#### Scenario: Pre-existing term carried through an Edit
- **WHEN** an Edit's `old_string` and `new_string` both contain the same flagged term
- **THEN** the hook exits 0

#### Scenario: Pre-existing term carried through a Write overwrite
- **WHEN** a Write overwrites an existing file that already contains the same flagged term
- **THEN** the hook exits 0

#### Scenario: Edit introduces a term
- **WHEN** an Edit's `new_string` adds a flagged term absent from its `old_string`
- **THEN** the hook exits 0 with a `Terminology nudge` naming only that term

### Requirement: Terminology built-in exemptions
`terminology` SHALL allow every write to a file whose basename is `CLAUDE.md` in any case, to a path with consecutive `.claude` and `hooks` or `rules` components, and to a file inside the session's own cadence-hooks checkout (a worktree of it, or a gitignored nested checkout). A path that merely contains a `cadence-hooks` component outside the session's workspace, or a decorated name such as `evilclaude.md`, MUST NOT be exempt.

#### Scenario: Instruction file exempt
- **WHEN** a Write to `/repo/CLAUDE.md` carries a flagged term
- **THEN** the hook exits 0

#### Scenario: Look-alike directory is not exempt
- **WHEN** the session's cwd is an unrelated repo and a Write to `/tmp/cadence-hooks/doc.md` carries a flagged term
- **THEN** the hook exits 0 with a `Terminology nudge`

### Requirement: Terminology per-repo softening
`terminology` SHALL read `terminology.exemptions` from `<git root>/.claude/cadence.json`. Each entry has `paths` globs, optional `terms`, and optional `mode` (`allow` drops the nudge; `nudge` keeps it). First match wins, and exemptions MUST never add findings. Missing or invalid JSON leaves the nudge standing; dropped malformed keys MUST be named under `Config anomalies in .claude/cadence.json`.

#### Scenario: Allow-mode exemption
- **WHEN** an exemption with `"mode": "allow"` covers `config/acl.yml` and a Write to it carries a flagged term
- **THEN** the hook exits 0 with no output

#### Scenario: Bare pattern matches the basename
- **WHEN** an exemption lists `vendor-list.yml` and a Write to `deep/dir/vendor-list.yml` carries a flagged term
- **THEN** the hook exits 0 with no output

#### Scenario: Invalid config file
- **WHEN** `.claude/cadence.json` is not valid JSON and a Write carries a flagged term
- **THEN** the hook exits 0 with a `Terminology nudge`

### Requirement: Auto-memory line limits
`cadence memory-guard` SHALL judge only files under `<config dir>/projects/<slug>/memory/` (honoring `CLAUDE_CONFIG_DIR`) or a `.claude/projects/<slug>/memory/` tree, `..` resolved, counting lines of the resulting document. A `MEMORY.md` over 200 lines MUST block with `MEMORY.md is <n> lines (limit: 200)`; 180 to 200 lines MUST nudge; any other memory file over 300 lines MUST nudge. A `memory/` not directly under a slug MUST be allowed, and so must a call with nothing readable.

#### Scenario: Edit pushes MEMORY.md past the limit
- **WHEN** an Edit to `~/.claude/projects/foo/memory/MEMORY.md` would leave 250 lines
- **THEN** the hook exits 2 and stderr reads `MEMORY.md is 250 lines (limit: 200)`

#### Scenario: Exactly 200 lines
- **WHEN** a Write leaves `MEMORY.md` at 200 lines
- **THEN** the hook exits 0 with a nudge

#### Scenario: Project docs memory directory
- **WHEN** a 500-line Write targets `/project/docs/memory/MEMORY.md`
- **THEN** the hook exits 0 with no output

### Requirement: Direct writes to live auto-memory
`cadence warn-live-memory-write` SHALL nudge on a Write, Edit or MultiEdit to a file under `<config dir>/projects/<slug>/memory/` (relative paths resolved against the payload `cwd`) unless `<config dir>/cadence/dreams/<slug>/.dream-lock` exists and is under 6 hours old. A lock older than that MUST be named as a crashed run's leftover. The hook MUST read only the lock's metadata, echo the slug only when it is a plain `[A-Za-z0-9._-]+` name, and never block.

#### Scenario: No dream run in flight
- **WHEN** a Write targets `~/.claude/projects/foo/memory/notes.md` and no lock exists
- **THEN** the hook exits 0 with a nudge naming project `foo`

#### Scenario: Inside the adoption window
- **WHEN** the same Write happens while a lock under 6 hours old exists
- **THEN** the hook exits 0 with no output

### Requirement: Which definition files frontmatter validation judges
`rules validate-frontmatter` SHALL judge a `SKILL.md` under a `skills/` directory, or a `.md` under `commands/` or `agents/`, only when that directory's parent is a Claude config directory (`.claude` or the `CLAUDE_CONFIG_DIR` basename), a plugin root holding `.claude-plugin/`, or a repo with a sibling `.claude/`, compared case-insensitively. It SHALL also judge a direct child `docs/plans/<name>.md`. Every other path, and a relative path, MUST be allowed.

#### Scenario: Documentation about commands
- **WHEN** a Write to `/repo/docs/commands/overview.md` has no frontmatter and `/repo/docs` has neither `.claude` nor `.claude-plugin`
- **THEN** the hook exits 0

#### Scenario: Project command without frontmatter
- **WHEN** a Write to `/repo/.claude/commands/ship.md` has no `---` frontmatter
- **THEN** the hook exits 2 with `Frontmatter validation failed: file missing YAML frontmatter`

### Requirement: Skill and command frontmatter rules
For skills and commands the hook SHALL block with `Frontmatter validation failed:` on a top-level key outside the allowed set, a boolean field other than `true` or `false`, or `effort` or `shell` outside their values. A skill MUST have `name` and `description`, and `name` MUST be bare kebab-case with no `plugin:` prefix and equal its directory. A command MUST NOT declare `name`. These checks judge the whole resulting document.

#### Scenario: Prefixed skill name
- **WHEN** a Write to `/repo/.claude/skills/attune/SKILL.md` declares `name: cadence:attune`
- **THEN** the hook exits 2 naming the bare-directory rule

#### Scenario: Name differs from directory
- **WHEN** a Write to `/repo/.claude/skills/attune/SKILL.md` declares `name: tune`
- **THEN** the hook exits 2 with `name 'tune' must match directory 'attune'`

### Requirement: Skill description and force-load rules
A skill `description` SHALL be one YAML line of at most 1024 characters, and an `@skills/` reference in a skill or command body outside code SHALL block, each only when the edit introduces it. A skill description with no trigger clause (`Use when`, `Use after`, `Use before`), in it or in `when_to_use`, MUST nudge rather than block, and only when the file on disk did not already lack one.

#### Scenario: Block scalar description
- **WHEN** a new skill's `description:` is a `>-` block scalar
- **THEN** the hook exits 2 naming the single-line rule

#### Scenario: Missing trigger clause
- **WHEN** a new skill's description says what it does but not when to use it
- **THEN** the hook exits 0 with a nudge asking for a trigger clause

### Requirement: Living-plan and agent frontmatter
For a `docs/plans/` file the hook SHALL block with `Living-plan frontmatter validation failed:` when the edit introduces a `provenance:` frontmatter key, a second frontmatter block, or a fenced `provenance:` block above the first heading; a problem already on disk MUST NOT block. For a plugin agent it SHALL nudge, never block, on `hooks`, `mcpServers` or `permissionMode`. For any agent whose description names teammate use it SHALL nudge on `skills` or `mcpServers`.

#### Scenario: Plan gains a provenance key
- **WHEN** a Write to `/repo/docs/plans/2026-10-01-x.md` adds a `provenance:` key the file on disk did not have
- **THEN** the hook exits 2

#### Scenario: Plugin agent sets hooks
- **WHEN** a Write to `<plugin>/agents/reviewer.md` declares `hooks:` and the plugin root has `.claude-plugin/`
- **THEN** the hook exits 0 with a nudge saying plugin agents ignore it

### Requirement: Security pattern hints
After a Write or Edit, `rules security-patterns` SHALL scan the resulting document per extension and nudge with `Security hints for <file>:` and `L<n>: <message>` lines. Edit/MultiEdit MUST report only newly introduced hints, and TypeScript type-assertion hints MUST skip test files (`*.test.*`, `*.spec.*`, `tests/`, `__tests__/`). It MUST never block, skip `/.claude/{hooks,settings,rules}` and `CLAUDE.md`, and allow unreadable files.

#### Scenario: Pickle in Python
- **WHEN** a Write to `app.py` contains `data = pickle.loads(blob)`
- **THEN** the hook exits 0 with a nudge reading `L1: RCE risk: use json or msgpack instead of pickle`

#### Scenario: Unrelated Edit does not re-emit pre-existing hints
- **WHEN** an Edit modifies an unrelated line in a Python file that already contains `os.system(...)`
- **THEN** the hook exits 0 with no output

#### Scenario: TypeScript type assertion in a test file
- **WHEN** a Write to `register.test.ts` contains `getMock() as UserData`
- **THEN** the hook exits 0 with no output

#### Scenario: Pattern in the wrong language
- **WHEN** a Write to `notes.txt` contains `pickle.loads`
- **THEN** the hook exits 0 with no output

### Requirement: Live-memory nudge can be silenced per repo
`warn-live-memory-write` SHALL honor the `nudges` map of `.claude/cadence.json`: `{"<hook>": {"suppress": true}}` silences every call, and a glob list silences calls whose file path matches inside the repository. A file path outside the repository never matches a glob list. The other hooks in this capability MUST NOT be silenced by that map, and a malformed entry MUST yield no suppression.

#### Scenario: Suppressed live-memory nudge
- **WHEN** `.claude/cadence.json` sets `"nudges": {"warn-live-memory-write": {"suppress": true}}` and a direct write to live auto-memory would nudge
- **THEN** the hook exits 0 with no output

#### Scenario: Blocking check is not suppressible
- **WHEN** the map names `memory-guard` and an Edit pushes `MEMORY.md` past its line limit
- **THEN** the hook still exits 2
