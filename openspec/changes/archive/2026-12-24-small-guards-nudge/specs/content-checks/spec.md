## MODIFIED Requirements

### Requirement: Auto-memory line limits
`cadence memory-guard` SHALL judge only files under `<config dir>/projects/<slug>/memory/` (honoring `CLAUDE_CONFIG_DIR`) or a `.claude/projects/<slug>/memory/` tree, `..` resolved, counting lines of the resulting document. A `MEMORY.md` of 180 lines or more and any other memory file over 300 lines MUST nudge, never block. A `memory/` not directly under a slug MUST be allowed, and so must a call with nothing readable.

#### Scenario: Edit pushes MEMORY.md past the limit
- **WHEN** an Edit to `~/.claude/projects/foo/memory/MEMORY.md` would leave 250 lines
- **THEN** the hook exits 0 with a nudge reading `MEMORY.md is 250 lines (limit: 200)`

#### Scenario: Exactly 200 lines
- **WHEN** a Write leaves `MEMORY.md` at 200 lines
- **THEN** the hook exits 0 with a nudge

#### Scenario: Project docs memory directory
- **WHEN** a 500-line Write targets `/project/docs/memory/MEMORY.md`
- **THEN** the hook exits 0 with no output

### Requirement: Which definition files frontmatter validation judges
`rules validate-frontmatter` SHALL judge a `SKILL.md` under a `skills/` directory, or a `.md` under `commands/` or `agents/`, only when that directory's parent is a Claude config directory (`.claude` or the `CLAUDE_CONFIG_DIR` basename), a plugin root holding `.claude-plugin/`, or a repo with a sibling `.claude/`, compared case-insensitively. It SHALL also judge a direct child `.md` of `docs/plans/` or of `CADENCE_PLANS_DIR`. Every other path, and a relative path, MUST be allowed.

#### Scenario: Documentation about commands
- **WHEN** a Write to `/repo/docs/commands/overview.md` has no frontmatter and `/repo/docs` has neither `.claude` nor `.claude-plugin`
- **THEN** the hook exits 0

#### Scenario: Configured plans folder
- **WHEN** the repo settings set `CADENCE_PLANS_DIR` to `Meta/plans`
- **THEN** a Write to `Meta/plans/<name>.md` is judged as a plan, and `Meta/plans/sub/<name>.md` or a value climbing out of the checkout (`../Meta/plans`) is not

#### Scenario: Project command without frontmatter
- **WHEN** a Write to `/repo/.claude/commands/ship.md` has no `---` frontmatter
- **THEN** the hook exits 0 with a nudge reading `Frontmatter validation failed: file missing YAML frontmatter`

### Requirement: Skill and command frontmatter rules
For skills and commands the hook SHALL nudge, never block, with `Frontmatter validation failed:` on a top-level key outside the allowed set, a boolean field other than `true` or `false`, or `effort` or `shell` outside their values. A skill MUST have `name` and `description`, and `name` MUST be bare kebab-case with no `plugin:` prefix and equal its directory. A command MUST NOT declare `name`. These checks judge the whole resulting document.

#### Scenario: Prefixed skill name
- **WHEN** a Write to `/repo/.claude/skills/attune/SKILL.md` declares `name: cadence:attune`
- **THEN** the hook exits 0 with a nudge naming the bare-directory rule

#### Scenario: Name differs from directory
- **WHEN** a Write to `/repo/.claude/skills/attune/SKILL.md` declares `name: tune`
- **THEN** the hook exits 0 with a nudge reading `name 'tune' must match directory 'attune'`

### Requirement: Skill description and force-load rules
A skill `description` SHALL be one YAML line of at most 1024 characters, and an `@skills/` reference in a skill or command body outside code SHALL nudge as a validation failure, each only when the edit introduces it. A skill description with no trigger clause (`Use when`, `Use after`, `Use before`), in it or in `when_to_use`, MUST draw its own nudge, only when the file on disk did not already lack one.

#### Scenario: Block scalar description
- **WHEN** a new skill's `description:` is a `>-` block scalar
- **THEN** the hook exits 0 with a nudge naming the single-line rule

#### Scenario: Missing trigger clause
- **WHEN** a new skill's description says what it does but not when to use it
- **THEN** the hook exits 0 with a nudge asking for a trigger clause

### Requirement: Living-plan and agent frontmatter
For a plan file the hook SHALL nudge, never block, with `Living-plan frontmatter validation failed:` when the edit introduces a `provenance:` frontmatter key, a second frontmatter block, or a fenced `provenance:` block above the first heading; a problem already on disk MUST be silent. For a plugin agent it SHALL nudge, never block, on `hooks`, `mcpServers` or `permissionMode`. For any agent whose description names teammate use it SHALL nudge on `skills` or `mcpServers`.

#### Scenario: Plan gains a provenance key
- **WHEN** a Write to `/repo/docs/plans/2026-10-01-x.md` adds a `provenance:` key the file on disk did not have
- **THEN** the hook exits 0 with a nudge reading `Living-plan frontmatter validation failed:`

#### Scenario: Plugin agent sets hooks
- **WHEN** a Write to `<plugin>/agents/reviewer.md` declares `hooks:` and the plugin root has `.claude-plugin/`
- **THEN** the hook exits 0 with a nudge saying plugin agents ignore it

### Requirement: An over-limit MEMORY.md can shrink or move
When an over-limit `MEMORY.md` result is no longer than the current file, the `cadence memory-guard` nudge SHALL say what it came down from. A call with no new text to measure (an MCP move, rename or delete) MUST be allowed.

#### Scenario: Edit shrinks an over-limit MEMORY.md
- **WHEN** `MEMORY.md` is 250 lines and an Edit removes 10 of them
- **THEN** the hook exits 0 with a nudge naming 240 lines

#### Scenario: Moving an over-limit MEMORY.md
- **WHEN** `MEMORY.md` is 250 lines and `mcp__fs__move_file` names it as `path`
- **THEN** the hook exits 0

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

#### Scenario: Suppressed live-memory nudge
- **WHEN** `.claude/cadence.json` sets `"nudges": {"warn-live-memory-write": {"suppress": true}}` and a direct write to live auto-memory would nudge
- **THEN** the hook exits 0 with no output

#### Scenario: Blocking check is not suppressible
- **WHEN** the map names `guard-critical-grade` and a command applies `impact:critical`
- **THEN** the hook still exits 2
