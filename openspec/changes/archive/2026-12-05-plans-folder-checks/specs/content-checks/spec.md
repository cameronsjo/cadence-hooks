## MODIFIED Requirements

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
- **THEN** the hook exits 2 with `Frontmatter validation failed: file missing YAML frontmatter`

### Requirement: Living-plan and agent frontmatter
For a plan file the hook SHALL block with `Living-plan frontmatter validation failed:` when the edit introduces a `provenance:` frontmatter key, a second frontmatter block, or a fenced `provenance:` block above the first heading; a problem already on disk MUST NOT block. For a plugin agent it SHALL nudge, never block, on `hooks`, `mcpServers` or `permissionMode`. For any agent whose description names teammate use it SHALL nudge on `skills` or `mcpServers`.

#### Scenario: Plan gains a provenance key
- **WHEN** a Write to `/repo/docs/plans/2026-10-01-x.md` adds a `provenance:` key the file on disk did not have
- **THEN** the hook exits 2

#### Scenario: Plugin agent sets hooks
- **WHEN** a Write to `<plugin>/agents/reviewer.md` declares `hooks:` and the plugin root has `.claude-plugin/`
- **THEN** the hook exits 0 with a nudge saying plugin agents ignore it
