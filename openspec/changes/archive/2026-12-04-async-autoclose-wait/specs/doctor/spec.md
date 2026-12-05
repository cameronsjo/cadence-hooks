## MODIFIED Requirements

### Requirement: Group entries judged per member
A `cadence-hooks group ...` entry SHALL be judged member by member, so one stale member is reported by name. A member that is not in `<namespace>/<hook>` form (optionally `=<value>`, the value quoted or not), is not a tool-event or SessionStart check or a lifecycle logger, is an `asyncRewake` hook, is split or joined by quoting, or a flag on the group entry, MUST each be reported as a finding that counts as a wired hook not running.

#### Scenario: One stale group member
- **WHEN** a group entry lists `cadence/git-safety cadence/no-such-hook`
- **THEN** only `no-such-hook` is reported and `git-safety` is not

#### Scenario: Lifecycle group with a quoted option
- **WHEN** a group entry lists `cadence/platform-drift="${CLAUDE_PLUGIN_ROOT}/config/platform-baseline.json" session/start`
- **THEN** no finding is reported
