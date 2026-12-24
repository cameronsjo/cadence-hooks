## ADDED Requirements

### Requirement: Shell writes to the term source nudge
On PreToolUse for Bash, `warn-term-source-write` SHALL nudge (exit 0) when a command writes, moves or deletes the term source by its exact path: absolute, or spelled `~/`, `$HOME/` or `${HOME}/`. The nudge MUST ask for the operator to make the edit in their own terminal and say it is not a block. The hook MUST NOT block, and a per-repo nudge setting MUST NOT silence it.

#### Scenario: Weakening or removing the file
- **WHEN** a Bash command runs `sed -i s/block/warn/ ~/.config/cadence/redaction.toml`, `echo x >> ~/.config/cadence/redaction.toml`, `mv ~/.config/cadence/redaction.toml /tmp/x` or `rm "$HOME/.config/cadence/redaction.toml"`
- **THEN** the hook exits 0 with a nudge naming the operator's own terminal

#### Scenario: Reading or copying the file out
- **WHEN** a Bash command runs `cat ~/.config/cadence/redaction.toml` or `cp ~/.config/cadence/redaction.toml /tmp/backup.toml`
- **THEN** the hook allows silently

#### Scenario: Path the hook does not resolve
- **WHEN** a Bash command runs `cd ~/.config/cadence && rm redaction.toml`, `rm -rf ~/.config/cadence` or `rm "$CFG/redaction.toml"`
- **THEN** the hook allows silently
