## MODIFIED Requirements

### Requirement: Shell gate traps: zsh rows only under zsh
`warn-shell-gate-traps` SHALL nudge on `${PIPESTATUS[`, unbraced `$NAME:<letter>` modifiers, an unquoted leading `=` argument, and `set -- $VAR` or a `$VAR` command word only when the Bash tool runs zsh: the first non-empty of `CLAUDE_CODE_SHELL` and `SHELL` names `zsh`, or both are unset on macOS. The gate-piped row and the macOS `timeout` row SHALL fire whatever the shell.

#### Scenario: PIPESTATUS under bash
- **WHEN** `SHELL` is `/bin/bash` and the Bash command is `cargo test 2>&1 | tail -5; echo "rc=${PIPESTATUS[0]}"`
- **THEN** the hook allows silently

#### Scenario: PIPESTATUS under zsh
- **WHEN** `SHELL` is `/bin/zsh` and the Bash command is `cargo test | tee log; rc=${PIPESTATUS[0]}`
- **THEN** the hook exits 0 with a nudge that `${PIPESTATUS[0]}` is empty under zsh

#### Scenario: CLAUDE_CODE_SHELL names bash
- **WHEN** `CLAUDE_CODE_SHELL` is `/bin/bash`, `SHELL` is `/bin/zsh`, and the Bash command is `cargo test | tee log; rc=${PIPESTATUS[0]}`
- **THEN** the hook allows silently
