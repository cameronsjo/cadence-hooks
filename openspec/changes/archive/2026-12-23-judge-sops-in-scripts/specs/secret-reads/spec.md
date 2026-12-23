## ADDED Requirements

### Requirement: Block a sops decrypt inside a run script file
`guard-sops-decrypt` SHALL judge a shell script a Bash command runs by a literal path (`bash F`, `source F`, `./F`) by the typed-decrypt rule; its block names the script, not its text. A decrypt only stored in a variable, or in a function the script never calls as a plain command, SHALL pass, as SHALL a script on its own repo's committed consumer list. A file it cannot read as shell (missing, over 64 KiB, another interpreter) MUST NOT block, and nested scripts are not followed.

#### Scenario: Same pipe moved into a script
- **WHEN** `probe.sh` holds `sops -d s.yaml | ssh host 'bash p.sh'` and a Bash command runs `bash probe.sh`
- **THEN** the hook exits 2 and stderr names `probe.sh` and the line

#### Scenario: Script stores the value
- **WHEN** the script holds `token=$(sops -d s.yaml)` and later passes `$token` to `curl`
- **THEN** the hook allows

#### Scenario: Heredoc line that looks like an assignment
- **WHEN** the script runs `cat > .env <<EOF` with a body line `TOKEN=$(sops -d s.yaml)`
- **THEN** the hook exits 2

#### Scenario: Function captured and also called directly
- **WHEN** the script calls `get` as `$(get a)` and also as a plain `get b`, and `get` holds a bare `sops -d`
- **THEN** the hook exits 2

#### Scenario: Script written by the same command
- **WHEN** a Bash command writes `probe.sh` through a redirect and then runs `bash probe.sh`
- **THEN** the hook does not judge the older file on disk

#### Scenario: Script is only read or syntax-checked
- **WHEN** a Bash command runs `cat probe.sh`, `chmod +x probe.sh` or `bash -n probe.sh`
- **THEN** the hook allows
