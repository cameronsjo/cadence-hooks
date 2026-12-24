## ADDED Requirements

### Requirement: Block a sops decrypt inside a run script file
`guard-sops-decrypt` SHALL read a shell script a Bash command runs by a literal path (`bash F`, `source F`, `./F`) and block only a decrypt whose output certainly reaches the transcript; its block names the script, not its text. When that is not certain (a store, a redirect, an unknown consumer, a branch that may not run), the script is on its repo's committed consumer list, or the file is not readable shell of at most 64 KiB, it MUST NOT block. Nested scripts are not followed.

#### Scenario: Same pipe moved into a script
- **WHEN** `probe.sh` holds `sops -d s.yaml | grep token` and a Bash command runs `bash probe.sh`
- **THEN** the hook exits 2 and stderr names `probe.sh` and the line

#### Scenario: Deploy script that prints nothing
- **WHEN** the script pipes `sops -d s.yaml` to `kubectl apply -f -`, `docker login --password-stdin` or `ssh host`, or redirects it to a file or `/dev/null`
- **THEN** the hook allows

#### Scenario: Script output kept off the transcript
- **WHEN** a Bash command runs `T=$(./probe.sh)` or `./probe.sh > out`
- **THEN** the hook allows

#### Scenario: Script stores the value
- **WHEN** the script holds `token=$(sops -d s.yaml)` and later passes `$token` to `curl`
- **THEN** the hook allows

#### Scenario: Heredoc that prints a decrypt
- **WHEN** the script runs `cat <<EOF` with a body line `TOKEN=$(sops -d s.yaml)`
- **THEN** the hook exits 2, and with `cat > .env <<EOF` it allows

#### Scenario: Captured function printed
- **WHEN** `get` holds a bare `sops -d` and the script runs `echo "$(get)"` or `cat <(get)`
- **THEN** the hook exits 2, and with only `t=$(get)` it allows

#### Scenario: Function captured and also called directly
- **WHEN** the script calls `get` as `$(get a)` and also as a plain `get b`, and `get` holds a bare `sops -d`
- **THEN** the hook exits 2

#### Scenario: Decrypt after another command in the script
- **WHEN** the script runs `command -v x && sops -d s.yaml` or `./up || sops -d s.yaml`
- **THEN** the hook allows, because the decrypt may not run

#### Scenario: Function whose body is redirected
- **WHEN** the script defines `render() { sops -d s.yaml; } > out.yaml` and calls `render`
- **THEN** the hook allows

#### Scenario: Script written by the same command
- **WHEN** a Bash command writes `probe.sh` through a redirect and then runs `bash probe.sh`
- **THEN** the hook does not judge the older file on disk

#### Scenario: Script is only read or syntax-checked
- **WHEN** a Bash command runs `cat probe.sh`, `chmod +x probe.sh` or `bash -n probe.sh`
- **THEN** the hook allows
