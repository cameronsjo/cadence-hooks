## ADDED Requirements

### Requirement: Nudge on a sops decrypt inside a run script file
When a Bash command runs a shell script by a literal path (`bash F`, `source F`, `./F`), its output stays on the transcript, and a plain top-level command in the script prints a decrypt (bare, or piped only to commands that print their input, such as `grep`), `guard-sops-decrypt` SHALL nudge, naming the script and line and not its text. A decrypt inside a script file MUST NOT block, and any less plain script or run MUST get no nudge.

#### Scenario: Printing pipe inside a script
- **WHEN** `probe.sh` holds `sops -d s.yaml | grep token` and a Bash command runs `bash probe.sh`
- **THEN** the hook exits 0 with a nudge naming `probe.sh` and the line

#### Scenario: The same pipe typed
- **WHEN** a Bash command runs `sops -d s.yaml | grep token`, alone or beside `bash probe.sh`
- **THEN** the hook exits 2

#### Scenario: Script that stores the value or hands it on
- **WHEN** the script holds `token=$(sops -d s.yaml)`, or pipes the decrypt to `kubectl apply -f -`, or redirects it to a file
- **THEN** the hook allows without a nudge

#### Scenario: Decrypt that is nested or may not run
- **WHEN** the decrypt sits in a function, group, substitution, loop or branch of the script, or after an unconditional `exit`, `return` or `exec`
- **THEN** the hook allows without a nudge

#### Scenario: Script that is not judged
- **WHEN** the script is on the repo's committed consumer list, is named by an earlier part of the command other than `chmod`, is over 64 KiB or is not readable shell, or `CADENCE_ALLOW_SOPS_DECRYPT` is set
- **THEN** the hook allows without a nudge

#### Scenario: Script output kept off the transcript
- **WHEN** a Bash command runs `T=$(./probe.sh)` or `./probe.sh > out`
- **THEN** the hook allows without a nudge

#### Scenario: Two scripts of one name
- **WHEN** a Bash command runs `cd a && ./deploy.sh > log; cd ../b && ./deploy.sh` and only `a/deploy.sh` prints a decrypt
- **THEN** the hook allows without a nudge
