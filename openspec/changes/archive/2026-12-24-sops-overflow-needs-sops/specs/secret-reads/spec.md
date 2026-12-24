## ADDED Requirements

### Requirement: Refuse an oversized brace expansion only beside sops
A brace expansion past the tokenizer's limits (about 4,096 words or 64 brace groups in one word, or a total work budget for the whole command) is not expanded, so a decrypt it builds cannot be seen. `guard-sops-decrypt` SHALL block such a command when its text contains `sops` in any letter case, and MUST NOT block it for the expansion otherwise. A script the command runs is still read for the nudge.

#### Scenario: Large range with no sops
- **WHEN** a Bash command runs `./x.sh {1..5000}` or `touch {a..z}{a..z}{0..9}.sh`
- **THEN** the hook allows

#### Scenario: Large range beside sops
- **WHEN** a Bash command runs `{sops,-d,s{1..5000}.yaml}` or `./x.sh {1..5000}; sops edit s.yaml`
- **THEN** the hook exits 2 and names the brace expansion

#### Scenario: Large range passed to a script that prints a decrypt
- **WHEN** `probe.sh` holds `sops -d s.yaml | grep token` and a Bash command runs `bash probe.sh {1..5000}`
- **THEN** the hook exits 0 with a nudge naming `probe.sh`
