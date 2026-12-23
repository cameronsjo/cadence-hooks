## ADDED Requirements

### Requirement: Body files over the read cap
When a file a post reads, named by a body flag or read by the shell, is over 1 MiB, `redact-external-content` SHALL scan its first 1 MiB, when that is UTF-8, as posted text and, where the tier is armed, say on stderr that no more than that was checked. An over-long `--input` JSON SHALL be scanned as raw text. Size alone MUST NOT block.

#### Scenario: Body file over the read cap
- **WHEN** a 2 MiB `big.md` holds an identity term in its first 1 MiB and the command is `gh pr create --body-file big.md` or `cat big.md | gh pr create --body-file -`
- **THEN** the hook exits 2; when the term sits only past the first 1 MiB it exits 0 and stderr says at most the first 1048576 bytes are covered
