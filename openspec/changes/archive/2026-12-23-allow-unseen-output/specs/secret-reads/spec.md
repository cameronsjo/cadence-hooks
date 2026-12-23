## ADDED Requirements

### Requirement: A print nobody sees is allowed
`prevent-secret-leaks` MUST allow a plain printer (`cat`, `head`, `tail`, `sort`, `cut`, `diff`, `grep`, `rg` and similar) over a secret file when its output goes only to `/dev/null` or is piped into `wc`, directly or through more plain printers. It SHALL keep the block for any other redirect or stage (`tee`, `sed`), `source`, network senders, `xargs`, a search with a pattern file (`-f`), `sort -c`, and when the same read also runs in the open.

#### Scenario: Discarded or counted
- **WHEN** a Bash command runs `grep FOO .env >/dev/null && echo yes`, `grep FOO .env &>/dev/null` or `grep FOO .env | wc -l`
- **THEN** the hook allows

#### Scenario: Shown, saved or run
- **WHEN** a Bash command runs `cat .env >&2 | wc -l`, `cat .env | tee x | wc -l`, `cat .env > x`, `rg -f .env src | wc -l` or `source .env >/dev/null`
- **THEN** the hook blocks

#### Scenario: Counted once, then printed
- **WHEN** a Bash command runs `cat .env | wc -l; cat .env`
- **THEN** the hook blocks
