---
section: Changed
---

- **`redact-external-content` blocks a post when its term file is there but does not parse.** A stray bracket or a wrong type in `~/.config/cadence/redaction.toml` turned the term check off, and posts and commit messages went out without it and with nothing said. It now blocks what an unreadable file already blocked (in `mode = "warn"` too, since the mode cannot be read), naming the path, the line and the fix, and `redact-scan` exits 1. The operator fixes the file in their own terminal, since an agent edit to it is blocked. A machine with no term file, or a file that lists no terms, is unchanged. Both blocks now say to scan files written meanwhile, a body the scan could not read is noted in this state too, and `redact-scan --status` and `--validate-config` give the line of a parse error.
