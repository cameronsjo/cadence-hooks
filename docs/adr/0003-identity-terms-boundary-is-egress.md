# ADR-0003: The identity-term boundary is egress, not derivation

## Status

Accepted (2026-09-30). Rules cadence-hooks#827.

## Context

The identity tier of `redact-external-content` blocks a post, commit message or
authored file that carries a term from `~/.config/cadence/redaction.toml`. Its
block message names the matched term, on purpose: a block has to say what
tripped it or the agent cannot fix the draft. So the term reaches the agent's
context, and from there the session transcript on disk.

Transcripts feed other artifacts: transcript search, session mining into a
vault, field reports, and anything that quotes a hook's stderr. #827 asked
where the boundary sits for those derived artifacts. There were two options:

1. They are exempt, because they stay on the machine.
2. Every mining or search tool runs the identity scan before it writes a
   derived artifact anywhere.

## Decision

**The boundary is where content leaves the machine, not where it is copied on
the machine.**

Transcripts, session logs, vault notes, search indexes and field reports that
stay local are exempt. The terms are the user's own, `redaction.toml` already
holds every one of them in plain text, and a copy in a second local file
publishes nothing. (The term source itself is no longer an exemption: an agent
edit to it now blocks, because it changes what the guard lets through, not
because it leaves the machine; cameronsjo/cadence-hooks#1627.) Tools that
derive local artifacts do **not** run the identity scan, and they need no
cadence-hooks dependency to stay correct.

The identity scan runs at each egress point the binary can see:

- the body of an external post (`gh pr`/`issue`/`release`/`gist`/`discussion`,
  `tea`) and a `git commit` message, including a file the post reads through
  `$(cat F)`, `$(< F)`, `< F` or a piped `cat F` (added 2026-12-15, Linear
  CAM-3153);
- the content a `Write`/`Edit` introduces, which covers a derived artifact the
  agent itself writes into a repository. A note proven to stay on this machine
  (a temp dir, `~/.config`, `~/.local` or `~/.cache`, outside any repo and
  synced folder) warns instead of blocking (added 2026-12-23,
  cameronsjo/cadence-hooks#1673). A file in a `herdr-worker-*` folder still
  blocks, because another vendor's agent may read it, and so does a patch
  file, because it is made to enter a repo;
- every string in an `mcp__*` call's input (added 2026-11-14, Linear CAM-714),
  so an issue, comment or document an MCP tool publishes is scanned whatever
  its server names the field. A handful of local tools (`c3` session tools,
  `easel` charts, `herdr-bridge` pane reads, `qmd` note searches, `rea`'s local analysis) act on
  this machine and send their text to no tracker, chat, mail or repo, so they
  skip the identity scan; the credential scan still runs on them. Read, search
  and navigation calls to any other server are scanned: their query text and
  URLs go to that server. The local tools are recognised by name, so a remote
  server configured under one of those names would be exempt too. That is a
  deliberate act, outside the accident threat model (cadence-ecosystem
  ADR-0046), and is accepted.

A derived artifact that is later published goes through one of those points at
publication time. That is the check that matters, and it runs whichever tool
produced the artifact.

## Consequences

- **Known residual:** a local note that names a term can be posted by a route
  the post-time scan does not read: a copy into a repo that is then committed,
  a release upload, a script, `head`, `xargs` or a paste. The warning names the
  common ones. A brief for another vendor's agent that is saved outside a
  `herdr-worker-*` folder also only warns.
- No code change followed from the original ruling. The block message keeps naming the
  term.
- **Known residual:** a script or tool other than `Write`/`Edit` that copies a
  derived artifact into a checkout, followed by a `git commit` and push. The
  commit-message scan does not read committed file content. This is the same
  commit-path residual cadence-hooks#583 tracks (a native pre-commit hook for
  the identity tier). It is not a separate gap, so nothing new is filed for it.
- A tool that *publishes* derived content by a route the binary cannot see
  (a direct API upload, for example) owns its own scan. That follows from the
  same rule: whoever performs the egress runs the check.
