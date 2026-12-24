## ADDED Requirements

### Requirement: Provenance format in posted bodies
`warn-post-provenance` (PreToolUse, Bash) SHALL nudge when a PR or issue body that `gh pr create`, `gh issue create`, `gh pr edit`, `gh issue edit` or the matching `gh api` POST or PATCH sends to an owned repo shows bare `Session-Id:` lines or `>>> Provenance`. Text in an HTML comment or a code block MUST NOT count. The nudge SHALL print this session's block in the right format. It MUST NOT block, and a body it cannot read draws nothing.

#### Scenario: Bare lines in an issue
- **WHEN** `gh issue create -R acme/app -t t --body-file b.md` runs, `acme` is an allowed owner, and `b.md` ends with a bare `Session-Id: abc` line
- **THEN** the hook exits 0 with a nudge holding `<!-- provenance`, this session's `Session-Id:` line and `-->`, and asks GitHub nothing

#### Scenario: Body on standard input
- **WHEN** `gh issue create -R acme/app -t t -F - <<'EOF'` passes the same lines in its heredoc
- **THEN** the hook nudges as it does for a file, and stays silent when the text is piped in or its heredoc holds an expansion

#### Scenario: Hidden block
- **WHEN** the same lines sit inside `<!-- provenance … -->`
- **THEN** the hook exits 0 with no output

#### Scenario: Repo that is not owned
- **WHEN** the target's owner is in neither `CADENCE_ALLOWED_OWNERS` nor `CADENCE_ALLOWED_REPOS`
- **THEN** the hook exits 0 with no output

### Requirement: Provenance check stays off uncertain targets
With no repo in the command, `warn-post-provenance` SHALL judge `GH_REPO` from its environment, else `origin`. It MUST stay silent and send no request when the command sets `GH_HOST=`, `GH_REPO=` or `--hostname`, when a `gh api` endpoint is a full URL, or when gh may use another remote than `origin` (an `upstream` or `github` remote, or a `gh repo set-default` that is not `origin`).

#### Scenario: Fork checkout
- **WHEN** `gh issue create -t t -b "$BODY"` posts bare lines from a checkout with an owned `origin` and an `upstream` remote
- **THEN** the hook exits 0 with no output

### Requirement: Provenance follows the squash setting
Before it nudges on a PR body, `warn-post-provenance` SHALL ask GitHub for the repo's `squash_merge_commit_message`. On `PR_BODY`, or when GitHub does not answer, bare lines MUST draw no nudge. The Linear form SHALL draw one either way, printing bare lines for `PR_BODY` and the hidden comment otherwise. A REST edit of `issues/N` SHALL first ask whether N is a PR. No other issue body, and no body without a fault, MUST cause a request.

#### Scenario: Squash takes the PR body
- **WHEN** a PR body ends with bare `Session-Id:` lines and the repo's setting is `PR_BODY`
- **THEN** the hook exits 0 with no output

#### Scenario: Squash takes the commit messages
- **WHEN** the same body goes to a repo whose setting is `COMMIT_MESSAGES`
- **THEN** the hook nudges with the hidden-comment block
