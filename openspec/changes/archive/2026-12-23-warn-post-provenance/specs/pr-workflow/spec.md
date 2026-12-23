## ADDED Requirements

### Requirement: Provenance format in posted bodies
`warn-post-provenance` (PreToolUse, Bash) SHALL nudge when a PR or issue body that `gh pr create`, `gh issue create`, `gh pr edit`, `gh issue edit` or the matching `gh api` POST or PATCH sends to an owned repo shows bare `Session-Id:` lines or `>>> Provenance`. Text in an HTML comment or a code block MUST NOT count. The nudge SHALL print this session's block in the right format. It MUST NOT block, and a body it cannot read draws nothing.

#### Scenario: Bare lines in an issue
- **WHEN** `gh issue create -R acme/app -t t --body-file b.md` runs, `acme` is an allowed owner, and `b.md` ends with a bare `Session-Id: abc` line
- **THEN** the hook exits 0 with a nudge holding `<!-- provenance`, this session's `Session-Id:` line and `-->`, and asks GitHub nothing

#### Scenario: Hidden block
- **WHEN** the same lines sit inside `<!-- provenance … -->`
- **THEN** the hook exits 0 with no output

#### Scenario: Repo that is not owned
- **WHEN** the target's owner is in neither `CADENCE_ALLOWED_OWNERS` nor `CADENCE_ALLOWED_REPOS`
- **THEN** the hook exits 0 with no output

### Requirement: Provenance follows the squash setting
Before it nudges on a PR body, `warn-post-provenance` SHALL ask GitHub for the repo's `squash_merge_commit_message`. On `PR_BODY`, or when GitHub does not answer, bare lines MUST draw no nudge. The Linear form SHALL draw one either way, printing bare lines for `PR_BODY` and the hidden comment otherwise. A body with no fault, and an issue body, MUST make no request.

#### Scenario: Squash takes the PR body
- **WHEN** a PR body ends with bare `Session-Id:` lines and the repo's setting is `PR_BODY`
- **THEN** the hook exits 0 with no output

#### Scenario: Squash takes the commit messages
- **WHEN** the same body goes to a repo whose setting is `COMMIT_MESSAGES`
- **THEN** the hook nudges with the hidden-comment block
