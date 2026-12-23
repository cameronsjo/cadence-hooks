---
section: Added
---

- **`guard-gh-merge` reads a merge made through `gh api`.** `gh api -X PUT repos/<owner>/<repo>/pulls/<N>/merge` merges a pull request without the words `gh pr merge`, so the merge gate never saw it. It now meets the same facts on the same confirm tier: checks at the head, the cadence-review marker, CITL, and the head named by the call's `sha` field. gh's `{owner}/{repo}` placeholders read as the checkout's origin. A repo or number held in a variable, another host, `GH_REPO`, two merges in one command, and the GraphQL mutation are allowed unread (ADR-0046 rule 3). The hook sees these commands once the plugin wires an `if:` for them.
