# Changelog entries

Each pull request adds its changelog entry here as a new file. Don't add a bullet to `CHANGELOG.md`: two open PRs that do that conflict as soon as one merges.

Name the file after the change, such as `changes/quote-paths-in-git-safety.md`, using lowercase letters, digits and `-`:

```markdown
---
section: Fixed
---

- **`git-safety` reads quoted paths.** One or two plain sentences on what changed for the user (#123).
```

- `section` is `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed` or `Security`. A release with only `Fixed` entries is a patch; anything else makes it a minor.
- The text is one or more `- ` bullets, with any extra lines indented under them. No headings, and at most 2 KiB.
- For changes in two sections, add two files.

CI checks the format. Run the same check with `python3 scripts/fold-changes.py --check`.

On each push to `main`, the release PR moves the waiting files into `CHANGELOG.md` and deletes them. After that, edit the bullet in `CHANGELOG.md` instead.
