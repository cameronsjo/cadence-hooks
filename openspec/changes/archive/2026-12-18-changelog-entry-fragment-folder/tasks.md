## 1. Behavior

- [x] 1.1 Keep the paths under the root `changes/` folder in the base tree read
- [x] 1.2 Accept a file added under `changes/` as the entry when the base tracks a root `changes/README.md`, and name the folder when none was added
- [x] 1.3 Pin: added entry is silent (root and subfolder), README or existing-entry edits still nudge, a `changes/` folder without the root README or a nested README stays root-class; record red then green
- [x] 1.4 Monorepo shape: a new file under `changes/<name>/` pays plugin `<name>`; pin with and without the fragment (review follow-up)

## 2. Docs

- [x] 2.1 Update the hook's row in docs/hooks.md
- [x] 2.2 Stage the CHANGELOG.md bullet under [Unreleased]
- [x] 2.3 Archive the change in this PR
