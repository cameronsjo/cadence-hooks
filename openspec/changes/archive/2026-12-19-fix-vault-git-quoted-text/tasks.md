## 1. Guard

- [x] 1.1 Skip a `git` word inside quotes unless the holding command is a shell runner
- [x] 1.2 Judge a path-spelled `git` only in command position
- [x] 1.3 Pin both with tests, with real calls (`bash -c "git add ."`, `/usr/bin/git add .`) still blocked
- [x] 1.4 Keep each stripped heredoc's end line, so a git call between two heredocs with one marker is judged

## 2. Docs

- [x] 2.1 Stage the CHANGELOG.md bullet under [Unreleased]
