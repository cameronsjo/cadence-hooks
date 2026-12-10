## 1. Guard

- [x] 1.1 Parse `scratch_cwd` on term-source allow entries; validate its shape and that it stands alone
- [x] 1.2 Judge a provably-local draft inside the per-user scratch tree with `scratch_cwd` against the canonical session working directory
- [x] 1.3 Read `$(cat F)`, `$(< F)`, `` `cat F` ``, `< F` and a piped `cat F` on posting segments, only where the shell expands them, after a leading `cd`; note what cannot be read
- [x] 1.4 Judge a file the command writes first by the text feeding its writing segment
- [x] 1.5 Pin each with tests and stage a break of each rule

## 2. Docs

- [x] 2.1 Stage the CHANGELOG.md bullet under [Unreleased]
- [ ] 2.2 Archive this change into `openspec/specs/external-content/spec.md` at merge
