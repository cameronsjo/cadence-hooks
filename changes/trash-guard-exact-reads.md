---
section: Changed
---

- **`trash-guard` blocks only a deletion it read exactly.** `npm test && rm -rf /tmp/out`, `rm -rf /tmp/build-*`, `find /tmp/x -delete` and scripts that delete a temp dir no longer block when run from inside the vault. This loosens the guard: `rm -rf "$DIR"`, `ls | xargs rm`, `for f in *.md; do rm "$f"; done` and `ln -s <vault> /tmp/l; rm -rf /tmp/l/` are now allowed, and can delete notes unseen. A literal vault path, a relative glob (`rm *.md`) and `find . -delete` still block (#1638).
