## 1. Behavior

- [x] 1.1 Check where a real Write through `link/..` lands; it folds lexically, so `rules validate-frontmatter` keeps its lexical parent and a test pins it
- [x] 1.2 Probe every configured-folder plan in the one `git check-ignore` call and give tick advice per plan
- [x] 1.3 Pin: a `link/..` through a symlink judged lexically both ways, and a repo with one tracked and one ignored plan; stage a break and record red then green
