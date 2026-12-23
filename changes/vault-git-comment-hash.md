---
section: Fixed
---

- **The vault git guard reads past `${#files[@]}`.** The guard took the `#` in an array count for a comment and ignored the rest of the line, so `[ ${#files[@]} -gt 0 ] && git add .` was not blocked. The same went for `${line%% #*}`. It also failed open on a path with a combining accent before `/git`. Both are now judged (#1962).
