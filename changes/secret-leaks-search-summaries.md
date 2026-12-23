---
section: Fixed
---

- **`prevent-secret-leaks` allows a search that prints no line of the file.** `grep` and `rg` with `-l`, `-c` or `-q` (and `grep -L`, and the long forms) print only a file name, a count or a yes/no, so `grep -c '^FOO=' .env` now passes. `grep FOO .env` still blocks, and so does a name search whose result another command may open, such as `grep -l FOO .env | xargs cat`.
