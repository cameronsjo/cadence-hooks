---
section: Fixed
---

- **`prevent-secret-leaks` allows listing the setting names in a dotenv file.** `grep -oE '^[A-Za-z0-9_]+=' .env` prints the setting names, so it now passes, and the block message names it. The pattern must start at `^`, hold only name characters and end at `=`. `cut -d= -f1` and `sed 's/=.*//'` still block, because they print the later lines of a multi-line value, such as a private key, in full. The allowed search can still print the last line of such a value when that line is only letters and digits and ends in `=`.
