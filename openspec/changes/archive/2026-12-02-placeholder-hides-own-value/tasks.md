## 1. A placeholder hides only its own value

- [x] 1.1 Judge the value before the next field on its own in the `=` paren arm, the `=` run to end of line, and the `:` arm
- [x] 1.2 Skip the per-match stop search when the value runs to the end of the line
- [x] 1.3 Unit tests for the new rows and 5 MB linearity rows
- [x] 1.4 Gate 2 round 1: no underflow on an empty `:` value, read-ahead fields stop at the next field, the trimmed line end is found once per line
