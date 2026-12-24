---
section: Security
---

- **`prevent-secret-writes` and `redact-external-content` read MultiEdit and NotebookEdit.** `prevent-secret-writes` allowed every call to either tool, and `redact-external-content` could not read a notebook cell. Both now judge them like an Edit. They run on these tools once the plugin's matcher names them (#1796).
