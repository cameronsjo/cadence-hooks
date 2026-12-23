---
section: Fixed
---

- **`metrics rotate` keeps its daily denial counts exact when a run is killed.** A kill or a full disk partway through writing `rollups/denials-daily.jsonl` no longer drops the rest of that segment's counts, and a row that was half-written when the run died is counted once it is finished (#1757). The archived rows were never affected.
