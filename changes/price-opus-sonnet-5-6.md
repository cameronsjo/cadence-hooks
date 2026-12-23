---
section: Fixed
---

- **Opus 5.6 and Sonnet 5.6 sessions are priced.** `prices.json` had no row for either, so `metrics price` reported their cost as unpriced (#1998).
- **The `plan-driver` prompt knows which models read Opus 5.6's reasoning.** Leaving Opus 5.6 now warns that earlier reasoning is dropped, and moving from Opus 5.5 to Sonnet 5.6 no longer gives that warning, because Sonnet 5.6 can read it (#1998).
