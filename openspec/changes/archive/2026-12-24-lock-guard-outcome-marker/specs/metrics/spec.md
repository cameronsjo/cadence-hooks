## ADDED Requirements

### Requirement: One process settles a guard fire
A process SHALL take a fire's marker by locking it and emptying it before the delete, both on the next call and at SessionEnd. Where the filesystem supports locks, a successful delete alone MUST NOT count as taking it. A process that finds the marker locked or empty SHALL write no row for that fire, and MUST NOT wait for the lock.

#### Scenario: Several deletes succeed
- **WHEN** two hooks of the next call settle one fire and the filesystem reports both deletes as successful
- **THEN** one row is written
