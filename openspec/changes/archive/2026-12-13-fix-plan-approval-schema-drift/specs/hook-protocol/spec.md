## ADDED Requirements

### Requirement: Mistyped tool response fields are salvaged
When a payload's `tool_response` is an object and one of its modeled fields has the wrong type, that field SHALL be dropped and the rest of the response kept, the same way `tool_input` fields are salvaged. A non-object `tool_response` SHALL still read as absent. The `schema_drift` fail-open row SHALL still be written.

#### Scenario: Mistyped response field
- **WHEN** an `ExitPlanMode` `tool_response` carries `isAgent: false`, a plan, and a `filePath` that is a JSON object
- **THEN** the parsed response keeps `isAgent` and the plan, drops `filePath`, and a `schema_drift` row naming `filePath` is still written
