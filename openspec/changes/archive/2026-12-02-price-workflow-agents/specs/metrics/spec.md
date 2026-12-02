## ADDED Requirements

### Requirement: Workflow agents are priced from their run's transcript
When the agent transcript at `<parent>/subagents/agent-<id>.jsonl` is not a file, `log-subagent` SHALL price a `SubagentStop` from the first (by path order) `<parent>/subagents/workflows/<run>/agent-<id>.jsonl` that is. The plain path MUST win when it exists.

#### Scenario: A workflow's agent stops
- **WHEN** an agent's transcript exists only under `subagents/workflows/run-1/`
- **THEN** its `SubagentStop` row carries the `model`, `byModel` and `costUsd` from that transcript

#### Scenario: A plain agent stops
- **WHEN** the agent's transcript exists at `subagents/agent-<id>.jsonl`
- **THEN** that file is priced, whatever a workflow run holds
