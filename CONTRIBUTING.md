# Contributing

Thank you for your interest in cadence-hooks. This project is currently maintained as a personal tool, but contributions are welcome.

## Getting Started

```bash
git clone https://github.com/cameronsjo/cadence-hooks.git
cd cadence-hooks
make ci    # Run fmt check, clippy, and tests
scripts/openspec.sh validate --all --strict --no-interactive   # specs; needs Node 20.19+ or 22.13+
```

Requires Rust 2024 edition (1.85+).

### Flood-test timing budgets

The push-walk, bare-hook heredoc, ship-judging, and posted-stdin flood tests run
their semantic assertions in the normal suite. The shared scaling helper also
runs both its small and large input sizes. Their wall-clock budget and scaling
assertions are enabled only by `CADENCE_TIMING_TESTS=1`; an unset variable or any
other value leaves them off. This setting lives in test helpers and does not
change production hook deadlines. The enforce-worktree line-continuation test
counts `plain_of` segmenter calls in the normal suite and compares two
timings only under the opt-in. The credential-scan 200 KB adversarial test
(`perf_200kb_adversarial`) checks in the normal suite that each scan finds
nothing, and checks its 5 s debug and 0.5 s release budgets only under the
opt-in, unscaled on every platform.

Run the opted-in budgets in release mode with one test thread:

```bash
CADENCE_TIMING_TESTS=1 cargo test --release --workspace --no-fail-fast -- --test-threads=1
```

In PowerShell, set `$env:CADENCE_TIMING_TESTS = '1'` before running the same
`cargo test` command. CI runs these release tests on Linux and Windows, split by
crate across machines (`.github/workflows/ci.yml`). On Windows, budgets under one second are multiplied by 3 (`platform_limit` in
`crates/core/src/test_builders.rs`): three `windows-latest` samples overran the
500 ms budgets by up to 1.42x (710 ms worst; cadence-hooks#1416). Budgets of a
second or more guard against a hang or a hook deadline and stay as written. Use
a machine without competing heavy workloads: wall-clock measurements still
depend on available CPU time.

One deadline test is gated differently. `wired_cadence_group_blocks_nested_heredoc_floods_before_its_deadline`
asserts exit 2 from the real `cadence-hooks group`, which fails open past its
4000 ms deadline. It prints "did not finish within N ms and did not block" where
its exit code puts it: on stdout, in the envelope's `additionalContext`, for exit 0
(a member that finished nudged), and on
stderr for exit 1 (no member that finished had anything to say). Without `CADENCE_TIMING_TESTS=1`, a
run that took at least the deadline and shows that signature on its exit code's
channel passes as load; a bare exit 1, a panic, or a faster non-block still
fails. With the variable set, only the block passes.
A debug-only test (`the_real_group_fail_open_is_accepted_only_without_timing_opt_in`) drives the real group
with `CADENCE_HOOK_DEADLINE_MS=1` and `CADENCE_TEST_GROUP_STALL_MS=5000` to prove the helper accepts the real
fail-open output; the stall knob does not exist in release builds, so release runs ignore that test.

Other timing budgets are not gated by this variable. The five `CADENCE_TEST_PANIC`
tests exist only in debug builds, so `--release` runs report them as ignored.

### Windows

The binary builds and tests natively on Windows (`x86_64-pc-windows-msvc`); CI
runs the full `make ci` on `windows-latest`. `make` itself may not be present —
run the steps directly (`cargo fmt --all -- --check`, `cargo clippy --workspace
--all-targets -- -D warnings`, `cargo test --workspace`), or use Git Bash, which
provides `make`. The pre-commit hook needs a `bash` shell (Git Bash satisfies
it). Build a release binary with
`cargo build --release --target x86_64-pc-windows-msvc`.

## Development Workflow

1. Create a feature branch from `main`. A behavior change starts as an OpenSpec change under `openspec/changes/` (see CLAUDE.md, "Specs and changes")
2. Write tests first — each check should have both happy-path and edge-case coverage
3. Run `make ci` before pushing
4. Open a PR against `main`

## Prerelease Builds

The Homebrew beta channel (`cadence-hooks-beta`) is retired — it lagged stable
and created version-skew problems instead of catching them (#39). To run
prerelease code ahead of a stable release, install straight from a branch:

```bash
cargo install --git https://github.com/cameronsjo/cadence-hooks.git --branch <branch>
# or pin a specific commit:
cargo install --git https://github.com/cameronsjo/cadence-hooks.git --rev <sha>
```

This installs to `~/.cargo/bin/cadence-hooks`, which shadows the Homebrew
binary while `~/.cargo/bin` precedes `/opt/homebrew/bin` on `PATH`. Return to
stable with `cargo uninstall cadence-hooks` followed by
`brew install cameronsjo/tap/cadence-hooks` (or `brew upgrade`).

## Code Style

- **Conventional Commits**: `type(scope): description` (e.g., `fix(cadence): scope safe-template check to target`)
- **cargo fmt** and **cargo clippy** must pass with zero warnings
- Unit tests are in-file `#[cfg(test)] mod tests` blocks; integration tests that spawn the built binary live in `tests/`
- Each check implements the `Check` trait from `cadence-hooks-core`

## Adding a New Hook

1. Add a module in the appropriate crate (`crates/cadence/`, `crates/guardrails/`, etc.)
2. Implement the `Check` trait
3. Export the module from the crate's `lib.rs`
4. Add a subcommand variant in `src/main.rs`
5. Add a `HookEntry` in `src/registry.rs` — name, description, plugin, and
   `event` (matching the `HookEvent` passed in the main.rs dispatch; `None`
   for loggers). The `registry_matches_clap_dispatch` test fails until the
   registry and dispatch agree
6. Write tests covering: allow, warn, block, edge cases, and bypass scenarios
7. Add the hook's requirements to its capability spec in `openspec/specs/` through an OpenSpec change

New hooks inherit the interactive-terminal guard and `cadence-hooks try`
support automatically — both come from `run_check_from_stdin` /
`run_logger_from_stdin` plus the registry entry. There is nothing extra to
wire; verify with `cadence-hooks try <namespace> <name>`.

### Optional: effort-gating

The `Check` trait exposes a `skip_at_effort()` method that defaults to an
empty slice. Override it to short-circuit the check at specific effort
levels (`$CLAUDE_EFFORT` from Claude Code; defaults to `"medium"` when
unset):

```rust
impl Check for ExpensivePostScan {
    fn name(&self) -> &str { "expensive-post-scan" }
    fn run(&self, input: &HookInput) -> CheckResult { /* ... */ }

    fn skip_at_effort(&self) -> &[&str] {
        &["low"]  // skip when CLAUDE_EFFORT=low
    }
}
```

Most cadence-hooks checks are security/correctness invariants and should
keep the default (always run). Use this only when the check is genuinely
optional at the listed levels — typically heavy PostToolUse scans or
diagnostics that have no value on trivial sessions.

## Testing Conventions

- Test names describe the scenario: `bash_cat_example_redirect_to_env_blocked`
- Document known limitations as explicit test cases with comments
- Use helper functions (`make_input`, `make_bash_input`) for test setup
- Group tests: happy path first, then unhappy path / edge cases

### Running the suite from a worktree

`cargo test --workspace` works fine from a worktree. This project's worktree
convention is `.claude/worktrees/<slug>` — see `WORKTREE_CREATE_RECIPE` in
`crates/guardrails/src/messages.rs`.

`enforce-worktree` exempts both `.claude/worktrees/` and `/tmp`, so a checkout
in either place would make every fixture inherit the carve-out and every
verdict read ALLOW. Fixture directories that would otherwise land under such a
checkout's own `target/` therefore relocate automatically to
`$XDG_CACHE_HOME` (or `$HOME/.cache`), so the guard's block/allow logic is
still exercised for real (cadence-hooks#403). Since the convention path is
itself a carve-out, this applies to the ordinary case, not just a `/tmp`
worktree. A one-line `note:` on stderr says when this happens —
once per test binary (`cargo test --workspace` runs several, each its own
process), not once per fixture.

If your machine has neither a usable `$XDG_CACHE_HOME` nor any resolvable home
directory (a stripped-down sandbox), point fixtures at an explicit directory
instead:

```bash
export CADENCE_HOOKS_TEST_SCRATCH_ROOT=/some/carve-out-free/dir
```

## Reproducing a Check by Hand

A check is stdin JSON → exit code, so any reported bug (or new check) can be
driven from the CLI without launching Claude Code.
[docs/testing.md](docs/testing.md) covers the operator-level workflow (`try`,
bare-invocation guidance, event payload shapes); this section is the
check-author's debugging loop.

### Workflow

1. Start with `cadence-hooks try <namespace> <hook>` to confirm the hook's
   event and see a working sample payload
2. Copy that payload into a fixture file and switch to raw piping:
   `cadence-hooks <namespace> <hook> < fixture.json; echo "rc=$?"`.
   Export `CADENCE_METRICS_DIR="$(mktemp -d)"` first, so the guard's logged
   outcome does not land in your real `denials.jsonl` (`try` already does this)
3. Change one `tool_input` field at a time to isolate what trips the check
4. If version drift is suspected, run both binaries against the same fixture:
   `cadence-hooks --version` (installed) vs
   `./target/release/cadence-hooks --version` (your checkout)
5. Once the failure is understood, add the payload as a unit test in the
   check's `#[cfg(test)]` block

Use `try` when you want a decoded report of what a hook does; it takes your
payload from `--payload FILE` or piped stdin. Use raw `printf | cadence-hooks ...`
when you want the bare exit code and output, exactly as Claude Code sees them.

### Tool shapes

Each tool carries its content in a different field. A check that only reads
one shape silently misbehaves on the others — this is the most common check
bug class (#60, #63).

| Tool | Field to inspect | Notes |
|---|---|---|
| Write | `tool_input.content` | The whole document |
| Edit | `tool_input.old_string` / `new_string` | A *fragment* — `HookInput::effective_content()` reads `file_path` from disk and applies the replacement to get the document |
| MultiEdit | `tool_input.edits[]` | Array of `{old_string, new_string, replace_all}` applied in order |
| Bash | `tool_input.command` | The command string |

Checks that validate whole-document structure must use
`HookInput::effective_content()`, which simulates Edit/MultiEdit against the
on-disk file. This means an Edit/MultiEdit fixture only behaves realistically
when `file_path` points at a file that actually exists — create it first.

**Edit payload** (body-only edit to an on-disk SKILL.md — must allow):

```bash
mkdir -p /tmp/fixture/skills/demo
printf -- '---\nname: demo\ndescription: test\n---\n# Demo\n\nBody.\n' > /tmp/fixture/skills/demo/SKILL.md

printf '%s' '{"tool_name":"Edit","tool_input":{"file_path":"/tmp/fixture/skills/demo/SKILL.md","old_string":"Body.","new_string":"New body."}}' \
  | cadence-hooks rules validate-frontmatter; echo "rc=$?"   # expect rc=0
```

**MultiEdit payload** (same file, two sequential edits):

```bash
printf '%s' '{"tool_name":"MultiEdit","tool_input":{"file_path":"/tmp/fixture/skills/demo/SKILL.md","edits":[{"old_string":"# Demo","new_string":"# Demo v2"},{"old_string":"Body.","new_string":"New body."}]}}' \
  | cadence-hooks rules validate-frontmatter; echo "rc=$?"   # expect rc=0
```

### Reporting what you find

When filing a bug, note which binary you reproduced against
(`cadence-hooks --version` for the installed one, the branch/SHA for a
checkout build) — line numbers and behavior can differ between them.

## License

By contributing, you agree that your contributions will be licensed under [Apache-2.0 with the Commons Clause](LICENSE).
