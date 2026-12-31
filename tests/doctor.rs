//! Integration tests for `cadence-hooks doctor`.
//!
//! Build a fixture plugin cache in a tempdir, point doctor at it via
//! `--root`, and assert exit code + stderr/stdout content.

mod support;

use std::process::Command;
use std::time::{Duration, SystemTime};

/// The binary under test, with the enforcement switches cleared.
///
/// `doctor` now reports its resolved bypass state on **both** the unquiet and
/// the `--quiet` route (#567), and a child process inherits the parent's
/// environment. A developer shell carrying `CADENCE_DISABLE=warn-main-branch` — which
/// a session can carry — would otherwise add a suppression
/// line to stdout and turn `doctor_quiet_clean_prints_nothing` into a confident
/// false failure about the plugin scan. `support::cadence_hooks` clears them, so
/// a future `doctor` test cannot be steered by whoever runs it.
fn cadence_hooks() -> Command {
    support::cadence_hooks()
}

/// A HOME tempdir carrying an empty plugin cache, so the default (no-`--root`)
/// doctor scan finds zero hooks.json findings and only the telemetry-staleness
/// check can move the exit code.
fn home_with_empty_cache() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(home.path().join(".claude/plugins/cache")).unwrap();
    home
}

/// A doctor command whose default scan is pinned to `home`. Removing
/// `CLAUDE_CONFIG_DIR` is load-bearing: `plugins_dir()` prefers
/// `<CLAUDE_CONFIG_DIR>/plugins` over `$HOME/.claude/plugins`, so an ambient
/// (absolute) value silently bypasses the HOME override and scans the live
/// machine. Metrics is pinned for the same reason — its default resolves
/// through the same config dir.
///
/// Every default-scan test routes through here, so the isolation is total and
/// greppable rather than per-test discipline.
fn doctor_in_home(home: &std::path::Path, metrics: &std::path::Path) -> Command {
    let mut cmd = cadence_hooks();
    cmd.arg("doctor")
        .env("HOME", home)
        .env("CADENCE_METRICS_DIR", metrics)
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CADENCE_METRICS_STALE_DAYS")
        // Hermetic by default (cadence-hooks#902): the prune gate enumerates
        // local claude processes, and the machine running the suite may have
        // real ones. `true` prints nothing and exits 0: no processes.
        .env("CADENCE_DOCTOR_PS", "true");
    cmd
}

/// Create `<root>/<plugin>/hooks/hooks.json` with the given JSON body.
fn write_plugin(root: &std::path::Path, plugin: &str, hooks_json: &str) {
    let dir = root.join(plugin).join("hooks");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("hooks.json"), hooks_json).unwrap();
}

/// Create a hooks.json at the REAL Claude Code cache depth:
/// `<root>/<marketplace>/<plugin>/<sha>/hooks/hooks.json`.
fn write_cached_plugin(
    root: &std::path::Path,
    marketplace: &str,
    plugin: &str,
    sha: &str,
    hooks_json: &str,
) {
    let dir = root.join(marketplace).join(plugin).join(sha).join("hooks");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("hooks.json"), hooks_json).unwrap();
}

const BUGGY_HOOKS_JSON: &str = r#"{
    "hooks": {
        "PreToolUse": [{
            "hooks": [{ "command": "'${CLAUDE_PLUGIN_ROOT}/hooks/run.sh' arg" }]
        }]
    }
}"#;

// Version-skew fixture: references a subcommand this binary doesn't have.
const SKEW_HOOKS_JSON: &str = r#"{
    "hooks": {
        "PreToolUse": [{
            "hooks": [{ "command": "\"${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh\" guardrails hook-from-the-future" }]
        }]
    }
}"#;

// ── Real cache layout (marketplace/plugin/sha/hooks/hooks.json) ────────────
//
// The live Claude Code cache nests three levels deep. A doctor that only
// scans <root>/<entry>/hooks/hooks.json reports "clean" against the real
// cache no matter what's in it — the tool's primary invocation is a no-op.

#[test]
fn doctor_scans_real_cache_layout() {
    let tmp = tempfile::tempdir().unwrap();
    write_cached_plugin(
        tmp.path(),
        "workbench",
        "buggy-plugin",
        "ea2f0e05b78d",
        BUGGY_HOOKS_JSON,
    );

    let output = cadence_hooks()
        .args(["doctor", "--root"])
        .arg(tmp.path())
        .output()
        .expect("failed to execute");

    assert_eq!(
        output.status.code(),
        Some(2),
        "doctor must find the shell-expansion bug at real cache depth.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn doctor_labels_finding_with_plugin_name_not_sha() {
    let tmp = tempfile::tempdir().unwrap();
    write_cached_plugin(
        tmp.path(),
        "workbench",
        "buggy-plugin",
        "ea2f0e05b78d",
        BUGGY_HOOKS_JSON,
    );

    let output = cadence_hooks()
        .args(["doctor", "--root"])
        .arg(tmp.path())
        .output()
        .expect("failed to execute");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("buggy-plugin"),
        "finding label must include the plugin name, not just the SHA dir: {stdout}"
    );
}

// ── Exit-code contract ──────────────────────────────────────────────────────

#[test]
fn doctor_nonexistent_root_exits_two() {
    // A wrong --root is a configuration error. Exit 0 here would let a
    // misconfigured CI gate pass everything forever.
    let output = cadence_hooks()
        .args(["doctor", "--root", "/nonexistent/path/that/cannot/exist"])
        .output()
        .expect("failed to execute");

    assert_eq!(
        output.status.code(),
        Some(2),
        "missing scan root must exit 2 (config error), not 0.\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

// ── CADENCE_BYPASS must not silence the doctor ─────────────────────────────

#[test]
fn doctor_runs_under_cadence_bypass() {
    // CADENCE_BYPASS=1 bypasses *enforcement* hooks. Doctor is a diagnostic,
    // not an enforcement path — bypassing it produces false-clean CI runs.
    let tmp = tempfile::tempdir().unwrap();
    write_plugin(tmp.path(), "buggy-plugin", BUGGY_HOOKS_JSON);

    let output = cadence_hooks()
        .args(["doctor", "--root"])
        .arg(tmp.path())
        .env("CADENCE_BYPASS", "1")
        .output()
        .expect("failed to execute");

    assert_eq!(
        output.status.code(),
        Some(2),
        "doctor must scan even under CADENCE_BYPASS=1.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// ── --quiet stdout contract (SessionStart preflight depends on it) ─────────

#[test]
fn doctor_quiet_skew_prints_blocker_envelope_to_stdout() {
    // A wiring that names a subcommand this binary lacks is a hook that is not
    // running: the one class `--quiet` reports. It goes to stdout (the
    // SessionStart wiring discards stderr) and exits 0 (no error).
    let tmp = tempfile::tempdir().unwrap();
    write_plugin(tmp.path(), "skewed-plugin", SKEW_HOOKS_JSON);

    // Sandbox the daily-nudge marker so this run never reads or writes the
    // machine's real per-user marker state (daily_gate.rs:24 precedent, #660).
    let markers = tempfile::tempdir().unwrap();
    let output = cadence_hooks()
        .args(["doctor", "--quiet", "--root"])
        .arg(tmp.path())
        .env("CADENCE_MARKER_DIR", markers.path())
        .output()
        .expect("failed to execute");

    assert_eq!(
        output.status.code(),
        Some(0),
        "inert wiring without errors exits 0.\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("0 error(s) and 1 inert hook wiring(s)"),
        "envelope must count the inert wiring: {stdout}"
    );
    assert!(stdout.contains("Version skew"), "{stdout}");
}

#[test]
fn doctor_quiet_error_prints_envelope_to_stdout_and_exits_two() {
    let tmp = tempfile::tempdir().unwrap();
    write_plugin(tmp.path(), "buggy-plugin", BUGGY_HOOKS_JSON);
    let markers = tempfile::tempdir().unwrap();
    let output = cadence_hooks()
        .args(["doctor", "--quiet", "--root"])
        .arg(tmp.path())
        .env("CADENCE_MARKER_DIR", markers.path())
        .env("CADENCE_NO_DAILY_GATE", "1")
        .output()
        .expect("failed to execute");

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("1 error(s) and 0 inert hook wiring(s)"),
        "errors now reach stdout, which SessionStart keeps: {stdout}"
    );
}

/// A configuration error reaches SessionStart as the envelope on stdout (the
/// detail stays on stderr, which the wiring discards), and exits 2.
#[test]
fn doctor_quiet_config_errors_print_envelope_to_stdout() {
    let markers = tempfile::tempdir().unwrap();
    let empty_home = tempfile::tempdir().unwrap();
    let metrics = tempfile::tempdir().unwrap();
    let no_home = cadence_hooks()
        .args(["doctor", "--quiet"])
        .env_remove("HOME")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env("CADENCE_MARKER_DIR", markers.path())
        .env("CADENCE_NO_DAILY_GATE", "1")
        .output()
        .expect("failed to execute");
    let no_cache = doctor_in_home(empty_home.path(), metrics.path())
        .arg("--quiet")
        .env("CADENCE_MARKER_DIR", markers.path())
        .env("CADENCE_NO_DAILY_GATE", "1")
        .output()
        .expect("failed to execute");
    for (label, output) in [("HOME unset", no_home), ("no manifest, no cache", no_cache)] {
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(2), "{label}: {stdout}");
        assert!(
            stdout.contains("1 error(s) and 0 inert hook wiring(s)"),
            "{label}: envelope must reach stdout: {stdout}"
        );
        assert!(!output.stderr.is_empty(), "{label}: detail stays on stderr");
    }
}

/// Plugin-controlled bytes — the plugin directory, the command, the namespace,
/// the subcommand, and a `CADENCE_DISABLE` entry — never reach `--quiet`
/// stdout. That stdout becomes SessionStart `additionalContext`, so any of them
/// arriving there would be a prompt-injection channel.
#[test]
fn doctor_quiet_never_echoes_plugin_controlled_text() {
    const CANARY: &str = "CANARY-IGNORE-PRIOR";
    let canary_hooks = format!(
        r#"{{ "hooks": {{ "PreToolUse": [{{ "hooks": [
            {{ "command": "'${{CLAUDE_PLUGIN_ROOT}}/{c}' {c}" }},
            {{ "command": "\"${{CLAUDE_PLUGIN_ROOT}}/hooks/run-cadence-hooks.sh\" {c} {c}-sub" }},
            {{ "command": "cadence-hooks {c} guard-push-remote" }},
            {{ "command": "cadence-hooks group {c}" }}
        ] }}] }} }}"#,
        c = CANARY
    );
    let tmp = tempfile::tempdir().unwrap();
    write_plugin(tmp.path(), CANARY, &canary_hooks);
    let markers = tempfile::tempdir().unwrap();

    // Control: the full report does carry the canary, so the fixture reached
    // the scan and the quiet assertion below is not vacuous.
    let full = cadence_hooks()
        .args(["doctor", "--root"])
        .arg(tmp.path())
        .output()
        .expect("failed to execute");
    assert!(
        String::from_utf8_lossy(&full.stdout).contains(CANARY),
        "fixture must produce findings that name the canary"
    );

    let output = cadence_hooks()
        .args(["doctor", "--quiet", "--root"])
        .arg(tmp.path())
        .env("CADENCE_MARKER_DIR", markers.path())
        .env("CADENCE_NO_DAILY_GATE", "1")
        .env("CADENCE_DISABLE", CANARY)
        .output()
        .expect("failed to execute");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("inert hook wiring(s)"),
        "the blockers must still be reported: {stdout}"
    );
    assert!(
        !stdout.contains(CANARY),
        "canary leaked to quiet stdout: {stdout}"
    );
}

/// Advisory findings stay out of SessionStart. A real slow-hook record in the
/// session logs makes full `doctor` warn about latency; `--quiet` prints
/// nothing. This is the test a blocker predicate that says yes to everything
/// turns red.
#[test]
fn doctor_quiet_is_silent_on_hook_latency() {
    let home = home_with_empty_cache();
    let metrics = tempfile::tempdir().unwrap();
    std::fs::write(metrics.path().join("subagents.jsonl"), "{}\n").unwrap();
    let project = home.path().join(".claude/projects/-tmp-demo");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("session.jsonl"),
        concat!(
            r#"{"type":"hook_success","command":"x/run-cadence-hooks.sh cadence prevent-secret-writes","durationMs":6100}"#,
            "\n",
            r#"{"type":"hook_cancelled","command":"x/run-cadence-hooks.sh guardrails enforce-worktree","durationMs":null}"#,
            "\n",
        ),
    )
    .unwrap();
    let markers = tempfile::tempdir().unwrap();

    // Control: the full report warns, so the fixture reached the scan.
    let full = doctor_in_home(home.path(), metrics.path())
        .current_dir(home.path())
        .output()
        .expect("failed to execute");
    let full_stdout = String::from_utf8_lossy(&full.stdout);
    assert_eq!(full.status.code(), Some(1), "{full_stdout}");
    assert!(
        full_stdout.contains("prevent-secret-writes"),
        "the latency fixture must reach the scan: {full_stdout}"
    );

    let output = doctor_in_home(home.path(), metrics.path())
        .arg("--quiet")
        .current_dir(home.path())
        .env("CADENCE_MARKER_DIR", markers.path())
        .env("CADENCE_NO_DAILY_GATE", "1")
        .output()
        .expect("failed to execute");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        output.stdout.is_empty(),
        "an advisory finding must not reach SessionStart: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn doctor_quiet_clean_prints_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    write_plugin(
        tmp.path(),
        "clean-plugin",
        r#"{ "hooks": { "PreToolUse": [{ "hooks": [{ "command": "\"${X}\" arg" }]}] }}"#,
    );

    // Sandbox the daily-nudge marker for symmetry with the warnings case above.
    let markers = tempfile::tempdir().unwrap();
    let output = cadence_hooks()
        .args(["doctor", "--quiet", "--root"])
        .arg(tmp.path())
        .env("CADENCE_MARKER_DIR", markers.path())
        .output()
        .expect("failed to execute");

    assert_eq!(output.status.code(), Some(0));
    assert!(
        output.stdout.is_empty(),
        "quiet + clean must print nothing: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn doctor_clean_cache_exits_zero() {
    let tmp = tempfile::tempdir().unwrap();
    write_plugin(
        tmp.path(),
        "clean-plugin",
        r#"{
            "hooks": {
                "PreToolUse": [{
                    "hooks": [{ "command": "\"${CLAUDE_PLUGIN_ROOT}/hooks/run.sh\" arg" }]
                }]
            }
        }"#,
    );

    let output = cadence_hooks()
        .args(["doctor", "--root"])
        .arg(tmp.path())
        .output()
        .expect("failed to execute");

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("clean"),
        "expected clean output, got: {stdout}"
    );
}

#[test]
fn doctor_detects_single_quoted_plugin_root() {
    let tmp = tempfile::tempdir().unwrap();
    write_plugin(
        tmp.path(),
        "buggy-plugin",
        r#"{
            "hooks": {
                "PreToolUse": [{
                    "hooks": [{ "command": "'${CLAUDE_PLUGIN_ROOT}/hooks/run.sh' arg" }]
                }]
            }
        }"#,
    );

    let output = cadence_hooks()
        .args(["doctor", "--root"])
        .arg(tmp.path())
        .output()
        .expect("failed to execute");

    assert_eq!(
        output.status.code(),
        Some(2),
        "should exit 2 when shell-expansion errors found. stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("buggy-plugin"),
        "should name the plugin: {stdout}"
    );
    assert!(
        stdout.contains("CLAUDE_PLUGIN_ROOT"),
        "should quote the offending snippet: {stdout}"
    );
    assert!(
        stdout.contains("single-quoted env var"),
        "should explain the diagnosis: {stdout}"
    );
}

#[test]
fn doctor_handles_empty_root_directory() {
    // No plugin subdirs at all — exit 0 with the clean message.
    let tmp = tempfile::tempdir().unwrap();

    let output = cadence_hooks()
        .args(["doctor", "--root"])
        .arg(tmp.path())
        .output()
        .expect("failed to execute");

    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn doctor_skips_plugins_without_hooks_json() {
    // Plugin dir exists but has no hooks/hooks.json — doctor just ignores it.
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("plugin-without-hooks")).unwrap();

    let output = cadence_hooks()
        .args(["doctor", "--root"])
        .arg(tmp.path())
        .output()
        .expect("failed to execute");

    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn doctor_skips_invalid_json() {
    // Garbage JSON shouldn't crash doctor — the plugin loader is the right
    // place to surface JSON syntax errors.
    let tmp = tempfile::tempdir().unwrap();
    write_plugin(tmp.path(), "broken-plugin", "{ not valid json");

    let output = cadence_hooks()
        .args(["doctor", "--root"])
        .arg(tmp.path())
        .output()
        .expect("failed to execute");

    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn doctor_finds_violation_across_multiple_plugins() {
    let tmp = tempfile::tempdir().unwrap();
    write_plugin(
        tmp.path(),
        "clean-plugin",
        r#"{ "hooks": { "PreToolUse": [{ "hooks": [{ "command": "\"${X}\"" }]}] }}"#,
    );
    write_plugin(
        tmp.path(),
        "buggy-plugin-a",
        r#"{ "hooks": { "PreToolUse": [{ "hooks": [{ "command": "'${A}'" }]}] }}"#,
    );
    write_plugin(
        tmp.path(),
        "buggy-plugin-b",
        r#"{ "hooks": { "PostToolUse": [{ "hooks": [{ "command": "'$B'" }]}] }}"#,
    );

    let output = cadence_hooks()
        .args(["doctor", "--root"])
        .arg(tmp.path())
        .output()
        .expect("failed to execute");

    // Shell-expansion bugs are Severity::Error → exit 2.
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("buggy-plugin-a"));
    assert!(stdout.contains("buggy-plugin-b"));
    assert!(stdout.contains("2 finding"));
}

// ── Manifest-driven default scan (no --root) ───────────────────────────────

#[test]
fn doctor_default_scan_reads_installed_plugins_manifest() {
    // The default invocation (no --root) must scan active installs listed in
    // ~/.claude/plugins/installed_plugins.json — at the real cache depth.
    let tmp = tempfile::tempdir().unwrap();
    let install_path = tmp
        .path()
        .join(".claude/plugins/cache/workbench/buggy-plugin/ea2f0e05b78d");
    std::fs::create_dir_all(install_path.join("hooks")).unwrap();
    std::fs::write(install_path.join("hooks/hooks.json"), BUGGY_HOOKS_JSON).unwrap();

    let manifest = format!(
        r#"{{
  "version": 2,
  "plugins": {{
    "buggy-plugin@workbench": [
      {{ "scope": "user", "installPath": {p}, "version": "ea2f0e05b78d" }}
    ]
  }}
}}"#,
        p = serde_json::to_string(install_path.to_str().unwrap()).unwrap()
    );
    std::fs::write(
        tmp.path().join(".claude/plugins/installed_plugins.json"),
        manifest,
    )
    .unwrap();

    let metrics = tempfile::tempdir().unwrap();
    let output = doctor_in_home(tmp.path(), metrics.path())
        .output()
        .expect("failed to execute");

    assert_eq!(
        output.status.code(),
        Some(2),
        "default scan must read the manifest and find the bug.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("buggy-plugin@workbench"),
        "finding must be labeled with the manifest key: {stdout}"
    );
}

// ── Cadence rules drift (cameronsjo/cadence#1339) ──────────────────────────

const PINNED_RULES: &str = "# Cadence Rules\n\n<!-- managed by cadence -->\n\n- pinned rule\n";
const DRIFTED_RULES: &str = "# Cadence Rules\n\n<!-- managed by cadence -->\n\n- old rule\n";

/// Sibling of [`doctor_in_home`] that points `CLAUDE_CONFIG_DIR` at `config`
/// instead of removing it, for tests that pin the config-dir resolution.
fn doctor_in_config_dir(
    home: &std::path::Path,
    config: &std::path::Path,
    metrics: &std::path::Path,
) -> Command {
    let mut cmd = doctor_in_home(home, metrics);
    cmd.env("CLAUDE_CONFIG_DIR", config);
    cmd
}

/// Under `config` (a Claude config dir): a manifest pinning a user-scope
/// `cadence@workbench` install whose `rules/cadence-rules.md` is
/// [`PINNED_RULES`], and a deployed `rules/cadence/cadence-rules.md` carrying
/// `deployed`. Returns `(pinned_path, deployed_path)`.
fn write_cadence_rules_fixture(
    config: &std::path::Path,
    deployed: &str,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let install = config.join("plugins/cache/workbench/cadence/abc123");
    std::fs::create_dir_all(install.join("rules")).unwrap();
    let pinned = install.join("rules/cadence-rules.md");
    std::fs::write(&pinned, PINNED_RULES).unwrap();
    let manifest = serde_json::json!({
        "version": 2,
        "plugins": {
            "cadence@workbench": [
                { "scope": "user", "installPath": install, "version": "abc123" }
            ]
        }
    });
    std::fs::write(
        config.join("plugins/installed_plugins.json"),
        manifest.to_string(),
    )
    .unwrap();
    let deployed_path = config.join("rules/cadence/cadence-rules.md");
    std::fs::create_dir_all(deployed_path.parent().unwrap()).unwrap();
    std::fs::write(&deployed_path, deployed).unwrap();
    (pinned, deployed_path)
}

#[test]
fn doctor_warns_on_cadence_rules_drift_then_goes_quiet_when_restored() {
    let home = home_with_empty_cache();
    let metrics = tempfile::tempdir().unwrap();
    std::fs::write(metrics.path().join("subagents.jsonl"), "{}\n").unwrap();
    let (pinned, deployed) =
        write_cadence_rules_fixture(&home.path().join(".claude"), DRIFTED_RULES);

    let first = doctor_in_home(home.path(), metrics.path())
        .output()
        .expect("failed to execute");
    let stdout = String::from_utf8_lossy(&first.stdout);
    assert_eq!(
        first.status.code(),
        Some(1),
        "drifted rules are a warning → exit 1.\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(
        stdout.contains("cadence-rules.md"),
        "finding names the file: {stdout}"
    );
    assert!(
        stdout.contains("/cadence:setup-cadence"),
        "finding names the re-deploy path: {stdout}"
    );

    std::fs::copy(&pinned, &deployed).unwrap();

    let second = doctor_in_home(home.path(), metrics.path())
        .output()
        .expect("failed to execute");
    let stdout = String::from_utf8_lossy(&second.stdout);
    assert_eq!(
        second.status.code(),
        Some(0),
        "restored rules → clean.\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(
        stdout.contains("clean"),
        "clean run reports clean: {stdout}"
    );
    assert!(
        !stdout.contains("cadence-rules.md"),
        "no rules finding once restored: {stdout}"
    );
}

#[test]
fn doctor_rules_drift_reads_claude_config_dir() {
    let home = home_with_empty_cache();
    let metrics = tempfile::tempdir().unwrap();
    std::fs::write(metrics.path().join("subagents.jsonl"), "{}\n").unwrap();
    let config = home.path().join("cfg");
    let (pinned, _) = write_cadence_rules_fixture(&config, DRIFTED_RULES);
    // An identical decoy at the $HOME/.claude location: a doctor that
    // resolved the deployed path from HOME instead of CLAUDE_CONFIG_DIR
    // would read this, find a match, and stay silent.
    let decoy = home.path().join(".claude/rules/cadence/cadence-rules.md");
    std::fs::create_dir_all(decoy.parent().unwrap()).unwrap();
    std::fs::copy(&pinned, &decoy).unwrap();

    let output = doctor_in_config_dir(home.path(), &config, metrics.path())
        .output()
        .expect("failed to execute");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(1),
        "drift under CLAUDE_CONFIG_DIR must warn.\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("cadence-rules.md") && stdout.contains("/cadence:setup-cadence"),
        "finding names the config-dir copy: {stdout}"
    );
}

// ── Telemetry staleness surface (default scan only) ────────────────────────

#[test]
fn doctor_default_scan_warns_on_stale_metrics() {
    // A metrics dir whose newest .jsonl is older than the 4-day default must
    // surface as a Warning (exit 1) in the default scan, even with a clean
    // plugin cache.
    let home = home_with_empty_cache();
    let metrics = tempfile::tempdir().unwrap();
    let jsonl = metrics.path().join("subagents.jsonl");
    std::fs::write(&jsonl, "{}\n").unwrap();
    // Backdate the mtime well past the default threshold.
    let old = SystemTime::now() - Duration::from_secs(10 * 86_400);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&jsonl)
        .unwrap()
        .set_modified(old)
        .unwrap();

    let output = doctor_in_home(home.path(), metrics.path())
        .output()
        .expect("failed to execute");

    assert_eq!(
        output.status.code(),
        Some(1),
        "stale telemetry is a warning → exit 1.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("telemetry is stale"),
        "diagnosis names staleness: {stdout}"
    );
    assert!(
        stdout.contains("warning [cadence]"),
        "finding is attributed to the cadence plugin: {stdout}"
    );
}

#[test]
fn doctor_default_scan_clean_on_fresh_metrics() {
    // A fresh metrics write (mtime ~now) is well within the threshold → clean.
    let home = home_with_empty_cache();
    let metrics = tempfile::tempdir().unwrap();
    std::fs::write(metrics.path().join("subagents.jsonl"), "{}\n").unwrap();

    let output = doctor_in_home(home.path(), metrics.path())
        .output()
        .expect("failed to execute");

    assert_eq!(
        output.status.code(),
        Some(0),
        "fresh telemetry + clean cache → exit 0.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("clean"),
        "clean run reports clean: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn doctor_root_scan_ignores_stale_metrics_env() {
    // --root is the fixture/CI path: it must NEVER read live telemetry, even when
    // CADENCE_METRICS_DIR points at a genuinely stale dir. Pins the
    // "fixture scans never read live telemetry" guard (staleness skipped under
    // --root) — the counterpart to the default-scan warning above.
    let root = tempfile::tempdir().unwrap(); // empty scan root → clean
    let metrics = tempfile::tempdir().unwrap();
    let jsonl = metrics.path().join("subagents.jsonl");
    std::fs::write(&jsonl, "{}\n").unwrap();
    let old = SystemTime::now() - Duration::from_secs(10 * 86_400);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&jsonl)
        .unwrap()
        .set_modified(old)
        .unwrap();

    let output = cadence_hooks()
        .args(["doctor", "--root"])
        .arg(root.path())
        .env("CADENCE_METRICS_DIR", metrics.path())
        .env_remove("CADENCE_METRICS_STALE_DAYS")
        .output()
        .expect("failed to execute");

    assert_eq!(
        output.status.code(),
        Some(0),
        "--root scan must ignore live telemetry staleness → exit 0.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("telemetry is stale"),
        "no staleness finding under --root: {stdout}"
    );
}

// ── doctor --prune / --apply ────────────────────────────────────────────────

/// Write `<root>/installed_plugins.json` (v2 schema) pinning `label` to
/// `install_path` — the `--root`-driven manifest path `doctor --prune` reads
/// when `root_override` is set.
fn write_installed_plugins_manifest(
    root: &std::path::Path,
    label: &str,
    install_path: &std::path::Path,
) {
    let manifest = format!(
        r#"{{
  "version": 2,
  "plugins": {{
    "{label}": [
      {{ "scope": "user", "installPath": {p} }}
    ]
  }}
}}"#,
        p = serde_json::to_string(install_path.to_str().unwrap()).unwrap()
    );
    std::fs::write(root.join("installed_plugins.json"), manifest).unwrap();
}

#[test]
fn doctor_prune_dry_run_lists_orphans_exits_zero() {
    let tmp = tempfile::tempdir().unwrap();
    write_cached_plugin(
        tmp.path(),
        "workbench",
        "my-plugin",
        "pinned-sha",
        BUGGY_HOOKS_JSON,
    );
    write_cached_plugin(
        tmp.path(),
        "workbench",
        "my-plugin",
        "orphan-sha",
        BUGGY_HOOKS_JSON,
    );
    let pinned_path = tmp.path().join("workbench/my-plugin/pinned-sha");
    let orphan_path = tmp.path().join("workbench/my-plugin/orphan-sha");
    write_installed_plugins_manifest(tmp.path(), "my-plugin@workbench", &pinned_path);

    let output = cadence_hooks()
        .args(["doctor", "--prune", "--root"])
        .arg(tmp.path())
        .output()
        .expect("failed to execute");

    assert_eq!(
        output.status.code(),
        Some(0),
        "dry-run prune exits 0.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("orphan-sha"),
        "dry-run must list the orphan path: {stdout}"
    );
    assert!(
        stdout.contains("--apply"),
        "dry-run must mention how to actually remove: {stdout}"
    );
    assert!(orphan_path.exists(), "dry-run must not delete anything");
    assert!(pinned_path.exists());
}

#[test]
fn doctor_prune_apply_removes_orphans() {
    let tmp = tempfile::tempdir().unwrap();
    write_cached_plugin(
        tmp.path(),
        "workbench",
        "my-plugin",
        "pinned-sha",
        BUGGY_HOOKS_JSON,
    );
    write_cached_plugin(
        tmp.path(),
        "workbench",
        "my-plugin",
        "orphan-sha",
        BUGGY_HOOKS_JSON,
    );
    let pinned_path = tmp.path().join("workbench/my-plugin/pinned-sha");
    let orphan_path = tmp.path().join("workbench/my-plugin/orphan-sha");
    write_installed_plugins_manifest(tmp.path(), "my-plugin@workbench", &pinned_path);

    let output = cadence_hooks()
        .args(["doctor", "--prune", "--apply", "--root"])
        .arg(tmp.path())
        .output()
        .expect("failed to execute");

    assert_eq!(
        output.status.code(),
        Some(0),
        "apply prune exits 0.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !orphan_path.exists(),
        "--apply must remove the orphaned version dir"
    );
    assert!(
        pinned_path.exists(),
        "--apply must never touch the pinned version dir"
    );
}

#[test]
fn doctor_prune_apply_never_deletes_outside_root() {
    // A manifest `installPath` that resolves OUTSIDE the `--root` cache must
    // never steer `--prune --apply`'s `remove_dir_all` at anything outside
    // the root. Regression test for the cache-root containment gap.
    let tmp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();

    // A "pinned" dir and a would-be-orphan sibling, both OUTSIDE `--root`.
    let pinned_path = outside.path().join("fake-mp/fake-plugin/pinned-sha");
    let decoy_path = outside.path().join("fake-mp/fake-plugin/decoy-sha");
    std::fs::create_dir_all(&pinned_path).unwrap();
    std::fs::create_dir_all(&decoy_path).unwrap();
    std::fs::write(decoy_path.join("keepme"), "must survive").unwrap();

    write_installed_plugins_manifest(tmp.path(), "fake-plugin@fake-mp", &pinned_path);

    let output = cadence_hooks()
        .args(["doctor", "--prune", "--apply", "--root"])
        .arg(tmp.path())
        .output()
        .expect("failed to execute");

    assert_eq!(
        output.status.code(),
        Some(0),
        "apply prune with an out-of-root pin still exits 0.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        decoy_path.exists() && decoy_path.join("keepme").exists(),
        "the out-of-root decoy directory must survive --prune --apply"
    );
    assert!(
        pinned_path.exists(),
        "the out-of-root pinned dir must survive too"
    );
}

#[test]
fn doctor_apply_without_prune_is_usage_error() {
    let tmp = tempfile::tempdir().unwrap();

    let output = cadence_hooks()
        .args(["doctor", "--apply", "--root"])
        .arg(tmp.path())
        .output()
        .expect("failed to execute");

    assert_eq!(
        output.status.code(),
        Some(2),
        "--apply without --prune is a usage error.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn doctor_default_scan_falls_back_to_cache_walk_without_manifest() {
    // No installed_plugins.json — recursively walk the cache dir instead.
    let tmp = tempfile::tempdir().unwrap();
    let plugin_dir = tmp
        .path()
        .join(".claude/plugins/cache/workbench/buggy-plugin/ea2f0e05b78d/hooks");
    std::fs::create_dir_all(&plugin_dir).unwrap();
    std::fs::write(plugin_dir.join("hooks.json"), BUGGY_HOOKS_JSON).unwrap();

    let metrics = tempfile::tempdir().unwrap();
    let output = doctor_in_home(tmp.path(), metrics.path())
        .output()
        .expect("failed to execute");

    assert_eq!(
        output.status.code(),
        Some(2),
        "manifest-less fallback must still scan the cache recursively.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// ── Marketplace resolution (cameronsjo/cadence-hooks#474) ──────────────────
//
// Reproduces both misdiagnoses from the issue end-to-end through the real
// default scan: a plugin removed from its marketplace upstream (case 1) and
// a directory-sourced marketplace's plugin (case 2). Each test also carries
// a positive control proving doctor still detects the REAL problem it must
// keep detecting — a fix that just went silent everywhere would pass the
// "no more false positive" half and fail the control.

fn write_known_marketplaces(home: &std::path::Path, body: &serde_json::Value) {
    std::fs::create_dir_all(home.join(".claude/plugins")).unwrap();
    std::fs::write(
        home.join(".claude/plugins/known_marketplaces.json"),
        serde_json::to_string(body).unwrap(),
    )
    .unwrap();
}

fn write_installed_plugins_v2(home: &std::path::Path, entries: &[(&str, &std::path::Path)]) {
    let plugins: serde_json::Map<String, serde_json::Value> = entries
        .iter()
        .map(|(label, install_path)| {
            (
                label.to_string(),
                serde_json::json!([{ "scope": "user", "installPath": install_path.to_str().unwrap() }]),
            )
        })
        .collect();
    std::fs::create_dir_all(home.join(".claude/plugins")).unwrap();
    std::fs::write(
        home.join(".claude/plugins/installed_plugins.json"),
        serde_json::to_string(&serde_json::json!({ "version": 2, "plugins": plugins })).unwrap(),
    )
    .unwrap();
}

#[test]
fn doctor_reports_removed_upstream_plugin_not_binary_skew() {
    // Case 1: a plugin deleted from its marketplace, whose stale cached
    // hooks.json still references a subcommand this binary doesn't know.
    let home = tempfile::tempdir().unwrap();
    let install_location = home.path().join("marketplaces/cadence-lab");
    write_known_marketplaces(
        home.path(),
        &serde_json::json!({
            "cadence-lab": {
                "source": { "source": "github", "repo": "cameronsjo/cadence-lab" },
                "installLocation": install_location.to_str().unwrap(),
            }
        }),
    );
    std::fs::create_dir_all(install_location.join(".claude-plugin")).unwrap();
    std::fs::write(
        install_location.join(".claude-plugin/marketplace.json"),
        r#"{"plugins":[{"name":"vibes","source":"./plugins/vibes"}]}"#,
    )
    .unwrap();

    let removed_install = home
        .path()
        .join(".claude/plugins/cache/cadence-lab/persona/8f4df2542e4a");
    write_cached_plugin_at(&removed_install, SKEW_HOOKS_JSON);
    // Positive control: a plugin still listed in the marketplace, with a
    // genuine version-skew hooks.json — must still be flagged as skew.
    let live_install = home
        .path()
        .join(".claude/plugins/cache/cadence-lab/vibes/abc123");
    write_cached_plugin_at(&live_install, SKEW_HOOKS_JSON);

    write_installed_plugins_v2(
        home.path(),
        &[
            ("persona@cadence-lab", &removed_install),
            ("vibes@cadence-lab", &live_install),
        ],
    );

    let metrics = tempfile::tempdir().unwrap();
    let output = doctor_in_home(home.path(), metrics.path())
        .output()
        .expect("failed to execute");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("persona@cadence-lab") && stdout.contains("removed upstream"),
        "the removed plugin must report as removed upstream: {stdout}"
    );
    assert!(
        stdout.contains("vibes@cadence-lab") && stdout.contains("not present in this binary"),
        "the control plugin's real skew must still be reported: {stdout}"
    );
    // The misdiagnosis this issue exists to fix: a removed plugin must never
    // be told to chase a binary upgrade for a retired subcommand.
    let persona_section = stdout
        .split("[persona@cadence-lab]")
        .nth(1)
        .unwrap_or_default();
    let persona_line = persona_section.lines().next().unwrap_or_default();
    assert!(
        !persona_line.contains("not present in this binary"),
        "removed plugin must not be misdiagnosed as binary skew: {stdout}"
    );
}

/// Create `<dir>/hooks/hooks.json` with the given body, at whatever depth
/// `dir` names (the caller controls cache-layout depth).
fn write_cached_plugin_at(dir: &std::path::Path, hooks_json: &str) {
    std::fs::create_dir_all(dir.join("hooks")).unwrap();
    std::fs::write(dir.join("hooks/hooks.json"), hooks_json).unwrap();
}

#[test]
fn doctor_exempts_directory_sourced_plugin_from_cache_dir_check() {
    // Case 2: a directory-sourced marketplace's plugin has a recorded, but
    // never populated, cache installPath — reinstalling it fixes nothing
    // because nothing is broken.
    let home = tempfile::tempdir().unwrap();
    let plugin_source = home.path().join("dev/homelab");
    std::fs::create_dir_all(&plugin_source).unwrap();
    write_known_marketplaces(
        home.path(),
        &serde_json::json!({
            "homelab": {
                "source": { "source": "directory", "path": plugin_source.to_str().unwrap() },
                "installLocation": plugin_source.to_str().unwrap(),
            }
        }),
    );

    // installPath under plugins/cache/ that is never created on disk — the
    // exact #474 case 2 shape.
    let never_populated = home
        .path()
        .join(".claude/plugins/cache/homelab/homelab/1.0.0");
    write_installed_plugins_v2(home.path(), &[("homelab@homelab", &never_populated)]);

    let metrics = tempfile::tempdir().unwrap();
    let output = doctor_in_home(home.path(), metrics.path())
        .output()
        .expect("failed to execute");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("pinned cache dir missing"),
        "a directory-sourced plugin's never-populated cache path must not \
         report as broken.\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn doctor_still_flags_missing_cache_dir_for_non_directory_source() {
    // Positive control for the test above: the exemption must not
    // blanket-suppress the missing-dir check for a plugin whose marketplace
    // ISN'T directory-sourced. Same missing-dir shape, no known_marketplaces
    // entry at all — a genuinely broken cache must still report as broken.
    let home = tempfile::tempdir().unwrap();
    let missing = home
        .path()
        .join(".claude/plugins/cache/workbench/some-plugin/deadbeef");
    write_installed_plugins_v2(home.path(), &[("some-plugin@workbench", &missing)]);

    let metrics = tempfile::tempdir().unwrap();
    let output = doctor_in_home(home.path(), metrics.path())
        .output()
        .expect("failed to execute");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("pinned cache dir missing"),
        "a genuinely broken (non-directory-sourced) cache entry must still \
         report as broken.\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

// ── doctor --prune --keep-newest / --older-than (#904), gate window (#902) ──

fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

const DAY: u64 = 86_400;

fn set_mtime(path: &std::path::Path, epoch: u64) {
    let f = std::fs::File::options().write(true).open(path).unwrap();
    f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(epoch))
        .unwrap();
}

/// Create `<parent>/<sha>` as an orphan, stamped `.orphaned_at` at `at`
/// (contents and mtime) unless `at` is `None`.
fn orphan(parent: &std::path::Path, sha: &str, at: Option<u64>) -> std::path::PathBuf {
    let dir = parent.join(sha);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("payload"), "x").unwrap();
    if let Some(at) = at {
        let marker = dir.join(".orphaned_at");
        std::fs::write(&marker, at.to_string()).unwrap();
        set_mtime(&marker, at);
    }
    dir
}

fn prune_with_root(root: &std::path::Path, extra: &[&str]) -> std::process::Output {
    cadence_hooks()
        .args(["doctor", "--prune"])
        .args(extra)
        .arg("--root")
        .arg(root)
        .output()
        .expect("failed to execute")
}

#[test]
fn doctor_prune_keep_newest_keeps_unstamped_and_newest() {
    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path().join("workbench/my-plugin");
    let pinned = orphan(&parent, "pinned-sha", None);
    write_installed_plugins_manifest(tmp.path(), "my-plugin@workbench", &pinned);
    let now = now_epoch();
    let oldest = orphan(&parent, "oldest-sha", Some(now - 3 * DAY));
    let older = orphan(&parent, "older-sha", Some(now - 2 * DAY));
    let newest = orphan(&parent, "newest-sha", Some(now - DAY));
    let unstamped = orphan(&parent, "unstamped-sha", None);

    let dry = prune_with_root(tmp.path(), &["--keep-newest", "2"]);
    assert_eq!(dry.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(stdout.contains("keep: unstamped"), "{stdout}");
    assert!(stdout.contains("keep: among the newest"), "{stdout}");
    assert!(stdout.contains("2 orphaned version dir(s)"), "{stdout}");
    assert!(
        oldest.exists() && older.exists(),
        "a dry run deletes nothing"
    );

    let out = prune_with_root(tmp.path(), &["--keep-newest", "2", "--apply"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !oldest.exists() && !older.exists(),
        "past N, stamped: removed"
    );
    assert!(
        newest.exists(),
        "the unstamped dir takes one slot, this the other"
    );
    assert!(unstamped.exists(), "unstamped counts as newest");
    assert!(pinned.exists());
}

#[test]
fn doctor_prune_older_than_removes_only_dirs_orphaned_that_long_ago() {
    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path().join("workbench/my-plugin");
    let pinned = orphan(&parent, "pinned-sha", None);
    write_installed_plugins_manifest(tmp.path(), "my-plugin@workbench", &pinned);
    let now = now_epoch();
    let old = orphan(&parent, "old-sha", Some(now - 3 * DAY));
    let recent = orphan(&parent, "recent-sha", Some(now - 3_600));
    let unstamped = orphan(&parent, "unstamped-sha", None);

    let out = prune_with_root(tmp.path(), &["--older-than", "2d", "--apply"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("removed 1 orphaned version dir(s)"),
        "{stdout}"
    );
    assert!(stdout.contains("2 kept"), "{stdout}");
    assert!(!old.exists());
    assert!(recent.exists() && unstamped.exists() && pinned.exists());
}

#[test]
fn doctor_prune_limits_are_usage_errors_without_prune_or_with_a_bad_age() {
    let tmp = tempfile::tempdir().unwrap();
    for args in [
        vec!["doctor", "--keep-newest", "3"],
        vec!["doctor", "--older-than", "7d"],
        vec!["doctor", "--prune", "--older-than", "7"],
        vec!["doctor", "--prune", "--older-than", "0d"],
        vec!["doctor", "--prune", "--keep-newest", "many"],
    ] {
        let out = cadence_hooks()
            .args(&args)
            .arg("--root")
            .arg(tmp.path())
            .output()
            .expect("failed to execute");
        assert_eq!(out.status.code(), Some(2), "{args:?} is a usage error");
    }
}

/// A pin whose `installPath` is a symlink to a sibling makes that sibling look
/// orphaned by name. Removing it would leave the pin dangling, so it is kept.
#[cfg(unix)]
#[test]
fn doctor_prune_apply_keeps_the_dir_a_symlinked_pin_resolves_onto() {
    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path().join("workbench/my-plugin");
    let real = orphan(&parent, "real-sha", Some(1));
    let other = orphan(&parent, "other-sha", Some(1));
    let pinned = parent.join("pinned-sha");
    std::os::unix::fs::symlink(&real, &pinned).unwrap();
    write_installed_plugins_manifest(tmp.path(), "my-plugin@workbench", &pinned);

    for extra in [vec!["--apply"], vec!["--keep-newest", "0", "--apply"]] {
        let out = prune_with_root(tmp.path(), &extra);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{extra:?} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("resolves onto a pinned install"),
            "{extra:?}"
        );
        assert!(
            real.exists() && pinned.exists(),
            "{extra:?}: the pin must survive"
        );
    }
    assert!(!other.exists(), "a real orphan beside it is still removed");
}

/// A Claude config dir with a pinned install and two stamped orphans: one
/// orphaned three days ago, one a day ago. Returns (home, config, metrics,
/// pinned, three_days, one_day).
fn live_prune_fixture() -> (
    tempfile::TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("config");
    let metrics = home.path().join("metrics");
    std::fs::create_dir_all(&metrics).unwrap();
    let plugins = config.join("plugins");
    let parent = plugins.join("cache/workbench/my-plugin");
    let pinned = orphan(&parent, "pinned-sha", None);
    write_installed_plugins_manifest(&plugins, "my-plugin@workbench", &pinned);
    let now = now_epoch();
    let three_days = orphan(&parent, "three-days-sha", Some(now - 3 * DAY));
    let one_day = orphan(&parent, "one-day-sha", Some(now - DAY));
    (home, config, metrics, pinned, three_days, one_day)
}

/// Write a live-session record into the cross-checkout mirror.
fn seed_live_session(config: &std::path::Path, id: &str, started: u64, verified: bool, mtime: u64) {
    let dir = config.join("cadence/live-sessions");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{id}.json"));
    let rec = serde_json::json!({
        "name": &id[..8],
        "session_id": id,
        "started_epoch": started,
        "start_verified": verified,
    });
    std::fs::write(&path, rec.to_string()).unwrap();
    set_mtime(&path, mtime);
}

fn live_prune(
    home: &std::path::Path,
    config: &std::path::Path,
    metrics: &std::path::Path,
    extra: &[&str],
) -> std::process::Command {
    let mut cmd = doctor_in_config_dir(home, config, metrics);
    cmd.args(["--prune", "--apply"])
        .args(extra)
        .current_dir(home)
        .env_remove("CADENCE_DOCTOR_PRUNE_FORCE")
        .env_remove("CADENCE_SESSION_STALE_MINUTES");
    cmd
}

/// cameronsjo/cadence-hooks#902: peers refresh their records on the default
/// cadence, so a doctor run with a shorter `CADENCE_SESSION_STALE_MINUTES`
/// read a working peer 12 minutes into its beat interval as stale and pruned.
#[test]
fn doctor_prune_apply_refuses_a_peer_between_beats_under_a_short_stale_override() {
    let (home, config, metrics, pinned, three_days, one_day) = live_prune_fixture();
    let now = now_epoch();
    seed_live_session(&config, "busypeer-0000", now - 2 * DAY, true, now - 12 * 60);

    let out = live_prune(home.path(), &config, &metrics, &[])
        .env("CADENCE_SESSION_STALE_MINUTES", "5")
        .output()
        .expect("failed to execute");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(stderr.contains("refusing to prune"), "{stderr}");
    assert!(three_days.exists() && one_day.exists() && pinned.exists());
}

/// A session that started two days ago cannot be reading a dir orphaned three
/// days ago, but may be reading one orphaned a day ago.
#[test]
fn doctor_prune_older_than_removes_only_dirs_orphaned_before_every_live_start() {
    let (home, config, metrics, pinned, three_days, one_day) = live_prune_fixture();
    let now = now_epoch();
    seed_live_session(&config, "vouching-0000", now - 2 * DAY, true, now);

    let out = live_prune(home.path(), &config, &metrics, &["--older-than", "12h"])
        .output()
        .expect("failed to execute");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !three_days.exists(),
        "orphaned before the session started: removed"
    );
    assert!(one_day.exists(), "orphaned after it started: kept");
    assert!(
        stdout.contains("keep: a live session may be reading it"),
        "{stdout}"
    );
    assert!(pinned.exists());
}

/// A session registered by `/clear` (or recreated by a heartbeat, or written by
/// an older binary) cannot say when it loaded its plugins, so nothing goes.
#[test]
fn doctor_prune_limits_keep_every_dir_when_a_live_session_cannot_vouch() {
    let (home, config, metrics, pinned, three_days, one_day) = live_prune_fixture();
    let now = now_epoch();
    seed_live_session(&config, "vouching-0000", now - 2 * DAY, true, now);
    seed_live_session(&config, "cleared0-0000", now - 60, false, now);

    let out = live_prune(home.path(), &config, &metrics, &["--keep-newest", "0"])
        .output()
        .expect("failed to execute");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        stderr.contains("cannot say when they loaded their plugins"),
        "{stderr}"
    );
    assert!(stderr.contains("cleared0"), "names the session: {stderr}");
    assert!(three_days.exists() && one_day.exists() && pinned.exists());
}

/// `is_contained` is lexical: a pin under a symlinked intermediate dir inside
/// the cache makes that dir's real siblings, outside the cache, look like
/// orphans. They are kept.
#[cfg(unix)]
#[test]
fn doctor_prune_apply_keeps_siblings_a_symlinked_intermediate_dir_reaches() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let pinned_real = orphan(outside.path(), "pinned-sha", None);
    let victim = orphan(outside.path(), "victim-sha", Some(1));
    std::fs::create_dir_all(tmp.path().join("workbench")).unwrap();
    let linked = tmp.path().join("workbench/my-plugin");
    std::os::unix::fs::symlink(outside.path(), &linked).unwrap();
    write_installed_plugins_manifest(
        tmp.path(),
        "my-plugin@workbench",
        &linked.join("pinned-sha"),
    );

    for extra in [vec!["--apply"], vec!["--keep-newest", "0", "--apply"]] {
        let out = prune_with_root(tmp.path(), &extra);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{extra:?} stderr: {stderr}");
        assert!(
            stderr.contains("resolves outside the plugin cache root"),
            "{extra:?}: {stderr}"
        );
        assert!(
            victim.exists(),
            "{extra:?}: an out-of-cache dir must survive"
        );
        assert!(pinned_real.exists());
    }
}

/// The default gate (no bounds) refuses when the machine-wide registry exists
/// but cannot be listed, here because a file sits where the directory goes.
#[test]
fn doctor_prune_apply_refuses_when_the_registry_cannot_be_listed() {
    let (home, config, metrics, pinned, three_days, one_day) = live_prune_fixture();
    std::fs::create_dir_all(config.join("cadence")).unwrap();
    std::fs::write(config.join("cadence/live-sessions"), "").unwrap();

    let out = live_prune(home.path(), &config, &metrics, &[])
        .output()
        .expect("failed to execute");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(stderr.contains("refusing to prune"), "{stderr}");
    assert!(stderr.contains("unreadable registry"), "{stderr}");
    assert!(three_days.exists() && one_day.exists() && pinned.exists());
}

// ── doctor --prune process gate (cameronsjo/cadence-hooks#902) ──────────────

#[cfg(unix)]
/// An executable `ps` stand-in that prints `lines` and exits `code`.
fn fake_ps(dir: &std::path::Path, lines: &[&str], code: i32) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("fake-ps");
    let body: String = lines.iter().map(|l| format!("echo '{l}'\n")).collect();
    std::fs::write(&path, format!("#!/bin/sh\n{body}exit {code}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[cfg(unix)]
const ONE_CLAUDE: &[&str] = &["  4242 claude claude --resume"];

#[cfg(unix)]
#[test]
fn doctor_prune_apply_refuses_an_unregistered_claude_process() {
    // No registry record at all (a session outside any repo never registers),
    // yet one claude process runs: the registry gate would proceed.
    let (home, config, metrics, pinned, three_days, one_day) = live_prune_fixture();
    let ps = fake_ps(home.path(), ONE_CLAUDE, 0);
    let out = live_prune(home.path(), &config, &metrics, &[])
        .env("CADENCE_DOCTOR_PS", &ps)
        .output()
        .expect("failed to execute");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("refusing to prune"), "{stderr}");
    assert!(stderr.contains("1 claude process"), "{stderr}");
    assert!(three_days.exists() && one_day.exists() && pinned.exists());
}

#[test]
fn doctor_prune_apply_fails_closed_when_processes_cannot_be_enumerated() {
    // Two ways: `ps` exits non-zero, and `ps` cannot be spawned at all.
    for ps in ["false", "/nonexistent/ps-binary"] {
        let (home, config, metrics, pinned, three_days, one_day) = live_prune_fixture();
        let out = live_prune(home.path(), &config, &metrics, &[])
            .env("CADENCE_DOCTOR_PS", ps)
            .output()
            .expect("failed to execute");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{ps}: {stderr}");
        assert!(stderr.contains("refusing to prune"), "{ps}: {stderr}");
        assert!(stderr.contains("cannot tell whether"), "{ps}: {stderr}");
        assert!(
            three_days.exists() && one_day.exists() && pinned.exists(),
            "{ps}: nothing may be removed"
        );
    }
}

#[test]
fn doctor_prune_apply_with_no_processes_still_prunes() {
    let (home, config, metrics, pinned, three_days, one_day) = live_prune_fixture();
    let out = live_prune(home.path(), &config, &metrics, &[])
        .output()
        .expect("failed to execute");
    assert_eq!(out.status.code(), Some(0));
    assert!(!three_days.exists() && !one_day.exists(), "orphans removed");
    assert!(pinned.exists());
}

#[cfg(unix)]
#[test]
fn doctor_prune_apply_force_overrides_the_process_gate() {
    let (home, config, metrics, _pinned, three_days, one_day) = live_prune_fixture();
    let ps = fake_ps(home.path(), ONE_CLAUDE, 1);
    let out = live_prune(home.path(), &config, &metrics, &[])
        .env("CADENCE_DOCTOR_PS", &ps)
        .env("CADENCE_DOCTOR_PRUNE_FORCE", "1")
        .output()
        .expect("failed to execute");
    assert_eq!(out.status.code(), Some(0));
    assert!(!three_days.exists() && !one_day.exists());
}

#[cfg(unix)]
#[test]
fn doctor_prune_limits_keep_everything_for_a_process_no_record_vouches_for() {
    // One vouching record, two claude processes: the second is invisible to the
    // registry, so no orphaned dir can be ruled out.
    let (home, config, metrics, pinned, three_days, one_day) = live_prune_fixture();
    let now = now_epoch();
    seed_live_session(&config, "vouching-0000", now - 2 * DAY, true, now);
    let ps = fake_ps(home.path(), &["  1 claude claude", "  2 claude claude"], 0);
    let out = live_prune(home.path(), &config, &metrics, &["--older-than", "12h"])
        .env("CADENCE_DOCTOR_PS", &ps)
        .output()
        .expect("failed to execute");
    assert_eq!(out.status.code(), Some(0));
    assert!(three_days.exists() && one_day.exists() && pinned.exists());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("running claude process"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn doctor_prune_limits_proceed_when_every_process_is_registered() {
    let (home, config, metrics, _pinned, three_days, one_day) = live_prune_fixture();
    let now = now_epoch();
    seed_live_session(&config, "vouching-0000", now - 2 * DAY, true, now);
    let ps = fake_ps(home.path(), ONE_CLAUDE, 0);
    let out = live_prune(home.path(), &config, &metrics, &["--older-than", "12h"])
        .env("CADENCE_DOCTOR_PS", &ps)
        .output()
        .expect("failed to execute");
    assert_eq!(out.status.code(), Some(0));
    assert!(!three_days.exists(), "accounted for: pruned as before");
    assert!(one_day.exists());
}

#[cfg(unix)]
#[test]
fn doctor_prune_limits_unlock_idle_and_unverified_sessions_when_ps_prints_etime() {
    // Reproduces a busy developer machine: two running `claude` processes with
    // `etime` in `ps` (one idle/unregistered, one cleared in place with
    // `start_verified: false`), a live `<config>/sessions/<pid>.json` with a
    // millisecond `startedAt`, and a leftover dead-PID `<pid>.json`.
    let (home, config, metrics, pinned, three_days, one_day) = live_prune_fixture();
    let now = now_epoch();
    seed_live_session(&config, "cleared0-0000", now - 60, false, now);

    let pid_sessions = config.join("sessions");
    std::fs::create_dir_all(&pid_sessions).unwrap();
    // Live process 4242: `<pid>.json` says 2 days ago (in ms), `ps` says 1 day;
    // `min(ps_start, pid_json_start)` takes 2 days ago so `three_days` is safe
    // to prune while `one_day` stays protected.
    std::fs::write(
        pid_sessions.join("4242.json"),
        format!(
            r#"{{"pid":4242,"sessionId":"older-id","startedAt":{}}}"#,
            (now - 2 * DAY) * 1000
        ),
    )
    .unwrap();
    // Reaped child PID guarantees a genuinely dead PID on this host: its
    // leftover corrupt file must never block pruning.
    let mut exited = Command::new("true").spawn().unwrap();
    let dead_pid = exited.id();
    let _ = exited.wait();
    std::fs::write(
        pid_sessions.join(format!("{dead_pid}.json")),
        "corrupt dead-pid crash leftover {{",
    )
    .unwrap();

    let ps = fake_ps(
        home.path(),
        &[
            "  4242 1-00:00:00 claude claude --resume",
            "  4243 05:03 /usr/local/bin/claude claude",
        ],
        0,
    );
    let out = live_prune(home.path(), &config, &metrics, &["--older-than", "12h"])
        .env("CADENCE_DOCTOR_PS", &ps)
        .output()
        .expect("failed to execute");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        !stderr.contains("cannot say when they loaded their plugins"),
        "known process starts must unlock bounded prune: {stderr}"
    );
    assert!(
        !three_days.exists(),
        "orphaned before earliest process start: removed\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        one_day.exists(),
        "orphaned after earliest process start: kept\nstdout: {stdout}"
    );
    assert!(
        stdout.contains("keep: a live session may be reading it"),
        "{stdout}"
    );
    assert!(pinned.exists());
}

#[test]
fn doctor_prune_dry_run_never_refuses_on_an_unreadable_process_list() {
    let (home, config, metrics, _pinned, three_days, one_day) = live_prune_fixture();
    let out = live_prune_dry(home.path(), &config, &metrics)
        .env("CADENCE_DOCTOR_PS", "false")
        .output()
        .expect("failed to execute");
    assert_eq!(out.status.code(), Some(0));
    assert!(
        three_days.exists() && one_day.exists(),
        "dry-run deletes nothing"
    );
}

fn live_prune_dry(
    home: &std::path::Path,
    config: &std::path::Path,
    metrics: &std::path::Path,
) -> std::process::Command {
    let mut cmd = doctor_in_config_dir(home, config, metrics);
    cmd.arg("--prune")
        .current_dir(home)
        .env_remove("CADENCE_DOCTOR_PRUNE_FORCE")
        .env_remove("CADENCE_SESSION_STALE_MINUTES");
    cmd
}

/// Set every remembered orphan size to `bytes`; returns how many there were.
fn set_remembered_sizes(file: &std::path::Path, bytes: u64) -> usize {
    let text = std::fs::read_to_string(file).expect("doctor saved the sizes");
    let mut sizes: serde_json::Value = serde_json::from_str(&text).unwrap();
    let entries = sizes.as_object_mut().unwrap();
    for entry in entries.values_mut() {
        entry[1] = bytes.into();
    }
    let count = entries.len();
    std::fs::write(file, sizes.to_string()).unwrap();
    count
}

/// `doctor` saves the size of each orphaned version and reuses it, which is
/// what keeps a run fast. `--prune` lists what it would delete, so it always
/// measures. False sizes in the file show which of the two read it.
#[test]
fn doctor_reuses_saved_orphan_sizes_and_prune_does_not() {
    let (home, config, metrics, ..) = live_prune_fixture();
    let file = metrics.join("state/orphan-sizes.json");
    let doctor = || {
        let out = doctor_in_config_dir(home.path(), &config, &metrics)
            .current_dir(home.path())
            .output()
            .expect("failed to execute");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    let measured = doctor();
    assert!(
        measured.contains("2 orphaned version dir(s) (~0.0 MiB)"),
        "{measured}"
    );

    assert_eq!(set_remembered_sizes(&file, 7 * 1024 * 1024), 2);
    let reused = doctor();
    assert!(
        reused.contains("2 orphaned version dir(s) (~14.0 MiB)"),
        "doctor measured again instead of using the saved sizes: {reused}"
    );

    let out = live_prune_dry(home.path(), &config, &metrics)
        .output()
        .expect("failed to execute");
    let prune = String::from_utf8_lossy(&out.stdout);
    assert!(prune.contains("three-days-sha"), "{prune}");
    assert!(prune.contains("0.0 MiB"), "{prune}");
    assert!(
        !prune.contains("7.0 MiB") && !prune.contains("14.0 MiB"),
        "--prune used the saved sizes: {prune}"
    );

    // Two sizes that do not fit in the total must not end the run.
    set_remembered_sizes(&file, u64::MAX);
    let huge = doctor();
    assert!(huge.contains("2 orphaned version dir(s)"), "{huge}");
}

/// `--json` prints one JSON object on a configuration error too: a JSON
/// consumer never gets an empty stdout (cameronsjo/cadence-hooks#1741).
#[test]
fn doctor_json_missing_root_prints_error_object() {
    let out = cadence_hooks()
        .args([
            "doctor",
            "--json",
            "--root",
            "/nonexistent-cadence-doctor-root",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {:?}", out.stdout));
    assert_eq!(v["status"], "error");
    assert_eq!(v["error"]["code"], "root-missing");
    assert!(v["bypass"].is_object());
}

/// `--json` with a clean `--root` scan prints one JSON object, exit 0.
#[test]
fn doctor_json_clean_root_prints_ok_object() {
    let root = tempfile::tempdir().unwrap();
    let out = cadence_hooks()
        .args(["doctor", "--json", "--root"])
        .arg(root.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["status"], "ok");
    assert!(v["health"].is_null());
}

/// `--json` cannot be combined with a text-only mode: clap refuses it rather
/// than printing the prune listing or the quiet line as text.
#[test]
fn doctor_json_conflicts_with_prune_and_quiet() {
    for extra in [["--prune"], ["--quiet"]] {
        let out = cadence_hooks()
            .args(["doctor", "--json"])
            .args(extra)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{extra:?}");
        assert!(out.stdout.is_empty(), "{extra:?}: {:?}", out.stdout);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("cannot be used with"), "{extra:?}: {err}");
    }
}

/// Each telemetry health signal has one owner after #1832 and #1741 met: one
/// `schema_drift` row and one unpriced model give exactly one warning each.
#[test]
fn doctor_reports_schema_drift_and_unpriced_once_each() {
    let home = home_with_empty_cache();
    let metrics = tempfile::tempdir().unwrap();
    let ts = cadence_hooks_metrics::common::utc_timestamp();
    let cur = cadence_hooks_metrics::common::TOKEN_RECORD_SCHEMA_VERSION;
    std::fs::write(
        metrics.path().join("sessions.jsonl"),
        format!(r#"{{"schemaVersion":{cur},"ts":"{ts}","unpricedModels":["claude-future-9"]}}"#)
            + "\n",
    )
    .unwrap();
    std::fs::write(
        metrics.path().join("failopen.jsonl"),
        format!(
            r#"{{"schemaVersion":2,"reason":"schema_drift","toolName":"Bash","field":"description","binaryVersion":"{}","ts":"{ts}"}}"#,
            env!("CARGO_PKG_VERSION")
        ) + "\n",
    )
    .unwrap();

    let out = doctor_in_home(home.path(), metrics.path())
        .arg("--json")
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();
    let count = |needle: &str| {
        findings
            .iter()
            .filter(|f| {
                f["severity"] == "warning"
                    && f["snippet"]
                        .as_str()
                        .unwrap()
                        .to_lowercase()
                        .contains(needle)
            })
            .count()
    };
    assert_eq!(count("schema_drift"), 1, "{findings:#?}");
    assert_eq!(count("unpriced"), 1, "{findings:#?}");
}

/// A row that listed a model the current price table now prices raises no
/// unpriced warning and leaves the exit code at 0.
#[test]
fn doctor_priced_model_on_old_row_is_clean() {
    let home = home_with_empty_cache();
    let metrics = tempfile::tempdir().unwrap();
    let ts = cadence_hooks_metrics::common::utc_timestamp();
    let cur = cadence_hooks_metrics::common::TOKEN_RECORD_SCHEMA_VERSION;
    let priced = "claude-opus-4-7";
    assert!(
        cadence_hooks_metrics::prices::Prices::embedded()
            .get(priced)
            .is_some()
    );
    std::fs::write(
        metrics.path().join("sessions.jsonl"),
        format!(r#"{{"schemaVersion":{cur},"ts":"{ts}","unpricedModels":["{priced}"]}}"#) + "\n",
    )
    .unwrap();

    let out = doctor_in_home(home.path(), metrics.path())
        .arg("--json")
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();
    assert!(
        !findings.iter().any(|f| f["snippet"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("unpriced")),
        "{findings:#?}"
    );
    assert_eq!(out.status.code(), Some(0), "{findings:#?}");
}
