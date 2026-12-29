//! `session stop-check` end to end, through the real binary: a throwaway repo
//! with its own `scripts/check.sh`, and one hook process per stop.

// The check is a shell script the hook executes by argv, which Windows cannot.
#![cfg(unix)]

mod support;

use cadence_hooks_core::git_fixtures::{git_in, init_repo};
use serde_json::{Value, json};
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const WORKER: (&str, &str) = ("FORGECTL_DRAIN_WORKER", "1");

/// A repo opted in with `"1"`, plus the hook's home, markers and metrics. Every
/// check counts its runs in `runs`, outside the repo so the tree stays clean.
struct World {
    tmp: tempfile::TempDir,
}

impl World {
    /// `body` is the check's script after the line that counts the run.
    fn new(body: &str) -> Self {
        let world = Self::bare();
        world.write_settings(r#"{"env":{"CADENCE_STOP_CHECK":"1"}}"#);
        world.write_check(body);
        world.commit();
        world
    }

    /// The repo with neither a settings file nor a check.
    fn bare() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        for dir in ["repo/.claude", "repo/scripts", "home", "markers"] {
            std::fs::create_dir_all(tmp.path().join(dir)).unwrap();
        }
        let world = Self { tmp };
        init_repo(&world.repo());
        world
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.tmp.path().join(relative)
    }

    fn repo(&self) -> PathBuf {
        self.path("repo")
    }

    fn write_settings(&self, text: &str) {
        std::fs::write(self.repo().join(".claude/settings.json"), text).unwrap();
    }

    fn write_check(&self, body: &str) {
        let path = self.repo().join("scripts/check.sh");
        let text = format!("#!/bin/sh\necho \"run $*\" >> \"$STOP_CHECK_RUNS\"\n{body}\n");
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn commit(&self) {
        git_in(&self.repo(), &["add", "-A"]);
        git_in(&self.repo(), &["commit", "-q", "-m", "change"]);
    }

    fn command(&self) -> Command {
        let mut cmd = support::cadence_hooks();
        cmd.args(["session", "stop-check"])
            .env("CLAUDE_PROJECT_DIR", self.repo())
            .env("CADENCE_MARKER_DIR", self.path("markers"))
            .env("CADENCE_METRICS_DIR", self.path("metrics"))
            .env("HOME", self.path("home"))
            .env("STOP_CHECK_RUNS", self.path("runs"))
            // The suite itself can run inside a worker, or inside the very
            // check this hook started.
            .env_remove("FORGECTL_DRAIN_WORKER")
            .env_remove("FORGECTL_WORKER")
            .env_remove("FORGECTL_LEDGER")
            .env_remove("CADENCE_STOP_CHECK_RUNNING")
            .env_remove("CADENCE_STOP_CHECK_DEADLINE_MS");
        cmd
    }

    fn payload(&self, active: bool) -> Value {
        json!({
            "hook_event_name": "Stop",
            "session_id": "sess-1",
            "cwd": self.repo(),
            "stop_hook_active": active,
        })
    }

    fn stop_with(&self, env: &[(&str, &str)], payload: &Value) -> Output {
        self.start(env, payload)
            .wait_with_output()
            .expect("wait for cadence-hooks")
    }

    /// A stop whose hook is still running.
    fn start(&self, env: &[(&str, &str)], payload: &Value) -> Child {
        let mut cmd = self.command();
        for (key, value) in env {
            cmd.env(key, value);
        }
        // A suite run under nohup, or from a background job, has some of these
        // ignored, and the hook keeps an ignored signal ignored.
        // SAFETY: signal(2) is async-signal-safe and SIG_DFL is a valid disposition.
        unsafe {
            cmd.pre_exec(|| {
                for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                    libc::signal(signal, libc::SIG_DFL);
                }
                Ok(())
            });
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn cadence-hooks");
        let _ = child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.to_string().as_bytes());
        child
    }

    /// One worker's stop with the payload's `cwd` in `dir`.
    fn stop_in(&self, dir: &Path) -> Output {
        let mut payload = self.payload(false);
        payload["cwd"] = json!(dir);
        self.stop_with(&[WORKER], &payload)
    }

    /// One worker's stop. `active` is `stop_hook_active`.
    fn stop(&self, active: bool) -> Output {
        self.stop_with(&[WORKER], &self.payload(active))
    }

    /// The arguments of each run so far, one line per run.
    fn runs(&self) -> Vec<String> {
        std::fs::read_to_string(self.path("runs"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn record_path(&self) -> PathBuf {
        self.path("home/.local/state/cadence/stop-check.jsonl")
    }

    fn records(&self) -> Vec<Value> {
        std::fs::read_to_string(self.record_path())
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// The state files, wherever under the marker base they landed.
    fn state_files(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        for dir in std::fs::read_dir(self.path("markers")).unwrap().flatten() {
            for file in std::fs::read_dir(dir.path())
                .into_iter()
                .flatten()
                .flatten()
            {
                if file
                    .file_name()
                    .to_string_lossy()
                    .starts_with("stop-check-")
                {
                    found.push(file.path());
                }
            }
        }
        found
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn assert_silent(out: &Output) {
    assert_eq!(out.status.code(), Some(0), "{}", stderr(out));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert_eq!(stderr(out), "");
}

/// The stop went through with a message for the person watching.
fn system_message(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(0), "{}", stderr(out));
    let v: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {:?} {}", out.stdout, stderr(out)));
    assert_eq!(v.as_object().unwrap().len(), 1, "{v}");
    v["systemMessage"].as_str().unwrap().to_string()
}

/// The worker was sent back; returns what it was told.
fn sent_back(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(2), "{}", stderr(out));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    stderr(out)
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn a_passing_check_lets_the_worker_stop() {
    let w = World::new("echo fine");
    assert_silent(&w.stop(false));
    assert_eq!(w.runs(), ["run "]);
}

#[test]
fn a_failing_check_sends_the_worker_back_with_its_last_lines() {
    let w = World::new(
        "i=1; while [ $i -le 200 ]; do echo \"line $i\"; i=$((i+1)); done; echo broken >&2; exit 3",
    );
    let told = sent_back(&w.stop(false));
    let (headline, tail) = told.split_once('\n').unwrap();
    assert!(
        headline.contains("scripts/check.sh failed (exit status: 3)"),
        "{headline}"
    );
    assert!(headline.contains("attempt 1 of 3"), "{headline}");
    let tail: Vec<&str> = tail.lines().collect();
    assert_eq!(tail.len(), 80);
    assert_eq!(
        (tail[0], tail[78], tail[79]),
        ("line 122", "line 200", "broken")
    );
    assert!(!told.contains("/cadence:file-issue feedback"), "{told}");

    let state = w.state_files();
    assert_eq!(state.len(), 1);
    assert_eq!(mode(&state[0]), 0o600);
    assert!(w.records().is_empty());
}

#[test]
fn no_test_is_passed_to_the_script() {
    let w = World::new("exit 0");
    w.write_settings(r#"{"env":{"CADENCE_STOP_CHECK":"no-test"}}"#);
    w.commit();
    assert_silent(&w.stop(false));
    assert_eq!(w.runs(), ["run --no-test"]);
}

#[test]
fn the_check_runs_at_the_top_level_with_no_stdin() {
    let w = World::new("pwd -P; if read -r x; then echo \"read $x\"; else echo eof; fi; exit 1");
    let mut payload = w.payload(false);
    payload["cwd"] = json!(w.repo().join("scripts"));
    let told = sent_back(&w.stop_with(&[WORKER], &payload));
    let root = w.repo().canonicalize().unwrap();
    assert!(
        told.contains(&format!("\n{}\neof\n", root.display())),
        "{told}"
    );
}

#[test]
fn the_third_failure_in_a_row_is_recorded_and_lets_the_worker_stop() {
    let w = World::new("printf 'FAIL: \\033[31mclippy\\033[0m \\342\\200\\256x\\n'; exit 1");
    git_in(
        &w.repo(),
        &["remote", "add", "origin", "https://github.com/o/r.git"],
    );
    assert!(sent_back(&w.stop(false)).contains("attempt 1 of 3"));
    assert!(sent_back(&w.stop(true)).contains("attempt 2 of 3"));
    let message = system_message(&w.stop(true));
    assert!(message.contains("failed 3 times in a row"), "{message}");
    assert!(message.contains("stop-check.jsonl"), "{message}");

    let records = w.records();
    assert_eq!(records.len(), 1);
    let r = &records[0];
    assert_eq!(r["repo"], "o/r");
    assert_eq!(r["branch"], "main");
    assert_eq!(r["session_id"], "sess-1");
    assert_eq!(r["outcome"], "failed");
    assert_eq!(r["failures"], 3);
    assert_eq!(r["lines"], json!(["FAIL: clippy x"]));
    assert_eq!(mode(&w.record_path()), 0o600);
}

/// The worker cannot install a tool the machine lacks, so it is not sent back.
#[test]
fn a_check_missing_a_tool_is_recorded_and_lets_the_worker_stop() {
    let w = World::new("echo 'missing tool: lychee'; exit 69");
    let message = system_message(&w.stop(false));
    assert!(message.contains("tool it needs is missing"), "{message}");
    assert!(message.contains("result is unknown"), "{message}");
    let records = w.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["outcome"], "unavailable");
    assert_eq!(records[0]["failures"], 0);
    assert_eq!(records[0]["lines"], json!(["missing tool: lychee"]));

    assert_silent(&w.stop(false));
    assert_eq!(
        w.runs().len(),
        1,
        "the same clean commit is not checked again"
    );
}

/// Otherwise every later stop would run it three more times and report again.
#[test]
fn a_commit_given_up_on_is_not_checked_again() {
    let w = World::new("exit 1");
    sent_back(&w.stop(false));
    sent_back(&w.stop(true));
    system_message(&w.stop(true));
    assert_silent(&w.stop(false));
    assert_silent(&w.stop(true));
    assert_eq!((w.runs().len(), w.records().len()), (3, 1));

    std::fs::write(w.repo().join("f.txt"), "a try").unwrap();
    assert!(sent_back(&w.stop(false)).contains("attempt 1 of 3"));
    w.commit();
    assert!(sent_back(&w.stop(false)).contains("attempt 1 of 3"));
}

/// A stop that waits for its own background work is a pause.
#[test]
fn a_running_background_task_lets_the_stop_through_and_keeps_the_count() {
    let w = World::new("exit 1");
    sent_back(&w.stop(false));
    assert!(w.records().is_empty());
    let mut payload = w.payload(true);
    payload["background_tasks"] = json!([{
        "id": "task-001",
        "type": "subagent",
        "status": "running",
        "description": "review",
        "agent_type": "reviewer",
    }]);
    assert_silent(&w.stop_with(&[WORKER], &payload));
    assert_eq!(w.runs().len(), 1);
    let records = w.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["outcome"], "skipped");
    assert_eq!(records[0]["failures"], 1);

    payload["background_tasks"] = json!([]);
    let told = sent_back(&w.stop_with(&[WORKER], &payload));
    assert!(told.contains("attempt 2 of 3"), "{told}");
}

/// Nothing was skipped when the commit already passed, or the repo is not in.
#[test]
fn a_background_task_is_recorded_only_when_a_check_was_due() {
    let passed = World::new("exit 0");
    assert_silent(&passed.stop(false));
    let not_in = World::bare();
    not_in.write_check("exit 1");
    not_in.commit();
    for w in [passed, not_in] {
        let mut payload = w.payload(false);
        payload["background_tasks"] = json!([{"id": "task-001", "type": "shell"}]);
        assert_silent(&w.stop_with(&[WORKER], &payload));
        assert!(w.records().is_empty());
    }
}

#[test]
fn a_check_that_prints_nothing_says_how_to_run_it() {
    let told = sent_back(&World::new("exit 1").stop(false));
    assert!(told.contains("scripts/check.sh runs it by hand"), "{told}");
    assert!(told.trim_end().ends_with("It printed nothing."), "{told}");
}

/// A repo of its own at `dir`, opted in, whose check fails.
fn other_repo(dir: &Path) {
    for sub in [".claude", "scripts"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    init_repo(dir);
    let settings = r#"{"env":{"CADENCE_STOP_CHECK":"1"}}"#;
    std::fs::write(dir.join(".claude/settings.json"), settings).unwrap();
    let script = dir.join("scripts/check.sh");
    std::fs::write(&script, "#!/bin/sh\necho other repo\nexit 1\n").unwrap();
    set_mode(&script, 0o755);
    git_in(dir, &["add", "-A"]);
    git_in(dir, &["commit", "-q", "-m", "other"]);
}

#[test]
fn a_nested_clone_or_second_repo_cannot_stand_in_for_the_project() {
    // The project opted in: its own check runs, wherever the worker stopped.
    let w = World::new("echo project; exit 1");
    for dir in ["repo/vendor/x", "second"] {
        other_repo(&w.path(dir));
        let told = sent_back(&w.stop_in(&w.path(dir)));
        assert!(told.contains("\nproject\n"), "{dir}: {told}");
        assert!(!told.contains("other repo"), "{dir}: {told}");
    }

    // The project did not: nothing runs.
    let w = World::bare();
    w.write_check("exit 1");
    w.commit();
    for dir in ["repo/vendor/x", "second"] {
        other_repo(&w.path(dir));
        assert_silent(&w.stop_in(&w.path(dir)));
    }
}

/// Entering a worktree mid-session leaves `CLAUDE_PROJECT_DIR` where it was.
#[test]
fn a_linked_worktree_of_the_project_is_the_one_checked() {
    let w = World::new("pwd -P; exit 1");
    let linked = w.path("linked");
    let target = linked.to_str().unwrap();
    git_in(&w.repo(), &["worktree", "add", "-q", "-b", "side", target]);
    let linked = linked.canonicalize().unwrap();
    let told = sent_back(&w.stop_in(&linked.join("scripts")));
    assert!(
        told.contains(&format!("\n{}\n", linked.display())),
        "{told}"
    );

    // A directory that only points at the repo is not a worktree of it.
    let posing = w.path("posing");
    std::fs::create_dir_all(posing.join("scripts")).unwrap();
    std::fs::copy(linked.join(".git"), posing.join(".git")).unwrap();
    let told = sent_back(&w.stop_in(&posing));
    let root = w.repo().canonicalize().unwrap();
    assert!(told.contains(&format!("\n{}\n", root.display())), "{told}");

    // Nor is one whose `.git` is a symlink to a real worktree's.
    std::fs::remove_file(posing.join(".git")).unwrap();
    symlink(linked.join(".git"), posing.join(".git")).unwrap();
    let told = sent_back(&w.stop_in(&posing));
    assert!(told.contains(&format!("\n{}\n", root.display())), "{told}");
}

/// A pull request checked out in a worktree must not get its own script run.
#[test]
fn a_worktree_cannot_switch_the_check_on_or_off_for_itself() {
    let on = r#"{"env":{"CADENCE_STOP_CHECK":"1"}}"#;
    for (project, branch, runs) in [("{}", on, false), (on, "{}", true)] {
        let w = World::bare();
        w.write_check("pwd -P; exit 1");
        w.write_settings(project);
        w.commit();
        let linked = w.path("linked");
        let target = linked.to_str().unwrap();
        git_in(&w.repo(), &["worktree", "add", "-q", "-b", "side", target]);
        std::fs::write(linked.join(".claude/settings.json"), branch).unwrap();
        git_in(&linked, &["add", "-A"]);
        git_in(&linked, &["commit", "-q", "-m", "settings"]);

        let out = w.stop_in(&linked);
        if runs {
            let linked = linked.canonicalize().unwrap();
            let told = sent_back(&out);
            assert!(
                told.contains(&format!("\n{}\n", linked.display())),
                "{told}"
            );
        } else {
            assert_silent(&out);
            assert!(w.runs().is_empty());
        }
    }
}

/// Else a worker is graded on the primary checkout, or on a peer's branch.
#[test]
fn a_project_that_is_a_linked_worktree_is_always_the_one_checked() {
    let w = World::new("pwd -P; exit 1");
    let add = |name: &str| {
        let dir = w.path(name);
        let target = dir.to_str().unwrap();
        git_in(&w.repo(), &["worktree", "add", "-q", "-b", name, target]);
        dir.canonicalize().unwrap()
    };
    let (own, peer) = (add("own"), add("peer"));
    let project = [WORKER, ("CLAUDE_PROJECT_DIR", own.to_str().unwrap())];
    for elsewhere in [w.repo(), peer] {
        let mut payload = w.payload(false);
        payload["cwd"] = json!(elsewhere);
        let told = sent_back(&w.stop_with(&project, &payload));
        assert!(told.contains(&format!("\n{}\n", own.display())), "{told}");
        let headline = told.lines().next().unwrap();
        assert!(headline.contains("/own, attempt"), "{headline}");
    }
}

#[test]
fn without_a_project_dir_nothing_runs() {
    let w = World::new("exit 1");
    for project in ["", "repo"] {
        let env = [WORKER, ("CLAUDE_PROJECT_DIR", project)];
        let message = system_message(&w.stop_with(&env, &w.payload(false)));
        assert!(message.contains("CLAUDE_PROJECT_DIR"), "{message}");
    }
    assert!(w.runs().is_empty());
}

#[test]
fn a_fresh_stop_starts_a_new_count() {
    let w = World::new("exit 1");
    sent_back(&w.stop(false));
    sent_back(&w.stop(true));
    assert!(sent_back(&w.stop(false)).contains("attempt 1 of 3"));
    assert!(sent_back(&w.stop(true)).contains("attempt 2 of 3"));
    system_message(&w.stop(true));
}

/// A payload without the field must still reach the cap.
#[test]
fn a_missing_stop_hook_active_keeps_counting() {
    let w = World::new("exit 1");
    let mut payload = w.payload(false);
    payload.as_object_mut().unwrap().remove("stop_hook_active");
    sent_back(&w.stop_with(&[WORKER], &payload));
    sent_back(&w.stop_with(&[WORKER], &payload));
    system_message(&w.stop_with(&[WORKER], &payload));
}

#[test]
fn a_missing_script_is_silent() {
    let w = World::bare();
    w.write_settings(r#"{"env":{"CADENCE_STOP_CHECK":"1"}}"#);
    w.commit();
    assert_silent(&w.stop(false));
}

#[test]
fn an_uncommitted_script_does_not_run() {
    let w = World::bare();
    w.write_settings(r#"{"env":{"CADENCE_STOP_CHECK":"1"}}"#);
    w.commit();
    w.write_check("exit 1");
    for add in [&["status"][..], &["add", "-N", "."], &["add", "."]] {
        git_in(&w.repo(), add);
        let message = system_message(&w.stop(false));
        assert!(
            message.contains("scripts/check.sh is not committed"),
            "{message}"
        );
    }
    assert!(w.runs().is_empty());
}

#[test]
fn a_committed_script_missing_from_disk_is_named() {
    let w = World::new("exit 1");
    std::fs::remove_file(w.repo().join("scripts/check.sh")).unwrap();
    let message = system_message(&w.stop(false));
    assert!(
        message.contains("missing from the working tree"),
        "{message}"
    );
}

/// Fixing the script can be the worker's job, so its edit is what runs.
#[test]
fn an_uncommitted_edit_to_the_script_is_what_runs() {
    let w = World::new("exit 1");
    sent_back(&w.stop(false));
    w.write_check("exit 0");
    assert_silent(&w.stop(true));
    assert_eq!(w.runs().len(), 2);
}

#[test]
fn a_symlinked_script_does_not_run() {
    let w = World::new("exit 1");
    let script = w.repo().join("scripts/check.sh");
    std::fs::rename(&script, w.repo().join("scripts/real.sh")).unwrap();
    symlink("real.sh", &script).unwrap();
    w.commit();
    assert!(system_message(&w.stop(false)).contains("symlink"));
    assert!(w.runs().is_empty());
}

#[test]
fn a_script_reached_through_a_symlinked_directory_does_not_run() {
    let w = World::new("exit 1");
    let elsewhere = w.path("elsewhere");
    std::fs::rename(w.repo().join("scripts"), &elsewhere).unwrap();
    symlink(&elsewhere, w.repo().join("scripts")).unwrap();
    assert!(system_message(&w.stop(false)).contains("symlink"));
    assert!(w.runs().is_empty());
}

#[test]
fn a_repo_that_did_not_opt_in_is_silent() {
    let w = World::new("exit 1");
    w.write_settings(r#"{"env":{"OTHER":"1"}}"#);
    w.commit();
    // Neither the process environment nor the local settings file opts in.
    std::fs::write(
        w.repo().join(".claude/settings.local.json"),
        r#"{"env":{"CADENCE_STOP_CHECK":"1"}}"#,
    )
    .unwrap();
    assert_silent(&w.stop_with(&[WORKER, ("CADENCE_STOP_CHECK", "1")], &w.payload(false)));
    assert!(w.runs().is_empty());
}

#[test]
fn uncommitted_settings_neither_opt_in_nor_out() {
    let w = World::bare();
    w.write_check("exit 1");
    w.commit();
    w.write_settings(r#"{"env":{"CADENCE_STOP_CHECK":"1"}}"#);
    assert_silent(&w.stop(false));
    git_in(&w.repo(), &["add", "."]);
    assert_silent(&w.stop(false));
    assert!(w.runs().is_empty());

    w.commit();
    w.write_settings("{}");
    sent_back(&w.stop(false));
}

/// `HEAD` holds the link, not the file it reaches, so there is no opt-in.
#[test]
fn symlinked_settings_do_not_opt_in() {
    for linked in [".claude/settings.json", ".claude"] {
        let w = World::new("exit 1");
        let target = w.path("elsewhere");
        std::fs::rename(w.repo().join(linked), &target).unwrap();
        symlink(&target, w.repo().join(linked)).unwrap();
        w.commit();
        assert_silent(&w.stop(false));
        assert!(w.runs().is_empty(), "{linked}");
    }
}

#[test]
fn a_repo_with_no_commit_is_silent() {
    let w = World::bare();
    w.write_settings(r#"{"env":{"CADENCE_STOP_CHECK":"1"}}"#);
    w.write_check("exit 1");
    assert_silent(&w.stop(false));
}

#[test]
fn a_head_git_cannot_read_is_reported() {
    let w = World::new("exit 1");
    let head = w.repo().join(".git/HEAD");
    std::fs::write(head, format!("{}\n", "1".repeat(40))).unwrap();
    let message = system_message(&w.stop(false));
    assert!(message.contains("could not list"), "{message}");
    assert!(w.runs().is_empty());
}

#[test]
fn a_bad_opt_in_value_is_named() {
    let w = World::new("exit 1");
    w.write_settings(r#"{"env":{"CADENCE_STOP_CHECK":"always"}}"#);
    w.commit();
    assert!(system_message(&w.stop(false)).contains("\"always\""));
    assert!(w.runs().is_empty());
}

#[test]
fn a_session_with_no_worker_signal_is_silent() {
    let w = World::new("exit 1");
    let payload = w.payload(false);
    assert_silent(&w.stop_with(&[], &payload));
    assert_silent(&w.stop_with(&[("FORGECTL_DRAIN_WORKER", "0")], &payload));
    assert_silent(&w.stop_with(&[("FORGECTL_WORKER", "")], &payload));
    assert!(w.runs().is_empty());
    assert!(w.state_files().is_empty());
}

#[test]
fn each_worker_signal_runs_the_check() {
    for signal in [
        ("FORGECTL_DRAIN_WORKER", "1"),
        ("FORGECTL_WORKER", "w1"),
        ("CLAUDE_CODE_REMOTE", "true"),
    ] {
        let w = World::new("exit 1");
        sent_back(&w.stop_with(&[signal], &w.payload(false)));
    }
}

/// A check that itself runs this hook must not start the check again.
#[test]
fn the_check_does_not_run_inside_itself() {
    let w = World::new("exit 1");
    let env = [WORKER, ("CADENCE_STOP_CHECK_RUNNING", "1")];
    assert_silent(&w.stop_with(&env, &w.payload(false)));

    let w = World::new("echo \"nested=$CADENCE_STOP_CHECK_RUNNING\"; exit 1");
    assert!(sent_back(&w.stop(false)).contains("nested=1"));
}

#[test]
fn an_unusable_state_dir_lets_the_worker_stop() {
    let w = World::new("exit 1");
    // A file where the marker base should be, so no directory can be made.
    std::fs::remove_dir(w.path("markers")).unwrap();
    std::fs::write(w.path("markers"), "").unwrap();
    let message = system_message(&w.stop(false));
    assert!(
        message.contains(&*w.path("markers").to_string_lossy()),
        "{message}"
    );
}

/// The hook makes its state directory writable when it starts, so the check
/// turns it read-only, after the state was read and before it is written.
#[test]
fn a_state_file_that_cannot_be_written_lets_the_worker_stop() {
    let w = World::new("exit 1");
    sent_back(&w.stop(false));
    let dir = w.state_files()[0].parent().unwrap().to_path_buf();
    w.write_check(&format!("chmod 500 '{}'; exit 1", dir.display()));
    let out = w.stop(true);
    // Restored before any assertion, so the temp directory can be cleaned up.
    set_mode(&dir, 0o700);
    let message = system_message(&out);
    assert!(message.contains("cannot write its state file"), "{message}");
    assert!(message.contains(&*dir.to_string_lossy()), "{message}");
}

#[test]
fn an_unreadable_or_symlinked_state_file_lets_the_worker_stop() {
    let w = World::new("exit 1");
    sent_back(&w.stop(false));
    let state = w.state_files().remove(0);
    std::fs::write(&state, "junk").unwrap();
    assert!(system_message(&w.stop(true)).contains("cannot read its state file"));

    let target = w.path("target");
    let held = r#"{"failures":0,"settled_head":null}"#;
    std::fs::write(&target, held).unwrap();
    symlink(&target, &state).unwrap();
    assert!(system_message(&w.stop(true)).contains("cannot read its state file"));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), held);
    assert_eq!(w.runs().len(), 1, "only the first stop ran the check");

    // The bad file is gone, so the check is back on.
    assert!(sent_back(&w.stop(true)).contains("attempt 1 of 3"));
}

#[test]
fn a_symlinked_record_file_is_not_followed() {
    let w = World::new("exit 1");
    let target = w.path("target");
    std::fs::write(&target, "mine").unwrap();
    std::fs::create_dir_all(w.record_path().parent().unwrap()).unwrap();
    symlink(&target, w.record_path()).unwrap();
    sent_back(&w.stop(false));
    sent_back(&w.stop(true));
    let message = system_message(&w.stop(true));
    assert!(message.contains("could not be recorded in"), "{message}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "mine");
}

#[test]
fn a_hostile_session_id_names_no_file() {
    let w = World::new("exit 1");
    for id in [
        json!("../../escape"),
        json!("a/b"),
        json!(""),
        json!("a\u{202e}b"),
        json!(null),
    ] {
        let mut payload = w.payload(false);
        payload["session_id"] = id.clone();
        let message = system_message(&w.stop_with(&[WORKER], &payload));
        assert!(message.contains("session_id"), "{id}: {message}");
        assert!(!message.contains("escape"), "{message}");
    }
    assert!(w.state_files().is_empty());
    assert!(!w.path("escape").exists());
    assert!(w.runs().is_empty());
}

fn is_alive(pid: &str) -> bool {
    Command::new("kill")
        .args(["-0", pid])
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

fn assert_dies(pid: &str) {
    let until = Instant::now() + Duration::from_secs(5);
    while is_alive(pid) {
        assert!(Instant::now() < until, "process {pid} outlived the check");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_deadline_kills_the_check_and_what_it_started() {
    let w = World::new("sleep 120 & echo $! > \"$STOP_CHECK_RUNS.pid\"; echo started; wait");
    let env = [WORKER, ("CADENCE_STOP_CHECK_DEADLINE_MS", "1500")];
    let started = Instant::now();
    let message = system_message(&w.stop_with(&env, &w.payload(false)));
    assert!(started.elapsed() < Duration::from_secs(60));
    assert!(message.contains("did not finish in 1.5s"), "{message}");
    assert!(message.contains("result is unknown"), "{message}");
    assert!(!message.contains("red"), "{message}");
    let pid = std::fs::read_to_string(w.path("runs.pid")).unwrap();
    assert_dies(pid.trim());

    let records = w.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["outcome"], "timed out");
    assert_eq!(records[0]["failures"], 0);
    assert_eq!(records[0]["lines"], json!(["started"]));
}

/// The exit decides, whether or not a leftover process still holds the pipe.
#[test]
fn a_process_the_check_leaves_behind_is_killed_and_does_not_hold_up_the_verdict() {
    for output in ["", ">/dev/null 2>&1"] {
        let w = World::new(&format!(
            "sleep 120 {output} & echo $! > \"$STOP_CHECK_RUNS.pid\"; exit 0"
        ));
        let started = Instant::now();
        assert_silent(&w.stop(false));
        assert!(started.elapsed() < Duration::from_secs(60));
        let pid = std::fs::read_to_string(w.path("runs.pid")).unwrap();
        assert_dies(pid.trim());
    }
}

/// Killing the hook must not leave its check running with no deadline.
#[test]
fn a_signal_that_ends_the_hook_ends_the_check() {
    for (signal, code) in [("TERM", 143), ("INT", 130), ("HUP", 129)] {
        let w = World::new(
            "sleep 120 & echo $! > \"$STOP_CHECK_RUNS.tmp\"; \
             mv \"$STOP_CHECK_RUNS.tmp\" \"$STOP_CHECK_RUNS.pid\"; wait",
        );
        let mut hook = w.start(&[WORKER], &w.payload(false));
        let until = Instant::now() + Duration::from_secs(60);
        while !w.path("runs.pid").exists() {
            assert!(Instant::now() < until, "the check never started");
            std::thread::sleep(Duration::from_millis(20));
        }
        let pid = std::fs::read_to_string(w.path("runs.pid")).unwrap();
        assert!(is_alive(pid.trim()));
        let sent = Command::new("kill")
            .args([format!("-{signal}"), hook.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
        assert_eq!(hook.wait().unwrap().code(), Some(code), "{signal}");
        assert_dies(pid.trim());
    }
}

#[test]
fn a_flood_of_output_is_drained_and_bounded() {
    let w = World::new("yes 0123456789 | head -c 20000000; echo; echo last; exit 1");
    let told = sent_back(&w.stop(false));
    assert!(told.len() < 10_000, "{}", told.len());
    assert!(told.trim_end().ends_with("\nlast"), "{told}");
}

#[test]
fn a_secret_in_the_output_is_masked_everywhere() {
    // Built by concatenation, and not a real token.
    let token = ["gh", "p_", "aB3dE5gH7jK9mN1pQ2sT4vW6yZ8cF0hLaB3d"].concat();
    let w = World::new(&format!("printf 'got \\033[1m{token}\\033[0m\\n'; exit 1"));
    let told = sent_back(&w.stop(false));
    assert!(told.contains("got [redacted"), "{told}");
    assert!(!told.contains(&token), "{told}");
    assert!(!told.contains('\u{1b}'), "{told:?}");
    sent_back(&w.stop(true));
    system_message(&w.stop(true));
    let record = std::fs::read_to_string(w.record_path()).unwrap();
    assert!(record.contains("got [redacted"), "{record}");
    assert!(!record.contains(&token), "{record}");
}

#[test]
fn a_commit_that_passed_clean_is_not_checked_again() {
    let w = World::new("exit 0");
    assert_silent(&w.stop(false));
    assert_silent(&w.stop(false));
    assert_eq!(w.runs().len(), 1, "same commit, clean tree");

    std::fs::write(w.repo().join("f.txt"), "changed").unwrap();
    assert_silent(&w.stop(false));
    assert_eq!(w.runs().len(), 2, "an uncommitted change is checked");
    std::fs::write(w.repo().join("new.txt"), "new").unwrap();
    assert_silent(&w.stop(false));
    assert_eq!(w.runs().len(), 3, "so is an untracked file");

    w.commit();
    assert_silent(&w.stop(false));
    assert_eq!(w.runs().len(), 4, "and a new commit");
}

/// The broken commit was only ever checked with an uncommitted fix on top.
#[test]
fn a_pass_on_uncommitted_changes_does_not_vouch_for_the_commit() {
    let w = World::new("grep -q good f.txt");
    std::fs::write(w.repo().join("f.txt"), "good").unwrap();
    assert_silent(&w.stop(false));
    std::fs::write(w.repo().join("f.txt"), "x").unwrap();
    sent_back(&w.stop(false));
}

/// A `forgectl` on PATH that logs its arguments and exits with `code`.
fn stub_forgectl(w: &World, code: i32) -> String {
    let bin = w.path("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let stub = bin.join("forgectl");
    let log = w.path("mail");
    std::fs::write(
        &stub,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\nexit {code}\n",
            log.display()
        ),
    )
    .unwrap();
    set_mode(&stub, 0o755);
    format!("{}:{}", bin.display(), std::env::var("PATH").unwrap())
}

#[test]
fn the_coordinator_is_told_when_there_is_a_ledger() {
    for (code, expected) in [
        (0, "the coordinator was told"),
        (75, "the coordinator was told"),
        (2, "the coordinator was not told"),
    ] {
        let w = World::new("echo 'FAIL: fmt'; exit 1");
        let path = stub_forgectl(&w, code);
        let env = [
            WORKER,
            ("FORGECTL_LEDGER", "/ledger"),
            ("PATH", path.as_str()),
        ];
        sent_back(&w.stop_with(&env, &w.payload(false)));
        sent_back(&w.stop_with(&env, &w.payload(true)));
        assert!(!w.path("mail").exists());
        let message = system_message(&w.stop_with(&env, &w.payload(true)));
        assert!(message.contains(expected), "{code}: {message}");
        let mail = std::fs::read_to_string(w.path("mail")).unwrap();
        assert!(
            mail.starts_with("surface\nsend\ncoordinator\nstop-check: "),
            "{mail}"
        );
        assert!(mail.contains("FAIL: fmt"), "{mail}");
        assert_eq!(w.records().len(), 1, "recorded either way");
    }
}

#[test]
fn a_script_that_cannot_start_lets_the_worker_stop() {
    let w = World::new("exit 1");
    set_mode(&w.repo().join("scripts/check.sh"), 0o644);
    assert!(system_message(&w.stop(false)).contains("could not run scripts/check.sh"));
}
