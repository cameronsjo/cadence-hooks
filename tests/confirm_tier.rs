//! The confirm tier end to end, through the real binary
//! (cameronsjo/cadence-hooks#1658): exit codes across separate processes, the
//! ledger row a pass writes, and two processes of one tool call agreeing.

mod support;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

/// The binary, sandboxed to `root` for markers and metrics.
fn cadence_hooks(root: &Path) -> Command {
    let mut cmd = support::cadence_hooks();
    cmd.env("CADENCE_MARKER_DIR", root.join("markers"));
    cmd.env("CADENCE_METRICS_DIR", root.join("metrics"));
    cmd
}

fn run(root: &Path, payload: &serde_json::Value) -> Output {
    run_hook(root, "guard-op-vault-scan", payload)
}

/// Run the `guardrails` hook `hook` on `payload`.
fn run_hook(root: &Path, hook: &str, payload: &serde_json::Value) -> Output {
    let mut child = cadence_hooks(root)
        .args(["guardrails", hook])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cadence-hooks");
    let body = payload.to_string();
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(body.as_bytes());
    }
    child.wait_with_output().expect("wait for cadence-hooks")
}

fn payload(command: &str, session: Option<&str>, call: &str) -> serde_json::Value {
    let mut p = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command },
        "tool_use_id": call,
        "cwd": "/",
    });
    if let Some(s) = session {
        p["session_id"] = serde_json::json!(s);
    }
    p
}

fn bypass_rows(root: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(root.join("metrics").join("bypasses.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn second_attempt_passes_once_and_writes_a_confirmed_row() {
    let root = tempfile::tempdir().unwrap();
    let first = run(
        root.path(),
        &payload(
            "op item list | grep api",
            Some("00000000-0000-4000-8000-000000000001"),
            "t1",
        ),
    );
    assert_eq!(first.status.code(), Some(2), "{}", stderr(&first));
    assert!(
        stderr(&first).contains("Are you sure?"),
        "{}",
        stderr(&first)
    );
    assert!(bypass_rows(root.path()).is_empty());

    let second = run(
        root.path(),
        &payload(
            "op item list | grep api",
            Some("00000000-0000-4000-8000-000000000001"),
            "t2",
        ),
    );
    assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
    let rows = bypass_rows(root.path());
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert_eq!(row["event"], "used");
    assert_eq!(row["kind"], "confirmed");
    assert_eq!(row["mechanism"], "confirm-retry");
    assert_eq!(row["hook"], "guard-op-vault-scan");
    assert_eq!(row["sessionId"], "00000000-0000-4000-8000-000000000001");
    // Ledger privacy: no command text.
    assert!(!row.to_string().contains("op item"), "{row}");

    // Single use: the identical command blocks again.
    let third = run(
        root.path(),
        &payload(
            "op item list | grep api",
            Some("00000000-0000-4000-8000-000000000001"),
            "t3",
        ),
    );
    assert_eq!(third.status.code(), Some(2));
}

#[test]
fn two_processes_of_one_call_agree() {
    // `guard-op-vault-scan` is wired twice under one matcher; a command that
    // matches both `if:` filters spawns it twice per tool call.
    let root = tempfile::tempdir().unwrap();
    let cmd = "op item list && op vault list";
    for _ in 0..2 {
        let out = run(
            root.path(),
            &payload(cmd, Some("00000000-0000-4000-8000-000000000002"), "t1"),
        );
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    }
    for _ in 0..2 {
        let out = run(
            root.path(),
            &payload(cmd, Some("00000000-0000-4000-8000-000000000002"), "t2"),
        );
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    }
    // One confirmation, one ledger row, however many processes ran.
    let rows = bypass_rows(root.path());
    assert_eq!(rows.len(), 1, "{rows:?}");
}

#[test]
fn two_concurrent_processes_of_one_call_write_one_row() {
    // Both processes of the passing call start together, so both can read the
    // `pending` marker before either rewrites it. Each must still allow, and
    // only one may record the confirmation. The race is not forced here; the
    // deterministic pin is `two_siblings_that_both_read_pending_record_one_pass`
    // in core. With the claim replaced by the earlier marker-only dedupe, this
    // test went red (three rows after two confirmations), so 20 rounds do
    // reach the race.
    const ROUNDS: usize = 20;
    let root = tempfile::tempdir().unwrap();
    let cmd = "op item list";
    for round in 0..ROUNDS {
        let blocked = format!("arm-{round}");
        let out = run(
            root.path(),
            &payload(cmd, Some("00000000-0000-4000-8000-000000000003"), &blocked),
        );
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        let passing = format!("pass-{round}");
        let body = payload(cmd, Some("00000000-0000-4000-8000-000000000003"), &passing).to_string();
        let mut children: Vec<_> = (0..2)
            .map(|_| {
                cadence_hooks(root.path())
                    .args(["guardrails", "guard-op-vault-scan"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("spawn cadence-hooks")
            })
            .collect();
        // Feed both before waiting on either, so they decide side by side.
        for child in &mut children {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(body.as_bytes());
            }
        }
        let outs: Vec<Output> = children
            .into_iter()
            .map(|child| child.wait_with_output().expect("wait for cadence-hooks"))
            .collect();
        for out in &outs {
            assert_eq!(out.status.code(), Some(0), "round {round}: {}", stderr(out));
        }
        let rows = bypass_rows(root.path());
        assert_eq!(rows.len(), round + 1, "round {round}: {rows:?}");
    }
}

#[test]
fn container_removal_confirms_once_through_the_binary() {
    // guard-container-rm (cameronsjo/cadence-hooks#1661): the command text is
    // judged, nothing runs.
    let root = tempfile::tempdir().unwrap();
    let hook = "guard-container-rm";
    let cmd = "docker rm -f web";
    let first = run_hook(
        root.path(),
        hook,
        &payload(cmd, Some("00000000-0000-4000-8000-000000000004"), "t1"),
    );
    assert_eq!(first.status.code(), Some(2), "{}", stderr(&first));
    let msg = stderr(&first);
    assert!(msg.contains("removes `web`"), "{msg}");
    assert!(msg.contains("Are you sure?"), "{msg}");

    // A different command is a new first attempt.
    let other = run_hook(
        root.path(),
        hook,
        &payload(
            "docker rm -f db",
            Some("00000000-0000-4000-8000-000000000004"),
            "t2",
        ),
    );
    assert_eq!(other.status.code(), Some(2), "{}", stderr(&other));

    let second = run_hook(
        root.path(),
        hook,
        &payload(cmd, Some("00000000-0000-4000-8000-000000000004"), "t3"),
    );
    assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
    let rows = bypass_rows(root.path());
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["kind"], "confirmed");
    assert_eq!(rows[0]["hook"], hook);
    assert!(!rows[0].to_string().contains("docker"), "{}", rows[0]);

    let third = run_hook(
        root.path(),
        hook,
        &payload(cmd, Some("00000000-0000-4000-8000-000000000004"), "t4"),
    );
    assert_eq!(third.status.code(), Some(2));

    // Everything else Docker does passes silently.
    let ps = run_hook(
        root.path(),
        hook,
        &payload(
            "docker ps -a",
            Some("00000000-0000-4000-8000-000000000004"),
            "t5",
        ),
    );
    assert_eq!(ps.status.code(), Some(0), "{}", stderr(&ps));
    assert!(ps.stdout.is_empty() && ps.stderr.is_empty());
}

#[test]
fn no_session_id_never_passes_and_says_so() {
    let root = tempfile::tempdir().unwrap();
    for call in ["t1", "t2", "t3"] {
        let out = run(root.path(), &payload("op item list", None, call));
        assert_eq!(out.status.code(), Some(2));
        assert!(
            stderr(&out).contains("A second attempt will be blocked too"),
            "{}",
            stderr(&out)
        );
    }
}

/// A checkout whose origin is `github.com/o/r`, and a `forgectl` stub on
/// `PATH` that answers `events state` with `snapshot` (`{polled}` is replaced
/// by the stub's own clock, so the snapshot is fresh).
#[cfg(unix)]
fn merge_fixture(root: &Path, snapshot: &str) -> (std::path::PathBuf, String) {
    use std::os::unix::fs::PermissionsExt;
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    for args in [
        vec!["init", "-q"],
        vec!["remote", "add", "origin", "https://github.com/o/r.git"],
    ] {
        let ok = Command::new("git")
            .args(&args)
            .current_dir(&repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .expect("git");
        assert!(ok.success());
    }
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let stub = bin.join("forgectl");
    let body = snapshot.replace("{polled}", "$(date -u +%Y-%m-%dT%H:%M:%SZ)");
    std::fs::write(&stub, format!("#!/bin/sh\ncat <<JSON\n{body}\nJSON\n")).unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:/usr/bin:/bin", bin.display());
    (repo, path)
}

#[cfg(unix)]
fn run_merge(root: &Path, repo: &Path, path: &str, command: &str, call: &str) -> Output {
    let mut p = payload(command, Some("00000000-0000-4000-8000-000000000005"), call);
    p["cwd"] = serde_json::json!(repo);
    let mut child = cadence_hooks(root)
        .args(["guardrails", "guard-gh-merge"])
        .env("PATH", path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cadence-hooks");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(p.to_string().as_bytes());
    }
    child.wait_with_output().expect("wait for cadence-hooks")
}

#[cfg(unix)]
const RED_SNAPSHOT: &str = r#"{"repo":"o/r","number":7,"state":"OPEN","draft":false,"head":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","checks":"FAILURE","review":{"at_head":1,"stale":0,"crit":0,"imp":0},"citl":false,"merge_methods":["merge"],"polled_at":"{polled}"}"#;

#[cfg(unix)]
#[test]
fn a_merge_on_red_checks_confirms_once_through_the_binary() {
    let root = tempfile::tempdir().unwrap();
    let (repo, path) = merge_fixture(root.path(), RED_SNAPSHOT);
    let cmd = "gh pr merge 7 --merge";

    let first = run_merge(root.path(), &repo, &path, cmd, "m1");
    assert_eq!(first.status.code(), Some(2), "{}", stderr(&first));
    let msg = stderr(&first);
    assert!(msg.contains("o/r#7"), "{msg}");
    assert!(msg.contains("checks at the head are FAILURE"), "{msg}");

    let second = run_merge(root.path(), &repo, &path, cmd, "m2");
    assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
    let rows = bypass_rows(root.path());
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["kind"], "confirmed");
    assert_eq!(rows[0]["hook"], "guard-gh-merge");

    // `--auto` leaves the wait to GitHub: no block.
    let auto = run_merge(
        root.path(),
        &repo,
        &path,
        "gh pr merge 7 --auto --merge",
        "m3",
    );
    assert_eq!(auto.status.code(), Some(0), "{}", stderr(&auto));
}

/// The REST call behind `gh pr merge` meets the same gate, and its repo comes
/// from the endpoint: the checkout here is `o/r`, and so is the snapshot.
#[cfg(unix)]
#[test]
fn a_rest_merge_on_red_checks_confirms_once_through_the_binary() {
    let root = tempfile::tempdir().unwrap();
    let (repo, path) = merge_fixture(root.path(), RED_SNAPSHOT);
    let cmd = "gh api -X PUT repos/o/r/pulls/7/merge -f merge_method=merge";

    let first = run_merge(root.path(), &repo, &path, cmd, "a1");
    assert_eq!(first.status.code(), Some(2), "{}", stderr(&first));
    let msg = stderr(&first);
    assert!(msg.contains("o/r#7"), "{msg}");
    assert!(msg.contains("checks at the head are FAILURE"), "{msg}");

    let second = run_merge(root.path(), &repo, &path, cmd, "a2");
    assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));

    // gh fills its own placeholders from the checkout's origin.
    let placeholder = "gh api -X PUT 'repos/{owner}/{repo}/pulls/7/merge'";
    let out = run_merge(root.path(), &repo, &path, placeholder, "a3");
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));

    // A stale head is named, whatever the checks say.
    let moved =
        "gh api -X PUT repos/o/r/pulls/7/merge -f sha=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let out = run_merge(root.path(), &repo, &path, moved, "a4");
    assert!(stderr(&out).contains("the head moved"), "{}", stderr(&out));

    // Reading whether a PR is merged is not a merge.
    let read = "gh api repos/o/r/pulls/7/merge";
    let out = run_merge(root.path(), &repo, &path, read, "a5");
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(out.stdout.is_empty(), "{out:?}");
}

#[cfg(unix)]
#[test]
fn a_stale_snapshot_nudges_and_allows() {
    let root = tempfile::tempdir().unwrap();
    let stale = RED_SNAPSHOT.replace("{polled}", "2020-01-01T00:00:00Z");
    let (repo, path) = merge_fixture(root.path(), &stale);
    let out = run_merge(root.path(), &repo, &path, "gh pr merge 7 --merge", "s1");
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let all = format!("{}{}", String::from_utf8_lossy(&out.stdout), stderr(&out));
    assert!(all.contains("forgectl events poll"), "{all}");
}

/// forgectl sums `imp` over every marker at the head, so the guard asks GitHub
/// which one is each reviewer's newest.
#[cfg(unix)]
#[test]
fn an_important_finding_blocks_a_merge_until_its_reviewer_clears_it() {
    use std::os::unix::fs::PermissionsExt;
    let snapshot = RED_SNAPSHOT
        .replace("FAILURE", "SUCCESS")
        .replace(r#""at_head":1"#, r#""at_head":2"#)
        .replace(r#""imp":0"#, r#""imp":1"#);
    let head = "a".repeat(40);
    let review = |seat: &str, imp: u32| {
        serde_json::json!({
            "databaseId": 1, "author": {"login": "op", "databaseId": 1}, "state": "COMMENTED",
            "commit": {"oid": head}, "viewerDidAuthor": true,
            "body": format!("<!-- cadence-review: {seat} head={head} crit=0 imp={imp} -->"),
        })
    };
    for (reviews, code) in [
        (
            Some([review("security-reviewer", 1), review("pr-reviewer", 0)]),
            2,
        ),
        (
            Some([
                review("security-reviewer", 1),
                review("security-reviewer", 0),
            ]),
            0,
        ),
        (None, 0),
    ] {
        let root = tempfile::tempdir().unwrap();
        let (repo, path) = merge_fixture(root.path(), &snapshot);
        let script = match &reviews {
            Some(nodes) => {
                let answer = serde_json::json!({"data": {"repository": {"pullRequest": {
                    "headRefOid": head, "author": {"login": "op"},
                    "commits": {"nodes": [{"commit": {"oid": head}}]},
                    "reviews": {"nodes": nodes},
                }}}});
                format!("#!/bin/sh\ncat <<'JSON'\n{answer}\nJSON\n")
            }
            None => "#!/bin/sh\nexit 1\n".to_string(),
        };
        let gh = root.path().join("bin/gh");
        std::fs::write(&gh, script).unwrap();
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();

        let out = run_merge(root.path(), &repo, &path, "gh pr merge 7 --merge", "i1");
        assert_eq!(out.status.code(), Some(code), "{}", stderr(&out));
        let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), stderr(&out));
        match (code, reviews.is_some()) {
            (2, _) => assert!(said.contains("open important findings"), "{said}"),
            (_, true) => assert_eq!(said.trim(), ""),
            (_, false) => assert!(said.contains("could not be matched"), "{said}"),
        }
    }
}
