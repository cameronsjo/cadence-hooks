//! `guardrails warn-post-provenance` through the real binary, with a fake `gh`
//! on `PATH` (cameronsjo/cadence-hooks#1966).

#![cfg(unix)]

mod support;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;

const LINES: &str = "Session-Id: 8af8d1e7-b3c0\nModel: m\nHarness: h\nMachine: 0123456789ab";

/// A scratch dir whose `bin/gh` runs `script` and logs each call to `calls`.
fn scratch(script: &str) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let gh = bin.join("gh");
    let calls = tmp.path().join("calls");
    std::fs::write(
        &gh,
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\n{script}\n",
            calls.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
    tmp
}

fn calls(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("calls")).unwrap_or_default()
}

/// The nudge text for `command`, or `None`. Every run must exit 0.
fn nudge(dir: &Path, command: &str) -> Option<String> {
    let payload = serde_json::json!({
        "session_id": "new-session-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "cwd": dir,
    });
    let mut child = support::cadence_hooks()
        .args(["guardrails", "warn-post-provenance"])
        .env(
            "PATH",
            format!(
                "{}:{}",
                dir.join("bin").display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .env("CADENCE_METRICS_DIR", dir.join("metrics"))
        .env("CADENCE_ALLOWED_OWNERS", "acme")
        .env_remove("CADENCE_ALLOWED_REPOS")
        .env_remove("GH_REPO")
        .env_remove("GH_HOST")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{command}: {out:?}");
    if out.stdout.is_empty() {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let output = &value["hookSpecificOutput"];
    assert!(output["permissionDecision"].is_null(), "{value}");
    Some(output["additionalContext"].as_str().unwrap().to_string())
}

#[test]
fn an_issue_with_bare_lines_gets_the_hidden_block_without_asking_github() {
    let tmp = scratch("exit 1");
    std::fs::write(tmp.path().join("b.md"), format!("Goal\n\n{LINES}\n")).unwrap();
    for command in [
        format!("gh issue create -R acme/app -t t --body 'Goal\n\n{LINES}'"),
        format!(
            "gh issue create -R acme/app -t t --body \"$(cat <<'EOF'\nGoal\n\n{LINES}\nEOF\n)\""
        ),
        "gh issue edit 4 -R acme/app --body-file b.md".to_string(),
        "gh issue create -R acme/app -t t --body \"$(cat b.md)\"".to_string(),
        format!(
            "cat > new.md <<'EOF'\nGoal\n\n{LINES}\nEOF\ngh issue create -R acme/app -t t -F new.md"
        ),
        format!("gh issue create -R acme/app -t t -F - <<'EOF'\nGoal\n\n{LINES}\nEOF"),
        format!("gh issue edit 4 -R acme/app --body-file - <<EOF\nGoal\n\n{LINES}\nEOF"),
        "gh api repos/acme/app/issues -f title=t -F body=@b.md".to_string(),
        format!("git status && gh issue create -R acme/app -t t -b '>>> Provenance\n\n{LINES}'"),
    ] {
        let text = nudge(tmp.path(), &command).unwrap_or_else(|| panic!("silent: {command}"));
        assert!(
            text.contains("<!-- provenance\nSession-Id: new-session-1\n"),
            "{text}"
        );
        assert!(text.contains("\n-->"), "{text}");
    }
    assert_eq!(calls(tmp.path()), "");
}

#[test]
fn right_bodies_and_unowned_repos_are_silent() {
    let tmp = scratch("echo COMMIT_MESSAGES");
    for command in [
        format!("gh issue create -R acme/app -t t -b 'Goal\n\n<!-- provenance\n{LINES}\n-->'"),
        "gh issue create -R acme/app -t t -b Goal".to_string(),
        format!("gh issue create -R other/app -t t -b '{LINES}'"),
        format!("gh pr create -R other/app -t t -b '{LINES}'"),
        format!("gh issue comment 4 -R acme/app -b '{LINES}'"),
        format!("git commit -m 'fix: x\n\n{LINES}'"),
        "gh issue create -R acme/app -t t -F missing.md".to_string(),
        // Standard input that is not a literal heredoc on the gh command.
        format!("cat <<'EOF' | gh issue create -R acme/app -t t -F -\n{LINES}\nEOF"),
        format!("gh issue create -R acme/app -t t -F - <<EOF\n{LINES}\n$MORE\nEOF"),
        format!(
            "gh issue create -R acme/app -t t -F - <<'EOF'\n<!-- provenance\n{LINES}\n-->\nEOF"
        ),
        // Another host or repo than the one the flags read as.
        format!("GH_HOST=ghe.corp gh api repos/acme/app/pulls -f title=t -f body='{LINES}'"),
        format!("gh api --hostname ghe.corp repos/acme/app/pulls -f body='{LINES}'"),
        format!("gh api https://ghe.corp/api/v3/repos/acme/app/pulls -f body='{LINES}'"),
        format!("GH_REPO=acme/app gh issue create -t t -b '{LINES}'"),
        // No repo named and no checkout to read one from.
        format!("gh issue create -t t -b '{LINES}'"),
    ] {
        assert_eq!(nudge(tmp.path(), &command), None, "{command}");
    }
    assert_eq!(calls(tmp.path()), "");
}

#[test]
fn a_pr_follows_the_repos_squash_setting() {
    let bare = format!("gh pr create -R acme/app -t t -b 'Goal\n\n{LINES}'");
    let linear = format!("gh pr edit 3 -R acme/app -b '>>> Provenance\n\n{LINES}'");

    let messages = scratch("echo COMMIT_MESSAGES");
    let text = nudge(messages.path(), &bare).expect("nudges");
    assert!(text.contains("<!-- provenance\nSession-Id: new-session-1"));
    assert_eq!(
        calls(messages.path()),
        "api repos/acme/app --jq .squash_merge_commit_message\n"
    );

    let pr_body = scratch("echo PR_BODY");
    assert_eq!(nudge(pr_body.path(), &bare), None);
    let text = nudge(pr_body.path(), &linear).expect("nudges");
    assert!(
        text.contains("bare lines") && !text.contains("<!--"),
        "{text}"
    );

    let stdin = format!("gh pr create -R acme/app -t t --body-file - <<'EOF'\n{LINES}\nEOF");
    assert!(nudge(messages.path(), &stdin).is_some());

    let offline = scratch("exit 1");
    assert_eq!(nudge(offline.path(), &bare), None);
    assert!(nudge(offline.path(), &linear).is_some());
}

/// With no `-R`, the checkout's `origin` is judged, unless gh may post to a
/// fork's parent.
#[test]
fn the_checkout_names_the_repo_unless_it_is_a_fork() {
    let tmp = scratch("exit 1");
    let git = |args: &[&str]| {
        let ok = std::process::Command::new("git")
            .args(args)
            .current_dir(tmp.path())
            .status()
            .unwrap()
            .success();
        assert!(ok, "{args:?}");
    };
    git(&["init", "-q"]);
    git(&["remote", "add", "origin", "https://github.com/acme/app.git"]);
    let command = format!("gh issue create -t t -b '{LINES}'");
    assert!(nudge(tmp.path(), &command).is_some());

    git(&[
        "remote",
        "add",
        "upstream",
        "https://github.com/canon/app.git",
    ]);
    assert_eq!(nudge(tmp.path(), &command), None);

    git(&[
        "config",
        "remote.origin.url",
        "https://github.com/other/app.git",
    ]);
    git(&["remote", "remove", "upstream"]);
    assert_eq!(nudge(tmp.path(), &command), None);
    assert_eq!(calls(tmp.path()), "");
}

/// `PATCH issues/N` edits a PR's body too, so GitHub says which N is.
#[test]
fn a_numbered_rest_edit_is_judged_by_what_the_number_is() {
    let bare = format!("gh api -X PATCH repos/acme/app/issues/7 -f body='{LINES}'");
    let linear = bare.replace("Session-Id", ">>> Provenance\nSession-Id");
    let answers = |is_pr: &str| {
        scratch(&format!(
            "case \"$2\" in */issues/7) echo {is_pr};; *) echo PR_BODY;; esac"
        ))
    };

    let issue = answers("false");
    for command in [&bare, &linear] {
        let text = nudge(issue.path(), command).expect("nudges");
        assert!(text.contains("<!-- provenance"), "{text}");
    }
    let pr = answers("true");
    assert_eq!(nudge(pr.path(), &bare), None);
    let text = nudge(pr.path(), &linear).expect("nudges");
    assert!(text.contains("bare lines"), "{text}");
}
