//! The exit code of this repo's `scripts/check.sh`, which `session stop-check`
//! reads: 69 lets a worker stop, 1 sends it back. Every tool and step is a stub.

#![cfg(unix)]

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

const STEP_SCRIPTS: [&str; 6] = [
    "test-check.sh",
    "test-check-metrics-isolation.sh",
    "test-check-changelog-sections.sh",
    "test-prepare-release.sh",
    "check-changelog-sections.sh",
    "openspec.sh",
];

fn write_executable(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Runs the script with `tools` installed and nothing else. `cargo_fails` is the
/// cargo subcommand that fails, if any.
fn exit_code(tools: &[&str], cargo_fails: &str) -> (Option<i32>, String) {
    let tmp = tempfile::tempdir().unwrap();
    let (bin, scripts) = (tmp.path().join("bin"), tmp.path().join("repo/scripts"));
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&scripts).unwrap();
    let script = scripts.join("check.sh");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/check.sh"),
        &script,
    )
    .unwrap();
    for step in STEP_SCRIPTS.iter().chain(&["openspec-localize.sh"]) {
        write_executable(&scripts.join(step), "exit 0\n");
    }
    for util in ["bash", "dirname", "env", "xargs"] {
        let real = ["/bin", "/usr/bin"]
            .map(|dir| Path::new(dir).join(util))
            .into_iter()
            .find(|path| path.is_file())
            .unwrap_or_else(|| panic!("no {util} in /bin or /usr/bin"));
        symlink(real, bin.join(util)).unwrap();
    }
    for tool in tools {
        let body = if *tool == "cargo" {
            "#!/bin/sh\n[ \"$2\" = --version ] && exit 0\n[ \"$1\" != \"$CARGO_FAILS\" ]\n"
        } else {
            "#!/bin/sh\nexit 0\n"
        };
        write_executable(&bin.join(tool), body);
    }
    let out = Command::new("/bin/bash")
        .arg(&script)
        .env_clear()
        .env("PATH", &bin)
        .env("HOME", tmp.path())
        .env("CARGO_FAILS", cargo_fails)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    (
        out.status.code(),
        text + &String::from_utf8_lossy(&out.stderr),
    )
}

#[test]
fn a_missing_tool_exits_69_only_when_nothing_failed() {
    let all = ["cargo", "git", "python3", "node", "npm", "shasum"];
    let without = |tool: &str| -> Vec<&str> { all.into_iter().filter(|t| *t != tool).collect() };
    for (tools, cargo_fails, expected) in [
        (all.to_vec(), "", 0),
        (all.to_vec(), "clippy", 1),
        (without("node"), "", 69),
        (without("node"), "clippy", 1),
        (without("python3"), "", 69),
        (without("python3"), "test", 1),
        (without("cargo"), "", 69),
        (without("shasum"), "", 69),
    ] {
        let (code, output) = exit_code(&tools, cargo_fails);
        assert_eq!(
            code,
            Some(expected),
            "tools {tools:?}, failing cargo {cargo_fails:?}:\n{output}"
        );
    }
}
