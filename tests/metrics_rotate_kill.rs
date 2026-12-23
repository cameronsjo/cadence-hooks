//! `cadence-hooks metrics rotate` killed partway through its rollup write
//! (cameronsjo/cadence-hooks#1757).
#![cfg(unix)]

use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::Command;

const UUID: &str = "0f8b6a2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b";
const GROUPS: u64 = 200;

fn rotate_script(dir: &Path, script: &str) -> std::process::Output {
    Command::new("sh")
        .args(["-c", script, "sh", env!("CARGO_BIN_EXE_cadence-hooks")])
        .env("CADENCE_METRICS_DIR", dir)
        .env("CLAUDE_CONFIG_DIR", dir.join("config"))
        .env_remove("CADENCE_BYPASS")
        .env_remove("CADENCE_DISABLE")
        .env_remove("CADENCE_METRICS_MAX_BYTES")
        .output()
        .expect("sh runs")
}

/// Every count in the rollup, skipping lines a kill cut short.
fn rollup_total(dir: &Path) -> u64 {
    std::fs::read_to_string(dir.join("rollups/denials-daily.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|row| row["count"].as_u64())
        .sum()
}

/// A file-size limit kills the run (`SIGXFSZ`) once part of the rollup is on
/// disk. The retry must still count every archived row.
#[test]
fn a_kill_partway_through_the_rollup_write_loses_no_count() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::create_dir(dir.join("state")).unwrap();
    std::fs::write(dir.join("state/quarantine-2000-01-01.json"), "{}").unwrap();
    let segment = dir.join("denials.20200101T000000Z-000.jsonl");
    let rows: String = (0..GROUPS)
        .map(|i| {
            format!(
                "{{\"ts\":\"2020-01-01T00:00:00Z\",\"hook\":\"h{i}\",\"repo\":\"r\",\
                 \"decision\":\"deny\",\"sessionId\":\"{UUID}\"}}\n"
            )
        })
        .collect();
    std::fs::write(&segment, rows).unwrap();

    // 8 blocks is 4 or 8 KiB depending on the shell; the rollup is over 40 KiB.
    let killed = rotate_script(dir, r#"ulimit -c 0; ulimit -f 8; exec "$1" metrics rotate"#);
    assert_eq!(
        killed.status.signal(),
        Some(libc::SIGXFSZ),
        "expected the size limit to kill the run, found {killed:?}"
    );
    assert!(segment.is_file(), "the killed run archived nothing");

    let retry = rotate_script(dir, r#"exec "$1" metrics rotate"#);
    assert!(retry.status.success(), "{retry:?}");
    assert!(!segment.exists(), "the retry archived the segment");
    assert_eq!(rollup_total(dir), GROUPS, "one count per archived row");
}
