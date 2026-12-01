//! `metrics cat` reads the legacy `<config>/metrics` root before the new
//! `<config>/cadence/metrics` one, so the first write to the new root no
//! longer hides older history (cadence-hooks#1735).

mod support;

use support::cadence_hooks;

fn cat(config: &std::path::Path, args: &[&str]) -> (String, i32) {
    let out = cadence_hooks()
        .env("CLAUDE_CONFIG_DIR", config)
        .args(["metrics", "cat"])
        .args(args)
        .output()
        .expect("run metrics cat");
    (
        String::from_utf8(out.stdout).unwrap(),
        out.status.code().unwrap_or(-1),
    )
}

#[test]
fn legacy_rows_print_before_the_new_roots_rows() {
    let tmp = tempfile::tempdir().unwrap();
    let legacy = tmp.path().join("metrics");
    let new_root = tmp.path().join("cadence").join("metrics");
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::create_dir_all(&new_root).unwrap();
    std::fs::write(
        legacy.join("commits.20261101T000000Z-000.jsonl"),
        "{\"ts\":\"2026-11-01T00:00:00Z\",\"n\":1}\n",
    )
    .unwrap();
    std::fs::write(
        legacy.join("commits.jsonl"),
        "{\"ts\":\"2026-11-20T00:00:00Z\",\"n\":2}\n",
    )
    .unwrap();
    std::fs::write(
        new_root.join("commits.jsonl"),
        "{\"ts\":\"2026-11-25T00:00:00Z\",\"n\":3}\n",
    )
    .unwrap();

    let (all, code) = cat(tmp.path(), &["commits"]);
    assert_eq!(code, 0);
    let ns: Vec<&str> = all.lines().map(|l| &l[l.len() - 2..l.len() - 1]).collect();
    assert_eq!(
        ns,
        ["1", "2", "3"],
        "legacy segment, legacy live, then the new root: {all}"
    );

    let (recent, code) = cat(tmp.path(), &["commits", "--since", "2026-11-15"]);
    assert_eq!(code, 0);
    assert_eq!(
        recent.lines().count(),
        2,
        "--since applies to both roots: {recent}"
    );
}

#[test]
fn an_override_reads_only_its_own_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let legacy = tmp.path().join("metrics");
    let over = tmp.path().join("over");
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::create_dir_all(tmp.path().join("cadence").join("metrics")).unwrap();
    std::fs::create_dir_all(&over).unwrap();
    std::fs::write(legacy.join("commits.jsonl"), "{\"n\":1}\n").unwrap();
    std::fs::write(over.join("commits.jsonl"), "{\"n\":9}\n").unwrap();
    let out = cadence_hooks()
        .env("CLAUDE_CONFIG_DIR", tmp.path())
        .env("CADENCE_METRICS_DIR", &over)
        .args(["metrics", "cat", "commits"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "{\"n\":9}\n");
}
