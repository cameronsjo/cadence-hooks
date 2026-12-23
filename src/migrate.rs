//! `cadence-hooks migrate-config` — convert a repo's legacy per-guard config
//! files into the single namespaced `.claude/cadence.json` (cadence-hooks#153).
//!
//! The unified loader is a hard cut: once installed, only `cadence.json` is
//! read. This subcommand converts a repo in one step — it merges the legacy
//! `.claude/redaction.json` and `.claude/terminology.json` into `cadence.json`
//! under their `redaction` / `terminology` sections, then renames each consumed
//! legacy file to `*.json.migrated` (reversible, leaves a breadcrumb) rather
//! than deleting it.
//!
//! Safety properties:
//! - **Never clobbers.** A section already present in `cadence.json` (a
//!   hand-authored file, or a prior partial run) is left untouched and its
//!   legacy file is NOT renamed — the user reconciles the conflict.
//! - **Idempotent.** After a successful run the legacy files are renamed away,
//!   so a re-run finds nothing to do and reports a no-op.
//! - **Preserves unknown keys.** Existing top-level keys (`version`, a
//!   hand-authored `nudges`, #216) survive the merge — only the two sections
//!   are written.
//! - **Fails loudly on a non-object `cadence.json`.** Rather than destroy
//!   unexpected content, it errors and exits non-zero.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use cadence_hooks_core::paths::{find_git_root, read_untrusted_config};

/// The legacy per-guard config files and the `cadence.json` section each maps
/// to. Order is stable so the summary reads deterministically.
const LEGACY_SECTIONS: &[(&str, &str)] = &[
    ("terminology", "terminology.json"),
    ("redaction", "redaction.json"),
];

/// Why a section was not written during a migration.
#[derive(Debug, PartialEq, Eq)]
enum SkipReason {
    /// No legacy file for this section (nothing to migrate).
    NoLegacy,
    /// `cadence.json` already carries this section — left untouched.
    AlreadyPresent,
    /// The legacy file was unreadable or not valid JSON.
    Unreadable,
}

/// What a migration did, for the summary and for tests.
#[derive(Debug, Default)]
struct MigrateReport {
    /// Sections written into `cadence.json`, in `LEGACY_SECTIONS` order.
    written: Vec<&'static str>,
    /// Sections not written, with why.
    skipped: Vec<(&'static str, SkipReason)>,
    /// Legacy files renamed to `*.json.migrated`.
    renamed: Vec<PathBuf>,
    /// Legacy files whose section WAS written but whose rename then failed,
    /// with the error. Reported beside what succeeded rather than replacing it
    /// (cameronsjo/cadence-hooks#314): `cadence.json` already carries these
    /// sections, so a re-run skips them and never retries the rename.
    rename_failures: Vec<(PathBuf, String)>,
}

impl MigrateReport {
    /// True when the migration changed nothing on disk.
    fn is_noop(&self) -> bool {
        self.written.is_empty() && self.renamed.is_empty()
    }

    /// Legacy files found but not migrated: every skip except "no legacy
    /// file". Each one is a file the unified loader does not read.
    fn left_in_place(&self) -> usize {
        self.skipped
            .iter()
            .filter(|(_, reason)| !matches!(reason, SkipReason::NoLegacy))
            .count()
    }

    /// The closing summary line, without color. "No legacy config found" only
    /// when no legacy file was there at all: a skipped file is legacy config
    /// that is not in effect (cameronsjo/cadence-hooks#1934).
    fn summary(&self, claude_dir: &Path) -> String {
        let left = self.left_in_place();
        if self.is_noop() && left == 0 {
            return format!(
                "migrate-config: nothing to migrate — no legacy config found under {}",
                claude_dir.display()
            );
        }
        let mut line = format!(
            "migrate-config: {} section(s) written, {} legacy file(s) renamed",
            self.written.len(),
            self.renamed.len()
        );
        if left > 0 {
            line.push_str(&format!(
                ", {left} legacy file(s) skipped and left in place — they are not read until migrated"
            ));
        }
        line
    }

    /// 1 when a rename failed or a legacy file could not be read (its
    /// settings are not in effect and a re-run will not fix it), else 0.
    fn exit_code(&self) -> u8 {
        let unreadable = self
            .skipped
            .iter()
            .any(|(_, reason)| matches!(reason, SkipReason::Unreadable));
        u8::from(unreadable || !self.rename_failures.is_empty())
    }
}

/// Merge legacy config files under `claude_dir` into `claude_dir/cadence.json`.
///
/// Pure of process state (operates on the passed directory), so tests drive it
/// against a tempdir. Returns the report, or an error string when the existing
/// `cadence.json` is not a JSON object (the one case we refuse to proceed on,
/// to avoid destroying unexpected content) or the write fails. A rename that
/// fails after the write is not an `Err`: it lands in
/// [`MigrateReport::rename_failures`] so the caller can still report what the
/// run did.
fn migrate_claude_dir(claude_dir: &Path) -> Result<MigrateReport, String> {
    let cadence_path = claude_dir.join("cadence.json");

    // Load the existing cadence.json into a mutable object, or start a fresh
    // one with the version envelope. A present-but-non-object file is a hard
    // stop — we never overwrite content we don't understand.
    let mut root_obj = match read_untrusted_config(&cadence_path) {
        Some(content) => match serde_json::from_str::<serde_json::Value>(&content) {
            Ok(serde_json::Value::Object(map)) => map,
            Ok(_) => {
                return Err(format!(
                    "{} exists but is not a JSON object — fix or remove it before migrating",
                    cadence_path.display()
                ));
            }
            Err(e) => {
                return Err(format!(
                    "{} is not valid JSON ({e}) — fix or remove it before migrating",
                    cadence_path.display()
                ));
            }
        },
        None => {
            // `read_untrusted_config` returns `None` for FOUR states: truly
            // absent, non-regular (symlink/FIFO/dir), oversized (>1 MiB), or
            // non-UTF-8. Only a truly-absent file may start a fresh map — a
            // present-but-unreadable file must NOT be silently overwritten by
            // the merged sections (same "don't destroy content" stance as the
            // non-object refusal above). `symlink_metadata` (no follow) tells
            // the two apart: `Ok` means something is there.
            if std::fs::symlink_metadata(&cadence_path).is_ok() {
                return Err(format!(
                    "{} exists but could not be read (not a regular file, larger \
                     than 1 MiB, or not UTF-8) — fix or remove it before migrating",
                    cadence_path.display()
                ));
            }
            serde_json::Map::new()
        }
    };

    let mut report = MigrateReport::default();
    let mut to_rename: Vec<PathBuf> = Vec::new();

    for (section, legacy_name) in LEGACY_SECTIONS {
        let legacy_path = claude_dir.join(legacy_name);

        let Some(content) = read_untrusted_config(&legacy_path) else {
            // `None` also covers a file that is there but rejected (not a
            // regular file, over 1 MiB, or not UTF-8). `symlink_metadata`
            // (no follow) tells that apart from a truly absent file, so a
            // present-but-unreadable legacy file is reported, not hidden as
            // "no legacy config" (cameronsjo/cadence-hooks#1934).
            let reason = if std::fs::symlink_metadata(&legacy_path).is_ok() {
                SkipReason::Unreadable
            } else {
                SkipReason::NoLegacy
            };
            report.skipped.push((section, reason));
            continue;
        };

        if root_obj.contains_key(*section) {
            // A hand-authored (or previously migrated) section wins — do not
            // clobber, and leave the legacy file in place for the user to
            // reconcile.
            report.skipped.push((section, SkipReason::AlreadyPresent));
            continue;
        }

        let Ok(value) = serde_json::from_str::<serde_json::Value>(&content) else {
            report.skipped.push((section, SkipReason::Unreadable));
            continue;
        };

        root_obj.insert((*section).to_string(), value);
        report.written.push(section);
        to_rename.push(legacy_path);
    }

    if report.written.is_empty() {
        // Nothing consumed — do not touch cadence.json or any legacy file.
        return Ok(report);
    }

    // Stamp the version envelope so a freshly-created file carries it and an
    // older hand-authored one gains it. `serde_json`'s `Map` here is a
    // `BTreeMap` (no `preserve_order` feature), so keys always serialize sorted
    // — `version` lands after the sections regardless of insertion order; this
    // only ensures the key is present, never absent.
    root_obj
        .entry("version".to_string())
        .or_insert(serde_json::Value::from(1));

    // Refuse to write *through* a symlink at cadence.json. `std::fs::write` is a
    // plain `open(O_CREAT|O_TRUNC)` that follows symlinks, so an attacker-planted
    // `.claude/cadence.json -> ~/.claude/settings.json` (untrusted repo content)
    // would land the merged JSON at the link target, outside `.claude/` —
    // creating a file at a dangling target, or truncating a real config file.
    // `read_untrusted_config` guards the READ side only; this is the first write
    // path, so it needs its own check. A regular file (idempotent re-write) or an
    // absent path is fine; `symlink_metadata` does not follow, so it judges the
    // path itself.
    if std::fs::symlink_metadata(&cadence_path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "{} is a symlink — refusing to write through it (remove or replace the link, then re-run)",
            cadence_path.display()
        ));
    }

    let serialized = serde_json::to_string_pretty(&serde_json::Value::Object(root_obj))
        .map_err(|e| format!("failed to serialize {}: {e}", cadence_path.display()))?;
    write_atomically(&cadence_path, format!("{serialized}\n").as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", cadence_path.display()))?;

    // Rename consumed legacy files only after the write succeeds, so a failed
    // write never strands the source. If a rename fails (disk full, permission
    // denied) after cadence.json is already written, that section is now
    // `AlreadyPresent`, so a re-run non-destructively skips it but never
    // retries the rename — the orphaned legacy file lingers and `doctor` keeps
    // warning until it's removed by hand. Low-probability (same-filesystem
    // rename after a successful write), and non-destructive, so it's surfaced
    // rather than transactionally rolled back: recorded, and the remaining
    // renames still run, so the report says exactly what happened.
    for legacy_path in to_rename {
        let migrated = migrated_path(&legacy_path);
        match std::fs::rename(&legacy_path, &migrated) {
            Ok(()) => report.renamed.push(migrated),
            Err(e) => report.rename_failures.push((legacy_path, e.to_string())),
        }
    }

    Ok(report)
}

/// Write `contents` to `path` through a fresh sibling temp file and a rename
/// (cameronsjo/cadence-hooks#314). Shared by `migrate-config` and `configure`.
/// It never follows a link at `path`, so a caller that means to write through
/// one (as `configure` does) resolves it first and passes the target.
///
/// Two gaps a direct `fs::write` left open:
///
/// - **Truncation.** `fs::write` truncates first and writes second, so a crash
///   in between left a short `cadence.json`. The rename swaps in a complete
///   file or nothing.
/// - **Check-then-write race.** The caller's symlink check and a following
///   `fs::write` were two steps, and a link swapped in between would have been
///   followed. The temp file is opened with `create_new` (`O_EXCL`), which
///   refuses any existing path, symlink included, and `rename` replaces the
///   directory entry at `path` without following a link there.
///
/// An existing file's permissions are carried over, applied to the temp file
/// before a single byte is written, so the content is never readable under a
/// wider mode than the file it replaces ([`create_temp`]). The temp name is
/// unique per process and instant, the parent directory is fsynced after the
/// rename (unix, best effort), and the temp file is removed on any failure.
pub(crate) fn write_atomically(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".{name}.tmp-{}-{nanos}", std::process::id()));
    let existing = std::fs::symlink_metadata(path)
        .ok()
        .filter(|meta| meta.is_file())
        .map(|meta| meta.permissions());
    let result = (|| {
        let mut file = create_temp(&tmp, existing)?;
        file.write_all(contents)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return result;
    }
    // Durability of the rename itself. Best effort: the new file is already
    // in place, so a failed directory fsync must not report the write failed.
    #[cfg(unix)]
    if let Ok(handle) = std::fs::File::open(dir) {
        let _ = handle.sync_all();
    }
    result
}

/// Create the temp file with `O_EXCL`, already carrying `existing`'s
/// permissions when there is a file being replaced. On unix it is created
/// `0600` in that case, so even the instant between `open` and
/// `set_permissions` exposes nothing wider than owner-only, and it holds no
/// content yet either way. With no existing file the default mode (umask)
/// applies, as `fs::write` would have.
fn create_temp(
    tmp: &Path,
    existing: Option<std::fs::Permissions>,
) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if existing.is_some() {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.open(tmp)?;
    if let Some(perms) = existing {
        file.set_permissions(perms)?;
    }
    Ok(file)
}

/// `redaction.json` → `redaction.json.migrated`. Appends the suffix rather than
/// replacing the extension so the original name stays legible in the breadcrumb.
fn migrated_path(legacy: &Path) -> PathBuf {
    let mut name = legacy.file_name().unwrap_or_default().to_os_string();
    name.push(".migrated");
    legacy.with_file_name(name)
}

/// Green/dim/reset codes, empty when stdout is not a TTY or `NO_COLOR` is set.
struct Palette {
    green: &'static str,
    yellow: &'static str,
    dim: &'static str,
    reset: &'static str,
}

impl Palette {
    fn detect() -> Self {
        let color = std::io::stdout().is_terminal()
            && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
        if color {
            Palette {
                green: "\x1b[32m",
                yellow: "\x1b[33m",
                dim: "\x1b[2m",
                reset: "\x1b[0m",
            }
        } else {
            Palette {
                green: "",
                yellow: "",
                dim: "",
                reset: "",
            }
        }
    }
}

/// Human-readable reason text for the summary.
fn skip_text(reason: &SkipReason) -> &'static str {
    match reason {
        SkipReason::NoLegacy => "no legacy file",
        SkipReason::AlreadyPresent => "already present in cadence.json — left untouched",
        SkipReason::Unreadable => {
            "legacy file unreadable (not a regular file, over 1 MiB, not UTF-8) or invalid JSON — left in place"
        }
    }
}

/// `migrate-config` entry point. Resolves the git root from the current
/// directory, migrates its `.claude/`, prints a scannable summary to stdout
/// (diagnostics to stderr), and returns the process exit code: 0 on success or
/// a clean no-op, 1 on any error (no git root, unreadable/non-object
/// `cadence.json`, or a write/rename failure). A rename failure after the
/// write still prints everything that did succeed first.
pub fn run() -> u8 {
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| ".".to_string());

    let Some(root) = find_git_root(&cwd) else {
        eprintln!(
            "cadence-hooks migrate-config: not inside a git repository (no .git found from {cwd})"
        );
        return 1;
    };

    let claude_dir = root.join(".claude");
    let p = Palette::detect();

    match migrate_claude_dir(&claude_dir) {
        Ok(report) => {
            let cadence_path = claude_dir.join("cadence.json");

            for section in &report.written {
                cadence_hooks_core::outln!(
                    "{}✓{} wrote '{section}' section to {}",
                    p.green,
                    p.reset,
                    cadence_path.display()
                );
            }
            for path in &report.renamed {
                cadence_hooks_core::outln!(
                    "{}·{} renamed legacy → {}",
                    p.dim,
                    p.reset,
                    path.display()
                );
            }
            for (path, err) in &report.rename_failures {
                eprintln!(
                    "cadence-hooks migrate-config: its section was written, but renaming {} failed: {err} — \
                     remove or rename it by hand (a re-run will not retry it)",
                    path.display()
                );
            }
            for (section, reason) in &report.skipped {
                // A bare "no legacy file" for both sections is the ordinary
                // nothing-to-do case; only surface the actionable skips loudly.
                if matches!(reason, SkipReason::NoLegacy) {
                    continue;
                }
                cadence_hooks_core::outln!(
                    "{}⚠{} skipped '{section}': {}",
                    p.yellow,
                    p.reset,
                    skip_text(reason)
                );
            }

            let (mark, color) = if report.left_in_place() > 0 {
                ("⚠", p.yellow)
            } else if report.is_noop() {
                ("·", p.dim)
            } else {
                ("✓", p.green)
            };
            cadence_hooks_core::outln!("{color}{mark}{} {}", p.reset, report.summary(&claude_dir));
            report.exit_code()
        }
        Err(msg) => {
            eprintln!("cadence-hooks migrate-config: {msg}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `.claude/` dir seeded with the given legacy files (name, body) and an
    /// optional pre-existing `cadence.json` body.
    fn seed(legacy: &[(&str, &str)], cadence: Option<&str>) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let claude = dir.path().join(".claude");
        std::fs::create_dir_all(&claude).unwrap();
        for (name, body) in legacy {
            std::fs::write(claude.join(name), body).unwrap();
        }
        if let Some(body) = cadence {
            std::fs::write(claude.join("cadence.json"), body).unwrap();
        }
        dir
    }

    fn read_cadence(dir: &Path) -> serde_json::Value {
        let content = std::fs::read_to_string(dir.join(".claude/cadence.json")).unwrap();
        serde_json::from_str(&content).unwrap()
    }

    #[test]
    fn migrates_both_files_into_sections() {
        let dir = seed(
            &[
                (
                    "terminology.json",
                    r#"{"exemptions":[{"paths":["a.yml"]}]}"#,
                ),
                (
                    "redaction.json",
                    r#"{"originAudience":"public","allowlist":["cadence"]}"#,
                ),
            ],
            None,
        );
        let report = migrate_claude_dir(&dir.path().join(".claude")).unwrap();
        assert_eq!(report.written, vec!["terminology", "redaction"]);
        assert_eq!(report.renamed.len(), 2);

        let cadence = read_cadence(dir.path());
        assert_eq!(cadence["version"], serde_json::json!(1));
        assert_eq!(
            cadence["terminology"]["exemptions"][0]["paths"][0],
            serde_json::json!("a.yml")
        );
        assert_eq!(
            cadence["redaction"]["originAudience"],
            serde_json::json!("public")
        );

        // Legacy files renamed away.
        let claude = dir.path().join(".claude");
        assert!(!claude.join("terminology.json").exists());
        assert!(!claude.join("redaction.json").exists());
        assert!(claude.join("terminology.json.migrated").exists());
        assert!(claude.join("redaction.json.migrated").exists());
    }

    #[test]
    fn re_run_is_a_noop() {
        let dir = seed(
            &[(
                "terminology.json",
                r#"{"exemptions":[{"paths":["a.yml"]}]}"#,
            )],
            None,
        );
        let claude = dir.path().join(".claude");
        let first = migrate_claude_dir(&claude).unwrap();
        assert_eq!(first.written, vec!["terminology"]);

        let second = migrate_claude_dir(&claude).unwrap();
        assert!(second.is_noop(), "second run must change nothing");
        assert!(second.written.is_empty());
        // cadence.json still has the migrated section.
        assert_eq!(
            read_cadence(dir.path())["terminology"]["exemptions"][0]["paths"][0],
            serde_json::json!("a.yml")
        );
    }

    #[test]
    fn existing_section_is_not_clobbered() {
        // cadence.json already carries a terminology section; a leftover legacy
        // terminology.json must be skipped, not merged, and left in place.
        let dir = seed(
            &[(
                "terminology.json",
                r#"{"exemptions":[{"paths":["legacy.yml"]}]}"#,
            )],
            Some(r#"{"version":1,"terminology":{"exemptions":[{"paths":["kept.yml"]}]}}"#),
        );
        let claude = dir.path().join(".claude");
        let report = migrate_claude_dir(&claude).unwrap();

        assert!(report.written.is_empty());
        assert!(
            report
                .skipped
                .contains(&("terminology", SkipReason::AlreadyPresent))
        );
        // The hand-authored section survived.
        assert_eq!(
            read_cadence(dir.path())["terminology"]["exemptions"][0]["paths"][0],
            serde_json::json!("kept.yml")
        );
        // Legacy file left in place for reconciliation.
        assert!(claude.join("terminology.json").exists());
        assert!(!claude.join("terminology.json.migrated").exists());
    }

    #[test]
    fn no_legacy_files_is_noop_and_writes_nothing() {
        let dir = seed(&[], None);
        let claude = dir.path().join(".claude");
        let report = migrate_claude_dir(&claude).unwrap();
        assert!(report.is_noop());
        assert!(!claude.join("cadence.json").exists());
    }

    /// A skipped legacy file is not "no legacy config": the summary names it,
    /// and an unreadable one exits 1 (cameronsjo/cadence-hooks#1934).
    #[test]
    fn skipped_legacy_files_are_named_in_the_summary() {
        let dir = seed(
            &[
                ("terminology.json", r#"{"terms":[]}"#),
                ("redaction.json", "{bad"),
            ],
            Some(r#"{"version":1,"terminology":{}}"#),
        );
        let claude = dir.path().join(".claude");
        let report = migrate_claude_dir(&claude).unwrap();
        assert!(report.is_noop());
        assert_eq!(report.left_in_place(), 2);
        let summary = report.summary(&claude);
        assert!(!summary.contains("no legacy config found"), "{summary}");
        assert!(
            summary.contains("2 legacy file(s) skipped and left in place"),
            "{summary}"
        );
        assert_eq!(report.exit_code(), 1, "an unreadable legacy file exits 1");
    }

    /// Only an already-present section skipped: named, but exit 0, since the
    /// section in cadence.json is in effect.
    #[test]
    fn already_present_skip_is_named_and_exits_zero() {
        let dir = seed(
            &[("terminology.json", r#"{"terms":[]}"#)],
            Some(r#"{"version":1,"terminology":{}}"#),
        );
        let claude = dir.path().join(".claude");
        let report = migrate_claude_dir(&claude).unwrap();
        assert!(
            report
                .summary(&claude)
                .contains("1 legacy file(s) skipped and left in place")
        );
        assert_eq!(report.exit_code(), 0);
    }

    #[test]
    fn no_legacy_summary_says_nothing_to_migrate() {
        let dir = seed(&[], None);
        let claude = dir.path().join(".claude");
        let report = migrate_claude_dir(&claude).unwrap();
        assert!(
            report
                .summary(&claude)
                .contains("nothing to migrate — no legacy config found")
        );
        assert_eq!(report.exit_code(), 0);
    }

    #[test]
    fn preserves_unknown_top_level_keys() {
        // A hand-authored reserved `nudges` block (#216) survives the merge.
        let dir = seed(
            &[("redaction.json", r#"{"allowlist":["cadence"]}"#)],
            Some(r#"{"version":1,"nudges":{"backstop-warn":{"suppress":true}}}"#),
        );
        let report = migrate_claude_dir(&dir.path().join(".claude")).unwrap();
        assert_eq!(report.written, vec!["redaction"]);

        let cadence = read_cadence(dir.path());
        assert_eq!(
            cadence["nudges"]["backstop-warn"]["suppress"],
            serde_json::json!(true)
        );
        assert_eq!(
            cadence["redaction"]["allowlist"][0],
            serde_json::json!("cadence")
        );
    }

    #[test]
    fn one_present_one_absent_migrates_only_present() {
        let dir = seed(&[("redaction.json", r#"{"allowlist":["x"]}"#)], None);
        let report = migrate_claude_dir(&dir.path().join(".claude")).unwrap();
        assert_eq!(report.written, vec!["redaction"]);
        assert!(
            report
                .skipped
                .contains(&("terminology", SkipReason::NoLegacy))
        );
    }

    #[test]
    fn malformed_legacy_is_skipped_and_left_in_place() {
        let dir = seed(&[("terminology.json", "{not valid json")], None);
        let claude = dir.path().join(".claude");
        let report = migrate_claude_dir(&claude).unwrap();
        assert!(report.written.is_empty());
        assert!(
            report
                .skipped
                .contains(&("terminology", SkipReason::Unreadable))
        );
        assert!(claude.join("terminology.json").exists());
    }

    #[test]
    fn non_utf8_legacy_is_unreadable_not_absent() {
        let dir = seed(&[], None);
        let claude = dir.path().join(".claude");
        std::fs::write(claude.join("redaction.json"), [0xff, 0xfe, b'{', b'}']).unwrap();
        let report = migrate_claude_dir(&claude).unwrap();
        assert!(
            report
                .skipped
                .contains(&("redaction", SkipReason::Unreadable))
        );
        assert_eq!(report.exit_code(), 1);
        assert!(!report.summary(&claude).contains("nothing to migrate"));
    }

    #[test]
    fn oversized_legacy_is_unreadable_not_absent() {
        let dir = seed(&[], None);
        let claude = dir.path().join(".claude");
        let big = format!("{{\"pad\":\"{}\"}}", "x".repeat(1024 * 1024 + 1));
        std::fs::write(claude.join("terminology.json"), big).unwrap();
        let report = migrate_claude_dir(&claude).unwrap();
        assert!(
            report
                .skipped
                .contains(&("terminology", SkipReason::Unreadable))
        );
        assert_eq!(report.exit_code(), 1);
        assert!(claude.join("terminology.json").exists());
    }

    #[test]
    fn non_object_cadence_json_errors() {
        let dir = seed(
            &[("redaction.json", r#"{"allowlist":["x"]}"#)],
            Some("[1, 2, 3]"),
        );
        let err = migrate_claude_dir(&dir.path().join(".claude")).unwrap_err();
        assert!(err.contains("not a JSON object"), "{err}");
        // Nothing renamed.
        assert!(dir.path().join(".claude/redaction.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_to_write_through_dangling_symlinked_cadence_json() {
        // An attacker-planted cadence.json symlink to a NONEXISTENT target must
        // not let the write create a file there. The read gate rejects the
        // unreadable symlink first (present-but-unreadable → refuse), so the
        // target is never created.
        let dir = seed(&[("redaction.json", r#"{"allowlist":["x"]}"#)], None);
        let claude = dir.path().join(".claude");
        let target = dir.path().join("outside.json");
        std::os::unix::fs::symlink(&target, claude.join("cadence.json")).unwrap();

        assert!(migrate_claude_dir(&claude).is_err());
        assert!(!target.exists(), "must not write through the symlink");
        // Legacy file left in place (refused before the rename).
        assert!(claude.join("redaction.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_cadence_json_pointing_at_existing_object() {
        // A symlink to an existing JSON *object* (e.g. a real settings file):
        // the read follows and parses it, but the pre-write symlink guard still
        // refuses, so the target is never truncated.
        let dir = seed(&[("redaction.json", r#"{"allowlist":["x"]}"#)], None);
        let claude = dir.path().join(".claude");
        let target = dir.path().join("real-settings.json");
        std::fs::write(&target, r#"{"keep":"me"}"#).unwrap();
        std::os::unix::fs::symlink(&target, claude.join("cadence.json")).unwrap();

        let err = migrate_claude_dir(&claude).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        // Target untouched.
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            r#"{"keep":"me"}"#
        );
    }

    #[test]
    fn refuses_present_but_unreadable_cadence_json() {
        // A cadence.json that exists but the read gate rejects (here: a
        // directory at the path — non-regular) must NOT be treated as absent and
        // silently overwritten by the merged sections.
        let dir = seed(&[("redaction.json", r#"{"allowlist":["x"]}"#)], None);
        let claude = dir.path().join(".claude");
        std::fs::create_dir(claude.join("cadence.json")).unwrap();

        let err = migrate_claude_dir(&claude).unwrap_err();
        assert!(err.contains("could not be read"), "{err}");
        // Legacy file left in place (refused before any rename).
        assert!(claude.join("redaction.json").exists());
    }

    #[test]
    fn a_failed_rename_keeps_the_rest_of_the_report() {
        // A directory already sitting at the `.migrated` target makes that one
        // rename fail, as root or not. The other rename and the written
        // sections must still be reported (cameronsjo/cadence-hooks#314).
        let dir = seed(
            &[
                ("terminology.json", r#"{"exemptions":[]}"#),
                ("redaction.json", r#"{"allowlist":["x"]}"#),
            ],
            None,
        );
        let claude = dir.path().join(".claude");
        let blocker = claude.join("redaction.json.migrated");
        std::fs::create_dir(&blocker).unwrap();
        std::fs::write(blocker.join("keep"), "x").unwrap();

        let report = migrate_claude_dir(&claude).expect("the write succeeded");
        assert_eq!(report.written, vec!["terminology", "redaction"]);
        assert_eq!(
            report.renamed,
            vec![claude.join("terminology.json.migrated")]
        );
        assert_eq!(
            report.rename_failures.len(),
            1,
            "{:?}",
            report.rename_failures
        );
        assert_eq!(report.rename_failures[0].0, claude.join("redaction.json"));
        assert!(claude.join("redaction.json").exists(), "left in place");
        assert_eq!(read_cadence(dir.path())["redaction"]["allowlist"][0], "x");
    }

    #[test]
    fn write_atomically_replaces_the_file_and_leaves_no_temp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cadence.json");
        std::fs::write(&path, "old").unwrap();
        write_atomically(&path, b"new\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new\n");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name() != "cadence.json")
            .collect();
        assert!(leftovers.is_empty(), "temp file left behind: {leftovers:?}");
    }

    #[cfg(unix)]
    #[test]
    fn write_atomically_replaces_a_symlink_instead_of_following_it() {
        // The race the pre-write symlink check could not close: a link that
        // appears after the check. The rename swaps the directory entry, so
        // the link's target is never written.
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("outside.json");
        std::fs::write(&target, "keep").unwrap();
        let path = dir.path().join("cadence.json");
        std::os::unix::fs::symlink(&target, &path).unwrap();

        write_atomically(&path, b"{}\n").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert!(
            !std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[cfg(unix)]
    #[test]
    fn create_temp_applies_the_existing_mode_before_any_content() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join(".cadence.json.tmp");
        let file = create_temp(&tmp, Some(std::fs::Permissions::from_mode(0o600))).unwrap();
        let meta = file.metadata().unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            meta.len(),
            0,
            "the mode is set while the file is still empty"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_atomically_keeps_the_existing_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cadence.json");
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_atomically(&path, b"new").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn migrated_path_appends_suffix() {
        assert_eq!(
            migrated_path(Path::new("/r/.claude/redaction.json")),
            PathBuf::from("/r/.claude/redaction.json.migrated")
        );
    }
}
