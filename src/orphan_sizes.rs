//! Remembered sizes for orphaned plugin-cache version dirs.
//!
//! `doctor` reports how much disk each plugin's orphaned versions use. Summing
//! that means a `stat` per file, hundreds of thousands on a machine that
//! updates plugins often, although an orphaned version is not written again. So
//! the total for each one is kept in `<metrics_dir>/state/orphan-sizes.json`
//! and reused while the dir's own mtime and its `.orphaned_at` marker are
//! unchanged.
//!
//! The size is an estimate in an advisory line. A file added deeper inside a
//! remembered dir is not noticed, so nothing that decides or deletes may read
//! this: `doctor --prune` measures for itself.
//!
//! Every failure (no file, bad JSON, unwritable dir) falls back to measuring.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const FILE_NAME: &str = "orphan-sizes.json";

/// Dir path to (stamp, bytes).
type Sizes = BTreeMap<String, (String, u64)>;

/// One measurement of a dir.
pub(crate) struct Measured {
    pub(crate) bytes: u64,
    /// False when something in the dir could not be read, so `bytes` is short.
    pub(crate) complete: bool,
}

/// Sizes from the last run, and the ones this run used.
#[derive(Default)]
pub(crate) struct OrphanSizes {
    file: Option<PathBuf>,
    known: Sizes,
    used: Sizes,
}

impl OrphanSizes {
    /// Remembers nothing when `metrics_dir` does not exist: a missing metrics
    /// dir means telemetry never ran, and `doctor` must not create it.
    pub(crate) fn load(metrics_dir: &Path) -> Self {
        if !metrics_dir.is_dir() {
            return Self::default();
        }
        let file = metrics_dir.join("state").join(FILE_NAME);
        let known = std::fs::read(&file)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Self {
            file: Some(file),
            known,
            used: Sizes::new(),
        }
    }

    /// The remembered size of `dir`, or `measure(dir)` when there is none that
    /// still applies. A measurement that missed something is used once and not
    /// remembered, so the size corrects itself when the dir is readable again.
    pub(crate) fn size_of(&mut self, dir: &Path, measure: impl FnOnce(&Path) -> Measured) -> u64 {
        // Stamped before measuring, so a change made meanwhile is seen next run.
        let (Some(stamp), Some(key)) = (stamp(dir), dir.to_str()) else {
            return measure(dir).bytes;
        };
        let bytes = match self.known.get(key) {
            Some((known, bytes)) if *known == stamp => *bytes,
            _ => {
                let measured = measure(dir);
                if !measured.complete {
                    return measured.bytes;
                }
                measured.bytes
            }
        };
        self.used.insert(key.to_string(), (stamp, bytes));
        bytes
    }

    /// Keep only what this run used, so entries for removed dirs drop out.
    pub(crate) fn save(&self) {
        let Some(file) = &self.file else { return };
        if self.used == self.known {
            return;
        }
        // Best effort: a size that is not kept is measured again next run.
        let _ = self.write(file);
    }

    fn write(&self, file: &Path) -> std::io::Result<()> {
        let dir = file.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(&serde_json::to_vec(&self.used)?)?;
        tmp.persist(file)?;
        Ok(())
    }
}

/// What must stay the same for a remembered size to apply. `None`, which means
/// measure every time, when the dir has no `.orphaned_at` file: without it
/// nothing says the version is finished with.
fn stamp(dir: &Path) -> Option<String> {
    let marker = std::fs::symlink_metadata(dir.join(".orphaned_at")).ok()?;
    let own = std::fs::symlink_metadata(dir).ok()?;
    if !marker.is_file() || !own.is_dir() {
        return None;
    }
    let nanos = |meta: &std::fs::Metadata| {
        let since = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
        Some(since.as_nanos())
    };
    Some(format!("{}:{}", nanos(&own)?, nanos(&marker)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn orphan(root: &Path) -> PathBuf {
        let dir = root.join("cache/sha1");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(".orphaned_at"), "1798053774825").unwrap();
        dir
    }

    /// A measuring function that reads everything and finds `bytes`.
    fn finds(bytes: u64) -> impl FnOnce(&Path) -> Measured {
        move |_| Measured {
            bytes,
            complete: true,
        }
    }

    fn must_not_measure(_: &Path) -> Measured {
        panic!("measured a dir whose size is remembered")
    }

    #[test]
    fn a_size_is_measured_once_across_runs() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = orphan(tmp.path());
        let mut first = OrphanSizes::load(tmp.path());
        assert_eq!(first.size_of(&dir, finds(42)), 42);
        first.save();
        let mut second = OrphanSizes::load(tmp.path());
        assert_eq!(second.size_of(&dir, must_not_measure), 42);
    }

    #[test]
    fn a_changed_dir_or_marker_is_measured_again() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = orphan(tmp.path());
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        for changed in [".orphaned_at", "added"] {
            let mut sizes = OrphanSizes::load(tmp.path());
            sizes.size_of(&dir, finds(42));
            sizes.save();
            if changed == "added" {
                // Remove and add, so the dir mtime moves on any clock step.
                std::thread::sleep(std::time::Duration::from_millis(20));
                fs::write(dir.join(changed), "x").unwrap();
            } else {
                let marker = fs::File::options()
                    .write(true)
                    .open(dir.join(changed))
                    .unwrap();
                marker.set_modified(later).unwrap();
            }
            let mut sizes = OrphanSizes::load(tmp.path());
            assert_eq!(sizes.size_of(&dir, finds(7)), 7, "{changed}");
        }
    }

    #[test]
    fn a_size_that_missed_something_is_not_remembered() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = orphan(tmp.path());
        let mut sizes = OrphanSizes::load(tmp.path());
        let short = |_: &Path| Measured {
            bytes: 3,
            complete: false,
        };
        assert_eq!(sizes.size_of(&dir, short), 3);
        sizes.save();
        assert_eq!(OrphanSizes::load(tmp.path()).size_of(&dir, finds(6)), 6);
    }

    #[test]
    fn a_dir_without_the_marker_is_never_remembered() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = orphan(tmp.path());
        fs::remove_file(dir.join(".orphaned_at")).unwrap();
        let mut sizes = OrphanSizes::load(tmp.path());
        sizes.size_of(&dir, finds(42));
        sizes.save();
        assert!(!tmp.path().join("state").exists());
        assert_eq!(OrphanSizes::load(tmp.path()).size_of(&dir, finds(7)), 7);
    }

    #[test]
    fn a_removed_dir_drops_out_of_the_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = orphan(tmp.path());
        let mut sizes = OrphanSizes::load(tmp.path());
        sizes.size_of(&dir, finds(42));
        sizes.save();
        OrphanSizes::load(tmp.path()).save();
        assert!(OrphanSizes::load(tmp.path()).known.is_empty());
    }

    #[test]
    fn a_corrupt_file_or_missing_metrics_dir_falls_back_to_measuring() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = orphan(tmp.path());
        fs::create_dir_all(tmp.path().join("state")).unwrap();
        fs::write(tmp.path().join("state").join(FILE_NAME), "{nope").unwrap();
        assert_eq!(OrphanSizes::load(tmp.path()).size_of(&dir, finds(7)), 7);

        let missing = tmp.path().join("no-metrics");
        let mut sizes = OrphanSizes::load(&missing);
        assert_eq!(sizes.size_of(&dir, finds(7)), 7);
        sizes.save();
        assert!(!missing.exists());
    }
}
