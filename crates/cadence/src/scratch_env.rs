//! Read carve-out for a tool's own `<name>.env` in a temp dir
//! (cameronsjo/cadence-hooks#1849).
//!
//! A tool can keep plain settings (a PR number, a branch, a folder) in a
//! scratch file such as `context.env`. The secret read guard blocks it by
//! name. This module reads the file and lets the read through only when every
//! line is a plain setting, so a scratch copy of a real `.env` keeps the block.

use crate::redact_external_content::is_local_temp_file;
use crate::secret_patterns::{is_blocked, is_secret_shaped_var_name, scan_secret_values};
use cadence_hooks_core::paths::read_untrusted_config;
use std::path::Path;

/// May `raw_path` be read as a scratch settings file?
///
/// True only for an absolute `<name>.env` (never `.env` or `.env.<x>`) that
/// resolves into a system temp dir outside any repo, and whose content on disk
/// holds nothing secret-shaped. A missing or unreadable file is `false`, which
/// keeps the block.
pub(crate) fn scratch_env_read_allowed(raw_path: &str) -> bool {
    let name = raw_path.rsplit('/').next().unwrap_or(raw_path);
    let Some(stem) = name.strip_suffix(".env") else {
        return false;
    };
    if stem.is_empty() || stem.starts_with('.') {
        return false;
    }
    // Blocked for the `.env` ending alone: a credential path fragment or
    // a key-like stem keeps its own block.
    let as_text = format!("{}txt", &raw_path[..raw_path.len() - "env".len()]);
    let text_name = as_text.rsplit('/').next().unwrap_or(&as_text);
    if is_blocked(text_name, &as_text) || is_secret_name(stem) {
        return false;
    }
    is_local_temp_file(raw_path)
        && read_untrusted_config(Path::new(raw_path)).is_some_and(|c| holds_only_plain_settings(&c))
}

/// Is every line blank, a comment, or `NAME=value`, with nothing secret-shaped
/// in any of them? A continued or multi-line value has a line that is none of
/// these, so it answers `false`.
fn holds_only_plain_settings(content: &str) -> bool {
    scan_secret_values(content).is_none()
        && content.lines().map(str::trim).all(|line| {
            if line.is_empty() {
                return true;
            }
            if let Some(comment) = line.strip_prefix('#') {
                return !is_secret_name(comment) && !holds_opaque_value("", comment);
            }
            let line = line.strip_prefix("export ").map_or(line, str::trim_start);
            line.split_once('=').is_some_and(|(name, value)| {
                is_identifier(name)
                    && !is_secret_name(name)
                    && !value.ends_with('\\')
                    && !names_a_secret_option(value)
                    && !holds_opaque_value(name, value)
                    // A bare base64 line ending in `=` reads as a name.
                    && !holds_opaque_value("", name)
            })
        })
}

fn is_identifier(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Words that mark a setting as secret, past the ones
/// [`is_secret_shaped_var_name`] knows. This list drives an exemption, so a
/// needless match only keeps the block.
const SECRET_NAME_PARTS: &[&str] = &[
    "pass",
    "cred",
    "private",
    "cookie",
    "session",
    "signature",
    "signing",
    "salt",
    "seed",
    "cert",
    "webhook",
    "dsn",
    "bearer",
    "license",
    "phrase",
    "mnemonic",
    "recovery",
];

/// The same, for words too short to match inside a longer one (`PAT` in
/// `PATH`).
const SECRET_NAME_WORDS: &[&str] = &["pat", "ghpat", "pin", "conn", "sid", "jwt", "login"];

/// The same, for words often joined to the end of another (`ROOTPW`, `TOTP`).
const SECRET_NAME_ENDINGS: &[&str] = &["pw", "pwd", "otp", "psk"];

fn is_secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    words(&lower).any(|word| {
        // `PR_AUTHOR` is a login name, not an `auth` value.
        word != "author"
            && (is_secret_shaped_var_name(word)
                || SECRET_NAME_PARTS.iter().any(|part| word.contains(part))
                || SECRET_NAME_WORDS.contains(&word)
                || SECRET_NAME_ENDINGS.iter().any(|end| word.ends_with(end)))
    })
}

/// The words of a name, split at `_` and any other separator.
fn words(name: &str) -> impl Iterator<Item = &str> {
    name.split(|c: char| !c.is_ascii_alphanumeric())
}

/// Does the value itself set something secret-named (`--password=x`,
/// `token: x`)?
fn names_a_secret_option(value: &str) -> bool {
    value.contains(['=', ':']) && is_secret_name(value)
}

/// Does `value` hold something that could be a credential: a URL with a login
/// in it, or a long random-looking run? A commit id is allowed under a name
/// that says it is one.
fn holds_opaque_value(name: &str, value: &str) -> bool {
    if value
        .split("://")
        .skip(1)
        .any(|rest| rest.split('/').next().is_some_and(|h| h.contains('@')))
    {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    let names_a_commit =
        words(&lower).any(|w| ["sha", "commit", "oid", "rev", "head", "base"].contains(&w));
    let is_commit_id = |run: &str| {
        matches!(run.len(), 40 | 64) && run.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    let mixes = |run: &str| {
        run.bytes().any(|b| b.is_ascii_digit()) && run.bytes().any(|b| b.is_ascii_alphabetic())
    };
    let long_run = value
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|run| run.len() >= 20 && mixes(run) && !(names_a_commit && is_commit_id(run)));
    // base64url splits at `-` and `_`, so its runs can all be short.
    let joined_run = value
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
        .any(|run| {
            run.len() >= 24
                && mixes(run)
                && run.bytes().any(|b| b.is_ascii_uppercase())
                && run.bytes().any(|b| b.is_ascii_lowercase())
        });
    long_run || joined_run
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_settings_pass_and_anything_secret_shaped_does_not() {
        for ok in [
            "",
            "# review context\nPR_NUMBER=42\nBASE_REF=main\n\nexport REPO=owner/repo\n",
            "HEAD_SHA=0123456789abcdef0123456789abcdef01234567\nPR_AUTHOR=someone",
            "SLOT_DIR=/tmp/code-review-example.com+owner+repo+1\nTITLE=\"fix: a thing\"",
            "URL=https://example.com/owner/repo/pull/42",
        ] {
            assert!(holds_only_plain_settings(ok), "{ok}");
        }
        for bad in [
            "API_KEY=abc",
            "PR=1\nDB_PASSWORD=x",
            "DB_PASS=x",
            "DBPWD=hunter2",
            "ROOTPW=hunter2",
            "DB_PW=hunter2",
            "WIFI_PSK=hunter2",
            "GHPAT=x",
            "TOTP=x",
            "MNEMONIC=\"test walk nut\"",
            "RECOVERY_PHRASE=\"test walk nut\"",
            "ADMIN_LOGIN=admin:hunter2",
            "HTTP_AUTHORIZATION=\"Basic dXNlcjpodW50ZXIy\"",
            "# Authorization: Basic dXNlcjpodW50ZXIy",
            "c2VjcmV0dG9rZW4xMjM0NTY3ODkw=",
            // `SHARED` holds `sha` and `DATABASE` holds `base`: not commits.
            "SHARED_HMAC=0123456789abcdef0123456789abcdef01234567",
            "DATABASE_ID=0123456789abcdef0123456789abcdef01234567",
            "GH_PAT=x",
            "A=1\n# OLD_TOKEN=abc",
            "DATABASE_URL=postgres://user:hunter2@db/app",
            "OPTS=\"--password=hunter2\"",
            "THING=a1b2c3d4e5f6a7b8c9d0e1f2",
            "THING=aB3-dE5_gH7-jK9_mN1-pQ3_sT5",
            // A commit-shaped value under a name that does not say commit.
            "THING=0123456789abcdef0123456789abcdef01234567",
            // Not a plain setting: the rest of a multi-line value.
            "A=\"one\ntwo\"",
            "A=one\\\nB=2",
            "just some text",
        ] {
            assert!(!holds_only_plain_settings(bad), "{bad}");
        }
    }

    #[test]
    fn only_a_named_env_file_in_a_temp_dir_is_eligible() {
        let dir = tempfile::tempdir().unwrap();
        if !is_local_temp_file(&dir.path().join("x").display().to_string()) {
            eprintln!("skipped: TMPDIR is not a system temp dir");
            return;
        }
        let write = |rel: &str| {
            let path = dir.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "PR_NUMBER=42\n").unwrap();
            path.display().to_string()
        };
        assert!(scratch_env_read_allowed(&write("slot/context.env")));
        std::fs::create_dir_all(dir.path().join("repo/.git")).unwrap();
        for rel in [
            "slot/.env",
            "slot/.env.local",
            "slot/.prod.env",
            "slot/secrets.env",
            "slot/credentials.env",
            "repo/context.env",
            "slot/context.key",
        ] {
            assert!(!scratch_env_read_allowed(&write(rel)), "{rel}");
        }
        assert!(!scratch_env_read_allowed("slot/context.env"));
        assert!(!scratch_env_read_allowed(
            "/tmp/no-such-dir-1849/context.env"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_out_of_the_temp_dir_is_not_eligible() {
        let Some(home) = cadence_hooks_core::paths::account_home() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("context.env");
        std::os::unix::fs::symlink(home.join("no-such-1849.env"), &link).unwrap();
        assert!(!scratch_env_read_allowed(&link.display().to_string()));
    }
}
