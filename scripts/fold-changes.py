#!/usr/bin/env python3
"""Fold the per-PR changelog files in changes/ into CHANGELOG.md.

scripts/prepare-release.sh runs this first, so the release PR carries the
folded text and deletes the files. The format is in changes/README.md.

Usage: fold-changes.py [--root DIR]           fold, then delete the files
       fold-changes.py --check [--root DIR]   check the format, change nothing

A fold puts each file's text at the top of its `### <section>` under
`## [Unreleased]`, in file-name order, and adds a missing section in Keep a
Changelog order. It only adds lines to CHANGELOG.md. The ship gate refuses the
release PR unless each deleted file's text is in CHANGELOG.md word for word.

Exit 0 done, 1 on a bad file (nothing is written), 2 on a usage error.
Standard library only.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

SECTIONS = ("Added", "Changed", "Deprecated", "Removed", "Fixed", "Security")
UNRELEASED = "## [Unreleased]"
# The ship gate accepts the same names; keep the two in step.
NAME = re.compile(r"[a-z0-9][a-z0-9-]*\.md")
MAX_BYTES = 2048
# The ship gate refuses a PR with more than 100 files. Later files wait for the
# next release.
MAX_FILES = 90


def parse(path: pathlib.Path) -> tuple[str, str]:
    """The (section, body) of one file. Raises ValueError naming the problem."""
    if not NAME.fullmatch(path.name) or path.is_symlink() or not path.is_file():
        raise ValueError("name must be lowercase letters, digits and `-`, ending in .md")
    raw = path.read_bytes()
    if len(raw) > MAX_BYTES:
        raise ValueError(f"is {len(raw)} bytes, over the {MAX_BYTES} limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as err:
        raise ValueError("is not UTF-8") from err
    if "\r" in text:
        raise ValueError("has CRLF line endings; use LF")
    match = re.match(r"---\nsection: *(\w+) *\n---\n(.*)\Z", text, re.DOTALL)
    if not match or match[1] not in SECTIONS:
        raise ValueError(f"must start with `---`, `section: <{'|'.join(SECTIONS)}>`, `---`")
    body = re.sub(r"\A\s*\n|\s+\Z", "", match[2])
    if not body.startswith("- "):
        raise ValueError("text must be a `- ` bullet")
    for line in body.split("\n"):
        if line and not line.startswith(("- ", "  ")):
            raise ValueError(f"line is neither a bullet nor indented under one: {line[:60]!r}")
    return match[1], body


def fold(changelog: str, entries: list[tuple[str, str]]) -> str:
    """CHANGELOG.md with each (section, body) added under [Unreleased]."""
    lines = changelog.split("\n")
    if lines.count(UNRELEASED) != 1:
        raise ValueError(f"CHANGELOG.md must have exactly one `{UNRELEASED}` heading")
    for section in SECTIONS:
        new = [line for s, body in entries if s == section for line in body.split("\n")]
        if not new:
            continue
        start = lines.index(UNRELEASED) + 1
        end = next((i for i in range(start, len(lines)) if lines[i].startswith("## ")), None)
        if end is None:
            raise ValueError("CHANGELOG.md has no release heading after [Unreleased]")
        headings = {lines[i][4:].strip(): i for i in reversed(range(start, end)) if lines[i].startswith("### ")}
        if section in headings:
            at = headings[section] + 1
            if lines[at] == "":
                at += 1
            else:
                new = ["", *new]
            lines[at:at] = new if lines[at].startswith("- ") else [*new, ""]
            continue
        later = SECTIONS[SECTIONS.index(section) + 1 :]
        at = min((headings[s] for s in later if s in headings), default=end)
        lead = [] if lines[at - 1] == "" else [""]
        lines[at:at] = [*lead, f"### {section}", "", *new, ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Fold changes/*.md into CHANGELOG.md.")
    parser.add_argument("--check", action="store_true", help="check the format, change nothing")
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parent.parent)
    args = parser.parse_args()

    folder = args.root / "changes"
    paths = sorted(p for p in folder.iterdir() if p.name != "README.md") if folder.is_dir() else []
    entries, bad = [], 0
    for path in paths:
        try:
            entries.append(parse(path))
        except ValueError as err:
            print(f"changes/{path.name}: {err} (see changes/README.md)", file=sys.stderr)
            bad += 1
    if bad:
        return 1
    if args.check:
        print(f"changes/: {len(entries)} waiting, all well formed")
        return 0

    paths, entries = paths[:MAX_FILES], entries[:MAX_FILES]
    if entries:
        changelog = args.root / "CHANGELOG.md"
        try:
            folded = fold(changelog.read_bytes().decode("utf-8"), entries)
        except ValueError as err:
            print(err, file=sys.stderr)
            return 1
        changelog.write_bytes(folded.encode("utf-8"))
        for path in paths:
            path.unlink()
    print(f"folded {len(entries)} file(s) into CHANGELOG.md", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
