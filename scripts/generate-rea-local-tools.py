#!/usr/bin/env python3
"""Derive `REA_LOCAL_TOOLS` from rea's tool effects.

rea (the reverse-engineering MCP server) records each public tool's effects as
booleans. A tool with every flag in FLAGS false (it neither launches a process,
reaches the network, writes files, runs foreign code, nor changes a device)
reads and annotates local artifacts only; `redact-external-content` lets those
skip the identity tier. A file writer is left out because the file can land in
a work tree.

The input is JSON, `{"<tool>": {"<flag>": true|false, ...}, ...}`, which
`print-rea-tool-effects.mjs` prints from an installed rea package:

  node scripts/print-rea-tool-effects.mjs <path/to/rea-agents> > effects.json

Usage:
  generate-rea-local-tools.py <effects.json | ->
      Print the Rust array body: one `"name",` line per tool, sorted.
      `-` reads stdin.
  generate-rea-local-tools.py <effects.json | -> --check <rust file>
      Exit 1 and list the difference when the file's REA_LOCAL_TOOLS does
      not match the effects; exit 0 when it does.

Exit 2, naming the tool, on anything it cannot vouch for:
- input that is not JSON of that shape, holds no tools, or repeats a key;
- a tool name that is not lowercase letters, digits and `_`;
- a tool that does not state every flag in FLAGS;
- a flag that is neither in FLAGS nor in REVIEWED_UNJUDGED, or is not a
  boolean.
Read as "no flags", any of those could exempt a tool, so a format change in
rea fails toward scanning instead.
"""

import json
import pathlib
import re
import sys

# Flags that make a tool scanned: any of them true and the identity tier runs.
FLAGS = (
    "launchesProcess",
    "accessesNetwork",
    "writesFilesystem",
    "executesForeignCode",
    "mutatesDevice",
)

# Flags reviewed as not reaching beyond rea itself, so they do not decide
# anything here. Every flag a tool carries must be in FLAGS or here; a
# new one fails the run until someone reviews it into one of the two.
REVIEWED_UNJUDGED = {
    "mutatesTarget": "rea's own analysis state for the opened artifact (names, comments)",
    "mutatesSession": "rea's session and Evidence records",
    "changesUiState": "rea's own navigation and view state",
    "mayDiscardData": "loss of rea state, not text sent anywhere",
    "idempotent": "retry safety, not an effect",
}

TOOL_NAME = re.compile(r"[a-z0-9_]+")


class Unreadable(Exception):
    """Effects this script cannot vouch for."""


def unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """An object's pairs as a dict, refusing a repeated key.

    `json` keeps the last of two equal keys, so a second `launchesProcess`
    would silently decide.
    """
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise Unreadable(f"the key {key!r} appears twice")
        out[key] = value
    return out


def parse(source: str) -> dict[str, bool]:
    """Map each tool name to whether it is scanned (any of FLAGS set)."""
    try:
        data = json.loads(source, object_pairs_hook=unique_keys)
    except (ValueError, RecursionError) as e:
        raise Unreadable(f"not JSON: {e}") from e
    if not isinstance(data, dict) or not data:
        raise Unreadable("expected a JSON object with at least one tool")
    tools: dict[str, bool] = {}
    for name, effects in data.items():
        if not TOOL_NAME.fullmatch(name):
            raise Unreadable(f"{name!r} is not a tool name")
        if not isinstance(effects, dict):
            raise Unreadable(f"{name}: effects are not an object")
        for flag, value in effects.items():
            if flag not in FLAGS and flag not in REVIEWED_UNJUDGED:
                raise Unreadable(
                    f"{name}: {flag!r} is neither judged (FLAGS) nor reviewed "
                    "as not mattering (REVIEWED_UNJUDGED)"
                )
            if not isinstance(value, bool):
                raise Unreadable(f"{name}: {flag!r} is not true or false")
        for flag in FLAGS:
            if flag not in effects:
                raise Unreadable(f"{name}: does not state {flag!r}")
        tools[name] = any(effects[f] for f in FLAGS)
    return tools


def listed(rust: str) -> list[str]:
    """The names in a Rust file's REA_LOCAL_TOOLS array."""
    m = re.search(r"const REA_LOCAL_TOOLS: &\[&str\] = &\[(.*?)\];", rust, re.DOTALL)
    if not m:
        sys.exit("REA_LOCAL_TOOLS not found")
    return re.findall(r'"([^"]+)"', m.group(1))


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 4) or (len(argv) == 4 and argv[2] != "--check"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        raw = (
            sys.stdin.buffer.read()
            if argv[1] == "-"
            else pathlib.Path(argv[1]).read_bytes()
        )
        tools = parse(raw.decode("utf-8"))
    except (Unreadable, OSError, UnicodeDecodeError) as e:
        print(f"generate-rea-local-tools: {e}", file=sys.stderr)
        return 2
    local = sorted(t for t, scanned in tools.items() if not scanned)
    if len(argv) == 2:
        print("".join(f'    "{t}",\n' for t in local), end="")
        return 0
    have = listed(pathlib.Path(argv[3]).read_text())
    missing = sorted(set(local) - set(have))
    extra = sorted(set(have) - set(local))
    if have != sorted(have) or len(have) != len(set(have)):
        print("REA_LOCAL_TOOLS is not sorted and unique", file=sys.stderr)
        return 1
    for name in missing:
        print(f"missing (local in rea's effects): {name}")
    for name in extra:
        print(f"extra (not local, or gone, in rea's effects): {name}")
    return 1 if missing or extra else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
