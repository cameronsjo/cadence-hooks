#!/usr/bin/env python3
"""Old-vs-new differential for `cadence-hooks doctor --quiet`.

Runs two builds of the binary over staged configurations, one per blocker kind
plus the demotions and the enforcement switches, and fails when any scenario's
stdout, exit code, or metrics-dir side effects differ between them. Each side
of each scenario gets its own fresh HOME, CADENCE_MARKER_DIR and
CADENCE_METRICS_DIR, so the once-a-day blocker gate starts empty on both.

Every scenario also states what the OLD build must print (a blocker envelope,
or nothing), so a scenario that stops staging its blocker fails here instead of
comparing two empty outputs.

Usage: scripts/doctor-quiet-diff.py <old-binary> <new-binary>
Exit 0: no differences. Exit 1: a difference or a hollow scenario. Exit 2: usage.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ENVELOPE = "cadence-system-message"
PLUGIN = "p@mk"

# (name, hook commands, overrides, expect_blocker). expect_blocker None: the
# scenario is about the bypass lines, not a blocker. Overrides:
#   enabled: value for enabledPlugins[p@mk] (None = no entry)
#   listed: marketplace.json lists p
#   pin: "present" | "missing"
#   scope: "user" | "other-project"
#   failopen: "<ns> <sub>" wired in user settings, with a current-version
#             version_mismatch row for it in failopen.jsonl
#   env: extra environment
SCENARIOS = [
    ("clean", ["cadence-hooks cadence terminology"], {}, False),
    ("shell-expansion",
     ["'${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh' cadence terminology"], {}, True),
    ("unknown-subcommand", ["cadence-hooks cadence no-such-hook"], {}, True),
    ("wrong-namespace", ["cadence-hooks guardrails terminology"], {}, True),
    ("group-flag", ["cadence-hooks group --x cadence/terminology"], {}, True),
    ("group-quoting", ["cadence-hooks group 'cadence/terminology"], {}, True),
    ("group-not-tool-check", ["cadence-hooks group guardrails/enforcement-status"], {}, True),
    ("group-bad-form", ["cadence-hooks group terminology"], {}, True),
    ("missing-cli", ["doctor-diff-no-such-cli --run"], {}, True),
    ("unenabled-plugin", ["cadence-hooks cadence terminology"], {"enabled": None}, True),
    ("removed-upstream-inert", ["cadence-hooks cadence no-such-hook"], {"listed": False}, True),
    ("version-mismatch-wired", ["cadence-hooks cadence terminology"],
     {"failopen": "cadence no-such-hook"}, True),
    ("missing-pin", ["cadence-hooks cadence terminology"], {"pin": "missing"}, True),
    ("disabled-plugin-demoted", ["cadence-hooks cadence no-such-hook"], {"enabled": False}, False),
    ("other-project-demoted", ["cadence-hooks cadence no-such-hook"],
     {"scope": "other-project"}, False),
    ("bypass", ["cadence-hooks cadence no-such-hook"], {"env": {"CADENCE_BYPASS": "1"}}, True),
    ("disable-protected", ["cadence-hooks cadence terminology"],
     {"env": {"CADENCE_DISABLE": "git-safety"}}, None),
    ("disable-unprotected", ["cadence-hooks cadence terminology"],
     {"env": {"CADENCE_DISABLE": "terminology"}}, None),
]


def stage(root: Path, commands: list[str], o: dict, version: str) -> tuple[Path, Path]:
    home = root / "home"
    plugins = home / ".claude" / "plugins"
    market = plugins / "marketplaces" / "mk"
    pin = plugins / "cache" / "mk" / "p" / "v1"
    project = root / "project"
    other = root / "other"
    for d in (market / ".claude-plugin", project, other, root / "metrics", root / "markers"):
        d.mkdir(parents=True, exist_ok=True)
    if o.get("pin", "present") == "present":
        (pin / "hooks").mkdir(parents=True)
        hooks = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": c} for c in commands]}]}}
        (pin / "hooks" / "hooks.json").write_text(json.dumps(hooks, indent=2))
    install = {"scope": "user", "installPath": str(pin), "version": "v1"}
    if o.get("scope") == "other-project":
        install = {**install, "scope": "project", "projectPath": str(other)}
    (plugins / "installed_plugins.json").write_text(
        json.dumps({"version": 2, "plugins": {PLUGIN: [install]}}))
    (plugins / "known_marketplaces.json").write_text(json.dumps({"mk": {
        "source": {"source": "github", "repo": "example/mk"},
        "installLocation": str(market)}}))
    listed = [{"name": "p"}] if o.get("listed", True) else [{"name": "q"}]
    (market / ".claude-plugin" / "marketplace.json").write_text(json.dumps({"plugins": listed}))
    enabled = o.get("enabled", True)
    # An unrelated entry keeps enabledPlugins present, so "no entry" means p's.
    settings = {"enabledPlugins": {"other@mk": True}}
    if enabled is not None:
        settings["enabledPlugins"][PLUGIN] = enabled
    if o.get("failopen"):
        # Wired in user settings, not the plugin: the hooks.json scan does not
        # read settings, so the fail-open row is the only thing that blocks.
        settings["hooks"] = {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": "cadence-hooks " + o["failopen"]}]}]}
    (home / ".claude" / "settings.json").write_text(json.dumps(settings))
    if o.get("failopen"):
        ns, sub = o["failopen"].split()
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        row = {"reason": "version_mismatch", "namespace": ns, "subcommand": sub,
               "binaryVersion": version, "ts": ts}
        (root / "metrics" / "failopen.jsonl").write_text(json.dumps(row) + "\n")
    subprocess.run(["git", "init", "-q", str(project)], check=True)
    return home, project


def side_effects(root: Path) -> list[str]:
    """Metrics and marker files after the run: names and line counts only."""
    out = []
    for base in ("metrics", "markers"):
        for p in sorted((root / base).rglob("*")):
            if p.is_file():
                # The marker subdirectory name hashes the scenario's temp path.
                rel = re.sub(r"cadence-hooks-[0-9a-f]+", "cadence-hooks-<hash>",
                             str(p.relative_to(root)))
                out.append(f"{rel}:{len(p.read_bytes().splitlines())}")
    return out


def run_side(binary: str, name: str, commands: list[str], o: dict, version: str) -> tuple:
    with tempfile.TemporaryDirectory(prefix=f"dqd-{name}.") as tmp:
        root = Path(tmp).resolve()
        home, project = stage(root, commands, o, version)
        # The wired commands name `cadence-hooks`; without it on PATH every
        # scenario would also carry a missing-CLI blocker.
        bindir = root / "bin"
        bindir.mkdir()
        (bindir / "cadence-hooks").symlink_to(binary)
        env = {
            "PATH": f"{bindir}:/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(home),
            "CLAUDE_CONFIG_DIR": str(home / ".claude"),
            "CADENCE_METRICS_DIR": str(root / "metrics"),
            "CADENCE_MARKER_DIR": str(root / "markers"),
            **o.get("env", {}),
        }
        r = subprocess.run([binary, "doctor", "--quiet"], cwd=project, env=env,
                           capture_output=True, text=True, check=False)
        return r.stdout.replace(str(root), "<tmp>"), r.returncode, side_effects(root)


def main(argv: list[str]) -> int:
    if len(argv) != 3 or not all(os.access(b, os.X_OK) for b in argv[1:]):
        print(__doc__, file=sys.stderr)
        return 2
    old, new = (str(Path(b).resolve()) for b in argv[1:])
    version = subprocess.run([old, "--version"], capture_output=True, text=True,
                             check=True).stdout.split()[-1]
    failed = 0
    for name, commands, o, expect_blocker in SCENARIOS:
        a = run_side(old, name, commands, o, version)
        b = run_side(new, name, commands, o, version)
        problems = []
        if expect_blocker is not None and (ENVELOPE in a[0]) != expect_blocker:
            problems.append("old build " + ("printed no" if expect_blocker else "printed a")
                            + " blocker envelope: the scenario does not stage what it names")
        for label, x, y in (("stdout", a[0], b[0]), ("exit", a[1], b[1]),
                            ("side effects", a[2], b[2])):
            if x != y:
                problems.append(f"{label} differs:\n--- old\n{x}\n--- new\n{y}")
        status = "FAIL" if problems else "PASS"
        print(f"{status} {name} (exit {a[1]}, {len(a[0].splitlines())} stdout line(s))")
        for p in problems:
            print("  " + p.replace("\n", "\n  "))
        failed += bool(problems)
    print(f"{len(SCENARIOS) - failed}/{len(SCENARIOS)} scenarios identical")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
