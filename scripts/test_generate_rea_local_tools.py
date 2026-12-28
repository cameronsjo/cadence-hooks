#!/usr/bin/env python3
"""Offline tests for generate-rea-local-tools.py and print-rea-tool-effects.mjs.

The generator reads inline JSON; the printer runs under `node` against a fake
package in a temp dir. Run with
``python3 scripts/test_generate_rea_local_tools.py``.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRINTER = HERE / "print-rea-tool-effects.mjs"
_spec = importlib.util.spec_from_file_location(
    "generate_rea", HERE / "generate-rea-local-tools.py"
)
assert _spec and _spec.loader
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)


def effects(**overrides: object) -> dict[str, object]:
    """A tool's full flag set, every flag false but `idempotent`."""
    flags = dict.fromkeys((*gen.FLAGS, *gen.REVIEWED_UNJUDGED), False)
    return {**flags, "idempotent": True, **overrides}


def run_main(*args: str) -> tuple[int, str, str]:
    """`main`'s exit code, stdout and stderr."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = gen.main(["generate-rea-local-tools.py", *args])
    return code, out.getvalue(), err.getvalue()


class ParseTest(unittest.TestCase):
    def refuses(self, tools: object, pattern: str) -> None:
        source = tools if isinstance(tools, str) else json.dumps(tools)
        with self.assertRaisesRegex(gen.Unreadable, pattern):
            gen.parse(source)

    def test_each_judged_flag_alone_makes_a_tool_scanned(self) -> None:
        for flag in gen.FLAGS:
            with self.subTest(flag):
                tools = {"a": effects(**{flag: True}), "b": effects()}
                self.assertEqual(gen.parse(json.dumps(tools)), {"a": True, "b": False})

    def test_reviewed_flags_do_not_decide(self) -> None:
        on = dict.fromkeys(gen.REVIEWED_UNJUDGED, True)
        self.assertEqual(
            gen.parse(json.dumps({"set_comment": effects(**on)})),
            {"set_comment": False},
        )

    def test_a_tool_that_omits_a_judged_flag_fails_loud(self) -> None:
        for flag in gen.FLAGS:
            with self.subTest(flag):
                flags = effects()
                del flags[flag]
                self.refuses({"a": flags}, f"a: does not state '{flag}'")

    def test_a_flag_nobody_reviewed_fails_loud(self) -> None:
        # Even at false: a new flag is reviewed once, not per tool.
        for value in (True, False):
            with self.subTest(value):
                self.refuses(
                    {"ping": effects(sendsTelemetry=value)},
                    "ping: 'sendsTelemetry' is neither judged",
                )

    def test_a_value_that_is_not_a_boolean_fails_loud(self) -> None:
        for value in (0, None, "", "false", [], {}):
            with self.subTest(value):
                self.refuses(
                    {"a": effects(launchesProcess=value)},
                    "a: 'launchesProcess' is not true or false",
                )

    def test_a_repeated_key_fails_loud(self) -> None:
        flags = json.dumps(effects(launchesProcess=True))
        self.refuses(
            '{"a": ' + flags[:-1] + ', "launchesProcess": false}}',
            "'launchesProcess' appears twice",
        )
        self.refuses(
            '{"a": ' + flags + ', "a": ' + json.dumps(effects()) + "}",
            "'a' appears twice",
        )

    def test_another_shape_fails_loud(self) -> None:
        self.refuses("", "not JSON")
        self.refuses("export const TOOL_EFFECTS = {};", "not JSON")
        self.refuses({}, "at least one tool")
        self.refuses([effects()], "at least one tool")
        self.refuses({"a": True}, "a: effects are not an object")

    def test_a_name_that_is_not_a_tool_name_fails_loud(self) -> None:
        # It would be printed into a Rust string literal.
        for name in ('a", "gdb_console', "a\n", "", "Ping"):
            with self.subTest(name):
                self.refuses({name: effects()}, "is not a tool name")


class CliTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def write(self, name: str, text: str) -> str:
        path = self.dir / name
        path.write_text(text)
        return str(path)

    def test_prints_the_local_tools_sorted(self) -> None:
        tools = {
            "xrefs": effects(),
            "gdb_console": effects(launchesProcess=True),
            "comment": effects(),
        }
        path = self.write("effects.json", json.dumps(tools))
        self.assertEqual(run_main(path), (0, '    "comment",\n    "xrefs",\n', ""))

    def test_a_dash_reads_stdin(self) -> None:
        for source, want in (
            (json.dumps({"xrefs": effects()}), (0, '    "xrefs",\n')),
            ("", (2, "")),  # the printer failed upstream in the pipe
        ):
            with self.subTest(source[:10]):
                got = subprocess.run(
                    [sys.executable, str(HERE / "generate-rea-local-tools.py"), "-"],
                    input=source,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                self.assertEqual((got.returncode, got.stdout), want)

    def test_check_lists_both_differences(self) -> None:
        path = self.write(
            "effects.json", json.dumps({"comment": effects(), "xrefs": effects()})
        )
        rust = 'const REA_LOCAL_TOOLS: &[&str] = &[\n    "comment",\n    "%s",\n];\n'
        same = self.write("same.rs", rust % "xrefs")
        self.assertEqual(run_main(path, "--check", same), (0, "", ""))
        other = self.write("other.rs", rust % "gone")
        code, out, _ = run_main(path, "--check", other)
        self.assertEqual(code, 1)
        self.assertIn("missing (local in rea's effects): xrefs", out)
        self.assertIn("extra (not local, or gone, in rea's effects): gone", out)

    def test_unreadable_input_exits_2_and_prints_no_list(self) -> None:
        bad = self.write("bad.json", json.dumps({"a": {}}))
        latin = self.dir / "latin.json"
        latin.write_bytes(b'{"\xe9": {}}')
        for path in (bad, str(latin), str(self.dir / "absent.json")):
            with self.subTest(path):
                code, out, err = run_main(path)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("generate-rea-local-tools: ", err)


class PrinterTest(unittest.TestCase):
    def run_printer(self, module: str | None) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as d:
            package = Path(d)
            (package / "package.json").write_text('{"type": "module"}')
            contracts = package / "dist" / "contracts"
            contracts.mkdir(parents=True)
            if module is not None:
                (contracts / "toolContracts.js").write_text(module)
            return subprocess.run(
                ["node", str(PRINTER), d], capture_output=True, text=True, timeout=60
            )

    def test_prints_evaluated_effects_the_generator_reads(self) -> None:
        # A spread, a merged constant and a later assignment: the shapes the
        # old text matcher could not follow arrive as plain values.
        module = f"""
            const base = {json.dumps(effects())};
            const remote = {{ ...base, accessesNetwork: true }};
            export const TOOL_CONTRACTS = [
              {{ name: "xrefs", effects: base }},
              {{ name: "fetch_page", effects: {{ ...remote }} }},
              {{ name: "run_tool", effects: {{ ...base }} }},
            ];
            TOOL_CONTRACTS[2].effects.launchesProcess = true;
        """
        got = self.run_printer(module)
        self.assertEqual((got.returncode, got.stderr), (0, ""))
        self.assertEqual(
            gen.parse(got.stdout),
            {"xrefs": False, "fetch_page": True, "run_tool": True},
        )

    def test_the_full_effects_decide_not_the_session_ones(self) -> None:
        # rea's `sessionEffects` leaves out what a provider may do.
        contract = {
            "name": "list_strings",
            "effects": effects(launchesProcess=True),
            "sessionEffects": effects(),
        }
        got = self.run_printer(
            f"export const TOOL_CONTRACTS = [{json.dumps(contract)}];"
        )
        self.assertEqual(gen.parse(got.stdout), {"list_strings": True})

    def test_a_contract_it_cannot_vouch_for_exits_2_with_no_output(self) -> None:
        cases = {
            "cannot load": None,
            "exports no TOOL_CONTRACTS": "export const OTHER = [];",
            "has no name": "export const TOOL_CONTRACTS = [{ effects: {} }];",
            "a: no effects object": 'export const TOOL_CONTRACTS = [{ name: "a" }];',
            "a: sendsTelemetry is not a boolean": "export const TOOL_CONTRACTS = "
            '[{ name: "a", effects: { sendsTelemetry: undefined } }];',
            "a: listed twice": "export const TOOL_CONTRACTS = "
            '[{ name: "a", effects: {} }, { name: "a", effects: {} }];',
        }
        for message, module in cases.items():
            with self.subTest(message):
                got = self.run_printer(module)
                self.assertEqual((got.returncode, got.stdout), (2, ""))
                self.assertIn(message, got.stderr)


if __name__ == "__main__":
    unittest.main()
