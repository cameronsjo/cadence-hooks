#!/usr/bin/env python3
"""Offline tests for scripts/generate-prices.py (cadence-hooks#866).

Never touches the network: every page is the saved fixture in
``scripts/testdata/pricing-page.md`` or an inline string. Run with
``python3 scripts/test_generate_prices.py``.
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import tempfile
import unittest
from unittest import mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "testdata" / "pricing-page.md"

_spec = importlib.util.spec_from_file_location("generate_prices", HERE / "generate-prices.py")
gp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gp)

HEADER = (
    "| Model | Base input tokens | 5m cache writes | 1h cache writes | "
    "Cache hits and refreshes | Output tokens |\n| :-- | :-- | :-- | :-- | :-- | :-- |\n"
)


def page(*rows: str) -> str:
    return "## Model pricing\n\n" + HEADER + "\n".join(rows) + "\n\nprose after\n"


def row(name: str, *rates: str) -> str:
    return f"| {name} | " + " | ".join(rates) + " |"


OPUS = row("Claude Opus 5", "$5 / MTok", "$6.25 / MTok", "$10 / MTok", "$0.50 / MTok", "$25 / MTok")

HAIKU_UP_TO = row(
    "Claude Haiku 5.5 (for prompts up to 100,000 tokens)",
    "$0.10 / MTok", "$0.125 / MTok", "$0.20 / MTok", "$0.01 / MTok", "$0.50 / MTok",
)
HAIKU_OVER = row(
    "Claude Haiku 5.5 (for prompts over 100,000 tokens)",
    "$0.50 / MTok", "$0.625 / MTok", "$1 / MTok", "$0.05 / MTok", "$2.50 / MTok",
)


def committed(models: dict, last_verified: str = "2026-01-01") -> dict:
    return {
        "_meta": {"lastVerified": last_verified, "source": gp.SOURCE_URL, "notes": "n"},
        "models": models,
    }


OPUS_RATES = {
    "inputPerMTok": 5.0,
    "outputPerMTok": 25.0,
    "cacheWritePerMTok": 6.25,
    "cacheWrite1hPerMTok": 10.0,
    "cacheReadPerMTok": 0.5,
}


class ParseTable(unittest.TestCase):
    def test_fixture_parses_only_the_model_pricing_table(self):
        models, notes = gp.parse_pricing(FIXTURE.read_text(encoding="utf-8"))
        self.assertEqual(notes, [])
        # 19 rows in the saved page; the fast-mode and batch tables below it
        # also start with `| Model` and must not be picked up.
        self.assertEqual(len(models), 19)
        self.assertEqual(models["claude-opus-5"], OPUS_RATES)
        self.assertEqual(models["claude-fable-5-1"]["cacheReadPerMTok"], 0.25)
        self.assertEqual(models["claude-sonnet-5"]["inputPerMTok"], 2.0)  # <sup>3</sup> stripped
        self.assertIn("claude-opus-4-1", models)  # "(retired, …)" link stripped
        self.assertIn("claude-mythos-5-1", models)  # "(limited availability)" stripped
        # The two display-name artifacts named in #866: written as parsed.
        self.assertIn("claude-opus-4", models)
        self.assertIn("claude-sonnet-4", models)

    def test_all_zero_page_is_rejected(self):
        zero = row("Claude Opus 5", *["$0.00 / MTok"] * 5)
        with self.assertRaises(gp.PricingError):
            gp.parse_pricing(page(zero))

    def test_rate_above_ceiling_is_rejected(self):
        high = row("Claude Opus 5", "$1001 / MTok", "$1 / MTok", "$1 / MTok", "$1 / MTok", "$1 / MTok")
        with self.assertRaises(gp.PricingError):
            gp.parse_pricing(page(high))

    def test_second_anchor_line_is_rejected(self):
        with self.assertRaises(gp.PricingError):
            gp.parse_pricing(page(OPUS) + "\nBase input tokens again\n")

    def test_missing_table_is_rejected(self):
        with self.assertRaises(gp.PricingError):
            gp.parse_pricing("no table here")

    def test_unrecognized_model_name_is_rejected(self):
        bad = row("Claude <b>Opus</b> 5", "$5 / MTok", "$6.25 / MTok", "$10 / MTok", "$0.50 / MTok", "$25 / MTok")
        with self.assertRaises(gp.PricingError):
            gp.parse_pricing(page(bad))

    def test_duplicate_row_is_rejected(self):
        with self.assertRaises(gp.PricingError):
            gp.parse_pricing(page(OPUS, OPUS))

    def test_prompt_size_tiers_keep_both_tiers_in_either_order(self):
        for rows in ((HAIKU_UP_TO, HAIKU_OVER), (HAIKU_OVER, HAIKU_UP_TO)):
            models, notes = gp.parse_pricing(page(OPUS, *rows))
            haiku = models["claude-haiku-5-5"]
            self.assertEqual(haiku["inputPerMTok"], 0.1)
            self.assertEqual(haiku["outputPerMTok"], 0.5)
            self.assertEqual(haiku["overPrompt"]["tokens"], 100000)
            self.assertEqual(haiku["overPrompt"]["inputPerMTok"], 0.5)
            self.assertEqual(haiku["overPrompt"]["outputPerMTok"], 2.5)
            self.assertEqual(notes, [])
            self.assertNotIn("overPrompt", models["claude-opus-5"])

    def test_unpaired_or_mismatched_tiers_are_rejected(self):
        other_bound = HAIKU_OVER.replace("100,000", "200,000")
        bad_wording = HAIKU_OVER.replace("for prompts over", "for batches over")
        for rows in (
            (HAIKU_UP_TO,),
            (OPUS, HAIKU_OVER),
            (HAIKU_UP_TO, other_bound),
            (HAIKU_UP_TO, HAIKU_UP_TO),
            (HAIKU_UP_TO, HAIKU_OVER, HAIKU_OVER),
            (HAIKU_UP_TO, bad_wording),
            (bad_wording,),
            (HAIKU_OVER.replace("100,000", "1,000,000,000"),),
            tuple(r.replace("100,000", "1,000,000,000") for r in (HAIKU_UP_TO, HAIKU_OVER)),
            (HAIKU_UP_TO, HAIKU_OVER.replace(" (for prompts over 100,000 tokens)", "")),
        ):
            with self.subTest(rows=rows), self.assertRaises(gp.PricingError):
                gp.parse_pricing(page(*rows))

    def test_a_lone_tier_in_other_wording_is_refused(self):
        # cadence-hooks#1710: with the lower row gone, the remaining row must
        # not be read as the base price, whatever case or word it uses.
        for wording in ("(Prompts > 100K)", "(long context)", "(INPUT over 100K)", "(TOKENS over 100K)"):
            lone = HAIKU_OVER.replace("(for prompts over 100,000 tokens)", wording)
            with self.subTest(wording=wording), self.assertRaises(gp.PricingError):
                gp.parse_pricing(page(OPUS, lone))

    def test_a_link_target_is_not_read_as_tier_wording(self):
        # cadence-hooks#1710: a URL containing `tokens` in the name cell used
        # to fail the whole refresh.
        linked = row(
            "Claude Haiku 3.5 ([retired](https://example.com/docs/tokens-and-context))",
            "$0.80 / MTok", "$1 / MTok", "$1.60 / MTok", "$0.08 / MTok", "$4 / MTok",
        )
        models, _ = gp.parse_pricing(page(OPUS, linked))
        self.assertIn("claude-haiku-3-5", models)

    def test_zero_rate_in_the_dropped_tier_is_rejected(self):
        with self.assertRaises(gp.PricingError):
            gp.parse_pricing(page(HAIKU_UP_TO, HAIKU_OVER.replace("$2.50", "$0.00")))

    def test_refresh_writes_the_upper_tier_and_round_trips(self):
        with tempfile.TemporaryDirectory() as tmp:
            prices, saved, body = (Path(tmp) / n for n in ("prices.json", "page.md", "body.md"))
            prices.write_text(json.dumps(committed({"claude-opus-5": OPUS_RATES})), encoding="utf-8")
            saved.write_text(page(OPUS, HAIKU_UP_TO, HAIKU_OVER), encoding="utf-8")
            argv = ["--refresh", "--prices", str(prices), "--page", str(saved), "--body-file", str(body)]
            self.assertEqual(gp.main(argv), 0)
            self.assertIn("claude-haiku-5-5 overPrompt added", body.read_text(encoding="utf-8"))
            haiku = json.loads(prices.read_text(encoding="utf-8"))["models"]["claude-haiku-5-5"]
            self.assertEqual(haiku["overPrompt"]["tokens"], 100000)
            # The written file is canonical, so --check passes on it.
            self.assertEqual(gp.main(["--check", "--prices", str(prices)]), 0)
            # A second run with the same page changes nothing.
            self.assertEqual(gp.main(argv), 0)
            self.assertIn("- none", body.read_text(encoding="utf-8"))

    def test_an_upper_tier_move_over_ten_x_is_refused(self):
        models, _ = gp.parse_pricing(page(OPUS, HAIKU_UP_TO, HAIKU_OVER))
        moved = json.loads(json.dumps(models))
        moved["claude-haiku-5-5"]["overPrompt"]["outputPerMTok"] = 30.0
        with self.assertRaises(gp.PricingError):
            gp.refresh({"models": models}, moved, allow_removals=False, today="2026-11-30")

    def test_a_malformed_committed_upper_tier_is_refused(self):
        models, _ = gp.parse_pricing(page(OPUS, HAIKU_UP_TO, HAIKU_OVER))
        for bad in ({"tokens": 0}, {"tokens": True}, {"tokens": 100000}, "x"):
            broken = json.loads(json.dumps(models))
            over = broken["claude-haiku-5-5"]["overPrompt"]
            broken["claude-haiku-5-5"]["overPrompt"] = bad if isinstance(bad, str) else {**over, **bad}
            if isinstance(bad, dict) and set(bad) == {"tokens"} and bad["tokens"] == 100000:
                del broken["claude-haiku-5-5"]["overPrompt"]["inputPerMTok"]
            with self.subTest(bad=bad), self.assertRaises(gp.PricingError):
                gp.validate_models(broken)

    def test_error_messages_carry_no_page_text(self):
        marker = "INJECTED-MARKER"
        bad = row(f"Claude Opus 5 {marker}", "$5 / MTok", "$1 / MTok", "$1 / MTok", "$1 / MTok", "$1 / MTok")
        with self.assertRaises(gp.PricingError) as ctx:
            gp.parse_pricing(page(bad))
        self.assertNotIn(marker, str(ctx.exception))


class Refresh(unittest.TestCase):
    def test_unchanged_rates_freeze_last_verified(self):
        meta, models, changes, _ = gp.refresh(
            committed({"claude-opus-5": OPUS_RATES}),
            {"claude-opus-5": dict(OPUS_RATES)},
            allow_removals=False,
            today="2026-09-29",
        )
        self.assertEqual(meta["lastVerified"], "2026-01-01")
        self.assertEqual(changes, [])
        self.assertEqual(models, {"claude-opus-5": OPUS_RATES})

    def test_changed_rate_moves_last_verified(self):
        new = dict(OPUS_RATES, inputPerMTok=4.0)
        meta, models, changes, _ = gp.refresh(
            committed({"claude-opus-5": OPUS_RATES}),
            {"claude-opus-5": new},
            allow_removals=False,
            today="2026-09-29",
        )
        self.assertEqual(meta["lastVerified"], "2026-09-29")
        self.assertEqual(models["claude-opus-5"]["inputPerMTok"], 4.0)
        self.assertEqual(len(changes), 1)

    def test_more_than_tenfold_move_is_rejected(self):
        with self.assertRaises(gp.PricingError):
            gp.refresh(
                committed({"claude-opus-5": OPUS_RATES}),
                {"claude-opus-5": dict(OPUS_RATES, outputPerMTok=251.0)},
                allow_removals=False,
                today="2026-09-29",
            )

    def test_removal_blocks_without_flag_and_keeps_row_with_it(self):
        old = committed({"claude-opus-5": OPUS_RATES, "claude-opus-3": OPUS_RATES})
        page_models = {"claude-opus-5": dict(OPUS_RATES)}
        with self.assertRaises(gp.PricingError):
            gp.refresh(old, page_models, allow_removals=False, today="2026-09-29")
        meta, models, _, notes = gp.refresh(old, page_models, allow_removals=True, today="2026-09-29")
        self.assertIn("claude-opus-3", models)
        self.assertEqual(meta["lastVerified"], "2026-01-01")
        self.assertTrue(any("claude-opus-3" in note for note in notes))

    def test_multiplier_drift_is_a_note_not_a_block(self):
        cheap_read = dict(OPUS_RATES, cacheReadPerMTok=0.125)
        _, models, _, notes = gp.refresh(
            committed({"claude-opus-5": OPUS_RATES}),
            {"claude-opus-5": cheap_read},
            allow_removals=False,
            today="2026-09-29",
        )
        self.assertEqual(models["claude-opus-5"]["cacheReadPerMTok"], 0.125)
        self.assertTrue(any("cacheReadPerMTok" in note for note in notes))

    def test_new_row_below_rate_floor_is_rejected(self):
        tiny = dict(OPUS_RATES, cacheReadPerMTok=0.0005)
        with self.assertRaises(gp.PricingError) as ctx:
            gp.refresh(
                committed({"claude-opus-5": OPUS_RATES}),
                {"claude-opus-5": dict(OPUS_RATES), "claude-opus-6": tiny},
                allow_removals=False,
                today="2026-09-29",
            )
        self.assertIn("claude-opus-6", str(ctx.exception))

    def test_new_row_at_the_cheapest_real_rate_is_accepted(self):
        cheap = dict(OPUS_RATES, cacheReadPerMTok=0.08)
        _, models, _, _ = gp.refresh(
            committed({"claude-opus-5": OPUS_RATES}),
            {"claude-opus-5": dict(OPUS_RATES), "claude-opus-6": cheap},
            allow_removals=False,
            today="2026-09-29",
        )
        self.assertEqual(models["claude-opus-6"]["cacheReadPerMTok"], 0.08)


class RenderAndCheck(unittest.TestCase):
    def test_render_is_sorted_and_round_trips(self):
        text = gp.render(
            {"lastVerified": "d", "source": "s", "notes": "n"},
            {"claude-zed-1": OPUS_RATES, "claude-abc-1": dict(OPUS_RATES, cacheReadPerMTok=0.025)},
        )
        data = json.loads(text)
        self.assertEqual(list(data["models"]), ["claude-abc-1", "claude-zed-1"])
        self.assertIn('"cacheReadPerMTok": 0.025', text)
        self.assertIn('"inputPerMTok": 5.00', text)
        self.assertEqual(gp.canonical_text(data), text)

    def test_committed_prices_json_passes_check(self):
        self.assertEqual(gp.main(["--check"]), 0)

    def test_check_rejects_a_non_canonical_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "prices.json"
            path.write_text(json.dumps(committed({"claude-opus-5": OPUS_RATES})), encoding="utf-8")
            self.assertEqual(gp.main(["--check", "--prices", str(path)]), 1)
            self.assertEqual(gp.main(["--format", "--prices", str(path)]), 0)
            self.assertEqual(gp.main(["--check", "--prices", str(path)]), 0)

    def test_check_rejects_a_zero_rate(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "prices.json"
            zero = dict(OPUS_RATES, inputPerMTok=0.0)
            path.write_text(json.dumps(committed({"claude-opus-5": zero})), encoding="utf-8")
            self.assertEqual(gp.main(["--check", "--prices", str(path)]), 1)

    def test_refresh_from_saved_page_writes_body_without_page_prose(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "prices.json"
            body = Path(tmp) / "body.md"
            path.write_text(
                gp.render(
                    {"lastVerified": "2026-01-01", "source": gp.SOURCE_URL, "notes": "n"},
                    {"claude-opus-5": OPUS_RATES},
                ),
                encoding="utf-8",
            )
            rc = gp.main(
                ["--refresh", "--page", str(FIXTURE), "--prices", str(path),
                 "--body-file", str(body), "--today", "2026-09-29"]
            )
            self.assertEqual(rc, 0)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(len(data["models"]), 19)
            self.assertEqual(data["_meta"]["lastVerified"], "2026-09-29")
            text = body.read_text(encoding="utf-8")
            self.assertIn("claude-opus-5-5 added", text)
            self.assertNotIn("glasswing", text)  # a link on the page, never echoed
            self.assertNotIn("Batch", text)


class SlugPattern(unittest.TestCase):
    def test_trailing_newline_slug_is_rejected(self):
        # `$` matches before a trailing newline; the pattern must match the whole id.
        with self.assertRaises(gp.PricingError):
            gp.validate_models({"claude-opus-5\n": OPUS_RATES})
        gp.validate_models({"claude-opus-5": OPUS_RATES})


class FetchGuards(unittest.TestCase):
    def test_http_exception_is_reported_by_class_name_only(self):
        marker = "PARTIAL-BODY-MARKER"
        opener = mock.Mock()
        opener.open.side_effect = http.client.IncompleteRead(marker.encode())
        with mock.patch.object(gp.urllib.request, "build_opener", return_value=opener):
            with self.assertRaises(gp.PricingError) as ctx:
                gp.fetch()
        self.assertEqual(str(ctx.exception), "fetch failed (IncompleteRead)")
        self.assertNotIn(marker, str(ctx.exception))

    def test_media_type_ignores_parameters(self):
        self.assertEqual(gp.media_type("text/markdown; charset=utf-8"), "text/markdown")
        self.assertEqual(gp.media_type("Text/Markdown"), "text/markdown")
        self.assertNotEqual(gp.media_type("text/html; charset=utf-8"), "text/markdown")
        self.assertNotEqual(gp.media_type(None), "text/markdown")

    def test_url_allowlist(self):
        gp.assert_allowed_url(gp.SOURCE_URL)
        for url in (
            "http://platform.claude.com/docs/en/about-claude/pricing.md",
            "https://evil.example/pricing.md",
            "https://platform.claude.com.evil.example/x",
            "file:///etc/passwd",
        ):
            with self.assertRaises(gp.PricingError, msg=url):
                gp.assert_allowed_url(url)


if __name__ == "__main__":
    unittest.main(verbosity=2)
