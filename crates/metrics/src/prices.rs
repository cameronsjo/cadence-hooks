//! Model price table for cost computation.
//!
//! The table is embedded at build time via `include_str!` so the binary always
//! has a usable default, even when no plugin config directory is present. An
//! override may be supplied — `CADENCE_METRICS_PRICES` (env) takes precedence
//! over a `--prices <path>` argument, which takes precedence over the embedded
//! table. A missing or malformed override silently falls back to embedded.

use serde::Deserialize;
use std::collections::HashMap;

/// Per-million-token prices for one model. Field names map to the JSON schema
/// shipped in `prices.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct ModelPrice {
    #[serde(rename = "inputPerMTok")]
    pub input_per_mtok: f64,
    #[serde(rename = "outputPerMTok")]
    pub output_per_mtok: f64,
    /// Rate for a 5-minute (default TTL) cache write.
    #[serde(rename = "cacheWritePerMTok")]
    pub cache_write_per_mtok: f64,
    /// Rate for a 1-hour TTL cache write. Optional so an operator override file
    /// written against the older four-field schema still loads — see
    /// [`ModelPrice::cache_write_1h`] for what absence costs.
    #[serde(rename = "cacheWrite1hPerMTok", default)]
    pub cache_write_1h_per_mtok: Option<f64>,
    #[serde(rename = "cacheReadPerMTok")]
    pub cache_read_per_mtok: f64,
    /// Rates for a request whose prompt is over a token bound, for a model
    /// priced by prompt size (`claude-haiku-5-5`, cameronsjo/cadence-hooks#1710).
    /// The token scan puts such a message in a `<model>@over-<bound>` bucket,
    /// and [`Prices::get`] resolves that key to these rates.
    #[serde(rename = "overPrompt", default)]
    pub over_prompt: Option<Box<OverPrompt>>,
}

/// The upper tier of a model priced by prompt size: the bound, and the rates
/// for a prompt over it.
#[derive(Debug, Clone, Deserialize)]
pub struct OverPrompt {
    /// The prompt size, in tokens, above which these rates apply.
    pub tokens: u64,
    #[serde(flatten)]
    pub price: ModelPrice,
}

/// Separates a model id from its prompt-size tier in a token-scan bucket key:
/// `claude-haiku-5-5@over-100000`.
pub const OVER_PROMPT_SEP: &str = "@over-";

/// The bucket key for a message on `model` with a prompt of `prompt_tokens`:
/// `model` itself, or `<model>@over-<bound>` when the embedded table prices
/// that model by prompt size and the prompt is over the bound. The embedded
/// table decides, so a key does not depend on which override a later price
/// lookup reads.
pub fn tier_key(model: &str, prompt_tokens: u64) -> Option<String> {
    static EMBEDDED_PRICES: std::sync::OnceLock<Prices> = std::sync::OnceLock::new();
    let over = EMBEDDED_PRICES
        .get_or_init(Prices::embedded)
        .get(model)?
        .over_prompt
        .as_ref()?;
    (prompt_tokens > over.tokens).then(|| format!("{model}{OVER_PROMPT_SEP}{}", over.tokens))
}

impl ModelPrice {
    /// The 1-hour cache-write rate, falling back to
    /// [`CACHE_WRITE_1H_INPUT_MULTIPLIER`] times base input when the table
    /// omits it.
    ///
    /// The fallback *invents* a rate: it is right for every model priced on the
    /// standard multiplier and wrong for any model that is not — and this table
    /// already contains such a model, since `claude-fable-5-1`'s cache *read*
    /// is 0.025x rather than the usual 0.1x. It exists so an override file
    /// written against the older four-field schema keeps working rather than
    /// silently pricing 1-hour writes at zero, which is the worse of the two
    /// failures: a guessed rate is wrong by a bounded factor, a zero is wrong
    /// by the whole amount. The embedded table always states the rate, and
    /// `every_embedded_model_declares_a_1h_cache_write_rate` keeps it that way.
    pub fn cache_write_1h(&self) -> f64 {
        self.cache_write_1h_per_mtok
            .unwrap_or(self.input_per_mtok * CACHE_WRITE_1H_INPUT_MULTIPLIER)
    }
}

/// The full price table: model name -> prices.
#[derive(Debug, Clone, Deserialize)]
pub struct Prices {
    pub models: HashMap<String, ModelPrice>,
}

/// The largest price table `load` and `load_strict` read. The embedded table
/// is a few KiB, so this leaves room without letting a path swapped for
/// `/dev/zero` exhaust memory.
pub const MAX_PRICE_TABLE_BYTES: u64 = 1024 * 1024;

/// The default table, compiled into the binary.
const EMBEDDED: &str = include_str!("../prices.json");

/// Anthropic's published multiplier over base input for a 1-hour-TTL cache
/// write (a 5-minute write is 1.25x). Used only as a fallback for an override
/// file that omits the rate — the embedded table states every rate outright.
const CACHE_WRITE_1H_INPUT_MULTIPLIER: f64 = 2.0;

impl Prices {
    /// Read and validate an override table. The read is bounded and refuses
    /// anything that is not a regular file, so a FIFO cannot hang the caller.
    fn read_override(p: &str) -> Result<Self, String> {
        let contents = crate::price_transcript::read_transcript(p, MAX_PRICE_TABLE_BYTES)
            .map_err(|e| format!("cannot read price table: {e}"))?;
        let prices = serde_json::from_str::<Prices>(&contents)
            .map_err(|e| format!("cannot parse price table {p:?}: {e}"))?;
        prices
            .validate()
            .map_err(|e| format!("price table {p:?}: {e}"))?;
        Ok(prices)
    }

    /// Rejects a table that parses but cannot price anything: no models, or a
    /// rate that is negative or not finite.
    fn validate(&self) -> Result<(), String> {
        if self.models.is_empty() {
            return Err("has no models".into());
        }
        for (model, p) in &self.models {
            // An absent 1h rate is skipped; `cache_write_1h()` derives it from
            // the already-checked input rate.
            let rates = [
                ("input", p.input_per_mtok),
                ("output", p.output_per_mtok),
                ("cache-write", p.cache_write_per_mtok),
                ("cache-write-1h", p.cache_write_1h_per_mtok.unwrap_or(0.0)),
                ("cache-read", p.cache_read_per_mtok),
            ];
            if let Some((name, _)) = rates.iter().find(|(_, r)| !r.is_finite() || *r < 0.0) {
                return Err(format!(
                    "model {model:?} has a negative or non-finite {name} rate"
                ));
            }
            if let Some(over) = &p.over_prompt {
                let o = &over.price;
                let rates = [
                    o.input_per_mtok,
                    o.output_per_mtok,
                    o.cache_write_per_mtok,
                    o.cache_write_1h_per_mtok.unwrap_or(0.0),
                    o.cache_read_per_mtok,
                ];
                if over.tokens == 0
                    || o.over_prompt.is_some()
                    || rates.iter().any(|r| !r.is_finite() || *r < 0.0)
                {
                    return Err(format!("model {model:?} has an invalid overPrompt tier"));
                }
            }
        }
        Ok(())
    }

    /// Parse the embedded default table. Panics only if the embedded JSON is
    /// malformed — a build-time invariant, not a runtime condition.
    pub fn embedded() -> Self {
        serde_json::from_str(EMBEDDED).expect("embedded prices.json must be valid")
    }

    /// Resolve the price table, honoring overrides:
    /// `CADENCE_METRICS_PRICES` env > `path` arg > embedded default.
    /// Any unreadable or unparseable override degrades to the embedded table.
    pub fn load(path: Option<&str>) -> Self {
        let override_path = std::env::var("CADENCE_METRICS_PRICES")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| path.map(String::from));

        if let Some(p) = override_path
            && let Ok(prices) = Self::read_override(&p)
        {
            return prices;
        }
        Self::embedded()
    }

    /// Like [`Prices::load`], but an override that is named and cannot be
    /// read or parsed is an error rather than a silent fall back to the
    /// embedded table. For a CLI caller that asked for a specific table.
    ///
    /// A table that is valid but lacks a model still lists that model under
    /// `unpricedModels`; callers must treat a non-empty `unpricedModels` as
    /// "not priced", never as `$0`.
    pub fn load_strict(path: Option<&str>) -> Result<Self, String> {
        let override_path = std::env::var("CADENCE_METRICS_PRICES")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| path.map(String::from));
        let Some(p) = override_path else {
            return Ok(Self::embedded());
        };
        Self::read_override(&p)
    }

    /// Look up prices for a model, if present in the table.
    ///
    /// Tries an exact key first, so a deliberately dated row in the table
    /// always wins. On a miss, if `model` ends in a `-` followed by exactly
    /// eight ASCII digits (a `-YYYYMMDD` snapshot suffix, e.g.
    /// `claude-haiku-4-5-20251001`), retries with that suffix stripped. Never
    /// strips more than one suffix, and never touches an id that doesn't
    /// match the shape (cadence-hooks#907).
    ///
    /// A `<model>@over-<bound>` key (see [`tier_key`]) resolves to that
    /// model's `overPrompt` rates when the table's bound is the same, and to
    /// nothing otherwise, so a tier this table does not know is unpriced
    /// rather than billed at the base rate.
    pub fn get(&self, model: &str) -> Option<&ModelPrice> {
        if let Some((base, bound)) = model.rsplit_once(OVER_PROMPT_SEP) {
            let over = self.get(base)?.over_prompt.as_ref()?;
            return (bound.parse::<u64>().ok()? == over.tokens).then_some(&over.price);
        }
        self.models
            .get(model)
            .or_else(|| self.models.get(strip_dated_suffix(model)?))
    }
}

/// Returns `model` with a trailing `-YYYYMMDD` suffix removed, or `None` if
/// `model` doesn't end in `-` followed by exactly eight ASCII digits.
fn strip_dated_suffix(model: &str) -> Option<&str> {
    let (prefix, suffix) = model.rsplit_once('-')?;
    if suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_digit()) {
        Some(prefix)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_haiku_5_5_prompt_over_the_bound_resolves_to_the_upper_tier() {
        let prices = Prices::embedded();
        let base = prices.get("claude-haiku-5-5").expect("base row");
        let over = base.over_prompt.as_ref().expect("haiku 5.5 is tiered");
        assert_eq!(over.tokens, 100_000);
        assert_eq!(
            tier_key("claude-haiku-5-5", 100_000),
            None,
            "at the bound is the base tier"
        );
        let key = tier_key("claude-haiku-5-5", 100_001).expect("over the bound");
        assert_eq!(key, "claude-haiku-5-5@over-100000");
        let upper = prices.get(&key).expect("tier key resolves");
        assert!(upper.input_per_mtok > base.input_per_mtok);
        // A dated id takes the same tier.
        assert_eq!(
            tier_key("claude-haiku-5-5-20261101", 200_000).as_deref(),
            Some("claude-haiku-5-5-20261101@over-100000")
        );
        assert!(
            prices
                .get("claude-haiku-5-5-20261101@over-100000")
                .is_some()
        );
    }

    #[test]
    fn an_untiered_model_or_an_unknown_bound_takes_no_tier() {
        let prices = Prices::embedded();
        assert_eq!(tier_key("claude-opus-5", 900_000), None);
        assert_eq!(tier_key("gpt-9", 900_000), None);
        assert!(prices.get("claude-haiku-5-5@over-50000").is_none());
        assert!(prices.get("claude-opus-5@over-100000").is_none());
        assert!(prices.get("claude-haiku-5-5@over-x").is_none());
    }

    #[test]
    fn an_invalid_over_prompt_tier_is_refused() {
        for bad in [
            r#"{"models":{"m":{"inputPerMTok":1,"outputPerMTok":1,"cacheWritePerMTok":1,"cacheReadPerMTok":1,"overPrompt":{"tokens":0,"inputPerMTok":1,"outputPerMTok":1,"cacheWritePerMTok":1,"cacheReadPerMTok":1}}}}"#,
            r#"{"models":{"m":{"inputPerMTok":1,"outputPerMTok":1,"cacheWritePerMTok":1,"cacheReadPerMTok":1,"overPrompt":{"tokens":5,"inputPerMTok":-1,"outputPerMTok":1,"cacheWritePerMTok":1,"cacheReadPerMTok":1}}}}"#,
        ] {
            let prices: Prices = serde_json::from_str(bad).unwrap();
            assert!(prices.validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn embedded_table_parses() {
        let prices = Prices::embedded();
        assert!(prices.get("claude-opus-4-7").is_some());
    }

    #[test]
    fn embedded_opus_rates_match_schema() {
        let prices = Prices::embedded();
        // Both corrected aliases (#127) are pinned so neither can regress to the
        // old 3x-too-high $15/$75 values.
        for alias in ["claude-opus-4-7", "claude-opus-4-6"] {
            let opus = prices
                .get(alias)
                .unwrap_or_else(|| panic!("{alias} must be priced"));
            assert_eq!(opus.input_per_mtok, 5.0, "{alias} input");
            assert_eq!(opus.output_per_mtok, 25.0, "{alias} output");
            assert_eq!(opus.cache_write_per_mtok, 6.25, "{alias} cache-write");
            assert_eq!(opus.cache_read_per_mtok, 0.5, "{alias} cache-read");
        }
    }

    #[test]
    fn embedded_has_current_opus_and_fable() {
        // #95: the current default models must be priced, not silently $0.
        let prices = Prices::embedded();
        let opus = prices
            .get("claude-opus-4-8")
            .expect("opus-4-8 must be priced");
        assert_eq!(opus.input_per_mtok, 5.0);
        assert_eq!(opus.output_per_mtok, 25.0);
        let fable = prices
            .get("claude-fable-5")
            .expect("fable-5 must be priced");
        assert_eq!(fable.input_per_mtok, 10.0);
        assert_eq!(fable.output_per_mtok, 50.0);
    }

    #[test]
    fn unknown_model_absent() {
        let prices = Prices::embedded();
        assert!(prices.get("gpt-9").is_none());
    }

    #[test]
    fn embedded_prices_current_default_models() {
        // cadence-ecosystem#522: the three model ids appearing across recent
        // transcripts were absent from the table, so every session they ran
        // cost $0 and landed in unpricedModels.
        let prices = Prices::embedded();
        let cases: [(&str, f64, f64, f64, f64, f64); 3] = [
            ("claude-opus-5", 5.0, 25.0, 6.25, 10.0, 0.5),
            ("claude-fable-5-1", 10.0, 50.0, 12.5, 20.0, 0.25),
            ("claude-sonnet-5", 2.0, 10.0, 2.5, 4.0, 0.2),
        ];
        for (model, input, output, write_5m, write_1h, read) in cases {
            let p = prices
                .get(model)
                .unwrap_or_else(|| panic!("{model} must be priced"));
            assert_eq!(p.input_per_mtok, input, "{model} input");
            assert_eq!(p.output_per_mtok, output, "{model} output");
            assert_eq!(p.cache_write_per_mtok, write_5m, "{model} 5m cache-write");
            assert_eq!(p.cache_write_1h(), write_1h, "{model} 1h cache-write");
            assert_eq!(p.cache_read_per_mtok, read, "{model} cache-read");
        }
    }

    #[test]
    fn generated_table_prices_the_rows_the_hand_table_lacked() {
        // #866: the first generated table picked these up from the published
        // page. Opus 5.5 reads cache at 0.05x input and Mythos 5.1 at 0.025x,
        // neither derivable from the usual 0.1x.
        let prices = Prices::embedded();
        let opus = prices
            .get("claude-opus-5-5")
            .expect("opus-5-5 must be priced");
        assert_eq!(
            (
                opus.input_per_mtok,
                opus.output_per_mtok,
                opus.cache_read_per_mtok
            ),
            (4.0, 20.0, 0.2)
        );
        let mythos = prices
            .get("claude-mythos-5-1")
            .expect("mythos-5-1 must be priced");
        assert_eq!(mythos.cache_read_per_mtok, 0.25);
        // A dated id of the table's `Claude Opus 4` row resolves through the
        // dated-suffix lookup.
        assert!(prices.get("claude-opus-4-20250514").is_some());
    }

    #[test]
    fn refreshed_table_prices_the_models_the_failed_refresh_missed() {
        // #1631: the refresh aborted on a model listed in two prompt-size
        // tiers, so these ids recorded $0.
        let prices = Prices::embedded();
        let cases = [
            ("claude-fable-5-2", 8.0, 40.0, 10.0, 16.0, 0.2),
            ("claude-mythos-5-2", 8.0, 40.0, 10.0, 16.0, 0.2),
            // The tier for prompts up to 100,000 tokens.
            ("claude-haiku-5-5", 0.1, 0.5, 0.125, 0.2, 0.01),
            // Cache reads moved from 0.2 in the same refresh.
            ("claude-sonnet-5-5", 2.0, 10.0, 2.5, 4.0, 0.1),
            // #1998: released after the last refresh.
            ("claude-opus-5-6", 4.0, 20.0, 5.0, 8.0, 0.2),
            ("claude-sonnet-5-6", 2.0, 10.0, 2.5, 4.0, 0.1),
        ];
        for (model, input, output, write_5m, write_1h, read) in cases {
            let p = prices
                .get(model)
                .unwrap_or_else(|| panic!("{model} must be priced"));
            assert_eq!(p.input_per_mtok, input, "{model} input");
            assert_eq!(p.output_per_mtok, output, "{model} output");
            assert_eq!(p.cache_write_per_mtok, write_5m, "{model} 5m cache-write");
            assert_eq!(p.cache_write_1h_per_mtok, Some(write_1h), "{model} 1h");
            assert_eq!(p.cache_read_per_mtok, read, "{model} cache-read");
        }
    }

    #[test]
    fn fable_5_1_cache_read_is_not_a_tenth_of_input() {
        // The 0.025x exception: deriving fable-5-1's cache read from the usual
        // 0.1x multiplier yields $1.00 — wrong by 4x while looking plausible.
        let prices = Prices::embedded();
        let fable = prices
            .get("claude-fable-5-1")
            .expect("fable-5-1 must be priced");
        assert_eq!(fable.cache_read_per_mtok, 0.25);
        assert_ne!(
            fable.cache_read_per_mtok,
            fable.input_per_mtok * 0.1,
            "fable-5-1 cache read must not be derived from the 0.1x multiplier"
        );
    }

    #[test]
    fn every_embedded_model_declares_a_1h_cache_write_rate() {
        // The Option fallback exists for operator override files, not for the
        // embedded table — a missing field here would silently invent a rate.
        for (model, price) in &Prices::embedded().models {
            assert!(
                price.cache_write_1h_per_mtok.is_some(),
                "{model} must declare cacheWrite1hPerMTok explicitly"
            );
        }
    }

    #[test]
    fn load_honors_a_four_field_override_file() {
        // The real guard for making cacheWrite1hPerMTok optional: `load`
        // fails open to the embedded table on any parse error, so a required
        // field would silently discard an override written against the older
        // four-field schema instead of erroring. (override_path_parses calls
        // from_str, never load, so it cannot catch this.)
        // No env is set or cleared here — the `path` argument tier is what is
        // under test. An ambient CADENCE_METRICS_PRICES would outrank it, so
        // name that confound rather than letting it read as a code failure.
        assert!(
            std::env::var("CADENCE_METRICS_PRICES")
                .map(|v| v.is_empty())
                .unwrap_or(true),
            "CADENCE_METRICS_PRICES is set in the environment and outranks the \
             path argument — rerun under `env -u CADENCE_METRICS_PRICES`"
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("prices.json");
        std::fs::write(
            &path,
            r#"{"models":{"claude-opus-5":{"inputPerMTok":1.0,"outputPerMTok":2.0,"cacheWritePerMTok":3.0,"cacheReadPerMTok":4.0}}}"#,
        )
        .expect("write override");

        let prices = Prices::load(Some(path.to_str().expect("utf-8 path")));
        let m = prices
            .get("claude-opus-5")
            .expect("override must be honored, not silently replaced by embedded");
        assert_eq!(m.input_per_mtok, 1.0, "override rates must win");
        assert_eq!(m.cache_read_per_mtok, 4.0);
        assert_eq!(m.cache_write_1h_per_mtok, None);
        assert_eq!(m.cache_write_1h(), 2.0, "fallback is input * 2.0");
    }

    #[test]
    fn dated_haiku_id_resolves_to_undated_row() {
        // cadence-hooks#907: `unpricedModels` includes dated ids like
        // `claude-haiku-4-5-20251001` because the table only keys undated
        // aliases and nothing strips the date suffix.
        let prices = Prices::embedded();
        let dated = prices
            .get("claude-haiku-4-5-20251001")
            .expect("dated id must resolve to the undated row");
        let undated = prices.get("claude-haiku-4-5").expect("undated row exists");
        assert_eq!(dated.input_per_mtok, undated.input_per_mtok);
        assert_eq!(dated.output_per_mtok, undated.output_per_mtok);
    }

    #[test]
    fn dated_sonnet_4_5_id_resolves_to_undated_row() {
        let prices = Prices::embedded();
        let dated = prices
            .get("claude-sonnet-4-5-20250929")
            .expect("dated id must resolve to the undated row");
        let undated = prices.get("claude-sonnet-4-5").expect("undated row exists");
        assert_eq!(dated.input_per_mtok, undated.input_per_mtok);
        assert_eq!(dated.output_per_mtok, undated.output_per_mtok);
    }

    #[test]
    fn unknown_dated_id_still_unpriced() {
        let prices = Prices::embedded();
        assert!(
            prices.get("claude-nope-9-9-20260101").is_none(),
            "an id whose stripped prefix has no row must still be unpriced"
        );
    }

    #[test]
    fn non_eight_digit_suffix_is_not_stripped() {
        // "2025" is only four digits — not a date suffix — so this must not
        // be treated as `claude-haiku-4-5` with a suffix stripped.
        let prices = Prices::embedded();
        assert!(
            prices.get("claude-haiku-4-5-2025").is_none(),
            "a non-8-digit suffix must not be stripped"
        );
    }

    #[test]
    fn override_path_parses() {
        let json = r#"{"models":{"test-model":{"inputPerMTok":1.0,"outputPerMTok":2.0,"cacheWritePerMTok":3.0,"cacheReadPerMTok":4.0}}}"#;
        let prices: Prices = serde_json::from_str(json).unwrap();
        let m = prices.get("test-model").unwrap();
        assert_eq!(m.input_per_mtok, 1.0);
        assert_eq!(m.cache_read_per_mtok, 4.0);
    }
}

#[cfg(test)]
mod override_tests {
    use super::*;

    fn write(dir: &tempfile::TempDir, body: &str) -> String {
        let path = dir.path().join("prices.json");
        std::fs::write(&path, body).expect("write");
        path.to_str().expect("utf-8").to_string()
    }

    const ROW: &str = r#""m":{"inputPerMTok":1.0,"outputPerMTok":2.0,"cacheWritePerMTok":3.0,"cacheReadPerMTok":4.0}"#;

    #[test]
    fn strict_rejects_empty_and_negative_tables() {
        let dir = tempfile::tempdir().expect("tempdir");
        let empty = write(&dir, r#"{"models":{}}"#);
        assert!(
            Prices::read_override(&empty)
                .unwrap_err()
                .contains("no models")
        );
        let neg = write(
            &dir,
            &format!(r#"{{"models":{{{}}}}}"#, ROW.replace("1.0", "-1.0")),
        );
        assert!(
            Prices::read_override(&neg)
                .unwrap_err()
                .contains("negative")
        );
        let ok = write(&dir, &format!(r#"{{"models":{{{ROW}}}}}"#));
        assert!(Prices::read_override(&ok).is_ok());
    }

    /// JSON cannot carry NaN or infinity (serde rejects them), so the
    /// `is_finite` arm is reachable only from a table built in Rust.
    #[test]
    fn validate_rejects_non_finite_rates() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut table = Prices::embedded();
            table.models.values_mut().next().unwrap().input_per_mtok = bad;
            let err = table.validate().unwrap_err();
            assert!(err.contains("non-finite input rate"), "{bad}: {err}");
        }
    }

    #[test]
    fn every_negative_rate_field_is_rejected_by_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cases = [
            ("input", r#""inputPerMTok":1.0"#, r#""inputPerMTok":-1.0"#),
            (
                "output",
                r#""outputPerMTok":2.0"#,
                r#""outputPerMTok":-2.0"#,
            ),
            (
                "cache-write",
                r#""cacheWritePerMTok":3.0"#,
                r#""cacheWritePerMTok":-3.0"#,
            ),
            (
                "cache-read",
                r#""cacheReadPerMTok":4.0"#,
                r#""cacheReadPerMTok":-4.0"#,
            ),
        ];
        for (name, from, to) in cases {
            let body = format!(r#"{{"models":{{{}}}}}"#, ROW.replace(from, to));
            let err = Prices::read_override(&write(&dir, &body)).unwrap_err();
            assert!(
                err.contains(&format!("negative or non-finite {name} rate")),
                "{name}: {err}"
            );
        }
        let row_1h = ROW.replace(
            r#""cacheReadPerMTok":4.0"#,
            r#""cacheReadPerMTok":4.0,"cacheWrite1hPerMTok":-5.0"#,
        );
        let body = format!(r#"{{"models":{{{row_1h}}}}}"#);
        let err = Prices::read_override(&write(&dir, &body)).unwrap_err();
        assert!(err.contains("cache-write-1h rate"), "{err}");
    }

    #[test]
    fn load_and_load_strict_reject_an_empty_table() {
        assert!(
            std::env::var("CADENCE_METRICS_PRICES")
                .map(|v| v.is_empty())
                .unwrap_or(true),
            "CADENCE_METRICS_PRICES outranks the path argument — rerun under `env -u`"
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let empty = write(&dir, r#"{"models":{}}"#);
        assert!(Prices::load_strict(Some(&empty)).is_err());
        assert!(Prices::load(Some(&empty)).get("claude-opus-4-7").is_some());
    }

    #[test]
    fn oversize_table_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pad = " ".repeat(MAX_PRICE_TABLE_BYTES as usize + 1);
        let big = write(&dir, &format!(r#"{{"models":{{{ROW}}}}}{pad}"#));
        assert!(Prices::read_override(&big).unwrap_err().contains("limit"));
    }

    #[cfg(unix)]
    #[test]
    fn fifo_is_refused_without_hanging() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("fifo");
        let c = std::ffi::CString::new(path.to_str().expect("utf-8")).expect("cstr");
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let err = Prices::read_override(path.to_str().expect("utf-8")).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
    }
}
