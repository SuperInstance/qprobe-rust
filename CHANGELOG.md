# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0]

### Changed (breaking)

- `library_report` is `INSUFFICIENT` when there is no judge, no critical
  question, or a judge lacks live or negative-control answers.
- `Library::add_question` returns `Result<bool>` and refuses a question that
  could not be loaded again.
- An answer that is not one of a question's answers is an abstention, not a
  wrong answer.
- `CANARY_HEX` is the 16-digit hash (it had a 17th digit).

### Fixed

- `Ledger::verify` reads the file again; an unreadable ledger is an error, and
  receipts seen earlier that have gone are reported.
- Untouched receipts containing decimal numbers could fail verification after
  reloading.
- Appending after a lost final newline corrupted the ledger.
- `P(q > 0.5)` was negative for very large buckets; it is now computed, or NaN.
- A bucket with more correct than answered is refused on load and never
  `CALIBRATED`.
- The negative control for a score band at level 0 could not be agreed with,
  and a `null` key produced a control that only disagreed. Both helped a judge
  pass the gate.

## [0.1.1] - 2026-12-26

### Fixed

- MSRV job: `Cargo.lock` is now committed and pins the dependency
  graph to versions cargo 1.70 can build. `blake2b_simd` 1.0.4 and
  1.0.5 declare `edition = "2024"`, which cargo 1.70 cannot parse, so
  the build failed before it started; the graph is pinned to
  `blake2b_simd` 1.0.3 and the releases of `serde`/`serde_json` and
  their transitive dependencies that raised their own MSRV past 1.70.
  The declared `rust-version` is unchanged.

### Added

- `examples/thor_proving_ground.rs` + `docs/THOR-PROVING-GROUND.md`:
  the calibration math and ledger exercised at scale on a Jetson AGX
  Thor — incomplete-beta exactness (max error ~6e-12 vs closed forms
  and symmetry), the full (n, k) status plane (501,501 buckets,
  monotone and symmetric), 100k-receipt hash chains for both hashers
  with edit/delete/reorder tamper detection, and a 5,000-question x
  20-judge gated library report. Deterministic inputs; reproduction
  steps in the doc. No API or semantics changes.

## [0.1.0] - 2026-12-24

### Added

- `schema`: the question grid — `Question` with content-addressed
  identity (FNV-1a-64 over the canonical NFC-normalized JSON record),
  evidence classes E0–E3, criticality, provenance requirement, typed
  answers (`choice` / `score` / `noul`), scoring via `evaluate_answer`
  and `nccal_evaluate_answer`, and fail-closed abstention handling
  (null answers never count as incorrect).
- `hashing`: FNV-1a-64 with the NFC canary pinned in tests
  (`NFC("café Δ 日本語") = 0x024a555471370b18d`), canonical-bytes helper,
  content ids, opt-in Blake2b-64.
- `receipts`: append-only JSONL ledger, hash-chained receipts
  (genesis = 16 zeros), read-only `verify()` that reports field edits
  (`edited after writing`), sequence gaps/dups, `prev_hash` mismatches,
  and truncation — it never repairs.
- `library`: the derived passport index keyed by
  `"{judge_id}@{judge_version}"` with per-question buckets
  (n, k, abstentions, last_ts), persistence, and merge.
- `calibration`: Beta-Bernoulli posteriors with exact regularized
  incomplete beta (Lanczos ln-gamma + Numerical Recipes §6.4 continued
  fraction — no normal approximation), the fail-closed status trichotomy
  (INSUFFICIENT / CALIBRATED / UNRELIABLE), and the library report with
  the NC-CAL gate, the critical-family gate (80% CALIBRATED floor, no
  UNRELIABLE criticals), and derivation-judge exclusion.
- `selection`: variance-ordered candidate pool with seeded SplitMix64
  sampling — reproducible batch plans from `(seed, rows)`; never-answered
  questions carry the uniform-prior variance `1/12`.
- `examples/validate.rs`: end-to-end grid → receipts → passports →
  selection → tamper-detection walk.
- 67 unit tests + 5 doctests, including cross-checked reference values
  from the Python original (`betainc`, posterior moments, status
  thresholds, FNV vectors, SplitMix64 stream).

### Port notes vs the Python original (0.2.0-rebuild)

- Ledger lines are compact JSONL; hashes still interoperate because
  verification is over canonical bytes.
- `expected_band` normalizes to `f64` at validation (the Python hashed
  the int/float distinction).
- Score bands reject non-finite values (fail-closed over a NaN literal).

[0.1.0]: https://github.com/SuperInstance/qprobe-rust/releases/tag/v0.1.0
