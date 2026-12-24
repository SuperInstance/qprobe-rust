# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
