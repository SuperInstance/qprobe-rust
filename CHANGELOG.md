# Changelog

## 0.1.0 — 2026-12-24

First crates.io release. Rust port of the Python `qprobe` audit rebuild.

- `hashing`: FNV-1a-64 with NFC canary (0x024a555471370b18d), BLAKE2b-64 opt-in
- `schema`: content-addressed question grid (E0–E3 evidence classes)
- `receipts`: append-only JSONL hash chain with tamper evidence
- `calibration`: Beta-Bernoulli passports, exact tail probabilities, fail-closed gates
- `library`: per-judge passport index, NC-CAL gate, critical-family gate
- `selection`: SplitMix64 variance-ranked question sampling
- `time`: UTC timestamps with Python-isoformat-compatible shape
