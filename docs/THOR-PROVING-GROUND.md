# Thor proving ground — qprobe

Measured 2026-12-26 on the fleet's Jetson AGX Thor, exercising the
crate's public API at scale through
[`examples/thor_proving_ground.rs`](../examples/thor_proving_ground.rs).
Inputs are deterministic (SplitMix64, fixed seeds in the harness), so
every count, status, and accuracy reproduces exactly on any machine;
only timings (and ledger head hashes, which embed timestamps) move.
Two consecutive runs agreed within ~2% on timings.

## Hardware / toolchain

- NVIDIA Jetson AGX Thor, 14-core Arm (aarch64), 122 GiB RAM
- Linux 6.8.12-1029-tegra, rustc/cargo 1.100.1, `--release`
- Single-threaded; build capped at `CARGO_BUILD_JOBS=4`

## Reproduce

```bash
cargo run --release --example thor_proving_ground
```

Total harness runtime on the Thor: ~8.7 s (ledger files are written to
a temp directory and removed).

## Exp 1 — Incomplete-beta exactness (the numerical core)

Every passport status is `P(q > 0.5) = 1 − I_0.5(α, β)` with the exact
regularized incomplete beta — no normal approximation. Checked against
closed forms `I_x(a,1) = x^a`, `I_x(1,b) = 1−(1−x)^b`, the symmetry
`I_x(a,b) = 1 − I_{1−x}(b,a)`, and `I_0.5(a,a) = 0.5`:

| check | max abs error |
|---|---:|
| closed forms (a up to 1,000) | 4.9×10⁻¹⁴ |
| symmetry (a, b up to 5,000) | 6.2×10⁻¹² |
| symmetric half (a = b up to 100,001) | 3.7×10⁻¹¹ |
| monotone in x (10,001-point grid) | exact |

So the continued-fraction implementation stays at ~10⁻¹¹ absolute
error even for a judge with 200k scored answers — four orders of
magnitude below the 0.90/0.10 status thresholds, i.e. numerical error
can never flip a gate. Throughput: 2M evaluations in 506 ms
(**~3.9M evals/sec**) with passport-shaped parameters.

## Exp 2 — The fail-closed trichotomy over the whole (n, k) plane

All 501,501 buckets with n ≤ 1,000 were classified: status is
**monotone in k** for every n (more correct answers never move a
passport backwards) and **exactly symmetric** under k ↔ n−k
(CALIBRATED mirrors UNRELIABLE). Minimum correct answers to earn
CALIBRATED:

| n scored | min k | min accuracy | P(q>0.5) at boundary |
|---:|---:|---:|---:|
| 5 | 5 | 1.000 | 0.9844 |
| 10 | 8 | 0.800 | 0.9673 |
| 20 | 13 | 0.650 | 0.9054 |
| 50 | 30 | 0.600 | 0.9196 |
| 100 | 57 | 0.570 | 0.9184 |
| 200 | 110 | 0.550 | 0.9209 |
| 500 | 265 | 0.530 | 0.9100 |
| 1,000 | 521 | 0.521 | 0.9078 |

The gate behaves as designed: at the MIN_N floor only perfection
calibrates, and the required accuracy decays like 0.5 + O(1/√n) —
evidence, not vibes, is what lowers the bar.

## Exp 3 — Hash-chained ledger at 100k receipts

| hasher | append 100k | appends/sec | verify (fresh open) | file size |
|---|---:|---:|---:|---:|
| FNV-1a-64 | 905 ms | ~110,000 | 524 ms | 25,388,895 B |
| Blake2b-64 | 955 ms | ~105,000 | 517 ms | 25,388,895 B |

Append opens the file per receipt (crash-simple by design) and still
sustains >100k receipts/sec; full re-read + re-hash verification of
100k receipts takes ~0.52 s either hasher — hash choice is not the
bottleneck, JSON is.

Tamper shapes applied at seq 50,001 of the FNV ledger, each on a copy:

| tamper | detected | first broken seq | reason |
|---|---|---:|---|
| field edit (`correct` flipped) | yes | 50,001 | hash mismatch |
| line deleted | yes | 50,002 | seq gap (expected 50,001) |
| adjacent lines swapped | yes | 50,002 | seq gap (expected 50,001) |

Verification stops at the first break in ~0.30 s (half the chain) and
never repairs — exactly the fail-closed contract. (As the README
states, FNV-1a is a fingerprint, not a MAC: this detects accidents and
casual edits, not an attacker who re-extends the chain.)

## Exp 4 — Calibration library at scale

5,000 questions (10 families, 1,000 critical) × 20 judges of graded
true skill 0.55 → 0.98 × 12 live + 12 negative-control trials =
2,400,000 passport upserts.

| phase | time |
|---|---:|
| grid construction (5,000 content-addressed questions) | 42 ms |
| passport fold-in (2.4M upserts) | 435 ms |
| `library_report` (all gates, 20 judges) | 88 ms |
| selection rows + top-variance sample (k=100) | 3.9 ms |

Gate behavior on the extremes:

- **judge-19 (skill 0.98)**: answered-accuracy 0.981, all 5,000
  questions CALIBRATED, critical-calibrated fraction 1.0, NC-CAL PASS.
- **judge-00 (skill 0.55)**: answered-accuracy 0.549, only 683/5,000
  CALIBRATED, 167 UNRELIABLE, critical fraction 0.146, **NC-CAL FAIL**
  (0.549 does not beat its 0.5 negative-control rate by the 0.05
  margin) — and the library-wide verdict correctly refuses to say OK
  (overall `INSUFFICIENT`, NC gate passed by 19/20 judges).

The system separates a strong judge from a coin-flip-adjacent one
using only the receipt evidence, at ~88 ms for the full gated report.

## Exp 5 — Content addressing + raw hashing

- 100,000 distinct questions → **100,000 distinct content ids** in
  780 ms (~128k questions/sec including canonicalization + NFC).
- `content_id` over a typical record: 100k calls in 177 ms.
- Raw hash throughput over 1 GiB: FNV-1a-64 **826 MiB/s**,
  Blake2b-64 **920 MiB/s** (SIMD Blake2b beats scalar FNV on this
  Arm core — the stronger fingerprint is also the faster one here).

## Cross-device stub (ProArt / RTX 4050 lane)

To fill in on the ProArt (x86-64, RTX 4050 — CPU numbers only; this
crate is CPU math): clone, `cargo run --release --example
thor_proving_ground`, and append a column. Seeds are identical, so
every count/status/accuracy must match exactly; ledger head hashes
will differ (timestamps), file sizes must not.

| measurement | Thor (aarch64) | ProArt (x86-64) |
|---|---:|---:|
| exp1 betainc throughput | 3.9M evals/s | 3.15M evals/s |
| exp3 append 100k (FNV) | 905 ms | 2,304 ms |
| exp3 verify 100k (FNV) | 524 ms | 1,044 ms |
| exp4 library_report | 88 ms | 260 ms |
| exp5 Blake2b-64 | 920 MiB/s | 579 MiB/s |

Measured 2026-12-26 on the ProArt (x86-64, RTX 4050 host, CPU side) under fleet load; deterministic counts/checksums matched the Thor run exactly, only rates moved.

## GPU arm (Thor, 2026-12-26 evening)

Vectorized regularized incomplete beta `I_x(a,b)` (Lentz continued
fraction, 200 iterations, float64) on the Jetson AGX Thor GPU, harness
`thor_math_queue.py` in freecps-rs `gpu/` (`exp_qprobe`), receipts in
`~/thor-gpu-math/results.jsonl` on the Thor. Inputs uniform:
x in [0.001, 0.999], a,b in [0.1, 50.1]. Checked against the symmetry
identity `I_x(a,b) + I_{1-x}(b,a) = 1` evaluated independently.

| batch | wall | evals/s | symmetry max err | out-of-range frac |
|---:|---:|---:|---:|---:|
| 1,000,000 | 1.30 s | 768,511 | 7.5e-15 | 0 |
| 16,000,000 | 23.71 s | 674,782 | 9.1e-15 | 0 |

Batch betainc is exact to float64 roundoff on the symmetry identity at
16M evaluations; ~0.7M evals/s is continued-fraction-bound (200 fixed
iterations, no early exit — an adaptive exit is the obvious speedup).
