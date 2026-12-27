# qprobe

Question-grid calibration for instruments that answer questions — LLM
judges, oracles, tool chains — with a zero-heavy-dependency statistical
core, an append-only tamper-evident receipt ledger, per-item
Beta-Bernoulli "measurability passports", negative controls (NC-CAL), and
fail-closed gates.

This crate is a Rust port of the Python `qprobe` audit rebuild. Every
formula matches the original; the tests pin cross-checked reference
values from it. Design notes live at
<https://rampantleviathan.substack.com/p/ai-assisted-code-audit>.

## The three moving parts

1. **The grid** — typed questions (`choice` / `score` / `noul`) with a
   known answer, a provenance string, an evidence class (E0–E3), and a
   criticality. Questions are content-addressed: the `id` is an
   FNV-1a-64 hash of the canonical record, so an edit mints a new
   identity and history stays attached to the exact bytes that were
   asked.
2. **The ledger** — an append-only JSONL chain of receipts, each one
   hashing the previous receipt's hash. Field edits, reordering, and
   deletions inside the chain break it loudly; nothing is silently repaired.
   Lines cut from the end only show against a head hash kept elsewhere (or
   to a handle that had already read them).
3. **The passports** — per (question, judge\@version) Beta-Bernoulli
   posteriors with exact tail probabilities (regularized incomplete
   beta, no normal approximation), a fail-closed status trichotomy
   (`INSUFFICIENT` / `CALIBRATED` / `UNRELIABLE`), and two library
   gates:
   - **NC-CAL gate** — a judge's live answered-accuracy must beat its
     own negative-control agreement rate by more than the margin before
     any calibration claim passes.
   - **Critical-family gate** — ≥ 80% of critical questions CALIBRATED
     and none UNRELIABLE (the min-critical floor).

   The report says `OK` only when there is at least one judge and one
   critical question, and every judge passes both gates. Missing control
   data is not a pass.

## Honest non-goals

FNV-1a-64 is a fingerprint, not a MAC: an attacker who can rewrite the
ledger can re-extend the chain. The chain detects accidents and casual
tampering; it is **not** a security boundary. Blake2b-64 is available as
an opt-in hasher for stronger fingerprinting, but if you need a real
security boundary, sign the receipts.

## Quick start

```rust
use qprobe::schema::{AnswerType, EvidenceClass, Question};
use qprobe::receipts::Ledger;
use qprobe::hashing::Hasher;
use qprobe::library::{judge_key, Library};
use qprobe::calibration::library_report;

// 1. Write a grid question.
let mut q = Question::new(
    "hashing",
    AnswerType::Noul,
    "Does the FNV-1a-64 canary value match the spec?",
    "'no' — the spec value is 0x024a555471370b18d",
    EvidenceClass::E0,
    "NFC('café Δ 日本語') hashed with the reference algorithm",
);
q.known_answer = Some("yes".to_string());
let qid = q.assign_id();

// 2. Record answers in the ledger.
let dir = tempfile::tempdir().unwrap();
let mut ledger = Ledger::open(dir.path().join("receipts.jsonl"), Hasher::Fnv1a64).unwrap();
ledger.append(&qid, "oracle", "1.0.0", "E0",
               serde_json::json!("yes"), Some(true), false, None).unwrap();

// 3. Maintain the derived passport index.
let mut lib = Library::new();
lib.add_question(q).unwrap();
lib.upsert_passport(&qid, &judge_key("oracle", "1.0.0"), Some(true), false, None);

let report = library_report(&lib);
assert_eq!(report.judges["oracle@1.0.0"].statuses["INSUFFICIENT"], 1);
```

A full grid → receipts → passports → selection → tamper-detection walk
lives in `examples/validate.rs` (`cargo run --example validate`).

## Fidelity notes (Rust port vs Python original)

- Canonical bytes: `serde_json` with sorted keys and compact separators,
  matching Python `json.dumps(nfc(obj), sort_keys=True, separators=(",",
  ":"), ensure_ascii=False)`. Strings are NFC-normalized recursively.
- Ledger lines are compact JSONL (no inter-key spaces), matching the
  canonical bytes rather than Python's human-spaced `to_line`. Hashes
  interoperate cross-implementation because verification is over the
  canonical bytes.
- `expected_band` normalizes to `f64` at validation time; the Python
  original hashed the raw int/float distinction. This is a deliberate,
  documented divergence.
- Score bands reject non-finite (NaN/inf) values; Python would accept a
  NaN literal from JSON.
- Status ordering in `verify()` matches the Python original: sequence
  contiguity first, then hash linkage.

## Status semantics (the fail-closed trichotomy)

| n scored  | P(q > 0.5)    | status       |
|-----------|---------------|--------------|
| < 5       | any           | INSUFFICIENT |
| ≥ 5       | ≥ 0.90        | CALIBRATED   |
| ≥ 5       | ≤ 0.10        | UNRELIABLE   |
| ≥ 5       | in between    | INSUFFICIENT |

`INSUFFICIENT` gates nothing and counts toward nothing — it is not
"calibrated at 0.5". Abstentions are tracked separately from
answered-accuracy; the two are never pooled.

## Proving ground

The calibration math and ledger are exercised at scale on a Jetson AGX
Thor (incomplete-beta exactness, the full status plane, 100k-receipt
hash chains with tamper shapes, a 5,000-question x 20-judge library) in
[`examples/thor_proving_ground.rs`](examples/thor_proving_ground.rs);
measured results and reproduction steps live in
[`docs/THOR-PROVING-GROUND.md`](docs/THOR-PROVING-GROUND.md).

## Install

```toml
[dependencies]
qprobe = "0.2"
```

See crates.io for the published version.

## Version history

See CHANGELOG.md. 0.2.0 closes cases where a report or a ledger check passed
without evidence.

## License

MIT — see [LICENSE](LICENSE).

## Limitations

The default FNV-1a-64 chain is a fingerprint, not a MAC or a security
boundary (see "Honest non-goals"), and ledger-tail truncation is only
detectable against a head hash kept elsewhere. With too few scored
answers the fail-closed status is `INSUFFICIENT`, by design.
Smallest runnable use: `cargo run --example basic`.

## Related crates

[palaver-math](https://crates.io/crates/palaver-math) ·
[training-throttle](https://crates.io/crates/training-throttle).
