//! # qprobe
//!
//! Calibration grids for instruments that answer questions — LLM judges,
//! oracles, tool chains — with a zero-dependency statistical core, an
//! append-only tamper-evident receipt ledger, per-item Beta-Bernoulli
//! "measurability passports", negative controls (NC-CAL), and
//! fail-closed gates.
//!
//! This is a Rust port of the Python `qprobe` audit rebuild
//! (design notes: <https://rampantleviathan.substack.com/p/ai-assisted-code-audit>).
//! Every formula matches the original; the tests pin cross-checked
//! reference values from it.
//!
//! ## The three moving parts
//!
//! 1. **The grid** — [`schema::Question`] cells: typed questions with a
//!    known answer, a provenance string, an evidence class (E0–E3), and a
//!    criticality. Questions are content-addressed: the `id` is a hash of
//!    the record, so an edit mints a new identity and history stays
//!    attached to the exact bytes that were asked.
//! 2. **The ledger** — [`receipts::Ledger`]: an append-only JSONL chain of
//!    receipts, each one hashing the previous. Field edits, reordering,
//!    and deletions inside the chain break it; nothing is "fixed up".
//! 3. **The passports** — [`calibration`]: per (question,
//!    judge\@version) Beta-Bernoulli posteriors with exact tail
//!    probabilities, a fail-closed status trichotomy
//!    (INSUFFICIENT / CALIBRATED / UNRELIABLE), and the two library
//!    gates: the NC-CAL gate (live accuracy must beat the judge's own
//!    negative-control agreement rate) and the critical-family gate.
//!
//! ## Honest non-goals
//!
//! FNV-1a-64 is a fingerprint, not a MAC: an attacker who can rewrite the
//! ledger can re-extend the chain. The chain detects accidents and casual
//! tampering; it is not a security boundary. See [`hashing`].
//!
//! ## Quick start
//!
//! ```
//! use qprobe::schema::{AnswerType, EvidenceClass, Question};
//! use qprobe::receipts::Ledger;
//! use qprobe::hashing::Hasher;
//! use qprobe::library::{judge_key, Library};
//! use qprobe::calibration::library_report;
//!
//! // 1. Write a grid question.
//! let mut q = Question::new(
//!     "hashing",
//!     AnswerType::Noul,
//!     "Does the FNV-1a-64 canary value match the spec?",
//!     "'no' — the spec value is 0x024a555471370b18d",
//!     EvidenceClass::E0,
//!     "NFC('café Δ 日本語') hashed with the reference algorithm",
//! );
//! q.known_answer = Some("yes".into());
//! let qid = q.assign_id();
//!
//! // 2. Record answers in the ledger.
//! let dir = tempfile::tempdir().unwrap();
//! let mut ledger = Ledger::open(dir.path().join("receipts.jsonl"), Hasher::Fnv1a64).unwrap();
//! ledger.append(&qid, "oracle", "1.0.0", "E0",
//!               serde_json::json!("yes"), Some(true), false, None).unwrap();
//!
//! // 3. Maintain the derived passport index.
//! let mut lib = Library::new();
//! lib.add_question(q).unwrap();
//! lib.upsert_passport(&qid, &judge_key("oracle", "1.0.0"), Some(true), false, None);
//!
//! let report = library_report(&lib);
//! assert_eq!(report.judges["oracle@1.0.0"].statuses["INSUFFICIENT"], 1);
//! ```

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

pub mod calibration;
pub mod error;
pub mod hashing;
pub mod library;
pub mod receipts;
pub mod schema;
pub mod selection;
pub mod time;

pub use error::{Error, Result};

/// Crate version of the wire/ledger semantics (the Python original was
/// `0.2.0-rebuild`; this Rust port starts at 0.1.0 with identical math).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
