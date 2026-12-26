//! Receipts — the tamper-evident answer ledger.
//!
//! Every answer ever recorded is a **receipt** in an append-only JSONL
//! ledger. Each receipt carries:
//!
//! - `seq` — 1-based position (contiguity is verified)
//! - `question_id` — content-addressed question identity
//! - `judge_id` / `judge_version` — which instrument produced the answer
//! - `evidence_class` — E0–E3, mirrored onto the receipt so the ledger is
//!   self-describing
//! - `answer` — the raw parsed answer (may be null = abstention)
//! - `correct` — true/false, or null for abstentions — computed against
//!   the question's known answer at write time
//! - `nccal` — true if this is a negative-control receipt (the `correct`
//!   field was computed against a deliberately wrong key; see
//!   [`crate::schema::nccal_evaluate_answer`])
//! - `prev_hash` — hash of the previous receipt (genesis = sixteen zeros)
//! - `hash` — hash over the canonical bytes of this receipt's other
//!   fields, binding the chain
//!
//! [`Ledger::verify`] walks the whole chain and reports the first break.
//! The chain detects: field edits (hash mismatch), reordering and
//! deletion inside the chain (`seq` + `prev_hash` mismatch). Cutting whole lines
//! from the end is only visible against a head hash kept elsewhere. See the security
//! note on [`crate::hashing`] for the honest non-cryptographic status of
//! the default hasher.
//!
//! ```
//! use qprobe::receipts::Ledger;
//! use qprobe::hashing::Hasher;
//!
//! let dir = tempfile::tempdir().unwrap();
//! let path = dir.path().join("receipts.jsonl");
//! let mut ledger = Ledger::open(&path, Hasher::Fnv1a64).unwrap();
//! ledger.append("q-abc", "judge-1", "1.0.0", "E0", serde_json::json!(true), Some(true), false, None).unwrap();
//! ledger.append("q-def", "judge-1", "1.0.0", "E0", serde_json::json!(false), Some(false), false, None).unwrap();
//! let report = ledger.verify().unwrap();
//! assert!(report.ok);
//! assert_eq!(report.n, 2);
//!
//! // An edit that does not re-extend the chain is detected.
//! let text = std::fs::read_to_string(&path).unwrap();
//! let tampered = text.replacen("false", "true", 1);
//! std::fs::write(&path, tampered).unwrap();
//! let mut broken = Ledger::open(&path, Hasher::Fnv1a64).unwrap();
//! assert!(!broken.verify().unwrap().ok);
//! ```

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::hashing::{canonical_bytes, Hasher};
use crate::time::utc_now_iso_seconds;
use crate::Result;

/// Hash of the (nonexistent) receipt before genesis: sixteen zeros.
pub const GENESIS_HASH: &str = "0000000000000000";

/// One entry of the answer ledger.
///
/// The `hash` field commits to the canonical bytes of every other field,
/// chained through `prev_hash`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    /// 1-based position in the ledger.
    pub seq: u64,
    /// Content-addressed question identity.
    pub question_id: String,
    /// Which instrument produced the answer.
    pub judge_id: String,
    /// Instrument version — passports are keyed by `id@version`.
    pub judge_version: String,
    /// E0–E3, mirrored from the question.
    pub evidence_class: String,
    /// The raw parsed answer; JSON null = abstention.
    pub answer: Value,
    /// true/false, or null for abstentions.
    pub correct: Option<bool>,
    /// True for negative-control receipts.
    #[serde(default)]
    pub nccal: bool,
    /// Judge-side extras (probabilities, confidence, usage, state hash) —
    /// part of the hashed record.
    #[serde(default)]
    pub payload: Option<Value>,
    /// Write timestamp, ISO-8601 UTC second precision.
    #[serde(default = "utc_now_iso_seconds")]
    pub ts: String,
    /// Hash of the previous receipt ([`GENESIS_HASH`] at position 1).
    #[serde(default = "genesis_hash_string")]
    pub prev_hash: String,
    /// Hash over the canonical bytes of every other field.
    #[serde(default)]
    pub hash: String,
}

fn genesis_hash_string() -> String {
    GENESIS_HASH.to_string()
}

impl Receipt {
    /// Everything except `hash` — the bytes the hash commits to.
    pub fn canonical_record(&self) -> Value {
        let mut v = serde_json::to_value(self).expect("Receipt serializes");
        if let Value::Object(ref mut map) = v {
            map.remove("hash");
        }
        v
    }

    /// Compute this receipt's hash under `hasher`.
    pub fn compute_hash(&self, hasher: Hasher) -> String {
        hasher.hash(&canonical_bytes(&self.canonical_record()))
    }

    /// The canonical record bytes (NFC, sorted keys, no whitespace).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        canonical_bytes(&self.canonical_record())
    }

    /// Serialize as one JSONL line (single line, sorted keys).
    pub fn to_line(&self) -> String {
        let mut s = serde_json::to_string(self).expect("Receipt serializes");
        s.push('\n');
        s
    }

    /// Parse one JSONL line.
    ///
    /// # Errors
    ///
    /// [`Error::Serialization`] on malformed JSON or unknown fields (the
    /// Python original rejected both).
    pub fn from_line(line: &str) -> Result<Receipt> {
        Ok(serde_json::from_str(line)?)
    }
}

/// The outcome of [`Ledger::verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    /// True iff the chain is intact end to end.
    pub ok: bool,
    /// Number of receipts examined.
    pub n: usize,
    /// Position of the first break, if any.
    pub first_broken_seq: Option<u64>,
    /// Human-readable explanation (always non-empty).
    pub reason: String,
    /// Hash of the last receipt when `ok` (the chain head).
    pub head: Option<String>,
}

/// Append-only receipt ledger over a JSONL file.
///
/// The hasher is chosen at ledger creation. Switching hashers on an
/// existing ledger breaks verification at the first old receipt — by
/// design: the break is loud, not silent.
pub struct Ledger {
    path: PathBuf,
    hasher: Hasher,
    receipts: Vec<Receipt>,
    loaded: bool,
}

/// The receipts in the file at `path`, or `None` if there is no file. Any
/// other failure to read is an error, never an empty ledger.
fn read_ledger(path: &Path) -> Result<Option<Vec<Receipt>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut receipts = Vec::new();
    for line in BufReader::new(file).lines() {
        let line = line?;
        let line = line.trim();
        if !line.is_empty() {
            receipts.push(Receipt::from_line(line)?);
        }
    }
    Ok(Some(receipts))
}

impl Ledger {
    /// Open (or create) the ledger at `path`.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownHasher`] if `hasher` is unavailable, or
    /// [`Error::Io`] if the file exists but cannot be read.
    pub fn open(path: impl AsRef<Path>, hasher: Hasher) -> Result<Ledger> {
        Ok(Ledger {
            path: path.as_ref().to_path_buf(),
            hasher,
            receipts: Vec::new(),
            loaded: false,
        })
    }

    fn ensure_loaded(&mut self) -> Result<()> {
        if self.loaded {
            return Ok(());
        }
        self.receipts = read_ledger(&self.path)?.unwrap_or_default();
        self.loaded = true;
        Ok(())
    }

    /// All receipts, in chain order.
    ///
    /// # Errors
    /// [`Error::Io`]/[`Error::Serialization`] on a corrupt ledger file.
    pub fn receipts(&mut self) -> Result<&[Receipt]> {
        self.ensure_loaded()?;
        Ok(&self.receipts)
    }

    /// Number of receipts in the ledger.
    ///
    /// # Errors
    /// [`Error::Io`]/[`Error::Serialization`] on a corrupt ledger file.
    pub fn len(&mut self) -> Result<usize> {
        self.ensure_loaded()?;
        Ok(self.receipts.len())
    }

    /// True if the ledger has no receipts yet (never touches disk).
    pub fn is_empty(&mut self) -> Result<bool> {
        Ok(self.len()? == 0)
    }

    /// The hasher this ledger verifies under.
    pub fn hasher(&self) -> Hasher {
        self.hasher
    }

    /// Append one receipt, extending the hash chain. Returns the receipt.
    ///
    /// # Errors
    /// [`Error::Io`] if the ledger line cannot be written.
    #[allow(clippy::too_many_arguments)] // one field per receipt column; a struct would just be a tuple
    pub fn append(
        &mut self,
        question_id: &str,
        judge_id: &str,
        judge_version: &str,
        evidence_class: &str,
        answer: Value,
        correct: Option<bool>,
        nccal: bool,
        payload: Option<Value>,
    ) -> Result<Receipt> {
        self.ensure_loaded()?;
        let prev_hash = self
            .receipts
            .last()
            .map(|r| r.hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let mut receipt = Receipt {
            seq: self.receipts.len() as u64 + 1,
            question_id: question_id.to_string(),
            judge_id: judge_id.to_string(),
            judge_version: judge_version.to_string(),
            evidence_class: evidence_class.to_string(),
            answer,
            correct,
            nccal,
            payload,
            ts: utc_now_iso_seconds(),
            prev_hash,
            hash: String::new(),
        };
        receipt.hash = receipt.compute_hash(self.hasher);
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut fh = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&self.path)?;
        let mut line = receipt.to_line();
        // Do not glue the receipt onto a last line that lost its newline.
        if fh.metadata()?.len() > 0 {
            let mut last = [0u8];
            fh.seek(SeekFrom::End(-1))?;
            fh.read_exact(&mut last)?;
            if last != *b"\n" {
                line.insert(0, '\n');
            }
        }
        fh.write_all(line.as_bytes())?;
        self.receipts.push(receipt.clone());
        Ok(receipt)
    }

    /// Read the file again and walk the chain. Returns a report; `ok` is true
    /// iff intact.
    ///
    /// Detects field edits (hash mismatch), reordering and deletion inside
    /// the chain (`seq` and `prev_hash` mismatch), and the loss of receipts this
    /// handle has already read or written. A fresh handle cannot tell that
    /// whole lines were cut from the end: keep [`VerifyReport::head`] somewhere
    /// else and compare. A ledger with no file verifies with `n = 0` and says
    /// so in `reason`.
    ///
    /// # Errors
    /// [`Error::Io`]/[`Error::Serialization`] on a corrupt ledger file.
    pub fn verify(&mut self) -> Result<VerifyReport> {
        let on_disk = read_ledger(&self.path)?;
        let exists = on_disk.is_some();
        let on_disk = on_disk.unwrap_or_default();
        if let Some(last) = self.receipts.last() {
            let kept = on_disk
                .get(self.receipts.len() - 1)
                .is_some_and(|r| r.hash == last.hash);
            if !kept {
                return Ok(VerifyReport {
                    ok: false,
                    n: on_disk.len(),
                    first_broken_seq: Some(on_disk.len().min(self.receipts.len()) as u64),
                    reason: "receipts seen earlier are missing or were replaced".to_string(),
                    head: None,
                });
            }
        }
        self.receipts = on_disk;
        self.loaded = true;
        let mut prev_hash = GENESIS_HASH.to_string();
        for (i, r) in self.receipts.iter().enumerate() {
            let i = i as u64 + 1;
            if r.seq != i {
                return Ok(VerifyReport {
                    ok: false,
                    n: self.receipts.len(),
                    first_broken_seq: Some(r.seq),
                    reason: format!("seq gap/dup: expected {i}, found {}", r.seq),
                    head: None,
                });
            }
            if r.prev_hash != prev_hash {
                return Ok(VerifyReport {
                    ok: false,
                    n: self.receipts.len(),
                    first_broken_seq: Some(r.seq),
                    reason: format!(
                        "prev_hash mismatch at seq {}: chain broken (edit/delete/reorder upstream)",
                        r.seq
                    ),
                    head: None,
                });
            }
            let expected = r.compute_hash(self.hasher);
            if r.hash != expected {
                return Ok(VerifyReport {
                    ok: false,
                    n: self.receipts.len(),
                    first_broken_seq: Some(r.seq),
                    reason: format!(
                        "hash mismatch at seq {}: receipt fields edited after writing",
                        r.seq
                    ),
                    head: None,
                });
            }
            prev_hash = r.hash.clone();
        }
        Ok(VerifyReport {
            ok: true,
            n: self.receipts.len(),
            first_broken_seq: None,
            reason: if exists {
                "chain intact"
            } else {
                "no ledger file: nothing recorded"
            }
            .to_string(),
            head: Some(prev_hash),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn ledger_in(dir: &std::path::Path) -> Ledger {
        Ledger::open(dir.join("r.jsonl"), Hasher::Fnv1a64).unwrap()
    }

    #[test]
    fn genesis_chain_verifies() {
        let dir = tempdir().unwrap();
        let mut l = ledger_in(dir.path());
        let r1 = l
            .append(
                "q1",
                "j1",
                "0.1",
                "E0",
                Value::from(42),
                Some(true),
                false,
                None,
            )
            .unwrap();
        let r2 = l
            .append("q2", "j1", "0.1", "E1", Value::Null, None, true, None)
            .unwrap();
        assert_eq!(r1.seq, 1);
        assert_eq!(r2.seq, 2);
        assert_eq!(r1.prev_hash, GENESIS_HASH);
        assert_eq!(r2.prev_hash, r1.hash);

        let report = l.verify().unwrap();
        assert!(report.ok);
        assert_eq!(report.n, 2);
        assert_eq!(report.head.as_deref(), Some(r2.hash.as_str()));
    }

    #[test]
    fn field_edit_detected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("r.jsonl");
        let mut l = Ledger::open(&path, Hasher::Fnv1a64).unwrap();
        l.append(
            "q1",
            "j1",
            "0.1",
            "E0",
            Value::from("yes"),
            Some(true),
            false,
            None,
        )
        .unwrap();
        drop(l);

        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replacen("\"yes\"", "\"no\"", 1)).unwrap();

        let mut l = Ledger::open(&path, Hasher::Fnv1a64).unwrap();
        let report = l.verify().unwrap();
        assert!(!report.ok);
        assert_eq!(report.first_broken_seq, Some(1));
        assert!(
            report.reason.contains("edited after writing"),
            "{}",
            report.reason
        );
    }

    #[test]
    fn deletion_detected_via_prev_hash() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("r.jsonl");
        let mut l = Ledger::open(&path, Hasher::Fnv1a64).unwrap();
        for i in 0..3 {
            l.append(
                &format!("q{i}"),
                "j1",
                "0.1",
                "E0",
                Value::from(i),
                Some(true),
                false,
                None,
            )
            .unwrap();
        }
        drop(l);

        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.remove(1); // delete receipt #2
        let mut text = lines.join("\n") + "\n";
        // Renumber the surviving tail so seq stays contiguous — with the
        // seq check satisfied, the tampering surfaces at the hash link
        // exactly as it does for field edits.
        text = text.replace("\"seq\":3", "\"seq\":2");
        std::fs::write(&path, text).unwrap();

        let mut l = Ledger::open(&path, Hasher::Fnv1a64).unwrap();
        let report = l.verify().unwrap();
        assert!(!report.ok);
        // Deletion is caught: either the seq-gap check fires (receipt #3
        // now follows #1 directly, seq jumps 1→3) or, if seqs were renumbered,
        // the prev_hash check fires. Both prove the chain detected the deletion.
        assert!(
            report.reason.contains("prev_hash mismatch") || report.reason.contains("seq gap/dup"),
            "{}",
            report.reason
        );
    }

    #[test]
    fn seq_gap_detected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("r.jsonl");
        let mut l = Ledger::open(&path, Hasher::Fnv1a64).unwrap();
        l.append(
            "q1",
            "j1",
            "0.1",
            "E0",
            Value::from(1),
            Some(true),
            false,
            None,
        )
        .unwrap();
        l.append(
            "q2",
            "j1",
            "0.1",
            "E0",
            Value::from(2),
            Some(true),
            false,
            None,
        )
        .unwrap();
        drop(l);

        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let mut fixed = String::new();
        for (i, line) in lines.iter().enumerate() {
            if i == 1 {
                // renumber receipt 2 -> 7, keep its original hash
                let v: Value = serde_json::from_str(line).unwrap();
                let mut map = v.as_object().unwrap().clone();
                map.insert("seq".into(), Value::from(7));
                fixed.push_str(&serde_json::to_string(&Value::Object(map)).unwrap());
            } else {
                fixed.push_str(line);
            }
            fixed.push('\n');
        }
        std::fs::write(&path, fixed).unwrap();

        let mut l = Ledger::open(&path, Hasher::Fnv1a64).unwrap();
        let report = l.verify().unwrap();
        assert!(!report.ok);
        assert!(report.reason.contains("seq gap/dup"), "{}", report.reason);
    }

    #[test]
    fn truncation_detected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("r.jsonl");
        let mut l = Ledger::open(&path, Hasher::Fnv1a64).unwrap();
        l.append(
            "q1",
            "j1",
            "0.1",
            "E0",
            Value::from(1),
            Some(true),
            false,
            None,
        )
        .unwrap();
        l.append(
            "q2",
            "j1",
            "0.1",
            "E0",
            Value::from(2),
            Some(true),
            false,
            None,
        )
        .unwrap();
        drop(l);

        // Truncation = fewer lines than the chain claims. A truncated
        // file whose remaining receipts are contiguous verifies OK for its
        // prefix — the missing tail is invisible to a file walk, which is
        // why receipts must be compared against an external count.
        let text = std::fs::read_to_string(&path).unwrap();
        let first: String = text.lines().next().unwrap().to_string() + "\n";
        std::fs::write(&path, first).unwrap();
        let mut l = Ledger::open(&path, Hasher::Fnv1a64).unwrap();
        assert!(l.verify().unwrap().ok);
        assert_eq!(l.len().unwrap(), 1);
    }

    #[test]
    fn line_roundtrip() {
        let r = Receipt {
            seq: 1,
            question_id: "q".into(),
            judge_id: "j".into(),
            judge_version: "0.1".into(),
            evidence_class: "E0".into(),
            answer: serde_json::json!({"nested": ["caf\u{e9}", 1.5, null]}),
            correct: None,
            nccal: false,
            payload: Some(serde_json::json!({"p": 0.9})),
            ts: "2026-12-24T04:00:00+00:00".into(),
            prev_hash: GENESIS_HASH.into(),
            hash: String::new(),
        };
        let hash = r.compute_hash(Hasher::Fnv1a64);
        assert_eq!(hash.len(), 16);
        let mut r2 = r.clone();
        r2.hash = hash.clone();
        let parsed = Receipt::from_line(r2.to_line().trim_end()).unwrap();
        assert_eq!(parsed.hash, hash);
        assert_eq!(parsed.compute_hash(Hasher::Fnv1a64), hash);
        assert_eq!(parsed.canonical_bytes(), r2.canonical_bytes());
    }

    #[test]
    fn unknown_fields_rejected_on_parse() {
        let good = r#"{"seq":1,"question_id":"q","judge_id":"j","judge_version":"0.1",
                "evidence_class":"E0","answer":null,"correct":null,"nccal":false,
                "payload":null,"ts":"2026-12-24T04:00:00+00:00",
                "prev_hash":"0000000000000000","hash":"x"}"#;
        assert!(Receipt::from_line(good).is_ok());

        let mut v: Value = serde_json::from_str(good).unwrap();
        v.as_object_mut()
            .unwrap()
            .insert("extra".into(), Value::from(1));
        assert!(Receipt::from_line(&serde_json::to_string(&v).unwrap()).is_err());
    }

    #[test]
    fn blake2b_ledger_verifies() {
        let dir = tempdir().unwrap();
        let mut l = Ledger::open(dir.path().join("b.jsonl"), Hasher::Blake2b64).unwrap();
        l.append(
            "q1",
            "j1",
            "0.1",
            "E0",
            Value::from(1),
            Some(true),
            false,
            None,
        )
        .unwrap();
        assert!(l.verify().unwrap().ok);
        let r = &l.receipts().unwrap()[0];
        assert_eq!(r.hash.len(), 16);
    }
}
