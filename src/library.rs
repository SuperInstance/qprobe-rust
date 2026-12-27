//! The Library — persistent grid of questions + per-question passports.
//!
//! Design invariants (each maps to a claim in the original audit):
//!
//! 1. **Questions are content-addressed.** The `id` is a hash of the
//!    record, so editing a question mints a new identity; history in the
//!    ledger stays attached to the exact bytes that were asked. (C1)
//!
//! 2. **Passports are version-attributed by construction.** Every
//!    calibration bucket is keyed by `judge_id@judge_version`. There is
//!    no code path that merges buckets — answers from different judge
//!    versions are never pooled into one estimate ("earlier-version
//!    predictions remain available for analysis of past decisions but
//!    are not pooled directly into the current error estimate"). (C3)
//!
//! 3. **The ledger is the source of truth.** Passports are a derived
//!    index; anything not in the ledger does not exist, which is what
//!    makes receipts and calibration the same story rather than two
//!    features. Nothing here replays the ledger for you: clear the index with
//!    [`Library::reset_passports`] and fold each receipt back in.
//!
//! 4. **Negative controls live in a separate bucket suffix** (`|nccal`).
//!    NC-CAL receipts update the nccal bucket only, never the live one. (C5)

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::schema::Question;
use crate::time::utc_now_iso_seconds;
use crate::{Error, Result};

/// Format marker written into the library file.
pub const LIBRARY_FORMAT: &str = "qprobe-library-1";

/// Canonical bucket key: `judge_id@judge_version`.
pub fn judge_key(judge_id: &str, judge_version: &str) -> String {
    format!("{judge_id}@{judge_version}")
}

/// Bucket key for negative-control receipts of a judge.
pub fn nc_bucket_key(jkey: &str) -> String {
    format!("{jkey}|nccal")
}

/// One Beta-Bernoulli evidence bucket: `n` scored answers, `k` correct.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Bucket {
    /// Scored (non-abstention) answers.
    #[serde(default)]
    pub n: u64,
    /// Of the scored answers, how many were correct.
    #[serde(default)]
    pub k: u64,
    /// Abstentions recorded against this bucket.
    #[serde(default)]
    pub abstentions: u64,
    /// ISO-8601 UTC timestamp of the last fold-in.
    #[serde(default)]
    pub last_ts: String,
}

/// In-memory handle over a `library.json` file.
#[derive(Debug)]
pub struct Library {
    path: PathBuf,
    questions: BTreeMap<String, Question>,
    /// Passports: question id -> judge key -> bucket. Derived index; the
    /// ledger is authoritative.
    passports: BTreeMap<String, BTreeMap<String, Bucket>>,
}

impl Library {
    /// A fresh, empty in-memory library (not yet bound to a path for saving).
    pub fn new() -> Library {
        Library {
            path: PathBuf::new(),
            questions: BTreeMap::new(),
            passports: BTreeMap::new(),
        }
    }

    /// Load from `path`. A missing file yields an empty library; a file
    /// with a foreign format marker is an error (fail closed, never guess).
    ///
    /// # Errors
    /// [`Error::Validation`] on format mismatch or invalid questions,
    /// [`Error::Io`]/[`Error::Serialization`] on unreadable/corrupt files.
    pub fn load(path: impl AsRef<Path>) -> Result<Library> {
        let path = path.as_ref().to_path_buf();
        let mut lib = Library {
            path,
            questions: BTreeMap::new(),
            passports: BTreeMap::new(),
        };
        let text = match fs::read_to_string(&lib.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(lib),
            Err(e) => return Err(e.into()),
        };
        let raw: Value = serde_json::from_str(&text)?;
        if raw.get("format").and_then(Value::as_str) != Some(LIBRARY_FORMAT) {
            return Err(Error::validation(format!(
                "library format {:?} != {LIBRARY_FORMAT:?}",
                raw.get("format").and_then(Value::as_str)
            )));
        }
        let records = raw
            .get("questions")
            .and_then(Value::as_array)
            .ok_or_else(|| Error::validation("library has no list of questions"))?;
        for rec in records {
            let q = Question::from_record(rec)?;
            lib.questions.insert(q.id.clone(), q);
        }
        if let Some(p) = raw.get("passports") {
            lib.passports = serde_json::from_value(p.clone())?;
        }
        if lib
            .passports
            .values()
            .flat_map(|m| m.values())
            .any(|b| b.k > b.n)
        {
            return Err(Error::validation(
                "library has a passport with more correct answers than answers",
            ));
        }
        Ok(lib)
    }

    /// Persist atomically (write temp file, then rename) to the library's
    /// own path.
    ///
    /// # Errors
    /// [`Error::Io`] on write failure, [`Error::Validation`] if the
    /// library was created in-memory with [`Library::new`] and never
    /// loaded from or saved to a path (call [`Library::save_to`] or
    /// reload from a path first).
    pub fn save(&self) -> Result<()> {
        if self.path.as_os_str().is_empty() {
            return Err(Error::validation(
                "library has no path: use save_to(path) or load(path) first",
            ));
        }
        self.save_to(&self.path)
    }

    /// Persist atomically to an explicit path.
    ///
    /// # Errors
    /// [`Error::Io`] on write failure.
    pub fn save_to(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let payload = json!({
            "format": LIBRARY_FORMAT,
            "questions": self
                .questions
                .values()
                .map(|q| q.to_record())
                .collect::<Vec<_>>(),
            "passports": self.passports,
        });
        let mut text = serde_json::to_string_pretty(&payload)?;
        text.push('\n');
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, text)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Add a question. Returns `Ok(false)` (and does nothing) on a duplicate
    /// id.
    ///
    /// # Errors
    /// [`Error::Validation`] if the question breaks a schema rule or carries an
    /// id that is not its content hash: a library holding it could be saved
    /// but not loaded.
    pub fn add_question(&mut self, mut q: Question) -> Result<bool> {
        q.validate()?;
        if q.id.is_empty() {
            q.assign_id();
        } else if q.id != q.compute_id() {
            return Err(Error::validation(
                "question was edited after its id was assigned",
            ));
        }
        if self.questions.contains_key(&q.id) {
            return Ok(false);
        }
        self.questions.insert(q.id.clone(), q);
        Ok(true)
    }

    /// Fetch a question by content id.
    pub fn get(&self, qid: &str) -> Option<&Question> {
        self.questions.get(qid)
    }

    /// All questions, keyed by content id.
    pub fn questions(&self) -> &BTreeMap<String, Question> {
        &self.questions
    }

    /// Fold one receipt into the passport index.
    ///
    /// - `correct = Some(true/false)` -> live (or nccal) bucket `n += 1`,
    ///   `k += correct`
    /// - `correct = None` -> abstention: `abstentions += 1`, `n` unchanged
    /// - `nccal = true` -> targets the `|nccal` bucket, never live
    pub fn upsert_passport(
        &mut self,
        qid: &str,
        jkey: &str,
        correct: Option<bool>,
        nccal: bool,
        ts: Option<String>,
    ) {
        let bucket_key = if nccal {
            nc_bucket_key(jkey)
        } else {
            jkey.to_string()
        };
        let bucket = self
            .passports
            .entry(qid.to_string())
            .or_default()
            .entry(bucket_key)
            .or_default();
        bucket.last_ts = ts.unwrap_or_else(utc_now_iso_seconds);
        match correct {
            None => bucket.abstentions = bucket.abstentions.saturating_add(1),
            Some(c) => {
                bucket.n = bucket.n.saturating_add(1);
                if c {
                    bucket.k = bucket.k.saturating_add(1).min(bucket.n);
                }
            }
        }
    }

    /// The raw evidence bucket for one (question, judge) pair.
    pub fn bucket(&self, qid: &str, jkey: &str) -> Option<&Bucket> {
        self.passports.get(qid).and_then(|m| m.get(jkey))
    }

    /// Read-only view of the whole derived passport index:
    /// question id -> judge key -> bucket.
    pub fn passports_map(&self) -> &BTreeMap<String, BTreeMap<String, Bucket>> {
        &self.passports
    }

    /// Drop all derived passports (the ledger replay starts here).
    pub fn reset_passports(&mut self) {
        self.passports.clear();
    }

    /// Library-wide summary.
    pub fn stats(&self) -> LibraryStats {
        let mut families: BTreeMap<String, usize> = BTreeMap::new();
        let mut critical = 0usize;
        for q in self.questions.values() {
            *families.entry(q.family.clone()).or_default() += 1;
            if q.criticality == crate::schema::Criticality::Critical {
                critical += 1;
            }
        }
        let judges: Vec<String> = self
            .passports
            .values()
            .flat_map(|m| m.keys().cloned())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        LibraryStats {
            questions: self.questions.len(),
            families,
            critical,
            judges,
        }
    }
}

impl Default for Library {
    fn default() -> Self {
        Library::new()
    }
}

/// [`Library::stats`] output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibraryStats {
    /// Total questions in the grid.
    pub questions: usize,
    /// Questions per family.
    pub families: BTreeMap<String, usize>,
    /// How many questions are critical.
    pub critical: usize,
    /// Every judge key seen in passports, sorted.
    pub judges: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{AnswerType, Criticality, EvidenceClass};
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    fn sample_question(stem: &str) -> Question {
        let mut q = Question::new(
            "hashing",
            AnswerType::Choice,
            stem,
            "'wrong'",
            EvidenceClass::E0,
            "executed the reference implementation",
        );
        q.options = Some(BTreeMap::from([
            ("a".into(), "right".into()),
            ("b".into(), "wrong".into()),
        ]));
        q.known_answer = Some("a".into());
        q.criticality = Criticality::Critical;
        q.assign_id();
        q
    }

    #[test]
    fn add_and_dedup() {
        let mut lib = Library::new();
        let q = sample_question("q-one");
        assert!(lib.add_question(q.clone()).unwrap());
        assert!(!lib.add_question(q).unwrap(), "duplicate id is a no-op");
        assert_eq!(lib.questions().len(), 1);
    }

    #[test]
    fn save_load_roundtrip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("library.json");
        let mut lib = Library::new();
        let q = sample_question("roundtrip");
        lib.add_question(q.clone()).unwrap();
        lib.upsert_passport(&q.id, &judge_key("j1", "0.1"), Some(true), false, None);
        lib.upsert_passport(&q.id, &judge_key("j1", "0.1"), None, false, None);
        lib.upsert_passport(&q.id, &judge_key("j1", "0.1"), Some(false), true, None);
        lib.save_to(&path).unwrap();

        let loaded = Library::load(&path).unwrap();
        assert_eq!(loaded.questions().len(), 1);
        let b = loaded.bucket(&q.id, &judge_key("j1", "0.1")).unwrap();
        assert_eq!((b.n, b.k, b.abstentions), (1, 1, 1));
        let bnc = loaded
            .bucket(&q.id, &nc_bucket_key(&judge_key("j1", "0.1")))
            .unwrap();
        assert_eq!((bnc.n, bnc.k), (1, 0), "nccal folds into its own bucket");
    }

    #[test]
    fn foreign_format_rejected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("library.json");
        fs::write(&path, r#"{"format": "something-else"}"#).unwrap();
        let err = Library::load(&path).unwrap_err().to_string();
        assert!(err.contains("format"), "{err}");
    }

    #[test]
    fn missing_file_is_empty_library() {
        let dir = tempdir().unwrap();
        let lib = Library::load(dir.path().join("nope.json")).unwrap();
        assert_eq!(lib.stats().questions, 0);
    }

    #[test]
    fn judge_keys() {
        assert_eq!(judge_key("oracle", "1.2.3"), "oracle@1.2.3");
        assert_eq!(nc_bucket_key("oracle@1.2.3"), "oracle@1.2.3|nccal");
    }

    #[test]
    fn stats_counts() {
        let mut lib = Library::new();
        lib.add_question(sample_question("s1")).unwrap();
        let mut other = sample_question("s2");
        other.family = "http".into();
        other.criticality = Criticality::Supporting;
        other.assign_id();
        lib.add_question(other).unwrap();
        let st = lib.stats();
        assert_eq!(st.questions, 2);
        assert_eq!(st.families["hashing"], 1);
        assert_eq!(st.families["http"], 1);
        assert_eq!(st.critical, 1);
    }
}
