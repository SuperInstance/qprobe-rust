//! Question schema — the unit of the grid.
//!
//! One cell of the question grid. Immutable in spirit: the `id` is a
//! content hash, so any edit to a field is a **new** question (the old one
//! keeps its passports; the new one starts `INSUFFICIENT`).
//!
//! Answer types:
//! - [`AnswerType::Choice`] — multiple choice; `known_answer` is exactly
//!   one option key.
//! - [`AnswerType::Score`] — numeric; `expected_band` is an inclusive
//!   `[lo, hi]` band in **level-index** units (see below).
//! - [`AnswerType::Noul`] — yes/no with a first-class `null` (abstain /
//!   cannot determine / not applicable). A judge answering `null` is
//!   **abstaining**, counted as unanswered, never as incorrect — the
//!   fail-closed discipline.
//!
//! Field provenance (from the original audit's "what to steal" list):
//! - `violation_example` — required, not optional: state what a wrong
//!   answer looks like.
//! - `evidence_class` — E0–E3 ladder: what kind of answer this question
//!   admits. E0 deterministic, E1 learned-model, E2 simulator, E3 external
//!   measurement.
//! - `criticality` — critical vs supporting family: library-level claims
//!   gate on critical questions; supporting questions inform but cannot
//!   carry a claim.
//! - `provenance` — how the known answer was established. A question
//!   without a provenance string is an assertion, not a calibration
//!   anchor.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::hashing::{content_id, Hasher};
use crate::time::utc_now_iso_seconds;
use crate::{Error, Result};

/// `"yes" | "no" | "null"` — the valid verdicts of a noul question.
pub const NOUL_ANSWERS: [&str; 3] = ["yes", "no", "null"];

/// What kind of answer this question admits (the E0–E3 ladder).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvidenceClass {
    /// Deterministic, reproducible (e.g. running the code itself).
    #[serde(rename = "E0")]
    E0,
    /// Learned-model prediction (e.g. an LLM judge).
    #[serde(rename = "E1")]
    E1,
    /// Specialized simulator or higher-fidelity calculation.
    #[serde(rename = "E2")]
    E2,
    /// External measurement (real API call, real execution).
    #[serde(rename = "E3")]
    E3,
}

impl EvidenceClass {
    /// Every evidence class, for validation messages.
    pub const ALL: [EvidenceClass; 4] = [
        EvidenceClass::E0,
        EvidenceClass::E1,
        EvidenceClass::E2,
        EvidenceClass::E3,
    ];

    /// The Python-era string form (`"E0"`..`"E3"`).
    pub fn as_str(self) -> &'static str {
        match self {
            EvidenceClass::E0 => "E0",
            EvidenceClass::E1 => "E1",
            EvidenceClass::E2 => "E2",
            EvidenceClass::E3 => "E3",
        }
    }
}

/// The answer discipline of a question.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnswerType {
    /// Multiple choice; `known_answer` is exactly one option key.
    #[serde(rename = "choice")]
    Choice,
    /// Numeric rubric score; `expected_band` is an inclusive band in
    /// level-index units. A judge returns a probability-weighted level
    /// value (e.g. `1.05`), so bands may be fractional to absorb spread
    /// between adjacent levels.
    #[serde(rename = "score")]
    Score,
    /// Yes/no with first-class `null` (abstention).
    #[serde(rename = "noul")]
    Noul,
}

/// Critical vs supporting family.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Criticality {
    /// Library-level claims gate on critical questions.
    #[serde(rename = "critical")]
    Critical,
    /// Inform but cannot carry a claim.
    #[serde(rename = "supporting")]
    #[default]
    Supporting,
}

/// One cell of the question grid.
///
/// Every field is part of the hashed identity except `id` itself, so the
/// full record round-trips through JSON with all keys present (missing
/// optional values serialize as JSON `null`, matching the original
/// Python `asdict` behavior).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    /// e.g. `"hashing"`, `"receipts"`, `"http"`.
    pub family: String,
    /// The answer discipline.
    #[serde(rename = "type")]
    pub qtype: AnswerType,
    /// Self-contained question text.
    pub stem: String,
    /// Example of a WRONG answer. Required, not optional.
    pub violation_example: String,
    /// What kind of answer this question admits.
    pub evidence_class: EvidenceClass,
    /// How the known answer was established.
    pub provenance: String,
    /// Content hash over every other field; computed when empty.
    #[serde(default)]
    pub id: String,
    /// Choice: key -> text.
    #[serde(default)]
    pub options: Option<BTreeMap<String, String>>,
    /// Choice key / noul verdict.
    #[serde(default)]
    pub known_answer: Option<String>,
    /// Score: `[lo, hi]` in level-index units.
    #[serde(default)]
    pub expected_band: Option<Vec<f64>>,
    /// Score: ordered rubric level descriptions (>= 2).
    #[serde(default)]
    pub levels: Option<Vec<String>>,
    /// Critical vs supporting family.
    #[serde(default)]
    pub criticality: Criticality,
    /// Artifact-under-test metadata.
    #[serde(default)]
    pub target: Map<String, Value>,
    /// Creation timestamp (ISO-8601 UTC, second precision).
    #[serde(default = "utc_now_iso_seconds")]
    pub created: String,
}

impl Question {
    /// Minimal well-formed constructor: the six fields no question may
    /// lack. Optional fields stay `None`/empty until you set them.
    pub fn new(
        family: impl Into<String>,
        qtype: AnswerType,
        stem: impl Into<String>,
        violation_example: impl Into<String>,
        evidence_class: EvidenceClass,
        provenance: impl Into<String>,
    ) -> Question {
        Question {
            family: family.into(),
            qtype,
            stem: stem.into(),
            violation_example: violation_example.into(),
            evidence_class,
            provenance: provenance.into(),
            id: String::new(),
            options: None,
            known_answer: None,
            expected_band: None,
            levels: None,
            criticality: Criticality::Supporting,
            target: Map::new(),
            created: utc_now_iso_seconds(),
        }
    }

    /// Validate every schema rule; the first failure is returned.
    ///
    /// # Errors
    ///
    /// [`Error::Validation`] describing the first rule violated.
    pub fn validate(&self) -> Result<()> {
        if self.family.trim().is_empty() {
            return Err(Error::validation("family must be a non-empty string"));
        }
        if self.stem.trim().is_empty() {
            return Err(Error::validation("stem must be a non-empty string"));
        }
        if self.violation_example.trim().is_empty() {
            return Err(Error::validation(
                "violation_example is required: state what a WRONG answer looks like",
            ));
        }
        if self.provenance.trim().is_empty() {
            return Err(Error::validation(
                "provenance is required: how was the known answer established? \
                 An answer without provenance is an assertion",
            ));
        }
        match self.qtype {
            AnswerType::Choice => {
                let options = self.options.as_ref().ok_or_else(|| {
                    Error::validation("choice questions need a non-empty options dict")
                })?;
                if options.is_empty() {
                    return Err(Error::validation(
                        "choice questions need a non-empty options dict",
                    ));
                }
                let known = self.known_answer.as_ref().ok_or_else(|| {
                    Error::validation("choice questions need a known_answer option key")
                })?;
                if !options.contains_key(known) {
                    let mut keys: Vec<&str> = options.keys().map(String::as_str).collect();
                    keys.sort_unstable();
                    return Err(Error::validation(format!(
                        "choice known_answer {known:?} must be one of the option keys {keys:?}"
                    )));
                }
            }
            AnswerType::Score => {
                let levels = self.levels.as_ref().ok_or_else(|| {
                    Error::validation(
                        "score questions need levels: an ordered list of >= 2 level \
                         descriptions (the rubric)",
                    )
                })?;
                if levels.len() < 2 || levels.iter().any(|x| x.trim().is_empty()) {
                    return Err(Error::validation(
                        "score questions need levels: an ordered list of >= 2 non-empty \
                         level descriptions (the rubric)",
                    ));
                }
                let band = self.expected_band.as_ref().ok_or_else(|| {
                    Error::validation("score questions need expected_band [lo, hi] of two numbers")
                })?;
                if band.len() != 2 {
                    return Err(Error::validation(
                        "score questions need expected_band [lo, hi] of two numbers",
                    ));
                }
                let (lo, hi) = (band[0], band[1]);
                if !lo.is_finite() || !hi.is_finite() {
                    return Err(Error::validation(
                        "score band must be finite (NaN/inf are not JSON-hashable evidence)",
                    ));
                }
                if lo > hi {
                    return Err(Error::validation(format!(
                        "score band must satisfy lo <= hi, got [{lo}, {hi}]"
                    )));
                }
                let max = (levels.len() - 1) as f64;
                if lo < 0.0 || hi > max {
                    return Err(Error::validation(format!(
                        "score band [{lo}, {hi}] must lie within level-index range \
                         [0, {max}] ({} levels)",
                        levels.len()
                    )));
                }
            }
            AnswerType::Noul => {
                let known = self.known_answer.as_deref().unwrap_or("");
                if !NOUL_ANSWERS.contains(&known) {
                    return Err(Error::validation(format!(
                        "noul known_answer must be one of {NOUL_ANSWERS:?}, got {known:?}"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Content hash over every field except `id` itself.
    pub fn compute_id(&self) -> String {
        let mut record = self.to_record();
        record.remove("id");
        content_id(&Value::Object(record), Hasher::Fnv1a64)
    }

    /// Compute the content id and store it on `self`.
    pub fn assign_id(&mut self) -> String {
        self.id = self.compute_id();
        self.id.clone()
    }

    /// The full record as a JSON object (all keys present, sorted).
    pub fn to_record(&self) -> Map<String, Value> {
        match serde_json::to_value(self) {
            Ok(Value::Object(m)) => m,
            _ => unreachable!("Question always serializes to a JSON object"),
        }
    }

    /// Strict deserialization from a JSON record: unknown fields are
    /// rejected, the schema is validated, and a stored `id` must match the
    /// recomputed content hash — a record edited after creation is
    /// detected rather than silently re-keyed.
    ///
    /// # Errors
    ///
    /// [`Error::Validation`] (schema or id mismatch) or
    /// [`Error::Serialization`] (malformed record).
    pub fn from_record(record: &Value) -> Result<Question> {
        let mut q: Question = serde_json::from_value(record.clone())?;
        q.validate()?;
        let recomputed = q.compute_id();
        if !q.id.is_empty() && q.id != recomputed {
            return Err(Error::validation(format!(
                "id {:?} does not match content hash {recomputed:?} — the record was \
                 edited after creation; give the edited question a fresh identity instead",
                q.id
            )));
        }
        q.id = recomputed;
        Ok(q)
    }
}

/// Score an answer against the question's known answer.
///
/// Returns `Some(true)`/`Some(false)` for a scorable answer, or `None` for
/// an **abstention**. `None` never counts as incorrect — answered-accuracy
/// and coverage are reported separately.
///
/// **Abstention policy** (uniform across types): a judge that cannot
/// determine the answer abstains — noul `null`, an invalid choice key, an
/// unparseable score — and an abstention is recorded, not scored.
/// Punishing "cannot determine" as incorrect would push judges toward
/// confident guessing, which is precisely the failure mode this library
/// exists to detect. Chronic abstainers are handled by coverage and the
/// `INSUFFICIENT` status, not by scoring their silence as wrong.
pub fn evaluate_answer(q: &Question, answer: Option<&Value>) -> Option<bool> {
    let answer = match answer {
        None | Some(Value::Null) => return None,
        Some(a) => a,
    };
    match q.qtype {
        AnswerType::Choice => {
            let a = answer.as_str()?;
            if !q.options.as_ref()?.contains_key(a) {
                return None;
            }
            Some(a == q.known_answer.as_deref()?)
        }
        AnswerType::Noul => {
            let a = answer.as_str()?.to_lowercase();
            if a == "yes" || a == "no" {
                Some(a == q.known_answer.as_deref()?)
            } else {
                None
            }
        }
        AnswerType::Score => {
            let x = value_as_f64(answer)?;
            let (lo, hi) = band(q)?;
            Some(lo <= x && x <= hi)
        }
    }
}

/// Negative-control scoring (NC-CAL): evaluate against a deliberately
/// wrong key.
///
/// The agreement rate observed on nccal receipts estimates the
/// chance/agreement-artifact baseline for a judge. A judge's live
/// calibration is only meaningful if it beats its own nccal baseline by
/// a margin (the NC-CAL gate in [`crate::calibration::library_report`]).
///
/// The wrong key is derived deterministically:
/// - choice: the next key in sorted order (cyclically)
/// - noul: yes \<-\> no flipped, null stays null
/// - score: a band one level wider than the true band, just below it, or just
///   above it when the true band starts at level 0. A band covering every level
///   has no control (`None`).
/// - noul with a `null` key has no control either
pub fn nccal_evaluate_answer(q: &Question, answer: Option<&Value>) -> Option<bool> {
    let answer = match answer {
        None | Some(Value::Null) => return None,
        Some(a) => a,
    };
    match q.qtype {
        AnswerType::Choice => {
            let options = q.options.as_ref()?;
            let keys: Vec<&String> = options.keys().collect();
            let known = q.known_answer.as_ref()?;
            let pos = keys.iter().position(|k| *k == known)?;
            let wrong = keys[(pos + 1) % keys.len()];
            Some(answer == &Value::String(wrong.clone()))
        }
        AnswerType::Noul => {
            let a = answer.as_str()?.to_lowercase();
            if a == "null" {
                return None; // abstention policy
            }
            let flip = match q.known_answer.as_deref()? {
                "yes" => "no",
                "no" => "yes",
                // "null" is an abstention: there is no wrong key to agree with.
                _ => return None,
            };
            Some(a == flip)
        }
        AnswerType::Score => {
            let x = value_as_f64(answer)?;
            let (lo, hi) = band(q)?;
            let reach = hi - lo + 1.0;
            let top = q.levels.as_ref()?.len().checked_sub(1)? as f64;
            if lo > 0.0 {
                Some(lo - reach <= x && x < lo)
            } else if hi < top {
                Some(hi < x && x <= hi + reach)
            } else {
                None
            }
        }
    }
}

/// The expected band of a score question, if it has two ends.
fn band(q: &Question) -> Option<(f64, f64)> {
    match q.expected_band.as_deref() {
        Some(&[lo, hi]) => Some((lo, hi)),
        _ => None,
    }
}

/// Python-`float(answer)` semantics over a JSON value: numbers convert,
/// strings parse (with whitespace trim), everything else fails.
fn value_as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
    .filter(|x| x.is_finite())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn choice_question() -> Question {
        let mut q = Question::new(
            "hashing",
            AnswerType::Choice,
            "What is FNV-1a-64 of the empty input?",
            "'0x0000000000000000'",
            EvidenceClass::E0,
            "computed directly from the reference implementation",
        );
        q.options = Some(BTreeMap::from([
            ("a".into(), "0xcbf29ce484222325".into()),
            ("b".into(), "0x0000000000000000".into()),
        ]));
        q.known_answer = Some("a".into());
        q
    }

    fn noul_question() -> Question {
        let mut q = Question::new(
            "receipts",
            AnswerType::Noul,
            "Does the genesis receipt hash to sixteen zeros?",
            "'yes' — the genesis hash is defined as sixteen zeros",
            EvidenceClass::E0,
            "definition of GENESIS_HASH in receipts.py",
        );
        q.known_answer = Some("yes".into());
        q.criticality = Criticality::Critical;
        q
    }

    fn score_question() -> Question {
        let mut q = Question::new(
            "rubric",
            AnswerType::Score,
            "Rate the clarity of the README on the rubric.",
            "any number outside the expected band",
            EvidenceClass::E1,
            "two human raters agreed within one level",
        );
        q.levels = Some(vec![
            "opaque".to_string(),
            "usable".to_string(),
            "exemplary".to_string(),
        ]);
        q.expected_band = Some(vec![0.5, 1.5]);
        q
    }

    #[test]
    fn minimal_question_validates() {
        let mut q = choice_question();
        q.validate().unwrap();
        let id = q.assign_id();
        assert_eq!(id.len(), 16);
    }

    #[test]
    fn empty_family_rejected() {
        let mut q = choice_question();
        q.family = "   ".into();
        let err = q.validate().unwrap_err().to_string();
        assert!(err.contains("family"), "{err}");
    }

    #[test]
    fn missing_violation_example_rejected() {
        let mut q = choice_question();
        q.violation_example = String::new();
        assert!(q
            .validate()
            .unwrap_err()
            .to_string()
            .contains("violation_example"));
    }

    #[test]
    fn missing_provenance_rejected() {
        let mut q = choice_question();
        q.provenance = " ".into();
        assert!(q.validate().unwrap_err().to_string().contains("provenance"));
    }

    #[test]
    fn choice_known_answer_must_be_option_key() {
        let mut q = choice_question();
        q.known_answer = Some("z".into());
        assert!(q
            .validate()
            .unwrap_err()
            .to_string()
            .contains("option keys"));
    }

    #[test]
    fn choice_requires_non_empty_options() {
        let mut q = choice_question();
        q.options = Some(BTreeMap::new());
        assert!(q.validate().unwrap_err().to_string().contains("options"));
    }

    #[test]
    fn score_requires_two_levels() {
        let mut q = score_question();
        q.levels = Some(vec!["only".into()]);
        assert!(q.validate().unwrap_err().to_string().contains("levels"));
    }

    #[test]
    fn score_band_must_be_ordered_and_in_range() {
        let mut q = score_question();
        q.expected_band = Some(vec![1.5, 0.5]);
        assert!(q.validate().unwrap_err().to_string().contains("lo <= hi"));

        let mut q = score_question();
        q.expected_band = Some(vec![0.0, 3.0]); // levels.len()-1 == 2
        assert!(q
            .validate()
            .unwrap_err()
            .to_string()
            .contains("level-index range"));
    }

    #[test]
    fn score_rejects_non_finite_band() {
        let mut q = score_question();
        q.expected_band = Some(vec![f64::NAN, 1.0]);
        assert!(q.validate().is_err());
    }

    #[test]
    fn noul_known_answer_restricted() {
        let mut q = noul_question();
        q.known_answer = Some("maybe".into());
        assert!(q.validate().unwrap_err().to_string().contains("yes"));
    }

    #[test]
    fn id_is_content_addressed() {
        let mut a = choice_question();
        a.assign_id();
        let id_a = a.id.clone();

        let mut b = choice_question();
        b.assign_id();
        assert_eq!(a.to_record(), b.to_record());
        assert_eq!(id_a, b.id);

        b.stem.push_str(" (edited)");
        b.assign_id();
        assert_ne!(id_a, b.id, "any edit mints a new identity");
    }

    #[test]
    fn from_record_rejects_unknown_fields() {
        let mut q = choice_question();
        q.assign_id();
        let mut rec = q.to_record();
        rec.insert("mystery".into(), Value::from(1));
        assert!(Question::from_record(&Value::Object(rec)).is_err());
    }

    #[test]
    fn from_record_detects_post_creation_edit() {
        let mut q = choice_question();
        q.assign_id();
        let mut rec = q.to_record();
        rec.insert("stem".into(), Value::from("tampered stem"));
        let err = Question::from_record(&Value::Object(rec))
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not match content hash"), "{err}");
    }

    #[test]
    fn from_record_roundtrip() {
        let mut q = choice_question();
        q.criticality = Criticality::Critical;
        q.target.insert("crate".into(), Value::from("qprobe"));
        q.assign_id();
        let rec = Value::Object(q.to_record());
        let q2 = Question::from_record(&rec).unwrap();
        assert_eq!(q.id, q2.id);
        assert_eq!(q.stem, q2.stem);
    }

    #[test]
    fn evaluate_choice() {
        let q = choice_question();
        let right = Value::from("a");
        let wrong = Value::from("b");
        assert_eq!(evaluate_answer(&q, Some(&right)), Some(true));
        assert_eq!(evaluate_answer(&q, Some(&wrong)), Some(false));
        assert_eq!(evaluate_answer(&q, None), None);
        assert_eq!(evaluate_answer(&q, Some(&Value::Null)), None);
    }

    #[test]
    fn evaluate_noul_abstains_on_null() {
        let q = noul_question();
        assert_eq!(evaluate_answer(&q, Some(&Value::from("yes"))), Some(true));
        assert_eq!(evaluate_answer(&q, Some(&Value::from("no"))), Some(false));
        assert_eq!(evaluate_answer(&q, Some(&Value::from("null"))), None);
        assert_eq!(evaluate_answer(&q, Some(&Value::from("NULL"))), None);
    }

    #[test]
    fn evaluate_score_band_and_unparseable() {
        let q = score_question();
        assert_eq!(
            evaluate_answer(&q, Some(&serde_json::json!(1.05))),
            Some(true)
        );
        assert_eq!(
            evaluate_answer(&q, Some(&serde_json::json!(2.5))),
            Some(false)
        );
        assert_eq!(evaluate_answer(&q, Some(&Value::from("1.05"))), Some(true));
        assert_eq!(evaluate_answer(&q, Some(&Value::from("banana"))), None);
    }

    #[test]
    fn nccal_choice_picks_next_key_cyclically() {
        let mut q = choice_question();
        q.known_answer = Some("b".into()); // last sorted key -> wraps to "a"
        q.assign_id();
        assert_eq!(
            nccal_evaluate_answer(&q, Some(&Value::from("a"))),
            Some(true)
        );
        assert_eq!(
            nccal_evaluate_answer(&q, Some(&Value::from("b"))),
            Some(false)
        );
    }

    #[test]
    fn nccal_noul_flips() {
        let q = noul_question();
        assert_eq!(
            nccal_evaluate_answer(&q, Some(&Value::from("no"))),
            Some(true)
        );
        assert_eq!(
            nccal_evaluate_answer(&q, Some(&Value::from("yes"))),
            Some(false)
        );
        assert_eq!(nccal_evaluate_answer(&q, Some(&Value::from("null"))), None);
    }

    #[test]
    fn nccal_score_band_below() {
        let q = score_question(); // band [0.5, 1.5] -> wrong band [-1.5, -0.5) width-equal below
        assert_eq!(
            nccal_evaluate_answer(&q, Some(&serde_json::json!(-1.0))),
            Some(true)
        );
        assert_eq!(
            nccal_evaluate_answer(&q, Some(&serde_json::json!(1.0))),
            Some(false)
        );
    }

    #[test]
    fn record_contains_all_fields_with_nulls() {
        let q = choice_question();
        let rec = q.to_record();
        for key in [
            "id",
            "family",
            "type",
            "stem",
            "options",
            "known_answer",
            "expected_band",
            "levels",
            "violation_example",
            "evidence_class",
            "criticality",
            "target",
            "provenance",
            "created",
        ] {
            assert!(rec.contains_key(key), "missing key {key}");
        }
        assert_eq!(rec["expected_band"], Value::Null);
        assert_eq!(rec["levels"], Value::Null);
    }
}
