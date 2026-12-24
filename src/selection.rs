//! Selection — sample the highest-variance questions a judge still owes.
//!
//! Adaptive calibration wants each new batch aimed at where the passport
//! is still uncertain. Two disciplines from the original audit ride on
//! this module:
//!
//! - **Uncertainty-ordered**: rows sort by descending posterior variance
//!   (never-answered questions get the uniform-prior variance `1/12`);
//!   ties break on question id then status so ordering is total and
//!   deterministic.
//! - **Seeded sampling**: draws are seeded (`SplitMix64`, a tiny
//!   splittable PRNG) so a batch plan is reproducible from
//!   `(seed, rows)`. Calibration batches are a schedule, not a vibe.
//!
//! ```rust
//! use qprobe::selection::{Row, SplitMix64, UNIFORM_PRIOR_VARIANCE, sample_top_variance};
//!
//! let rows = vec![
//!     Row { qid: "q-1".into(), status: "CALIBRATED".into(), variance: 0.01 },
//!     Row { qid: "q-2".into(), status: "INSUFFICIENT".into(), variance: UNIFORM_PRIOR_VARIANCE },
//!     Row { qid: "q-3".into(), status: "INSUFFICIENT".into(), variance: 0.08 },
//! ];
//! // CALIBRATED rows are excluded by default; k draws from the top `pool`.
//! let picked = sample_top_variance(&rows, 2, true, 1, 42);
//! assert_eq!(picked.len(), 1);
//! assert_ne!(picked[0].status, "CALIBRATED");
//!
//! // Same seed -> same batch; different seed -> (almost always) different.
//! let a = sample_top_variance(&rows, 3, true, 2, 7);
//! let b = sample_top_variance(&rows, 3, true, 2, 7);
//! let c = sample_top_variance(&rows, 3, true, 2, 8);
//! assert_eq!(a, b);
//! ```

use crate::calibration::{status_with, Gates};
use crate::library::{judge_key, Library};

/// Variance of a never-answered question's uniform prior: `Var[U(0,1)]`.
pub const UNIFORM_PRIOR_VARIANCE: f64 = 1.0 / 12.0;

/// One candidate row of the selection pool.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    /// Question content id.
    pub qid: String,
    /// Status string ("INSUFFICIENT" / "CALIBRATED" / "UNRELIABLE").
    pub status: String,
    /// Posterior variance (or [`UNIFORM_PRIOR_VARIANCE`] if never answered).
    pub variance: f64,
}

impl Row {
    /// A never-answered row: `INSUFFICIENT` with the uniform-prior variance.
    pub fn unseen(qid: impl Into<String>) -> Row {
        Row {
            qid: qid.into(),
            status: crate::calibration::Status::Insufficient
                .as_str()
                .to_string(),
            variance: UNIFORM_PRIOR_VARIANCE,
        }
    }
}

/// `SplitMix64`: a tiny splittable PRNG (Steele et al., 2014).
///
/// Deterministic from its seed; fast; good statistical quality for
/// sampling. Not cryptographic — the modulo in `below` has measurable
/// bias for huge ranges, irrelevant at calibration-batch sizes.
#[derive(Clone, Debug)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Seed the generator. Any `u64` is a valid seed.
    pub fn new(seed: u64) -> SplitMix64 {
        SplitMix64 { state: seed }
    }

    /// Next 64 bits of the stream.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform index in `[0, n)`.
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

/// Sample up to `k` rows: the highest-variance candidates in `rows`,
/// excluding `CALIBRATED` ones when `exclude_calibrated`, narrowed to the
/// top `pool` by variance, drawn without replacement using the seeded PRNG.
///
/// The returned rows keep the descending-variance order. Deterministic
/// for a given `(seed, rows)`.
pub fn sample_top_variance(
    rows: &[Row],
    pool: usize,
    exclude_calibrated: bool,
    k: usize,
    seed: u64,
) -> Vec<Row> {
    let mut rows: Vec<Row> = rows
        .iter()
        .filter(|r| !(exclude_calibrated && r.status == "CALIBRATED"))
        .cloned()
        .collect();
    if k == 0 || pool == 0 || rows.is_empty() {
        return Vec::new();
    }
    rows.sort_by(|a, b| {
        b.variance
            .partial_cmp(&a.variance)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.qid.cmp(&b.qid))
            .then_with(|| a.status.cmp(&b.status))
    });
    rows.truncate(pool);

    let k = k.min(rows.len());
    let mut rng = SplitMix64::new(seed);
    // Partial Fisher-Yates: draw k distinct indices from the top-pool.
    let mut picked: Vec<Row> = Vec::with_capacity(k);
    let mut remaining = rows;
    for _ in 0..k {
        let j = rng.below(remaining.len());
        picked.push(remaining.swap_remove(j));
    }
    // Re-establish the descending-variance presentation order.
    picked.sort_by(|a, b| {
        b.variance
            .partial_cmp(&a.variance)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.qid.cmp(&b.qid))
            .then_with(|| a.status.cmp(&b.status))
    });
    picked
}

/// Build candidate rows for one judge from a library: every question in
/// the grid, its current status under `gates`, and its posterior variance
/// (uniform prior for never-answered questions).
pub fn rows_for_library(
    lib: &Library,
    judge_id: &str,
    judge_version: &str,
    gates: &Gates,
) -> Vec<Row> {
    let jk = judge_key(judge_id, judge_version);
    lib.questions()
        .keys()
        .map(|qid| {
            let bucket = lib.bucket(qid, &jk);
            match bucket {
                None => Row::unseen(qid.clone()),
                Some(_) => {
                    let st = status_with(bucket, gates);
                    let var = if bucket.map(|b| b.n).unwrap_or(0) > 0 {
                        crate::calibration::posterior(bucket).variance
                    } else {
                        UNIFORM_PRIOR_VARIANCE
                    };
                    Row {
                        qid: qid.clone(),
                        status: st.as_str().to_string(),
                        variance: var,
                    }
                }
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calibration::MIN_N;
    use crate::library::Library;
    use crate::schema::{AnswerType, EvidenceClass, Question};

    fn rows() -> Vec<Row> {
        vec![
            Row {
                qid: "a".into(),
                status: "INSUFFICIENT".into(),
                variance: 0.0833,
            },
            Row {
                qid: "b".into(),
                status: "CALIBRATED".into(),
                variance: 0.01,
            },
            Row {
                qid: "c".into(),
                status: "INSUFFICIENT".into(),
                variance: 0.0833,
            },
            Row {
                qid: "d".into(),
                status: "UNRELIABLE".into(),
                variance: 0.02,
            },
        ]
    }

    #[test]
    fn excludes_calibrated_by_default() {
        let picked = sample_top_variance(&rows(), 4, true, 4, 1);
        assert_eq!(picked.len(), 3);
        assert!(picked.iter().all(|r| r.status != "CALIBRATED"));
        let kept = sample_top_variance(&rows(), 4, false, 4, 1);
        assert_eq!(kept.len(), 4);
    }

    #[test]
    fn deterministic_under_seed() {
        let a = sample_top_variance(&rows(), 3, true, 2, 99);
        let b = sample_top_variance(&rows(), 3, true, 2, 99);
        assert_eq!(a, b);
        assert_eq!(a.len(), 2);
    }

    #[test]
    fn k_and_pool_clamped() {
        assert!(sample_top_variance(&rows(), 3, true, 0, 1).is_empty());
        assert!(sample_top_variance(&rows(), 0, true, 2, 1).is_empty());
        assert!(sample_top_variance(&[], 3, true, 2, 1).is_empty());
        assert_eq!(sample_top_variance(&rows(), 100, true, 100, 1).len(), 3);
    }

    #[test]
    fn high_variance_first() {
        // Every draw comes from the top-pool, which is variance-sorted.
        let picked = sample_top_variance(&rows(), 2, true, 2, 5);
        assert_eq!(picked.len(), 2);
        for r in &picked {
            assert!(
                r.variance >= 0.02,
                "low-variance rows are outside a pool of 2"
            );
        }
    }

    #[test]
    fn tie_break_on_qid() {
        let mut rs = rows();
        rs.push(Row {
            qid: "e".into(),
            status: "INSUFFICIENT".into(),
            variance: 0.0833,
        });
        let sorted_pool = {
            let mut v = rs.clone();
            v.retain(|r| r.status != "CALIBRATED");
            v.sort_by(|a, b| {
                b.variance
                    .partial_cmp(&a.variance)
                    .unwrap()
                    .then_with(|| a.qid.cmp(&b.qid))
            });
            v
        };
        let picked = sample_top_variance(&rs, 3, true, 3, 3);
        // pool of 3 = the three 0.0833-variance rows a, c, e (all of them)
        assert_eq!(picked.len(), 3);
        let mut qids: Vec<_> = picked.iter().map(|r| r.qid.clone()).collect();
        qids.sort();
        let mut expect: Vec<_> = sorted_pool[..3].iter().map(|r| r.qid.clone()).collect();
        expect.sort();
        assert_eq!(qids, expect);
    }

    #[test]
    fn splitmix64_reference_vector() {
        // Reference stream from the canonical SplitMix64 algorithm.
        let mut rng = SplitMix64::new(0);
        assert_eq!(rng.next_u64(), 0xE220_A839_7B1D_CDAF);
        assert_eq!(rng.next_u64(), 0x6E78_9E6A_A1B9_65F4);
    }

    #[test]
    fn rows_for_library_marks_unseen() {
        let mut lib = Library::new();
        let mut q = Question::new(
            "f",
            AnswerType::Noul,
            "stem",
            "wrong",
            EvidenceClass::E1,
            "provenance",
        );
        q.known_answer = Some("yes".into());
        q.assign_id();
        lib.add_question(q.clone());
        let rows = rows_for_library(&lib, "j1", "0.1", &Gates::default());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].qid, q.id);
        assert_eq!(rows[0].status, "INSUFFICIENT");
        assert_eq!(rows[0].variance, UNIFORM_PRIOR_VARIANCE);

        for _ in 0..MIN_N {
            lib.upsert_passport(&q.id, &judge_key("j1", "0.1"), Some(true), false, None);
        }
        let rows = rows_for_library(&lib, "j1", "0.1", &Gates::default());
        assert_eq!(rows[0].status, "CALIBRATED");
        assert!(rows[0].variance < UNIFORM_PRIOR_VARIANCE);
    }
}
