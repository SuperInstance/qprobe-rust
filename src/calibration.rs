//! Calibration — per-item Beta-Bernoulli passports + fail-closed gates.
//!
//! Statistical core: each (question, judge\@version) bucket carries a
//! Beta-Bernoulli posterior over the judge's "measurability" `q` — the
//! probability that this judge answers this question correctly.
//!
//! ```text
//! prior:     q ~ Beta(1, 1)              (uniform; the cold-start choice)
//! evidence:  n answers, k correct
//! posterior: q | data ~ Beta(1 + k, 1 + n - k)
//! ```
//!
//! The posterior mean is exact. Tail probabilities use the regularized
//! incomplete beta function (continued fraction, Numerical Recipes §6.4)
//! — no normal approximation anywhere, because statuses are thresholded
//! at tail probabilities and small-n Betas are skewed.
//!
//! Statuses (fail-closed trichotomy):
//! - `INSUFFICIENT` — fewer than `min_n` scored answers. **Not**
//!   "calibrated at 0.5" — it counts toward nothing and gates nothing.
//! - `CALIBRATED` — `n >= min_n` and `P(q > 0.5) >= p_calibrated`
//! - `UNRELIABLE` — `n >= min_n` and `P(q > 0.5) <= p_unreliable`
//!
//! Selective-risk discipline: answered-accuracy and coverage are computed
//! and reported **separately**, never pooled into one number.
//!
//! The library report enforces the two fail-closed gates:
//! - **NC-CAL gate** — a judge's live answered-accuracy must beat its own
//!   negative-control agreement rate by more than `nc_margin` before any
//!   calibration claim for that judge is reported as passing. The control
//!   estimates chance/agreement-artifact agreement.
//! - **Critical-family gate** — library-level claims require at least
//!   `critical_fraction` of critical questions CALIBRATED, and **no**
//!   critical question UNRELIABLE (the min-critical floor).
//!
//! ```
//! use qprobe::calibration::{posterior, status, PosteriorInput};
//!
//! let bucket = PosteriorInput { n: 5, k: 5, abstentions: 2, last_ts: String::new() };
//! let p = posterior(Some(&bucket));
//! assert_eq!(p.mean, 6.0 / 7.0);
//! assert!((p.p_gt_half - 0.984375).abs() < 1e-12, "P(q > 0.5) with Beta(6, 1) posterior");
//! assert_eq!(status(Some(&bucket)).to_string(), "CALIBRATED");
//!
//! assert_eq!(status(None).to_string(), "INSUFFICIENT", "no evidence gates nothing");
//! ```

use std::collections::BTreeMap;
use std::fmt;

use serde::Serialize;

use crate::library::{nc_bucket_key, Bucket, Library};
use crate::schema::Criticality;

/// Scored answers before any non-`INSUFFICIENT` status.
pub const MIN_N: u64 = 5;
/// `P(q > 0.5)` needed for `CALIBRATED`.
pub const P_CALIBRATED: f64 = 0.90;
/// `P(q > 0.5)` at-or-below for `UNRELIABLE`.
pub const P_UNRELIABLE: f64 = 0.10;
/// Live accuracy must exceed the nccal rate by more than this.
pub const NC_MARGIN: f64 = 0.05;
/// Fraction of critical questions that must be `CALIBRATED`.
pub const CRITICAL_FRACTION: f64 = 0.80;

/// The librarian is not an evaluator: derivation receipts (judge id
/// `qprobe-derivation`) establish ground truth by execution; they are
/// evidence in the ledger but are **not** judge measurements and are
/// excluded from judge reports. Mixing them in would show a fake
/// 100%-accurate judge.
pub const DERIVATION_JUDGE_IDS: [&str; 1] = ["qprobe-derivation"];

/// A judge bucket's evidence counts, in the shape [`posterior`] wants.
///
/// Reuses [`Bucket`] from the library; this alias documents intent at
/// call sites.
pub type PosteriorInput = Bucket;

/// Status threshold knobs (defaults are the named project constants).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Gates {
    /// Scored answers before any non-`INSUFFICIENT` status.
    pub min_n: u64,
    /// `P(q > 0.5)` needed for `CALIBRATED`.
    pub p_calibrated: f64,
    /// `P(q > 0.5)` at-or-below for `UNRELIABLE`.
    pub p_unreliable: f64,
}

impl Default for Gates {
    fn default() -> Self {
        Gates {
            min_n: MIN_N,
            p_calibrated: P_CALIBRATED,
            p_unreliable: P_UNRELIABLE,
        }
    }
}

/// Library-report knobs beyond per-bucket gates.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ReportParams {
    /// Per-bucket gates.
    pub gates: Gates,
    /// Live accuracy must beat nccal agreement by more than this.
    pub nc_margin: f64,
    /// Fraction of critical questions that must be `CALIBRATED`.
    pub critical_fraction: f64,
}

impl Default for ReportParams {
    fn default() -> Self {
        ReportParams {
            gates: Gates::default(),
            nc_margin: NC_MARGIN,
            critical_fraction: CRITICAL_FRACTION,
        }
    }
}

/// The fail-closed per-bucket status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Status {
    /// Fewer than `min_n` scored answers; gates nothing.
    Insufficient,
    /// `n >= min_n` and `P(q > 0.5) >= p_calibrated`.
    Calibrated,
    /// `n >= min_n` and `P(q > 0.5) <= p_unreliable`.
    Unreliable,
}

impl Status {
    /// The Python-era string form.
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Insufficient => "INSUFFICIENT",
            Status::Calibrated => "CALIBRATED",
            Status::Unreliable => "UNRELIABLE",
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// --------------------------------------------------------------------------
// Exact regularized incomplete beta I_x(a, b)
// --------------------------------------------------------------------------

/// Continued fraction for the incomplete beta function (Lentz).
fn betacf(a: f64, b: f64, x: f64) -> f64 {
    // Convergence takes on the order of sqrt(max(a, b)) steps.
    const MAXIT: usize = 200_000;
    const EPS: f64 = 3.0e-15;
    const FPMIN: f64 = 1.0e-300;
    let (qab, qap, qam) = (a + b, a + 1.0, a - 1.0);
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FPMIN {
        d = FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;
    for m in 1..=MAXIT {
        let m = m as f64;
        let m2 = 2.0 * m;
        let mut aa = m * (b - m) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < EPS {
            return h;
        }
    }
    // Not converged: not known, rather than a wrong number.
    f64::NAN
}

/// Lanczos approximation of ln Γ(z) for z > 0.
///
/// Coefficients from Numerical Recipes §6.1 (g = 7, n = 9).
/// Accurate to ~1e-15 relative for z in (0, ∞); the beta-function
/// tail probabilities only need ~1e-12.
fn ln_gamma(z: f64) -> f64 {
    const COF: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if z < 0.5 {
        // Reflection formula: Γ(z)Γ(1−z) = π/sin(πz)
        return std::f64::consts::PI.ln()
            - (std::f64::consts::PI * z).sin().ln()
            - ln_gamma(1.0 - z);
    }
    let z = z - 1.0;
    let x = COF[0]
        + COF[1..]
            .iter()
            .enumerate()
            .map(|(i, &c)| c / (z + (i + 1) as f64))
            .sum::<f64>();
    let t = z + 7.5;
    0.918_938_533_204_672_7 // ½ln(2π)
        + (z + 0.5) * t.ln()
        - t
        + x.ln()
}

/// Regularized incomplete beta `I_x(a, b)` = CDF of Beta(a, b) at x.
///
/// NaN if the continued fraction does not converge.
///
/// Values cross-checked against the original Python implementation
/// (Numerical Recipes §6.4 port).
pub fn betainc(a: f64, b: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let ln_bt = ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln();
    let bt = ln_bt.exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        bt * betacf(a, b, x) / a
    } else {
        1.0 - bt * betacf(b, a, 1.0 - x) / b
    }
}

// --------------------------------------------------------------------------
// Passport statistics
// --------------------------------------------------------------------------

/// Beta-Bernoulli posterior summary for one bucket.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Posterior {
    /// Scored answers.
    pub n: u64,
    /// Correct answers.
    pub k: u64,
    /// Abstentions recorded.
    pub abstentions: u64,
    /// `1 + k`.
    pub alpha: f64,
    /// `1 + n - k`.
    pub beta: f64,
    /// Posterior mean `alpha / (alpha + beta)`.
    pub mean: f64,
    /// Posterior variance `ab / ((a+b)^2 (a+b+1))`.
    pub variance: f64,
    /// `P(q > 0.5)`, exact: `1 - I_0.5(alpha, beta)`.
    pub p_gt_half: f64,
}

/// Beta-Bernoulli posterior summary for one bucket (`None` = no evidence,
/// which is the uniform prior over nothing).
pub fn posterior(bucket: Option<&PosteriorInput>) -> Posterior {
    let (n, k, abstentions) = match bucket {
        Some(b) => (b.n, b.k, b.abstentions),
        None => (0, 0, 0),
    };
    // More correct than answered is not evidence: everything is unknown.
    let (alpha, beta) = if k > n {
        (f64::NAN, f64::NAN)
    } else {
        (1.0 + k as f64, 1.0 + (n - k) as f64)
    };
    let mean = alpha / (alpha + beta);
    let variance = alpha * beta / ((alpha + beta).powi(2) * (alpha + beta + 1.0));
    let p_gt_half = 1.0 - betainc(alpha, beta, 0.5);
    Posterior {
        n,
        k,
        abstentions,
        alpha,
        beta,
        mean,
        variance,
        p_gt_half,
    }
}

/// Fail-closed status for one (question, judge\@version) bucket.
pub fn status(bucket: Option<&PosteriorInput>) -> Status {
    status_with(bucket, &Gates::default())
}

/// [`status`] with explicit thresholds.
pub fn status_with(bucket: Option<&PosteriorInput>, gates: &Gates) -> Status {
    match bucket {
        None => Status::Insufficient,
        Some(b) if b.n < gates.min_n => Status::Insufficient,
        Some(b) => {
            let p = posterior(Some(b)).p_gt_half;
            if p >= gates.p_calibrated {
                Status::Calibrated
            } else if p <= gates.p_unreliable {
                Status::Unreliable
            } else {
                Status::Insufficient
            }
        }
    }
}

// --------------------------------------------------------------------------
// Library report — selective-risk discipline + the fail-closed gates
// --------------------------------------------------------------------------

/// Library-wide summary block of [`LibraryReport`].
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct LibrarySummary {
    /// Total questions.
    pub questions: usize,
    /// Questions per family.
    pub families: BTreeMap<String, usize>,
    /// How many questions are critical.
    pub critical: usize,
}

/// Per-judge block of [`LibraryReport`].
///
/// Answered-accuracy (live receipts only, abstentions excluded) and
/// coverage (distinct questions with ≥1 scored live receipt) are
/// reported separately, never pooled — the selective-risk discipline.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct JudgeReport {
    /// `k/n` over live receipts only; `None` when no scored answers.
    pub answered_accuracy: Option<f64>,
    /// Total scored live answers behind `answered_accuracy`.
    pub n_answered: u64,
    /// Abstentions observed across all questions for this judge.
    pub abstentions: u64,
    /// Distinct questions with ≥1 scored live receipt / total questions.
    pub coverage: f64,
    /// Per-status question counts.
    pub statuses: BTreeMap<String, usize>,
    /// Fraction of critical questions CALIBRATED; `None` when the
    /// library has no critical questions.
    pub critical_calibrated_fraction: Option<f64>,
    /// How many critical questions are UNRELIABLE (min-critical floor).
    pub critical_unreliable: usize,
    /// Agreement rate on negative-control receipts; `None` with no nccal data.
    pub nccal_agreement: Option<f64>,
    /// Scored nccal receipts.
    pub nccal_n: u64,
    /// NC-CAL gate verdict.
    pub nc_gate: NcGate,
}

/// NC-CAL gate verdict for one judge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum NcGate {
    /// Live accuracy beats nccal agreement by more than the margin.
    Pass,
    /// Live accuracy does not beat the nccal baseline by the margin.
    Fail,
    /// No nccal data (or no live data) to compare.
    NoData,
}

impl NcGate {
    /// The Python-era string form.
    pub fn as_str(&self) -> &'static str {
        match self {
            NcGate::Pass => "PASS",
            NcGate::Fail => "FAIL",
            NcGate::NoData => "NO-DATA",
        }
    }
}

/// Overall block of [`LibraryReport`].
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct OverallStatus {
    /// `OK` iff there is at least one judge and one critical question, and
    /// every judge passes both gates; otherwise `INSUFFICIENT`.
    pub status: String,
    /// Every gate failure, one string each.
    pub reasons: Vec<String>,
}

/// Whole-library health report. See the module docs for the gates.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct LibraryReport {
    /// Library-wide summary.
    pub library: LibrarySummary,
    /// Per judge\@version.
    pub judges: BTreeMap<String, JudgeReport>,
    /// Aggregate verdict.
    pub overall: OverallStatus,
}

/// Build the whole-library health report with default thresholds.
pub fn library_report(lib: &Library) -> LibraryReport {
    library_report_with(lib, &ReportParams::default())
}

/// [`library_report`] with explicit thresholds.
pub fn library_report_with(lib: &Library, params: &ReportParams) -> LibraryReport {
    let questions: Vec<_> = lib.questions().values().collect();
    let critical: Vec<_> = questions
        .iter()
        .filter(|q| q.criticality == Criticality::Critical)
        .collect();

    let all_jkeys: std::collections::BTreeSet<String> = {
        let mut set = std::collections::BTreeSet::new();
        for (qid, per_q) in lib.passports_map() {
            if !lib.questions().contains_key(qid) {
                continue;
            }
            for jk in per_q.keys() {
                if jk.ends_with("|nccal") {
                    continue;
                }
                let judge_id = jk.split('@').next().unwrap_or(jk.as_str());
                if DERIVATION_JUDGE_IDS.contains(&judge_id) {
                    continue;
                }
                set.insert(jk.clone());
            }
        }
        set
    };

    let mut judges: BTreeMap<String, JudgeReport> = BTreeMap::new();
    let mut reasons: Vec<String> = Vec::new();

    for jk in all_jkeys {
        let nc_k = nc_bucket_key(&jk);
        let (mut n_live, mut k_live, mut n_nc, mut k_nc, mut abst) = (0u64, 0u64, 0u64, 0u64, 0u64);
        let (mut calib, mut unrel, mut insuff) = (0usize, 0usize, 0usize);
        let (mut calib_crit, mut unrel_crit) = (0usize, 0usize);
        let mut answered_questions = 0usize;

        for q in &questions {
            let b = lib.bucket(&q.id, &jk);
            if let Some(b) = b {
                // abstentions count even on never-scored questions — an
                // abstention is coverage information regardless of scoring
                abst += b.abstentions;
                if b.n > 0 {
                    answered_questions += 1;
                    n_live += b.n;
                    k_live += b.k;
                }
            }
            match status_with(b, &params.gates) {
                Status::Calibrated => {
                    calib += 1;
                    if q.criticality == Criticality::Critical {
                        calib_crit += 1;
                    }
                }
                Status::Unreliable => {
                    unrel += 1;
                    if q.criticality == Criticality::Critical {
                        unrel_crit += 1;
                    }
                }
                Status::Insufficient => insuff += 1,
            }
            let bnc = lib.bucket(&q.id, &nc_k);
            if let Some(bnc) = bnc {
                if bnc.n > 0 {
                    n_nc += bnc.n;
                    k_nc += bnc.k;
                }
            }
        }

        let answered_acc = if n_live > 0 {
            Some(k_live as f64 / n_live as f64)
        } else {
            None
        };
        let nccal_rate = if n_nc > 0 {
            Some(k_nc as f64 / n_nc as f64)
        } else {
            None
        };
        let nc_gate = match (answered_acc, nccal_rate) {
            (None, _) | (_, None) => {
                reasons.push(format!(
                    "{jk}: no live or no negative-control answers (NC-CAL NO-DATA)"
                ));
                NcGate::NoData
            }
            (Some(acc), Some(rate)) if acc > rate + params.nc_margin => NcGate::Pass,
            (Some(acc), Some(rate)) => {
                reasons.push(format!(
                    "{jk}: live answered-accuracy {acc:.3} does not beat nccal \
                     agreement {rate:.3} by >{:.2} (NC-CAL FAIL)",
                    params.nc_margin
                ));
                NcGate::Fail
            }
        };

        let cov = if questions.is_empty() {
            0.0
        } else {
            answered_questions as f64 / questions.len() as f64
        };
        let crit_frac = if critical.is_empty() {
            None
        } else {
            Some(calib_crit as f64 / critical.len() as f64)
        };

        if let Some(frac) = crit_frac {
            if frac
                .partial_cmp(&params.critical_fraction)
                .map_or(true, |o| o.is_lt())
            {
                reasons.push(format!(
                    "{jk}: critical calibration {frac:.2} < {:.2} ({calib_crit}/{} \
                     critical CALIBRATED)",
                    params.critical_fraction,
                    critical.len()
                ));
            }
        }
        if unrel_crit > 0 {
            reasons.push(format!(
                "{jk}: {unrel_crit} critical question(s) UNRELIABLE (min-critical \
                 floor violated)"
            ));
        }

        let statuses = BTreeMap::from([
            (Status::Calibrated.as_str().to_string(), calib),
            (Status::Unreliable.as_str().to_string(), unrel),
            (Status::Insufficient.as_str().to_string(), insuff),
        ]);

        judges.insert(
            jk,
            JudgeReport {
                answered_accuracy: answered_acc,
                n_answered: n_live,
                abstentions: abst,
                coverage: cov,
                statuses,
                critical_calibrated_fraction: crit_frac,
                critical_unreliable: unrel_crit,
                nccal_agreement: nccal_rate,
                nccal_n: n_nc,
                nc_gate,
            },
        );
    }

    if judges.is_empty() {
        reasons.push("no judge has answered a question of this library".to_string());
    }
    if critical.is_empty() {
        reasons.push("the library has no critical question".to_string());
    }

    let mut families: BTreeMap<String, usize> = BTreeMap::new();
    for q in &questions {
        *families.entry(q.family.clone()).or_default() += 1;
    }

    LibraryReport {
        library: LibrarySummary {
            questions: questions.len(),
            families,
            critical: critical.len(),
        },
        judges,
        overall: OverallStatus {
            status: if reasons.is_empty() {
                "OK"
            } else {
                "INSUFFICIENT"
            }
            .to_string(),
            reasons,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::library::{judge_key, Library};
    use crate::schema::{AnswerType, EvidenceClass, Question};

    const EPS: f64 = 1e-12;

    fn q(stem: &str, critical: bool) -> Question {
        let mut q = Question::new(
            "t",
            AnswerType::Noul,
            stem,
            "a wrong answer",
            EvidenceClass::E0,
            "provenance string",
        );
        q.known_answer = Some("yes".into());
        if critical {
            q.criticality = Criticality::Critical;
        }
        q.assign_id();
        q
    }

    fn bucket(n: u64, k: u64) -> PosteriorInput {
        PosteriorInput {
            n,
            k,
            abstentions: 0,
            last_ts: String::new(),
        }
    }

    #[test]
    fn betainc_reference_values() {
        // Cross-checked against the Python original.
        assert!((betainc(1.0, 1.0, 0.5) - 0.5).abs() < EPS);
        assert!((betainc(2.0, 2.0, 0.5) - 0.5).abs() < EPS);
        assert!((betainc(6.0, 1.0, 0.5) - 0.015625).abs() < 1e-9);
        assert!((betainc(1.0, 6.0, 0.5) - 0.984375).abs() < 1e-9);
        assert!((betainc(3.0, 7.0, 0.25) - 0.3993225097656237).abs() < 1e-9);
        assert!((betainc(40.0, 10.0, 0.9) - 0.9784987311188609).abs() < 1e-9);
    }

    #[test]
    fn betainc_edges() {
        assert_eq!(betainc(2.0, 3.0, 0.0), 0.0);
        assert_eq!(betainc(2.0, 3.0, 1.0), 1.0);
    }

    #[test]
    fn posterior_no_evidence_is_uniform() {
        let p = posterior(None);
        assert_eq!(p.n, 0);
        assert_eq!(p.alpha, 1.0);
        assert_eq!(p.beta, 1.0);
        assert!((p.mean - 0.5).abs() < EPS);
        assert!((p.variance - 1.0 / 12.0).abs() < EPS);
    }

    #[test]
    fn posterior_matches_python_reference() {
        let p = posterior(Some(&PosteriorInput {
            n: 5,
            k: 5,
            abstentions: 2,
            last_ts: String::new(),
        }));
        assert!((p.mean - 6.0 / 7.0).abs() < EPS);
        assert!((p.variance - 0.015306122448979591).abs() < 1e-15);
        assert!((p.p_gt_half - 0.984375).abs() < EPS);
    }

    #[test]
    fn status_trichotomy() {
        assert_eq!(status(None), Status::Insufficient);
        assert_eq!(
            status(Some(&bucket(4, 4))),
            Status::Insufficient,
            "below min_n"
        );
        assert_eq!(status(Some(&bucket(5, 5))), Status::Calibrated);
        assert_eq!(status(Some(&bucket(5, 0))), Status::Unreliable);
        assert_eq!(
            status(Some(&bucket(10, 5))),
            Status::Insufficient,
            "P(q>0.5)=0.5 is between thresholds"
        );
        assert_eq!(status(Some(&bucket(9, 7))), Status::Calibrated);
    }

    #[test]
    fn library_report_empty_is_insufficient() {
        let lib = Library::new();
        let rep = library_report(&lib);
        assert_eq!(rep.overall.status, "INSUFFICIENT");
        assert!(rep.judges.is_empty());
        assert_eq!(rep.library.questions, 0);
    }

    #[test]
    fn library_report_gate_arithmetic() {
        let mut lib = Library::new();
        let q1 = q("one", true);
        let q2 = q("two", true);
        lib.add_question(q1.clone()).unwrap();
        lib.add_question(q2.clone()).unwrap();
        let jk = judge_key("j1", "0.1");
        for _ in 0..5 {
            lib.upsert_passport(&q1.id, &jk, Some(true), false, None);
            lib.upsert_passport(&q2.id, &jk, Some(false), false, None);
        }
        // nccal agreement deliberately HIGH: 5/5 agreement on wrong keys
        for _ in 0..5 {
            lib.upsert_passport(&q1.id, &jk, Some(true), true, None);
        }
        let rep = library_report(&lib);
        let jr = &rep.judges[&jk];
        assert_eq!(jr.answered_accuracy, Some(0.5));
        assert_eq!(jr.coverage, 1.0);
        assert!(jr.nccal_agreement.unwrap() > 0.99);
        assert_eq!(
            jr.nc_gate,
            NcGate::Fail,
            "0.5 live does not beat ~1.0 nccal"
        );
        assert_eq!(rep.overall.status, "INSUFFICIENT");
        assert!(rep
            .overall
            .reasons
            .iter()
            .any(|r| r.contains("NC-CAL FAIL")));
        // critical fraction: 1/2 calibrated = 0.5 < 0.8 -> gate reason too
        assert!(rep
            .overall
            .reasons
            .iter()
            .any(|r| r.contains("critical calibration")));
    }

    #[test]
    fn derivation_judge_excluded_from_report() {
        let mut lib = Library::new();
        let q1 = q("one", true);
        lib.add_question(q1.clone()).unwrap();
        lib.upsert_passport(
            &q1.id,
            &judge_key("qprobe-derivation", "1"),
            Some(true),
            false,
            None,
        );
        let rep = library_report(&lib);
        assert!(
            rep.judges.is_empty(),
            "derivation receipts are not judge measurements"
        );
    }

    #[test]
    fn min_critical_floor_flags_unreliable() {
        let mut lib = Library::new();
        let q1 = q("one", true);
        let q2 = q("two", false);
        lib.add_question(q1.clone()).unwrap();
        lib.add_question(q2.clone()).unwrap();
        let jk = judge_key("j1", "0.1");
        // q1: 0/5 -> UNRELIABLE critical; q2: 5/5 CALIBRATED supporting
        for _ in 0..5 {
            lib.upsert_passport(&q1.id, &jk, Some(false), false, None);
            lib.upsert_passport(&q2.id, &jk, Some(true), false, None);
        }
        let rep = library_report(&lib);
        let jr = &rep.judges[&jk];
        assert_eq!(jr.critical_unreliable, 1);
        assert!(rep
            .overall
            .reasons
            .iter()
            .any(|r| r.contains("min-critical floor")));
        assert_eq!(rep.overall.status, "INSUFFICIENT");
    }

    #[test]
    fn clean_judge_passes() {
        let mut lib = Library::new();
        // 5 critical questions, all answered 5/5 with 0/5 nccal agreement
        let qs: Vec<_> = (0..5).map(|i| q(&format!("c{i}"), true)).collect();
        for qq in &qs {
            lib.add_question(qq.clone()).unwrap();
        }
        let jk = judge_key("oracle", "2.0");
        for qq in &qs {
            for _ in 0..5 {
                lib.upsert_passport(&qq.id, &jk, Some(true), false, None);
            }
            // nccal: judge "agrees" with wrong key 0/5 times
            for _ in 0..5 {
                lib.upsert_passport(&qq.id, &jk, Some(false), true, None);
            }
        }
        let rep = library_report(&lib);
        let jr = &rep.judges[&jk];
        assert_eq!(jr.answered_accuracy, Some(1.0));
        assert_eq!(jr.nc_gate, NcGate::Pass);
        assert_eq!(jr.critical_calibrated_fraction, Some(1.0));
        assert_eq!(rep.overall.status, "OK");
    }

    #[test]
    fn abstentions_tracked_separately() {
        let mut lib = Library::new();
        let q1 = q("one", false);
        lib.add_question(q1.clone()).unwrap();
        let jk = judge_key("j1", "0.1");
        lib.upsert_passport(&q1.id, &jk, None, false, None);
        let rep = library_report(&lib);
        assert_eq!(rep.judges[&jk].abstentions, 1);
        assert_eq!(rep.judges[&jk].answered_accuracy, None);
    }
}
