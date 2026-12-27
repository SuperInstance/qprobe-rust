//! Thor proving-ground harness for qprobe.
//!
//! Exercises the crate's real public API at scale with deterministic inputs
//! (SplitMix64, fixed seeds) and prints one `RESULT` line per measurement.
//! Ledger files go to a fresh temp directory and are removed at the end.
//!
//! Run: `cargo run --release --example thor_proving_ground`
//! Results write-up: `docs/THOR-PROVING-GROUND.md`.

use std::collections::HashSet;
use std::time::Instant;

use qprobe::calibration::Gates;
use qprobe::calibration::{betainc, library_report, posterior, status, Status};
use qprobe::hashing::{blake2b_64_hex, content_id, fnv1a64_hex, verify_canary, Hasher};
use qprobe::library::{judge_key, Bucket, Library};
use qprobe::receipts::Ledger;
use qprobe::schema::{AnswerType, Criticality, EvidenceClass, Question};
use qprobe::selection::{rows_for_library, sample_top_variance};

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

/// Experiment 1 — exactness of the regularized incomplete beta against
/// closed forms and symmetry, including large shape parameters, plus
/// raw evaluation throughput. This is the numerical core every passport
/// status depends on.
fn exp_betainc() {
    println!("## exp1 betainc accuracy + throughput");
    assert!(verify_canary());
    let mut max_err_closed = 0.0f64;
    let mut max_err_sym = 0.0f64;
    for &a in &[0.5f64, 1.0, 2.0, 5.0, 20.0, 100.0, 1_000.0] {
        for &x in &[0.01f64, 0.1, 0.3, 0.5, 0.7, 0.9, 0.99] {
            // I_x(a, 1) = x^a ; I_x(1, b) = 1 - (1-x)^b
            max_err_closed = max_err_closed.max((betainc(a, 1.0, x) - x.powf(a)).abs());
            max_err_closed =
                max_err_closed.max((betainc(1.0, a, x) - (1.0 - (1.0 - x).powf(a))).abs());
        }
    }
    for &a in &[0.5f64, 1.0, 3.0, 10.0, 50.0, 500.0, 5_000.0] {
        for &b in &[0.5f64, 2.0, 7.0, 40.0, 300.0, 5_000.0] {
            for &x in &[0.05f64, 0.25, 0.5, 0.75, 0.95] {
                let s = betainc(a, b, x) + betainc(b, a, 1.0 - x);
                max_err_sym = max_err_sym.max((s - 1.0).abs());
            }
        }
    }
    // Symmetric shapes at x=0.5 must give exactly 1/2 (to fp noise),
    // even when alpha=beta is huge (a judge with 20k scored answers).
    let mut max_err_half = 0.0f64;
    for &a in &[1.0f64, 10.0, 100.0, 1_000.0, 10_001.0, 100_001.0] {
        max_err_half = max_err_half.max((betainc(a, a, 0.5) - 0.5).abs());
    }
    // Monotone non-decreasing in x on a fine grid.
    let mut monotone = true;
    let mut prev = 0.0;
    for i in 0..=10_000 {
        let v = betainc(7.0, 3.0, i as f64 / 10_000.0);
        if v < prev - 1e-15 {
            monotone = false;
        }
        prev = v;
    }
    println!(
        "RESULT exp1 max_err_closed_form={max_err_closed:.3e} max_err_symmetry={max_err_sym:.3e} \
         max_err_symmetric_half={max_err_half:.3e} monotone_in_x={monotone}"
    );
    assert!(max_err_closed < 1e-10 && max_err_sym < 1e-10 && monotone);

    // Throughput: 2M evaluations, shapes like real passport buckets.
    let mut rng = Rng(0xBE7A);
    let cases: Vec<(f64, f64, f64)> = (0..2_000_000)
        .map(|_| (1.0 + 49.0 * rng.unit(), 1.0 + 49.0 * rng.unit(), rng.unit()))
        .collect();
    let t = Instant::now();
    let mut acc = 0.0;
    for &(a, b, x) in &cases {
        acc += betainc(a, b, x);
    }
    let elapsed = ms(t);
    println!(
        "RESULT exp1 throughput evals=2000000 ms={elapsed:.2} evals_per_sec={:.0} checksum={acc:.4}",
        2_000_000.0 / (elapsed / 1e3)
    );
}

/// Experiment 2 — the fail-closed trichotomy over the whole (n, k) plane:
/// status must be monotone in k for every n, symmetric under k <-> n-k,
/// and the CALIBRATED boundary (minimum k) is tabulated.
fn exp_status_plane() {
    println!("## exp2 status trichotomy over (n,k) plane");
    let rank = |s: Status| match s {
        Status::Unreliable => 0,
        Status::Insufficient => 1,
        Status::Calibrated => 2,
    };
    let t = Instant::now();
    let mut checked = 0u64;
    let mut monotone = true;
    let mut symmetric = true;
    for n in 0..=1_000u64 {
        let mut prev_rank = 0;
        for k in 0..=n {
            let bucket = Bucket {
                n,
                k,
                abstentions: 0,
                last_ts: String::new(),
            };
            let s = status(Some(&bucket));
            if rank(s) < prev_rank {
                monotone = false;
            }
            prev_rank = rank(s);
            let mirror = Bucket {
                n,
                k: n - k,
                abstentions: 0,
                last_ts: String::new(),
            };
            if rank(status(Some(&mirror))) != 2 - rank(s) {
                symmetric = false;
            }
            checked += 1;
        }
    }
    println!(
        "RESULT exp2 plane n_max=1000 buckets_checked={checked} monotone_in_k={monotone} \
         symmetric_k_mirror={symmetric} ms={:.2}",
        ms(t)
    );
    assert!(monotone && symmetric);

    for &n in &[5u64, 10, 20, 50, 100, 200, 500, 1_000] {
        let min_cal = (0..=n).find(|&k| {
            status(Some(&Bucket {
                n,
                k,
                abstentions: 0,
                last_ts: String::new(),
            })) == Status::Calibrated
        });
        let p_at = min_cal.map(|k| {
            posterior(Some(&Bucket {
                n,
                k,
                abstentions: 0,
                last_ts: String::new(),
            }))
            .p_gt_half
        });
        println!(
            "RESULT exp2 boundary n={n} min_k_calibrated={} min_accuracy={} p_gt_half_at_boundary={}",
            min_cal.map(|k| k.to_string()).unwrap_or_else(|| "none".into()),
            min_cal
                .map(|k| format!("{:.3}", k as f64 / n as f64))
                .unwrap_or_else(|| "n/a".into()),
            p_at.map(|p| format!("{p:.4}")).unwrap_or_else(|| "n/a".into()),
        );
    }
}

/// Experiment 3 — hash-chained ledger at scale for both hashers:
/// 100k appends, full verify, then three tamper shapes on copies
/// (field edit, deletion, reorder) must each break verification at the
/// expected sequence.
fn exp_ledger(dir: &std::path::Path) {
    println!("## exp3 ledger append/verify/tamper at 100k receipts");
    for hasher in [Hasher::Fnv1a64, Hasher::Blake2b64] {
        let name = hasher.name();
        let path = dir.join(format!("ledger-{name}.jsonl"));
        let mut ledger = Ledger::open(&path, hasher).unwrap();
        let t = Instant::now();
        for i in 0..100_000u64 {
            ledger
                .append(
                    &format!("q{:06}", i % 5_000),
                    "judge-a",
                    "1.0.0",
                    "E1",
                    serde_json::json!(if i % 3 == 0 { "no" } else { "yes" }),
                    Some(i % 3 != 0),
                    false,
                    None,
                )
                .unwrap();
        }
        let append_ms = ms(t);
        let file_bytes = std::fs::metadata(&path).unwrap().len();
        drop(ledger);

        // Fresh open: verify must re-read and re-hash the whole chain.
        let mut ledger = Ledger::open(&path, hasher).unwrap();
        let t = Instant::now();
        let report = ledger.verify().unwrap();
        let verify_ms = ms(t);
        assert!(report.ok && report.n == 100_000);
        println!(
            "RESULT exp3 hasher={name} receipts=100000 append_ms={append_ms:.2} \
             appends_per_sec={:.0} verify_ms={verify_ms:.2} file_bytes={file_bytes} \
             head={}",
            100_000.0 / (append_ms / 1e3),
            report.head.as_deref().unwrap_or("none"),
        );
        drop(ledger);

        // Tamper shapes on copies of the FNV ledger only (same code path).
        if hasher == Hasher::Fnv1a64 {
            let text = std::fs::read_to_string(&path).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), 100_000);
            let mid = 50_000usize; // 0-based; seq = mid + 1

            // (a) field edit: flip correct true->false (or false->true).
            let mut edited: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
            if edited[mid].contains("\"correct\":true") {
                edited[mid] = edited[mid].replacen("\"correct\":true", "\"correct\":false", 1);
            } else {
                edited[mid] = edited[mid].replacen("\"correct\":false", "\"correct\":true", 1);
            }
            // (b) deletion of the middle line.
            let deleted: Vec<String> = lines
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != mid)
                .map(|(_, s)| s.to_string())
                .collect();
            // (c) reorder: swap two adjacent lines.
            let mut swapped: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
            swapped.swap(mid, mid + 1);

            for (label, variant) in [("edit", edited), ("delete", deleted), ("reorder", swapped)] {
                let vpath = dir.join(format!("ledger-tamper-{label}.jsonl"));
                std::fs::write(&vpath, variant.join("\n") + "\n").unwrap();
                let mut l = Ledger::open(&vpath, hasher).unwrap();
                let t = Instant::now();
                let r = l.verify().unwrap();
                println!(
                    "RESULT exp3 tamper={label} ok={} first_broken_seq={} verify_ms={:.2} reason={:?}",
                    r.ok,
                    r.first_broken_seq
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "none".into()),
                    ms(t),
                    r.reason,
                );
                assert!(!r.ok, "tamper {label} not detected");
            }
        }
    }
}

/// Experiment 4 — a full calibration library at scale: 5,000 questions,
/// 20 judges of graded skill, 12 live + 12 negative-control trials per
/// (question, judge). Measures passport fold-in, the gated library
/// report, and variance-ordered selection.
fn exp_library() {
    println!("## exp4 library report at scale (5000 questions x 20 judges)");
    let mut lib = Library::new();
    let mut qids = Vec::new();
    let t = Instant::now();
    for i in 0..5_000usize {
        let mut q = Question::new(
            format!("family-{}", i % 10),
            AnswerType::Noul,
            format!("Question {i}: is the canary value stable under re-asking?"),
            "'no' with no evidence cited",
            EvidenceClass::E1,
            "proving-ground synthetic grid",
        );
        q.known_answer = Some("yes".to_string());
        if i % 5 == 0 {
            q.criticality = Criticality::Critical;
        }
        let qid = q.assign_id();
        assert!(lib.add_question(q).unwrap());
        qids.push(qid);
    }
    let grid_ms = ms(t);

    // Judge j has true accuracy 0.55 + 0.43*j/19 (0.55 .. 0.98);
    // negative-control agreement is 0.5 for everyone.
    let mut rng = Rng(0x11B);
    let trials = 12u64;
    let t = Instant::now();
    let mut upserts = 0u64;
    for j in 0..20usize {
        let skill = 0.55 + 0.43 * (j as f64 / 19.0);
        let jk = judge_key(&format!("judge-{j:02}"), "1.0.0");
        for qid in &qids {
            for _ in 0..trials {
                lib.upsert_passport(
                    qid,
                    &jk,
                    Some(rng.unit() < skill),
                    false,
                    Some("2026-12-26T00:00:00Z".to_string()),
                );
                lib.upsert_passport(
                    qid,
                    &jk,
                    Some(rng.unit() < 0.5),
                    true,
                    Some("2026-12-26T00:00:00Z".to_string()),
                );
                upserts += 2;
            }
        }
    }
    let fold_ms = ms(t);

    let t = Instant::now();
    let report = library_report(&lib);
    let report_ms = ms(t);
    let nc_pass = report
        .judges
        .values()
        .filter(|r| r.nc_gate.as_str() == "PASS")
        .count();
    let best = &report.judges["judge-19@1.0.0"];
    let worst = &report.judges["judge-00@1.0.0"];
    println!(
        "RESULT exp4 questions=5000 judges=20 upserts={upserts} grid_ms={grid_ms:.2} \
         fold_ms={fold_ms:.2} report_ms={report_ms:.2} overall={} nc_gate_pass={nc_pass}/20",
        report.overall.status
    );
    println!(
        "RESULT exp4 judge-19 skill=0.98 answered_accuracy={:.3} statuses={:?} \
         critical_calibrated_fraction={:?} nc_gate={}",
        best.answered_accuracy.unwrap_or(f64::NAN),
        best.statuses,
        best.critical_calibrated_fraction,
        best.nc_gate.as_str(),
    );
    println!(
        "RESULT exp4 judge-00 skill=0.55 answered_accuracy={:.3} statuses={:?} \
         critical_calibrated_fraction={:?} nc_gate={}",
        worst.answered_accuracy.unwrap_or(f64::NAN),
        worst.statuses,
        worst.critical_calibrated_fraction,
        worst.nc_gate.as_str(),
    );

    let t = Instant::now();
    let rows = rows_for_library(&lib, "judge-10", "1.0.0", &Gates::default());
    let picked = sample_top_variance(&rows, 500, true, 100, 42);
    println!(
        "RESULT exp4 selection rows={} picked={} ms={:.2}",
        rows.len(),
        picked.len(),
        ms(t)
    );
    assert_eq!(picked.len(), 100);
}

/// Experiment 5 — content addressing and raw hashing throughput:
/// 100k distinct questions must mint 100k distinct ids; FNV-1a-64 vs
/// Blake2b-64 over 1 GiB.
fn exp_hashing() {
    println!("## exp5 content ids + hash throughput");
    let t = Instant::now();
    let mut ids = HashSet::new();
    for i in 0..100_000usize {
        let mut q = Question::new(
            "hashing",
            AnswerType::Noul,
            format!("Distinct stem number {i} — café Δ 日本語"),
            "'no'",
            EvidenceClass::E0,
            "proving-ground synthetic grid",
        );
        q.known_answer = Some("yes".to_string());
        ids.insert(q.assign_id());
    }
    println!(
        "RESULT exp5 questions=100000 distinct_ids={} ms={:.2}",
        ids.len(),
        ms(t)
    );
    assert_eq!(ids.len(), 100_000);

    // content_id over a typical canonical record.
    let record = serde_json::json!({
        "family": "hashing", "type": "noul", "stem": "café Δ 日本語",
        "known_answer": "yes", "evidence_class": "E0",
    });
    let t = Instant::now();
    let mut last = String::new();
    for _ in 0..100_000 {
        last = content_id(&record, Hasher::Fnv1a64);
    }
    println!(
        "RESULT exp5 content_id calls=100000 ms={:.2} id={last}",
        ms(t)
    );

    let buf = vec![0xA5u8; 1 << 20];
    for (label, f) in [
        ("fnv1a64", fnv1a64_hex as fn(&[u8]) -> String),
        ("blake2b64", blake2b_64_hex as fn(&[u8]) -> String),
    ] {
        let t = Instant::now();
        let mut last = String::new();
        for _ in 0..1_024 {
            last = f(&buf);
        }
        let elapsed = ms(t);
        println!(
            "RESULT exp5 hash={label} bytes=1073741824 ms={elapsed:.2} mib_per_sec={:.0} digest={last}",
            1024.0 / (elapsed / 1e3)
        );
    }
}

fn main() {
    let total = Instant::now();
    let dir = std::env::temp_dir().join(format!("qprobe-proving-ground-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    exp_betainc();
    exp_status_plane();
    exp_ledger(&dir);
    exp_library();
    exp_hashing();
    let _ = std::fs::remove_dir_all(&dir);
    println!("RESULT total_ms={:.2}", ms(total));
}
