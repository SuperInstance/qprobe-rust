//! Real-work validation loop: build a grid, record receipts, mint
//! passports, run the library report — then tamper with the ledger and
//! watch the chain refuse.
//!
//! Run with: `cargo run --example validate`

use std::error::Error;

use serde_json::{json, Value};

use qprobe::calibration::Gates;
use qprobe::calibration::{library_report, posterior, status};
use qprobe::hashing::Hasher;
use qprobe::library::{judge_key, Library};
use qprobe::receipts::Ledger;
use qprobe::schema::{evaluate_answer, AnswerType, Criticality, EvidenceClass, Question};
use qprobe::selection::{rows_for_library, sample_top_variance};

/// A small but honest grid: one question per answer type, one critical.
fn build_grid() -> Vec<Question> {
    let mut grid = Vec::new();

    // Critical E0 hashing question (the canary family).
    let mut q_hash = Question::new(
        "hashing",
        AnswerType::Noul,
        "Does the crate expose the FNV-1a-64 canary value from its spec?",
        "'no' — the spec pins it as 0x024a555471370b18d",
        EvidenceClass::E0,
        "The canary string 'café Δ 日本語' hashed per the FNV-1a-64 reference algorithm",
    );
    q_hash.known_answer = Some("yes".to_string());
    q_hash.criticality = Criticality::Critical;
    q_hash.assign_id();
    grid.push(q_hash);

    // E1 choice question about the ledger's genesis hash.
    let mut q_gen = Question::new(
        "ledger",
        AnswerType::Choice,
        "What is the genesis prev_hash of a fresh qprobe ledger?",
        "'0x0000...0001' (a nonzero seed)",
        EvidenceClass::E1,
        "GENESIS_HASH constant, read from the source",
    );
    q_gen.options = Some(
        [
            ("a", "16 zero characters"),
            ("b", "the empty string"),
            ("c", "a random nonce"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
    );
    q_gen.known_answer = Some("a".to_string());
    q_gen.assign_id();
    grid.push(q_gen);

    // E2 score question about the calibration prior.
    let mut q_prior = Question::new(
        "calibration",
        AnswerType::Score,
        "Rate the crate's cold-start prior choice for judge measurability (0-2)",
        "2 — the prior must encode strong prior belief in judge skill",
        EvidenceClass::E2,
        "Design doc: uniform Beta(1,1) is the cold-start choice (no evidence, no claim)",
    );
    q_prior.levels = Some(vec![
        "0 — Beta(1,1) uniform prior".to_string(),
        "1 — Beta(5,5) moderate prior".to_string(),
        "2 — Beta(50,1) strong-skill prior".to_string(),
    ]);
    q_prior.expected_band = Some(vec![0.0, 0.5]);
    q_prior.known_answer = Some("0.2".to_string());
    q_prior.assign_id();
    grid.push(q_prior);

    grid
}

fn main() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let ledger_path = dir.path().join("receipts.jsonl");

    // --- 1. the grid -------------------------------------------------------
    let grid = build_grid();
    println!("== grid: {} questions ==", grid.len());
    for q in &grid {
        let stem: String = q.stem.chars().take(46).collect();
        println!(
            "  {}… [{}] {}…",
            &q.id[..12],
            q.evidence_class.as_str(),
            stem
        );
    }

    // --- 2. receipts -------------------------------------------------------
    // Simulate one judge answering each question 5 times: right on the
    // hashing and genesis questions, outside-band on the prior question.
    let mut ledger = Ledger::open(&ledger_path, Hasher::Fnv1a64)?;
    let judge = ("calibration-judge", "1.0.0");
    let answers: [Value; 3] = [json!("yes"), json!("a"), json!(1.8)];
    for (q, ans) in grid.iter().zip(answers.iter()) {
        for _ in 0..5 {
            // Score against the grid's known answer before recording; the
            // ledger is an honest record, so `correct` is computed, never
            // self-reported.
            let correct = evaluate_answer(q, Some(ans));
            ledger.append(
                &q.id,
                judge.0,
                judge.1,
                q.evidence_class.as_str(),
                ans.clone(),
                correct,
                false,
                None,
            )?;
        }
    }
    println!(
        "\n== ledger: {} receipts written to {} ==",
        ledger.len()?,
        ledger_path.display()
    );

    // --- 3. passports + report ----------------------------------------------
    let jk = judge_key(judge.0, judge.1);
    let mut lib = Library::new();
    for q in &grid {
        lib.add_question(q.clone())?;
    }
    for r in ledger.receipts()? {
        lib.upsert_passport(&r.question_id, &jk, r.correct, r.nccal, None);
    }

    let report = library_report(&lib);
    println!("\n== library report ==");
    println!("  overall: {}", report.overall.status);
    for (jk, jr) in &report.judges {
        println!(
            "  {jk}: answered-accuracy={:?} coverage={:.2} nc-gate={}",
            jr.answered_accuracy,
            jr.coverage,
            jr.nc_gate.as_str()
        );
        println!("    statuses: {:?}", jr.statuses);
    }
    // Per-question passports.
    for q in &grid {
        let b = lib.bucket(&q.id, &jk);
        let p = posterior(b);
        println!(
            "  {}…: n={} k={} P(q>0.5)={:.4} status={}",
            &q.id[..12],
            p.n,
            p.k,
            p.p_gt_half,
            status(b)
        );
    }

    // --- 4. selection -------------------------------------------------------
    let gates = Gates::default();
    let rows = rows_for_library(&lib, judge.0, judge.1, &gates);
    let batch = sample_top_variance(&rows, 2, true, 2, 0xC0FFEE);
    println!("\n== next batch (seed 0xC0FFEE) ==");
    for r in &batch {
        println!(
            "  {}… variance={:.4} status={}",
            &r.qid[..12],
            r.variance,
            r.status
        );
    }

    // --- 5. tamper detection -----------------------------------------------
    let text = std::fs::read_to_string(&ledger_path)?;
    std::fs::write(&ledger_path, text.replacen("\"yes\"", "\"no\"", 1))?;
    let mut ledger2 = Ledger::open(&ledger_path, Hasher::Fnv1a64)?;
    let verdict = ledger2.verify()?;
    println!("\n== tamper check ==");
    if verdict.ok {
        println!("  UNEXPECTED: tampered ledger verified clean");
        std::process::exit(1);
    } else {
        println!("  chain refused: {}", verdict.reason);
        println!("  first broken seq: {:?}", verdict.first_broken_seq);
    }

    assert!(!verdict.ok, "fail-closed: tampering must not verify");
    println!("\nvalidation complete: grid + receipts + passports + tamper-evidence all live");
    Ok(())
}
