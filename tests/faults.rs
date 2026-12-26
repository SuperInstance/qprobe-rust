use qprobe::calibration::{library_report, posterior, status, Status};
use qprobe::hashing::{fnv1a64_hex, Hasher, CANARY_HEX, CANARY_STRING};
use qprobe::library::{Bucket, Library};
use qprobe::receipts::Ledger;
use qprobe::schema::{evaluate_answer, nccal_evaluate_answer, AnswerType, EvidenceClass, Question};
use serde_json::{json, Value};

fn question(kind: AnswerType) -> Question {
    let mut q = Question::new("f", kind, "stem", "wrong", EvidenceClass::E0, "why");
    q.options = Some([("a".into(), "1".into()), ("b".into(), "2".into())].into());
    let known = if kind == AnswerType::Noul {
        "null"
    } else {
        "a"
    };
    q.known_answer = Some(known.into());
    q.levels = Some(vec!["low".into(), "mid".into(), "high".into()]);
    q.expected_band = Some(vec![0.0, 0.0]);
    q
}

fn add(ledger: &mut Ledger, payload: Option<Value>) {
    ledger
        .append("q", "j", "1", "E0", json!("a"), Some(true), false, payload)
        .unwrap();
}

#[test]
fn an_empty_library_is_not_ok() {
    assert_eq!(
        library_report(&Library::new()).overall.status,
        "INSUFFICIENT"
    );
}

#[test]
fn the_canary_hex_is_the_hash_of_the_canary() {
    assert_eq!(fnv1a64_hex(CANARY_STRING.as_bytes()), CANARY_HEX);
}

#[test]
fn a_ledger_that_cannot_be_read_does_not_verify() {
    let dir = tempfile::tempdir().unwrap();
    // A path below a file cannot be opened, and is not merely absent.
    std::fs::write(dir.path().join("file"), "x").unwrap();
    let path = dir.path().join("file").join("ledger.jsonl");
    let outcome = Ledger::open(path, Hasher::Fnv1a64).and_then(|mut l| l.verify());
    assert!(!matches!(outcome, Ok(report) if report.ok));
}

#[test]
fn verify_sees_what_happened_to_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let mut ledger = Ledger::open(&path, Hasher::Fnv1a64).unwrap();
    add(&mut ledger, None);
    add(&mut ledger, None);
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.lines().next().unwrap()).unwrap();
    assert!(!ledger.verify().unwrap().ok);
}

#[test]
fn a_missing_final_newline_does_not_corrupt_the_next_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    add(&mut Ledger::open(&path, Hasher::Fnv1a64).unwrap(), None);
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.trim_end()).unwrap();
    add(&mut Ledger::open(&path, Hasher::Fnv1a64).unwrap(), None);
    let report = Ledger::open(&path, Hasher::Fnv1a64).unwrap().verify();
    assert_eq!(report.unwrap().n, 2);
}

#[test]
fn an_untouched_ledger_with_numbers_verifies_after_reload() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let mut ledger = Ledger::open(&path, Hasher::Fnv1a64).unwrap();
    let numbers: Vec<f64> = (1..5000).map(|i| f64::from(i).sqrt() / 7.0).collect();
    add(&mut ledger, Some(json!(numbers)));
    let mut again = Ledger::open(&path, Hasher::Fnv1a64).unwrap();
    assert!(again.verify().unwrap().ok);
}

#[test]
fn more_correct_than_answered_is_never_calibrated() {
    let bucket = Bucket {
        n: 5,
        k: 9,
        ..Bucket::default()
    };
    assert_eq!(status(Some(&bucket)), Status::Insufficient);
    assert!(posterior(Some(&bucket)).mean.is_nan());
}

#[test]
fn a_very_large_bucket_still_gives_a_probability() {
    let bucket = Bucket {
        n: 1_094_691_571,
        k: 547_345_786,
        ..Bucket::default()
    };
    let p = posterior(Some(&bucket)).p_gt_half;
    assert!((p - 0.5).abs() < 0.01, "{p}");
}

#[test]
fn an_answer_that_is_not_an_answer_is_an_abstention() {
    let score = |kind, answer: &str| evaluate_answer(&question(kind), Some(&json!(answer)));
    assert_eq!(score(AnswerType::Choice, "z"), None);
    assert_eq!(score(AnswerType::Noul, "maybe"), None);
    assert_eq!(score(AnswerType::Score, "nan"), None);
}

#[test]
fn the_negative_control_can_be_agreed_with() {
    // The true band is the lowest level, so the wrong one has to lie above.
    let q = question(AnswerType::Score);
    assert_eq!(nccal_evaluate_answer(&q, Some(&json!(1))), Some(true));
    // With no wrong key to flip to, there is no control, not a disagreement.
    let q = question(AnswerType::Noul);
    assert_eq!(nccal_evaluate_answer(&q, Some(&json!("yes"))), None);
}

#[test]
fn a_question_that_could_not_be_loaded_again_is_not_added() {
    let mut bad = question(AnswerType::Choice);
    bad.stem = String::new();
    let mut library = Library::new();
    let _ = library.add_question(bad);
    assert!(library.questions().is_empty());
}
