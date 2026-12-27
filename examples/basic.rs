use qprobe::calibration::library_report;
use qprobe::hashing::Hasher;
use qprobe::library::{judge_key, Library};
use qprobe::receipts::Ledger;
use qprobe::schema::{AnswerType, EvidenceClass, Question};

fn main() {
    let mut q = Question::new(
        "hashing",
        AnswerType::Noul,
        "Does the FNV-1a-64 canary value match the spec?",
        "'no' — the spec value is 0x024a555471370b18d",
        EvidenceClass::E0,
        "NFC hashed with the reference algorithm",
    );
    q.known_answer = Some("yes".to_string());
    let qid = q.assign_id();

    let dir = tempfile::tempdir().unwrap();
    let mut ledger = Ledger::open(dir.path().join("receipts.jsonl"), Hasher::Fnv1a64).unwrap();
    ledger
        .append(
            &qid,
            "oracle",
            "1.0.0",
            "E0",
            serde_json::json!("yes"),
            Some(true),
            false,
            None,
        )
        .unwrap();

    let mut lib = Library::new();
    lib.add_question(q).unwrap();
    lib.upsert_passport(&qid, &judge_key("oracle", "1.0.0"), Some(true), false, None);

    let report = library_report(&lib);
    println!("statuses: {:?}", report.judges["oracle@1.0.0"].statuses);
}
