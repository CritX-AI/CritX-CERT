#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
use critx_cert::*;
use serde_json::{Value, json};
#[test]
fn golden_bytes_and_schema_agree() {
    let body = include_bytes!("fixtures/empty/examination.json");
    let r = Examination::decode(body, &Limits::default()).unwrap();
    assert_eq!(r.canonical_bytes().unwrap(), body);
    let schema: Value = serde_json::from_slice(SCHEMA).unwrap();
    let v = jsonschema::validator_for(&schema).unwrap();
    let good: Value = serde_json::from_slice(body).unwrap();
    assert!(v.is_valid(&good));
    let row = json!({"criterion":"c","target":"t","required":true,"check":null,"outcome":"unknown","reason":"missing body","evidence":[]});
    for (ptr, bad) in [
        ("/purpose", json!("execute")),
        ("/inventory/sha256", json!("bad")),
        ("/format", json!("critx-cert-report/2")),
        ("/obligations", json!([{"criterion":"x"}])),
        ("/subjects", json!([[]])),
        ("/checks", json!([{}])),
    ] {
        let mut g = good.clone();
        *g.pointer_mut(ptr).unwrap() = bad;
        assert!(!v.is_valid(&g));
        assert!(Examination::decode(&serde_json::to_vec(&g).unwrap(), &Limits::default()).is_err());
    }
    let mut g = good.clone();
    g["obligations"] = json!([row]);
    assert!(v.is_valid(&g));
    let mut r = Examination::decode(&serde_json::to_vec(&g).unwrap(), &Limits::default()).unwrap();
    r.obligations[0].check = Some(0);
    assert!(r.canonical_bytes().is_err());
    assert!(Examination::decode(br#"{"format":1,"format":2}"#, &Limits::default()).is_err());
}

#[test]
fn examination_context_uses_the_protocol_risk_vocabulary() {
    let schema: Value = serde_json::from_slice(SCHEMA).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let mut record: Value =
        serde_json::from_slice(include_bytes!("fixtures/examination-check.json")).unwrap();
    let plan: Value =
        serde_json::from_slice(include_bytes!("fixtures/lifecycle/plan.json")).unwrap();
    record["basis"] = json!({"context": plan["context"]});
    let limits = Limits::default();
    assert!(validator.is_valid(&record));
    let bytes = critx_wire::canonical_json_bytes(&record).unwrap();
    let exam = Examination::decode(&bytes, &limits).unwrap();
    assert!(
        matches!(&exam.basis, Basis::Context(c) if c.risk_class == critx_protocol::RiskClass::Severe)
    );
    assert_eq!(exam.canonical_bytes().unwrap(), bytes);

    record["basis"]["context"]["risk_class"] = json!("high_consequence");
    assert!(!validator.is_valid(&record));
    let err = Examination::decode(&serde_json::to_vec(&record).unwrap(), &limits).unwrap_err();
    assert_eq!(err.code, Code::MalformedInput);
    assert_eq!(err.pointer, "/examination");
    assert_eq!(err.next, critx_wire::Action::FixInput);
}

#[test]
fn duplicate_success_cannot_cover_another_required_member_or_changed_inputs() {
    let raw = include_bytes!("fixtures/examination-check.json");
    let mut e = Examination::decode(raw, &Limits::default()).unwrap();
    assert_eq!(e.canonical_bytes().unwrap(), raw);
    let schema: Value = serde_json::from_slice(SCHEMA).unwrap();
    assert!(
        jsonschema::validator_for(&schema)
            .unwrap()
            .is_valid(&serde_json::to_value(&e).unwrap())
    );
    let c = e.checks[0].clone();
    assert!(e.supports("AC-1", &c, &["A"]));
    e.obligations.push(e.obligations[0].clone());
    assert!(!e.supports("AC-1", &c, &["A", "B"]));
    let mut changed = c.clone();
    changed.check.predicate = "different".into();
    assert!(!e.supports("AC-1", &changed, &["A"]));
    e.obligations[2].outcome = Outcome::Fail;
    assert!(!e.supports("AC-1", &c, &["A"]));
}

#[test]
fn presentation_cites_record_and_preserves_missing_rows() {
    let mut e = Examination::decode(
        include_bytes!("fixtures/examination-check.json"),
        &Limits::default(),
    )
    .unwrap();
    e.obligations[1].reason = "A<&\"".into();
    let digest = critx_wire::sha256_digest(&e.canonical_bytes().unwrap()).to_string();
    assert!(e.to_text().unwrap().contains(&digest));
    let xml = e.to_junit().unwrap();
    assert!(xml.contains(&digest));
    assert!(xml.contains("failures=\"1\""));
    assert!(xml.contains("A&lt;&amp;&quot;"));
}

#[test]
fn text_keeps_untrusted_rows_and_focus_labels_on_their_own_lines() {
    let mut exam = Examination::decode(
        include_bytes!("fixtures/examination-check.json"),
        &Limits::default(),
    )
    .unwrap();
    let label = "one\nfake [row] Pass:\r\u{1b}[2J\u{202e}two";
    exam.obligations[0].target = label.into();
    exam.obligations[0].required = false;
    exam.options.insert(
        "gsn".into(),
        json!({"selector":"G1","items":{"G1":{"kind":label}}}),
    );
    let canonical = exam.canonical_bytes().unwrap();
    let text = exam.to_text().unwrap();
    assert_eq!(
        text.matches(r"one\nfake [row] Pass:\r\u{1b}[2J\u{202e}two")
            .count(),
        2
    );
    assert!(!text.contains("\nfake"));
    assert!(text.contains(" (optional)"));
    assert!(text.contains(&critx_wire::sha256_digest(&canonical).to_string()));
    assert_eq!(
        serde_json::from_slice::<Value>(&canonical).unwrap()["obligations"][0]["target"],
        label
    );
}
