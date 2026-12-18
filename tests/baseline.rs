#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
mod support;
use critx_cert::*;
use support::*;
#[test]
fn valid_binding_alone_is_not_native_validity() {
    let mut f = Files::from([("plan.json".into(), b"{}".to_vec())]);
    let mut s = Selection {
        inventory: Some(seal(&mut f)),
        ..Default::default()
    };
    assert!(evaluate(Purpose::Audit, &s, &f).unwrap().complete());
    s.subjects
        .push(binding("plan.json", b"{}", critx_protocol::Plan::FORMAT));
    assert!(!evaluate(Purpose::Report, &s, &f).unwrap().complete());
}
#[test]
fn wrong_citation_is_not_replaced_by_observed_bytes() {
    let mut f = Files::new();
    let mut r = seal(&mut f);
    r.byte_len += 1;
    let s = Selection {
        inventory: Some(r),
        ..Default::default()
    };
    assert_eq!(
        evaluate(Purpose::Audit, &s, &f).unwrap_err().code,
        Code::BindingMismatch
    );
}

#[test]
fn native_proof_reader_requires_its_pinned_kind_and_typed_payload() {
    let mut v: serde_json::Value =
        serde_json::from_slice(include_bytes!("fixtures/native-proof.json")).unwrap();
    for expected in [Outcome::Pass, Outcome::NotChecked, Outcome::Fail] {
        let bytes = serde_json::to_vec(&v).unwrap();
        let mut f = Files::from([("proof.json".to_owned(), bytes.clone())]);
        let s = Selection {
            inventory: Some(seal(&mut f)),
            subjects: vec![binding("proof.json", &bytes, "critx-native/2")],
            ..Default::default()
        };
        assert_eq!(
            evaluate(Purpose::Report, &s, &f)
                .unwrap()
                .obligations
                .last()
                .unwrap()
                .outcome,
            expected
        );
        if expected == Outcome::Pass {
            v["kind"] = serde_json::json!("other");
        } else {
            v["kind"] = serde_json::json!("proof_receipt");
            v["payload"] = serde_json::json!({});
        }
    }
}

#[test]
fn native_kind_probe_does_not_disclose_unadmitted_fields() {
    let bytes = br#"{"payload":{"private/~":{"4321":[0]}}}"#;
    let s = Selection {
        subjects: vec![binding("proof.json", bytes, "critx-native/2")],
        ..Default::default()
    };
    let f = Files::from([("proof.json".into(), bytes.to_vec())]);
    let mut views = BindingViews::default();
    views.sets.insert(ViewId::Delivery, set(&f));
    let mut limits = Limits::default();
    limits.json.max_depth = 3;
    let error = examine(Purpose::Report, &s, views, &limits).unwrap_err();
    assert_eq!(error.code, Code::Limit);
    assert_eq!(error.pointer, "/limits/json/max_depth");
    assert_eq!(error.node_pointer.as_deref(), Some("/payload"));
    assert_eq!(error.key, Some(key("proof.json")));

    let bytes = br#"{"payload":{"4321":0,"4321":1}}"#;
    let f = Files::from([("proof.json".into(), bytes.to_vec())]);
    let s = Selection {
        subjects: vec![binding("proof.json", bytes, "critx-native/2")],
        ..Default::default()
    };
    let report = evaluate(Purpose::Report, &s, &f).unwrap();
    let row = report.obligations.last().unwrap();
    assert_eq!(row.outcome, Outcome::Fail);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&row.reason).unwrap(),
        serde_json::json!({"code":"malformed_input","key":null,"pointer":"/payload"})
    );
}

#[test]
fn retired_check_receipt_does_not_run_the_old_comparisons() {
    let bytes = br#"{"format":"critx-check-result/1","status":"passed"}"#;
    let f = Files::from([("old.json".to_owned(), bytes.to_vec())]);
    let s = Selection {
        subjects: vec![binding("old.json", bytes, "critx-check-result/1")],
        ..Default::default()
    };
    let err = evaluate(Purpose::Verify, &s, &f).unwrap_err();
    assert_eq!(err.code, Code::UnsupportedFormat);
    assert_eq!(err.key, Some(key("old.json")));
}
