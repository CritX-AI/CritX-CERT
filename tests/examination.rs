#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
use critx_cert::*;
#[expect(
    dead_code,
    reason = "J-TEST: shared scenario builders serve multiple integration test targets."
)]
#[path = "support/scenarios.rs"]
mod scenarios;
mod support;
use serde_json::{Value, json};
use support::*;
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

fn eval_decision(f: &scenarios::Life) -> Examination {
    let mut s = Selection {
        subjects: vec![binding(
            "decision.json",
            &f.delivery["decision.json"],
            critx_protocol::Decision::FORMAT,
        )],
        inventory: Some(binding(
            "inventory.json",
            &f.delivery["inventory.json"],
            critx_wire::INVENTORY_FORMAT,
        )),
        ..Default::default()
    };
    let views = f.views(&mut s, &["run.json"], false);
    examine(Purpose::Validate, &s, views, &Limits::default()).unwrap()
}

fn update_plan_and_decision(
    f: &mut scenarios::Life,
    plan: &Value,
    extra_snapshot: Option<(&str, &[u8])>,
) {
    let plan_bytes = critx_wire::canonical_json_bytes(plan).unwrap();
    f.delivery.insert("plan.json".into(), plan_bytes.clone());
    f.baseline.insert("plan.json".into(), plan_bytes.clone());
    if let Some((name, body)) = extra_snapshot {
        f.delivery.insert(name.into(), body.to_vec());
        let mut snap: Value = serde_json::from_slice(&f.delivery["snapshot.json"]).unwrap();
        let entries = snap["entries"].as_array_mut().unwrap();
        entries.retain(|row| row["key"] != name);
        entries.push(json!(Bytes::of(key(name), body)));
        entries.sort_by(|a, b| a["key"].as_str().cmp(&b["key"].as_str()));
        f.delivery.insert(
            "snapshot.json".into(),
            critx_wire::canonical_json_bytes(&snap).unwrap(),
        );
    }
    let mut decision: Value = serde_json::from_slice(&f.delivery["decision.json"]).unwrap();
    decision["plan"] = json!(binding(
        "plan.json",
        &f.delivery["plan.json"],
        critx_protocol::Plan::FORMAT
    ));
    decision["snapshot"] = json!(binding(
        "snapshot.json",
        &f.delivery["snapshot.json"],
        critx_wire::INVENTORY_FORMAT
    ));
    f.delivery.insert(
        "decision.json".into(),
        critx_wire::canonical_json_bytes(&decision).unwrap(),
    );
    seal(&mut f.delivery);
    seal(&mut f.baseline);
}

fn rebind_plan_r1_runs(
    f: &mut scenarios::Life,
    lock_r1: &[u8],
    include_lock: bool,
    cfg_r1: &[u8],
    r1_profile: Option<(&str, &[u8])>,
) {
    let mut plan_r1: Value = serde_json::from_slice(&f.delivery["plan-r1.json"]).unwrap();
    plan_r1["context"]["guidelines"] = json!(Bytes::of(key("guidelines.lock"), lock_r1));
    let mut exam: Value = serde_json::from_slice(&f.delivery["exam.json"]).unwrap();
    if let Some((prof_key, prof_bytes)) = r1_profile {
        let prof_ref = json!(binding(prof_key, prof_bytes, "critx.profile/1"));
        plan_r1["context"]["profile"] = prof_ref.clone();
        exam["profile"] = prof_ref;
    }
    let r1_bytes = critx_wire::canonical_json_bytes(&plan_r1).unwrap();
    let r1_ref = json!(binding(
        "plan-r1.json",
        &r1_bytes,
        critx_protocol::Plan::FORMAT
    ));
    f.delivery.insert("plan-r1.json".into(), r1_bytes.clone());
    f.baseline.insert("plan-r1.json".into(), r1_bytes.clone());

    let run_files = f.attempts.get_mut("run.json").unwrap();
    run_files.insert("plan-r1.json".into(), r1_bytes.clone());
    let mut inputs: Value = serde_json::from_slice(&run_files["inputs.json"]).unwrap();
    let entries = inputs["entries"].as_array_mut().unwrap();
    for (name, body) in [
        ("plan-r1.json", r1_bytes.as_slice()),
        ("guidelines.lock", lock_r1),
        ("verifier.cfg", cfg_r1),
    ] {
        run_files.insert(name.into(), body.to_vec());
        entries.retain(|row| row["key"] != name);
        if name == "guidelines.lock" && !include_lock {
            continue;
        }
        entries.push(json!(Bytes::of(key(name), body)));
    }
    entries.retain(|row| row["key"] != "plan.json");
    entries.sort_by(|a, b| a["key"].as_str().cmp(&b["key"].as_str()));
    let inputs_bytes = critx_wire::canonical_json_bytes(&inputs).unwrap();
    run_files.insert("inputs.json".into(), inputs_bytes.clone());
    let mut run: Value = serde_json::from_slice(&run_files["run.json"]).unwrap();
    run["plan"] = r1_ref.clone();
    run["inputs"] = json!(binding(
        "inputs.json",
        &inputs_bytes,
        critx_wire::INVENTORY_FORMAT
    ));
    let run_bytes = critx_wire::canonical_json_bytes(&run).unwrap();
    run_files.insert("run.json".into(), run_bytes.clone());
    seal(run_files);

    exam["basis"] = json!({"plan": r1_ref});
    exam["checks"][0]["inputs"] = run["inputs"].clone();
    let exam_bytes = critx_wire::canonical_json_bytes(&exam).unwrap();
    f.delivery.insert("exam.json".into(), exam_bytes.clone());
    f.delivery.insert("run.json".into(), run_bytes.clone());
    let mut snap: Value = serde_json::from_slice(&f.delivery["snapshot.json"]).unwrap();
    for row in snap["entries"].as_array_mut().unwrap() {
        if row["key"] == "run.json" {
            *row = json!(Bytes::of(key("run.json"), &run_bytes));
        } else if row["key"] == "exam.json" {
            *row = json!(Bytes::of(key("exam.json"), &exam_bytes));
        }
    }
    f.delivery.insert(
        "snapshot.json".into(),
        critx_wire::canonical_json_bytes(&snap).unwrap(),
    );
    let mut decision: Value = serde_json::from_slice(&f.delivery["decision.json"]).unwrap();
    decision["results"]["AC-1"]["support"] = json!([
        binding("exam.json", &exam_bytes, FORMAT),
        binding("run.json", &run_bytes, critx_protocol::Run::FORMAT)
    ]);
    f.delivery.insert(
        "decision.json".into(),
        critx_wire::canonical_json_bytes(&decision).unwrap(),
    );
}

fn lock(commit: &str, digest: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"commit":commit, "policy_sha256":digest})).unwrap()
}

fn current_plan(f: &mut scenarios::Life, name: &str, body: &[u8], cfg: Option<&[u8]>) {
    f.delivery.insert(name.into(), body.to_vec());
    f.baseline.insert(name.into(), body.to_vec());
    let mut plan: Value = serde_json::from_slice(&f.delivery["plan.json"]).unwrap();
    plan["predecessor"] = json!(binding(
        "plan-r1.json",
        &f.delivery["plan-r1.json"],
        critx_protocol::Plan::FORMAT
    ));
    plan["context"]["guidelines"] = json!(Bytes::of(key(name), body));
    update_plan_and_decision(f, &plan, cfg.map(|b| ("verifier.cfg", b)));
}

fn criterion_outcome(f: &scenarios::Life) -> Outcome {
    let exam = eval_decision(f);
    let mut rows = exam
        .obligations
        .iter()
        .filter(|o| o.criterion == "AC-1" && o.target == "linux");
    let row = rows.next().unwrap();
    assert!(rows.next().is_none());
    row.outcome
}

/// Verifies: AC-04-3
#[test]
fn decision_reconciles_the_plans_normative_slots_even_after_a_rename() {
    use Outcome::{Pass, Unknown};
    let same = lock("1", &"b".repeat(64));
    let changed = lock("2", &"e".repeat(64));
    let bad = lock("1", "bbbb");
    let nonhex = lock("1", &"z".repeat(64));
    for (historical, listed, current, name, expected) in [
        (&same, true, &same, "guidelines.lock", Pass),
        (&same, true, &changed, "guidelines.lock", Unknown),
        (&same, true, &same, "changed.lock", Pass),
        (&same, true, &changed, "changed.lock", Unknown),
        (&same, false, &same, "guidelines.lock", Unknown),
        (&bad, true, &bad, "guidelines.lock", Unknown),
        (&same, true, &nonhex, "changed.lock", Unknown),
    ] {
        let mut f = scenarios::Life::new(false, false, false);
        rebind_plan_r1_runs(&mut f, historical, listed, b"v1", None);
        current_plan(&mut f, name, current, None);
        assert_eq!(criterion_outcome(&f), expected, "{name}, listed={listed}");
    }
}

/// Verifies: AC-04-3
#[test]
fn recorded_pass_requires_every_cited_original() {
    let policy = lock("1", &"a".repeat(64));
    let original = Bytes::of(key("cited.json"), b"original");
    for (body, expected) in [
        (Some("original"), Outcome::Pass),
        (None, Outcome::Unknown),
        (Some("tampered"), Outcome::Unknown),
    ] {
        let mut f = scenarios::Life::new(false, false, false);
        let mut exam: Value = serde_json::from_slice(&f.delivery["exam.json"]).unwrap();
        exam["obligations"][0]["evidence"] = json!([original]);
        f.delivery.insert(
            "exam.json".into(),
            critx_wire::canonical_json_bytes(&exam).unwrap(),
        );
        if let Some(body) = body {
            f.delivery
                .insert("cited.json".into(), body.as_bytes().to_vec());
        }
        rebind_plan_r1_runs(&mut f, &policy, true, b"v1", None);
        current_plan(&mut f, "guidelines.lock", &policy, None);
        assert_eq!(criterion_outcome(&f), expected, "{body:?}");
    }
}

#[test]
fn decision_support_withholds_credit_on_profile_guidelines_or_input_drift() {
    let lock_r1 = lock("1", &"b".repeat(64));
    let lock_same_policy = lock("2", &"b".repeat(64));
    let lock_new_policy = lock("2", &"e".repeat(64));
    let mission_profile = critx_protocol::BUILTIN_PROFILES
        .iter()
        .copied()
        .find(|(k, _)| *k == ".critx/installed/profiles/mission/1.0.0.json")
        .unwrap();

    let setup = |delivery_lock: &[u8], escalated_profile: bool, snap_cfg: Option<&[u8]>| {
        let mut f = scenarios::Life::new(false, false, false);
        rebind_plan_r1_runs(
            &mut f,
            &lock_r1,
            true,
            b"v1",
            escalated_profile.then_some(mission_profile),
        );
        current_plan(&mut f, "guidelines.lock", delivery_lock, snap_cfg);
        eval_decision(&f)
    };

    // Control: presentation-only guidelines lock edit (same policy_sha256) and matching profile pass.
    let same_policy = setup(&lock_same_policy, false, Some(b"v1"));
    assert!(
        same_policy.obligations.iter().any(|o| {
            o.criterion == "AC-1" && o.target == "linux" && o.outcome == Outcome::Pass
        })
    );

    // Escalated profile on plan-r2 withholds Pass credit from plan-r1's examination.
    let escalated = setup(&lock_same_policy, true, Some(b"v1"));
    assert!(escalated.obligations.iter().any(|o| {
        o.criterion == "AC-1" && o.target == "linux" && o.outcome == Outcome::Unknown
    }));
    assert!(
        !escalated
            .obligations
            .iter()
            .any(|o| { o.criterion == "AC-1" && o.outcome == Outcome::Pass })
    );

    // Changed guidelines.lock policy_sha256 withholds Pass credit from plan-r1's run.
    let changed_policy = setup(&lock_new_policy, false, Some(b"v1"));
    assert!(changed_policy.obligations.iter().any(|o| {
        o.criterion == "AC-1" && o.target == "linux" && o.outcome == Outcome::Unknown
    }));
    assert!(
        !changed_policy
            .obligations
            .iter()
            .any(|o| { o.criterion == "AC-1" && o.outcome == Outcome::Pass })
    );

    // Superseded non-subject verifier input in snapshot vs run.inputs withholds Pass credit.
    let stale_cfg = setup(&lock_same_policy, false, Some(b"v2"));
    assert!(stale_cfg.obligations.iter().any(|o| {
        o.criterion == "AC-1" && o.target == "linux" && o.outcome == Outcome::Unknown
    }));
    assert!(
        !stale_cfg
            .obligations
            .iter()
            .any(|o| { o.criterion == "AC-1" && o.outcome == Outcome::Pass })
    );
}
