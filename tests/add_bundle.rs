//! A synthetic handoff and independent edits of its originals. No producer runs.
#[cfg(all(feature = "cli", feature = "mcp"))]
mod frontends;
mod support;

use critx_cert::{
    BindingViews, Code, Examination, Limits, Obligation, Outcome, Purpose, Selection, ViewId,
    add_bundle::FORMAT, capabilities, examine, raw,
};
use serde_json::{Value, json};
use std::path::Path;
use support::{Files, binding, evaluate, seal};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const BUNDLE: &str = "bundle.json";
const CASE: &str = "argument/case.json";
const GRAPH: &str = "repo-graph.json";
const FORGE: &str = "forge.json";
const LOCK: &str = "critx-guidelines.lock";
const SOURCE: &str = "src/alarm.c";
const CHECK: &str = "checks/boundary.txt";
const CRITERIA: [&str; 7] = [
    "add-bundle-contract",
    "add-bundle-bindings",
    "add-policy-lock",
    "add-assurance-argument",
    "add-repo-graph-freshness",
    "add-trace-closure",
    "add-gates-complete",
];

fn fixture() -> Files {
    support::example_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/add-bundle"))
}

fn bytes<'a>(files: &'a Files, key: &str) -> Test<&'a [u8]> {
    Ok(files.get(key).ok_or("missing fixture")?)
}

fn doc(files: &Files, key: &str) -> Test<Value> {
    Ok(serde_json::from_slice(bytes(files, key)?)?)
}

fn selection(files: &mut Files) -> Test<Selection> {
    Ok(Selection {
        inventory: Some(seal(files)),
        subjects: vec![binding(BUNDLE, bytes(files, BUNDLE)?, FORMAT)],
        ..Selection::default()
    })
}

fn verify(files: &mut Files) -> Test<Examination> {
    Ok(evaluate(Purpose::Verify, &selection(files)?, files)?)
}

fn row<'a>(exam: &'a Examination, name: &str) -> Test<&'a Obligation> {
    exam.obligations
        .iter()
        .find(|r| r.criterion == name && r.required)
        .ok_or_else(|| format!("no required row for {name}").into())
}

fn replace(files: &mut Files, key: &str, path: &str, value: Value) -> Test {
    let mut document = doc(files, key)?;
    *document.pointer_mut(path).ok_or("missing field")? = value;
    let original = critx_wire::canonical_value_bytes(&document)?;
    files.insert(key.to_owned(), original);
    Ok(())
}

// Rebind an edited document in the handoff so the individual semantic checks,
// independently of byte agreement, have to catch a false declaration.
fn rebind(files: &mut Files, key: &str, field: &str, format: &str) -> Test {
    let pin = binding(key, bytes(files, key)?, format);
    let mut bundle = doc(files, BUNDLE)?;
    if !field.is_empty() {
        *bundle.pointer_mut(field).ok_or("missing pin")? = if key == LOCK {
            json!(raw(&pin))
        } else {
            json!(pin)
        };
    }
    for gate in bundle
        .get_mut("gates")
        .and_then(Value::as_array_mut)
        .ok_or("gates")?
    {
        for entry in gate
            .get_mut("evidence")
            .and_then(Value::as_array_mut)
            .ok_or("evidence")?
        {
            if entry.get("key") == Some(&json!(key)) {
                *entry = json!(raw(&pin));
            }
        }
    }
    files.insert(BUNDLE.into(), critx_wire::canonical_value_bytes(&bundle)?);
    Ok(())
}

fn omit_forge(files: &mut Files) -> Test {
    let mut bundle = doc(files, BUNDLE)?;
    bundle
        .as_object_mut()
        .ok_or("bundle")?
        .remove("repo_graph_forge");
    bundle
        .pointer_mut("/gates/3/evidence")
        .and_then(Value::as_array_mut)
        .ok_or("impact")?
        .retain(|entry| entry.get("key") != Some(&json!(FORGE)));
    files.remove(FORGE);
    files.insert(BUNDLE.into(), critx_wire::canonical_value_bytes(&bundle)?);
    Ok(())
}

fn set_field(files: &mut Files, name: &str, value: Value) -> Test {
    let mut bundle = doc(files, BUNDLE)?;
    bundle
        .as_object_mut()
        .ok_or("bundle")?
        .insert(name.into(), value);
    files.insert(BUNDLE.into(), critx_wire::canonical_value_bytes(&bundle)?);
    Ok(())
}

fn defer(files: &mut Files) -> Test {
    replace(
        files,
        BUNDLE,
        "/gates/2",
        json!({
            "rule_id":"CX-ADD-CLAIM-FIRST","status":"deferred","evidence":[],
            "note":"J-DEFERRED: plan review pending"
        }),
    )
}

/// Verifies: AC-13-1
#[test]
fn seven_required_checks_and_explicit_native_reader() -> Test {
    let mut files = fixture();
    let caps = capabilities::record();
    assert_eq!(
        caps.pointer("/limits/examination/add/max_bundle_bytes"),
        Some(&json!(critx_protocol::add::MAX_ADD_BUNDLE_BYTES))
    );
    let selected = selection(&mut files)?;
    for (name, purpose) in [
        ("verify", Purpose::Verify),
        ("analyze", Purpose::Analyze),
        ("validate", Purpose::Validate),
    ] {
        assert!(
            caps.pointer(&format!("/purposes/{name}"))
                .and_then(Value::as_array)
                .is_some_and(|ids| ids.contains(&json!(FORMAT)))
        );
        let report = evaluate(purpose, &selected, &files)?;
        assert!(report.complete(), "{:?}", report.obligations);
        assert_eq!(report.obligations.len(), CRITERIA.len());
        assert_eq!(report.options.get("reader"), Some(&json!(FORMAT)));
        assert_eq!(
            report.options.get("challenge_basis"),
            Some(&json!("gsn_only"))
        );
        assert_eq!(report.options.get("supplied_reviews"), Some(&json!(0)));
        for criterion in CRITERIA {
            assert_eq!(row(&report, criterion)?.outcome, Outcome::Pass);
        }
        for id in ["critx-protocol", "critx-cert", "critx-wire"] {
            assert!(report.readers.iter().any(|reader| reader.id == id));
        }
    }
    let standalone = Selection {
        subjects: selected.subjects,
        ..Selection::default()
    };
    for purpose in [Purpose::Verify, Purpose::Analyze, Purpose::Validate] {
        assert!(
            matches!(evaluate(purpose, &standalone, &files), Err(e) if e.pointer == "/inventory")
        );
    }
    for path in [
        "/purposes/report",
        "/purposes/assess",
        "/validate_native",
        "/output_validators",
    ] {
        assert!(
            caps.pointer(path)
                .and_then(Value::as_array)
                .is_some_and(|ids| ids.contains(&json!(FORMAT)))
        );
    }
    let report = evaluate(Purpose::Report, &standalone, &files)?;
    assert_eq!(row(&report, "native")?.outcome, Outcome::Pass);
    assert_eq!(report.obligations.len(), 1);
    Ok(())
}

/// Verifies: AC-13-1
#[test]
fn refuses_noncanonical_contracts_and_authority() -> Test {
    for field in ["domain_acceptance", "release_authorized"] {
        let mut files = fixture();
        replace(
            &mut files,
            BUNDLE,
            &format!("/authority_boundary/{field}"),
            json!(true),
        )?;
        let selected = selection(&mut files)?;
        assert!(
            matches!(evaluate(Purpose::Verify, &selected, &files), Err(e)
            if e.code == Code::InvalidRelationship && e.pointer == "/authority_boundary")
        );
        assert_eq!(
            row(&evaluate(Purpose::Report, &selected, &files)?, "native")?.outcome,
            Outcome::Fail
        );
    }
    let mut files = fixture();
    files.get_mut(BUNDLE).ok_or("bundle")?.push(b'\n');
    assert!(
        matches!(evaluate(Purpose::Verify, &selection(&mut files)?, &files), Err(e) if e.pointer == "/canonical")
    );
    for (path, value) in [
        ("/policy_version", json!("1.2.9")),
        ("/gates/0/rule_id", json!("CX-ADD-CHALLENGE")),
    ] {
        let mut files = fixture();
        replace(&mut files, BUNDLE, path, value)?;
        assert!(verify(&mut files).is_err());
    }
    Ok(())
}

/// Verifies: AC-13-1
#[test]
fn changed_source_or_forged_target_defeats_freshness() -> Test {
    for (complete, omitted, expected) in [
        (true, json!([]), Outcome::Pass),
        (false, json!([]), Outcome::Fail),
        (true, json!(["src/skipped.c"]), Outcome::Fail),
    ] {
        let mut files = fixture();
        let mut graph = doc(&files, GRAPH)?;
        let fields = graph.as_object_mut().ok_or("graph")?;
        fields.insert("complete".into(), json!(complete));
        fields.insert("omitted_sources".into(), omitted);
        files.insert(GRAPH.into(), serde_json::to_vec(&graph)?);
        rebind(&mut files, GRAPH, "/repo_graph", "critx.repo-graph/1")?;
        let report = verify(&mut files)?;
        assert_eq!(row(&report, "add-bundle-bindings")?.outcome, Outcome::Pass);
        assert_eq!(row(&report, "add-repo-graph-freshness")?.outcome, expected);
        assert_eq!(row(&report, "add-trace-closure")?.outcome, expected);
    }
    let mut files = fixture();
    files.insert(
        SOURCE.into(),
        b"int alarm_due(int value) { return value > 80; }\n".to_vec(),
    );
    rebind(&mut files, SOURCE, "", "bytes")?;
    let report = verify(&mut files)?;
    assert_eq!(row(&report, "add-bundle-bindings")?.outcome, Outcome::Pass);
    let freshness = row(&report, "add-repo-graph-freshness")?;
    assert_eq!(freshness.outcome, Outcome::Fail);
    assert!(freshness.reason.contains("1 stale forged notes"));
    assert_eq!(row(&report, "add-trace-closure")?.outcome, Outcome::Pass);
    for (key, path, value, field, format) in [
        (
            GRAPH,
            "/nodes/1/sha256",
            json!("0".repeat(64)),
            "/repo_graph",
            "critx.repo-graph/1",
        ),
        (
            FORGE,
            "/annotations/0/target_id",
            json!("absent"),
            "/repo_graph_forge",
            "critx.repo-graph-forge/1",
        ),
        (
            FORGE,
            "/annotations/0/bound_sha256",
            json!("0".repeat(64)),
            "/repo_graph_forge",
            "critx.repo-graph-forge/1",
        ),
    ] {
        let mut files = fixture();
        replace(&mut files, key, path, value)?;
        rebind(&mut files, key, field, format)?;
        assert_eq!(
            row(&verify(&mut files)?, "add-repo-graph-freshness")?.outcome,
            Outcome::Fail
        );
    }
    let mut files = fixture();
    files.remove(SOURCE);
    let selected = selection(&mut files)?;
    files.insert(
        SOURCE.into(),
        include_bytes!("../examples/add-bundle/src/alarm.c").to_vec(),
    );
    let report = evaluate(Purpose::Verify, &selected, &files)?;
    assert_eq!(
        row(&report, "add-repo-graph-freshness")?.outcome,
        Outcome::Unknown
    );
    Ok(())
}

/// Verifies: AC-13-1
#[test]
fn distinct_requirement_targets_defeat_inflated_counts() -> Test {
    let mut files = fixture();
    let mut graph = doc(&files, GRAPH)?;
    graph
        .get_mut("nodes")
        .and_then(Value::as_array_mut)
        .ok_or("nodes")?
        .push(json!({"id":"R2","kind":"requirement","label":"A second target"}));
    graph
        .get_mut("edges")
        .and_then(Value::as_array_mut)
        .ok_or("edges")?
        .extend([
            json!({"id":"e3","kind":"implements_requirement","from":"alarm","to":"R2"}),
            json!({"id":"e4","kind":"verifies_requirement","from":"alarm","to":"R1"}),
        ]);
    files.insert(GRAPH.into(), serde_json::to_vec(&graph)?);
    rebind(&mut files, GRAPH, "/repo_graph", "critx.repo-graph/1")?;
    for field in ["requirements_total", "implemented_count", "verified_count"] {
        replace(
            &mut files,
            BUNDLE,
            &format!("/trace_summary/{field}"),
            json!(2),
        )?;
    }
    // Even without a graph pass, a producer count of two cannot stand.
    replace(&mut files, BUNDLE, "/gates/3/status", json!("unmet"))?;
    let result = verify(&mut files)?;
    let trace = row(&result, "add-trace-closure")?;
    assert_eq!(trace.outcome, Outcome::Fail);
    assert!(trace.reason.contains("verified 1"));
    replace(
        &mut files,
        BUNDLE,
        "/trace_summary/verified_count",
        json!(1),
    )?;
    assert_eq!(
        row(&verify(&mut files)?, "add-trace-closure")?.outcome,
        Outcome::Pass
    );
    replace(&mut files, BUNDLE, "/gates/3/status", json!("pass"))?;
    assert_eq!(
        row(&verify(&mut files)?, "add-trace-closure")?.outcome,
        Outcome::Fail
    );
    Ok(())
}

fn use_set(files: &mut Files) -> Test {
    rebind(files, CASE, "", "bytes")?;
    let member = raw(&binding(
        CASE,
        bytes(files, CASE)?,
        "critx.assurance-case/2",
    ));
    files.insert("set.json".into(), serde_json::to_vec(&json!({
        "format":"critx.assurance-set/1","root":"Alarm",
        "cases":[{"id":"Alarm","key":member.key,"sha256":member.sha256,"byte_len":member.byte_len}]
    }))?);
    rebind(
        files,
        "set.json",
        "/assurance_case",
        "critx.assurance-set/1",
    )
}

/// Verifies: AC-13-1
#[test]
fn hidden_open_challenge_and_substituted_solution_fail_in_cases_and_sets() -> Test {
    for set in [false, true] {
        let mut files = fixture();
        if set {
            use_set(&mut files)?;
        }
        assert!(verify(&mut files)?.complete());
        let mut tampered = files.clone();
        tampered.insert(CHECK.into(), b"changed evidence".to_vec());
        assert_eq!(
            row(&verify(&mut tampered)?, "add-assurance-argument")?.outcome,
            Outcome::Fail
        );
        let mut case = doc(&files, CASE)?;
        *case.pointer_mut("/nodes/0/status").ok_or("status")? = json!("challenged");
        case.get_mut("nodes").and_then(Value::as_array_mut).ok_or("nodes")?.push(json!({
            "id":"CG1","kind":"goal","claim_kind":"hypothesis","statement":"The threshold could be exclusive.",
            "status":"unknown","undeveloped":true,"uninstantiated":false
        }));
        case.get_mut("links")
            .and_then(Value::as_array_mut)
            .ok_or("links")?
            .push(json!({
                "id":"L6","kind":"challenges","from":"CG1","to":"G1"
            }));
        files.insert(CASE.into(), serde_json::to_vec(&case)?);
        if set {
            use_set(&mut files)?;
        } else {
            rebind(
                &mut files,
                CASE,
                "/assurance_case",
                "critx.assurance-case/2",
            )?;
        }
        let report = verify(&mut files)?;
        assert_eq!(row(&report, "add-bundle-bindings")?.outcome, Outcome::Pass);
        let result = row(&report, "add-assurance-argument")?;
        assert_eq!(result.outcome, Outcome::Fail);
        assert!(
            result.reason.contains("unresolved challenges 1"),
            "{result:?}"
        );
    }
    Ok(())
}

/// Verifies: AC-13-1
#[test]
fn gate_status_review_and_pin_checks_are_independent() -> Test {
    let mut files = fixture();
    defer(&mut files)?;
    let report = verify(&mut files)?;
    assert!(!report.complete());
    assert_eq!(
        row(&report, "add-gates-complete")?.outcome,
        Outcome::Unknown
    );
    replace(&mut files, BUNDLE, "/gates/3/status", json!("unmet"))?;
    assert_eq!(
        row(&verify(&mut files)?, "add-gates-complete")?.outcome,
        Outcome::Fail
    );
    let mut files = fixture();
    replace(&mut files, BUNDLE, "/gates/5/rule_id", json!("CX-ADD-Z"))?;
    assert_eq!(
        row(&verify(&mut files)?, "add-gates-complete")?.outcome,
        Outcome::Fail
    );
    for (field, value) in [
        ("/version", json!("1.3.1")),
        ("/commit", json!("zz".repeat(20))),
        ("/inventory_sha256", json!("A".repeat(64))),
        ("/policy_sha256", json!("a".repeat(63))),
    ] {
        let mut files = fixture();
        replace(&mut files, LOCK, field, value)?;
        rebind(&mut files, LOCK, "/guidelines_lock", "bytes")?;
        assert_eq!(
            row(&verify(&mut files)?, "add-policy-lock")?.outcome,
            Outcome::Fail
        );
    }
    for (format, original, status) in [
        (
            "critx.review/1",
            include_bytes!("fixtures/review/review-r1.json").as_slice(),
            Outcome::Fail,
        ),
        (
            "critx.critic-verdict/1",
            include_bytes!("fixtures/lifecycle/critic-verdict.json").as_slice(),
            Outcome::Pass,
        ),
    ] {
        for (review, expected) in [(original, status), (b"{}".as_slice(), Outcome::Fail)] {
            let mut files = fixture();
            let pin = binding("review.json", review, format);
            files.insert("review.json".into(), review.to_vec());
            set_field(&mut files, "reviews", json!([pin]))?;
            assert_eq!(
                row(&verify(&mut files)?, "add-gates-complete")?.outcome,
                expected
            );
        }
    }
    Ok(())
}

#[test]
fn missing_and_mismatched_originals_never_supply_unbound_bytes() -> Test {
    let mut files = fixture();
    let selected = selection(&mut files)?;
    let original = files.remove(LOCK).ok_or("lock")?;
    let missing = evaluate(Purpose::Verify, &selected, &files)?;
    assert_eq!(
        row(&missing, "add-bundle-bindings")?.outcome,
        Outcome::Unknown
    );
    assert_eq!(row(&missing, "add-policy-lock")?.outcome, Outcome::Unknown);
    let original_inventory = files.get("inventory.json").ok_or("inventory")?.clone();
    let unlisted = selection(&mut files)?;
    files.insert(LOCK.into(), original.clone());
    let extra = evaluate(Purpose::Verify, &unlisted, &files)?;
    assert_eq!(row(&extra, "add-policy-lock")?.outcome, Outcome::Unknown);
    files.insert(LOCK.into(), vec![b' '; original.len()]);
    files.insert("inventory.json".into(), original_inventory);
    let changed = evaluate(Purpose::Verify, &selected, &files)?;
    assert_eq!(row(&changed, "add-bundle-bindings")?.outcome, Outcome::Fail);
    files.remove(CHECK);
    let mixed = verify(&mut files)?;
    assert_eq!(row(&mixed, "add-bundle-bindings")?.outcome, Outcome::Fail);
    files.insert(LOCK.into(), original);
    assert_eq!(
        row(&verify(&mut files)?, "add-bundle-bindings")?.outcome,
        Outcome::Unknown
    );
    Ok(())
}

#[test]
fn sealed_nested_documents_spend_one_budget() -> Test {
    let mut files = fixture();
    use_set(&mut files)?;
    let nested = raw(&binding("boundary.txt", bytes(&files, CHECK)?, "bytes"));
    let manifest = critx_wire::inventory_bytes(&[nested], &Limits::default())?;
    add_infra(&mut files, "checks/infra.json", &manifest)?;
    add_review(&mut files, &verdict("approve")?)?;
    let selected = selection(&mut files)?;
    let inspect = |limits: &Limits| {
        let views = BindingViews {
            sets: [(ViewId::Delivery, support::set(&files))].into(),
            ..BindingViews::default()
        };
        examine(Purpose::Analyze, &selected, views, limits)
    };
    let mut limits = Limits::default();
    let mut remaining = limits.json.max_nodes;
    let mut total = 0;
    for key in [
        "inventory.json",
        BUNDLE,
        BUNDLE, // Protocol admission and canonical JSON comparison
        "checks/infra.json",
        "checks/infra.json", // Budget measurement and Wire inventory admission
        "review.json",
        "review.json", // Budget measurement and Protocol verdict admission
        LOCK,
        CASE,
        "set.json",
        GRAPH,
        FORGE,
    ] {
        let body = bytes(&files, key)?;
        critx_wire::parse_bounded_json_with_budget(body, limits.json, &mut remaining)?;
        if key != "inventory.json" {
            total += body.len() as u64;
        }
    }
    limits.json.max_nodes -= remaining;
    limits.artifacts.max_total_bytes = total;
    assert!(inspect(&limits)?.complete());
    limits.json.max_nodes -= 1;
    assert!(matches!(inspect(&limits), Err(e) if e.code == Code::Limit));
    limits.json.max_nodes += 1;
    limits.artifacts.max_total_bytes = total - 1;
    assert!(matches!(inspect(&limits), Err(e) if e.code == Code::Limit));
    Ok(())
}

/// Verifies: AC-13-1
#[cfg(all(feature = "cli", feature = "mcp"))]
#[test]
fn cli_and_inline_mcp_match_the_library() -> Test {
    use frontends::{command, server};
    let temp = support::Scratch::new("add");
    let root = temp.0.canonicalize()?;
    let mut files = fixture();
    for exit in [0, 1, 2] {
        match exit {
            1 => defer(&mut files)?,
            2 => replace(
                &mut files,
                BUNDLE,
                "/authority_boundary/domain_acceptance",
                json!(true),
            )?,
            _ => {}
        }
        let selected = selection(&mut files)?;
        let mut artifacts = vec![];
        for (key, body) in &files {
            let path = support::member_path(&root, key);
            std::fs::create_dir_all(path.parent().ok_or("parent")?)?;
            std::fs::write(path, body)?;
            artifacts.push(json!({"path":key,"content":std::str::from_utf8(body)?}));
        }
        for (op, purpose) in [
            ("verify", Purpose::Verify),
            ("analyze", Purpose::Analyze),
            ("validate", Purpose::Validate),
        ] {
            let (code, output) = command(
                &root,
                &[
                    op,
                    BUNDLE,
                    "--input",
                    "inventory.json",
                    "--reader",
                    FORMAT,
                    "--format",
                    "json",
                ],
            );
            assert_eq!(code, exit, "{op}");
            let args = json!({"operation":op,"entry":BUNDLE,"artifacts":artifacts,
                "options":{"reader":FORMAT,"input":"inventory.json"}});
            let answers = server(&[], &[("critx_cert_evaluate", args)]);
            let answer = answers.first().ok_or("MCP reply")?;
            assert_eq!(answer.is_error, exit == 2);
            assert_eq!(answer.record, output);
            if exit != 2 {
                let report = evaluate(purpose, &selected, &files)?;
                assert_eq!(report.canonical_bytes()?, output);
                assert_eq!(report.complete(), exit == 0);
            }
        }
    }
    Ok(())
}

#[test]
fn freshness_needs_the_selected_forge_and_all_listed_source_bodies() -> Test {
    let mut files = fixture();
    let selected = selection(&mut files)?;
    files.remove(SOURCE);
    let absent = evaluate(Purpose::Analyze, &selected, &files)?;
    assert_eq!(
        row(&absent, "add-repo-graph-freshness")?.outcome,
        Outcome::Unknown
    );
    files.insert(SOURCE.into(), b"different".to_vec());
    let mismatch = evaluate(Purpose::Analyze, &selected, &files)?;
    assert_eq!(
        row(&mismatch, "add-repo-graph-freshness")?.outcome,
        Outcome::Fail
    );
    files.remove(FORGE);
    let changed = verify(&mut files)?;
    assert_eq!(
        row(&changed, "add-repo-graph-freshness")?.outcome,
        Outcome::Fail
    );
    let mut files = fixture();
    omit_forge(&mut files)?;
    assert!(verify(&mut files)?.complete());
    replace(&mut files, BUNDLE, "/gates/3/status", json!("unmet"))?;
    replace(
        &mut files,
        BUNDLE,
        "/trace_summary/stale_forged_notes",
        json!(1),
    )?;
    assert_eq!(
        row(&verify(&mut files)?, "add-repo-graph-freshness")?.outcome,
        Outcome::Fail
    );
    Ok(())
}

/// Verifies: AC-13-1
#[test]
fn every_delivery_and_relative_infrastructure_member_is_checked() -> Test {
    let mut files = fixture();
    files.insert("extra".into(), b"independent".to_vec());
    let selected = selection(&mut files)?;
    files.remove("extra");
    let missing = evaluate(Purpose::Verify, &selected, &files)?;
    assert_eq!(
        row(&missing, "add-bundle-bindings")?.outcome,
        Outcome::Unknown
    );
    files.insert("extra".into(), b"tampered".to_vec());
    files.remove(LOCK);
    let mismatch = evaluate(Purpose::Verify, &selected, &files)?;
    assert_eq!(
        row(&mismatch, "add-bundle-bindings")?.outcome,
        Outcome::Fail
    );

    let data = b"deployment";
    let entry = raw(&binding("spec.json", data, "bytes"));
    let manifest = critx_wire::inventory_bytes(&[entry], &Limits::default())?;
    for (name, member) in [
        ("infra.json", "spec.json"),
        ("a/b/infra.json", "a/b/spec.json"),
    ] {
        let mut files = fixture();
        add_infra(&mut files, name, &manifest)?;
        if member != "spec.json" {
            files.insert("spec.json".into(), data.to_vec());
        }
        let selected = selection(&mut files)?;
        files.insert(member.into(), data.to_vec());
        let unlisted = evaluate(Purpose::Verify, &selected, &files)?;
        assert_eq!(
            row(&unlisted, "add-bundle-bindings")?.outcome,
            Outcome::Unknown
        );
        assert!(verify(&mut files)?.complete());
        files.insert(member.into(), b"wrong data".to_vec());
        assert_eq!(
            row(&verify(&mut files)?, "add-bundle-bindings")?.outcome,
            Outcome::Fail
        );
        files.insert(member.into(), data.to_vec());
        let selected = selection(&mut files)?;
        files.remove(member);
        let absent = evaluate(Purpose::Verify, &selected, &files)?;
        assert_eq!(
            row(&absent, "add-bundle-bindings")?.outcome,
            Outcome::Unknown
        );
    }
    for body in [
        b"opaque".as_slice(),
        br#"{"format":"critx.inventory/1","entries":[]}"#,
        br#"{"format":"critx.inventory/1","entries":[{"key":"../x"}]}"#,
    ] {
        let mut files = fixture();
        add_infra(&mut files, "infra.json", body)?;
        assert_eq!(
            row(&verify(&mut files)?, "add-bundle-bindings")?.outcome,
            Outcome::Fail
        );
    }
    Ok(())
}

fn add_infra(files: &mut Files, name: &str, body: &[u8]) -> Test {
    files.insert(name.into(), body.to_vec());
    set_field(
        files,
        "infra_inventory",
        json!(binding(name, body, critx_wire::INVENTORY_FORMAT)),
    )
}

#[test]
fn transformation_pins_remain_opaque_and_required() -> Test {
    let mut files = fixture();
    let projection = binding("receipt", b"projection", "example.receipt/1");
    set_field(&mut files, "transformations", json!([projection]))?;
    assert_eq!(
        row(&verify(&mut files)?, "add-bundle-bindings")?.outcome,
        Outcome::Unknown
    );
    files.insert("receipt".into(), b"projection".to_vec());
    assert!(verify(&mut files)?.complete());
    files.insert("receipt".into(), b"truncated".to_vec());
    assert_eq!(
        row(&verify(&mut files)?, "add-bundle-bindings")?.outcome,
        Outcome::Fail
    );
    Ok(())
}

/// Verifies: AC-13-1
#[test]
fn trace_rejects_phantom_self_loop_and_wrong_kind_edges() -> Test {
    for (path, value) in [
        ("/edges/0/from", "phantom"),
        ("/edges/1/from", "phantom"),
        ("/edges/0/from", "R1"),
        ("/edges/1/from", "R1"),
        ("/edges/0/from", "boundary"),
        ("/edges/1/from", "gsn-goal:absent"),
        ("/edges/1/to", "alarm"),
        ("/edges/0/to", "phantom"),
        ("/edges/0/kind", "implements"),
        ("/edges/1/kind", "verifies"),
    ] {
        let mut files = fixture();
        replace(&mut files, GRAPH, path, json!(value))?;
        rebind(&mut files, GRAPH, "/repo_graph", "critx.repo-graph/1")?;
        let report = verify(&mut files)?;
        assert_eq!(
            row(&report, "add-trace-closure")?.outcome,
            Outcome::Fail,
            "{path}={value}"
        );
        assert_eq!(
            row(&report, "add-repo-graph-freshness")?.outcome,
            Outcome::Pass
        );
    }
    Ok(())
}

/// Verifies: AC-13-1
#[test]
fn embedded_notes_and_file_nodes_need_current_originals() -> Test {
    for (path, value) in [
        ("/nodes/1/byte_len", json!(48)),
        ("/nodes/1/path", Value::Null),
        ("/nodes/1/sha256", Value::Null),
        (
            "/nodes/3/sha256",
            json!(format!("sha256:{}", "A".repeat(64))),
        ),
        (
            "/nodes/3/sha256",
            json!(format!("sha256:{}", "1".repeat(64))),
        ),
        ("/annotations/0/target_id", json!("boundary")),
        ("/annotations/0/target_id", json!("absent")),
        ("/annotations/0/current_sha256", json!("1".repeat(64))),
        ("/annotations/0/bound_sha256", json!("1".repeat(64))),
        ("/annotations/0/status", json!("target_missing")),
        ("/annotations/0/status", json!("stale")),
        ("/annotations/0/status", json!("unbound")),
        ("/stats/stale_annotations", json!(1)),
    ] {
        let mut files = fixture();
        omit_forge(&mut files)?;
        replace(&mut files, GRAPH, path, value)?;
        rebind(&mut files, GRAPH, "/repo_graph", "critx.repo-graph/1")?;
        let report = verify(&mut files)?;
        assert_eq!(
            row(&report, "add-repo-graph-freshness")?.outcome,
            Outcome::Fail,
            "{path}"
        );
    }
    let mut files = fixture();
    let sha = critx_wire::sha256_digest(bytes(&files, SOURCE)?);
    replace(&mut files, FORGE, "/annotations/0/bound_sha256", json!(sha))?;
    rebind(
        &mut files,
        FORGE,
        "/repo_graph_forge",
        "critx.repo-graph-forge/1",
    )?;
    assert!(verify(&mut files)?.complete());
    replace(
        &mut files,
        FORGE,
        "/annotations/0/summary",
        json!("different note"),
    )?;
    rebind(
        &mut files,
        FORGE,
        "/repo_graph_forge",
        "critx.repo-graph-forge/1",
    )?;
    assert_eq!(
        row(&verify(&mut files)?, "add-repo-graph-freshness")?.outcome,
        Outcome::Fail
    );
    let mut files = fixture();
    replace(&mut files, GRAPH, "/annotations", json!([]))?;
    rebind(&mut files, GRAPH, "/repo_graph", "critx.repo-graph/1")?;
    assert_eq!(
        row(&verify(&mut files)?, "add-repo-graph-freshness")?.outcome,
        Outcome::Fail
    );
    Ok(())
}

fn edit_argument(files: &mut Files, set: bool, update: impl FnOnce(&mut Value) -> Test) -> Test {
    let mut case = doc(files, CASE)?;
    update(&mut case)?;
    files.insert(CASE.into(), serde_json::to_vec(&case)?);
    if set {
        use_set(files)
    } else {
        rebind(files, CASE, "/assurance_case", "critx.assurance-case/2")
    }
}

fn add_review(files: &mut Files, record: &Value) -> Test {
    let data = serde_json::to_vec(record)?;
    let format = record
        .get("format")
        .and_then(Value::as_str)
        .ok_or("format")?;
    let pin = binding("review.json", &data, format);
    files.insert("review.json".into(), data);
    set_field(files, "reviews", json!([pin]))
}

fn verdict(choice: &str) -> Test<Value> {
    let mut record: Value =
        serde_json::from_slice(include_bytes!("fixtures/lifecycle/critic-verdict.json"))?;
    if choice != "approve" {
        *record.get_mut("verdict").ok_or("verdict")? = json!(choice);
        *record.get_mut("findings").ok_or("findings")? = json!([{
            "id":"F1", "target":"G1", "issue":"The threshold lacks a unit.", "action":"Name the unit."
        }]);
    }
    Ok(record)
}

/// Verifies: AC-13-1
#[test]
fn passing_gates_need_a_bounded_claim_and_a_real_challenge() -> Test {
    for set in [false, true] {
        for removed_kind in ["context", "assumption"] {
            let mut files = fixture();
            edit_argument(&mut files, set, |case| {
                let removed: Vec<String> = case
                    .get("nodes")
                    .and_then(Value::as_array)
                    .ok_or("nodes")?
                    .iter()
                    .filter(|n| n.get("kind").and_then(Value::as_str) == Some(removed_kind))
                    .filter_map(|n| n.get("id").and_then(Value::as_str).map(str::to_owned))
                    .collect();
                case.get_mut("nodes")
                    .and_then(Value::as_array_mut)
                    .ok_or("nodes")?
                    .retain(|n| n.get("kind").and_then(Value::as_str) != Some(removed_kind));
                case.get_mut("links")
                    .and_then(Value::as_array_mut)
                    .ok_or("links")?
                    .retain(|link| {
                        !link
                            .get("to")
                            .and_then(Value::as_str)
                            .is_some_and(|to| removed.iter().any(|id| id == to))
                    });
                Ok(())
            })?;
            let report = verify(&mut files)?;
            let gates = row(&report, "add-gates-complete")?;
            assert_eq!(gates.outcome, Outcome::Fail);
            assert!(gates.reason.contains("CLAIM-FIRST"));
        }

        let mut files = fixture();
        edit_argument(&mut files, set, |case| {
            case.get_mut("nodes")
                .and_then(Value::as_array_mut)
                .ok_or("nodes")?
                .retain(|n| n.get("id") != Some(&json!("CSn1")));
            case.get_mut("links")
                .and_then(Value::as_array_mut)
                .ok_or("links")?
                .retain(|link| link.get("kind") != Some(&json!("challenges")));
            Ok(())
        })?;
        let report = verify(&mut files)?;
        let gates = row(&report, "add-gates-complete")?;
        assert_eq!(gates.outcome, Outcome::Fail);
        assert!(gates.reason.contains("CHALLENGE"));
        assert_eq!(report.options.get("challenge_basis"), Some(&json!("none")));
        add_review(&mut files, &verdict("approve")?)?;
        let approved = verify(&mut files)?;
        assert!(approved.complete());
        assert_eq!(
            approved.options.get("challenge_basis"),
            Some(&json!("review_backed"))
        );
        assert_eq!(approved.options.get("supplied_reviews"), Some(&json!(1)));

        let mut review: Value =
            serde_json::from_slice(include_bytes!("fixtures/review/review-r1.json"))?;
        for key in ["dispositions", "remarks"] {
            *review.get_mut(key).ok_or("review")? = json!([]);
        }
        *review
            .pointer_mut("/judgements/0/verdict")
            .ok_or("verdict")? = json!("clean");
        *review
            .pointer_mut("/judgements/0/remarks")
            .ok_or("remarks")? = json!([]);
        add_review(&mut files, &review)?;
        assert!(verify(&mut files)?.complete());
        *review.get_mut("judgements").ok_or("judgements")? = json!([]);
        add_review(&mut files, &review)?;
        assert_eq!(
            row(&verify(&mut files)?, "add-gates-complete")?.outcome,
            Outcome::Fail
        );
    }
    Ok(())
}

/// Verifies: AC-13-1
#[test]
fn critic_objections_and_main_argument_defeats_add_up() -> Test {
    for choice in ["revise", "escalate"] {
        let mut files = fixture();
        add_review(&mut files, &verdict(choice)?)?;
        let report = verify(&mut files)?;
        assert_eq!(row(&report, "add-gates-complete")?.outcome, Outcome::Fail);
        let argument = row(&report, "add-assurance-argument")?;
        assert_eq!(argument.outcome, Outcome::Fail);
        assert!(
            argument
                .reason
                .contains("unresolved challenges 1, declared 0")
        );

        // The same objection now defeats a main support link instead of
        // being rebutted. The critic's independent objection still counts.
        edit_argument(&mut files, choice == "escalate", |case| {
            *case.pointer_mut("/nodes/0/status").ok_or("status")? = json!("in_progress");
            *case.pointer_mut("/links/0").ok_or("support")? =
                json!({"id":"L1","kind":"supported_by","from":"G1","to":"Sn1","defeated":true});
            *case.pointer_mut("/links/3").ok_or("attack")? =
                json!({"id":"L4","kind":"challenges","from":"CSn1","to":"L1"});
            case.get_mut("links")
                .and_then(Value::as_array_mut)
                .ok_or("links")?
                .truncate(4);
            Ok(())
        })?;
        let report = verify(&mut files)?;
        let argument = row(&report, "add-assurance-argument")?;
        assert!(
            argument
                .reason
                .contains("unresolved challenges 2, declared 0"),
            "{argument:?}"
        );
        replace(&mut files, BUNDLE, "/gates/1/status", json!("unmet"))?;
        replace(
            &mut files,
            BUNDLE,
            "/trace_summary/unresolved_challenges",
            json!(2),
        )?;
        let report = verify(&mut files)?;
        assert_eq!(
            row(&report, "add-assurance-argument")?.outcome,
            Outcome::Unknown
        );
        assert_eq!(row(&report, "add-gates-complete")?.outcome, Outcome::Fail);
    }
    Ok(())
}

/// Verifies: AC-13-1
#[test]
fn blocking_remarks_need_protocol_closure() -> Test {
    let mut files = fixture();
    files.insert(
        "source.json".into(),
        include_bytes!("fixtures/review/source.json").to_vec(),
    );
    files.insert(
        "originals/draft-1.md".into(),
        include_bytes!("fixtures/review/draft.md").to_vec(),
    );
    let mut review: Value =
        serde_json::from_slice(include_bytes!("fixtures/review/review-r1.json"))?;
    for (actor, action, outcome) in [
        ("reviewer", json!("accept"), Outcome::Fail),
        (
            "reviewer",
            json!({"defer":{"to":"later","reason":"Await a change."}}),
            Outcome::Fail,
        ),
        (
            "editor",
            json!({"reject":{"reason":"Unentitled author rejection cannot dismiss a blocker."}}),
            Outcome::Fail,
        ),
        (
            "reviewer",
            json!({"reject":{"reason":"The example intentionally marks this cell blocked."}}),
            Outcome::Pass,
        ),
    ] {
        *review.pointer_mut("/dispositions/0/actor").ok_or("actor")? = json!(actor);
        *review
            .pointer_mut("/dispositions/0/action")
            .ok_or("action")? = action;
        add_review(&mut files, &review)?;
        let report = verify(&mut files)?;
        let gates = row(&report, "add-gates-complete")?;
        assert_eq!(gates.outcome, outcome, "{gates:?}");
        assert_eq!(
            row(&report, "add-assurance-argument")?.outcome,
            Outcome::Pass
        );
    }
    files.remove("source.json");
    assert_eq!(
        row(&verify(&mut files)?, "add-gates-complete")?.outcome,
        Outcome::Unknown
    );
    Ok(())
}

#[test]
fn bundle_byte_cap_precedes_json_admission() -> Test {
    let cap = critx_protocol::add::MAX_ADD_BUNDLE_BYTES;
    for len in [cap - 1, cap, cap + 1] {
        let mut files = fixture();
        let body = files.get_mut(BUNDLE).ok_or("bundle")?;
        body.resize(len, b' ');
        let result = evaluate(Purpose::Verify, &selection(&mut files)?, &files);
        if len <= cap {
            assert!(matches!(result, Err(e) if e.pointer == "/canonical"));
        } else {
            assert!(
                matches!(result, Err(e) if e.code == Code::Limit && e.pointer == "/limits/add/max_bundle_bytes")
            );
        }
    }
    Ok(())
}

#[test]
fn unlisted_graph_source_alone_keeps_freshness_unknown() -> Test {
    let mut files = fixture();
    let mut bundle = doc(&files, BUNDLE)?;
    bundle
        .pointer_mut("/gates/3/evidence")
        .and_then(Value::as_array_mut)
        .ok_or("impact")?
        .retain(|entry| entry.get("key") != Some(&json!(SOURCE)));
    files.insert(BUNDLE.into(), critx_wire::canonical_value_bytes(&bundle)?);
    files.remove(SOURCE);
    let report = verify(&mut files)?;
    assert_eq!(row(&report, "add-bundle-bindings")?.outcome, Outcome::Pass);
    assert_eq!(
        row(&report, "add-repo-graph-freshness")?.outcome,
        Outcome::Unknown
    );
    assert!(!report.complete());
    Ok(())
}

#[test]
fn unbound_notes_and_omitted_empty_arrays_follow_workflow() -> Test {
    let mut files = fixture();
    omit_forge(&mut files)?;
    let mut graph = doc(&files, GRAPH)?;
    let annotation = graph
        .pointer_mut("/annotations/0")
        .and_then(Value::as_object_mut)
        .ok_or("annotation")?;
    annotation.remove("bound_sha256");
    annotation.insert("status".into(), json!("unbound"));
    *graph
        .pointer_mut("/stats/fresh_annotations")
        .ok_or("fresh")? = json!(0);
    files.insert(GRAPH.into(), serde_json::to_vec(&graph)?);
    rebind(&mut files, GRAPH, "/repo_graph", "critx.repo-graph/1")?;
    assert!(verify(&mut files)?.complete());
    graph.as_object_mut().ok_or("graph")?.remove("annotations");
    files.insert(GRAPH.into(), serde_json::to_vec(&graph)?);
    rebind(&mut files, GRAPH, "/repo_graph", "critx.repo-graph/1")?;
    assert!(verify(&mut files)?.complete());
    Ok(())
}

#[test]
fn claim_first_depends_on_actual_support_in_the_root_case() -> Test {
    for set in [false, true] {
        let mut files = fixture();
        edit_argument(&mut files, set, |case| {
            *case.pointer_mut("/nodes/1/status").ok_or("solution")? = json!("planned");
            Ok(())
        })?;
        let report = verify(&mut files)?;
        let gates = row(&report, "add-gates-complete")?;
        assert_eq!(gates.outcome, Outcome::Fail, "{gates:?}");
        assert!(gates.reason.contains("CLAIM-FIRST"));
    }
    Ok(())
}
