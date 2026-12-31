//! A synthetic handoff and independent edits of its originals. No producer runs.
#[cfg(all(feature = "cli", feature = "mcp"))]
mod frontends;
mod support;

use critx_cert::{
    BindingViews, Bytes, Code, Examination, Limits, Obligation, Outcome, Purpose, Selection,
    ViewId, add_bundle::FORMAT, capabilities, examine, raw,
};
use serde_json::{Value, json};
use std::path::Path;
use support::{Files, binding, evaluate, seal};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const BUNDLE: &str = "bundle.json";
const CASE: &str = "argument/case.json";
const GRAPH: &str = "repo-graph.json";
const OVERLAY: &str = "overlay.json";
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

fn omit_overlay(files: &mut Files) -> Test {
    let mut bundle = doc(files, BUNDLE)?;
    bundle
        .as_object_mut()
        .ok_or("bundle")?
        .remove("repo_graph_overlay");
    bundle
        .pointer_mut("/gates/3/evidence")
        .and_then(Value::as_array_mut)
        .ok_or("impact")?
        .retain(|entry| entry.get("key") != Some(&json!(OVERLAY)));
    files.remove(OVERLAY);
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
    for (name, value) in [
        ("max_capture_bytes", 8 * MIB),
        ("max_capture_chunks", 32),
        ("max_observation_bytes", 64 * MIB),
        ("max_raw_bytes", 64 * MIB),
    ] {
        assert_eq!(
            caps.pointer(&format!("/limits/examination/add/{name}")),
            Some(&json!(value))
        );
    }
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
fn changed_source_or_stale_target_defeats_freshness() -> Test {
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
        files.insert(GRAPH.into(), critx_wire::canonical_value_bytes(&graph)?);
        rebind(&mut files, GRAPH, "/repo_graph", "critx.repo-graph/2")?;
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
    assert!(freshness.reason.contains("BindingMismatch"));
    assert_eq!(row(&report, "add-trace-closure")?.outcome, Outcome::Pass);
    for (key, path, value, field, format) in [
        (
            GRAPH,
            "/nodes/1/source/sha256",
            json!("0".repeat(64)),
            "/repo_graph",
            "critx.repo-graph/2",
        ),
        (
            OVERLAY,
            "/annotations/0/target_id",
            json!("absent"),
            "/repo_graph_overlay",
            "critx.repo-graph-overlay/1",
        ),
        (
            OVERLAY,
            "/annotations/0/bound_sha256",
            json!("0".repeat(64)),
            "/repo_graph_overlay",
            "critx.repo-graph-overlay/1",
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
        .insert(
            1,
            json!({"id":"R2","kind":"requirement","label":"A second target","symbols":[]}),
        );
    graph
        .get_mut("edges")
        .and_then(Value::as_array_mut)
        .ok_or("edges")?
        .extend([
            json!({"id":"e3","kind":"implements_requirement","from":"alarm","to":"R2"}),
            json!({"id":"e4","kind":"verifies_requirement","from":"alarm","to":"R1"}),
        ]);
    files.insert(GRAPH.into(), critx_wire::canonical_value_bytes(&graph)?);
    rebind(&mut files, GRAPH, "/repo_graph", "critx.repo-graph/2")?;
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
    // Matching counts cannot close a graph with an uncovered requirement.
    assert_eq!(
        row(&verify(&mut files)?, "add-trace-closure")?.outcome,
        Outcome::Fail
    );
    replace(
        &mut files,
        BUNDLE,
        "/trace_summary/verified_count",
        json!(2),
    )?;
    replace(&mut files, BUNDLE, "/gates/3/status", json!("pass"))?;
    assert_eq!(
        row(&verify(&mut files)?, "add-trace-closure")?.outcome,
        Outcome::Fail
    );
    Ok(())
}

/// Verifies: AC-13-1
#[test]
fn a_closed_graph_does_not_validate_false_declared_counts() -> Test {
    for (field, count) in [
        ("requirements_total", 2),
        ("implemented_count", 0),
        ("verified_count", 0),
        ("stale_overlay_notes", 1),
    ] {
        let mut files = fixture();
        // Keep the summary admissible and test its truth independently of gate status.
        replace(&mut files, BUNDLE, "/gates/3/status", json!("unmet"))?;
        replace(
            &mut files,
            BUNDLE,
            &format!("/trace_summary/{field}"),
            json!(count),
        )?;
        let report = verify(&mut files)?;
        assert_eq!(
            row(&report, "add-trace-closure")?.outcome,
            Outcome::Fail,
            "{field}"
        );
        if field == "stale_overlay_notes" {
            assert_eq!(freshness(&report)?, Outcome::Fail);
        }
    }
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
            let mut partial = files.clone();
            let selected = selection(&mut partial)?;
            partial.remove(CASE);
            let report = evaluate(Purpose::Verify, &selected, &partial)?;
            let argument = row(&report, "add-assurance-argument")?;
            assert_eq!(argument.outcome, Outcome::Unknown);
            assert!(argument.reason.contains("at least 0"));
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
    let mut invalid_lock = fixture();
    invalid_lock.insert(LOCK.into(), b"{".to_vec());
    rebind(&mut invalid_lock, LOCK, "/guidelines_lock", "bytes")?;
    assert_eq!(
        row(&verify(&mut invalid_lock)?, "add-policy-lock")?.outcome,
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

/// Verifies: AC-13-1
#[test]
fn sealed_nested_documents_spend_one_budget() -> Test {
    let mut files = fixture();
    use_set(&mut files)?;
    let nested = raw(&binding("boundary.txt", bytes(&files, CHECK)?, "bytes"));
    let manifest = critx_wire::inventory_bytes(&[nested], &Limits::default())?;
    add_infra(&mut files, "checks/infra.json", &manifest)?;
    add_review(&mut files, &verdict("approve")?)?;
    // Separate the two-pass review cost from the smaller physical delivery.
    files
        .get_mut("review.json")
        .ok_or("review")?
        .resize(32 * 1024, b' ');
    rebind(
        &mut files,
        "review.json",
        "/reviews/0",
        "critx.critic-verdict/1",
    )?;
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
    let mut through_review = None;
    for key in [
        "inventory.json",
        BUNDLE,
        GRAPH,
        OVERLAY,
        "checks/infra.json",
        "checks/infra.json", // Budget measurement and Wire inventory admission
        LOCK,
        "review.json",
        "review.json", // Budget measurement and Protocol verdict admission
        CASE,
        "set.json",
    ] {
        let body = bytes(&files, key)?;
        critx_wire::parse_bounded_json_with_budget(body, limits.json, &mut remaining)?;
        if key != "inventory.json" {
            total += body.len() as u64;
        }
        if key == "review.json" {
            through_review = Some((limits.json.max_nodes - remaining, total));
        }
    }
    let (review_nodes, review_bytes) = through_review.ok_or("review")?;
    let mut short = limits;
    short.json.max_nodes = review_nodes - 1;
    assert!(
        matches!(inspect(&short), Err(e) if e.code == Code::Limit && e.pointer == "/limits/json/max_nodes")
    );
    short = limits;
    short.artifacts.max_total_bytes = review_bytes - 1;
    assert!(
        matches!(inspect(&short), Err(e) if e.code == Code::Limit && e.pointer == "/limits/artifacts/max_total_bytes" && e.key.as_ref().map(critx_cert::Key::as_str)==Some("review.json"))
    );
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
fn cli_inline_and_rooted_mcp_match_the_library() -> Test {
    use frontends::{command, server};
    let temp = support::Scratch::new("add");
    let root = temp.0.canonicalize()?;
    for (exit, mut files, raw_key) in [
        (0, fixture(), None),
        (1, fixture(), None),
        (2, fixture(), None),
        {
            let (capture, key) = capture(|_| {})?;
            (0, capture, Some(key))
        },
    ] {
        match exit {
            1 => defer(&mut files)?,
            2 => {
                replace(
                    &mut files,
                    OVERLAY,
                    "/annotations/0/citations/0/byte_offset",
                    json!(u64::MAX),
                )?;
                rebind(
                    &mut files,
                    OVERLAY,
                    "/repo_graph_overlay",
                    "critx.repo-graph-overlay/1",
                )?;
            }
            _ => {}
        }
        let selected = if let Some(key) = raw_key {
            transported(&mut files, &key)?
        } else {
            selection(&mut files)?
        };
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
            let rooted = json!({"operation":op,"entry":BUNDLE,
                "options":{"reader":FORMAT,"input":"inventory.json"}});
            let answers = server(
                &["--root", root.to_str().ok_or("root")?],
                &[("critx_cert_evaluate", rooted)],
            );
            let answer = answers.first().ok_or("rooted MCP reply")?;
            assert_eq!(answer.is_error, exit == 2);
            assert_eq!(answer.record, output);
            if exit == 2 {
                let error = evaluate(purpose, &selected, &files)
                    .err()
                    .ok_or("expected refusal")?;
                assert_eq!(error.code, Code::InvalidRelationship);
                assert_eq!(error.pointer, "/annotations/0/citations/0/byte_offset");
                assert_eq!(error.next, critx_wire::Action::FixInput);
                assert_eq!(
                    error.key.as_ref().map(critx_cert::Key::as_str),
                    Some(OVERLAY)
                );
            } else {
                let report = evaluate(purpose, &selected, &files)?;
                assert_eq!(report.canonical_bytes()?, output);
                assert_eq!(report.complete(), exit == 0);
            }
        }
    }
    Ok(())
}

#[test]
fn freshness_needs_the_selected_overlay_and_all_listed_source_bodies() -> Test {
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
    files.remove(OVERLAY);
    let changed = verify(&mut files)?;
    assert_eq!(
        row(&changed, "add-repo-graph-freshness")?.outcome,
        Outcome::Fail
    );
    let mut files = fixture();
    omit_overlay(&mut files)?;
    assert!(verify(&mut files)?.complete());
    replace(&mut files, BUNDLE, "/gates/3/status", json!("unmet"))?;
    replace(
        &mut files,
        BUNDLE,
        "/trace_summary/stale_overlay_notes",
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
        let mut partial = files.clone();
        partial.remove(name);
        let missing_inventory = evaluate(Purpose::Verify, &selected, &partial)?;
        assert_eq!(
            row(&missing_inventory, "add-bundle-bindings")?.outcome,
            Outcome::Unknown
        );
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
        rebind(&mut files, GRAPH, "/repo_graph", "critx.repo-graph/2")?;
        assert!(verify(&mut files).is_err(), "{path}={value}");
    }
    Ok(())
}

/// Verifies: AC-13-1
#[test]
fn graph_and_overlay_are_closed_canonical_records() -> Test {
    for (key, path, value, field, format) in [
        (
            GRAPH,
            "/nodes/1/source",
            Value::Null,
            "/repo_graph",
            "critx.repo-graph/2",
        ),
        (
            GRAPH,
            "/nodes/3/source/sha256",
            json!("1".repeat(64)),
            "/repo_graph",
            "critx.repo-graph/2",
        ),
        (
            GRAPH,
            "/format",
            json!("critx.repo-graph/1"),
            "/repo_graph",
            "critx.repo-graph/2",
        ),
        (
            OVERLAY,
            "/workspace_id",
            json!("other"),
            "/repo_graph_overlay",
            "critx.repo-graph-overlay/1",
        ),
        (
            OVERLAY,
            "/inputs/0/key",
            json!("missing"),
            "/repo_graph_overlay",
            "critx.repo-graph-overlay/1",
        ),
        (
            OVERLAY,
            "/annotations/0/bound_sha256",
            json!(format!("sha256:{}", "1".repeat(64))),
            "/repo_graph_overlay",
            "critx.repo-graph-overlay/1",
        ),
    ] {
        let mut files = fixture();
        replace(&mut files, key, path, value)?;
        rebind(&mut files, key, field, format)?;
        assert!(
            matches!(evaluate(Purpose::Verify, &selection(&mut files)?, &files), Err(e) if e.key.as_ref().map(critx_cert::Key::as_str)==Some(key)),
            "{path}"
        );
    }
    for (key, field, format) in [
        (GRAPH, "/repo_graph", "critx.repo-graph/2"),
        (OVERLAY, "/repo_graph_overlay", "critx.repo-graph-overlay/1"),
    ] {
        let mut files = fixture();
        files.get_mut(key).ok_or("key")?.push(b'\n');
        rebind(&mut files, key, field, format)?;
        assert!(
            matches!(evaluate(Purpose::Verify, &selection(&mut files)?, &files), Err(e) if e.pointer=="/canonical")
        );
    }
    let mut files = fixture();
    let mut old = selection(&mut files)?;
    old.subjects.first_mut().ok_or("bundle")?.format = "critx.add-bundle/1".into();
    assert!(
        matches!(evaluate(Purpose::Verify, &old, &files), Err(e) if e.code == Code::UnsupportedFormat)
    );
    replace(&mut files, BUNDLE, "/format", json!("critx.add-bundle/1"))?;
    assert!(
        matches!(evaluate(Purpose::Verify, &selection(&mut files)?, &files),Err(e) if e.code==Code::UnsupportedFormat)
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

fn clean_review(files: &mut Files, key: &str) -> Test<Value> {
    let mut review: Value =
        serde_json::from_slice(include_bytes!("fixtures/review/review-r1.json"))?;
    let pin = Bytes::of(support::key(key), bytes(files, key)?);
    let source = critx_wire::inventory_bytes(std::slice::from_ref(&pin), &Limits::default())?;
    let inventory = binding("source.json", &source, critx_wire::INVENTORY_FORMAT);
    files.insert("source.json".into(), source);
    for field in [
        "dispositions",
        "remarks",
        "comments",
        "observations",
        "waivers",
    ] {
        *review.get_mut(field).ok_or("review")? = json!([]);
    }
    *review.pointer_mut("/origins/0/source").ok_or("origin")? = json!(inventory);
    *review.pointer_mut("/scope/subjects").ok_or("scope")? = json!([key]);
    *review.get_mut("subjects").ok_or("subjects")? = json!([{"path":key,"original":pin}]);
    *review.get_mut("units").ok_or("units")? = json!([{
        "id":"file","subject":key,"consequential":true,"item_sha256":pin.sha256,
        "anchor":{"document":key,"revision":pin,"target":{"kind":"span","span":{"start":0,"end":pin.byte_len}}}
    }]);
    *review.get_mut("judgements").ok_or("judgements")? = json!([{
        "unit":"file","origin":"draft-review","revision":pin,"item_sha256":pin.sha256,
        "verdict":"clean","remarks":[]
    }]);
    Ok(review)
}

fn without_challenge(set: bool) -> Test<Files> {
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
    Ok(files)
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
        let mut files = without_challenge(set)?;
        let report = verify(&mut files)?;
        let gates = row(&report, "add-gates-complete")?;
        assert_eq!(gates.outcome, Outcome::Fail);
        assert!(gates.reason.contains("CHALLENGE"));
        assert_eq!(report.options.get("challenge_basis"), Some(&json!("none")));
    }
    Ok(())
}

/// Verifies: AC-13-1
#[test]
fn a_review_can_replace_a_gsn_challenge_only_for_a_bound_subject() -> Test {
    for set in [false, true] {
        let mut files = without_challenge(set)?;
        add_review(&mut files, &verdict("approve")?)?;
        let unrelated = verify(&mut files)?;
        assert_eq!(
            row(&unrelated, "add-gates-complete")?.outcome,
            Outcome::Fail
        );
        assert_eq!(
            unrelated.options.get("challenge_basis"),
            Some(&json!("none"))
        );
        assert_eq!(unrelated.options.get("supplied_reviews"), Some(&json!(1)));
        let selected = selection(&mut files)?;
        files.remove("review.json");
        let unavailable = evaluate(Purpose::Verify, &selected, &files)?;
        assert_eq!(
            row(&unavailable, "add-gates-complete")?.outcome,
            Outcome::Unknown
        );
        assert_eq!(
            row(&unavailable, "add-assurance-argument")?.outcome,
            Outcome::Unknown
        );

        // A complete review of identical bytes at a different key is unrelated.
        files.insert("repo/draft.md".into(), bytes(&files, SOURCE)?.to_vec());
        let unrelated = clean_review(&mut files, "repo/draft.md")?;
        add_review(&mut files, &unrelated)?;
        let report = verify(&mut files)?;
        assert_eq!(row(&report, "add-gates-complete")?.outcome, Outcome::Fail);
        assert_eq!(report.options.get("challenge_basis"), Some(&json!("none")));

        let mut review = clean_review(&mut files, SOURCE)?;
        add_review(&mut files, &review)?;
        let approved = verify(&mut files)?;
        assert!(
            approved.complete(),
            "{:?}",
            row(&approved, "add-gates-complete")?.reason
        );
        assert_eq!(
            approved.options.get("challenge_basis"),
            Some(&json!("review_backed"))
        );
        let original = files.remove("source.json").ok_or("source")?;
        let missing = verify(&mut files)?;
        assert_eq!(
            row(&missing, "add-gates-complete")?.outcome,
            Outcome::Unknown
        );
        assert_eq!(missing.options.get("challenge_basis"), Some(&json!("none")));
        files.insert("source.json".into(), original);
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
fn critic_approval_needs_a_handoff_plan_and_its_recorded_run() -> Test {
    let mut files = fixture();
    let lifecycle = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lifecycle");
    for name in [
        "plan.json",
        "plan-r1.json",
        "tool.toml",
        "policy.json",
        "family-map.json",
        "guidelines.lock",
        "critic-inputs.json",
        "critic-run.json",
        "native.json",
        "answer.json",
    ] {
        files.insert(name.into(), std::fs::read(lifecycle.join(name))?);
    }
    files.insert("repo/src/lib.rs".into(), b"A".to_vec());
    add_review(&mut files, &verdict("approve")?)?;
    assert_eq!(
        verify(&mut files)?.options.get("challenge_basis"),
        Some(&json!("gsn_only"))
    );
    let pin = Bytes::of(support::key("plan.json"), bytes(&files, "plan.json")?);
    replace(&mut files, BUNDLE, "/gates/0/evidence", json!([pin]))?;
    let approved = verify(&mut files)?;
    assert_eq!(
        approved.options.get("challenge_basis"),
        Some(&json!("review_backed")),
        "{:?}",
        row(&approved, "add-gates-complete")?.reason
    );
    assert!(approved.complete());
    files.remove("critic-run.json");
    let missing = verify(&mut files)?;
    assert_eq!(
        missing.options.get("challenge_basis"),
        Some(&json!("gsn_only"))
    );
    assert!(!missing.complete());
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
    linked_blockers(&mut files, &review)?;
    let selected = selection(&mut files)?;
    files.remove("source.json");
    let unavailable = evaluate(Purpose::Verify, &selected, &files)?;
    assert_eq!(
        row(&unavailable, "add-gates-complete")?.outcome,
        Outcome::Unknown
    );
    assert_eq!(
        row(&verify(&mut files)?, "add-gates-complete")?.outcome,
        Outcome::Unknown
    );
    Ok(())
}

// Two review origins can share the same source. Only an identical issue can
// inherit the earlier rejection, even when both were raised by the same actor.
fn linked_blockers(files: &mut Files, saved: &Value) -> Test {
    let mut review = saved.clone();
    let mut origin = review.pointer("/origins/0").ok_or("origin")?.clone();
    *origin.get_mut("id").ok_or("id")? = json!("prior-review");
    *origin.get_mut("run_id").ok_or("run")? = json!("run-2");
    review
        .get_mut("origins")
        .and_then(Value::as_array_mut)
        .ok_or("origins")?
        .insert(0, origin);
    let mut remark = review.pointer("/remarks/0").ok_or("remark")?.clone();
    *remark.get_mut("id").ok_or("id")? = json!("follow-up");
    *remark.get_mut("origin").ok_or("origin")? = json!("prior-review");
    review
        .get_mut("remarks")
        .and_then(Value::as_array_mut)
        .ok_or("remarks")?
        .push(remark);
    review
        .get_mut("dispositions")
        .and_then(Value::as_array_mut)
        .ok_or("dispositions")?
        .push(json!({
            "id":"resolve", "actor":"reviewer", "remark":"follow-up",
            "action":{"resolve":{"reason":"Same issue","support":{"disposition":"agree"}}}
        }));
    add_review(files, &review)?;
    assert_eq!(
        row(&verify(files)?, "add-gates-complete")?.outcome,
        Outcome::Pass
    );
    for (key, value) in [
        ("text", json!("A separate issue.")),
        ("kind", json!("concern")),
        ("criterion", json!("available")),
        (
            "anchor",
            review.pointer("/units/1/anchor").ok_or("anchor")?.clone(),
        ),
    ] {
        let mut changed = review.clone();
        changed
            .pointer_mut("/remarks/1")
            .and_then(Value::as_object_mut)
            .ok_or("remark")?
            .insert(key.into(), value);
        add_review(files, &changed)?;
        let report = verify(files)?;
        let gates = row(&report, "add-gates-complete")?;
        assert_eq!(gates.outcome, Outcome::Fail, "{key}");
        assert!(gates.reason.contains("1 blocked"), "{key}: {gates:?}");
    }
    add_review(files, saved)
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
fn impact_evidence_must_include_every_original_even_when_a_body_is_missing() -> Test {
    for key in [GRAPH, OVERLAY, SOURCE, CHECK] {
        let mut files = fixture();
        remove_impact_pin(&mut files, key)?;
        let report = verify(&mut files)?;
        assert_eq!(row(&report, "add-bundle-bindings")?.outcome, Outcome::Pass);
        assert_eq!(
            row(&report, "add-repo-graph-freshness")?.outcome,
            Outcome::Fail
        );
        files.remove(SOURCE);
        assert_eq!(
            row(&verify(&mut files)?, "add-repo-graph-freshness")?.outcome,
            Outcome::Fail
        );
    }
    Ok(())
}

fn remove_impact_pin(files: &mut Files, key: &str) -> Test {
    let mut bundle = doc(files, BUNDLE)?;
    bundle
        .pointer_mut("/gates/3/evidence")
        .and_then(Value::as_array_mut)
        .ok_or("impact")?
        .retain(|entry| entry.get("key") != Some(&json!(key)));
    files.insert(BUNDLE.into(), critx_wire::canonical_value_bytes(&bundle)?);
    Ok(())
}

fn seal_overlay(files: &mut Files, overlay: &Value) -> Test {
    files.insert(OVERLAY.into(), critx_wire::canonical_value_bytes(overlay)?);
    rebind(
        files,
        OVERLAY,
        "/repo_graph_overlay",
        "critx.repo-graph-overlay/1",
    )
}

#[test]
fn unbound_notes_are_commentary_and_a_build_target_edit_stales_a_bound_note() -> Test {
    let mut files = fixture();
    let mut overlay = doc(&files, OVERLAY)?;
    let note = overlay
        .pointer_mut("/annotations/0")
        .and_then(Value::as_object_mut)
        .ok_or("note")?;
    note.remove("bound_sha256");
    note.insert("target_id".into(), json!("target"));
    seal_overlay(&mut files, &overlay)?;
    assert!(verify(&mut files)?.complete());
    let graph = doc(&files, GRAPH)?;
    let hash = critx_wire::sha256_hex(&critx_wire::canonical_value_bytes(
        graph.pointer("/targets/0").ok_or("target")?,
    )?);
    overlay
        .pointer_mut("/annotations/0")
        .and_then(Value::as_object_mut)
        .ok_or("note")?
        .insert("bound_sha256".into(), json!(hash));
    seal_overlay(&mut files, &overlay)?;
    assert!(verify(&mut files)?.complete());
    replace(&mut files, GRAPH, "/targets/0/profile", json!("release"))?;
    rebind(&mut files, GRAPH, "/repo_graph", "critx.repo-graph/2")?;
    let result = verify(&mut files)?;
    let fresh = row(&result, "add-repo-graph-freshness")?;
    assert_eq!(fresh.outcome, Outcome::Fail);
    assert!(fresh.reason.contains("1 stale overlay notes, declared 0"));
    assert_eq!(row(&result, "add-trace-closure")?.outcome, Outcome::Fail);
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

fn citations(files: &mut Files, spans: Value) -> Test {
    let mut overlay = doc(files, OVERLAY)?;
    *overlay
        .pointer_mut("/annotations/0/citations")
        .ok_or("citations")? = spans;
    seal_overlay(files, &overlay)
}

const CHUNK: usize = 256 * 1024;
const MIB: usize = 1024 * 1024;
const CAPTURE: &str = "critx.context.capture/1";
const OBSERVATION: &str = "critx.context.observation-source/1";
const PI_JSONL: &str = "critx.context.pi-jsonl/1";

/// Keep the raw pin in the inventory even when the carrier omits its body.
fn capture(edit: impl FnOnce(&mut Value)) -> Test<(Files, String)> {
    capture_bytes(|m| {
        edit(m);
        Ok(critx_wire::canonical_value_bytes(m)?)
    })
}

fn capture_bytes(encode: impl FnOnce(&mut Value) -> Test<Vec<u8>>) -> Test<(Files, String)> {
    let mut files = fixture();
    let left = vec![b'a'; CHUNK];
    let right = vec![b'b'; CHUNK];
    let raw_bytes = [left.as_slice(), right.as_slice(), left.as_slice()].concat();
    let a = critx_wire::sha256_hex(&left);
    let b = critx_wire::sha256_hex(&right);
    let mut manifest = json!({
        "format":CAPTURE,
        "origin":{"installation":"synthetic","subject":{"kind":"session","id":"example"}},
        "bytes":raw_bytes.len(), "raw_sha256":critx_wire::sha256_hex(&raw_bytes), "messages":1,
        "chunks":[{"id":a,"bytes":CHUNK},{"id":b,"bytes":CHUNK},{"id":a,"bytes":CHUNK}]
    });
    let body = encode(&mut manifest)?;
    let prefix = format!("captures/{}", critx_wire::sha256_hex(&body));
    let source = format!("{prefix}/raw");
    files.insert(format!("{prefix}/manifest"), body);
    files.insert(format!("{prefix}/chunks/{a}"), left);
    files.insert(format!("{prefix}/chunks/{b}"), right);
    files.insert(source.clone(), raw_bytes);
    citations(
        &mut files,
        json!([
            {"source_key":source,"byte_offset":CHUNK-2,"byte_len":4,"sha256":critx_wire::sha256_hex(b"aabb")},
            {"source_key":source,"byte_offset":3*CHUNK-1,"byte_len":1,"sha256":critx_wire::sha256_hex(b"a")}
        ]),
    )?;
    bind_captures(&mut files, &[])?;
    Ok((files, source))
}

fn bind_captures(files: &mut Files, omitted: &[Bytes]) -> Test {
    let mut bundle = doc(files, BUNDLE)?;
    let evidence = bundle
        .pointer_mut("/gates/3/evidence")
        .and_then(Value::as_array_mut)
        .ok_or("impact")?;
    evidence.extend(
        files
            .iter()
            .filter(|(k, _)| k.starts_with("captures/"))
            .map(|(key, body)| json!(raw(&binding(key, body, "bytes")))),
    );
    evidence.extend(omitted.iter().map(|pin| json!(pin)));
    evidence.sort_by(|l, r| {
        l.get("key")
            .and_then(Value::as_str)
            .cmp(&r.get("key").and_then(Value::as_str))
    });
    files.insert(BUNDLE.into(), critx_wire::canonical_value_bytes(&bundle)?);
    Ok(())
}

/// One stored chunk per stream. Only the raw pin survives in the handoff and inventory.
fn repeated_captures(streams: &[(&str, usize)]) -> Test<(Files, Selection)> {
    let mut files = fixture();
    let mut pins = Vec::new();
    for &(format, size) in streams {
        let chunk = vec![b'a'; size.min(CHUNK)];
        assert_eq!(size % chunk.len(), 0);
        let id = critx_wire::sha256_hex(&chunk);
        let chunks = vec![json!({"id":id,"bytes":chunk.len()}); size / chunk.len()];
        let digest = critx_wire::sha256_hex(&vec![b'a'; size]);
        let body = critx_wire::canonical_value_bytes(&json!({
            "format":format,
            "origin":{"installation":"synthetic","subject":{"kind":"session","id":"example"}},
            "bytes":size, "raw_sha256":digest, "messages":usize::from(format == CAPTURE),
            "chunks":chunks
        }))?;
        let prefix = format!("captures/{}", critx_wire::sha256_hex(&body));
        files.insert(format!("{prefix}/manifest"), body);
        files.insert(format!("{prefix}/chunks/{id}"), chunk);
        pins.push(Bytes {
            key: support::key(&format!("{prefix}/raw")),
            byte_len: size as u64,
            sha256: digest,
        });
    }
    pins.sort_by(|a, b| a.key.cmp(&b.key));
    let spans = pins
        .iter()
        .map(|pin| {
            json!({
                "source_key":pin.key, "byte_offset":pin.byte_len-1,
                "byte_len":1, "sha256":critx_wire::sha256_hex(b"a")
            })
        })
        .collect();
    citations(&mut files, Value::Array(spans))?;
    bind_captures(&mut files, &pins)?;
    files.remove("inventory.json");
    pins.extend(
        files
            .iter()
            .map(|(key, body)| Bytes::of(support::key(key), body)),
    );
    let inventory = critx_wire::inventory_bytes(&pins, &Limits::default())?;
    let selected = Selection {
        subjects: vec![binding(BUNDLE, bytes(&files, BUNDLE)?, FORMAT)],
        inventory: Some(binding(
            "inventory.json",
            &inventory,
            critx_wire::INVENTORY_FORMAT,
        )),
        ..Selection::default()
    };
    files.insert("inventory.json".into(), inventory);
    Ok((files, selected))
}

fn transported(files: &mut Files, source: &str) -> Test<Selection> {
    let selected = selection(files)?;
    files.remove(source).ok_or("raw stream")?;
    Ok(selected)
}

fn freshness(report: &Examination) -> Test<Outcome> {
    Ok(row(report, "add-repo-graph-freshness")?.outcome)
}

/// Verifies: AC-13-2
#[test]
fn captures_cross_chunk_boundaries_reuse_chunks_and_end_at_eof() -> Test {
    let (mut files, source) = capture(|_| {})?;
    let direct = verify(&mut files)?;
    assert!(direct.complete());
    let selected = transported(&mut files, &source)?;
    let rebuilt = evaluate(Purpose::Verify, &selected, &files)?;
    assert_eq!(rebuilt.canonical_bytes()?, direct.canonical_bytes()?);
    let spans = rebuilt
        .options
        .get("graph_citations")
        .and_then(Value::as_array)
        .ok_or("spans")?;
    assert_eq!(spans.len(), 2);
    for span in spans {
        assert_eq!(span.get("outcome"), Some(&json!("pass")));
        assert_eq!(span.get("source_key"), Some(&json!(source)));
    }
    let missing: Vec<_> = files
        .keys()
        .filter(|k| k.starts_with("captures/"))
        .cloned()
        .collect();
    for key in missing {
        let mut partial = files.clone();
        partial.remove(&key);
        let report = evaluate(Purpose::Verify, &selected, &partial)?;
        assert_eq!(freshness(&report)?, Outcome::Unknown);
        assert_eq!(
            row(&report, "add-bundle-bindings")?.outcome,
            Outcome::Unknown
        );
        files.get_mut(&key).ok_or("transport")?.push(0);
        let report = evaluate(Purpose::Verify, &selected, &files)?;
        assert_eq!(freshness(&report)?, Outcome::Fail);
        files.get_mut(&key).ok_or("transport")?.pop();
    }
    Ok(())
}

/// Verifies: AC-13-2
#[test]
fn resealed_capture_pins_cannot_replace_the_original() -> Test {
    for suffix in ["/manifest", "/chunks/", "/raw"] {
        let (mut files, source) = capture(|_| {})?;
        let key = files
            .keys()
            .find(|k| k.contains(suffix))
            .ok_or("member")?
            .clone();
        *files
            .get_mut(&key)
            .and_then(|b| b.first_mut())
            .ok_or("byte")? = b'x';
        rebind(&mut files, &key, "", "bytes")?;
        let selected = transported(&mut files, &source)?;
        let result = evaluate(Purpose::Verify, &selected, &files)?;
        assert_eq!(freshness(&result)?, Outcome::Fail, "{suffix}");
    }
    for (path, value) in [
        ("/raw_sha256", json!("0".repeat(64))),
        ("/chunks/1/id", json!("0".repeat(64))),
    ] {
        let (mut files, source) = capture(|m| {
            if let Some(field) = m.pointer_mut(path) {
                *field = value;
            }
        })?;
        let selected = transported(&mut files, &source)?;
        assert_eq!(
            freshness(&evaluate(Purpose::Verify, &selected, &files)?)?,
            Outcome::Fail
        );
    }
    let (mut files, source) = capture(|m| {
        if let Some(chunks) = m.get_mut("chunks").and_then(Value::as_array_mut) {
            chunks.swap(0, 1);
        }
    })?;
    let selected = transported(&mut files, &source)?;
    assert_eq!(
        freshness(&evaluate(Purpose::Verify, &selected, &files)?)?,
        Outcome::Fail
    );
    Ok(())
}

/// Verifies: AC-13-2
#[test]
fn capture_manifest_limits_and_shape_refuse_before_allocation() -> Test {
    for (manifest, code) in [
        (json!({}), Code::MalformedInput),
        (json!({"format":1}), Code::MalformedInput),
        (
            json!({"format":"critx.context.capture/2","extra_v2_field":true}),
            Code::UnsupportedFormat,
        ),
    ] {
        let (mut files, source) = capture(|m| *m = manifest)?;
        let selected = transported(&mut files, &source)?;
        let error = evaluate(Purpose::Verify, &selected, &files)
            .err()
            .ok_or("format")?;
        assert_eq!(error.code, code);
        assert_eq!(error.pointer, "/format");
        assert!(error.key.is_some_and(|k| k.as_str().ends_with("/manifest")));
    }
    for (path, value, code) in [
        ("/format", json!("other"), Code::UnsupportedFormat),
        ("/origin", json!([]), Code::MalformedInput),
        (
            "/origin/subject",
            json!(["session", "example"]),
            Code::MalformedInput,
        ),
        ("/origin/subject/kind", json!("path"), Code::MalformedInput),
        (
            "/origin/installation",
            json!("../session"),
            Code::MalformedInput,
        ),
        ("/origin/subject/id", json!(""), Code::MalformedInput),
        ("/messages", json!(0), Code::MalformedInput),
        ("/messages", json!(10001), Code::Limit),
        ("/chunks", json!([]), Code::MalformedInput),
        ("/chunks/0", json!([]), Code::MalformedInput),
        ("/chunks/0/id", json!("not-a-digest"), Code::MalformedInput),
        ("/chunks/0/bytes", json!(0), Code::InvalidRelationship),
        ("/chunks/0/bytes", json!(CHUNK + 1), Code::Limit),
        ("/bytes", json!(0), Code::MalformedInput),
        ("/bytes", json!(3 * CHUNK - 1), Code::InvalidRelationship),
        ("/bytes", json!(3 * CHUNK + 1), Code::InvalidRelationship),
        ("/bytes", json!(64 * 1024 * 1024 + 1), Code::Limit),
    ] {
        let (mut files, source) = capture(|m| {
            if let Some(field) = m.pointer_mut(path) {
                *field = value;
            }
        })?;
        let selected = transported(&mut files, &source)?;
        let error = evaluate(Purpose::Verify, &selected, &files)
            .err()
            .ok_or("accepted manifest")?;
        assert_eq!(error.code, code, "{path}");
        assert!(error.key.is_some_and(|k| k.as_str().ends_with("/manifest")));
    }
    let (mut files, source) = capture(|m| {
        if let Some(count) = m.get_mut("messages") {
            *count = json!(10000);
        }
    })?;
    let selected = transported(&mut files, &source)?;
    assert!(evaluate(Purpose::Verify, &selected, &files)?.complete());
    Ok(())
}

/// Verifies: AC-13-2
#[test]
fn capture_formats_bound_messages_bytes_and_chunk_counts() -> Test {
    for (format, ceiling, parameter) in [
        (CAPTURE, 8 * MIB, "max_capture_bytes"),
        (OBSERVATION, 64 * MIB, "max_observation_bytes"),
        (PI_JSONL, 64 * MIB, "max_observation_bytes"),
    ] {
        let (files, selected) = repeated_captures(&[(format, ceiling)])?;
        assert!(evaluate(Purpose::Verify, &selected, &files)?.complete());
        let messages = usize::from(format == CAPTURE);
        for (count, size, chunks, code, pointer) in [
            (
                messages,
                ceiling + 1,
                3,
                Code::Limit,
                format!("/limits/add/{parameter}"),
            ),
            (1 - messages, 3, 3, Code::MalformedInput, "/messages".into()),
            if format == CAPTURE {
                (
                    messages,
                    33,
                    33,
                    Code::Limit,
                    "/limits/add/max_capture_chunks".into(),
                )
            } else {
                // Three one-byte chunks sum to three, but an observation needs exactly one.
                (messages, 3, 3, Code::InvalidRelationship, "/chunks".into())
            },
        ] {
            let (mut files, source) = capture(|m| {
                let chunk = json!({"id":critx_wire::sha256_hex(b"a"),"bytes":1});
                *m = json!({
                    "format":format, "origin":m.get("origin"), "messages":count,
                    "bytes":size, "raw_sha256":m.get("raw_sha256"), "chunks":vec![chunk; chunks]
                });
            })?;
            let selected = transported(&mut files, &source)?;
            let error = evaluate(Purpose::Verify, &selected, &files)
                .err()
                .ok_or("admitted manifest")?;
            assert_eq!(error.code, code, "{format}");
            assert_eq!(error.pointer, pointer, "{format}");
        }
    }
    Ok(())
}

/// Verifies: AC-13-2
#[test]
fn reconstruction_budget_spans_all_cited_captures() -> Test {
    let mut streams = vec![(OBSERVATION, 32 * MIB), (PI_JSONL, 32 * MIB)];
    let (files, selected) = repeated_captures(&streams)?;
    assert!(evaluate(Purpose::Verify, &selected, &files)?.complete());
    streams.push((CAPTURE, 1));
    let (files, selected) = repeated_captures(&streams)?;
    let error = evaluate(Purpose::Verify, &selected, &files)
        .err()
        .ok_or("aggregate overflow")?;
    assert_eq!(error.code, Code::Limit);
    assert_eq!(error.pointer, "/limits/add/max_raw_bytes");
    assert_eq!(error.node_pointer.as_deref(), Some("/bytes"));
    let last = files
        .keys()
        .rfind(|k| k.ends_with("/manifest"))
        .ok_or("manifest")?;
    assert_eq!(
        error.key.as_ref().map(critx_cert::Key::as_str),
        Some(last.as_str())
    );
    Ok(())
}

/// Verifies: AC-13-2
#[test]
fn reconstruction_reserves_space_for_matched_originals() -> Test {
    let (mut files, source) = capture(|_| {})?;
    let raw_bytes = bytes(&files, &source)?.len() as u64;
    let selected = transported(&mut files, &source)?;
    let inspect = |limits: &Limits| {
        let views = BindingViews {
            sets: [(ViewId::Delivery, support::set(&files))].into(),
            ..BindingViews::default()
        };
        examine(Purpose::Verify, &selected, views, limits)
    };
    // Wire can reject the raw inventory pin before CERT reads its manifest.
    let mut limits = Limits::default();
    limits.artifacts.max_file_bytes = raw_bytes - 1;
    let error = inspect(&limits).err().ok_or("file limit")?;
    assert_eq!(error.code, Code::Limit);
    assert_eq!(error.pointer, "/limits/artifacts/max_file_bytes");
    assert_eq!(
        error.key.as_ref().map(critx_cert::Key::as_str),
        Some(source.as_str())
    );

    // Admit the inventory, then leave exactly enough for the matched bodies and
    // the raw buffer after decoding the bundle, graph, overlay and manifest.
    let mut total = raw_bytes;
    for (key, body) in &files {
        if key != "inventory.json" {
            total += body.len() as u64;
        }
        if matches!(key.as_str(), BUNDLE | GRAPH | OVERLAY) || key.ends_with("/manifest") {
            total += body.len() as u64;
        }
    }
    limits.artifacts.max_file_bytes = raw_bytes;
    limits.artifacts.max_total_bytes = total;
    assert!(inspect(&limits)?.complete());
    limits.artifacts.max_total_bytes -= 1;
    let error = inspect(&limits).err().ok_or("held delivery")?;
    assert_eq!(error.code, Code::Limit);
    assert_eq!(error.pointer, "/limits/artifacts/max_total_bytes");
    assert_eq!(error.node_pointer.as_deref(), Some("/byte_len"));
    assert_eq!(
        error.key.as_ref().map(critx_cert::Key::as_str),
        Some(source.as_str())
    );
    Ok(())
}

/// Verifies: AC-13-2
#[test]
fn direct_spans_require_a_full_pin_a_unique_interval_and_the_exact_slice() -> Test {
    let mut files = fixture();
    let original = bytes(&files, CHECK)?.to_vec();
    let valid = json!({"source_key":CHECK,"byte_offset":0,"byte_len":original.len(),
        "sha256":critx_wire::sha256_hex(&original)});
    citations(&mut files, json!([valid]))?;
    assert!(verify(&mut files)?.complete());
    let mut changed = valid.clone();
    *changed.get_mut("sha256").ok_or("digest")? = json!("f".repeat(64));
    citations(&mut files, json!([changed]))?;
    let report = verify(&mut files)?;
    assert_eq!(freshness(&report)?, Outcome::Fail);
    assert_eq!(
        report
            .options
            .get("graph_citations")
            .and_then(|s| s.pointer("/0/outcome")),
        Some(&json!("fail"))
    );
    for spans in [
        json!([valid, changed]),
        json!([valid, valid]),
        json!([{"source_key":CHECK,"byte_offset":0,"byte_len":0,"sha256":"0".repeat(64)}]),
        json!([{"source_key":CHECK,"byte_offset":u64::MAX,"byte_len":1,"sha256":"0".repeat(64)}]),
        json!([{"source_key":CHECK,"byte_offset":original.len(),"byte_len":1,"sha256":"0".repeat(64)}]),
        json!([{"source_key":CHECK,"byte_offset":0,"byte_len":16385,"sha256":"0".repeat(64)}]),
    ] {
        citations(&mut files, spans)?;
        assert!(verify(&mut files).is_err());
    }
    let mut files = fixture();
    let selected = selection(&mut files)?;
    *files
        .get_mut(CHECK)
        .and_then(|b| b.first_mut())
        .ok_or("byte")? = b'X';
    assert_eq!(
        freshness(&evaluate(Purpose::Verify, &selected, &files)?)?,
        Outcome::Fail
    );
    Ok(())
}

/// Verifies: AC-13-2
#[test]
fn transport_pins_and_manifest_bytes_are_independently_bounded() -> Test {
    for size in [131_071, 131_072, 131_073] {
        let (mut files, raw_key) = capture_bytes(|m| {
            let mut body = critx_wire::canonical_value_bytes(m)?;
            body.resize(size, b' ');
            Ok(body)
        })?;
        let selected = transported(&mut files, &raw_key)?;
        let result = evaluate(Purpose::Verify, &selected, &files);
        if size <= 131_072 {
            assert!(result?.complete());
        } else {
            assert!(
                matches!(result,Err(e) if e.code == Code::Limit && e.pointer == "/limits/add/max_manifest_bytes")
            );
        }
    }
    let (mut files, source) = capture_bytes(|_| Ok(br#"{"bytes":1,"bytes":2}"#.to_vec()))?;
    let selected = transported(&mut files, &source)?;
    assert!(matches!(evaluate(Purpose::Verify,&selected,&files), Err(e) if e.key.is_some()));
    let (mut files, source) = capture(|_| {})?;
    let keys: Vec<_> = files
        .keys()
        .filter(|k| k.starts_with("captures/") && **k != source)
        .cloned()
        .collect();
    for key in &keys {
        let mut partial = files.clone();
        remove_impact_pin(&mut partial, key)?;
        let selected = transported(&mut partial, &source)?;
        assert_eq!(
            freshness(&evaluate(Purpose::Verify, &selected, &partial)?)?,
            Outcome::Fail
        );
    }
    for key in &keys {
        files.remove(key);
        remove_impact_pin(&mut files, key)?;
    }
    // A direct, fully inventoried capture needs no transport reconstruction.
    assert!(verify(&mut files)?.complete());
    let selected = transported(&mut files, &source)?;
    assert_eq!(
        freshness(&evaluate(Purpose::Verify, &selected, &files)?)?,
        Outcome::Unknown
    );
    Ok(())
}

#[test]
fn missing_graph_or_overlay_is_unknown_but_cannot_mask_a_contradiction() -> Test {
    for key in [GRAPH, OVERLAY] {
        let mut files = fixture();
        let selected = selection(&mut files)?;
        files.remove(key);
        let report = evaluate(Purpose::Verify, &selected, &files)?;
        assert_eq!(freshness(&report)?, Outcome::Unknown);
        assert_eq!(row(&report, "add-trace-closure")?.outcome, Outcome::Unknown);
        files.insert(SOURCE.into(), vec![0]);
        assert_eq!(
            freshness(&evaluate(Purpose::Verify, &selected, &files)?)?,
            Outcome::Fail
        );
        files.insert(key.into(), vec![0]);
        let report = evaluate(Purpose::Verify, &selected, &files)?;
        assert_eq!(row(&report, "add-trace-closure")?.outcome, Outcome::Fail);
    }
    Ok(())
}

/// Verifies: AC-13-1
#[test]
fn declared_staleness_fails_even_without_the_bound_overlay() -> Test {
    for status in ["unmet", "deferred"] {
        let mut files = fixture();
        let mut bundle = doc(&files, BUNDLE)?;
        let gate = bundle.pointer_mut("/gates/3").ok_or("impact")?;
        *gate.get_mut("status").ok_or("status")? = json!(status);
        if status == "deferred" {
            gate.as_object_mut()
                .ok_or("gate")?
                .insert("note".into(), json!("J-DEFERRED: overlay refresh pending"));
        }
        *bundle
            .pointer_mut("/trace_summary/stale_overlay_notes")
            .ok_or("stale")? = json!(1);
        files.insert(BUNDLE.into(), critx_wire::canonical_value_bytes(&bundle)?);
        let selected = selection(&mut files)?;
        for key in [OVERLAY, GRAPH] {
            files.remove(key);
            let report = evaluate(Purpose::Verify, &selected, &files)?;
            assert_eq!(
                row(&report, "add-bundle-bindings")?.outcome,
                Outcome::Unknown
            );
            for name in ["add-repo-graph-freshness", "add-trace-closure"] {
                let check = row(&report, name)?;
                assert_eq!(check.outcome, Outcome::Fail);
                assert!(check.reason.contains("stale overlay notes"));
            }
        }
    }
    Ok(())
}

/// Verifies: AC-13-2
#[test]
fn citation_work_is_shared_across_annotations_and_exactly_bounded() -> Test {
    let mut files = fixture();
    let mut overlay = doc(&files, OVERLAY)?;
    let template = overlay.pointer("/annotations/0").ok_or("note")?.clone();
    let mut annotations = Vec::new();
    let original = vec![b'a'; 16384 + 4096];
    let hash = critx_wire::sha256_hex(original.get(..16384).ok_or("length")?);
    let mut offset = 0;
    for i in 0..257 {
        let mut note = template.clone();
        *note.get_mut("id").ok_or("id")? = json!(format!("note-{i:03}"));
        let mut spans = Vec::new();
        for _ in 0..if i == 256 { 1 } else { 16 } {
            spans.push(json!({"source_key":"evidence","byte_offset":offset,"byte_len":16384,"sha256":hash}));
            offset += 1;
        }
        *note.get_mut("citations").ok_or("spans")? = json!(spans);
        annotations.push(note);
    }
    let mut bundle = doc(&files, BUNDLE)?;
    bundle
        .pointer_mut("/gates/3/evidence")
        .and_then(Value::as_array_mut)
        .ok_or("impact")?
        .insert(1, json!(raw(&binding("evidence", &original, "bytes"))));
    files.insert("evidence".into(), original);
    files.insert(BUNDLE.into(), critx_wire::canonical_value_bytes(&bundle)?);
    *overlay.get_mut("annotations").ok_or("annotations")? = Value::Array(annotations);
    seal_overlay(&mut files, &overlay)?;
    assert!(
        matches!(evaluate(Purpose::Verify,&selection(&mut files)?,&files),Err(e) if e.code==Code::Limit && e.pointer=="/limits/span/max_range_work")
    );
    overlay
        .get_mut("annotations")
        .and_then(Value::as_array_mut)
        .ok_or("notes")?
        .pop();
    seal_overlay(&mut files, &overlay)?;
    assert!(verify(&mut files)?.complete());
    Ok(())
}

/// Verifies: AC-13-2
#[test]
fn transport_cannot_hide_conflicts_or_supply_unlisted_evidence() -> Test {
    let (files, source) = capture(|_| {})?;
    let manifest = files
        .keys()
        .find(|k| k.ends_with("/manifest"))
        .ok_or("manifest")?;
    let mut partial = files.clone();
    partial.remove(manifest);
    let selected = transported(&mut partial, &source)?;
    assert_eq!(
        freshness(&evaluate(Purpose::Verify, &selected, &partial)?)?,
        Outcome::Unknown
    );
    // A conflicting transport pin still matters when the raw body is present.
    let mut direct = files.clone();
    direct.get_mut(manifest).ok_or("manifest")?.push(b' ');
    rebind(&mut direct, manifest, "", "bytes")?;
    assert_eq!(freshness(&verify(&mut direct)?)?, Outcome::Fail);

    let mut partial = files;
    let selected = transported(&mut partial, &source)?;
    partial.remove(SOURCE);
    let report = evaluate(Purpose::Verify, &selected, &partial)?;
    assert_eq!(freshness(&report)?, Outcome::Unknown);
    assert_eq!(
        report
            .options
            .get("graph_citations")
            .and_then(|v| v.pointer("/0/outcome")),
        Some(&json!("pass"))
    );
    Ok(())
}

/// Verifies: AC-13-2
#[test]
fn ordinary_keys_ending_in_raw_are_direct_originals() -> Test {
    let mut files = fixture();
    let key = "checks/raw";
    let pin = raw(&binding(key, b"sample", "bytes"));
    files.insert(key.into(), b"sample".to_vec());
    let mut bundle = doc(&files, BUNDLE)?;
    bundle
        .pointer_mut("/gates/3/evidence")
        .and_then(Value::as_array_mut)
        .ok_or("evidence")?
        .insert(1, json!(pin));
    files.insert(BUNDLE.into(), critx_wire::canonical_value_bytes(&bundle)?);
    citations(
        &mut files,
        json!([{"source_key":key,"byte_offset":1,"byte_len":5,"sha256":critx_wire::sha256_hex(b"ample")}]),
    )?;
    assert!(verify(&mut files)?.complete());
    Ok(())
}
