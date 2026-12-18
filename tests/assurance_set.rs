//! Check `critx.assurance-set/1` bindings, cross-case support and frontend parity.
#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: malformed synthetic fixtures and missing expected rows fail the test."
)]
#[cfg(all(feature = "cli", feature = "mcp"))]
mod frontends;
#[path = "support/gsn.rs"]
mod gsn;
mod support;
use critx_cert::{
    Code, ExamResult, Examination, Obligation, Outcome, Purpose, Selection, assurance_set::FORMAT,
};
use serde_json::{Value, json};
use support::{Files, binding, evaluate, seal};

const RUN: &[u8] = b"Observed: output matches reference.\n";
const SET: &str = "set.json";

fn node(id: &str, kind: &str) -> Value {
    json!({"id":id,"kind":kind,"statement":id,"status":"supported","undeveloped":false,"uninstantiated":false})
}

fn push(list: &mut Value, value: Value) {
    list.as_array_mut().unwrap().push(value);
}

fn case(id: &str, targets: &[&str]) -> Value {
    let mut goal = node("G1", "goal");
    goal["claim_kind"] = json!("observed");
    let mut doc = json!({"format":"critx.assurance-case/2",
        "case":{"id":id,"title":id,"subject":id,"root_goal":"G1","modules":[],"revision":{"number":1,"predecessor_sha256":null}},
        "nodes":[goal],"links":[],"authority_boundary":{"domain_acceptance":false,"external_authority":false}});
    if targets.is_empty() {
        let mut solution = node("S", "solution");
        solution["evidence"] = json!({"kind":"observed","class":"technical_check","property":"output matches reference",
            "path":"run.txt","sha256":critx_wire::sha256_digest(RUN).to_string(),"dimension":"observed_execution"});
        push(&mut doc["nodes"], solution);
        push(
            &mut doc["links"],
            json!({"id":"L","kind":"supported_by","from":"G1","to":"S"}),
        );
    }
    for (i, target) in targets.iter().enumerate() {
        let name = format!("A{i}");
        let mut away = node(&name, "away_goal");
        away["away"] = json!({"module":target,"goal":"G1"});
        push(
            &mut doc["case"]["modules"],
            json!({"id":target,"title":target}),
        );
        push(&mut doc["nodes"], away);
        push(
            &mut doc["links"],
            json!({"id":format!("L{i}"),"kind":"supported_by","from":"G1","to":name}),
        );
    }
    doc
}

fn package(cases: &[Value]) -> Files {
    let mut files = Files::new();
    let mut pins = Vec::new();
    for doc in cases {
        let id = doc["case"]["id"].as_str().unwrap();
        let key = format!("{id}/assurance-case.json");
        let bytes = serde_json::to_vec_pretty(doc).unwrap();
        pins.push(json!({"id":id,"key":key,"byte_len":bytes.len(),"sha256":critx_wire::sha256_hex(&bytes)}));
        files.insert(key, bytes);
        if doc["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["kind"] == "solution")
        {
            files.insert(format!("{id}/run.txt"), RUN.to_vec());
        }
    }
    let descriptor = json!({"format":FORMAT,"root":"Root","cases":pins});
    files.insert(SET.into(), serde_json::to_vec(&descriptor).unwrap());
    files
}

fn change(files: &mut Files, edit: impl FnOnce(&mut Value)) {
    let mut descriptor = serde_json::from_slice(&files[SET]).unwrap();
    edit(&mut descriptor);
    files.insert(SET.into(), serde_json::to_vec(&descriptor).unwrap());
}

fn selection(files: &mut Files) -> Selection {
    Selection {
        inventory: Some(seal(files)),
        subjects: vec![binding(SET, &files[SET], FORMAT)],
        ..Selection::default()
    }
}

fn inspect(files: &mut Files) -> ExamResult<Examination> {
    evaluate(Purpose::Verify, &selection(files), files)
}

fn row<'a>(exam: &'a Examination, criterion: &str, target: &str) -> &'a Obligation {
    exam.obligations
        .iter()
        .find(|r| r.criterion == criterion && r.target == target && r.required)
        .unwrap()
}

#[test]
fn singleton_and_shared_child_bind_distinct_originals_once_in_any_order() {
    let mut files = package(&[case("Root", &[])]);
    let exam = inspect(&mut files).unwrap();
    assert!(exam.complete(), "{:?}", exam.obligations);
    assert_eq!(
        row(&exam, "solution", "Root:S").evidence[1].key.as_str(),
        "Root/run.txt"
    );
    let mut root = case("Root", &["Left", "Right"]);
    root["nodes"][1]["kind"] = json!("module");
    root["nodes"][1]["away"] = json!({"module":"Left"});
    let mut files = package(&[
        case("Right", &["Shared"]),
        case("Shared", &[]),
        root,
        case("Left", &["Shared"]),
    ]);
    let exam = inspect(&mut files).unwrap();
    assert!(exam.complete(), "{:?}", exam.obligations);
    assert_eq!(exam.expected.len(), 4);
    let shared = row(&exam, "case-original", "Shared").evidence[1].clone();
    assert_eq!(shared.key.as_str(), "Shared/assurance-case.json");
    for id in ["Left:A0", "Right:A0"] {
        assert_eq!(row(&exam, "case-reference", id).evidence[1], shared);
    }
    change(&mut files, |s| s["cases"].as_array_mut().unwrap().reverse());
    let reversed = inspect(&mut files).unwrap();
    assert!(reversed.complete());
    assert_eq!(exam.expected, reversed.expected);
    assert_ne!(exam.subjects, reversed.subjects);
}

#[test]
fn open_leaf_and_design_record_cannot_support_an_observed_parent() {
    let root = case("Root", &["Child"]);
    let mut child = case("Child", &[]);
    for status in ["not_run", "challenged", "unknown", "in_progress", "planned"] {
        child["nodes"][1]["status"] = json!(status);
        let e = inspect(&mut package(&[root.clone(), child.clone()])).unwrap();
        assert_eq!(row(&e, "case-graph", "Root").outcome, Outcome::Pass);
        assert_eq!(row(&e, "open-element", "Child:S").reason, status);
        assert_eq!(
            row(&e, "external-support", "Root:A0").outcome,
            Outcome::Unknown
        );
        let goal = row(&e, "unsupported-goal", "Root:G1");
        assert_eq!(goal.outcome, Outcome::Unknown);
        assert_eq!(goal.reason, "dependency incomplete");
        assert!(!e.complete());
    }
    child["nodes"][1]["status"] = json!("supported");
    child["nodes"][0]["claim_kind"] = json!("design_goal");
    child["nodes"][1]["evidence"] = json!({"kind":"design","class":"design_record","dimension":"evidence_linked",
        "path":"run.txt","sha256":critx_wire::sha256_digest(RUN).to_string()});
    let e = inspect(&mut package(&[root, child])).unwrap();
    assert_eq!(row(&e, "case-support", "Child").outcome, Outcome::Pass);
    assert_eq!(row(&e, "case-support", "Root").outcome, Outcome::Unknown);
    assert_eq!(
        row(&e, "unsupported-goal", "Root:G1").reason,
        "missing evidence of the claimed kind"
    );
}

#[test]
fn independent_context_blocks_the_member_without_hiding_a_goal_kind_mismatch() {
    let mut root = case("Root", &["Child"]);
    root["nodes"][0]["claim_kind"] = json!("formal");
    root["nodes"][1]["away"]["goal"] = json!("G2");
    let mut child = case("Child", &["Evidence", "Context"]);
    child["nodes"][0]["claim_kind"] = json!("formal");
    child["links"][0]["from"] = json!("G2");
    child["links"][1]["kind"] = json!("in_context_of");
    let mut goal = child["nodes"][0].clone();
    goal["id"] = json!("G2");
    push(&mut child["nodes"], goal);
    push(
        &mut child["links"],
        json!({"id":"L2","kind":"supported_by","from":"G1","to":"G2"}),
    );

    for kind in ["formal", "observed"] {
        let mut evidence = case("Evidence", &[]);
        evidence["nodes"][0]["claim_kind"] = json!(kind);
        evidence["nodes"][1]["evidence"]["kind"] = json!(kind);
        if kind == "formal" {
            evidence["nodes"][1]["evidence"]["dimension"] = json!("formally_proved");
        }
        let mut files = package(&[root.clone(), child.clone(), evidence, case("Context", &[])]);
        let s = selection(&mut files);
        if kind == "formal" {
            assert!(evaluate(Purpose::Verify, &s, &files).unwrap().complete());
        }
        files.remove("Context/assurance-case.json");
        let e = evaluate(Purpose::Verify, &s, &files).unwrap();
        assert_eq!(
            row(&e, "case-reference", "Child:A1").outcome,
            Outcome::Unknown
        );
        assert_eq!(row(&e, "case-support", "Child").outcome, Outcome::Unknown);
        assert_eq!(
            row(&e, "external-support", "Root:A0").outcome,
            Outcome::Unknown
        );
        assert_eq!(
            row(&e, "unsupported-goal", "Root:G1").reason,
            "dependency incomplete"
        );
        let issue = e
            .obligations
            .iter()
            .find(|r| r.target == "Child:G2" && r.criterion == "unsupported-goal");
        assert_eq!(
            issue.map(|r| r.reason.as_str()),
            (kind == "observed").then_some("missing evidence of the claimed kind")
        );
    }
}

#[test]
fn distinguishes_missing_original_inventory_mismatch_changed_pin_and_unlisted_evidence() {
    let original = package(&[case("Root", &["Child"]), case("Child", &[])]);
    let mut files = original.clone();
    let s = selection(&mut files);
    let key = "Child/assurance-case.json";
    let mut bytes = files.remove(key).unwrap();
    let e = evaluate(Purpose::Validate, &s, &files).unwrap();
    assert_eq!(row(&e, "case-original", "Child").reason, "missing_body");
    assert_eq!(
        row(&e, "unsupported-goal", "Root:G1").reason,
        "dependency incomplete"
    );
    assert_eq!(row(&e, "case-support", "Root").outcome, Outcome::Unknown);
    bytes.push(b' ');
    files.insert(key.into(), bytes);
    let e = evaluate(Purpose::Validate, &s, &files).unwrap();
    assert_eq!(
        row(&e, "case-original", "Child").reason,
        "inventory_mismatch"
    );
    let e = inspect(&mut files).unwrap();
    let changed = row(&e, "case-original", "Child");
    assert_eq!(changed.reason, "pin_mismatch");
    assert_ne!(
        changed.evidence[1],
        *e.expected[0].binding.as_ref().unwrap()
    );
    let mut files = original;
    let run = files.remove("Child/run.txt").unwrap();
    let s = selection(&mut files);
    files.insert("Child/run.txt".into(), run);
    let e = evaluate(Purpose::Analyze, &s, &files).unwrap();
    assert_eq!(row(&e, "solution", "Child:S").outcome, Outcome::Unknown);
    files.insert("Child/run.txt".into(), b"changed".to_vec());
    let e = inspect(&mut files).unwrap();
    assert_eq!(row(&e, "solution", "Child:S").outcome, Outcome::Fail);
    assert_eq!(
        row(&e, "unsupported-goal", "Root:G1").reason,
        "dependency incomplete"
    );
    assert_eq!(row(&e, "case-graph", "Root").outcome, Outcome::Pass);
    assert_eq!(row(&e, "case-support", "Root").outcome, Outcome::Unknown);
}

#[test]
fn rejects_wrong_or_unreachable_targets_even_when_the_local_label_is_supported() {
    let root = case("Root", &["Child"]);
    let child = case("Child", &[]);
    for fault in [
        "wrong_kind",
        "missing",
        "module",
        "declaration",
        "unselected",
    ] {
        let mut doc = root.clone();
        match fault {
            "wrong_kind" => doc["nodes"][1]["away"]["goal"] = json!("S"),
            "missing" => doc["nodes"][1]["away"]["goal"] = json!("G2"),
            "module" => {
                push(
                    &mut doc["case"]["modules"],
                    json!({"id":"Other","title":"Other"}),
                );
                doc["nodes"][1]["module"] = json!("Other");
            }
            "declaration" => doc["case"]["modules"] = json!([]),
            _ => {
                doc["case"]["modules"][0]["id"] = json!("Other");
                doc["nodes"][1]["away"]["module"] = json!("Other");
            }
        }
        let e = inspect(&mut package(&[doc, child.clone()])).unwrap();
        assert_eq!(
            row(&e, "case-reference", "Root:A0").outcome,
            Outcome::Fail,
            "{fault}"
        );
        assert_eq!(row(&e, "case-support", "Root").outcome, Outcome::Unknown);
    }
    let cycle = inspect(&mut package(&[root, case("Child", &["Root"])])).unwrap();
    assert_eq!(row(&cycle, "case-cycle", "Child").outcome, Outcome::Fail);
    let orphan = inspect(&mut package(&[case("Root", &[]), child])).unwrap();
    assert_eq!(row(&orphan, "case-orphan", "Child").outcome, Outcome::Fail);
}

#[test]
fn confidence_and_context_are_obligations_and_cannot_escape_delivery() {
    let mut root = case("Root", &[]);
    let mut context = node("C", "context");
    context["cites"] =
        json!([{"path":"../scope.txt","sha256":critx_wire::sha256_digest(RUN).to_string()}]);
    context["claim_point"] = json!({"id":"P","confidence":"A"});
    let mut away = node("A", "away_goal");
    away["away"] = json!({"module":"Child","goal":"G1"});
    push(
        &mut root["case"]["modules"],
        json!({"id":"Child","title":"Child"}),
    );
    push(&mut root["nodes"], context);
    push(&mut root["nodes"], away);
    push(
        &mut root["links"],
        json!({"kind":"in_context_of","id":"LC","from":"G1","to":"C"}),
    );
    let mut child = case("Child", &[]);
    let mut files = package(&[root.clone(), child.clone()]);
    files.insert("scope.txt".into(), RUN.to_vec());
    assert!(inspect(&mut files).unwrap().complete());
    files.insert("scope.txt".into(), b"changed".to_vec());
    let e = inspect(&mut files).unwrap();
    assert_eq!(row(&e, "citation", "Root:C").outcome, Outcome::Fail);
    root["nodes"][2]["cites"][0]["path"] = json!("../../scope.txt");
    child["nodes"][0]["status"] = json!("planned");
    child["nodes"][0]["undeveloped"] = json!(true);
    child["nodes"].as_array_mut().unwrap().pop();
    child["links"] = json!([]);
    let e = inspect(&mut package(&[root, child])).unwrap();
    assert!(
        row(&e, "citation", "Root:C")
            .reason
            .starts_with("path_outside_closure")
    );
    assert_eq!(row(&e, "claim-point", "Root:P").outcome, Outcome::Unknown);
    assert_eq!(
        row(&e, "unsupported-goal", "Child:G1").reason,
        "undeveloped"
    );
}

#[test]
fn challenge_to_a_link_blocks_dependents_until_rebutted() {
    let root = case("Root", &["Child"]);
    let mut child = case("Child", &[]);
    let mut counter = child["nodes"][1].clone();
    counter["id"] = json!("Counter");
    push(&mut child["nodes"], counter.clone());
    push(
        &mut child["links"],
        json!({"id":"CL","kind":"challenges","from":"Counter","to":"L"}),
    );
    let e = inspect(&mut package(&[root.clone(), child.clone()])).unwrap();
    assert_eq!(row(&e, "challenge", "Child:CL").outcome, Outcome::Unknown);
    child["links"][0]["defeated"] = json!(true);
    let e = inspect(&mut package(&[root.clone(), child.clone()])).unwrap();
    assert!(row(&e, "dependency", "Child:L").reason.contains("defeated"));
    assert_eq!(row(&e, "case-support", "Root").outcome, Outcome::Unknown);
    child["links"][0]["defeated"] = json!(false);
    child["links"][1]["defeated"] = json!(true);
    counter["id"] = json!("Response");
    push(&mut child["nodes"], counter);
    push(
        &mut child["links"],
        json!({"id":"Reply","kind":"challenges","from":"Response","to":"CL"}),
    );
    let e = inspect(&mut package(&[root, child])).unwrap();
    assert!(e.complete(), "{:?}", e.obligations);
}

fn positional_pin(s: &mut Value) {
    let pin = &mut s["cases"][1];
    *pin = json!([pin["id"], pin["key"], pin["byte_len"], pin["sha256"]]);
}

#[test]
fn descriptor_and_each_pin_must_be_closed_objects() {
    let original = package(&[case("Root", &["Child"]), case("Child", &[])]);
    let mut files = original.clone();
    change(&mut files, |s| {
        *s = json!([s["format"], s["root"], s["cases"]]);
    });
    assert_eq!(inspect(&mut files).unwrap_err().code, Code::MalformedInput);
    let mut files = original.clone();
    change(&mut files, positional_pin);
    let refusal = inspect(&mut files).unwrap_err();
    assert_eq!(refusal.code, Code::MalformedInput);
    assert_eq!(refusal.pointer, "/cases/1");
    for field in ["id", "key", "byte_len", "sha256", "extra"] {
        let mut files = original.clone();
        change(&mut files, |s| s["cases"][1][field] = Value::Null);
        assert_eq!(inspect(&mut files).unwrap_err().code, Code::MalformedInput);
    }
    let mut files = original;
    change(&mut files, |s| s["cases"][0] = Value::Null);
    assert_eq!(inspect(&mut files).unwrap_err().pointer, "/cases/0");
}

#[test]
fn closed_descriptor_ids_bytes_and_portable_namespace() {
    let originals = package(&[case("Root", &["Child"]), case("Child", &[])]);
    for key in [
        "../escape",
        "./here",
        "a//b",
        "C:/drive",
        "\\file",
        "/abs",
        "NUL.txt",
        "Root/assurance-case.json",
        "root/ASSURANCE-CASE.json",
        SET,
    ] {
        let mut files = originals.clone();
        change(&mut files, |s| s["cases"][1]["key"] = json!(key));
        assert!(inspect(&mut files).is_err(), "{key}");
    }
    for id in ["Root", "1a", "a.b", "é", "", &"a".repeat(65)] {
        let mut files = originals.clone();
        change(&mut files, |s| s["cases"][1]["id"] = json!(id));
        assert!(inspect(&mut files).is_err(), "{id}");
    }
    for (pointer, value) in [
        ("/root", json!("Absent")),
        ("/cases", json!([])),
        ("/cases/0/byte_len", json!(1.5)),
        ("/cases/1/sha256", json!("A".repeat(64))),
    ] {
        let mut files = originals.clone();
        change(&mut files, |s| *s.pointer_mut(pointer).unwrap() = value);
        assert!(inspect(&mut files).is_err(), "{pointer}");
    }
    let mut files = originals.clone();
    change(&mut files, |s| s["links"] = json!([]));
    assert!(inspect(&mut files).is_err());
    let mut files = originals.clone();
    change(&mut files, |s| s["cases"][1]["id"] = json!("Other"));
    assert_eq!(
        row(&inspect(&mut files).unwrap(), "case-id", "Other").outcome,
        Outcome::Fail
    );
    let mut files = originals;
    let text = std::str::from_utf8(&files[SET])
        .unwrap()
        .replacen('{', "{\"root\":\"Root\",", 1);
    files.insert(SET.into(), text.into_bytes());
    assert!(inspect(&mut files).is_err());
}

#[cfg(all(feature = "cli", feature = "mcp"))]
#[test]
fn cli_rooted_and_inline_stdio_return_the_canonical_examination_or_refusal() {
    use frontends::{command, server};
    let dir = support::Scratch::new("set");
    let path = dir.0.canonicalize().unwrap();
    let (status, bytes) = command(&path, &["capabilities"]);
    assert_eq!(status, 0);
    assert_eq!(
        server(&[], &[("critx_cert_capabilities", json!({}))])[0].record,
        bytes
    );
    let caps: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        !caps["validate_native"]
            .as_array()
            .unwrap()
            .contains(&json!(FORMAT))
    );
    let args = [
        "--input",
        "inventory.json",
        "--reader",
        FORMAT,
        "--format",
        "json",
    ];
    for (operation, purpose) in [
        ("analyze", Purpose::Analyze),
        ("verify", Purpose::Verify),
        ("validate", Purpose::Validate),
    ] {
        assert!(
            caps["purposes"][operation]
                .as_array()
                .unwrap()
                .contains(&json!(FORMAT))
        );
        for (exit, fault) in [
            (0, "none"),
            (1, "stale"),
            (1, "open"),
            (2, "root"),
            (2, "positional"),
        ] {
            let mut child = case("Child", &[]);
            if fault == "open" {
                child["nodes"][1]["status"] = json!("not_run");
            }
            let mut files = package(&[case("Root", &["Child"]), child]);
            match fault {
                "stale" => {
                    files.insert("Child/run.txt".into(), b"changed".to_vec());
                }
                "root" => change(&mut files, |s| s["root"] = json!("NotSelected")),
                "positional" => change(&mut files, positional_pin),
                _ => {}
            }
            let s = selection(&mut files);
            let expected = match evaluate(purpose, &s, &files) {
                Ok(e) => {
                    assert_eq!(e.complete(), exit == 0);
                    assert_eq!(e.purpose, purpose);
                    e.canonical_bytes().unwrap()
                }
                Err(e) => {
                    let pointer = if fault == "root" { "/root" } else { "/cases/1" };
                    assert_eq!(e.pointer, pointer);
                    critx_wire::canonical_json_bytes(&e).unwrap()
                }
            };
            let mut inline = vec![];
            for (key, body) in files {
                let file = support::member_path(&path, &key);
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(file, &body).unwrap();
                inline.push(json!({"path":key,"content":std::str::from_utf8(&body).unwrap()}));
            }
            let mut invocation = vec![operation, SET];
            invocation.extend(args);
            let (code, output) = command(&path, &invocation);
            assert_eq!(code, exit, "{}", String::from_utf8_lossy(&output));
            assert_eq!(output, expected);
            let mut request = json!({"operation":operation,"entry":SET,"options":{"input":"inventory.json","reader":FORMAT,"format":"json"}});
            for rooted in [true, false] {
                let start = if rooted {
                    vec!["--root", path.to_str().unwrap()]
                } else {
                    request["artifacts"] = json!(inline);
                    vec![]
                };
                let answer = server(&start, &[("critx_cert_evaluate", request.clone())]).remove(0);
                assert_eq!(answer.is_error, exit == 2);
                assert_eq!(answer.record, expected);
                assert_eq!(answer.text.as_bytes(), expected);
            }
        }
    }
}

#[test]
fn validation_requires_its_inventory_and_does_not_absorb_lifecycle_options() {
    let mut files = package(&[case("Root", &[])]);
    let mut s = selection(&mut files);
    s.native
        .insert(support::key("Root/run.txt"), "bytes".into());
    assert_eq!(
        evaluate(Purpose::Validate, &s, &files).unwrap_err().pointer,
        "/native"
    );
    s.native.clear();
    s.inventory = None;
    assert_eq!(
        evaluate(Purpose::Validate, &s, &files).unwrap_err().pointer,
        "/inventory"
    );
}

#[cfg(all(feature = "cli", feature = "mcp"))]
#[test]
fn installed_profile_does_not_replace_missing_supplied_bytes() {
    let (key, body) = critx_protocol::BUILTIN_PROFILES[0];
    let mut root = case("Root", &[]);
    root["nodes"][1]["evidence"]["path"] = json!(format!("../{key}"));
    root["nodes"][1]["evidence"]["sha256"] = json!(critx_wire::sha256_digest(body).to_string());
    let mut files = package(&[root]);
    files.insert(key.to_owned(), body.to_vec());
    seal(&mut files);
    files.remove(key);
    let dir = support::Scratch::new("missing-profile");
    for (name, bytes) in files {
        let path = dir.0.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    let (exit, bytes) = frontends::command(
        &dir.0,
        &[
            "verify",
            SET,
            "--input",
            "inventory.json",
            "--reader",
            FORMAT,
        ],
    );
    assert_eq!(exit, 1);
    let exam = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(row(&exam, "solution", "Root:S").outcome, Outcome::Unknown);
}

#[cfg(all(feature = "cli", feature = "mcp", unix))]
#[test]
fn original_cannot_be_a_symlink_even_if_manifest_and_bytes_agree() {
    let dir = support::Scratch::new("set-link");
    let mut files = package(&[case("Root", &[])]);
    seal(&mut files);
    for (key, body) in files {
        let path = dir.0.join(key);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        if path.ends_with("assurance-case.json") {
            std::fs::write(dir.0.join("original"), body).unwrap();
            std::os::unix::fs::symlink("../original", path).unwrap();
        } else {
            std::fs::write(path, body).unwrap();
        }
    }
    let (exit, bytes) = frontends::command(
        &dir.0,
        &[
            "verify",
            SET,
            "--input",
            "inventory.json",
            "--reader",
            FORMAT,
        ],
    );
    assert_eq!(exit, 2);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["pointer"],
        "/path"
    );
}

#[test]
fn maximum_depth_and_non_root_away_goal_use_the_bound_local_argument() {
    let mut child = case("Child", &[]);
    for i in 2..=1023 {
        let mut goal = child["nodes"][0].clone();
        goal["id"] = json!(format!("G{i}"));
        push(&mut child["nodes"], goal);
        push(
            &mut child["links"],
            json!({"id":format!("L{i}"),"kind":"supported_by","from":format!("G{}", i - 1),"to":format!("G{i}")}),
        );
    }
    child["links"][0]["from"] = json!("G1023");
    let mut root = case("Root", &["Child"]);
    root["nodes"][1]["away"]["goal"] = json!("G501");
    let mut files = package(&[root, child]);
    let e = critx_cert::on_examination_stack(|| inspect(&mut files))
        .unwrap()
        .unwrap();
    assert!(e.complete());
    assert_eq!(
        row(&e, "case-reference", "Root:A0").reason,
        "resolved: Child:G501"
    );
}

#[test]
fn originals_require_closed_v2_authority_and_unique_keys() {
    let mut doc = case("Root", &[]);
    doc["authority_boundary"]["external_authority"] = json!(true);
    let e = inspect(&mut package(&[doc])).unwrap();
    assert_eq!(
        row(&e, "authority_claimed", "Root:authority_boundary").outcome,
        Outcome::Fail
    );
    let mut doc = case("Root", &[]);
    doc["format"] = json!("critx.assurance-case/1");
    assert_eq!(
        row(
            &inspect(&mut package(&[doc])).unwrap(),
            "case-format",
            "Root"
        )
        .outcome,
        Outcome::Fail
    );
    let mut files = package(&[case("Root", &[])]);
    let key = "Root/assurance-case.json";
    let duplicate = std::str::from_utf8(&files[key])
        .unwrap()
        .replacen('{', "{\"case\":{},", 1);
    change(&mut files, |s| {
        s["cases"][0]["byte_len"] = json!(duplicate.len());
        s["cases"][0]["sha256"] = json!(critx_wire::sha256_hex(duplicate.as_bytes()));
    });
    files.insert(key.into(), duplicate.into_bytes());
    assert_eq!(
        inspect(&mut files).unwrap_err().key,
        Some(support::key(key))
    );
}

#[test]
fn bounds_are_inclusive_and_count_all_members() {
    let mut files = package(&[case("Root", &[])]);
    files.get_mut(SET).unwrap().resize(1 << 20, b' ');
    assert!(inspect(&mut files).unwrap().complete());
    files.get_mut(SET).unwrap().push(b' ');
    assert_eq!(inspect(&mut files).unwrap_err().code, Code::Limit);
    for (count, len, fails) in [
        (32, 1, false),
        (33, 1, true),
        (1, 1 << 20, false),
        (1, (1 << 20) + 1, true),
        (16, 1 << 20, false),
        (17, 1 << 20, true),
    ] {
        let mut files = package(&[case("Root", &[])]);
        change(&mut files, |s| {
            s["root"] = json!("A0");
            s["cases"] = Value::Array((0..count).map(|i| json!({"id":format!("A{i}"),"key":format!("{i}.json"),"byte_len":len,"sha256":"0".repeat(64)})).collect());
        });
        let e = inspect(&mut files);
        if fails {
            assert_eq!(e.unwrap_err().code, Code::Limit);
        } else {
            assert_eq!(e.unwrap().expected.len(), count);
        }
    }
    for key in ["nodes", "links"] {
        for (count, size, fails) in [
            (1, 1024, false),
            (1, 1025, true),
            (4, 1024, false),
            (5, 820, true),
        ] {
            let cases: Vec<_> = (0..count)
                .map(|i| {
                    let mut doc = case(&format!("Case{i}"), &[]);
                    doc[key] = json!(vec![Value::Null; size]);
                    doc
                })
                .collect();
            let mut files = package(&cases);
            change(&mut files, |s| s["root"] = json!("Case0"));
            let e = inspect(&mut files);
            if fails {
                assert_eq!(e.unwrap_err().code, Code::Limit);
            } else {
                assert_eq!(e.unwrap().expected.len(), count);
            }
        }
    }
}
