//! Exercise both entry points over the same sealed synthetic cases.
use super::{
    Code, Examination, FORMAT, Files, Outcome, Purpose, RUN, SET, Selection, Value, binding, case,
    change, evaluate, json, node, package, push, row, selection, support,
};
use critx_cert::{GsnSelection, Limits, assurance_case};

const SINGLE: &str = "Root/assurance-case.json";

fn choose(files: &mut Files, selector: &str) -> Selection {
    let mut s = selection(files);
    if !selector.contains(':') {
        s.subjects = vec![binding(SINGLE, &files[SINGLE], assurance_case::FORMAT)];
    }
    s.gsn = Some(selector.parse().unwrap());
    s
}

fn inspect(files: &mut Files, selector: &str) -> Examination {
    evaluate(Purpose::Analyze, &choose(files, selector), files).unwrap()
}

// Keep the inventory frozen when exercising missing or replaced originals.
fn gate(files: &Files, selection: &mut Selection, id: &str) -> Examination {
    selection.gsn = Some(GsnSelection::case_check(None).unwrap());
    let whole = evaluate(Purpose::Analyze, selection, files).unwrap();
    assert_eq!(
        whole.options["assurance_case_check"]["reader"],
        assurance_case::FORMAT
    );
    selection.gsn = Some(GsnSelection::case_check(Some(id)).unwrap());
    let mut traced = evaluate(Purpose::Analyze, selection, files).unwrap();
    assert_eq!(traced.options.remove("gsn").unwrap()["selector"], id);
    assert_eq!(whole, traced);
    #[cfg(all(feature = "cli", feature = "mcp"))]
    check_transports(files, &whole);
    whole
}

#[cfg(all(feature = "cli", feature = "mcp"))]
fn originals(files: &Files) -> (support::Scratch, Vec<Value>) {
    let dir = support::Scratch::new("gsn");
    let mut inline = Vec::new();
    for (key, body) in files {
        let path = support::member_path(&dir.0, key);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
        inline.push(json!({"path":key,"content":std::str::from_utf8(body).unwrap()}));
    }
    (dir, inline)
}

#[cfg(all(feature = "cli", feature = "mcp"))]
fn check_transports(files: &Files, expected: &Examination) {
    use super::frontends::{command, server};
    let (dir, inline) = originals(files);
    let (exit, bytes) = command(
        &dir.0,
        &["assurance-case-check", SINGLE, "--input", "inventory.json"],
    );
    assert_eq!(exit, i32::from(!expected.complete()));
    assert_eq!(bytes, expected.canonical_bytes().unwrap());
    let request = json!({"operation":"analyze","entry":SINGLE,"artifacts":inline,
        "options":{"input":"inventory.json","assurance_case_check":true}});
    let response = server(&[], &[("critx_cert_evaluate", request)]).remove(0);
    assert!(!response.is_error);
    assert_eq!(response.record, bytes);
    assert_eq!(response.text.as_bytes(), bytes);
}

#[test]
fn gate_requires_the_case_and_all_support_in_the_frozen_inventory() {
    let mut files = package(&[case("Root", &[])]);
    let mut s = choose(&mut files, "S");
    let complete = gate(&files, &mut s, "S");
    assert!(complete.complete());
    assert_eq!(
        row(&complete, "solution", "S").evidence[1].key.as_str(),
        "Root/run.txt"
    );
    files.remove("Root/run.txt");
    let missing = gate(&files, &mut s, "G1");
    assert_eq!(row(&missing, "solution", "S").outcome, Outcome::Unknown);
    files.insert("Root/run.txt".into(), b"changed".to_vec());
    let stale = gate(&files, &mut s, "G1");
    assert_eq!(row(&stale, "solution", "S").outcome, Outcome::Fail);
    assert!(
        row(&stale, "solution", "S")
            .reason
            .starts_with("inventory_mismatch")
    );
    files.remove("Root/run.txt");
    s.inventory = Some(support::seal(&mut files));
    files.insert("Root/run.txt".into(), RUN.to_vec());
    let outside = gate(&files, &mut s, "S");
    assert_eq!(row(&outside, "solution", "S").outcome, Outcome::Unknown);
}

#[test]
fn gate_does_not_accept_an_undeveloped_or_defeated_goal() {
    let mut draft = case("Root", &[]);
    draft["nodes"].as_array_mut().unwrap().pop();
    draft["links"] = json!([]);
    draft["nodes"][0]["undeveloped"] = json!(true);
    draft["nodes"][0]["status"] = json!("planned");
    let mut files = package(&[draft]);
    let mut s = choose(&mut files, "G1");
    let incomplete = gate(&files, &mut s, "G1");
    assert_eq!(row(&incomplete, "structure", SINGLE).outcome, Outcome::Pass);
    assert_eq!(
        row(&incomplete, "unsupported-goal", "G1").reason,
        "undeveloped"
    );
    assert_eq!(
        row(&incomplete, "completeness", SINGLE).outcome,
        Outcome::Unknown
    );

    let mut root = case("Root", &[]);
    let mut counter = root["nodes"][1].clone();
    counter["id"] = json!("Counter");
    push(&mut root["nodes"], counter);
    push(
        &mut root["links"],
        json!({"id":"D","kind":"challenges","from":"Counter","to":"G1"}),
    );
    root["nodes"][0]["status"] = json!("challenged");
    root["nodes"][0]["defeated"] = json!(true);
    let mut files = package(&[root]);
    let mut s = choose(&mut files, "S");
    let defeated = gate(&files, &mut s, "S");
    assert_eq!(row(&defeated, "unsupported-goal", "G1").reason, "defeated");
    assert!(!defeated.complete());
}

#[test]
fn single_case_traces_a_disputed_inference_and_its_rebuttal() {
    let mut root = case("Root", &[]);
    let mut counter = root["nodes"][1].clone();
    counter["id"] = json!("Counter");
    counter["statement"] = json!("The probe was upstream of the adapter.");
    push(&mut root["nodes"], counter.clone());
    push(
        &mut root["links"],
        json!({"id":"D","kind":"challenges","from":"Counter","to":"L"}),
    );
    let mut files = package(&[root.clone()]);
    let mut s = choose(&mut files, "L");
    let open = evaluate(Purpose::Analyze, &s, &files).unwrap();
    let checked = gate(&files, &mut s, "S");
    assert_eq!(row(&checked, "challenge", "D").outcome, Outcome::Unknown);
    assert_eq!(checked.obligations, open.obligations);
    let view = &open.options["gsn"];
    assert_eq!(view["items"]["D"]["challenge_status"], "open");
    assert_eq!(view["items"]["Counter"]["statement"], counter["statement"]);
    assert_eq!(view["items"]["L"]["structural_support"], "unavailable");
    assert_eq!(view["items"]["S"]["structural_support"], "available");
    assert_eq!(view["items"]["G1"]["gap"], "challenged");
    assert_eq!(view["affected"], json!(["G1"]));
    assert!(!open.complete());

    root["links"][0]["defeated"] = json!(true);
    let opposed = inspect(&mut package(&[root.clone()]), "D");
    let items = &opposed.options["gsn"]["items"];
    assert_eq!(items["D"]["challenge_status"], "defeating");
    assert_eq!(items["L"]["effective_defeat"], true);
    assert_eq!(items["S"]["bindings"][0]["status"], "matched");
    assert!(!opposed.complete());

    root["links"][0]["defeated"] = json!(false);
    root["links"][1]["defeated"] = json!(true);
    counter["id"] = json!("Reply");
    push(&mut root["nodes"], counter);
    push(
        &mut root["links"],
        json!({"id":"R","kind":"challenges","from":"Reply","to":"D"}),
    );
    let answer = inspect(&mut package(&[root]), "G1");
    let items = &answer.options["gsn"]["items"];
    assert!(answer.complete());
    assert_eq!(row(&answer, "completeness", SINGLE).outcome, Outcome::Pass);
    assert_eq!(items["G1"]["structural_support"], "available");
    assert_eq!(items["D"]["challenge_status"], "defeated");
    assert_eq!(items["R"]["challenge_status"], "defeating");
    assert_eq!(
        items["Reply"]["evidence"]["property"],
        "output matches reference"
    );
}

#[test]
fn confidence_citations_and_cycles_reach_the_decorated_link() {
    let mut root = case("Root", &[]);
    let mut scope = node("Scope", "context");
    let digest = critx_wire::sha256_digest(RUN).to_string();
    scope["cites"] =
        json!([{"path":"run.txt","sha256":digest},{"path":"../calibration","sha256":digest}]);
    let mut confidence = root["nodes"][0].clone();
    confidence["id"] = json!("Check");
    push(&mut root["nodes"], scope);
    push(&mut root["nodes"], confidence);
    push(
        &mut root["links"],
        json!({"id":"LC","kind":"in_context_of","from":"G1","to":"Scope"}),
    );
    push(
        &mut root["links"],
        json!({"id":"LS","kind":"supported_by","from":"Check","to":"S"}),
    );
    root["links"][0]["claim_point"] = json!({"id":"P","confidence":"Check"});
    let mut files = package(&[root.clone()]);
    files.insert("calibration".into(), RUN.to_vec());
    let mut s = choose(&mut files, "Check");
    let valid = evaluate(Purpose::Analyze, &s, &files).unwrap();
    assert!(valid.complete());
    let g = &valid.options["gsn"];
    assert_eq!(g["affected"], json!(["L", "G1"]));
    assert_eq!(g["items"]["L"]["claim_point"]["confidence"], "Check");
    assert_eq!(g["items"]["Scope"]["bindings"][0]["key"], "calibration");
    files.insert("calibration".into(), b"changed".to_vec());
    let changed = evaluate(Purpose::Analyze, &s, &files).unwrap();
    assert_eq!(
        changed.options["gsn"]["items"]["Scope"]["bindings"][0]["status"],
        "inventory_mismatch"
    );
    assert_eq!(
        row(&changed, "evidence-binding", SINGLE).outcome,
        Outcome::Fail
    );
    let checked = gate(&files, &mut s, "S");
    assert!(
        checked.obligations.iter().any(|r| r.criterion == "citation"
            && r.target == "Scope"
            && r.outcome == Outcome::Fail)
    );
    s.gsn = Some("Check".parse().unwrap());
    let mismatch = inspect(&mut files.clone(), "Scope");
    assert_eq!(
        mismatch.options["gsn"]["items"]["Scope"]["bindings"][0]["status"],
        "digest_mismatch"
    );
    files.remove("Root/run.txt");
    let missing = evaluate(Purpose::Analyze, &s, &files).unwrap();
    assert_eq!(
        missing.options["gsn"]["items"]["S"]["bindings"][0]["status"],
        "absent"
    );
    assert_eq!(row(&missing, "claim-point", "P").outcome, Outcome::Unknown);
    assert_eq!(row(&missing, "completeness", SINGLE).outcome, Outcome::Fail);

    root["nodes"][1]["claim_point"] = json!({"id":"Circular","confidence":"Check"});
    let mut files = package(&[root]);
    files.insert("calibration".into(), RUN.to_vec());
    let mut s = choose(&mut files, "S");
    let checked = gate(&files, &mut s, "S");
    assert_eq!(
        row(&checked, "confidence-cycle", "Root").outcome,
        Outcome::Fail
    );
    for id in ["S", "Root:L"] {
        let e = inspect(&mut files, id);
        assert_eq!(row(&e, "confidence-cycle", "Root").outcome, Outcome::Fail);
        if id == "S" {
            assert_eq!(row(&e, "evidence-binding", SINGLE).outcome, Outcome::Pass);
            assert_eq!(row(&e, "completeness", SINGLE).outcome, Outcome::Fail);
        }
        assert_eq!(
            e.options["gsn"]["items"][id]["structural_support"],
            "unexamined"
        );
    }
}

#[test]
fn a_supported_premise_does_not_establish_a_formal_goal_through_a_strategy() {
    let mut root = case("Root", &[]);
    let mut premise = root["nodes"][0].clone();
    premise["id"] = json!("Observed");
    root["nodes"][0]["claim_kind"] = json!("formal");
    root["links"][0]["from"] = json!("Observed");
    push(&mut root["nodes"], premise);
    push(&mut root["nodes"], node("Plan", "strategy"));
    for (id, from, to) in [("LP", "G1", "Plan"), ("LO", "Plan", "Observed")] {
        push(
            &mut root["links"],
            json!({"id":id,"kind":"supported_by","from":from,"to":to}),
        );
    }
    let mut files = package(&[root]);
    let mut selected = choose(&mut files, "Observed");
    let focused = evaluate(Purpose::Analyze, &selected, &files).unwrap();
    let items = &focused.options["gsn"]["items"];
    assert_eq!(items["Observed"]["structural_support"], "available");
    assert_eq!(items["Plan"]["structural_support"], "available");
    assert_eq!(items["G1"]["gap"], "missing evidence of the claimed kind");
    assert_eq!(
        items["G1"]["gap"],
        row(&focused, "unsupported-goal", "G1").reason
    );
    assert_eq!(
        row(&focused, "completeness", SINGLE).outcome,
        Outcome::Unknown
    );
    let checked = gate(&files, &mut selected, "Observed");
    assert_eq!(checked.obligations, focused.obligations);
    assert!(!checked.complete());
    selected.gsn = None;
    let local = evaluate(Purpose::Analyze, &selected, &files).unwrap();
    assert_eq!(
        row(&local, "completeness", SINGLE).outcome,
        Outcome::Unknown
    );
    assert!(!local.complete());
}

#[test]
fn open_confidence_and_counter_goals_explain_their_own_gaps() {
    let mut root = case("Root", &[]);
    let mut check = root["nodes"][0].clone();
    check["id"] = json!("Check");
    check["status"] = json!("not_run");
    push(&mut root["nodes"], check);
    root["links"][0]["claim_point"] = json!({"id":"P","confidence":"Check"});
    push(
        &mut root["links"],
        json!({"id":"LS","kind":"supported_by","from":"Check","to":"S"}),
    );
    let e = inspect(&mut package(&[root.clone()]), "Check");
    assert_eq!(row(&e, "open-element", "Check").reason, "not_run");
    assert_eq!(row(&e, "claim-point", "P").outcome, Outcome::Unknown);
    assert_eq!(row(&e, "completeness", SINGLE).outcome, Outcome::Unknown);
    assert_eq!(
        e.options["gsn"]["items"]["Check"]["gap"],
        "dependency incomplete"
    );

    let mut counter = node("Counter", "goal");
    counter["claim_kind"] = json!("design_goal");
    counter["status"] = json!("planned");
    push(&mut root["nodes"], counter);
    push(
        &mut root["links"],
        json!({"id":"D","kind":"challenges","from":"Counter","to":"LS"}),
    );
    let e = inspect(&mut package(&[root]), "Counter");
    assert_eq!(e.options["gsn"]["items"]["D"]["challenge_status"], "open");
    assert_eq!(
        e.options["gsn"]["items"]["Counter"]["gap"],
        "dependency incomplete"
    );
}

#[test]
fn spanning_confidence_does_not_import_siblings_through_a_leg_or_context() {
    let mut root = case("Root", &["Left", "Right", "Confidence"]);
    root["nodes"][0]["claim_kind"] = json!("formal");
    root["nodes"][1]["kind"] = json!("module");
    root["nodes"][1]["away"] = json!({"module":"Left"});
    root["links"].as_array_mut().unwrap().pop();
    for link in root["links"].as_array_mut().unwrap() {
        link["claim_point"] = json!({"id":"P","confidence":"A2"});
    }
    push(&mut root["nodes"], node("Scope", "context"));
    push(
        &mut root["links"],
        json!({"id":"LC","kind":"in_context_of","from":"G1","to":"Scope"}),
    );
    let mut files = package(&[
        root,
        case("Left", &[]),
        case("Right", &[]),
        case("Confidence", &[]),
    ]);
    for selector in ["Left:S", "Root:Scope"] {
        let e = inspect(&mut files, selector);
        let items = &e.options["gsn"]["items"];
        assert_eq!(items["Root:A2"]["reference"], "Confidence:G1");
        assert_eq!(items["Confidence:S"]["bindings"][0]["status"], "matched");
        assert_eq!(
            items["Root:G1"]["gap"],
            "missing evidence of the claimed kind"
        );
        for id in ["Root:L1", "Root:A1", "Right:G1", "Right:S"] {
            assert!(items.get(id).is_none(), "{selector}: {id}");
        }
        assert_eq!(items.get("Root:L0").is_some(), selector == "Left:S");
        assert_eq!(items.get("Left:G1").is_some(), selector == "Left:S");
    }
    let local = inspect(&mut files, "Scope");
    for id in ["A0", "A1", "A2"] {
        assert_eq!(
            row(&local, "external-support", id).outcome,
            Outcome::Unknown
        );
    }
    assert_eq!(
        row(&local, "completeness", SINGLE).outcome,
        Outcome::Unknown
    );
}

#[test]
fn shared_product_imports_keep_both_parent_paths_and_the_unrelated_failure() {
    let mut left = case("Left", &["Shared"]);
    left["nodes"][1]["kind"] = json!("module");
    left["nodes"][1]["away"] = json!({"module":"Shared"});
    let mut other = case("Other", &[]);
    other["nodes"][1]["status"] = json!("not_run");
    let mut files = package(&[
        case("Root", &["Left", "Right", "Other"]),
        left,
        case("Right", &["Shared"]),
        case("Shared", &[]),
        other,
    ]);
    let baseline = evaluate(Purpose::Analyze, &selection(&mut files), &files).unwrap();
    let mut exam = inspect(&mut files, "Shared:G1");
    assert!(!exam.complete());
    let view = exam.options.remove("gsn").unwrap();
    assert_eq!(exam, baseline);
    assert_eq!(view["root"], "Root:G1");
    assert_eq!(
        view["items"]["Shared:G1"]["structural_support"],
        "available"
    );
    assert_eq!(
        view["items"]["Root:G1"]["structural_support"],
        "unavailable"
    );
    assert_eq!(view["items"]["Root:G1"]["gap"], "dependency incomplete");
    assert_eq!(
        view["items"]["Shared:S"]["bindings"][0]["key"],
        "Shared/run.txt"
    );
    assert_eq!(view["dependencies"], json!(["Shared:L", "Shared:S"]));
    assert_eq!(
        view["affected"],
        json!([
            "Left:A0", "Right:A0", "Left:L0", "Right:L0", "Left:G1", "Right:G1", "Root:A0",
            "Root:A1", "Root:L0", "Root:L1", "Root:G1"
        ])
    );
    assert_eq!(view["items"]["Left:A0"]["reference"], "Shared:G1");
    assert_eq!(view["items"]["Right:A0"]["reference"], "Shared:G1");
    assert!(view["items"].get("Other:G1").is_none());
    change(&mut files, |s| s["cases"].as_array_mut().unwrap().reverse());
    assert_eq!(inspect(&mut files, "Shared:G1").options["gsn"], view);
}

#[test]
fn missing_stale_ambiguous_and_circular_originals_do_not_produce_paths() {
    let root = case("Root", &["Child"]);
    let mut files = package(&[root.clone(), case("Child", &[])]);
    let s = choose(&mut files, "Child:G1");
    let mut child = files.remove("Child/assurance-case.json").unwrap();
    let missing = evaluate(Purpose::Analyze, &s, &files).unwrap();
    assert_eq!(missing.options["gsn"]["status"], "unexamined");
    child.push(b' ');
    files.insert("Child/assurance-case.json".into(), child);
    let stale = inspect(&mut files, "Root:A0");
    assert_eq!(row(&stale, "case-original", "Child").reason, "pin_mismatch");
    assert!(stale.options["gsn"].get("items").is_none());
    let cycle = inspect(
        &mut package(&[root.clone(), case("Child", &["Root"])]),
        "Child:G1",
    );
    assert_eq!(row(&cycle, "case-cycle", "Root").outcome, Outcome::Fail);
    assert_eq!(cycle.options["gsn"]["status"], "unexamined");
    let mut inconsistent = root;
    inconsistent["case"]["modules"] = json!([]);
    let bad = inspect(&mut package(&[inconsistent, case("Child", &[])]), "Root:A0");
    assert_eq!(
        row(&bad, "case-reference", "Root:A0").outcome,
        Outcome::Fail
    );
    assert_eq!(bad.options["gsn"]["status"], "unexamined");
    for (field, value, criterion) in [("id", "G1", "id_namespace"), ("to", "G1", "cycle")] {
        let mut single = case("Root", &[]);
        single["links"][0][field] = json!(value);
        let e = inspect(&mut package(&[single]), "G1");
        assert!(
            e.obligations
                .iter()
                .any(|o| o.criterion == criterion && o.outcome == Outcome::Fail)
        );
        assert_eq!(e.options["gsn"]["status"], "unexamined");
        assert_eq!(row(&e, "completeness", SINGLE).outcome, Outcome::Fail);
    }
}

#[test]
fn confidence_can_import_a_named_subgoal_but_needs_the_entire_member() {
    let mut root = case("Root", &[]);
    let mut away = node("A", "away_goal");
    away["away"] = json!({"module":"Child","goal":"Part"});
    push(&mut root["nodes"], away);
    root["case"]["modules"] = json!([{"id":"Child","title":"Child"}]);
    root["nodes"][1]["claim_point"] = json!({"id":"P","confidence":"A"});
    let mut child = case("Child", &[]);
    let mut part = child["nodes"][0].clone();
    part["id"] = json!("Part");
    push(&mut child["nodes"], part);
    child["nodes"][0]["status"] = json!("in_progress");
    child["links"][0]["from"] = json!("Part");
    push(
        &mut child["links"],
        json!({"id":"LP","kind":"supported_by","from":"G1","to":"Part"}),
    );
    let mut files = package(&[root, child]);

    let focused = inspect(&mut files, "Root:S");
    let g = &focused.options["gsn"];
    assert_eq!(g["items"]["Root:S"]["claim_point"]["confidence"], "Root:A");
    assert_eq!(g["items"]["Root:A"]["reference"], "Child:Part");
    assert_eq!(g["items"]["Child:Part"]["structural_support"], "available");
    assert_eq!(g["items"]["Root:S"]["structural_support"], "unavailable");
    assert_eq!(
        row(&focused, "claim-point", "Root:P").outcome,
        Outcome::Unknown
    );
    let impact = inspect(&mut files, "Child:G1");
    assert!(
        impact.options["gsn"]["affected"]
            .as_array()
            .unwrap()
            .contains(&json!("Root:G1"))
    );

    // The same inventory contains both products; a single-case selection never joins them.
    let mut s = choose(&mut files, "S");
    let checked = gate(&files, &mut s, "S");
    assert_eq!(
        row(&checked, "external-support", "A").outcome,
        Outcome::Unknown
    );
    let local = inspect(&mut files, "S");
    assert_eq!(
        local.options["gsn"]["items"]["A"]["structural_support"],
        "unexamined"
    );
    assert!(local.options["gsn"]["items"].get("Child:Part").is_none());
    assert_eq!(
        row(&local, "external-support", "A").outcome,
        Outcome::Unknown
    );
    assert_eq!(row(&local, "claim-point", "P").outcome, Outcome::Unknown);
    assert_eq!(
        row(&local, "completeness", SINGLE).outcome,
        Outcome::Unknown
    );
    assert!(!local.complete());
}

#[test]
fn a_reader_mismatch_duplicate_key_or_unsealed_original_cannot_supply_a_claim() {
    let mut doc = case("Root", &[]);
    doc["format"] = json!(assurance_case::FORMAT_V1);
    let mut files = package(&[doc]);
    let s = choose(&mut files, "G1");
    assert_eq!(
        evaluate(Purpose::Analyze, &s, &files).unwrap_err().pointer,
        "/format"
    );
    let mut files = package(&[case("Root", &[])]);
    let original = files[SINGLE].clone();
    let mut duplicate = br#"{"nodes":[],"#.to_vec();
    duplicate.extend(original.iter().skip(1));
    files.insert(SINGLE.into(), duplicate);
    let s = choose(&mut files, "G1");
    assert!(evaluate(Purpose::Analyze, &s, &files).is_err());
    files.insert(SINGLE.into(), original);
    assert_eq!(
        evaluate(Purpose::Analyze, &s, &files).unwrap_err().code,
        Code::BindingMismatch
    );
    let evidence = files.remove("Root/run.txt").unwrap();
    let s = choose(&mut files, "S");
    files.insert("Root/run.txt".into(), evidence);
    let unlisted = evaluate(Purpose::Analyze, &s, &files).unwrap();
    let binding = &unlisted.options["gsn"]["items"]["S"]["bindings"][0];
    assert_eq!(binding["status"], "absent");
    assert_eq!(binding["observed_sha256"], Value::Null);
    assert!(!unlisted.complete());
}

#[test]
fn single_case_accepts_256_nodes_and_links_but_not_one_more_of_either() {
    let mut root = case("Root", &[]);
    let mut part = root["nodes"][0].clone();
    part["id"] = json!("Part");
    push(&mut root["nodes"], part);
    for (id, from, to) in [("LP", "G1", "Part"), ("LS", "Part", "S")] {
        push(
            &mut root["links"],
            json!({"id":id,"kind":"supported_by","from":from,"to":to}),
        );
    }
    // Three nodes and three links share the Solution. Each context adds one of each.
    for i in 3..256 {
        let id = format!("C{i}");
        push(&mut root["nodes"], node(&id, "context"));
        push(
            &mut root["links"],
            json!({"id":format!("L{i}"),"kind":"in_context_of","from":"G1","to":id}),
        );
    }
    assert!(inspect(&mut package(&[root.clone()]), "S").complete());
    let mut files = package(&[root.clone()]);
    let mut selection = choose(&mut files, "S");
    assert!(gate(&files, &mut selection, "S").complete());
    for field in ["nodes", "links"] {
        let mut over = root.clone();
        push(&mut over[field], Value::Null);
        let mut files = package(&[over]);
        let mut s = choose(&mut files, "S");
        let err = evaluate(Purpose::Analyze, &s, &files).unwrap_err();
        s.gsn = Some(GsnSelection::case_check(None).unwrap());
        assert_eq!(
            evaluate(Purpose::Analyze, &s, &files).unwrap_err().code,
            Code::Limit
        );
        assert_eq!(err.code, Code::Limit);
        assert_eq!(err.key, Some(support::key(SINGLE)));
        assert_eq!(err.next, critx_wire::Action::SelectLess);
    }
}

#[test]
fn selection_and_output_bounds_are_inclusive() {
    let max = "a".repeat(64);
    assert!(format!("{max}:{max}").parse::<GsnSelection>().is_ok());
    for id in [
        "",
        ":G1",
        "1:G1",
        "Root:",
        "Root:S:G1",
        "G.1",
        " G1",
        "../G",
        &format!("{max}x"),
        &format!("{max}x:S"),
    ] {
        let e = id.parse::<GsnSelection>().unwrap_err();
        assert_eq!(e.pointer, "/gsn");
        assert_eq!(e.next, critx_wire::Action::FixInput);
    }
    let mut files = package(&[case("Root", &[])]);
    for selector in ["Missing:G1", "Root:Missing", "Missing"] {
        let s = choose(&mut files, selector);
        assert_eq!(
            evaluate(Purpose::Analyze, &s, &files).unwrap_err().pointer,
            "/gsn"
        );
    }
    let mut s = choose(&mut files, "L");
    s.subjects.push(binding(SET, &files[SET], FORMAT));
    assert_eq!(
        evaluate(Purpose::Analyze, &s, &files).unwrap_err().pointer,
        "/subjects"
    );
    s.subjects.pop();
    let run = |limit| {
        let mut limits = Limits::default();
        limits.json.max_bytes = limit;
        let mut views = critx_cert::BindingViews::default();
        views
            .sets
            .insert(critx_cert::ViewId::Delivery, support::set(&files));
        critx_cert::examine(Purpose::Analyze, &s, views, &limits)
    };
    let estimate = run(65536).unwrap().canonical_bytes().unwrap().len();
    let size = run(estimate).unwrap().canonical_bytes().unwrap().len();
    for bytes in [size, size + 1] {
        assert!(run(bytes).unwrap().complete());
    }
    let over = run(size - 1).unwrap_err();
    assert_eq!(over.code, Code::Limit);
    assert_eq!(over.next, critx_wire::Action::SelectLess);
    assert_eq!(over.node_pointer.as_deref(), Some("/options/gsn"));
}

#[cfg(all(feature = "cli", feature = "mcp"))]
#[test]
fn shipped_case_text_and_structured_content_keep_the_whole_examination() {
    use super::frontends::{ROOT, command, server, tools_list};
    use std::path::Path;
    let input = "examples/assurance-case/inventory.json";
    let args = [
        "analyze",
        "case.json",
        "--input",
        input,
        "--reader",
        assurance_case::FORMAT,
        "--gsn",
        "G-behaviour",
    ];
    let (exit, bytes) = command(Path::new(ROOT), &args);
    assert_eq!(exit, 1);
    let exam = Examination::decode(&bytes, &Limits::default()).unwrap();
    let view = &exam.options["gsn"];
    assert_eq!(
        view["items"]["G-behaviour"]["structural_support"],
        "available"
    );
    assert_eq!(view["items"]["A-snapshot"]["kind"], "assumption");
    assert_eq!(view["items"]["C-scope"]["kind"], "context");
    assert_eq!(view["items"]["J-aspects"]["kind"], "justification");
    assert_eq!(
        view["items"]["Sn-run"]["evidence"]["class"],
        "technical_check"
    );
    assert_eq!(
        row(&exam, "unsupported-goal", "G-restart").outcome,
        Outcome::Unknown
    );
    assert_eq!(
        view["affected"],
        json!(["L-6", "S-aspects", "L-1", "G-fit"])
    );
    assert!(view["items"].get("G-restart").is_none());
    let schema = serde_json::from_slice(critx_cert::SCHEMA).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let mut value: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(validator.is_valid(&value));
    value["options"]["gsn"]["items"]["G-behaviour"]["structural_support"] = json!("true");
    assert!(!validator.is_valid(&value));

    let request = json!({"operation":"analyze","entry":"case.json",
        "options":{"input":input,"reader":assurance_case::FORMAT,"gsn":"G-behaviour","format":"text"}});
    let tools: Value = serde_json::from_str(&tools_list(&[])).unwrap();
    let tool = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "critx_cert_evaluate")
        .unwrap();
    let input_schema = jsonschema::validator_for(&tool["inputSchema"]).unwrap();
    assert!(input_schema.is_valid(&request));
    let mut wrong = request.clone();
    wrong["options"]["gsn"] = json!(["G1"]);
    assert!(!input_schema.is_valid(&wrong));
    let (code, text) = command(
        Path::new(ROOT),
        &[args.as_slice(), &["--format", "text"]].concat(),
    );
    assert_eq!(code, 1);
    let response = server(&["--root", ROOT], &[("critx_cert_evaluate", request)]).remove(0);
    assert!(!response.is_error);
    assert_eq!(response.record, bytes);
    assert_eq!(response.text.as_bytes(), text);
    for expected in [
        "GSN G-behaviour",
        "A generated index contains the required release entry.",
        "technical_check",
        "matched evidence/index-run.txt",
        "G-fit",
        "G-restart",
    ] {
        assert!(response.text.contains(expected), "{expected}");
    }
}

#[cfg(all(feature = "cli", feature = "mcp"))]
#[test]
fn case_check_presentations_keep_an_unrelated_gap_and_the_same_digest() {
    use super::frontends::{ROOT, command, server};
    use std::path::Path;
    let input = "examples/assurance-case/inventory.json";
    let args = [
        "assurance-case-check",
        "case.json",
        "--input",
        input,
        "--gsn",
        "G-behaviour",
    ];
    let (_, bytes) = command(Path::new(ROOT), &args);
    let e = Examination::decode(&bytes, &Limits::default()).unwrap();
    assert_eq!(e.purpose, Purpose::Analyze);
    assert_eq!(
        e.options["gsn"]["items"]["G-behaviour"]["structural_support"],
        "available"
    );
    assert_eq!(
        row(&e, "unsupported-goal", "G-restart").outcome,
        Outcome::Unknown
    );
    let schema = serde_json::from_slice(critx_cert::SCHEMA).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let mut record: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(validator.is_valid(&record));
    record["options"]["assurance_case_check"]["reader"] = json!(FORMAT);
    assert!(!validator.is_valid(&record));

    let caps = critx_cert::capabilities::record();
    let check = &caps["assurance_case_check"];
    assert_eq!(check["command"], args[0]);
    assert_eq!(check["input_required"], true);
    assert_eq!(caps["purposes"].as_object().unwrap().len(), 7);
    let mut request = check["mcp"].clone();
    request["entry"] = json!("case.json");
    request["options"]["input"] = json!(input);
    request["options"]["gsn"] = json!("G-behaviour");
    for format in ["json", "text", "junit"] {
        let (exit, output) = command(
            Path::new(ROOT),
            &[args.as_slice(), &["--format", format]].concat(),
        );
        assert_eq!(exit, 1);
        request["options"]["format"] = json!(format);
        let response = server(
            &["--root", ROOT],
            &[("critx_cert_evaluate", request.clone())],
        )
        .remove(0);
        assert!(!response.is_error);
        assert_eq!(response.record, bytes);
        assert_eq!(response.text.as_bytes(), output);
        if format != "json" {
            assert!(
                response
                    .text
                    .contains(&critx_wire::sha256_digest(&bytes).to_string())
            );
            assert!(response.text.contains("G-restart"));
        }
        if format == "junit" {
            assert!(response.text.contains("<failure type=\"Unknown\""));
        }
    }
}

#[test]
fn case_check_locates_conflicting_bindings_with_or_without_focus() {
    let mut files = package(&[case("Root", &[])]);
    let mut s = choose(&mut files, "S");
    let refused = |selection: &mut Selection, field: &str| {
        for (gsn, pointer) in [
            ("S".parse().unwrap(), "/gsn"),
            (GsnSelection::case_check(None).unwrap(), field),
            (GsnSelection::case_check(Some("S")).unwrap(), field),
        ] {
            selection.gsn = Some(gsn);
            let error = evaluate(Purpose::Analyze, selection, &files).unwrap_err();
            assert_eq!(error.code, Code::MalformedInput);
            assert_eq!(error.pointer, pointer);
            assert_eq!(error.next, critx_wire::Action::FixInput);
        }
    };
    s.plan = Some(binding("plan.json", b"{}", critx_protocol::Plan::FORMAT));
    refused(&mut s, "/plan");
    s.plan = None;
    s.views.insert(
        critx_cert::ViewId::Baseline(support::key("plan.json")),
        s.inventory.clone().unwrap(),
    );
    refused(&mut s, "/views");
}

#[cfg(all(feature = "cli", feature = "mcp"))]
#[test]
fn case_check_reports_the_offending_request_field_before_loading_inputs() {
    use super::frontends::{ROOT, command, server};
    use std::path::Path;
    let input = "examples/assurance-case/inventory.json";
    for focus in [None, Some("G-behaviour")] {
        let mut args = vec!["assurance-case-check", "", "--input", input];
        let mut options = json!({"input":input,"assurance_case_check":true});
        if let Some(id) = focus {
            args.extend(["--gsn", id]);
            options["gsn"] = json!(id);
        }
        let (exit, bytes) = command(Path::new(ROOT), &args);
        assert_eq!(exit, 2);
        let request = |entry, options: Value| {
            (
                "critx_cert_evaluate",
                json!({"operation":"analyze","entry":entry,"options":options}),
            )
        };
        let mut views = options.clone();
        views["views"] = json!(["baseline:plan.json=other.json"]);
        let mut plan = options.clone();
        plan["plan"] = json!("plan.json");
        let calls = [
            request("", options),
            request("case.json", views),
            request("case.json", plan),
        ];
        let answers = server(&["--root", ROOT], &calls);
        assert_eq!(answers[0].record, bytes);
        for (answer, pointer) in answers.iter().zip(["/entry", "/views", "/plan"]) {
            assert!(answer.is_error);
            let error: critx_cert::Refusal = serde_json::from_slice(&answer.record).unwrap();
            assert_eq!(error.code, Code::MalformedInput);
            assert_eq!(error.pointer, pointer);
            assert_eq!(error.next, critx_wire::Action::FixInput);
        }
    }
}

#[cfg(all(feature = "cli", feature = "mcp"))]
#[test]
fn case_check_refuses_other_readers_and_invalid_focus() {
    use super::frontends::{command, server};
    let mut files = package(&[case("Root", &[])]);
    let mut s = choose(&mut files, "S");
    s.gsn = Some(GsnSelection::case_check(None).unwrap());
    assert_eq!(
        evaluate(Purpose::Assess, &s, &files).unwrap_err().code,
        Code::InvalidRelationship
    );
    s.inventory = None;
    assert_eq!(
        evaluate(Purpose::Analyze, &s, &files).unwrap_err().pointer,
        "/inventory"
    );

    let (dir, inline) = originals(&files);
    let args = ["assurance-case-check", SINGLE, "--input", "inventory.json"];
    let refused = |base: &[&str], extra: &[&str], pointer: &str| {
        let (exit, output) = command(&dir.0, &[base, extra].concat());
        assert_eq!(exit, 2);
        let refusal: critx_cert::Refusal = serde_json::from_slice(&output).unwrap();
        assert_eq!(refusal.code, Code::MalformedInput);
        assert_eq!(refusal.pointer, pointer);
        assert_eq!(refusal.next, critx_wire::Action::FixInput);
    };
    let missing = ["assurance-case-check", "--input", "inventory.json"];
    refused(&missing, &[], "/arguments/entry");
    refused(&missing, &["--gsn", "S"], "/arguments/entry");
    refused(&args[..2], &[], "/arguments/input");
    refused(&args, &["CASE"], "/arguments/unexpected");
    refused(&args, &["--reader", FORMAT], "/arguments/unexpected");
    refused(&args, &["--gsn", "S", "--gsn", "L"], "/arguments/gsn");
    refused(&args, &["--format", "xml"], "/format");
    let request = json!({"operation":"analyze","entry":SINGLE,"artifacts":inline,
        "options":{"input":"inventory.json","assurance_case_check":true,"format":"text"}});
    for id in ["Root:S", "Missing", "G.1"] {
        let mut bad = request.clone();
        bad["options"]["gsn"] = json!(id);
        let response = server(&[], &[("critx_cert_evaluate", bad)]).remove(0);
        let (exit, output) = command(
            &dir.0,
            &[args.as_slice(), &["--gsn", id, "--format", "text"]].concat(),
        );
        assert_eq!(exit, 2);
        assert!(response.is_error);
        assert_eq!(response.record, output);
        let refusal: critx_cert::Refusal = serde_json::from_slice(&output).unwrap();
        assert_eq!(refusal.pointer, "/gsn");
        assert_eq!(refusal.next, critx_wire::Action::FixInput);
    }
    for (key, value) in [
        ("reader", json!(FORMAT)),
        ("reader", json!(assurance_case::FORMAT_V1)),
        ("input", Value::Null),
    ] {
        let mut bad = request.clone();
        bad["options"][key] = value;
        assert!(server(&[], &[("critx_cert_evaluate", bad)])[0].is_error);
    }
    for field in ["gsn", "assurance_case_check"] {
        let mut bad = request.clone();
        bad["options"][field] = json!(["S"]);
        assert!(serde_json::from_value::<critx_cert::mcp::Request>(bad).is_err());
    }
}

#[cfg(all(feature = "cli", feature = "mcp"))]
#[test]
fn gate_requires_the_exact_inventoried_v2_subject_before_examination() {
    use super::frontends::{command, server};
    let mut files = package(&[case("Root", &[])]);
    support::seal(&mut files);
    let refused = |files: &Files, expected| {
        let (dir, inline) = originals(files);
        let (exit, output) = command(
            &dir.0,
            &["assurance-case-check", SINGLE, "--input", "inventory.json"],
        );
        assert_eq!(exit, 2);
        let refusal: critx_cert::Refusal = serde_json::from_slice(&output).unwrap();
        assert_eq!(refusal.code, expected);
        let request = json!({"operation":"analyze","entry":SINGLE,"artifacts":inline,
            "options":{"input":"inventory.json","assurance_case_check":true}});
        let response = server(&[], &[("critx_cert_evaluate", request)]).remove(0);
        assert!(response.is_error);
        assert_eq!(response.record, output);
    };
    let mut original = files.remove(SINGLE).unwrap();
    refused(&files, Code::MissingArtifact);
    original.push(b' ');
    files.insert(SINGLE.into(), original);
    refused(&files, Code::BindingMismatch);
    files.insert(
        SINGLE.into(),
        br#"{"format":"critx.assurance-case/1"}"#.to_vec(),
    );
    support::seal(&mut files);
    refused(&files, Code::MalformedInput);
}

#[cfg(all(feature = "cli", feature = "mcp"))]
#[test]
fn linked_stdio_and_command_share_native_results_and_selector_refusals() {
    use super::frontends::{command, server};
    let mut files = package(&[case("Root", &["Child"]), case("Child", &[])]);
    let exam = inspect(&mut files, "Child:L");
    let (dir, inline) = originals(&files);
    let (_, bytes) = command(&dir.0, &["capabilities"]);
    let caps: Value = serde_json::from_slice(&bytes).unwrap();
    let limits = &caps["limits"]["examination"]["gsn"];
    assert_eq!(limits["max_bindings"], 16_384);
    assert_eq!(limits["max_single_container_entries"], 256);
    assert_eq!(caps["gsn_selection"]["readers"][FORMAT], "CASE:ID");
    assert_eq!(
        caps["gsn_selection"]["readers"][assurance_case::FORMAT],
        "ID"
    );
    assert!(
        caps["gsn_selection"]["readers"]
            .get(assurance_case::FORMAT_V1)
            .is_none()
    );
    for (op, reader, id, code) in [
        ("analyze", FORMAT, "Child:L", 0),
        ("analyze", FORMAT, "G1", 2),
        ("analyze", FORMAT, "Child:bad:id", 2),
        ("analyze", FORMAT, "Other:G1", 2),
        ("analyze", assurance_case::FORMAT, "Child:G1", 2),
        ("analyze", assurance_case::FORMAT_V1, "G1", 2),
        ("analyze", "bytes", "G1", 2),
        ("verify", FORMAT, "Child:G1", 2),
    ] {
        let (exit, output) = command(
            &dir.0,
            &[
                op,
                SET,
                "--input",
                "inventory.json",
                "--reader",
                reader,
                "--gsn",
                id,
            ],
        );
        assert_eq!(exit, code);
        if exit == 0 {
            assert_eq!(output, exam.canonical_bytes().unwrap());
        } else {
            let error: critx_cert::Refusal = serde_json::from_slice(&output).unwrap();
            assert_eq!(error.pointer, "/gsn");
            assert_eq!(error.next, critx_wire::Action::FixInput);
        }
        let request = json!({"operation":op,"entry":SET,"artifacts":inline,
            "options":{"input":"inventory.json","reader":reader,"gsn":id}});
        let answer = server(&[], &[("critx_cert_evaluate", request)]).remove(0);
        assert_eq!(answer.is_error, code == 2);
        assert_eq!(answer.record, output);
        assert_eq!(answer.text.as_bytes(), output);
    }
    let args = ["analyze", SET, "--reader", FORMAT, "--gsn", "Child:G1"];
    assert_eq!(command(&dir.0, &args).0, 2);
    assert_eq!(
        command(
            &dir.0,
            &[
                args.as_slice(),
                &["--input", "inventory.json", "--gsn", "Root:G1"]
            ]
            .concat()
        )
        .0,
        2
    );
}
