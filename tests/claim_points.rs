//! CERT's own reading of claim points (GSN 1:5) and evidence classes: the
//! same places, refusals and counts the Workflow check applies, reported as
//! structural defects.
#![expect(
    clippy::indexing_slicing,
    clippy::similar_names,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
use critx_cert::assurance_case::{self, ClaimPoint, Examination};
use serde_json::{Value, json};

const CHECK_RS: &[u8] = b"#[test] fn holds() {}\n";
const REVIEW: &[u8] = b"Reviewed the inference; accepted.\n";
const DESIGN: &[u8] = b"Design record.\n";

fn digest(bytes: &[u8]) -> String {
    critx_wire::sha256_digest(bytes).to_string()
}

fn goal(id: &str, claim: &str) -> Value {
    json!({"id": id, "kind": "goal", "statement": format!("Statement of {id}."), "status": "planned",
        "undeveloped": false, "uninstantiated": false, "claim_kind": claim})
}

fn undeveloped(id: &str) -> Value {
    let mut node = goal(id, "design_goal");
    node["undeveloped"] = json!(true);
    node
}

fn plain(id: &str, kind: &str) -> Value {
    json!({"id": id, "kind": kind, "statement": format!("Statement of {id}."), "status": "planned",
        "undeveloped": false, "uninstantiated": false})
}

fn solution(id: &str, path: &str, bytes: &[u8], kind: &str, dimension: &str, class: &str) -> Value {
    let mut node = plain(id, "solution");
    node["evidence"] = json!({"path": path, "sha256": digest(bytes), "kind": kind, "dimension": dimension, "class": class});
    if class == "technical_check" {
        node["evidence"]["property"] = json!(format!("The property {id} checks."));
    }
    node
}

fn link(id: &str, kind: &str, from: &str, to: &str) -> Value {
    json!({"id": id, "kind": kind, "from": from, "to": to})
}

fn point(id: &str, confidence: &str) -> Value {
    json!({"id": id, "confidence": confidence})
}

/// The Workflow test's case: claim points on the `SupportedBy` from G1 to its
/// Strategy (CP1), an `InContextOf` (CP2), a Solution (CP3) and a Context (CP4).
fn case_value() -> Value {
    let mut cq1 = goal("CQ1", "design_goal");
    cq1["status"] = json!("supported");
    let mut snq1 = solution(
        "SnQ1",
        "review.txt",
        REVIEW,
        "review",
        "independently_reviewed",
        "human_review",
    );
    snq1["status"] = json!("supported");
    let mut c1 = plain("C1", "context");
    c1["claim_point"] = point("CP4", "CQ4");
    let mut sn1 = solution(
        "Sn1",
        "check.rs",
        CHECK_RS,
        "observed",
        "observed_execution",
        "technical_check",
    );
    sn1["claim_point"] = point("CP3", "CQ3");
    let mut g1_s1 = link("L-G1-S1", "supported_by", "G1", "S1");
    g1_s1["claim_point"] = point("CP1", "CQ1");
    let mut g1_c1 = link("L-G1-C1", "in_context_of", "G1", "C1");
    g1_c1["claim_point"] = point("CP2", "CQ2");
    json!({"format": "critx.assurance-case/2",
        "case": {"id": "claims", "title": "Claim points", "subject": "A test subject", "root_goal": "G1",
            "revision": {"number": 1, "predecessor_sha256": null}, "modules": [{"id": "Confidence", "title": "Confidence arguments"}]},
        "nodes": [goal("G1", "design_goal"), c1, plain("S1", "strategy"), goal("G2", "observed"), undeveloped("G3"), sn1,
            cq1, snq1,
            undeveloped("CQ2"), undeveloped("CQ3"), undeveloped("CQ4")],
        "links": [g1_s1, g1_c1, link("L-S1-G2", "supported_by", "S1", "G2"), link("L-S1-G3", "supported_by", "S1", "G3"),
            link("L-G2-Sn1", "supported_by", "G2", "Sn1"), link("L-CQ1-SnQ1", "supported_by", "CQ1", "SnQ1")],
        "authority_boundary": {"domain_acceptance": false, "external_authority": false}})
}

fn examine(case: &Value) -> Examination {
    let raw = serde_json::to_vec(case).unwrap();
    assurance_case::examine("assurance/case.json", &raw, &|key| match key {
        "assurance/check.rs" => Some(CHECK_RS),
        "assurance/review.txt" => Some(REVIEW),
        "assurance/design.txt" => Some(DESIGN),
        _ => None,
    })
}

fn codes(examination: &Examination) -> Vec<(&'static str, &str)> {
    examination
        .defects
        .iter()
        .map(|defect| (defect.code, defect.element.as_str()))
        .collect()
}

fn defect(case: &Value, code: &str, element: &str) {
    let examination = examine(case);
    assert!(
        examination
            .defects
            .iter()
            .any(|defect| defect.code == code && defect.element == element),
        "expected {code} at {element}: {:?}",
        codes(&examination)
    );
    assert_eq!(examination.outcome(), "fail");
}

fn node_mut<'a>(case: &'a mut Value, id: &str) -> &'a mut Value {
    case["nodes"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|node| node["id"] == id)
        .unwrap()
}

#[test]
fn claim_points_are_read_on_relationships_solutions_and_contexts_with_their_confidence_arguments() {
    let examination = examine(&case_value());
    assert!(examination.structure_ok(), "{:?}", codes(&examination));
    assert!(examination.binding_ok());
    let placed: Vec<(&str, &str, &str, &str)> = examination
        .claim_points
        .iter()
        .map(|point: &ClaimPoint| {
            (
                point.id.as_str(),
                point.on,
                point.targets[0].as_str(),
                point.confidence.as_str(),
            )
        })
        .collect();
    assert_eq!(
        placed,
        [
            ("CP4", "element", "C1", "CQ4"),
            ("CP3", "element", "Sn1", "CQ3"),
            ("CP1", "relationship", "L-G1-S1", "CQ1"),
            ("CP2", "relationship", "L-G1-C1", "CQ2"),
        ]
    );
    assert_eq!(examination.counts["claim_points"], 4);
    assert_eq!(examination.counts["solutions_technical_check"], 1);
    assert_eq!(examination.counts["solutions_human_review"], 1);
    assert_eq!(examination.counts["solutions_design_record"], 0);
    // The confidence arguments hang off their claim points; their gaps keep the case incomplete.
    assert_eq!(examination.outcome(), "incomplete");
    let gaps: Vec<&str> = examination
        .unsupported_goals
        .iter()
        .map(|gap| gap.goal.as_str())
        .collect();
    for gap in ["CQ2", "CQ3", "CQ4"] {
        assert!(gaps.contains(&gap), "{gap} in {gaps:?}");
    }
    assert!(!gaps.contains(&"CQ1"));
}

#[test]
fn a_claim_point_naming_no_confidence_argument_is_a_defect() {
    for confidence in ["CQ9", "Sn1", "S1", "G1", "C1"] {
        let mut case = case_value();
        case["links"][0]["claim_point"]["confidence"] = json!(confidence);
        defect(&case, "claim_point_confidence", "L-G1-S1");
    }
    let mut case = case_value();
    node_mut(&mut case, "Sn1")["claim_point"] = json!({"id": "CP3"});
    defect(&case, "claim_point", "Sn1");
    let mut case = case_value();
    node_mut(&mut case, "Sn1")["claim_point"]["id"] = json!("CP 3");
    defect(&case, "claim_point", "Sn1");
    // An Away Goal stands for a confidence argument in another module.
    let mut case = case_value();
    let mut away = plain("AQ5", "away_goal");
    away["away"] = json!({"module": "Confidence", "goal": "G-trust"});
    let mut c2 = plain("C2", "context");
    c2["claim_point"] = point("CP5", "AQ5");
    case["nodes"].as_array_mut().unwrap().extend([away, c2]);
    case["links"]
        .as_array_mut()
        .unwrap()
        .push(link("L-G2-C2", "in_context_of", "G2", "C2"));
    let examination = examine(&case);
    assert!(examination.structure_ok(), "{:?}", codes(&examination));
    assert!(
        examination
            .claim_points
            .iter()
            .any(|point| point.id == "CP5" && point.confidence == "AQ5")
    );
}

#[test]
fn a_claim_point_on_one_leg_below_a_strategy_or_off_its_places_is_a_defect() {
    let mut case = case_value();
    case["links"][2]["claim_point"] = point("CP9", "CQ2");
    defect(&case, "claim_point_strategy_leg", "L-S1-G2");
    let mut case = case_value();
    node_mut(&mut case, "G2")["claim_point"] = point("CP9", "CQ2");
    defect(&case, "claim_point_place", "G2");
    let mut case = case_value();
    let mut challenge = link("L-X", "challenges", "CQ2", "G3");
    challenge["claim_point"] = point("CP9", "CQ3");
    case["links"].as_array_mut().unwrap().push(challenge);
    defect(&case, "claim_point_place", "L-X");
    let mut case = case_value();
    node_mut(&mut case, "C1")["claim_point"]["id"] = json!("CP3");
    defect(&case, "claim_point_id", "Sn1");
    // 1:5.3.5: one claim point spans every SupportedBy relationship of a Goal.
    let mut case = case_value();
    case["nodes"].as_array_mut().unwrap().push(solution(
        "Sn2",
        "check.rs",
        CHECK_RS,
        "observed",
        "observed_execution",
        "technical_check",
    ));
    case["links"][4]["claim_point"] = point("CP6", "CQ2");
    let mut g2_sn2 = link("L-G2-Sn2", "supported_by", "G2", "Sn2");
    case["links"].as_array_mut().unwrap().push(g2_sn2.clone());
    defect(&case, "claim_point_span", "L-G2-Sn1");
    g2_sn2["claim_point"] = point("CP6", "CQ2");
    *case["links"].as_array_mut().unwrap().last_mut().unwrap() = g2_sn2;
    let examination = examine(&case);
    assert!(examination.structure_ok(), "{:?}", codes(&examination));
    let spanning = examination
        .claim_points
        .iter()
        .find(|point| point.id == "CP6")
        .unwrap();
    assert_eq!(spanning.targets, ["L-G2-Sn1", "L-G2-Sn2"]);
}

#[test]
fn each_solution_carries_exactly_one_evidence_class_consistent_with_its_kind() {
    let mut case = case_value();
    node_mut(&mut case, "SnQ1")["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("class");
    defect(&case, "evidence", "SnQ1");
    let mut case = case_value();
    node_mut(&mut case, "SnQ1")["evidence"]["class"] = json!(["human_review", "design_record"]);
    defect(&case, "evidence_class", "SnQ1");
    let mut case = case_value();
    node_mut(&mut case, "Sn1")["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("property");
    defect(&case, "evidence_property", "Sn1");
    let mut case = case_value();
    node_mut(&mut case, "SnQ1")["evidence"]["property"] = json!("A property.");
    defect(&case, "evidence_property", "SnQ1");
    let mut case = case_value();
    node_mut(&mut case, "SnQ1")["evidence"]["class"] = json!("design_record");
    defect(&case, "evidence_class", "SnQ1");
    // An observed Goal takes no evidence of another kind, a design record above all.
    let mut case = case_value();
    *node_mut(&mut case, "Sn1") = solution(
        "Sn1",
        "design.txt",
        DESIGN,
        "design",
        "evidence_linked",
        "design_record",
    );
    defect(&case, "support_kind", "L-G2-Sn1");
    let mut case = case_value();
    *node_mut(&mut case, "Sn1") = solution(
        "Sn1",
        "check.rs",
        CHECK_RS,
        "design",
        "evidence_linked",
        "technical_check",
    );
    defect(&case, "support_kind", "L-G2-Sn1");
}

#[test]
fn the_shipped_cases_carry_one_class_per_solution() {
    for path in ["examples/assurance-case/case.json"] {
        let raw =
            std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap();
        let case: Value = serde_json::from_slice(&raw).unwrap();
        for node in case["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|node| node["kind"] == "solution")
        {
            assert!(
                node["evidence"]["class"].is_string(),
                "{path} {}",
                node["id"]
            );
        }
        let examination = assurance_case::examine(path, &raw, &|_| None);
        assert!(
            examination.defects.is_empty(),
            "{path}: {:?}",
            codes(&examination)
        );
    }
}

#[test]
fn a_version_one_case_is_read_as_before_and_version_two_members_are_defects_there() {
    let mut case = case_value();
    case["format"] = json!("critx.assurance-case/1");
    case["nodes"] = json!(
        case["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|node| !node["id"].as_str().unwrap().starts_with("CQ") && node["id"] != "SnQ1")
            .cloned()
            .map(|mut node| {
                node.as_object_mut().unwrap().remove("claim_point");
                if let Some(evidence) = node.get_mut("evidence").and_then(Value::as_object_mut) {
                    evidence.remove("class");
                    evidence.remove("property");
                }
                node
            })
            .collect::<Vec<_>>()
    );
    case["links"] = json!(
        case["links"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|link| link["from"] != "CQ1")
            .cloned()
            .map(|mut link| {
                link.as_object_mut().unwrap().remove("claim_point");
                link
            })
            .collect::<Vec<_>>()
    );
    let examination = examine(&case);
    assert!(
        examination.structure_ok() && examination.binding_ok(),
        "{:?}",
        codes(&examination)
    );
    let mut classed = case.clone();
    node_mut(&mut classed, "Sn1")["evidence"]["class"] = json!("technical_check");
    defect(&classed, "format_version", "Sn1");
    let mut cited = case.clone();
    node_mut(&mut cited, "C1")["cites"] = json!([{"path": "design.txt", "sha256": digest(DESIGN)}]);
    defect(&cited, "format_version", "C1");
    let mut pointed = case;
    pointed["links"][0]["claim_point"] = point("CP1", "G3");
    defect(&pointed, "format_version", "L-G1-S1");
    // In /2 a Solution without a class is a defect.
    let mut unclassed = case_value();
    node_mut(&mut unclassed, "SnQ1")["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("class");
    defect(&unclassed, "evidence", "SnQ1");
}

#[test]
fn a_context_cites_artifacts_bound_like_evidence() {
    let mut case = case_value();
    node_mut(&mut case, "C1")["cites"] = json!([{"path": "design.txt", "sha256": digest(DESIGN)}]);
    let examination = examine(&case);
    assert!(
        examination.binding_ok(),
        "{:?} {:?}",
        codes(&examination),
        examination.citations
    );
    assert_eq!(examination.citations[0].solution, "C1");
    assert_eq!(
        examination.citations[0].key.as_deref(),
        Some("assurance/design.txt")
    );
    assert_eq!(examination.counts["context_citations"], 1);
    let mut stale = case.clone();
    node_mut(&mut stale, "C1")["cites"][0]["sha256"] = json!(digest(b"other"));
    let examination = examine(&stale);
    assert!(examination.structure_ok() && !examination.binding_ok());
    assert_eq!(examination.citations[0].status, "digest_mismatch");
    let mut goal = case.clone();
    node_mut(&mut goal, "G2")["cites"] = json!([{"path": "design.txt", "sha256": digest(DESIGN)}]);
    defect(&goal, "cites", "G2");
    let mut empty = case;
    node_mut(&mut empty, "C1")["cites"] = json!([]);
    defect(&empty, "cites", "C1");
}

#[test]
fn defeated_confidence_root_is_an_unsupported_goal() {
    let mut case = case_value();
    let confidence = node_mut(&mut case, "CQ1");
    confidence["status"] = json!("challenged");
    confidence["defeated"] = json!(true);
    case["nodes"].as_array_mut().unwrap().push(solution(
        "CSn1",
        "design.txt",
        DESIGN,
        "design",
        "evidence_linked",
        "design_record",
    ));
    case["links"]
        .as_array_mut()
        .unwrap()
        .push(link("X", "challenges", "CSn1", "CQ1"));
    let e = examine(&case);
    assert!(e.binding_ok(), "{:?}", e.defects);
    assert!(
        e.unsupported_goals
            .iter()
            .any(|g| g.goal == "CQ1" && g.reason == "confidence_incomplete")
    );
}
