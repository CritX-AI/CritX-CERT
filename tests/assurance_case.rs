//! Independent verification of GSN assurance cases: the Analyze profile
//! reports unsupported Goals, digest mismatches and structural defects, and
//! the reusable assessment policy returns pass, incomplete or fail.
#![expect(
    clippy::indexing_slicing,
    clippy::needless_pass_by_value,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
mod support;
use critx_cert::{Examination, Outcome, Purpose, Selection, assurance_case};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};
use support::*;

const EXAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/assurance-case");
const POLICY: &[u8] = include_bytes!("../policies/assurance-case-assessment.json");

struct Case(BTreeMap<String, Vec<u8>>);

impl Case {
    fn example() -> Self {
        let mut files = BTreeMap::new();
        for path in [
            "case.json",
            "policy.json",
            "evidence/schema-check.txt",
            "evidence/index-run.txt",
        ] {
            files.insert(
                path.to_owned(),
                std::fs::read(Path::new(EXAMPLE).join(path)).unwrap(),
            );
        }
        let mut case = Self(files);
        case.seal();
        case
    }
    fn case(&self) -> Value {
        serde_json::from_slice(&self.0["case.json"]).unwrap()
    }
    fn edit(&mut self, change: impl FnOnce(&mut Value)) {
        let mut case = self.case();
        change(&mut case);
        self.0.insert(
            "case.json".into(),
            serde_json::to_vec_pretty(&case).unwrap(),
        );
        self.seal();
    }
    fn seal(&mut self) {
        seal(&mut self.0);
    }
    fn analyze(&self) -> assurance_case::Examination {
        assurance_case::examine("case.json", &self.0["case.json"], &|k| {
            self.0.get(k).map(Vec::as_slice)
        })
    }
    fn assess(&self) -> Examination {
        let s = Selection {
            inventory: Some(binding(
                "inventory.json",
                &self.0["inventory.json"],
                critx_wire::INVENTORY_FORMAT,
            )),
            subjects: vec![binding(
                "case.json",
                &self.0["case.json"],
                assurance_case::FORMAT,
            )],
            policy: Some(binding(
                "policy.json",
                &self.0["policy.json"],
                "critx-cert-policy/1",
            )),
            ..Default::default()
        };
        evaluate(Purpose::Assess, &s, &self.0).unwrap()
    }
}
fn examination(e: &assurance_case::Examination) -> Value {
    serde_json::to_value(e).unwrap()
}
fn state(e: &Examination) -> &str {
    if e.obligations
        .iter()
        .any(|r| r.required && r.outcome == Outcome::Fail)
    {
        "fail"
    } else if e.complete() {
        "pass"
    } else {
        "incomplete"
    }
}
fn criterion(e: &Examination, id: &str) -> Outcome {
    e.obligations
        .iter()
        .find(|r| r.criterion == id)
        .unwrap()
        .outcome
}
#[test]
fn isolette_proof_does_not_close_system_or_clinical_goals() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/isolette-assurance");
    let case = Case(example_files(&dir));
    let result = case.assess();
    assert_eq!(criterion(&result, "structure"), Outcome::Pass);
    assert_eq!(criterion(&result, "evidence-binding"), Outcome::Pass);
    assert_eq!(criterion(&result, "completeness"), Outcome::Unknown);
    let facts = case.analyze();
    assert_eq!(
        facts
            .unsupported_goals
            .iter()
            .map(|goal| (goal.goal.as_str(), goal.reason))
            .collect::<BTreeMap<_, _>>(),
        BTreeMap::from([
            ("G1", "support_beneath_incomplete"),
            ("G5", "undeveloped"),
            ("G6", "undeveloped"),
        ])
    );
}

/// The example closed as a standalone case: its undeveloped Goal gets a bound
/// Solution and the unresolved external module references are removed.
fn complete() -> Case {
    let mut case = Case::example();
    case.0.insert(
        "evidence/restart-drill.txt".into(),
        b"restart drill: build interrupted after checkpoint 3, resumed, index identical\n".to_vec(),
    );
    let digest = critx_wire::sha256_digest(&case.0["evidence/restart-drill.txt"]).to_string();
    case.edit(|value| {
        value["case"]["modules"] = json!([]);
        let nodes = value["nodes"].as_array_mut().unwrap();
        nodes.retain(|node| !matches!(node["id"].as_str(), Some("AG-platform" | "M-platform")));
        for node in nodes.iter_mut() {
            if node["id"] == "G-restart" {
                node["undeveloped"] = json!(false);
                node["status"] = json!("supported");
            }
        }
        nodes.push(json!({"id": "Sn-drill", "kind": "solution", "statement": "Restart drill.",
            "status": "supported", "undeveloped": false, "uninstantiated": false,
            "evidence": {"path": "evidence/restart-drill.txt", "sha256": digest, "kind": "observed", "dimension": "observed_execution", "class": "technical_check", "property": "The index build resumes after an interruption."}}));
        let links = value["links"].as_array_mut().unwrap();
        links.retain(|link| !matches!(link["id"].as_str(), Some("L-11" | "L-12")));
        links.push(json!({
            "id": "L-drill",
            "kind": "supported_by",
            "from": "G-restart",
            "to": "Sn-drill"
        }));
    });
    case
}

#[test]
fn the_shipped_policy_is_the_examples_policy_and_assesses_three_separate_criteria() {
    assert_eq!(
        std::fs::read(Path::new(EXAMPLE).join("policy.json")).unwrap(),
        POLICY
    );
    let policy: Value = serde_json::from_slice(POLICY).unwrap();
    let checks: Vec<&str> = policy["criteria"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["check"].as_str())
        .collect();
    for check in [
        "assurance_case_structure",
        "assurance_case_evidence_binding",
        "assurance_case_completeness",
    ] {
        assert!(checks.contains(&check), "{check}");
    }
    assert!(!Case::example().assess().complete());
}
#[test]
fn analyze_reports_an_unsupported_goal_with_structure_and_binding_intact() {
    let envelope = Case::example().analyze();
    assert!(envelope.structure_ok() && envelope.binding_ok() && !envelope.complete());
    let examination = examination(&envelope);
    assert_eq!(
        examination["unsupported_goals"],
        // The undeveloped Goal, and the root above it, whose support is incomplete beneath.
        json!([
            {"goal": "G-fit", "reason": "support_beneath_incomplete"},
            {"goal": "G-restart", "reason": "undeveloped"}
        ])
    );
    assert_eq!(examination["counts"]["goals_undeveloped"], 1);
    assert_eq!(examination["counts"]["solutions_matched"], 2);
    assert!(complete().analyze().complete());
}
#[test]
fn analyze_reports_a_digest_mismatch_and_an_unsealed_solution() {
    let mut case = Case::example();
    case.edit(|value| {
        for node in value["nodes"].as_array_mut().unwrap() {
            if node["id"] == "Sn-run" {
                node["evidence"]["sha256"] = json!(format!("sha256:{}", "ab".repeat(32)));
            }
            if node["id"] == "Sn-schema" {
                node["evidence"]["path"] = json!("evidence/not-sealed.txt");
            }
        }
    });
    let envelope = case.analyze();
    assert!(envelope.structure_ok() && !envelope.binding_ok() && !envelope.complete());
    let bindings = examination(&envelope)["bindings"]
        .as_array()
        .unwrap()
        .clone();
    let status = |solution: &str| {
        bindings
            .iter()
            .find(|row| row["solution"] == solution)
            .unwrap()["status"]
            .clone()
    };
    assert_eq!(status("Sn-run"), "digest_mismatch");
    assert_eq!(status("Sn-schema"), "absent");
}
#[test]
fn analyze_reports_each_structural_defect() {
    let mut case = Case::example();
    case.edit(|value| {
        let links = value["links"].as_array_mut().unwrap();
        links.push(json!({"id": "L-cycle", "kind": "supported_by", "from": "G-structure", "to": "S-aspects"}));
        links.push(json!({"id": "L-direct", "kind": "supported_by", "from": "S-aspects", "to": "Sn-run"}));
        links.retain(|link| link["id"] != "L-8");
        // A Strategy hanging from nothing, neither developed nor marked undeveloped.
        value["nodes"].as_array_mut().unwrap().push(json!({"id": "S-orphan", "kind": "strategy",
            "statement": "An argument nobody asked for.", "status": "planned", "undeveloped": false, "uninstantiated": false}));
    });
    let envelope = case.analyze();
    assert!(!envelope.structure_ok());
    let codes: Vec<String> = examination(&envelope)["defects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["code"].as_str().unwrap().to_owned())
        .collect();
    for code in [
        "cycle",
        "link_endpoint",
        "unreachable",
        "strategy_placement",
        "unsolved_leaf",
    ] {
        assert!(
            codes.iter().any(|known| known == code),
            "{code} in {codes:?}"
        );
    }
    // A case that claims authority, and one that is not a case at all.
    let mut case = Case::example();
    case.edit(|value| value["authority_boundary"]["external_authority"] = json!(true));
    let codes = examination(&case.analyze())["defects"].to_string();
    assert!(codes.contains("authority_claimed"));
    case.edit(|v| v["format"] = json!("other"));
    assert!(!case.analyze().structure_ok());
}
#[test]
fn assess_preserves_failure_and_incomplete() {
    assert_eq!(state(&complete().assess()), "pass");
    let r = Case::example().assess();
    assert_eq!(state(&r), "incomplete");
    assert_eq!(criterion(&r, "completeness"), Outcome::Unknown);
    for id in ["case-valid", "structure", "evidence-binding"] {
        assert_eq!(criterion(&r, id), Outcome::Pass);
    }
    let mut c = complete();
    c.0.insert("evidence/restart-drill.txt".into(), b"changed".to_vec());
    c.seal();
    assert_eq!(state(&c.assess()), "fail");
}
#[test]
fn the_structure_check_applies_the_formats_id_path_module_kind_and_link_rules() {
    let codes = |case: &Case| -> Vec<String> {
        examination(&case.analyze())["defects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["code"].as_str().unwrap().to_owned())
            .collect()
    };
    // A dotted node id, a link id over 64 characters, a path with a space,
    // modules that are not an array, an observed Goal on review evidence and
    // the same link twice: each a structural defect.
    let mut case = Case::example();
    case.edit(|value| {
        value["case"]["modules"] = json!({"id": "platform", "title": "Platform"});
        for node in value["nodes"].as_array_mut().unwrap() {
            if node["id"] == "C-scope" {
                node["id"] = json!("C.scope");
            }
            if node["id"] == "Sn-run" {
                node["evidence"]["path"] = json!("evidence/index run.txt");
            }
            if node["id"] == "Sn-schema" {
                node["evidence"]["kind"] = json!("review");
            }
        }
        let links = value["links"].as_array_mut().unwrap();
        for link in links.iter_mut() {
            if link["to"] == "C-scope" {
                link["to"] = json!("C.scope");
            }
            if link["id"] == "L-10" {
                link["id"] = json!(format!("L-{}", "x".repeat(63)));
            }
        }
        links.push(json!({"id": "L-again", "kind": "supported_by", "from": "G-behaviour", "to": "Sn-schema"}));
    });
    let found = codes(&case);
    for code in [
        "node",
        "link",
        "evidence",
        "module",
        "support_kind",
        "duplicate",
    ] {
        assert!(
            found.iter().any(|known| known == code),
            "{code} in {found:?}"
        );
    }
    assert!(!case.analyze().structure_ok());
    // The unedited example has none of them.
    assert_eq!(codes(&Case::example()), [] as [String; 0]);
}

// GSN Community Standard v3 conformance: permitted connections (Table 1:2-2
// with the Away Goal and Module connections of 1:4), the dialectic extension
// (1:6) and the semantics of challenges and defeat.

const KINDS: [&str; 8] = [
    "goal",
    "strategy",
    "solution",
    "context",
    "assumption",
    "justification",
    "away_goal",
    "module",
];

/// A valid element of `kind` with the members its kind requires.
fn element(id: &str, kind: &str) -> Value {
    let mut node = json!({"id": id, "kind": kind, "statement": "The element states something.",
        "status": "planned", "undeveloped": false, "uninstantiated": false});
    match kind {
        "goal" => node["claim_kind"] = json!("design_goal"),
        "solution" => {
            node["evidence"] = json!({"path": "evidence.txt", "sha256": critx_wire::sha256_digest(b"evidence\n").to_string(), "kind": "design", "dimension": "evidence_linked"});
        }
        "away_goal" => node["away"] = json!({"module": "m", "goal": "G9"}),
        "module" => node["away"] = json!({"module": "m"}),
        _ => {}
    }
    node
}

fn supported_element(id: &str, kind: &str) -> Value {
    let mut node = element(id, kind);
    node["status"] = json!("supported");
    node
}

fn case_of(nodes: Vec<Value>, links: Vec<Value>) -> Value {
    json!({"format": "critx.assurance-case/1",
        "case": {"id": "conformance", "title": "Conformance", "subject": "Synthetic", "root_goal": "G0",
            "revision": {"number": 1, "predecessor_sha256": null}, "modules": [{"id": "m", "title": "M"}]},
        "nodes": nodes, "links": links,
        "authority_boundary": {"domain_acceptance": false, "external_authority": false}})
}

fn shared_evidence() -> Value {
    case_of(
        vec![
            supported_element("G0", "goal"),
            supported_element("S1", "solution"),
            supported_element("S2", "solution"),
        ],
        vec![
            json!({"id":"L1","kind":"supported_by","from":"G0","to":"S1"}),
            json!({"id":"L2","kind":"supported_by","from":"G0","to":"S2"}),
        ],
    )
}

#[test]
fn standalone_and_policy_require_the_selected_case_revision() {
    use assurance_case::{FORMAT, FORMAT_V1};
    for (selected, other) in [(FORMAT_V1, FORMAT), (FORMAT, FORMAT_V1)] {
        let mut doc = shared_evidence();
        doc["format"] = json!(selected);
        if selected == FORMAT {
            for i in [1, 2] {
                doc["nodes"][i]["evidence"]["class"] = json!("design_record");
            }
        }
        let mut files = Files::from([
            ("case.json".into(), serde_json::to_vec(&doc).unwrap()),
            ("evidence.txt".into(), b"evidence\n".to_vec()),
            ("policy.json".into(), POLICY.to_vec()),
        ]);
        let mut s = Selection {
            inventory: Some(seal(&mut files)),
            subjects: vec![binding("case.json", &files["case.json"], selected)],
            ..Default::default()
        };
        assert!(evaluate(Purpose::Analyze, &s, &files).unwrap().complete());
        s.subjects[0].format = other.into();
        let refusal = evaluate(Purpose::Analyze, &s, &files).unwrap_err();
        assert_eq!(refusal.code, critx_cert::Code::MalformedInput);
        assert_eq!(refusal.pointer, "/format");
        assert_eq!(refusal.key, Some(key("case.json")));

        s.policy = Some(binding("policy.json", POLICY, "critx-cert-policy/1"));
        let rejected = evaluate(Purpose::Assess, &s, &files).unwrap();
        for id in [
            "case-valid",
            "structure",
            "evidence-binding",
            "completeness",
        ] {
            assert_eq!(criterion(&rejected, id), Outcome::Fail);
        }
        s.subjects[0].format = selected.into();
        assert!(evaluate(Purpose::Assess, &s, &files).unwrap().complete());
    }
}

#[test]
fn shared_original_requires_a_matching_inventory_and_each_declared_digest() {
    let mut doc = shared_evidence();
    let mut files = Files::from([
        ("case.json".into(), serde_json::to_vec(&doc).unwrap()),
        ("evidence.txt".into(), b"evidence\n".to_vec()),
    ]);
    let select = |files: &mut Files| Selection {
        inventory: Some(seal(files)),
        subjects: vec![binding(
            "case.json",
            &files["case.json"],
            assurance_case::FORMAT_V1,
        )],
        ..Default::default()
    };
    let s = select(&mut files);
    let pass = evaluate(Purpose::Analyze, &s, &files).unwrap();
    assert!(pass.complete());
    let original = files.remove("evidence.txt").unwrap();
    let missing = evaluate(Purpose::Analyze, &s, &files).unwrap();
    assert_eq!(criterion(&missing, "evidence-binding"), Outcome::Fail);
    files.insert("evidence.txt".into(), b"evidence!".to_vec());
    let changed = evaluate(Purpose::Analyze, &s, &files).unwrap();
    assert_eq!(criterion(&changed, "evidence-binding"), Outcome::Fail);
    files.remove("evidence.txt");
    let unlisted = select(&mut files);
    files.insert("evidence.txt".into(), original);
    let extra = evaluate(Purpose::Analyze, &unlisted, &files).unwrap();
    assert_eq!(criterion(&extra, "evidence-binding"), Outcome::Fail);

    doc["nodes"][2]["evidence"]["sha256"] = json!(critx_wire::sha256_digest(b"old").to_string());
    files.insert("case.json".into(), serde_json::to_vec(&doc).unwrap());
    let stale = evaluate(Purpose::Analyze, &select(&mut files), &files).unwrap();
    assert_eq!(criterion(&stale, "evidence-binding"), Outcome::Fail);
    assert_eq!(criterion(&stale, "completeness"), Outcome::Fail);
    assert_eq!(criterion(&stale, "unsupported-goal"), Outcome::Unknown);
}

#[test]
fn overlapping_originals_with_the_same_start_have_distinct_digests() {
    let mut doc = shared_evidence();
    doc["nodes"][2]["evidence"]["path"] = json!("prefix.txt");
    let raw = serde_json::to_vec(&doc).unwrap();
    let bytes = b"evidence\n";
    let prefix = &bytes[..4];
    let result = assurance_case::examine("case.json", &raw, &|key| match key {
        "evidence.txt" => Some(bytes),
        "prefix.txt" => Some(prefix),
        _ => None,
    });
    let rows = &result.bindings;
    assert_eq!(rows[0].status, "matched");
    assert_eq!(rows[1].status, "digest_mismatch");
    assert_eq!(
        rows[1].observed_sha256,
        Some(critx_wire::sha256_digest(prefix).to_string())
    );
    assert!(!result.complete());
}

fn examine(case: &Value) -> assurance_case::Examination {
    let raw = serde_json::to_vec(case).unwrap();
    let evidence: &[u8] = b"evidence\n";
    assurance_case::examine("case.json", &raw, &|key| {
        (key == "evidence.txt").then_some(evidence)
    })
}

fn has(examination: &assurance_case::Examination, code: &str, element: &str) -> bool {
    examination
        .defects
        .iter()
        .any(|defect| defect.code == code && defect.element == element)
}

#[test]
fn every_supported_by_and_in_context_of_pair_outside_the_standard_is_a_defect() {
    let permitted = |relation: &str, from: &str, to: &str| match relation {
        "supported_by" => matches!(
            (from, to),
            (
                "goal",
                "goal" | "strategy" | "solution" | "away_goal" | "module"
            ) | ("strategy", "goal" | "away_goal")
        ),
        _ => {
            matches!(from, "goal" | "strategy")
                && matches!(
                    to,
                    "context" | "assumption" | "justification" | "away_goal" | "module"
                )
        }
    };
    for relation in ["supported_by", "in_context_of"] {
        for from in KINDS {
            for to in KINDS {
                let case = case_of(
                    vec![element("G0", "goal"), element("X", from), element("Y", to)],
                    vec![json!({"id": "L", "kind": relation, "from": "X", "to": "Y"})],
                );
                let refused = has(&examine(&case), "link_endpoint", "L");
                assert_eq!(
                    refused,
                    !permitted(relation, from, to),
                    "{relation} {from} -> {to}"
                );
            }
        }
    }
}

#[test]
fn challenges_come_only_from_goals_and_solutions_and_undeveloped_only_marks_goals_and_strategies() {
    for kind in KINDS {
        let case = case_of(
            vec![element("G0", "goal"), element("X", kind)],
            vec![json!({"id": "L", "kind": "challenges", "from": "X", "to": "G0"})],
        );
        let refused = has(&examine(&case), "challenge_endpoint", "L");
        assert_eq!(
            refused,
            !matches!(kind, "goal" | "away_goal" | "solution"),
            "challenge from {kind}"
        );
        let mut node = element("X", kind);
        node["undeveloped"] = json!(true);
        let refused = has(
            &examine(&case_of(vec![element("G0", "goal"), node], vec![])),
            "undeveloped",
            "X",
        );
        assert_eq!(
            refused,
            !matches!(kind, "goal" | "strategy"),
            "undeveloped {kind}"
        );
    }
    // A challenge to itself, to its own source or to nothing is refused too.
    let case = case_of(
        vec![element("G0", "goal"), element("CSn1", "solution")],
        vec![
            json!({"id": "L1", "kind": "challenges", "from": "CSn1", "to": "CSn1"}),
            json!({"id": "L2", "kind": "challenges", "from": "CSn1", "to": "L2"}),
            json!({"id": "L3", "kind": "challenges", "from": "CSn1", "to": "nothing"}),
        ],
    );
    let examination = examine(&case);
    for id in ["L1", "L2", "L3"] {
        assert!(has(&examination, "challenge_endpoint", id), "{id}");
    }
    // Nodes and links share one namespace.
    let case = case_of(
        vec![element("G0", "goal"), element("Sn1", "solution")],
        vec![json!({"id": "Sn1", "kind": "supported_by", "from": "G0", "to": "Sn1"})],
    );
    assert!(has(&examine(&case), "id_namespace", "Sn1"));
}

#[test]
fn challenge_from_a_missing_element_is_not_admitted() {
    let case = case_of(
        vec![element("G0", "goal"), element("Sn1", "solution")],
        vec![
            json!({"id": "S", "kind": "supported_by", "from": "G0", "to": "Sn1"}),
            json!({"id": "L", "kind": "challenges", "from": "missing", "to": "G0"}),
        ],
    );
    let examination = examine(&case);
    assert!(!examination.structure_ok());
    assert!(has(&examination, "challenge_endpoint", "L"));
    assert!(examination.challenges.is_empty());
}

/// G0 supported by two Goals, each solved, and a counter-solution.
fn two_goal_inference(strategy: bool) -> (Vec<Value>, Vec<Value>) {
    let mut nodes = vec![
        element("G0", "goal"),
        element("G1", "goal"),
        element("G2", "goal"),
        element("Sn1", "solution"),
        element("CSn1", "solution"),
    ];
    let mut links = vec![
        json!({"id": "L-g1-sn1", "kind": "supported_by", "from": "G1", "to": "Sn1"}),
        json!({"id": "L-g2-sn1", "kind": "supported_by", "from": "G2", "to": "Sn1"}),
    ];
    if strategy {
        nodes.push(element("S1", "strategy"));
        links.push(json!({"id": "L-g0-s1", "kind": "supported_by", "from": "G0", "to": "S1"}));
        links.push(json!({"id": "L-up-1", "kind": "supported_by", "from": "S1", "to": "G1"}));
        links.push(json!({"id": "L-up-2", "kind": "supported_by", "from": "S1", "to": "G2"}));
    } else {
        links.push(json!({"id": "L-up-1", "kind": "supported_by", "from": "G0", "to": "G1"}));
        links.push(json!({"id": "L-up-2", "kind": "supported_by", "from": "G0", "to": "G2"}));
    }
    (nodes, links)
}

#[test]
fn a_challenge_to_a_multi_goal_inference_goes_through_a_strategy() {
    for strategy in [false, true] {
        let (nodes, mut links) = two_goal_inference(strategy);
        links.push(json!({"id": "CL", "kind": "challenges", "from": "CSn1", "to": "L-up-1"}));
        let examination = examine(&case_of(nodes, links));
        assert!(
            has(&examination, "challenge_inference", "CL"),
            "one of several supporting Goals, strategy {strategy}"
        );
    }
    let (nodes, mut links) = two_goal_inference(true);
    links.push(json!({"id": "CL", "kind": "challenges", "from": "CSn1", "to": "S1"}));
    let examination = examine(&case_of(nodes, links));
    assert!(examination.defects.is_empty(), "{:?}", examination.defects);
    assert_eq!(examination.challenges[0].status, "open");
    // A single supporting Goal may be challenged on its link.
    let case = case_of(
        vec![
            element("G0", "goal"),
            element("G1", "goal"),
            element("Sn1", "solution"),
            element("CSn1", "solution"),
        ],
        vec![
            json!({"id": "L-up", "kind": "supported_by", "from": "G0", "to": "G1"}),
            json!({"id": "L-sn", "kind": "supported_by", "from": "G1", "to": "Sn1"}),
            json!({"id": "CL", "kind": "challenges", "from": "CSn1", "to": "L-up"}),
        ],
    );
    let examination = examine(&case);
    assert!(examination.defects.is_empty(), "{:?}", examination.defects);
    assert_eq!(examination.challenges[0].target, "relationship");
}

#[test]
fn relationships_and_challenges_can_be_challenged_and_defeat_needs_a_challenge_in_force() {
    // CSn1 challenges G0 -> Sn1; CCSn1 challenges that challenge (GSN 1:6.3.13) and defeats it.
    let mut challenged_link =
        json!({"id": "CL1", "kind": "challenges", "from": "CSn1", "to": "L-sn"});
    challenged_link["defeated"] = json!(true);
    let mut case = case_of(
        vec![
            element("G0", "goal"),
            element("Sn1", "solution"),
            element("CSn1", "solution"),
            element("CCSn1", "solution"),
        ],
        vec![
            json!({"id": "L-sn", "kind": "supported_by", "from": "G0", "to": "Sn1"}),
            challenged_link,
            json!({"id": "CL2", "kind": "challenges", "from": "CCSn1", "to": "CL1"}),
        ],
    );
    for node in case["nodes"].as_array_mut().unwrap() {
        node["status"] = json!("supported");
    }
    let examination = examine(&case);
    assert!(examination.defects.is_empty(), "{:?}", examination.defects);
    let status: Vec<(&str, &str, &str)> = examination
        .challenges
        .iter()
        .map(|c| (c.id.as_str(), c.target, c.status))
        .collect();
    assert_eq!(
        status,
        vec![
            ("CL1", "relationship", "defeated"),
            ("CL2", "relationship", "defeating")
        ]
    );
    assert_eq!(examination.defeated.links, vec!["CL1".to_owned()]);
    assert!(examination.complete());

    // Defeat with no challenge, or only a challenge that is itself defeated, is a defect.
    let mut defeated = element("Sn1", "solution");
    defeated["defeated"] = json!(true);
    let mut counter = element("CG1", "goal");
    counter["undeveloped"] = json!(true);
    let support = json!({"id": "L-sn", "kind": "supported_by", "from": "G0", "to": "Sn1"});
    for links in [
        vec![support.clone()],
        vec![
            support.clone(),
            json!({"id": "CL", "kind": "challenges", "from": "CG1", "to": "Sn1", "defeated": true}),
            json!({"id": "CCL", "kind": "challenges", "from": "CSn1", "to": "CL"}),
        ],
    ] {
        let case = case_of(
            vec![
                element("G0", "goal"),
                defeated.clone(),
                counter.clone(),
                element("CSn1", "solution"),
            ],
            links,
        );
        assert!(has(&examine(&case), "defeat_without_challenge", "Sn1"));
    }
    // A challenge in force marks the defeat; an undeveloped counter-goal may defeat.
    let case = case_of(
        vec![element("G0", "goal"), defeated.clone(), counter.clone()],
        vec![
            support,
            json!({"id": "CL", "kind": "challenges", "from": "CG1", "to": "Sn1"}),
        ],
    );
    let examination = examine(&case);
    assert!(examination.defects.is_empty(), "{:?}", examination.defects);
    assert_eq!(examination.challenges[0].status, "defeating");
    assert!(!examination.complete());
    // A defeated or openly challenged element is not "supported".
    let mut claimed = element("G0", "goal");
    claimed["status"] = json!("supported");
    let case = case_of(
        vec![
            claimed,
            element("Sn1", "solution"),
            element("CSn1", "solution"),
        ],
        vec![
            json!({"id": "L-sn", "kind": "supported_by", "from": "G0", "to": "Sn1"}),
            json!({"id": "CL", "kind": "challenges", "from": "CSn1", "to": "G0"}),
        ],
    );
    assert!(has(&examine(&case), "status", "G0"));
}

#[test]
fn a_counter_goal_without_support_is_admitted_and_its_challenge_stays_open() {
    let nodes = |defeated: bool| {
        let mut counter = element("CG1", "goal");
        if defeated {
            counter["defeated"] = json!(true);
        }
        vec![
            element("G0", "goal"),
            element("Sn1", "solution"),
            counter,
            element("CCSn1", "solution"),
        ]
    };
    let mut links = vec![
        json!({"id": "L-sn", "kind": "supported_by", "from": "G0", "to": "Sn1"}),
        json!({"id": "CL1", "kind": "challenges", "from": "CG1", "to": "G0"}),
    ];
    let alone = |defeated: bool| -> Vec<Value> {
        nodes(defeated)
            .into_iter()
            .filter(|node| node["id"] != "CCSn1")
            .collect()
    };
    let lone = examine(&case_of(alone(false), links.clone()));
    assert!(lone.defects.is_empty(), "{:?}", lone.defects);
    assert_eq!(lone.challenges[0].status, "open");
    assert!(!lone.complete());
    // Any other Goal or Strategy without support still needs the undeveloped mark.
    let mut lone_goal = alone(false);
    lone_goal.push(element("G1", "goal"));
    let mut with_goal = links.clone();
    with_goal.push(json!({"id": "L-g1", "kind": "supported_by", "from": "G0", "to": "G1"}));
    assert!(has(
        &examine(&case_of(lone_goal, with_goal)),
        "unsolved_leaf",
        "G1"
    ));
    links.push(json!({"id": "CL2", "kind": "challenges", "from": "CCSn1", "to": "CG1"}));
    // Marked defeated by a counter-solution, a counter-goal without support
    // still cannot be defeated: its challenge stays open.
    let countered = examine(&case_of(nodes(true), links));
    assert!(countered.defects.is_empty(), "{:?}", countered.defects);
    assert_eq!(
        countered
            .challenges
            .iter()
            .map(|c| c.status)
            .collect::<Vec<_>>(),
        vec!["open", "defeating"]
    );
    assert!(!countered.complete());
}

fn counter_solution(case: &mut Case) -> String {
    case.0.insert(
        "evidence/counter.txt".into(),
        b"a reproduction that contradicts the claim\n".to_vec(),
    );
    critx_wire::sha256_digest(&case.0["evidence/counter.txt"]).to_string()
}

fn counter_node(id: &str, digest: &str) -> Value {
    json!({"id": id, "kind": "solution", "statement": "Counter reproduction.", "status": "supported", "undeveloped": false,
        "uninstantiated": false, "evidence": {"path": "evidence/counter.txt", "sha256": digest, "kind": "observed", "dimension": "observed_execution", "class": "technical_check", "property": "The counter-evidence holds."}})
}

#[test]
fn a_defeated_supported_by_and_an_open_challenge_never_assess_as_pass() {
    // A counter-solution defeats the link G-behaviour -> Sn-run.
    let mut case = complete();
    let digest = counter_solution(&mut case);
    case.edit(|value| {
        value["nodes"]
            .as_array_mut()
            .unwrap()
            .push(counter_node("CSn1", &digest));
        let links = value["links"].as_array_mut().unwrap();
        for link in links.iter_mut() {
            if link["id"] == "L-10" {
                link["defeated"] = json!(true);
            }
        }
        links.push(json!({"id": "CL1", "kind": "challenges", "from": "CSn1", "to": "L-10"}));
    });
    let envelope = case.analyze();
    let found = examination(&envelope);
    assert_eq!(found["defects"], json!([]));
    assert_eq!(found["challenges"][0]["status"], "defeating");
    assert_eq!(found["defeated"]["links"], json!(["L-10"]));
    assert!(
        found["unsupported_goals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["goal"] == "G-behaviour")
    );
    let report = case.assess();
    assert_eq!(state(&report), "incomplete");
    assert_ne!(state(&report), "pass");

    // The same counter-solution, undecided: an open challenge on G-structure.
    let mut case = complete();
    let digest = counter_solution(&mut case);
    case.edit(|value| {
        for node in value["nodes"].as_array_mut().unwrap() {
            if node["id"] == "G-structure" {
                node["status"] = json!("challenged");
            }
        }
        value["nodes"]
            .as_array_mut()
            .unwrap()
            .push(counter_node("CSn1", &digest));
        value["links"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "CL1", "kind": "challenges", "from": "CSn1", "to": "G-structure"}));
    });
    let envelope = case.analyze();
    let found = examination(&envelope);
    assert_eq!(found["defects"], json!([]));
    assert_eq!(
        found["challenges"],
        json!([{"id": "CL1", "from": "CSn1", "to": "G-structure", "target": "element", "status": "open"}])
    );
    assert_eq!(found["counts"]["challenges_open"], 1);
    assert!(
        found["unsupported_goals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["goal"] == "G-structure" && row["reason"] == "challenged")
    );
    assert!(!envelope.complete());
    let report = case.assess();
    assert_eq!(state(&report), "incomplete");
    assert_eq!(criterion(&report, "completeness"), Outcome::Unknown);

    // A defeated element provides no support either.
    let mut case = complete();
    let digest = counter_solution(&mut case);
    case.edit(|value| {
        for node in value["nodes"].as_array_mut().unwrap() {
            if node["id"] == "G-structure" {
                node["status"] = json!("challenged");
                node["defeated"] = json!(true);
            }
        }
        value["nodes"]
            .as_array_mut()
            .unwrap()
            .push(counter_node("CSn1", &digest));
        value["links"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "CL1", "kind": "challenges", "from": "CSn1", "to": "G-structure"}));
    });
    let found = examination(&case.analyze());
    assert_eq!(found["defects"], json!([]));
    assert!(
        found["unsupported_goals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["goal"] == "G-structure" && row["reason"] == "defeated")
    );
    assert_eq!(state(&case.assess()), "incomplete");
}

#[test]
fn a_challenge_that_is_itself_defeated_leaves_the_case_complete() {
    let mut case = complete();
    let digest = counter_solution(&mut case);
    case.edit(|value| {
        let nodes = value["nodes"].as_array_mut().unwrap();
        nodes.push(counter_node("CSn1", &digest));
        nodes.push(counter_node("CCSn1", &digest));
        let links = value["links"].as_array_mut().unwrap();
        links.push(json!({"id": "CL1", "kind": "challenges", "from": "CSn1", "to": "G-structure", "defeated": true}));
        links.push(json!({"id": "CL2", "kind": "challenges", "from": "CCSn1", "to": "CL1"}));
    });
    let found = examination(&case.analyze());
    assert_eq!(found["defects"], json!([]));
    assert_eq!(found["counts"]["challenges_defeated"], 1);
    assert_eq!(found["counts"]["challenges_defeating"], 1);
    let report = case.assess();
    assert_eq!(state(&report), "pass", "{:?}", report.obligations);
}

#[test]
fn a_defeated_goal_or_solution_gives_no_support_and_the_counts_say_what_defeat_left() {
    for target in ["G-structure", "Sn-run"] {
        let mut case = complete();
        let digest = counter_solution(&mut case);
        case.edit(|value| {
            for node in value["nodes"].as_array_mut().unwrap() {
                if node["id"] == target {
                    node["status"] = json!("challenged");
                    node["defeated"] = json!(true);
                }
            }
            value["nodes"]
                .as_array_mut()
                .unwrap()
                .push(counter_node("CSn1", &digest));
            value["links"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id": "CL1", "kind": "challenges", "from": "CSn1", "to": target}));
        });
        let found = examination(&case.analyze());
        assert_eq!(found["defects"], json!([]), "{target}");
        assert_eq!(found["defeated"]["elements"], json!([target]));
        // The complete example has three Solutions and gains a counter-solution.
        let solutions = 4 - usize::from(target == "Sn-run");
        assert_eq!(
            found["counts"]["solutions_not_defeated"], solutions,
            "{target}"
        );
        assert!(
            found["counts"]["elements_unsupported_by_defeat"]
                .as_u64()
                .unwrap()
                >= 2,
            "{target}: {}",
            found["counts"]
        );
        let report = case.assess();
        assert_eq!(state(&report), "incomplete", "{target}");
        assert_ne!(state(&report), "pass");
    }
    let found = examination(&complete().analyze());
    assert_eq!(found["counts"]["elements_unsupported_by_defeat"], 0);
    assert_eq!(found["counts"]["solutions_not_defeated"], 3);
}

#[test]
fn open_challenges_and_unsupported_counter_goals_assess_incomplete_with_the_challenge_named_open() {
    let counter = |id: &str| {
        json!({"id": id, "kind": "goal", "statement": "The claim is contradicted.", "status": "planned",
        "undeveloped": false, "uninstantiated": false, "claim_kind": "design_goal"})
    };
    let mark = |value: &mut Value, defeated: bool| {
        for node in value["nodes"].as_array_mut().unwrap() {
            if node["id"] == "G-structure" {
                node["status"] = json!("challenged");
                if defeated {
                    node["defeated"] = json!(true);
                }
            }
        }
    };
    let mut cases = Vec::new();
    // (i) An open challenge from a counter-solution.
    let mut case = complete();
    let digest = counter_solution(&mut case);
    case.edit(|value| {
        mark(value, false);
        value["nodes"]
            .as_array_mut()
            .unwrap()
            .push(counter_node("CSn1", &digest));
        value["links"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "CL1", "kind": "challenges", "from": "CSn1", "to": "G-structure"}));
    });
    cases.push(("counter-solution", case, vec!["CL1"]));
    // (ii) A counter-goal with no support and no undeveloped mark, its target unmarked or marked defeated.
    for defeated in [false, true] {
        let mut case = complete();
        case.edit(|value| {
            mark(value, defeated);
            value["nodes"].as_array_mut().unwrap().push(counter("CG1"));
            value["links"].as_array_mut().unwrap().push(
                json!({"id": "CL1", "kind": "challenges", "from": "CG1", "to": "G-structure"}),
            );
        });
        cases.push((
            if defeated {
                "counter-goal, target defeated"
            } else {
                "counter-goal"
            },
            case,
            vec!["CL1"],
        ));
    }
    // (iii) Such a counter-goal against a challenge that is marked defeated:
    // the mark does not take effect (revision 18), so the decorated challenge
    // stays open too and its target stays openly challenged.
    let mut case = complete();
    let digest = counter_solution(&mut case);
    case.edit(|value| {
        mark(value, false);
        let nodes = value["nodes"].as_array_mut().unwrap();
        nodes.push(counter_node("CSn1", &digest));
        nodes.push(counter("CCG1"));
        let links = value["links"].as_array_mut().unwrap();
        links.push(json!({"id": "CL1", "kind": "challenges", "from": "CSn1", "to": "G-structure", "defeated": true}));
        links.push(json!({"id": "CL2", "kind": "challenges", "from": "CCG1", "to": "CL1"}));
    });
    cases.push(("counter-counter-goal", case, vec!["CL1", "CL2"]));
    for (name, case, open) in cases {
        let found = examination(&case.analyze());
        assert_eq!(found["defects"], json!([]), "{name}");
        let named: Vec<&str> = found["challenges"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["status"] == "open")
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        assert_eq!(named, open, "{name}");
        let report = case.assess();
        assert_eq!(state(&report), "incomplete", "{name}");
        assert_ne!(state(&report), "pass", "{name}");
    }
}

/// Root G0 solved by Sn1, challenged by CL from `source`; `extra` adds the
/// counter-argument. Returns the examination.
fn dialectic(
    target_defeated: bool,
    mut nodes: Vec<Value>,
    mut links: Vec<Value>,
) -> assurance_case::Examination {
    let mut root = element("G0", "goal");
    if target_defeated {
        root["defeated"] = json!(true);
    }
    nodes.insert(0, root);
    nodes.insert(1, element("Sn1", "solution"));
    links.insert(
        0,
        json!({"id": "L-sn1", "kind": "supported_by", "from": "G0", "to": "Sn1"}),
    );
    examine(&case_of(nodes, links))
}

fn status_of(examination: &assurance_case::Examination, id: &str) -> &'static str {
    examination
        .challenges
        .iter()
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("{id}"))
        .status
}

/// A case's name, whether its target is defeated, its nodes, its links and the expected status.
type Dialectic = (&'static str, bool, Vec<Value>, Vec<Value>, &'static str);

#[test]
fn a_counter_argument_is_judged_by_the_same_support_rule_as_the_main_argument() {
    let goal = |id: &str, undeveloped: bool, defeated: bool| {
        let mut node = element(id, "goal");
        node["undeveloped"] = json!(undeveloped);
        if defeated {
            node["defeated"] = json!(true);
        }
        node
    };
    let marked = |mut node: Value| {
        node["defeated"] = json!(true);
        node
    };
    let cl = json!({"id": "CL", "kind": "challenges", "from": "CG1", "to": "G0"});
    let support =
        |to: &str| json!({"id": "L-cg1", "kind": "supported_by", "from": "CG1", "to": to});
    // (name, target defeated, nodes, links, expected status of CL)
    let cases: Vec<Dialectic> = vec![
        (
            "argued counter-goal",
            true,
            vec![
                goal("CG1", false, false),
                supported_element("SnC", "solution"),
            ],
            vec![cl.clone(), support("SnC")],
            "defeating",
        ),
        (
            "undeveloped counter-goal",
            true,
            vec![goal("CG1", true, false)],
            vec![cl.clone()],
            "defeating",
        ),
        (
            "undeveloped counter-goal, defeated by a counter-solution",
            false,
            vec![goal("CG1", true, true), element("CCSn1", "solution")],
            vec![
                cl.clone(),
                json!({"id": "CCL", "kind": "challenges", "from": "CCSn1", "to": "CG1"}),
            ],
            "defeated",
        ),
        (
            "unsupported counter-goal, marked defeated by a counter-solution",
            false,
            vec![goal("CG1", false, true), element("CCSn1", "solution")],
            vec![
                cl.clone(),
                json!({"id": "CCL", "kind": "challenges", "from": "CCSn1", "to": "CG1"}),
            ],
            "open",
        ),
        (
            "unsupported counter-goal, target defeated",
            true,
            vec![goal("CG1", false, false)],
            vec![cl.clone()],
            "open",
        ),
    ];
    let mut cases = cases;
    for target_defeated in [false, true] {
        cases.push((
            "supporting goal undeveloped",
            target_defeated,
            vec![goal("CG1", false, false), goal("CG2", true, false)],
            vec![cl.clone(), support("CG2")],
            "open",
        ));
        cases.push((
            "supporting solution defeated",
            target_defeated,
            vec![
                goal("CG1", false, false),
                marked(element("SnC", "solution")),
                element("CSnX", "solution"),
            ],
            vec![
                cl.clone(),
                support("SnC"),
                json!({"id": "XL", "kind": "challenges", "from": "CSnX", "to": "SnC"}),
            ],
            "open",
        ));
        cases.push(("supporting link defeated", target_defeated, vec![goal("CG1", false, false), element("SnC", "solution"), element("CSnX", "solution")],
            vec![cl.clone(), json!({"id": "L-cg1", "kind": "supported_by", "from": "CG1", "to": "SnC", "defeated": true}),
                json!({"id": "XL", "kind": "challenges", "from": "CSnX", "to": "L-cg1"})], "open"));
    }
    // A counter-solution under an open challenge does not defeat its target.
    cases.push((
        "counter-solution openly challenged",
        true,
        vec![element("CG1", "solution"), element("CSnY", "solution")],
        vec![
            cl.clone(),
            json!({"id": "YL", "kind": "challenges", "from": "CSnY", "to": "CG1"}),
        ],
        "open",
    ));
    for (name, target_defeated, nodes, links, expected) in cases {
        let examination = dialectic(target_defeated, nodes, links);
        assert!(
            examination.defects.is_empty(),
            "{name}: {:?}",
            examination.defects
        );
        assert_eq!(status_of(&examination, "CL"), expected, "{name}");
        if expected == "open" {
            // The exact CERT outcome of an open challenge.
            assert_eq!(
                (
                    examination.structure,
                    examination.evidence_binding,
                    examination.completeness,
                    examination.outcome()
                ),
                ("satisfied", "satisfied", "not_satisfied", "incomplete"),
                "{name}"
            );
            assert!(
                examination
                    .challenges
                    .iter()
                    .any(|c| c.id == "CL" && c.status == "open")
            );
        }
        if expected == "defeating" {
            // The defeated root gives no support.
            assert!(!examination.complete(), "{name}");
            assert_eq!(
                examination.unsupported_goals[0].reason, "defeated",
                "{name}"
            );
        }
    }
    // A challenge to one of several supported-by links to Solutions is admitted:
    // 1:6.3.12 concerns supporting goals.
    let examination = dialectic(
        false,
        vec![element("Sn2", "solution"), element("CSn1", "solution")],
        vec![
            json!({"id": "L-sn2", "kind": "supported_by", "from": "G0", "to": "Sn2"}),
            json!({"id": "CL", "kind": "challenges", "from": "CSn1", "to": "L-sn2"}),
        ],
    );
    assert!(examination.defects.is_empty(), "{:?}", examination.defects);
    assert_eq!(status_of(&examination, "CL"), "open");
}

// Contract revision 17: the named rules of C-gsn-conformance, one test each.

fn counter_goal(id: &str, undeveloped: bool, defeated: bool) -> Value {
    let mut node = element(id, "goal");
    node["undeveloped"] = json!(undeveloped);
    if defeated {
        node["defeated"] = json!(true);
    }
    node
}

/// The exact CERT outcome of a case whose challenge CL is open.
fn assert_open(examination: &assurance_case::Examination) {
    assert!(examination.defects.is_empty(), "{:?}", examination.defects);
    assert_eq!(status_of(examination, "CL"), "open");
    assert_eq!(
        (
            examination.structure,
            examination.evidence_binding,
            examination.completeness,
            examination.outcome()
        ),
        ("satisfied", "satisfied", "not_satisfied", "incomplete")
    );
}

#[test]
fn counter_goal_marked_defeated_without_support_keeps_its_challenge_open() {
    let examination = dialectic(
        false,
        vec![
            counter_goal("CG1", false, true),
            element("CCSn1", "solution"),
        ],
        vec![
            json!({"id": "CL", "kind": "challenges", "from": "CG1", "to": "G0"}),
            json!({"id": "CCL", "kind": "challenges", "from": "CCSn1", "to": "CG1"}),
        ],
    );
    assert_open(&examination);
    // A counter-goal neither supported nor undeveloped is never effectively defeated.
    assert!(examination.defeated.elements.is_empty() && examination.defeated.links.is_empty());
}

#[test]
fn counter_argument_supported_only_by_a_defeated_element_is_unsupported() {
    let mut defeated = element("SnC", "solution");
    defeated["defeated"] = json!(true);
    let examination = dialectic(
        true,
        vec![
            counter_goal("CG1", false, false),
            defeated,
            element("CSnX", "solution"),
        ],
        vec![
            json!({"id": "CL", "kind": "challenges", "from": "CG1", "to": "G0"}),
            json!({"id": "L-cg1", "kind": "supported_by", "from": "CG1", "to": "SnC"}),
            json!({"id": "XL", "kind": "challenges", "from": "CSnX", "to": "SnC"}),
        ],
    );
    assert_open(&examination);
}

#[test]
fn counter_argument_supported_only_by_an_undeveloped_element_is_unsupported() {
    let examination = dialectic(
        true,
        vec![
            counter_goal("CG1", false, false),
            counter_goal("CG2", true, false),
        ],
        vec![
            json!({"id": "CL", "kind": "challenges", "from": "CG1", "to": "G0"}),
            json!({"id": "L-cg1", "kind": "supported_by", "from": "CG1", "to": "CG2"}),
        ],
    );
    assert_open(&examination);
}

#[test]
fn counter_argument_supported_only_by_an_openly_challenged_element_is_unsupported() {
    let examination = dialectic(
        true,
        vec![
            counter_goal("CG1", false, false),
            element("SnC", "solution"),
            element("CSnX", "solution"),
        ],
        vec![
            json!({"id": "CL", "kind": "challenges", "from": "CG1", "to": "G0"}),
            json!({"id": "L-cg1", "kind": "supported_by", "from": "CG1", "to": "SnC"}),
            json!({"id": "XL", "kind": "challenges", "from": "CSnX", "to": "SnC"}),
        ],
    );
    assert_eq!(status_of(&examination, "XL"), "open");
    assert_open(&examination);
}

#[test]
fn undeveloped_counter_goal_leaves_completeness_not_satisfied() {
    // The undeveloped counter-goal is itself defeated, so its challenge is
    // defeated and the root stands; the undeveloped Goal still leaves the case
    // incomplete.
    let examination = dialectic(
        false,
        vec![
            counter_goal("CG1", true, true),
            element("CCSn1", "solution"),
        ],
        vec![
            json!({"id": "CL", "kind": "challenges", "from": "CG1", "to": "G0"}),
            json!({"id": "CCL", "kind": "challenges", "from": "CCSn1", "to": "CG1"}),
        ],
    );
    assert!(examination.defects.is_empty(), "{:?}", examination.defects);
    assert_eq!(
        (
            status_of(&examination, "CL"),
            status_of(&examination, "CCL")
        ),
        ("defeated", "defeating")
    );
    assert_eq!(examination.open_challenges(), 0);
    assert!(
        examination
            .unsupported_goals
            .iter()
            .any(|goal| goal.goal == "CG1" && goal.reason == "undeveloped")
    );
    assert_eq!(
        (examination.completeness, examination.outcome()),
        ("not_satisfied", "incomplete")
    );
}

// Contract revision 18: a Defeated decorator takes effect only through a defeating challenge.
#[test]
fn supported_counter_goal_defeated_only_by_an_open_challenge_keeps_its_challenge_open() {
    // CG1 is argued by a matched Solution and decorated Defeated; the only
    // challenge against it comes from CG2, neither supported nor undeveloped.
    let examination = dialectic(
        false,
        vec![
            counter_goal("CG1", false, true),
            supported_element("SnC", "solution"),
            counter_goal("CG2", false, false),
        ],
        vec![
            json!({"id": "CL", "kind": "challenges", "from": "CG1", "to": "G0"}),
            json!({"id": "L-cg1", "kind": "supported_by", "from": "CG1", "to": "SnC"}),
            json!({"id": "CL2", "kind": "challenges", "from": "CG2", "to": "CG1"}),
        ],
    );
    assert_eq!(status_of(&examination, "CL2"), "open");
    assert_open(&examination);
    // G0 stays openly challenged, and the decorator on CG1 does not count.
    assert!(
        examination
            .unsupported_goals
            .iter()
            .any(|goal| goal.goal == "G0" && goal.reason == "challenged")
    );
    assert_eq!(examination.defeated.elements, [] as [String; 0]);
}

// Contract revision 19: the re-review's minors.

/// G0 (with context C1) through S1 to G1 (solved by Sn1) and G2 (solved by
/// Sn2). `CSn` defeats Sn1; C1 is decorated Defeated but opposed only by CG3,
/// neither supported nor undeveloped, so that decorator takes no effect and C1
/// stays openly challenged. The same fixture is counted in the Workflow check's tests.
#[test]
fn elements_left_without_support_follow_the_definition() {
    let mark = |mut node: Value| {
        node["defeated"] = json!(true);
        node
    };
    let examination = examine(&case_of(
        vec![
            supported_element("G0", "goal"),
            mark(element("C1", "context")),
            supported_element("S1", "strategy"),
            supported_element("G1", "goal"),
            supported_element("G2", "goal"),
            mark(element("Sn1", "solution")),
            supported_element("Sn2", "solution"),
            supported_element("CSn", "solution"),
            counter_goal("CG3", false, false),
        ],
        vec![
            json!({"id": "L-c1", "kind": "in_context_of", "from": "G0", "to": "C1"}),
            json!({"id": "L-0", "kind": "supported_by", "from": "G0", "to": "S1"}),
            json!({"id": "L-1", "kind": "supported_by", "from": "S1", "to": "G1"}),
            json!({"id": "L-2", "kind": "supported_by", "from": "S1", "to": "G2"}),
            json!({"id": "L-3", "kind": "supported_by", "from": "G1", "to": "Sn1"}),
            json!({"id": "L-4", "kind": "supported_by", "from": "G2", "to": "Sn2"}),
            json!({"id": "L-c", "kind": "challenges", "from": "CSn", "to": "Sn1"}),
            json!({"id": "L-g", "kind": "challenges", "from": "CG3", "to": "C1"}),
        ],
    ));
    assert!(examination.defects.is_empty(), "{:?}", examination.defects);
    // Supported if no defeat took effect, unsupported with them: S1, G1, Sn1.
    // G0 is unsupported either way (C1 is openly challenged); C1's decorator
    // takes no effect, so neither counts.
    let mut ids: Vec<&str> = examination
        .unsupported_by_defeat
        .iter()
        .map(String::as_str)
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, ["G1", "S1", "Sn1"]);
    assert_eq!(examination.counts["elements_unsupported_by_defeat"], 3);
    assert_eq!(examination.defeated.elements, ["Sn1"]);
    assert!(
        examination
            .unsupported_by_defeat_definition
            .contains("if no defeat took effect")
    );
}

#[test]
fn challenge_through_an_openly_challenged_relationship_does_not_defeat() {
    let examination = dialectic(
        true,
        vec![
            element("CSn", "solution"),
            counter_goal("CG2", false, false),
        ],
        vec![
            json!({"id": "CL", "kind": "challenges", "from": "CSn", "to": "G0"}),
            json!({"id": "CL2", "kind": "challenges", "from": "CG2", "to": "CL"}),
        ],
    );
    assert_eq!(status_of(&examination, "CL2"), "open");
    assert_open(&examination);
    assert!(examination.defeated.elements.is_empty() && examination.defeated.links.is_empty());
}

#[test]
fn challenge_whose_source_is_defeated_is_defeated() {
    // An undeveloped counter-goal (qualified) defeated by a counter-solution.
    let examination = dialectic(
        false,
        vec![
            counter_goal("CG1", true, true),
            element("CCSn1", "solution"),
        ],
        vec![
            json!({"id": "CL", "kind": "challenges", "from": "CG1", "to": "G0"}),
            json!({"id": "CCL", "kind": "challenges", "from": "CCSn1", "to": "CG1"}),
        ],
    );
    assert!(examination.defects.is_empty(), "{:?}", examination.defects);
    assert_eq!(
        (
            status_of(&examination, "CCL"),
            status_of(&examination, "CL")
        ),
        ("defeating", "defeated")
    );
    assert_eq!(examination.defeated.elements, ["CG1"]);
}

#[test]
fn unqualified_counter_goal_is_never_defeated() {
    // CG1 has no support and no undeveloped mark; CCSn1's challenge to it is
    // defeating in every other respect, yet CG1 is not listed as defeated.
    let examination = dialectic(
        false,
        vec![
            counter_goal("CG1", false, true),
            element("CCSn1", "solution"),
        ],
        vec![
            json!({"id": "CL", "kind": "challenges", "from": "CG1", "to": "G0"}),
            json!({"id": "CCL", "kind": "challenges", "from": "CCSn1", "to": "CG1"}),
        ],
    );
    assert!(examination.defects.is_empty(), "{:?}", examination.defects);
    assert_eq!(status_of(&examination, "CL"), "open");
    assert!(examination.defeated.elements.is_empty() && examination.defeated.links.is_empty());
}

#[test]
fn single_case_credit_requires_instantiation_status_and_transitive_evidence() {
    for (field, value) in [
        ("uninstantiated", json!(true)),
        ("status", json!("planned")),
    ] {
        let mut c = complete();
        c.edit(|v| v["nodes"][2][field] = value);
        let e = c.analyze();
        assert!(e.binding_ok() && !e.complete());
    }
    let mut c = complete();
    c.edit(|v| v["nodes"][0]["claim_kind"] = json!("formal"));
    let e = c.analyze();
    assert!(e.binding_ok() && !e.complete());
    for kind in ["module", "away_goal"] {
        let mut case = case_of(
            vec![element("G0", "goal"), element("A", kind)],
            vec![json!({"id":"L","kind":"supported_by","from":"G0","to":"A"})],
        );
        for node in case["nodes"].as_array_mut().unwrap() {
            node["status"] = json!("supported");
        }
        let e = examine(&case);
        assert!(e.binding_ok() && !e.complete());
    }
}
