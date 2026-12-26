#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: fixtures have fixed keys and any unexpected shape must fail the test."
)]
mod support;
use critx_cert::*;
use critx_protocol::verification::VERIFICATION_RECIPE_FORMAT as FORMAT;
use serde_json::{Value, json};
use support::*;

const PASS: &str = "<testsuite name='suite'><testcase name='bounds'/></testsuite>";

fn package(reader: &str, text: &str) -> (Files, Value) {
    let mut files = Files::from([
        ("source.c".into(), b"int bound;".to_vec()),
        ("result".into(), text.as_bytes().to_vec()),
    ]);
    let input = seal(&mut files);
    let recipe = json!({"format":FORMAT,"id":"check","revision":1,"inventory":input,
        "onboarding_mode":"external_overlay","authority":{"authorized":false,"executed":false,"certified":false},
        "steps":[{"id":"bounds","title":"Bounds","language":"cpp","pillar":"test","strength":"V2",
        "requirements":["test:bounds"],"inputs":[Bytes::of(key("source.c"),&files["source.c"])],
        "tool":{"driver":"ctest","executable":"never-run","args":[],"env_allowlist":[],"timeout_seconds":10},
        "outputs":[{"role":"report","reader":reader,"recorded":Bytes::of(key("result"),&files["result"]),
        "output_relpath":"out/fresh"}]}]});
    (files, recipe)
}

fn examine_recipe(files: &Files, recipe: &Value, purpose: Purpose) -> ExamResult<Examination> {
    let mut f = files.clone();
    let body = serde_json::to_vec(recipe).unwrap();
    let selection = Selection {
        subjects: vec![binding("recipe", &body, FORMAT)],
        inventory: Some(binding(
            "inventory.json",
            &f["inventory.json"],
            critx_wire::INVENTORY_FORMAT,
        )),
        ..Default::default()
    };
    f.insert("recipe".into(), body);
    evaluate(purpose, &selection, &f)
}

/// Verifies: AC-14-3
#[test]
fn explicit_recipe_requires_originals_and_closed_results() {
    let (mut f, mut recipe) = package("junit", PASS);
    for purpose in [Purpose::Analyze, Purpose::Validate, Purpose::Verify] {
        let out = examine_recipe(&f, &recipe, purpose).unwrap();
        assert!(out.complete(), "{out:?}");
        assert_eq!(out.options["grants_release_authority"], false);
        assert!(
            out.to_text()
                .unwrap()
                .contains("verification-step [bounds]")
        );
        assert!(out.to_junit().unwrap().contains("verification-step"));
        assert_eq!(
            Examination::decode(&out.canonical_bytes().unwrap(), &Limits::default()).unwrap(),
            out
        );
    }
    for attr in ["authorized", "certified", "executed"] {
        recipe["authority"][attr] = json!(true);
        assert!(examine_recipe(&f, &recipe, Purpose::Verify).is_err());
        recipe["authority"][attr] = json!(false);
    }
    for file in ["source.c", "result"] {
        let original = f.insert(file.into(), b"altered".to_vec()).unwrap();
        assert!(
            !examine_recipe(&f, &recipe, Purpose::Verify)
                .unwrap()
                .complete()
        );
        f.insert(file.into(), original);
    }
    recipe["steps"][0]["outputs"][0]
        .as_object_mut()
        .unwrap()
        .remove("recorded");
    assert!(
        !examine_recipe(&f, &recipe, Purpose::Verify)
            .unwrap()
            .complete()
    );
    recipe["inventory"]["byte_len"] = json!(0);
    assert_eq!(
        examine_recipe(&f, &recipe, Purpose::Verify)
            .unwrap_err()
            .code,
        Code::BindingMismatch
    );
    for (reader, text) in [
        (
            "ctest-xml",
            "<Site><Testing><Test Status='notrun'><Name>bounds</Name></Test></Testing></Site>",
        ),
        (
            "nextest-junit",
            "<testsuite name='suite'><testcase name='bounds'><failure/></testcase></testsuite>",
        ),
        (
            "junit",
            "<testsuite name='suite'><testcase name='other'/></testsuite>",
        ),
        ("junit", "<testsuite name='suite'/>"),
        ("cppcheck-xml", "<results version='2'><errors/></results>"),
    ] {
        let (f, recipe) = package(reader, text);
        assert!(
            !examine_recipe(&f, &recipe, Purpose::Verify)
                .unwrap()
                .complete()
        );
    }
}

/// Verifies: AC-14-3
#[test]
fn property_coverage_and_formal_challenges() {
    let report = json!({"properties":[{"property":"index","status":"SUCCESS"},{"property":"index.cover","status":"SUCCESS"},{"property":"index.unwind","status":"SUCCESS"}],"cProverStatus":"SUCCESS"});
    let (files, mut recipe) = package("cbmc-json", &report.to_string());
    let step = &mut recipe["steps"][0];
    step["pillar"] = json!("model_check");
    step["strength"] = json!("V4");
    step["requirements"] = json!(["property:index"]);
    step["tool"]["driver"] = json!("cbmc");
    step["tool"]["args"] = json!(["--unwind", "8"]);
    step["formal"] = json!({"require_unwinding_assertions":true,"require_reachability_cover":true,
        "forbid_sorry_axioms":false,"require_mechanical_tie":false,"unwind_bound":8});
    let pass = examine_recipe(&files, &recipe, Purpose::Verify).unwrap();
    assert!(pass.complete(), "{pass:?}");
    for (ptr, value) in [
        ("/requirements", json!(["property:other"])),
        ("/formal/unwind_bound", json!(9)),
        ("/strength", json!("V5")),
    ] {
        let mut bad = recipe.clone();
        *bad["steps"][0].pointer_mut(ptr).unwrap() = value;
        assert!(
            !examine_recipe(&files, &bad, Purpose::Verify)
                .unwrap()
                .complete()
        );
    }
    for id in ["index.unwind", "index.cover"] {
        let mut partial = report.clone();
        partial["properties"]
            .as_array_mut()
            .unwrap()
            .retain(|p| p["property"] != id);
        let (files, other) = package("cbmc-json", &partial.to_string());
        recipe["inventory"] = other["inventory"].clone();
        recipe["steps"][0]["outputs"] = other["steps"][0]["outputs"].clone();
        assert!(
            !examine_recipe(&files, &recipe, Purpose::Verify)
                .unwrap()
                .complete()
        );
    }
}

/// Verifies: AC-14-3
#[test]
fn static_analysis_needs_positive_completion() {
    for (reader, body, ok) in [
        (
            "sarif@2.1.0",
            r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"lint"}},"invocations":[{"executionSuccessful":true}],"results":[]}]}"#,
            true,
        ),
        (
            "sarif@2.1.0",
            r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"lint"}},"invocations":[{"executionSuccessful":true}],"results":[{"ruleId":"E","level":"error"}]}]}"#,
            false,
        ),
        ("clang-tidy", "a.cc:1:1: warning: index [bounds]", false),
        (
            "cppcheck-xml",
            "<results version='2'><errors/></results>",
            false,
        ),
    ] {
        let (files, mut recipe) = package(reader, body);
        recipe["steps"][0]["pillar"] = json!("static_analysis");
        recipe["steps"][0]["requirements"] = json!([]);
        recipe["steps"][0]["tool"]["driver"] = json!("clang-tidy");
        let out = examine_recipe(&files, &recipe, Purpose::Verify).unwrap();
        assert_eq!(out.complete(), ok, "{out:?}");
    }
}

#[cfg(all(feature = "cli", feature = "mcp"))]
/// Verifies: AC-14-3
#[test]
fn offline_cli_and_mcp_share_recipe_results() {
    let (mut files, recipe) = package("junit", PASS);
    files.insert("recipe".into(), serde_json::to_vec(&recipe).unwrap());
    let dir = Scratch::new("recipe");
    for (k, v) in &files {
        std::fs::write(dir.0.join(k), v).unwrap();
    }
    let artifacts = files
        .iter()
        .map(|(k, v)| json!({"path":k,"content":std::str::from_utf8(v).unwrap()}))
        .collect::<Vec<_>>();
    for op in ["verify", "analyze", "validate"] {
        let cli = std::process::Command::new(env!("CARGO_BIN_EXE_critx-cert"))
            .env_clear()
            .current_dir(&dir.0)
            .args([
                op,
                "recipe",
                "--reader",
                FORMAT,
                "--input",
                "inventory.json",
            ])
            .output()
            .unwrap();
        let request = json!({"operation":op,"entry":"recipe","options":{"input":"inventory.json","reader":FORMAT},"artifacts":artifacts});
        let (code, record) = mcp::evaluate(serde_json::from_value(request).unwrap(), None);
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&record));
        assert!(
            cli.status.success(),
            "{}",
            String::from_utf8_lossy(&cli.stdout)
        );
        assert_eq!(cli.stdout, record);
    }
}

/// Verifies: AC-14-3
#[test]
fn v5_requires_separate_proved_agreement_on_matching_inputs() {
    let (mut f, mut recipe) = package("critx-proof-receipt/1", "");
    let artifact = |id: &str| json!({"id":id,"format":"raw","bytes":id.len(),"digest":critx_wire::sha256_digest(id.as_bytes())});
    let inputs = [
        "config",
        "model",
        "observation",
        "source",
        "statement",
        "tool",
    ]
    .map(|id| {
        f.insert(id.into(), id.as_bytes().to_vec());
        Bytes::of(key(id), id.as_bytes())
    });
    let mut receipt: Value =
        serde_json::from_str(include_str!("support/reports/proof.json")).unwrap();
    receipt["inputs"] = json!([artifact("config"), artifact("source")]);
    receipt["effective_configuration"] = artifact("config")["digest"].clone();
    receipt["model"] = artifact("model");
    receipt["statement"] = artifact("statement");
    receipt["tool"]["executable"] = artifact("tool");
    receipt["execution"]["environment"] = artifact("config");
    receipt["execution"]["observation"] = artifact("observation");
    receipt["execution"]["started_at_ms"] = json!(1);
    receipt["execution"]["completed_at_ms"] = json!(2);
    let primary = serde_json::to_vec(&receipt).unwrap();
    f.insert("result".into(), primary.clone());
    let step = &mut recipe["steps"][0];
    step["inputs"] = json!(inputs);
    step["outputs"][0]["recorded"] = json!(Bytes::of(key("result"), &primary));
    step["pillar"] = json!("prover");
    step["requirements"] = json!(["property:theorem"]);
    step["strength"] = json!("V5");
    step["tool"]["driver"] = json!("lean");
    step["formal"] = json!({"require_unwinding_assertions":false,"require_reachability_cover":false,
        "forbid_sorry_axioms":true,"require_mechanical_tie":true});
    receipt["id"] = json!("tie");
    for (name, ok) in [("sampled-agreement", false), ("exhaustive-agreement", true)] {
        receipt["theorems"] = json!([name]);
        let proof = serde_json::to_vec(&receipt).unwrap();
        f.insert("tie".into(), proof.clone());
        recipe["inventory"] = json!(seal(&mut f));
        let agreement = json!({"role":"agreement","reader":"critx-proof-receipt/1",
            "output_relpath":"out/tie","recorded":Bytes::of(key("tie"),&proof)});
        recipe["steps"][0]["outputs"]
            .as_array_mut()
            .unwrap()
            .push(agreement);
        let result = examine_recipe(&f, &recipe, Purpose::Verify).unwrap();
        assert_eq!(result.complete(), ok, "{result:?}");
        recipe["steps"][0]["outputs"].as_array_mut().unwrap().pop();
    }
    assert!(
        !examine_recipe(&f, &recipe, Purpose::Verify)
            .unwrap()
            .complete()
    );
}
