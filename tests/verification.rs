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

fn add_output(files: &mut Files, recipe: &mut Value, role: &str, reader: &str, body: Vec<u8>) {
    let recorded = Bytes::of(key(role), &body);
    files.insert(role.into(), body);
    recipe["inventory"] = json!(seal(files));
    recipe["steps"][0]["outputs"].as_array_mut().unwrap().push(json!({
        "role":role, "reader":reader, "recorded":recorded, "output_relpath":format!("out/{role}")
    }));
}

fn examine_recipe(files: &Files, recipe: &Value, purpose: Purpose) -> ExamResult<Examination> {
    examine_selected_recipe(files, recipe, purpose, Selection::default())
}

fn examine_selected_recipe(
    files: &Files,
    recipe: &Value,
    purpose: Purpose,
    options: Selection,
) -> ExamResult<Examination> {
    let mut f = files.clone();
    let body = serde_json::to_vec(recipe).unwrap();
    let selection = Selection {
        subjects: vec![binding("recipe", &body, FORMAT)],
        inventory: Some(binding(
            "inventory.json",
            &f["inventory.json"],
            critx_wire::INVENTORY_FORMAT,
        )),
        ..options
    };
    f.insert("recipe".into(), body);
    evaluate(purpose, &selection, &f)
}

fn ctest_package(missing: bool) -> (Files, Value, Bytes) {
    let report = r#"<Site><Testing><TestList><Test>temp</Test></TestList><Test Status="passed"><Name>temp</Name><FullName>temp</FullName></Test></Testing></Site>"#;
    let (mut files, mut recipe) = package("ctest-xml", report);
    let mut cases = vec![json!({"classname":"","name":"temp","ignored":false})];
    if missing {
        cases.push(json!({"classname":"","name":"speed","ignored":false}));
    }
    let body = serde_json::to_vec(
        &json!({"format":"critx.test-discovery/1","producer":"ctest",
        "suites":[{"suite":"ctest","status":"listed","cases":cases}]}),
    )
    .unwrap();
    let pin = Bytes::of(key("list.json"), &body);
    files.insert("list.json".into(), body);
    recipe["inventory"] = json!(seal(&mut files));
    recipe["steps"][0]["inputs"]
        .as_array_mut()
        .unwrap()
        .insert(0, json!(pin));
    recipe["steps"][0]["requirements"] = json!([]);
    (files, recipe, pin)
}

/// Verifies: AC-14-3
#[test]
fn discovery_changes_recipe_scope_even_on_success() {
    for missing in [false, true] {
        let (files, recipe, pin) = ctest_package(missing);
        let subset = examine_recipe(&files, &recipe, Purpose::Verify).unwrap();
        assert!(subset.complete(), "{subset:?}");
        assert_eq!(subset.options["population_checked"], false);
        assert_eq!(
            subset.options["steps"][0]["population_basis"],
            "observed_subset_only"
        );
        assert_eq!(subset.options["steps"][0]["discovery_bindings"], json!([]));
        let options = Selection {
            discovery: vec![pin.clone()],
            ..Default::default()
        };
        let checked = examine_selected_recipe(&files, &recipe, Purpose::Verify, options).unwrap();
        assert_eq!(checked.complete(), !missing, "{checked:?}");
        assert_ne!(
            checked.canonical_bytes().unwrap(),
            subset.canonical_bytes().unwrap()
        );
        let step = &checked.options["steps"][0];
        for field in [
            "discovery_bindings",
            "population_basis",
            "population_checked",
        ] {
            assert_eq!(checked.options[field], step[field]);
        }
        assert_eq!(step["population_basis"], "discovery_reconciled");
        assert_eq!(step["population_checked"], true);
        assert_eq!(step["discovery_bindings"], json!([pin]));
    }
}

/// Verifies: AC-14-3
#[test]
fn discovery_must_reach_every_output() {
    let (mut files, mut recipe, pin) = ctest_package(false);
    let report = files["result"].clone();
    add_output(&mut files, &mut recipe, "second", "ctest-xml", report);
    let verify = |recipe: &Value| {
        let selection = Selection {
            discovery: vec![pin.clone()],
            ..Default::default()
        };
        examine_selected_recipe(&files, recipe, Purpose::Verify, selection).unwrap()
    };
    let complete = verify(&recipe);
    assert!(complete.complete(), "{complete:?}");
    assert_eq!(complete.options["population_checked"], true);
    for missing in [0_usize, 1] {
        let mut partial = recipe.clone();
        partial["steps"][0]["outputs"][missing]
            .as_object_mut()
            .unwrap()
            .remove("recorded");
        let out = verify(&partial);
        assert!(!out.complete());
        assert_eq!(out.options["population_checked"], false);
        let step = &out.options["steps"][0];
        assert_eq!(step["population_checked"], false);
        assert_eq!(step["outputs"][1 - missing]["reason"], "obligations_met");
    }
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
    let detail = &pass.options["steps"][0];
    assert_eq!(detail["requested_strength"], "V4");
    assert_eq!(detail["substantiated_strength"], "V4");
    assert_eq!(detail["property_witnesses"]["index"]["cover_count"], 1);
    assert_eq!(
        detail["property_witnesses"]["index"]["unwinding_assertion_count"],
        1
    );
    assert_eq!(
        detail["witnesses_by_harness"]["index"]["cover_ids"],
        json!(["index.cover"])
    );
    for (cover, unwind) in [(false, false), (false, true), (true, false)] {
        let mut bad = recipe.clone();
        let flags = &mut bad["steps"][0]["formal"];
        flags["require_reachability_cover"] = json!(cover);
        flags["require_unwinding_assertions"] = json!(unwind);
        let result = examine_recipe(&files, &bad, Purpose::Verify).unwrap();
        assert!(!result.complete());
        assert!(
            result
                .obligations
                .iter()
                .any(|r| r.reason == "v4_requires_reachability_and_unwind_checks")
        );
        assert_eq!(
            result.options["steps"][0]["substantiated_strength"],
            "unsubstantiated"
        );
    }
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

fn v4_package(driver: &str, body: &Value, requirements: Value) -> (Files, Value) {
    let (files, mut recipe) = package(&format!("{driver}-json"), &body.to_string());
    let step = &mut recipe["steps"][0];
    step["pillar"] = json!("model_check");
    step["strength"] = json!("V4");
    step["requirements"] = requirements;
    step["tool"]["driver"] = json!(driver);
    if driver == "kani" {
        step["language"] = json!("rust");
    }
    step["formal"] = json!({"require_unwinding_assertions":true,"require_reachability_cover":true,
        "forbid_sorry_axioms":false,"require_mechanical_tie":false});
    (files, recipe)
}

/// Verifies: AC-14-3
#[test]
fn v4_requires_witnesses_for_each_claimed_harness() {
    for driver in ["cbmc", "kani"] {
        for (property, other, ok) in [
            ("sensor", "other", false),
            ("sensor", "sensor2", false),
            ("sensor", "sensor", true),
            ("sensor.assertion.1", "sensor", true),
            ("module::sensor.assertion.1", "module::sensor", true),
            ("sensor::range", "sensor", true),
            ("sensor::range", "other", false),
        ] {
            let rows = json!([
                {"property":property,"status":"SUCCESS"},
                {"property":"guard","status":"SUCCESS"},
                {"property":"guard.cover","status":"SUCCESS"},
                {"property":"guard.unwind","status":"SUCCESS"},
                {"property":format!("{other}.cover"),"status":"SUCCESS"},
                {"property":format!("{other}.unwind"),"status":"SUCCESS"}
            ]);
            let body = if driver == "kani" {
                json!({"checks":rows,"verification":"SUCCESSFUL"})
            } else {
                json!({"properties":rows,"cProverStatus":"SUCCESS"})
            };
            let (files, recipe) = v4_package(
                driver,
                &body,
                json!(["property:guard", format!("property:{property}")]),
            );
            let out = examine_recipe(&files, &recipe, Purpose::Verify).unwrap();
            assert_eq!(out.complete(), ok, "{driver}: {out:?}");
            let witnesses = &out.options["steps"][0]["property_witnesses"];
            assert_eq!(witnesses["guard"]["cover_count"], 1);
            assert_eq!(witnesses[property]["cover_count"], usize::from(ok));
            assert_eq!(
                witnesses[property]["unwinding_assertion_count"],
                usize::from(ok)
            );
        }
        let rows = json!([
            {"property":"range","status":"SUCCESS"},
            {"property":"limit","status":"SUCCESS"},
            {"property":"sensor.cover.1","status":"SUCCESS"},
            {"property":"sensor.unwind.1","status":"SUCCESS"}
        ]);
        let body = if driver == "kani" {
            json!({"harness":"sensor","checks":rows,"verification":"SUCCESSFUL"})
        } else {
            json!({"properties":rows,"cProverStatus":"SUCCESS"})
        };
        let (files, mut recipe) =
            v4_package(driver, &body, json!(["property:limit", "property:range"]));
        if driver == "cbmc" {
            recipe["steps"][0]["tool"]["args"] = json!(["--function", "sensor"]);
        }
        let shared = examine_recipe(&files, &recipe, Purpose::Verify).unwrap();
        assert!(shared.complete(), "{shared:?}");
        let claims = &shared.options["steps"][0]["property_witnesses"];
        assert_eq!(claims["range"]["harness"], "sensor");
        assert_eq!(claims["limit"]["harness"], "sensor");
    }
}

/// Verifies: AC-14-3
#[test]
fn witness_ids_take_precedence_over_cli_scope() {
    for (cover, unwind, args, scope) in [
        (
            "other::cover",
            "other::unwind",
            json!(["--function", "sensor"]),
            "other",
        ),
        ("sensor::cover", "sensor::unwind", json!([]), "sensor"),
        (
            "cover.1",
            "unwind.1",
            json!(["--function", "sensor"]),
            "sensor",
        ),
    ] {
        let body = json!({"properties":[
            {"property":"sensor::range","status":"SUCCESS"},
            {"property":cover,"status":"SUCCESS"},
            {"property":unwind,"status":"SUCCESS"}
        ],"cProverStatus":"SUCCESS"});
        let (files, mut recipe) = v4_package("cbmc", &body, json!(["property:sensor::range"]));
        recipe["steps"][0]["tool"]["args"] = args;
        let out = examine_recipe(&files, &recipe, Purpose::Verify).unwrap();
        let detail = &out.options["steps"][0];
        assert_eq!(out.complete(), scope == "sensor", "{out:?}");
        assert_eq!(
            detail["property_witnesses"]["sensor::range"]["harness"],
            "sensor"
        );
        let group = &detail["witnesses_by_harness"][scope];
        assert_eq!(group["cover_ids"], json!([cover]));
        assert_eq!(group["unwinding_assertion_ids"], json!([unwind]));
    }
}

/// Verifies: AC-14-3
#[test]
fn kani_harness_owns_helper_checks_and_witnesses() {
    let split = json!({"verification":"SUCCESSFUL","harnesses":[
        {"harness":"h1","verification":"SUCCESSFUL","checks":[
            {"property":"helper.assertion.1","status":"SUCCESS"}]},
        {"harness":"h2","verification":"SUCCESSFUL","checks":[
            {"property":"helper.cover.1","status":"SUCCESS"},
            {"property":"helper.unwind.1","status":"SUCCESS"}]}
    ]});
    let (files, recipe) = v4_package("kani", &split, json!(["property:helper.assertion.1"]));
    let out = examine_recipe(&files, &recipe, Purpose::Verify).unwrap();
    assert!(!out.complete());
    let detail = &out.options["steps"][0];
    assert_eq!(detail["substantiated_strength"], "unsubstantiated");
    assert_eq!(
        detail["property_witnesses"]["helper.assertion.1"],
        json!({"harness":"h1","cover_count":0,"unwinding_assertion_count":0})
    );
    assert_eq!(
        detail["witnesses_by_harness"]["h2"],
        json!({"cover_ids":["helper.cover.1"],"unwinding_assertion_ids":["helper.unwind.1"]})
    );

    let shared = json!({"harness":"proof_sensor","verification":"SUCCESSFUL","checks":[
        {"property":"sensor::check.assertion.1","status":"SUCCESS"},
        {"property":"proof_sensor.cover.1","status":"SUCCESS"},
        {"property":"proof_sensor.unwind.1","status":"SUCCESS"}
    ]});
    let (files, recipe) = v4_package(
        "kani",
        &shared,
        json!(["property:sensor::check.assertion.1"]),
    );
    let out = examine_recipe(&files, &recipe, Purpose::Verify).unwrap();
    assert!(out.complete(), "{out:?}");
    assert_eq!(
        out.options["steps"][0]["property_witnesses"]["sensor::check.assertion.1"]["harness"],
        "proof_sensor"
    );
}

/// Verifies: AC-14-3
#[test]
fn explicit_owners_and_assertion_classes_cannot_supply_v4_witnesses() {
    let property = json!({"property":"sensor","status":"SUCCESS","harness":"sensor"});
    let cover = json!({"property":"sensor.cover","status":"SUCCESS","harness":"other"});
    let unwind = json!({"property":"sensor.unwind","status":"SUCCESS","harness":"other"});
    for (driver, body) in [
        (
            "kani",
            json!([property, cover, unwind, {"verification":"SUCCESSFUL"}]),
        ),
        (
            "kani",
            json!({"verification":"SUCCESSFUL","checks":[property,cover,unwind]}),
        ),
        (
            "cbmc",
            json!({"cProverStatus":"SUCCESS","properties":[property,
                {"property":"sensor.cover","status":"SUCCESS","class":"assertion","description":"cover sensor"},
                {"property":"sensor.unwind","status":"SUCCESS","class":"assertion","description":"unwinding assertion sensor"}
            ]}),
        ),
    ] {
        let (files, mut recipe) = v4_package(driver, &body, json!(["property:sensor"]));
        recipe["steps"][0]["tool"]["args"] = json!(["--harness", "sensor"]);
        let out = examine_recipe(&files, &recipe, Purpose::Verify).unwrap();
        assert!(!out.complete(), "{out:?}");
        let detail = &out.options["steps"][0];
        assert_eq!(detail["outputs"][0]["reason"], "obligations_met");
        assert_eq!(
            detail["property_witnesses"]["sensor"],
            json!({"harness":"sensor","cover_count":0,"unwinding_assertion_count":0})
        );
        if driver == "kani" {
            assert_eq!(
                detail["witnesses_by_harness"]["other"],
                json!({"cover_ids":["sensor.cover"],"unwinding_assertion_ids":["sensor.unwind"]})
            );
        } else {
            assert_eq!(detail["witnesses_by_harness"], json!({}));
        }
    }
}

/// Verifies: AC-14-3
#[test]
fn sarif_artifact_lists_do_not_prove_subject_completion() {
    for uri in ["source.c", "other.cc"] {
        let report = json!({"version":"2.1.0","runs":[{"tool":{"driver":{"name":"lint"}},
            "invocations":[{"executionSuccessful":true}],"results":[],"artifacts":[{"location":{"uri":uri}}]}]});
        let (files, mut recipe) = package("sarif@2.1.0", &report.to_string());
        recipe["steps"][0]["pillar"] = json!("static_analysis");
        recipe["steps"][0]["requirements"] = json!([]);
        recipe["steps"][0]["tool"]["driver"] = json!("clang-tidy");
        let invocation = examine_recipe(&files, &recipe, Purpose::Verify).unwrap();
        assert_eq!(invocation.complete(), uri == "source.c");
        let scope = Selection {
            scan_subjects: vec![Bytes::of(key("source.c"), &files["source.c"])],
            ..Default::default()
        };
        let out = examine_selected_recipe(&files, &recipe, Purpose::Verify, scope).unwrap();
        assert!(!out.complete());
        let detail = &out.options["steps"][0];
        assert_eq!(detail["completion_scope"], "invocation_only");
        assert_eq!(detail["completed_subjects"], json!([]));
        assert_eq!(detail["reported_artifacts"], json!([uri]));
        assert_eq!(
            detail["reported_artifacts_exclude_step_sources"],
            uri == "other.cc"
        );
        assert!(
            detail["outputs"][0]["reason"]
                .as_str()
                .unwrap()
                .contains("completion_not_established")
        );
    }
}

/// Verifies: AC-14-3
#[test]
fn scan_failure_stays_with_its_output() {
    let report = |uri: &str| {
        json!({"version":"2.1.0","runs":[{"tool":{"driver":{"name":"lint"}},
        "invocations":[{"executionSuccessful":true}],"results":[],"artifacts":[{"location":{"uri":uri}}]}]})
    };
    let reader = "sarif@2.1.0";
    let (mut files, mut recipe) = package(reader, &report("other.cc").to_string());
    let step = &mut recipe["steps"][0];
    step["pillar"] = json!("static_analysis");
    step["requirements"] = json!([]);
    step["tool"]["driver"] = json!("clang-tidy");
    add_output(
        &mut files,
        &mut recipe,
        "second",
        reader,
        serde_json::to_vec(&report("source.c")).unwrap(),
    );
    let out = examine_recipe(&files, &recipe, Purpose::Verify).unwrap();
    assert!(!out.complete());
    let detail = &out.options["steps"][0];
    assert_eq!(detail["reported_artifacts_exclude_step_sources"], true);
    let outputs = &detail["outputs"];
    let refusal: Value = serde_json::from_str(outputs[0]["reason"].as_str().unwrap()).unwrap();
    assert_eq!(
        refusal["pointer"],
        "/report/reported_artifacts_exclude_step_sources"
    );
    assert_eq!(outputs[1]["reason"], "obligations_met");
    assert!(outputs[1]["semantic_sha256"].is_string());
    assert!(
        out.obligations
            .iter()
            .any(|row| row.criterion == "verification-output"
                && row.target == "bounds/second"
                && row.outcome == Outcome::Pass)
    );
    assert!(
        out.obligations
            .iter()
            .any(|row| row.criterion == "verification-step"
                && row.reason == "reported_artifacts_exclude_step_sources"
                && row.outcome == Outcome::Fail)
    );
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
    check_offline_frontends(&files, "recipe", "inventory.json", 0, &[], json!({}));
    let (mut files, recipe, _) = ctest_package(true);
    files.insert("recipe".into(), serde_json::to_vec(&recipe).unwrap());
    check_offline_frontends(
        &files,
        "recipe",
        "inventory.json",
        1,
        &["--discovery", "list.json"],
        json!({"discovery":["list.json"]}),
    );

    let report = r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"lint"}},"invocations":[{"executionSuccessful":true}],"results":[]}]}"#;
    let (mut files, mut recipe) = package("sarif@2.1.0", report);
    recipe["steps"][0]["pillar"] = json!("static_analysis");
    recipe["steps"][0]["requirements"] = json!([]);
    recipe["steps"][0]["tool"]["driver"] = json!("clang-tidy");
    files.insert("recipe".into(), serde_json::to_vec(&recipe).unwrap());
    check_offline_frontends(
        &files,
        "recipe",
        "inventory.json",
        1,
        &["--scan-subject", "source.c"],
        json!({"scan_subjects":["source.c"]}),
    );
}

#[cfg(all(feature = "cli", feature = "mcp"))]
fn check_offline_frontends(
    files: &Files,
    entry: &str,
    input: &str,
    exit: i32,
    extra: &[&str],
    mut options: Value,
) {
    options["input"] = json!(input);
    options["reader"] = json!(FORMAT);
    let dir = Scratch::new("recipe");
    for (k, v) in files {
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
            .args([op, entry, "--reader", FORMAT, "--input", input])
            .args(extra)
            .output()
            .unwrap();
        let request = json!({"operation":op,"entry":entry,"options":options,"artifacts":artifacts});
        let (code, record) = mcp::evaluate(serde_json::from_value(request).unwrap(), None);
        assert_eq!(
            i32::from(code),
            exit,
            "{}",
            String::from_utf8_lossy(&record)
        );
        assert_eq!(cli.status.code(), Some(exit));
        assert_eq!(cli.stdout, record);
        if exit == 2 {
            assert_recipe_mismatch(&serde_json::from_slice(&record).unwrap(), entry);
        }
    }
}

fn assert_recipe_mismatch(error: &Refusal, entry: &str) {
    assert_eq!(error.code, Code::BindingMismatch);
    assert_eq!(error.key, Some(key(entry)));
    assert_eq!(error.pointer, "/subjects");
    assert_eq!(error.next, critx_wire::Action::SupplyArtifact);
}

fn artifact(id: &str) -> Value {
    json!({"id":id,"format":"raw","bytes":id.len(),"digest":critx_wire::sha256_digest(id.as_bytes())})
}

fn proof_package(assumptions: &[&str]) -> (Files, Value, Value) {
    let (mut f, mut recipe) = package("critx-proof-receipt/1", "");
    let inputs: Vec<_> = assumptions
        .iter()
        .copied()
        .chain([
            "config",
            "config-alt",
            "limit-1",
            "limit-16",
            "model",
            "observation",
            "source",
            "statement",
            "tool",
        ])
        .map(|id| {
            f.insert(id.into(), id.as_bytes().to_vec());
            Bytes::of(key(id), id.as_bytes())
        })
        .collect();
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
    let assumptions: Vec<_> = assumptions.iter().copied().map(artifact).collect();
    receipt["assumptions"] = json!(assumptions);
    receipt["execution"]["assumptions_checked"] = json!(assumptions);
    let primary = serde_json::to_vec(&receipt).unwrap();
    f.insert("result".into(), primary.clone());
    let step = &mut recipe["steps"][0];
    step["inputs"] = json!(inputs);
    step["outputs"][0]["role"] = json!("proof");
    step["outputs"][0]["recorded"] = json!(Bytes::of(key("result"), &primary));
    step["requirements"] = json!(["property:theorem"]);
    recipe["inventory"] = json!(seal(&mut f));
    (f, recipe, receipt)
}

/// Verifies: AC-14-3
#[test]
fn v4_enforces_forbidden_assumptions_without_mechanical_tie() {
    let (files, mut recipe, _) = proof_package(&["assumed-bound"]);
    let step = &mut recipe["steps"][0];
    step["pillar"] = json!("model_check");
    step["strength"] = json!("V4");
    step["tool"]["driver"] = json!("cbmc");
    step["formal"] = json!({"require_unwinding_assertions":false,"require_reachability_cover":false,
        "forbid_sorry_axioms":false,"require_mechanical_tie":false});
    let allowed = examine_recipe(&files, &recipe, Purpose::Verify).unwrap();
    // The receipt itself is admissible, but cannot alone substantiate V4.
    assert!(!allowed.complete());
    assert_eq!(
        allowed.options["steps"][0]["outputs"][0]["reason"],
        "obligations_met"
    );
    assert_eq!(
        allowed.options["steps"][0]["substantiated_strength"],
        "unsubstantiated"
    );

    recipe["steps"][0]["formal"]["forbid_sorry_axioms"] = json!(true);
    let result = examine_recipe(&files, &recipe, Purpose::Verify).unwrap();
    assert!(!result.complete());
    let output = &result.options["steps"][0]["outputs"][0];
    let reason: Value = serde_json::from_str(output["reason"].as_str().unwrap()).unwrap();
    assert_eq!(reason["pointer"], "/proof/theorem_or_axioms");
}

/// Verifies: AC-14-3
#[test]
fn v5_model_check_binds_requested_witnesses_to_the_claim() {
    let (mut files, mut recipe, mut receipt) = proof_package(&[]);
    let step = &mut recipe["steps"][0];
    step["pillar"] = json!("model_check");
    step["strength"] = json!("V5");
    step["tool"]["driver"] = json!("cbmc");
    receipt["id"] = json!("tie");
    receipt["theorems"] = json!(["exhaustive-agreement"]);
    add_output(
        &mut files,
        &mut recipe,
        "agreement",
        "critx-proof-receipt/1",
        serde_json::to_vec(&receipt).unwrap(),
    );
    for (scope, unwind, cover, reason) in [
        ("other", true, true, "missing_unwinding_assertion"),
        ("other", true, false, "missing_unwinding_assertion"),
        ("other", false, true, "missing_reachability_cover"),
        ("other", false, false, "obligations_met"),
        ("theorem", true, true, "obligations_met"),
    ] {
        let report = json!({"properties":[
            {"property":"theorem","status":"SUCCESS"},
            {"property":format!("{scope}.cover"),"status":"SUCCESS"},
            {"property":format!("{scope}.unwind"),"status":"SUCCESS"}
        ],"cProverStatus":"SUCCESS"});
        let mut recipe = recipe.clone();
        add_output(
            &mut files,
            &mut recipe,
            "checks",
            "cbmc-json",
            serde_json::to_vec(&report).unwrap(),
        );
        recipe["steps"][0]["formal"] = json!({"require_unwinding_assertions":unwind,
            "require_reachability_cover":cover,"forbid_sorry_axioms":true,"require_mechanical_tie":true});
        let out = examine_recipe(&files, &recipe, Purpose::Verify).unwrap();
        assert_eq!(out.complete(), reason == "obligations_met", "{out:?}");
        assert!(
            out.obligations
                .iter()
                .any(|row| row.criterion == "verification-step" && row.reason == reason),
            "{out:?}"
        );
    }
}

/// Verifies: AC-14-3
#[test]
fn v5_requires_separate_proved_agreement_on_matching_inputs() {
    let (mut f, mut recipe, mut receipt) = proof_package(&[]);
    let step = &mut recipe["steps"][0];
    step["pillar"] = json!("prover");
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

fn transfer_package(change: &str) -> (Files, Value) {
    let (mut files, mut recipe, mut proof) = proof_package(&[]);
    let step = &mut recipe["steps"][0];
    step["pillar"] = json!("prover");
    step["strength"] = json!("V5");
    step["tool"]["driver"] = json!("lean");
    step["formal"] = json!({"require_unwinding_assertions":false,"require_reachability_cover":false,
        "forbid_sorry_axioms":true,"require_mechanical_tie":true});
    proof["execution"]["bounds"] = json!([artifact("limit-1")]);
    if change == "config" {
        proof["inputs"] = json!([
            artifact("config"),
            artifact("config-alt"),
            artifact("source")
        ]);
    }
    if change == "observation" {
        proof["inputs"][1] = artifact("observation");
    }
    let mut agreement = proof.clone();
    agreement["id"] = json!("tie");
    agreement["theorems"] = json!(["exhaustive-agreement"]);
    match change {
        "theorem" => proof["theorems"] = json!(["something-else"]),
        "role" => step["outputs"][0]["role"] = json!("auxiliary"),
        "config" => agreement["effective_configuration"] = artifact("config-alt")["digest"].clone(),
        "bounds" => agreement["execution"]["bounds"] = json!([artifact("limit-16")]),
        _ => (),
    }
    let primary = serde_json::to_vec(&proof).unwrap();
    step["outputs"][0]["recorded"] = json!(Bytes::of(key("result"), &primary));
    files.insert("result".into(), primary);
    add_output(
        &mut files,
        &mut recipe,
        "agreement",
        "critx-proof-receipt/1",
        serde_json::to_vec(&agreement).unwrap(),
    );
    // This secondary output proves a property with the requested theorem ID.
    add_output(
        &mut files,
        &mut recipe,
        "checks",
        "cbmc-json",
        br#"{"properties":[{"property":"theorem","status":"SUCCESS"}],"cProverStatus":"SUCCESS"}"#
            .to_vec(),
    );
    (files, recipe)
}

/// Verifies: AC-14-3
#[test]
fn v5_requires_the_primary_theorem_and_the_same_implementation_domain() {
    for change in ["none", "theorem", "role", "config", "bounds", "observation"] {
        let (files, recipe) = transfer_package(change);
        let out = examine_recipe(&files, &recipe, Purpose::Verify).unwrap();
        assert_eq!(out.complete(), change == "none", "{change}: {out:?}");
        let detail = &out.options["steps"][0];
        assert_eq!(
            detail["substantiated_strength"],
            if change == "none" {
                "V5"
            } else {
                "unsubstantiated"
            }
        );
        assert_eq!(detail["outputs"][2]["reason"], "obligations_met");
        if change == "theorem" {
            assert!(
                out.obligations
                    .iter()
                    .any(|o| o.reason == "missing_property")
            );
        }
    }
}

#[cfg(all(unix, feature = "cli"))]
struct Run {
    dir: Scratch,
    tool: String,
    recipe: Value,
}

#[cfg(all(unix, feature = "cli"))]
impl Run {
    fn new(script: &str) -> Self {
        let (files, recipe) = package("junit", PASS);
        Self::with_package(script, files, recipe)
    }

    fn with_package(script: &str, mut files: Files, mut recipe: Value) -> Self {
        use std::{fs, os::unix::fs::PermissionsExt};
        let dir = Scratch::new("repetition");
        recipe["steps"][0]["tool"]["args"] = json!(["no shell; $(false)"]);
        files.insert("unrelated".into(), b"other input".to_vec());
        recipe["inventory"] = json!(seal(&mut files));
        fs::create_dir(dir.0.join("originals")).unwrap();
        for (k, v) in files {
            fs::write(dir.0.join("originals").join(k), v).unwrap();
        }
        let tool = dir.0.join("producer");
        fs::write(&tool, format!("#!/bin/sh\nset -eu\n{script}\n")).unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            tool: format!("ctest={}", tool.display()),
            dir,
            recipe,
        }
    }
    fn run(&self, args: &[&str], exit: i32) -> Value {
        let body = serde_json::to_vec(&self.recipe).unwrap();
        std::fs::write(self.dir.0.join("originals/recipe"), body).unwrap();
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_critx-cert"))
            .current_dir(&self.dir.0)
            .env("CERT_TEST_PRIVATE", "hidden")
            .args(["repeat", "recipe", "--input", "originals/inventory.json"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            result.status.code(),
            Some(exit),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
        let record: Value = serde_json::from_slice(&result.stdout).unwrap();
        if exit != 2 {
            let report = Examination::decode(&result.stdout, &Limits::default()).unwrap();
            assert_eq!(report.purpose, Purpose::Verify);
            assert_eq!(report.complete(), exit == 0);
            assert_eq!(record["options"]["mode"], "independent_repeat");
            assert_eq!(record["options"]["grants_release_authority"], false);
        }
        record
    }
}

#[cfg(all(unix, feature = "cli"))]
/// Verifies: AC-14-4
#[test]
fn repeat_requires_opt_in_verified_inventory_and_explicit_tools() {
    use std::{fs, os::unix::fs::symlink};
    let mut run = Run::new("exit 123");
    assert!(
        run.run(&[], 2)["pointer"]
            .as_str()
            .unwrap()
            .contains("--allow-exec")
    );
    run.run(&["--allow-exec"], 2);
    symlink("producer", run.dir.0.join("link")).unwrap();
    for tool in [
        "ctest=producer".to_owned(),
        format!("ctest={}", run.dir.0.display()),
        format!("ctest={}/link", run.dir.0.display()),
    ] {
        run.run(&["--allow-exec", "--tool", &tool], 2);
    }
    let args = ["--allow-exec", "--tool", &run.tool];
    run.run(
        &[args[0], args[1], args[2], "--work-dir", "originals/subdir"],
        2,
    );
    assert!(!run.dir.0.join("originals/subdir").exists());
    run.run(&[args[0], args[1], args[2], "--work-dir", "."], 2);
    run.run(&[args[0], args[1], args[2], "--step", "absent"], 2);
    run.run(&[args[0], args[1], args[2], "--timeout-secs", "3601"], 2);
    run.recipe["steps"][0]["tool"]["executable_sha256"] = json!("0".repeat(64));
    let mismatch = run.run(&args, 2);
    assert_eq!(mismatch["code"], json!(Code::BindingMismatch));
    assert_eq!(mismatch["pointer"], "/repeat/tool/executable_sha256");
    run.recipe["steps"][0]["tool"]
        .as_object_mut()
        .unwrap()
        .remove("executable_sha256");
    let file = run.dir.0.join("originals/unrelated");
    fs::write(&file, b"changed").unwrap();
    run.run(&args, 2);
    fs::remove_file(&file).unwrap();
    run.run(&args, 2);
    symlink("result", &file).unwrap();
    run.run(&args, 2);
}

#[cfg(all(unix, feature = "cli"))]
/// Verifies: AC-14-4
#[test]
fn repeat_stages_owner_executable_inputs_with_private_modes() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let (mut files, mut recipe) = package("junit", PASS);
    let check = format!("#!/bin/sh\nprintf '%s' \"{PASS}\"\n").into_bytes();
    let binding = Bytes::of(key("check"), &check);
    files.insert("check".into(), check);
    recipe["steps"][0]["inputs"]
        .as_array_mut()
        .unwrap()
        .insert(0, json!(binding));
    let run = Run::with_package("./check > out/fresh", files, recipe);
    let original = run.dir.0.join("originals/check");
    fs::set_permissions(&original, fs::Permissions::from_mode(0o755)).unwrap();
    let result = run.run(
        &["--allow-exec", "--tool", &run.tool, "--work-dir", "review"],
        0,
    );
    let step = &result["options"]["steps"][0];
    assert_eq!(step["execution"], "clean");
    assert_eq!(step["verdict"], "IndependentParity");
    let mode = |path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(original), 0o755);
    assert_eq!(mode(run.dir.0.join("review/check")), 0o700);
    assert_eq!(mode(run.dir.0.join("review/source.c")), 0o600);
}

#[cfg(all(unix, feature = "cli"))]
/// Verifies: AC-14-4
#[test]
fn repeat_compares_fresh_rows_and_rechecks_inputs() {
    let run = Run::new(
        r#"test "$#" = 1
test "$1" = 'no shell; $(false)'
test "${CERT_TEST_PRIVATE-unset}" = unset
test "$LC_ALL:$LANG:$TZ" = C:C:UTC
test -d "$TMPDIR" && test -d "$HOME"
test -f unrelated
test ! -e out/fresh
printf '\n' > out/fresh
/bin/cat result >> out/fresh"#,
    );
    let result = run.run(
        &[
            "--allow-exec",
            "--tool",
            &run.tool,
            "--step",
            "bounds",
            "--work-dir",
            "review",
        ],
        0,
    );
    let step = &result["options"]["steps"][0];
    assert_eq!(step["verdict"], "IndependentParity");
    assert_eq!(step["tool_pin_status"], "absent_declaration_only");
    assert_eq!(step["tool_pin_matched"], false);
    assert_eq!(step["declared_executable_sha256"], Value::Null);
    let executable = std::fs::read(run.dir.0.join("producer")).unwrap();
    assert_eq!(
        step["observed_executable_sha256"],
        json!(critx_wire::sha256_hex(&executable))
    );
    assert_eq!(step["population_checked"], true);
    assert_eq!(step["population_basis"], "explicit_requirements");
    assert_eq!(
        step["outputs"][0]["comparison"],
        "byte_different_semantically_equivalent"
    );
    assert!(run.dir.0.join("review/out/fresh").is_file());
    assert!(!run.dir.0.join("originals/out").exists());
    for (script, why) in [
        (
            "echo changed > source.c; /bin/cat result > out/fresh",
            "IntegrityFailed",
        ),
        ("exit 0", "IncompleteExecution"),
        ("/bin/ln -s ../result out/fresh", "IncompleteExecution"),
        (
            "echo \"<testsuite name='suite'><testcase name='other'/></testsuite>\" > out/fresh",
            "ParityMismatch",
        ),
        ("echo broken > out/fresh", "IncompleteExecution"),
    ] {
        let mut run = Run::new(script);
        run.recipe["steps"][0]["requirements"] = json!([]);
        let result = run.run(&["--allow-exec", "--tool", &run.tool], 1);
        assert_eq!(result["options"]["steps"][0]["verdict"], why);
        assert_eq!(
            std::fs::read(run.dir.0.join("originals/source.c")).unwrap(),
            b"int bound;"
        );
    }
}

#[cfg(all(unix, feature = "cli"))]
/// Verifies: AC-14-4
#[test]
fn repeat_preserves_proof_bounds_but_ignores_execution_time() {
    for (field, exit) in [("time", 0), ("bounds", 1)] {
        let (files, recipe) = transfer_package("none");
        let (from, to) = if field == "time" {
            (
                r#""completed_at_ms":2"#.to_owned(),
                r#""completed_at_ms":3"#.to_owned(),
            )
        } else {
            (
                artifact("limit-1").to_string(),
                artifact("limit-16").to_string(),
            )
        };
        let product = |key: &str| {
            String::from_utf8(files[key].clone())
                .unwrap()
                .replace(&from, &to)
        };
        let mut run = Run::new(&format!(
            "printf '%s' '{}' > out/fresh\nprintf '%s' '{}' > out/agreement\n/bin/cat checks > out/checks",
            product("result"),
            product("agreement")
        ));
        run.tool = run.tool.replacen("ctest=", "lean=", 1);
        run.recipe = recipe;
        for (k, v) in files {
            std::fs::write(run.dir.0.join("originals").join(k), v).unwrap();
        }
        let result = run.run(&["--allow-exec", "--tool", &run.tool], exit);
        let step = &result["options"]["steps"][0];
        assert_eq!(step["outputs_complete"], true);
        assert_eq!(
            step["verdict"],
            if exit == 0 {
                "IndependentParity"
            } else {
                "ParityMismatch"
            }
        );
        for i in [0, 1] {
            let output = &step["outputs"][i];
            assert_ne!(
                output["recorded"]["binding"]["sha256"],
                output["fresh"]["binding"]["sha256"]
            );
            assert_eq!(
                output["recorded"]["semantic_sha256"] == output["fresh"]["semantic_sha256"],
                exit == 0
            );
        }
    }
}

#[cfg(all(unix, feature = "cli"))]
/// Verifies: AC-14-4
#[test]
fn repeat_distinguishes_tool_pin_from_exit_status() {
    for (script, exit, execution, verdict) in [
        ("exit 0", 0, "clean", "IndependentParity"),
        ("exit 1", 1, "nonzero_exit", "IncompleteExecution"),
    ] {
        let mut run = Run::new(&format!("/bin/cat result > out/fresh; {script}"));
        let tool = std::fs::read(run.dir.0.join("producer")).unwrap();
        let pin = json!(critx_wire::sha256_hex(&tool));
        run.recipe["steps"][0]["tool"]["executable_sha256"] = pin.clone();
        let result = run.run(&["--allow-exec", "--tool", &run.tool], exit);
        let step = &result["options"]["steps"][0];
        assert_eq!(step["execution"], execution);
        assert_eq!(step["tool_pin_status"], "matched");
        assert_eq!(step["tool_pin_matched"], true);
        assert_eq!(step["declared_executable_sha256"], pin);
        assert_eq!(step["observed_executable_sha256"], pin);
        assert_eq!(step["exit_clean"], execution == "clean");
        assert_eq!(step["verdict"], verdict);
        assert_eq!(step["outputs"][0]["comparison"], "byte_identical");
    }
    for pinned in [false, true] {
        let mut run = Run::new(r#"/bin/cat result > out/fresh; echo '# changed' >> "$0""#);
        if pinned {
            let tool = std::fs::read(run.dir.0.join("producer")).unwrap();
            run.recipe["steps"][0]["tool"]["executable_sha256"] =
                json!(critx_wire::sha256_hex(&tool));
        }
        let refusal = run.run(&["--allow-exec", "--tool", &run.tool], 2);
        assert_eq!(refusal["code"], json!(Code::BindingMismatch));
        assert_eq!(refusal["pointer"], "/repeat/tool/executable_sha256");
    }
}

#[cfg(all(unix, feature = "cli"))]
/// Verifies: AC-14-4
#[test]
fn repeat_checks_the_same_discovery_before_and_after_execution() {
    for missing in [false, true] {
        let mut run = Run::new("/bin/cat result > out/fresh");
        let (files, recipe, pin) = ctest_package(missing);
        for (name, body) in files {
            std::fs::write(run.dir.0.join("originals").join(name), body).unwrap();
        }
        run.recipe = recipe;
        for key in ["unknown", "result"] {
            run.run(
                &[
                    "--allow-exec",
                    "--tool",
                    &run.tool,
                    "--discovery",
                    key,
                    "--work-dir",
                    "unused",
                ],
                2,
            );
            assert!(!run.dir.0.join("unused").exists());
        }
        let mut unbound = run.recipe["steps"][0].clone();
        unbound["id"] = json!("unbound");
        unbound["inputs"].as_array_mut().unwrap().remove(0);
        run.recipe["steps"].as_array_mut().unwrap().push(unbound);
        let refused = run.run(
            &[
                "--allow-exec",
                "--tool",
                &run.tool,
                "--step",
                "unbound",
                "--discovery",
                "list.json",
            ],
            2,
        );
        assert_eq!(refused["pointer"], "/steps/inputs");
        run.recipe["steps"].as_array_mut().unwrap().pop();
        let subset = run.run(&["--allow-exec", "--tool", &run.tool], 0);
        let step = &subset["options"]["steps"][0];
        assert_eq!(step["population_basis"], "observed_subset_only");
        assert_eq!(step["population_checked"], false);
        let result = run.run(
            &[
                "--allow-exec",
                "--tool",
                &run.tool,
                "--discovery",
                "list.json",
            ],
            i32::from(missing),
        );
        let step = &result["options"]["steps"][0];
        assert_eq!(step["population_basis"], "discovery_reconciled");
        assert_eq!(step["population_checked"], true);
        assert_eq!(step["discovery_bindings"], json!([pin]));
        for field in ["recorded_obligations", "fresh_obligations"] {
            assert_eq!(step[field] == "obligations_met", !missing);
        }
        assert_eq!(step["verdict"] == "IndependentParity", !missing);
    }
}

#[cfg(all(unix, feature = "cli"))]
/// Verifies: AC-14-4
#[test]
fn repeat_rejects_stale_outputs_timeouts_and_stream_overflow() {
    let mut run = Run::new("exit 0");
    run.recipe["steps"][0]["outputs"][0]["output_relpath"] = json!("result");
    run.run(&["--allow-exec", "--tool", &run.tool], 1);
    for (script, kind) in [
        ("exec /bin/sleep 10", "timeout"),
        ("exec /bin/cat /dev/zero", "stream_limit_or_read_failure"),
        (
            "exec /bin/cat /dev/zero >&2",
            "stream_limit_or_read_failure",
        ),
    ] {
        let run = Run::new(script);
        let result = run.run(
            &["--allow-exec", "--tool", &run.tool, "--timeout-secs", "1"],
            1,
        );
        let step = &result["options"]["steps"][0];
        assert_eq!(step["execution"], kind);
        assert_eq!(step["tool_pin_matched"], false);
        assert_eq!(step["exit_clean"], false);
        assert_eq!(step["replay_verdict"], "IncompleteExecution");
    }
}

#[cfg(all(unix, feature = "cli"))]
/// Verifies: AC-14-4
#[test]
fn repeat_preflights_every_selected_step_before_execution() {
    let mut run = Run::new("test ! -e out/fresh; /bin/cat result > out/fresh");
    let mut second = run.recipe["steps"][0].clone();
    second["id"] = json!("second");
    second["tool"]["driver"] = json!("gtest");
    run.recipe["steps"].as_array_mut().unwrap().push(second);
    run.run(
        &["--allow-exec", "--tool", &run.tool, "--work-dir", "review"],
        2,
    );
    assert!(!run.dir.0.join("review").exists());
    let selected = run.run(
        &["--allow-exec", "--tool", &run.tool, "--step", "bounds"],
        0,
    );
    assert_eq!(selected["options"]["steps"].as_array().unwrap().len(), 1);
    let both = run.run(
        &[
            "--allow-exec",
            "--tool",
            &run.tool,
            "--tool",
            &run.tool.replace("ctest=", "gtest="),
            "--work-dir",
            "review",
        ],
        0,
    );
    for n in 0..2 {
        assert_eq!(
            both["options"]["steps"][n]["outputs"][0]["comparison"],
            "byte_identical"
        );
    }
    assert!(run.dir.0.join("review/step-1/out/fresh").is_file());
    assert!(run.dir.0.join("review/step-2/out/fresh").is_file());
}

/// Verifies: AC-14-3
#[test]
fn explicit_lint_context_matches_only_bound_primary_sites() {
    let report = r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"lint"}},"invocations":[{"executionSuccessful":true}],"results":[{"ruleId":"E","message":{"text":"bounds"},"level":"error","locations":[{"physicalLocation":{"artifactLocation":{"uri":"source.c"},"region":{"byteOffset":4,"byteLength":5}}}]}]}]}"#;
    let (mut f, mut recipe) = package("sarif@2.1.0", report);
    let primary = Bytes::of(key("source.c"), &f["source.c"]);
    let classes = br#"{"classes":[]}"#;
    let class_pin = Bytes::of(key("classes"), classes);
    let report_pin = Bytes::of(key("result"), &f["result"]);
    f.insert("classes".into(), classes.to_vec());
    recipe["steps"][0]["pillar"] = json!("static_analysis");
    recipe["steps"][0]["tool"]["driver"] = json!("clang-tidy");
    recipe["steps"][0]["requirements"] = json!([]);
    for (lint, ok) in [("E", true), ("other", false)] {
        let ctx = json!({"report":report_pin,"target":"host","features":[],"items":[{
            "source":primary,"package":"driver","item":"bound","start":0,"end":10,
            "targets":["host"],"features":[]}],"baseline":[{"package":"driver","file":"source.c",
            "item":"bound","lint":lint}],"classes":class_pin,"suppressions":[]});
        let body = serde_json::to_vec(&ctx).unwrap();
        let pin = Bytes::of(key("context"), &body);
        f.insert("context".into(), body);
        f.remove("recipe");
        let inv = seal(&mut f);
        recipe["inventory"] = json!(inv);
        recipe["steps"][0]["inputs"] = json!([class_pin, pin, primary]);
        let recipe_bytes = serde_json::to_vec(&recipe).unwrap();
        let mut s = Selection {
            inventory: Some(inv),
            subjects: vec![binding("recipe", &recipe_bytes, FORMAT)],
            ..Default::default()
        };
        f.insert("recipe".into(), recipe_bytes);
        assert!(!evaluate(Purpose::Verify, &s, &f).unwrap().complete());
        s.lint_context = Some(pin);
        let result = evaluate(Purpose::Verify, &s, &f).unwrap();
        assert_eq!(result.complete(), ok, "{result:?}");
    }
}

/// Verifies: AC-14-3, AC-14-4
#[test]
fn outer_inventory_binds_the_packaged_recipe() {
    let (mut f, mut recipe) = package("junit", PASS);
    let inputs = f.remove("inventory.json").unwrap();
    f.insert("inputs.json".into(), inputs);
    recipe["inventory"]["key"] = json!("inputs.json");
    f.insert("recipe".into(), serde_json::to_vec(&recipe).unwrap());
    seal(&mut f);
    assert!(
        examine_recipe(&f, &recipe, Purpose::Verify)
            .unwrap()
            .complete()
    );
    recipe["id"] = json!("substitution");
    assert_eq!(
        examine_recipe(&f, &recipe, Purpose::Verify)
            .unwrap_err()
            .code,
        Code::BindingMismatch
    );

    let outer = f.remove("inventory.json").unwrap();
    let substitute = serde_json::to_vec(&recipe).unwrap();
    let selection = Selection {
        inventory: Some(binding("outer.json", &outer, critx_wire::INVENTORY_FORMAT)),
        subjects: vec![binding("substitute.json", &substitute, FORMAT)],
        ..Default::default()
    };
    f.insert("outer.json".into(), outer);
    f.insert("substitute.json".into(), substitute);
    for purpose in [Purpose::Analyze, Purpose::Validate, Purpose::Verify] {
        assert_recipe_mismatch(
            &evaluate(purpose, &selection, &f).unwrap_err(),
            "substitute.json",
        );
    }
    #[cfg(all(feature = "cli", feature = "mcp"))]
    check_offline_frontends(&f, "substitute.json", "outer.json", 2, &[], json!({}));

    #[cfg(feature = "cli")]
    {
        let dir = Scratch::new("outer");
        for (k, v) in &f {
            std::fs::write(dir.0.join(k), v).unwrap();
        }
        // The binding must fail before repeat even asks for a tool mapping.
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_critx-cert"))
            .current_dir(&dir.0)
            .args([
                "repeat",
                "substitute.json",
                "--input",
                "outer.json",
                "--allow-exec",
            ])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert_recipe_mismatch(
            &serde_json::from_slice(&result.stdout).unwrap(),
            "substitute.json",
        );
    }
}
