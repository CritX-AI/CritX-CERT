#![expect(
    clippy::indexing_slicing,
    clippy::needless_pass_by_value,
    clippy::panic,
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
use super::{compare, support::*};
use critx_cert::Bytes;
use serde_json::{Value, json};

fn obj(f: &Files, k: &str) -> Value {
    serde_json::from_slice(&f[k]).unwrap()
}
fn put(f: &mut Files, k: &str, v: Value) {
    f.insert(k.into(), serde_json::to_vec(&v).unwrap());
}
fn bytes(f: &Files, k: &str) -> Value {
    json!(Bytes::of(key(k), &f[k]))
}
fn rr(f: &Files, k: &str, format: &str) -> Value {
    json!(binding(k, &f[k], format))
}
fn row<'a>(e: &'a Value, id: &str, target: &str, outcome: &str) -> &'a Value {
    e["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["criterion"] == id && r["target"] == target && r["outcome"] == outcome)
        .unwrap_or_else(|| {
            panic!(
                "missing {id}/{target}/{outcome}: {:?}",
                e["obligations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|r| r["criterion"] == id)
                    .collect::<Vec<_>>()
            )
        })
}
fn merge(all: &mut Files, prefix: &str, mut f: Files) {
    seal(&mut f);
    all.extend(f.into_iter().map(|(k, b)| (format!("{prefix}/{k}"), b)));
}
fn prepared() -> Files {
    let mut f = Files::new();
    macro_rules! add { ($dir:literal; $($k:literal),+) => {$(f.insert($k.into(),include_bytes!(concat!($dir,"/",$k)).to_vec());)+} }
    add!("../fixtures/lifecycle"; "plan-r1.json","guidelines.lock","family-map.json");
    add!("run"; "run-1.json","plan.json","tool.toml","policy.json","inputs.json","suite.xml","requested.json","observed.json","list.json");
    f.insert("repo/src/lib.rs".into(), b"B".to_vec());
    f
}
fn baseline(f: &Files) -> Files {
    let mut b = f.clone();
    b.insert("repo/src/lib.rs".into(), b"A".to_vec());
    b
}
fn bind_outputs(f: &Files, run: &mut Value) {
    for b in run["outputs"].as_array_mut().unwrap() {
        *b = bytes(f, b["key"].as_str().unwrap());
    }
}
fn bind_inputs(f: &mut Files, run: &mut Value, keys: &[&str]) {
    let mut keys = keys.to_vec();
    keys.sort_unstable();
    put(
        f,
        "inputs.json",
        json!({"format":"critx.inventory/1","entries":keys.into_iter().map(|k| bytes(f,k)).collect::<Vec<_>>()}),
    );
    run["inputs"] = rr(f, "inputs.json", "critx.inventory/1");
}
const INPUTS: &[&str] = &[
    "repo/src/lib.rs",
    "tool.toml",
    "policy.json",
    "requested.json",
    "list.json",
];
const OUTPUT: &str = "report=suite.xml=nextest-junit";
fn run_case(
    label: &str,
    op: &str,
    f: Files,
    base: Files,
    prior: Option<Files>,
    runs: &[String],
    extra: &[(&str, &str)],
    mut opts: Value,
    exit: i32,
) -> Value {
    let mut all = Files::new();
    merge(&mut all, "current", f);
    let mut views = vec!["attempt:run-1.json=current/inventory.json".to_owned()];
    if !base.is_empty() {
        merge(&mut all, "base", base);
        views.push("baseline:plan.json=base/inventory.json".into());
    }
    if let Some(old) = prior {
        merge(&mut all, "old", old);
        views.push("attempt:original.json=old/inventory.json".into());
    }
    views.extend(
        runs.iter()
            .map(|k| format!("attempt:{k}=current/inventory.json")),
    );
    let mut args = vec![
        ("--input", "current/inventory.json"),
        ("--reader", "critx.run/1"),
    ];
    args.extend(views.iter().map(|s| ("--view", s.as_str())));
    args.extend(runs.iter().map(|s| ("--run", s.as_str())));
    args.extend_from_slice(extra);
    opts["input"] = json!("current/inventory.json");
    opts["reader"] = json!("critx.run/1");
    opts["views"] = json!(views);
    opts["runs"] = json!(runs);
    compare(label, op, "run-1.json", all, &args, opts, exit).0
}

const NATIVE_XML: &str = include_str!("reports/native-junit.xml");
const NATIVE_LIST: &[u8] = include_bytes!("reports/native-list.json");

#[test]
fn native_population_requires_one_attempt_and_only_supports_its_target() {
    let binary = "critx-protocol::check_contracts";
    let first = "native_proof_requires_pinned_header_and_matching_typed_payload";
    for (case, expected, observed, outcome) in [
        ("match", 2, 2, "pass"),
        ("bad-argv", 0, 0, "refused"),
        ("missing", 2, 1, "fail"),
        ("extra", 1, 2, "fail"),
        ("ignored", 2, 1, "unknown"),
        ("ignored-pass", 2, 2, "pass"),
        ("ignored-fail", 2, 2, "fail"),
        ("skipped", 2, 2, "unknown"),
        ("mixed", 0, 0, "refused"),
        ("commit", 0, 0, "refused"),
        ("binding", 0, 0, "refused"),
        ("target", 0, 0, "refused"),
        ("tool-digest", 0, 0, "refused"),
        ("tool-version", 0, 0, "refused"),
        ("receipt", 2, 2, "pass"),
        ("undeclared", 2, 2, "pass"),
        ("undeclared-receipt", 2, 2, "pass"),
        ("discovery-omission", 2, 2, "pass"),
        ("test-omission", 2, 2, "pass"),
        ("moved", 2, 2, "pass"),
    ] {
        let mut f = prepared();
        let mut list: Value = serde_json::from_slice(NATIVE_LIST).unwrap();
        let mut xml = NATIVE_XML.to_owned();
        if case.starts_with("ignored") {
            let member = &mut list["rust-suites"][binary]["testcases"][first];
            member["ignored"] = json!(true);
            if case == "ignored" {
                member["filter-match"] = json!({"status":"mismatch","reason":"ignored"});
            }
        }
        match case {
            "missing" | "ignored" => {
                xml = xml
                    .lines()
                    .filter(|l| !l.contains(first))
                    .collect::<Vec<_>>()
                    .join("\n")
                    .replace("tests=\"2\"", "tests=\"1\"");
            }
            "extra" => {
                list["rust-suites"][binary]["testcases"]
                    .as_object_mut()
                    .unwrap()
                    .remove(first);
                list["test-count"] = json!(1);
            }
            "ignored-fail" => {
                xml = xml
                    .replacen(" />", "><failure/></testcase>", 1)
                    .replace("failures=\"0\"", "failures=\"1\"");
            }
            "skipped" => {
                xml = xml
                    .replacen(" />", "><skipped/></testcase>", 1)
                    .replace("skipped=\"0\"", "skipped=\"1\"");
            }
            _ => (),
        }
        put(&mut f, "list.json", list);
        f.insert("suite.xml".into(), xml.into_bytes());
        if matches!(case, "match" | "bad-argv") {
            let arg = if case == "match" { "check" } else { "other" };
            f.get_mut("tool.toml")
                .unwrap()
                .extend_from_slice(format!("\nargv=['{arg}']\n").as_bytes());
        }
        if !case.starts_with("undeclared") {
            f.get_mut("tool.toml")
                .unwrap()
                .extend_from_slice(b"\nmembers='discover/report'\n");
        }
        let mut plan = obj(&f, "plan.json");
        let tool = bytes(&f, "tool.toml");
        plan["criteria"][0]["checks"][0]["definition"] = tool.clone();
        plan["context"]["catalog"] = json!([tool]);
        plan["cells"].as_array_mut().unwrap().truncate(2);
        plan["cells"][1]["target"] = json!("windows");
        plan["criteria"][0]["claim"]["targets"] = json!(["linux", "windows"]);
        put(&mut f, "plan.json", plan);
        let mut run = obj(&f, "run-1.json");
        run["plan"] = rr(&f, "plan.json", "critx.plan/1");
        run["stage_id"] = json!("test");
        run["activity"] = json!("test");
        run["id"] = json!("a1-test");
        if case == "moved" {
            run["cell_id"] = json!("cell-2");
            run["target"] = json!("windows");
        }
        bind_inputs(&mut f, &mut run, INPUTS);
        bind_outputs(&f, &mut run);
        let mut producer = run.clone();
        producer["id"] = json!(if case == "mixed" {
            "a2-discover"
        } else {
            "a1-discover"
        });
        producer["stage_id"] = json!("discover");
        producer["activity"] = json!("discover");
        producer["selection"]["reader"]["id"] = json!("nextest-population");
        producer["selection"]
            .as_object_mut()
            .unwrap()
            .remove("expected_members");
        producer["outputs"] = json!([bytes(&f, "list.json")]);
        producer["tool_receipt"]["outputs"] = json!({"report":["list.json"]});
        match case {
            "commit" => producer["observed_commits"] = json!({"repo":"ab".repeat(20)}),
            "binding" => {
                let mut inv = obj(&f, "inputs.json");
                let source = inv["entries"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|b| b["key"] == "repo/src/lib.rs")
                    .unwrap();
                *source = json!(Bytes::of(key("repo/src/lib.rs"), b"A"));
                put(&mut f, "producer-inputs.json", inv);
                producer["inputs"] = rr(&f, "producer-inputs.json", "critx.inventory/1");
            }
            "target" => producer["target"] = json!("windows"),
            "tool-digest" => producer["tool_receipt"]["tool"]["sha256"] = json!("ab".repeat(32)),
            "tool-version" => producer["tool_receipt"]["tool"]["version"] = json!("2"),
            "discovery-omission" => producer["tool_receipt"]["omissions"] = json!(["config"]),
            "test-omission" => run["tool_receipt"]["omissions"] = json!(["config"]),
            _ => (),
        }
        put(&mut f, "discover.json", producer);
        run["native"] = json!([rr(&f, "discover.json", "critx.run/1")]);
        if case.ends_with("receipt") {
            run["tool_receipt"]["inputs"]
                .as_object_mut()
                .unwrap()
                .remove("source");
        }
        put(&mut f, "run-1.json", run);
        let base = baseline(&f);
        let e = run_case(
            case,
            "test",
            f,
            base,
            None,
            &[],
            &[
                ("--plan", "plan.json"),
                ("--preset", "required-tests-passed"),
                ("--output", OUTPUT),
            ],
            json!({"plan":"plan.json","preset":"required-tests-passed","outputs":[OUTPUT]}),
            if outcome == "refused" { 2 } else { 1 },
        );
        if outcome == "refused" {
            assert_eq!(e["code"], "invalid_relationship");
            assert_eq!(
                e["pointer"],
                if case == "bad-argv" {
                    "/tool_receipt/argv"
                } else {
                    "/selection/expected_members"
                }
            );
            assert_eq!(e["next"], "fix_input");
            assert!(e.get("expected").is_none());
            continue;
        }
        assert_eq!(
            e["options"]["reports"][0]["report_members"],
            json!({"discovered":expected, "observed":observed, "outcome":outcome})
        );
        let (here, away) = if case == "moved" {
            ("cell-2", "cell-1")
        } else {
            ("cell-1", "cell-2")
        };
        let stage = if case.ends_with("receipt") || case.ends_with("omission") {
            "unknown"
        } else {
            outcome
        };
        row(&e, "planned-cell", here, stage);
        if case.starts_with("undeclared") {
            let join = row(&e, "discovery-attempt", "run-1.json", "unknown");
            assert_eq!(join["reason"], "producer_not_declared");
            assert_eq!(join["required"], false);
        }
        if case.ends_with("receipt") {
            assert_eq!(
                row(&e, "run-receipt", "run-1.json", "unknown")["reason"],
                "different_selected_inputs"
            );
        }
        if case == "discovery-omission" {
            assert_eq!(
                row(&e, "discovery-attempt", "discover.json", "unknown")["reason"],
                "incomplete_discovery"
            );
        }
        assert_eq!(
            row(&e, "planned-cell", away, "unknown")["evidence"],
            json!([])
        );
        let member = json!([binary, first]).to_string();
        match case {
            "missing" => assert_eq!(
                row(&e, "test-coverage", &member, "fail")["reason"],
                "missing_result"
            ),
            "extra" => assert_eq!(
                row(&e, "test-coverage", &member, "fail")["reason"],
                "undiscovered_result"
            ),
            "skipped" | "ignored" => {
                assert_eq!(row(&e, "test-member", &member, "unknown")["reason"], case);
            }
            "ignored-fail" => {
                assert_eq!(row(&e, "test-member", &member, "fail")["reason"], "failed");
            }
            _ => assert_eq!(
                row(&e, "test-member", &member, "pass")["reason"],
                "observed_pass"
            ),
        }
    }
}

#[test]
fn same_inputs_preserve_conflicting_member_results() {
    let mut f = prepared();
    f.insert("suite.xml".into(), NATIVE_XML.as_bytes().to_vec());
    f.insert("list.json".into(), NATIVE_LIST.to_vec());
    let mut run = obj(&f, "run-1.json");
    let (profile_key, profile) = critx_protocol::BUILTIN_PROFILES
        .iter()
        .find(|(k, _)| k.contains("/quick/"))
        .unwrap();
    let mut context = obj(&f, "plan.json")["context"].clone();
    context["profile"] = json!(binding(profile_key, profile, "critx.profile/1"));
    context["risk_class"] = json!("routine");
    context["release_type"] = json!("development");
    context["rigor"] = json!("scope_limited");
    context["triggers"] = json!([]);
    run.as_object_mut().unwrap().remove("plan");
    run["context"] = context;
    bind_inputs(&mut f, &mut run, INPUTS);
    bind_outputs(&f, &mut run);
    put(&mut f, "run-1.json", run.clone());
    let mut old = f.clone();
    old.insert(
        "suite.xml".into(),
        NATIVE_XML
            .replacen(" />", "><failure/></testcase>", 1)
            .replace("failures=\"0\"", "failures=\"1\"")
            .into_bytes(),
    );
    run["work_id"] = json!("fresh-work");
    bind_outputs(&old, &mut run);
    put(&mut old, "original.json", run.clone());
    put(&mut f, "original.json", run);
    let base = Files::new();
    let e = run_case(
        "conflicting-members",
        "verify",
        f,
        base,
        Some(old),
        &[],
        &[
            ("--original", "original.json"),
            ("--relation", "member-outcomes"),
            ("--output", OUTPUT),
        ],
        json!({"original":"original.json","relation":"member-outcomes","outputs":[OUTPUT]}),
        1,
    );
    assert_eq!(
        row(&e, "receipt-comparison", "run-1.json", "fail")["reason"],
        "divergent"
    );
    assert_eq!(
        e["options"]["comparison"]["divergent_members"],
        json!([[
            "critx-protocol::check_contracts",
            "native_proof_requires_pinned_header_and_matching_typed_payload"
        ]])
    );
    assert_eq!(
        e["options"]["comparison"]["next"],
        "inspect_conflicting_attempts"
    );
}
#[test]
fn distinct_receipts_under_both_relations() {
    for case in [
        "same",
        "whitespace",
        "missing-env",
        "different-env",
        "self-env",
        "missing-role",
        "revision",
        "malformed-original",
        "unbound-catalog",
    ] {
        let mut f = prepared();
        let base = baseline(&f);
        let mut old = f.clone();
        let mut prior = obj(&f, "run-1.json");
        let mut run = prior.clone();
        prior["id"] = json!("previous");
        match case {
            "revision" => {
                prior["id"] = run["id"].clone();
                run["revision"] = json!(2);
            }
            "whitespace" => f.get_mut("suite.xml").unwrap().push(b'\n'),
            "missing-env" | "different-env" => {
                let mut env = obj(&f, "observed.json");
                if case == "missing-env" {
                    env["observed"].as_object_mut().unwrap().remove("os");
                } else {
                    env["observed"]["os"] = json!("other");
                }
                put(&mut f, "observed.json", env);
            }
            "self-env" => {
                run["tool_receipt"]["outputs"]["environment-observation"] =
                    json!(["requested.json"]);
                run["outputs"]
                    .as_array_mut()
                    .unwrap()
                    .push(bytes(&f, "requested.json"));
            }
            "missing-role" => run["tool_receipt"]["outputs"]["report"] = json!(["observed.json"]),
            "unbound-catalog" => {
                f.get_mut("tool.toml").unwrap().push(b'\n');
                bind_inputs(&mut f, &mut run, INPUTS);
            }
            "malformed-original" => {
                old.insert("suite.xml".into(), b"<unfinished".to_vec());
            }
            _ => (),
        }
        bind_outputs(&old, &mut prior);
        put(&mut old, "original.json", prior.clone());
        put(&mut f, "original.json", prior);
        bind_outputs(&f, &mut run);
        put(&mut f, "run-1.json", run);
        for relation in ["exact-bytes", "member-outcomes"] {
            let pass = case == "same" || (case == "whitespace" && relation == "member-outcomes");
            let e = run_case(
                &format!("{case}-{relation}"),
                "verify",
                f.clone(),
                base.clone(),
                Some(old.clone()),
                &[],
                &[
                    ("--original", "original.json"),
                    ("--relation", relation),
                    ("--output", OUTPUT),
                ],
                json!({"original":"original.json","relation":relation,"outputs":[OUTPUT]}),
                if case == "revision" {
                    2
                } else {
                    i32::from(!pass)
                },
            );
            if case == "revision" {
                assert_eq!(e["pointer"], "/revision");
                continue;
            }
            let status = if pass {
                "pass"
            } else if relation == "member-outcomes"
                && matches!(case, "missing-env" | "different-env" | "malformed-original")
            {
                "unknown"
            } else {
                "fail"
            };
            row(&e, "receipt-comparison", "run-1.json", status);
            match case {
                "unbound-catalog" => {
                    let check = |r: &Value| {
                        let why: Value =
                            serde_json::from_str(r["reason"].as_str().unwrap()).unwrap();
                        assert_eq!(why["key"], "tool.toml");
                        assert_eq!(why["pointer"], "/selection/catalog_entry");
                    };
                    check(row(&e, "required-output", "suite.xml", "not_checked"));
                    if relation == "member-outcomes" {
                        check(row(&e, "receipt-field", "report:suite.xml", "not_checked"));
                    }
                }
                "self-env" => {
                    assert_eq!(
                        row(&e, "environment", "run-1.json", "unknown")["reason"],
                        "self_citation"
                    );
                }
                "missing-env" => {
                    row(&e, "environment", "os", "unknown");
                }
                "different-env" => {
                    row(&e, "environment", "os", "fail");
                }
                "missing-role" => {
                    row(&e, "required-output", "suite.xml", "unknown");
                }
                _ => (),
            }
            if case == "malformed-original" && relation == "member-outcomes" {
                row(&e, "receipt-field", "report:suite.xml", status);
            }
        }
    }
}
#[test]
fn census_needs_a_frozen_check() {
    for case in [
        "matched",
        "catalog",
        "policy",
        "predicate",
        "mapping",
        "strong",
        "revision",
        "zero-exit",
    ] {
        let mut f = prepared();
        let mut plan = obj(&f, "plan.json");
        let mut r = obj(&f, "run-1.json");
        if case == "mapping" {
            f.insert("expected.toml".into(), b"source='json'".to_vec());
            plan["criteria"][0]["checks"][0]["mapping"] = bytes(&f, "expected.toml");
        }
        if case == "predicate" {
            plan["criteria"][0]["checks"][0]["predicate"] = json!("another");
        }
        if case == "strong" {
            plan["criteria"][0]["claim"]["strength"] = json!("V5");
        }
        put(&mut f, "plan.json", plan);
        r["plan"] = rr(&f, "plan.json", "critx.plan/1");
        let base = baseline(&f);
        match case {
            "catalog" | "policy" => f
                .get_mut(if case == "catalog" {
                    "tool.toml"
                } else {
                    "policy.json"
                })
                .unwrap()
                .push(b'\n'),
            "zero-exit" => {
                f.insert(
                    "list.json".into(),
                    include_bytes!("reports/list.json").to_vec(),
                );
                f.insert(
                    "suite.xml".into(),
                    include_bytes!("reports/suite.xml").to_vec(),
                );
            }
            _ => (),
        }
        bind_inputs(&mut f, &mut r, INPUTS);
        bind_outputs(&f, &mut r);
        put(&mut f, "run-1.json", r.clone());
        let mut runs = vec![];
        for n in 2..=if case == "matched" {
            9
        } else if case == "revision" {
            2
        } else {
            1
        } {
            let mut next = r.clone();
            if case == "revision" {
                next["revision"] = json!(2);
            } else {
                next["id"] = json!(format!("verify-{n}"));
                next["cell_id"] = json!(format!("cell-{n}"));
            }
            let k = format!("run-{n}.json");
            put(&mut f, &k, next);
            runs.push(k);
        }
        let e = run_case(
            case,
            "test",
            f,
            base,
            None,
            &runs,
            &[
                ("--plan", "plan.json"),
                ("--preset", "required-tests-passed"),
                ("--output", OUTPUT),
            ],
            json!({"plan":"plan.json","preset":"required-tests-passed","outputs":[OUTPUT]}),
            if case == "revision" { 2 } else { 1 },
        );
        if case == "revision" {
            assert_eq!(e["pointer"], "/revision");
            continue;
        }
        row(
            &e,
            "planned-cell",
            "cell-1",
            if case == "matched" {
                "pass"
            } else if case == "zero-exit" {
                "fail"
            } else {
                "unknown"
            },
        );
        assert_eq!(
            row(&e, "planned-cell", "cell-10", "unknown")["evidence"],
            json!([])
        );
        if case == "matched" {
            assert_eq!(
                e["obligations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|r| r["criterion"] == "planned-cell" && r["outcome"] == "pass")
                    .count(),
                9
            );
        }
        if case == "catalog" {
            assert!(e["options"]["reports"].is_null());
            let skipped = row(&e, "report-predicate", "run-1.json", "not_checked");
            assert_eq!(skipped["evidence"][0]["key"], "tool.toml");
        }
        if case == "zero-exit" {
            row(&e, "recorded-attempt", "verify-1", "pass");
            row(&e, "test-member", r#"["A","tests::parse"]"#, "fail");
            row(&e, "test-member", r#"["B","tests::parse"]"#, "unknown");
        }
    }
}

#[test]
fn completion_primary_spans_and_unplaced_errors() {
    let mut f = Files::from([
        ("A".into(), b"A".to_vec()),
        ("B".into(), b"B".to_vec()),
        (
            "scan.json".into(),
            include_bytes!("reports/scan.json").to_vec(),
        ),
    ]);
    let map = include_str!("reports/map.toml");
    for case in ["complete", "absent", "unplaced"] {
        let mut mapping = map.to_owned();
        if case == "absent" {
            mapping = map
                .lines()
                .filter(|s| !s.starts_with("completion="))
                .collect::<Vec<_>>()
                .join("\n");
        }
        if case == "unplaced" {
            mapping.push_str("\n[locations]\nrows='sites[*]'\nfile='file:string'\nbyte_start='start:integer'\nbyte_end='end:integer'\n");
            put(
                &mut f,
                "scan.json",
                json!({"done":true,"completed":["A","B"],"findings":[{"rule":"R","level":"error","sites":[{"file":"./A","start":0,"end":1}]}]}),
            );
        }
        f.insert("map".into(), mapping.into_bytes());
        seal(&mut f);
        let (e, _) = compare(
            case,
            "assess",
            "scan.json",
            f.clone(),
            &[
                ("--input", "inventory.json"),
                ("--reader", "sarif@2.1.0"),
                ("--preset", "no-error-findings"),
                ("--mapping", "map"),
                ("--scan-subject", "A"),
                ("--scan-subject", "B"),
            ],
            json!({"input":"inventory.json","reader":"sarif@2.1.0","preset":"no-error-findings","mapping":"map","scan_subjects":["A","B"]}),
            1,
        );
        row(
            &e,
            "no-error-findings",
            "A",
            if case == "complete" {
                "pass"
            } else {
                "unknown"
            },
        );
        row(&e, "no-error-findings", "B", "unknown");
        if case == "unplaced" {
            row(&e, "finding", r#"["","R"]"#, "fail");
        }
    }
    let mut f = Files::from([
        (
            "stream".into(),
            include_bytes!("reports/clippy.jsonl").to_vec(),
        ),
        (
            "map".into(),
            include_bytes!("../../examples/report-inputs/clippy-jsonl.toml").to_vec(),
        ),
    ]);
    seal(&mut f);
    let (e, _) = compare(
        "two-spans",
        "assess",
        "stream",
        f,
        &[
            ("--input", "inventory.json"),
            ("--reader", "sarif@2.1.0"),
            ("--preset", "lint-ratchet"),
            ("--mapping", "map"),
        ],
        json!({"input":"inventory.json","reader":"sarif@2.1.0","preset":"lint-ratchet","mapping":"map"}),
        1,
    );
    let rows = e["options"]["reports"][0]["observations"]["runs"][0]["rows"]
        .as_array()
        .unwrap();
    assert_eq!(rows.len(), 1);
    let sites: Vec<_> = rows[0]["locations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                &s["file"]["value"],
                &s["byte_start"]["value"],
                &s["byte_end"]["value"],
            )
        })
        .collect();
    assert_eq!(
        sites,
        vec![
            (&json!("a.rs"), &json!(4), &json!(8)),
            (&json!("b.rs"), &json!(3), &json!(5))
        ]
    );
}
/// Verifies: AC-11-4
#[test]
fn ac11_4_v5_model_and_duplicate_proof_outputs_do_not_establish_test_credit() {
    let mut f = prepared();
    let base = baseline(&f);
    macro_rules! add { ($($k:literal),+) => {$(f.insert($k.into(),include_bytes!(concat!("reports/",$k)).to_vec());)+} }
    add!("proof.json", "source.rs", "model.lean", "agreement.txt");
    seal(&mut f);
    let (e, _) = compare(
        "sampled",
        "verify",
        "proof.json",
        f.clone(),
        &[
            ("--input", "inventory.json"),
            ("--reader", "critx-proof-receipt/1"),
        ],
        json!({"input":"inventory.json","reader":"critx-proof-receipt/1"}),
        1,
    );
    row(&e, "proof-binding", "agreement.txt", "pass");
    row(&e, "V5-code-agreement", "proof", "unknown");
    let mut run = obj(&f, "run-1.json");
    let passing_report = f["suite.xml"].clone();
    f.insert("copy.json".into(), f["proof.json"].clone());
    run["selection"]["required_outputs"] = json!(["report", "proof"]);
    run["tool_receipt"]["outputs"]["proof"] = json!(["proof.json", "copy.json"]);
    run["outputs"] = json!([
        bytes(&f, "observed.json"),
        bytes(&f, "suite.xml"),
        bytes(&f, "copy.json"),
        bytes(&f, "proof.json")
    ]);
    let a = "proof=proof.json=critx-proof-receipt/1";
    let b = "proof=copy.json=critx-proof-receipt/1";
    for (report, outcome, reason) in [
        (
            b"<testsuite name=\"A\" tests=\"0\"/>".to_vec(),
            "unknown",
            "missing_member",
        ),
        (passing_report, "pass", "observed_pass"),
    ] {
        f.insert("suite.xml".into(), report);
        bind_outputs(&f, &mut run);
        put(&mut f, "run-1.json", run.clone());
        let e = run_case(
            "two-proofs",
            "assess",
            f.clone(),
            base.clone(),
            None,
            &[],
            &[
                ("--policy", "policy.json"),
                ("--preset", "required-tests-passed"),
                ("--output", a),
                ("--output", b),
                ("--output", OUTPUT),
            ],
            json!({"policy":"policy.json","preset":"required-tests-passed","outputs":[a,b,OUTPUT]}),
            1,
        );
        for key in ["proof.json", "copy.json", "suite.xml"] {
            row(&e, "required-output", key, "pass");
        }
        assert_eq!(
            row(&e, "test-member", r#"["A","tests::parse"]"#, outcome)["reason"],
            reason
        );
        assert_eq!(
            row(
                &e,
                "AC-1",
                "linux",
                if outcome == "unknown" {
                    "fail"
                } else {
                    outcome
                }
            )["reason"],
            "compared_report_predicate"
        );
    }
}

#[test]
fn guideline_base_governs_schemas_pins_and_obligations() {
    // A minimal local base; the version of a compatible schema is not a CERT constant.
    let mut base = Files::new();
    base.insert("upstream.md".into(), b"# M-ONE\n".to_vec());
    let pin = bytes(&base, "upstream.md")["sha256"].clone();
    let idx = json!({"format":"critx.guidelines/2","version":"1.2.0","status":"development","schemas":{"index":"index.schema","rules":"rules.schema"},"checks":{"assurance_case":"case.json","policy":"proposal.json"},"records":{"rules":["rules.json"]},"upstream":{"commit":"first","sha256":pin,"file":"upstream.md","decisions":"adoption.json"},"chapters":["chapter.md"]});
    put(&mut base, "guidelines.json", idx.clone());
    put(
        &mut base,
        "index.schema",
        json!({"type":"object","required":["upstream","status"],
            "properties":{"status":{"type":"string","minLength":1}}}),
    );
    put(
        &mut base,
        "rules.schema",
        json!({"type":"object","title":"compatible second edition","required":["rules"]}),
    );
    put(
        &mut base,
        "rules.json",
        json!({"rules":[{"id":"CX-TEST-1","serves":["CX-TEST-1"],"upstream":["M-ONE"]}]}),
    );
    put(
        &mut base,
        "adoption.json",
        json!({"commit":"first","groups":[{"ids":["M-ONE"],"upstream_headings":["M-ONE"]}]}),
    );
    base.insert("chapter.md".into(), b"CX-TEST-1".to_vec());
    let mut case: Value =
        serde_json::from_slice(include_bytes!("../../examples/assurance-case/case.json")).unwrap();
    // Both example solutions cite the upstream original instead of a generated report.
    for n in case["nodes"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .filter(|n| n.get("evidence").is_some())
    {
        n["evidence"]["path"] = json!("upstream.md");
        n["evidence"]["sha256"] = json!(format!("sha256:{}", pin.as_str().unwrap()));
    }
    put(&mut base, "case.json", case.clone());
    let policy = json!({"format":"critx-cert-policy/1","release":"Hephaestus","criteria":[
        {"id":"format","check":"binding_field_equals","path":"guidelines.json","pointer":"/format","expected":"critx.guidelines/2"},
        {"id":"pin-digest","check":"binding_field_equals","path":"guidelines.json","pointer":"/upstream/sha256","expected":pin},
        {"id":"case-evidence","check":"assurance_case_evidence_binding","artifact_id":"case"},
        {"id":"case-valid","check":"artifact_valid","artifact_id":"case"},
        {"id":"version","check":"binding_field_equals","path":"guidelines.json","pointer":"/version","expected":"1.2.0"},
        {"id":"status","check":"binding_field_equals","path":"guidelines.json","pointer":"/status","expected":"development"}
    ]});
    for mode in [
        "original",
        "planned",
        "proposal-only",
        "removed",
        "changed-schema",
        "bad-records",
    ] {
        let mut f = base.clone();
        let mut idx = idx.clone();
        let mut expected = policy.clone();
        let mut proposed = policy.clone();
        if matches!(mode, "planned" | "removed" | "proposal-only") {
            let new = b"# M-ONE\nRevised.\n";
            let pin = json!(critx_wire::sha256_hex(new));
            idx["upstream"]["sha256"] = pin.clone();
            idx["upstream"]["commit"] = json!("second");
            if mode != "proposal-only" {
                f.insert("upstream.md".into(), new.to_vec());
                let mut adoption = obj(&f, "adoption.json");
                adoption["commit"] = json!("second");
                put(&mut f, "adoption.json", adoption);
                expected["criteria"][1]["expected"] = pin.clone();
                proposed = expected.clone();
                let mut c = case.clone();
                for n in c["nodes"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .filter(|n| n.get("evidence").is_some())
                {
                    n["evidence"]["sha256"] = json!(format!("sha256:{}", pin.as_str().unwrap()));
                }
                put(&mut f, "case.json", c);
            }
        }
        if mode == "removed" {
            proposed["criteria"].as_array_mut().unwrap().remove(1);
        }
        if mode == "changed-schema" {
            put(&mut f, "rules.schema", Value::Bool(true));
            put(&mut f, "rules.json", json!({}));
        }
        if mode == "bad-records" {
            put(
                &mut f,
                "rules.json",
                json!({"rules":[{"id":"CX-TEST-1","serves":["absent"],"upstream":["M-NONE"]},{"id":"CX-TEST-1"}]}),
            );
            f.insert("chapter.md".into(), b"CX-LOST-ID".to_vec());
        }
        put(&mut f, "guidelines.json", idx);
        put(&mut f, "base.json", expected);
        put(&mut f, "proposal.json", proposed);
        let mut all = Files::new();
        merge(&mut all, "base", base.clone());
        merge(&mut all, "proposal", f);
        let view = "baseline:guidelines.json=base/inventory.json";
        let (e, _) = compare(
            mode,
            "assess",
            "guidelines.json",
            all,
            &[
                ("--input", "proposal/inventory.json"),
                ("--reader", "critx.guidelines/2"),
                ("--policy", "base.json"),
                ("--view", view),
            ],
            json!({"input":"proposal/inventory.json","reader":"critx.guidelines/2","policy":"base.json","views":[view]}),
            1,
        );
        let pin = if mode == "proposal-only" {
            "fail"
        } else {
            "pass"
        };
        row(&e, "upstream-pin", "upstream.md", pin);
        row(&e, "version", "guidelines.json", "pass");
        row(&e, "status", "guidelines.json", "pass");
        row(&e, "pin-digest", "guidelines.json", pin);
        row(&e, "case-evidence", "case.json", "pass");
        row(&e, "policy-coverage", "guidelines.json", "unknown");
        row(
            &e,
            "base-policy-obligation",
            "pin-digest",
            if mode == "removed" { "fail" } else { "pass" },
        );
        row(
            &e,
            "schema-pin",
            "rules",
            if mode == "changed-schema" {
                "fail"
            } else {
                "pass"
            },
        );
        row(
            &e,
            "schema",
            "rules.json",
            if mode == "changed-schema" {
                "fail"
            } else {
                "pass"
            },
        );
        if mode == "bad-records" {
            for (id, target) in [
                ("unique-id", "CX-TEST-1"),
                ("upstream-anchor", "M-NONE"),
                ("chapter-rule", "CX-LOST-ID"),
                ("goal-reference", "absent"),
            ] {
                row(&e, id, target, "fail");
            }
        }
    }
}

#[test]
fn clippy_terminal_covers_only_the_selected_files_target_and_features() {
    let mut f = prepared();
    let stream = "diagnostics.jsonl";
    let file = "src/lib.rs";
    f.insert(
        stream.into(),
        include_bytes!("lint-demo/clippy.jsonl").to_vec(),
    );
    let source = include_str!("lint-demo/src/lib.rs");
    f.insert(file.into(), source.as_bytes().to_vec());
    f.insert(
        "tool.toml".into(),
        include_bytes!("../../examples/report-inputs/clippy.toml").to_vec(),
    );
    f.insert(
        "clippy-jsonl.toml".into(),
        include_bytes!("../../examples/report-inputs/clippy-jsonl.toml").to_vec(),
    );
    let classified =
        r#"#[expect(clippy::allow_attributes_without_reason, reason = "J-TEST: fixture")]"#;
    for k in ["outside.rs", "windows.rs", "feature.rs"] {
        f.insert(k.into(), classified.as_bytes().to_vec());
    }
    put(&mut f, "classes.json", json!({"classes":[{"id":"J-TEST"}]}));
    let fixed = source.find("pub fn fixed").unwrap();
    let attr = source.find("#[expect").unwrap();
    let end = attr + source[attr..].find(']').unwrap() + 1;
    let item = |k: &str, id: &str, a, b, target: &str, features: Value| json!({"package":"lint_demo","item":id,"source":bytes(&f,k),"start":a,"end":b,"targets":[target],"features":features});
    let site = |k: &str, id: &str, lint: &str| json!({"package":"lint_demo","item":id,"file":k,"lint":lint});
    let lint = "clippy::needless_bool";
    let mut items = vec![
        item(file, "observed", 0, fixed, "linux", json!([])),
        item(file, "fixed", fixed, attr, "linux", json!([])),
    ];
    let mut baseline_sites = vec![site(file, "fixed", lint)];
    for (k, target, features) in [
        ("outside.rs", "linux", json!([])),
        ("windows.rs", "windows", json!([])),
        ("feature.rs", "linux", json!(["extra"])),
    ] {
        items.push(item(k, "absent", 0, classified.len(), target, features));
        baseline_sites.push(site(k, "absent", lint));
    }
    let ctx = json!({"report":bytes(&f,stream),"features":[],"target":"linux","items":items,"baseline":baseline_sites,"classes":bytes(&f,"classes.json"),"suppressions":[{"source":bytes(&f,file),"start":attr,"end":end,"class":null},{"source":bytes(&f,"outside.rs"),"start":0,"end":classified.len(),"class":"J-TEST"}]});
    put(&mut f, "lint.json", ctx.clone());
    let mut plan = obj(&f, "plan.json");
    plan["context"]["catalog"] = json!([bytes(&f, "tool.toml")]);
    let check = &mut plan["criteria"][0]["checks"][0];
    check["definition"] = bytes(&f, "tool.toml");
    check["mapping"] = bytes(&f, "clippy-jsonl.toml");
    check["predicate"] = json!("lint-ratchet");
    put(&mut f, "plan.json", plan);
    let mut run = obj(&f, "run-1.json");
    run["plan"] = rr(&f, "plan.json", "critx.plan/1");
    let sel = &mut run["selection"];
    sel.as_object_mut().unwrap().remove("expected_members");
    sel["reader"]["id"] = json!("sarif@2.1.0");
    sel["mapping"] = json!("clippy-jsonl.toml");
    sel["scan_subjects"] = json!([file, "windows.rs", "feature.rs"]);
    sel["inputs"]["source"] = sel["scan_subjects"].clone();
    sel["inputs"]["lint-context"] = json!(["lint.json"]);
    sel["required_outputs"] = json!(["diagnostics"]);
    run["tool_receipt"]["inputs"] = run["selection"]["inputs"].clone();
    run["tool_receipt"]["outputs"] =
        json!({"diagnostics":[stream],"environment-observation":["observed.json"]});
    run["outputs"] = json!([bytes(&f, stream), bytes(&f, "observed.json")]);
    let base = baseline(&f);
    let output = "diagnostics=diagnostics.jsonl=sarif@2.1.0";
    let argv = json!([
        "clippy",
        "--locked",
        "--offline",
        "--workspace",
        "--all-targets",
        "--message-format=json"
    ]);
    run["tool_receipt"]["tool"]["id"] = json!("cargo-clippy@toolchain");
    for mode in [
        "run",
        "listed",
        "package-argv",
        "target-argv",
        "feature-argv",
        "selected-features",
        "target",
        "features",
        "direct",
    ] {
        let mut run = run.clone();
        run["tool_receipt"]["argv"] = argv.clone();
        let extra = match mode {
            "package-argv" => &["-p", "other"][..],
            "target-argv" => &["--target", "wasm32-unknown-unknown"],
            "feature-argv" => &["--features", "extra"],
            _ => &[],
        };
        run["tool_receipt"]["argv"]
            .as_array_mut()
            .unwrap()
            .extend(extra.iter().map(|a| json!(a)));
        let mut ctx = ctx.clone();
        if mode == "listed" {
            ctx["baseline"] = json!([site(file, "observed", lint)]);
            ctx["suppressions"] = json!([]);
            run["selection"]["scan_subjects"] = json!([file, "repo/src/lib.rs"]);
            run["selection"]["inputs"]["source"] = run["selection"]["scan_subjects"].clone();
            run["tool_receipt"]["inputs"] = run["selection"]["inputs"].clone();
        }
        if mode == "selected-features" {
            run["selection"]["features"] = json!(["extra"]);
            ctx["features"] = json!(["extra"]);
            ctx["items"][1]["features"] = json!(["extra"]);
        }
        if mode == "target" {
            ctx["target"] = json!("windows");
        }
        if mode == "features" {
            ctx["features"] = json!(["extra"]);
        }
        if mode == "direct" {
            ctx["baseline"]
                .as_array_mut()
                .unwrap()
                .push(site(file, "observed", lint));
        }
        put(&mut f, "lint.json", ctx);
        let mut keys = INPUTS.to_vec();
        keys.extend([
            file,
            "classes.json",
            "windows.rs",
            "feature.rs",
            "outside.rs",
            "lint.json",
            "clippy-jsonl.toml",
        ]);
        bind_inputs(&mut f, &mut run, &keys);
        put(&mut f, "run-1.json", run.clone());
        let mismatch = matches!(mode, "target" | "features");
        let e = if mode == "direct" {
            seal(&mut f);
            compare(
                "direct-lint",
                "assess",
                stream,
                f.clone(),
                &[
                    ("--input", "inventory.json"),
                    ("--reader", "sarif@2.1.0"),
                    ("--preset", "lint-ratchet"),
                    ("--mapping", "clippy-jsonl.toml"),
                    ("--lint-context", "lint.json"),
                ],
                json!({"input":"inventory.json","reader":"sarif@2.1.0","preset":"lint-ratchet","mapping":"clippy-jsonl.toml","lint_context":"lint.json"}),
                1,
            ).0
        } else {
            run_case(
                mode,
                "assess",
                f.clone(),
                base.clone(),
                None,
                &[],
                &[("--output", output), ("--preset", "lint-ratchet")],
                json!({"outputs":[output],"preset":"lint-ratchet"}),
                if mismatch { 2 } else { 1 },
            )
        };
        if mismatch {
            assert_eq!(e["pointer"], "/lint_context/selection");
            continue;
        }
        if mode == "listed" {
            row(&e, "lint-ratchet", stream, "pass");
            row(&e, "planned-cell", "cell-1", "pass");
            continue;
        }
        let check_site = |file, item, status, why| {
            let target = site(file, item, lint);
            assert!(
                e["obligations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["criterion"] == "lint-site"
                        && r["outcome"] == status
                        && r["reason"] == why
                        && r["target"]
                            .as_str()
                            .and_then(|t| serde_json::from_str::<Value>(t).ok())
                            == Some(target.clone())),
                "{mode}: missing {target}, {why}"
            );
        };
        if mode == "direct" {
            check_site(file, "observed", "pass", "listed");
        } else {
            check_site(file, "observed", "fail", "new");
        }
        if mode == "run" {
            check_site(file, "fixed", "fail", "fixed_but_listed");
        } else {
            check_site(file, "fixed", "unknown", "unexamined");
        }
        for k in ["outside.rs", "windows.rs", "feature.rs"] {
            check_site(k, "absent", "unknown", "unexamined");
        }
        row(&e, "suppression-class", &format!("{file}:{attr}"), "fail");
        row(&e, "suppression-class", "outside.rs:0", "pass");
    }
}

#[test]
fn unknown_relation_is_refused_before_reading_a_receipt() {
    let mut f = prepared();
    let base = baseline(&f);
    let mut r = obj(&f, "run-1.json");
    r.as_object_mut().unwrap().remove("tool_receipt");
    r["outcome"] = json!("interrupted");
    put(&mut f, "run-1.json", r);
    let e = run_case(
        "bad-relation",
        "verify",
        f,
        base,
        None,
        &[],
        &[("--original", "run-1.json"), ("--relation", "other")],
        json!({"original":"run-1.json","relation":"other"}),
        2,
    );
    assert_eq!(e["pointer"], "/relation");
}

#[test]
fn self_comparison_and_undeclared_discovery_get_no_credit() {
    for relation in ["member-outcomes", "exact-bytes"] {
        let f = prepared();
        let base = baseline(&f);
        let e = run_case(
            "self-run",
            "verify",
            f,
            base,
            None,
            &[],
            &[
                ("--original", "run-1.json"),
                ("--relation", relation),
                ("--output", OUTPUT),
            ],
            json!({"original":"run-1.json","relation":relation,"outputs":[OUTPUT]}),
            1,
        );
        assert_eq!(
            row(&e, "receipt-comparison", "run-1.json", "unknown")["reason"],
            "self_citation"
        );
    }
    let mut f = Files::from([(
        "suite.xml".into(),
        include_bytes!("reports/suite.xml").to_vec(),
    )]);
    seal(&mut f);
    let (e, _) = compare(
        "undeclared-suite",
        "test",
        "suite.xml",
        f,
        &[
            ("--input", "inventory.json"),
            ("--reader", "nextest-junit"),
            ("--preset", "required-tests-passed"),
        ],
        json!({"input":"inventory.json","reader":"nextest-junit","preset":"required-tests-passed"}),
        1,
    );
    assert_eq!(
        row(&e, "population", "suite.xml", "unknown")["reason"],
        "undeclared"
    );
    assert_eq!(
        row(&e, "test-member", r#"["A","tests::parse"]"#, "fail")["reason"],
        "divergent"
    );
}
