#![cfg(all(feature = "cli", feature = "mcp"))]
#![expect(
    clippy::indexing_slicing,
    clippy::needless_pass_by_value,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
#[path = "support/durable.rs"]
mod durable;
mod frontends;
#[path = "support/report_cases.rs"]
mod report_cases;
#[path = "support/scenarios.rs"]
#[expect(
    dead_code,
    reason = "J-TEST: this target uses only part of the shared scenario builder."
)]
mod scenarios;
mod support;
use frontends::*;
use serde_json::json;
use std::path::Path;

#[test]
fn initialized_server_and_cli_agree_on_identity_and_operations() {
    let cwd = Path::new(ROOT);
    let (status, bytes) = command(cwd, &["capabilities"]);
    assert_eq!(status, 0);
    let cap: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let info = server_info();
    assert_eq!(info["name"], "critx-cert");
    assert_eq!(info["name"], cap["name"]);
    assert_eq!(info["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(info["version"], cap["version"]);
    assert_eq!(
        cap["cli_only_exclusions"],
        json!([{
            "command":"repeat", "rule":"CX-PLAT-NOSHELL",
            "reason":"opt-in producer execution requires CLI --allow-exec and --tool selections; MCP remains strictly producer-free"
        }])
    );

    let tools = tools_list(&[]);
    assert!(tools.contains("critx_cert_evaluate") && tools.contains("critx_cert_capabilities"));
    assert!(!tools.contains("critx_cert_repeat"));
    let (status, help) = command(cwd, &["--help"]);
    assert_eq!(status, 0);
    let help = std::str::from_utf8(&help).unwrap();
    let commands = help
        .split_once("Commands:")
        .unwrap()
        .1
        .split_once("Options:")
        .unwrap()
        .0;
    let mut seen = std::collections::BTreeSet::new();
    for line in commands
        .lines()
        .filter(|s| s.starts_with("  ") && !s.starts_with("   "))
    {
        let name = line.split_whitespace().next().unwrap();
        if name == "help" {
            continue;
        }
        seen.insert(name);
        let exposed = name == "capabilities"
            || (cap["assurance_case_check"]["command"] == name
                && cap["assurance_case_check"]["mcp"]["operation"] == "analyze"
                && cap["assurance_case_check"]["mcp"]["options"]["assurance_case_check"] == true)
            || (cap["purposes"].get(name).is_some()
                && serde_json::from_value::<critx_cert::Purpose>(json!(name)).is_ok());
        let excluded = cap["cli_only_exclusions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["command"] == name);
        assert_ne!(exposed, excluded, "{name}");
    }
    assert!(
        seen.contains("repeat") && seen.contains("verify") && seen.contains("assurance-case-check")
    );
    let refused = server(
        &[],
        &[(
            "critx_cert_evaluate",
            json!({"operation":"repeat","entry":"recipe"}),
        )],
    );
    assert!(refused[0].is_error);
}

#[test]
fn product_case_revision_and_counts_match_the_catalog_and_guide() {
    use serde_json::Value;
    let case: Value = serde_json::from_str(include_str!("../assurance-case.json")).unwrap();
    let revision = case["case"]["revision"]["number"].as_u64().unwrap();
    let nodes = case["nodes"].as_array().unwrap();
    let links = case["links"].as_array().unwrap();
    let counters = nodes
        .iter()
        .filter(|n| {
            n["kind"] == "goal"
                && links
                    .iter()
                    .any(|link| link["kind"] == "challenges" && link["from"] == n["id"])
        })
        .count();
    let solutions = nodes.iter().filter(|n| n["kind"] == "solution").count();
    let originals: std::collections::BTreeSet<_> = nodes
        .iter()
        .filter_map(|n| n["evidence"]["path"].as_str())
        .collect();
    let citations: Vec<_> = nodes
        .iter()
        .filter_map(|n| n["cites"].as_array())
        .flatten()
        .collect();
    let total = originals
        .iter()
        .copied()
        .chain(citations.iter().map(|c| c["path"].as_str().unwrap()))
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let catalog: Value =
        serde_json::from_str(include_str!("../docs/artifact-catalog.json")).unwrap();
    let entry = catalog["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == "cert-product-case")
        .unwrap();
    let guide = include_str!("../docs/content/en/pages/product-case.md");
    let summary =
        format!("Revision {revision} contains {counters} counter-goals and {solutions} solutions.");
    assert!(entry["summary"].as_str().unwrap().starts_with(&summary));
    assert!(
        entry["summary"]
            .as_str()
            .unwrap()
            .contains(&format!("bind {total} distinct originals."))
    );
    assert!(guide.contains(&format!("description = \"Inspect revision {revision} of ")));
    let heading = format!("## What revision {revision} covers");
    assert!(guide.lines().any(|line| line == heading));
    assert!(guide.contains(&summary));
    assert!(guide.contains(&format!(
        "{} distinct evidence files and {} context citations",
        originals.len(),
        citations.len()
    )));
    assert!(guide.contains(&format!("its {total} cited originals")));
}

#[test]
fn command_and_server_return_exact_canonical_bytes() {
    let cwd = Path::new(ROOT);
    let inventory = "tests/fixtures/empty/inventory.json";
    let case = "examples/assurance-case/inventory.json";
    for (op, entry, input, extra, opts) in [
        ("audit", inventory, None, vec![], json!({})),
        (
            "report",
            "case.json",
            Some(case),
            vec![],
            json!({"input":case}),
        ),
        (
            "assess",
            "case.json",
            Some(case),
            vec!["--policy", "policy.json"],
            json!({"input":case,"policy":"policy.json"}),
        ),
        (
            "analyze",
            "case.json",
            Some(case),
            vec!["--reader", "critx.assurance-case/2"],
            json!({"input":case,"reader":"critx.assurance-case/2"}),
        ),
        (
            "verify",
            "case.json",
            Some(case),
            vec![],
            json!({"input":case}),
        ),
        (
            "validate",
            "tests/fixtures/lifecycle/decision.json",
            None,
            vec![],
            json!({}),
        ),
        (
            "test",
            "tests/fixtures/lifecycle/run.json",
            None,
            vec![],
            json!({}),
        ),
    ] {
        let mut a = vec![op, entry];
        if let Some(i) = input {
            a.extend(["--input", i]);
        }
        a.extend(extra);
        let (code, b) = command(cwd, &a);
        let r = server(
            &["--root", ROOT],
            &[(
                "critx_cert_evaluate",
                json!({"operation":op,"entry":entry,"options":opts}),
            )],
        )
        .remove(0);
        assert_eq!(b, r.record, "{op}");
        assert_eq!(r.text.as_bytes(), b);
        assert_eq!(r.is_error, code == 2);
    }
    assert!(!tools_list(&[]).contains("critx_cert_archive_inspect"));
    let (c, b) = command(cwd, &["capabilities"]);
    let cap: serde_json::Value = serde_json::from_slice(&b).unwrap();
    assert!(
        cap["purposes"]["verify"]
            .as_array()
            .unwrap()
            .contains(&json!("critx.durable-handoff/1"))
    );
    assert!(
        cap["purposes"]["analyze"]
            .as_array()
            .unwrap()
            .contains(&json!("critx.assurance-case/1"))
    );
    assert!(
        cap["carriers"]
            .as_array()
            .unwrap()
            .contains(&json!("regen.outputs"))
    );
    for id in cap["tool_readers"]
        .as_array()
        .unwrap()
        .iter()
        .chain(cap["validate_native"].as_array().unwrap())
    {
        assert!(cap["output_validators"].as_array().unwrap().contains(id));
    }
    assert_eq!(
        cap["mapping"]["sources"],
        json!(["json", "jsonl", "yaml", "toml"])
    );
    assert_eq!(cap["mapping"]["dialects"], json!(["sarif@2.1.0", "junit"]));
    assert_eq!(cap["limits"]["mcp_inline"]["max_file_bytes"], 4_194_304);
    for format in ["text", "junit"] {
        let (status, presentation) = command(cwd, &["audit", inventory, "--format", format]);
        assert_eq!(status, 0);
        let answer = server(
            &["--root", ROOT],
            &[(
                "critx_cert_evaluate",
                json!({"operation":"audit","entry":inventory,"options":{"format":format}}),
            )],
        )
        .remove(0);
        assert_eq!(answer.text.as_bytes(), presentation);
        assert_eq!(answer.record, support::empty_golden());
    }
    assert_eq!(c, 0);
    assert_eq!(
        server(&[], &[("critx_cert_capabilities", json!({}))])[0].record,
        b
    );
    let r = server(
        &[],
        &[(
            "critx_cert_evaluate",
            json!({"operation":"audit","entry":"inventory.json","artifacts":[{"path":"inventory.json","content":include_str!("fixtures/empty/inventory.json")}]}),
        )],
    );
    assert_eq!(r[0].record, support::empty_golden());
}

/// The same logical selections over a directory and over inline originals.
fn compare(
    label: &str,
    op: &str,
    entry: &str,
    files: support::Files,
    args: &[(&str, &str)],
    options: serde_json::Value,
    exit: i32,
) -> (serde_json::Value, Vec<String>) {
    let dir = support::Scratch::new(label);
    let root = dir.0.canonicalize().unwrap();
    let mut inline = Vec::new();
    for (k, b) in files {
        let p = support::member_path(&root, &k);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, &b).unwrap();
        inline.push(json!({"path":k,"content_base64":base64::Engine::encode(&base64::engine::general_purpose::STANDARD,&b)}));
    }
    let mut argv = vec![op, entry];
    for &(k, v) in args {
        argv.push(k);
        if !v.is_empty() {
            argv.push(v);
        }
    }
    let (code, b) = command(&dir.0, &argv);
    assert_eq!(code, exit, "{label}: {}", String::from_utf8_lossy(&b));
    let mut presentations = Vec::new();
    let formats: &[_] = if matches!(op, "analyze" | "report") {
        &["json", "text", "junit"]
    } else {
        &["json"]
    };
    for &format in formats {
        let output = if format == "json" {
            &b
        } else {
            argv.extend(["--format", format]);
            let (status, view) = command(&dir.0, &argv);
            argv.truncate(argv.len() - 2);
            assert_eq!(status, exit, "{label}: {format}");
            presentations.push(String::from_utf8(view).unwrap());
            presentations.last().unwrap().as_bytes()
        };
        let mut request = json!({"operation":op,"entry":entry,"options":options});
        request["options"]["format"] = json!(format);
        for root in [true, false] {
            let start = if root {
                vec!["--root", dir.0.to_str().unwrap()]
            } else {
                request["artifacts"] = json!(inline);
                vec![]
            };
            let ans = server(&start, &[("critx_cert_evaluate", request.clone())]).remove(0);
            assert_eq!(ans.record, b, "{label}: {format}");
            assert_eq!(ans.text.as_bytes(), output, "{label}: {format}");
            assert_eq!(ans.is_error, exit == 2);
        }
    }
    (serde_json::from_slice(&b).unwrap(), presentations)
}
#[test]
fn native_failure_retains_the_parent_in_every_presentation() {
    let field = format!("PRIVATE{}", "x".repeat(4096));
    let body = format!(r#"{{"inputs":{{"{field}":1,"{field}":2}}}}"#);
    let (exam, views) = compare(
        "bounded-report",
        "report",
        "run.json",
        support::Files::from([("run.json".into(), body.into_bytes())]),
        &[("--reader", "critx.run/1")],
        json!({"reader":"critx.run/1"}),
        1,
    );
    let row = &exam["obligations"][0];
    assert_eq!(row["outcome"], "fail");
    let reason: serde_json::Value = serde_json::from_str(row["reason"].as_str().unwrap()).unwrap();
    assert_eq!(
        reason,
        json!({"code":"malformed_input","key":"run.json","pointer":"/inputs"})
    );
    assert!(!exam.to_string().contains("PRIVATE"));
    for view in views {
        assert!(!view.contains("PRIVATE"));
        assert!(view.contains("/inputs"));
    }
}

#[test]
fn unused_views_reject_overlong_keys_before_loading_the_view() {
    for len in [1023, 1024, 1025] {
        let key = format!("a~/{}é", "x".repeat(len - 5));
        let path = if len > 1024 {
            "absent"
        } else {
            "inventory.json"
        };
        let view = format!("attempt:{key}={path}");
        let files = support::Files::from([(
            "inventory.json".into(),
            include_bytes!("fixtures/empty/inventory.json").to_vec(),
        )]);
        let (error, _) = compare(
            "view-limit",
            "report",
            "inventory.json",
            files,
            &[("--view", &view)],
            json!({"views":[view]}),
            2,
        );
        if len > 1024 {
            assert_eq!(
                error,
                json!({"code":"limit","pointer":"/limits/artifacts/max_key_bytes","node_pointer":"/views","next":"select_less"})
            );
        } else {
            assert_eq!(error["code"], "invalid_relationship");
            assert_eq!(error["key"], key);
            assert_eq!(
                error["pointer"],
                format!("/views/attempt:a~0~1{}é", "x".repeat(len - 5))
            );
        }
    }
}

#[test]
fn reader_refusal_keeps_the_key_but_not_untrusted_argument_bytes() {
    for (prefix, code, pointer, next) in [
        (
            "PRIVATE\n\u{1b}[2J",
            "malformed_input",
            "/format",
            "fix_input",
        ),
        (
            "PRIVATE=",
            "unsupported_format",
            "/readers",
            "needs_feature",
        ),
    ] {
        let reader = format!("{prefix}{}", "x".repeat(4096));
        let (error, _) = compare(
            "unknown-reader",
            "analyze",
            "input.json",
            support::Files::from([("input.json".into(), b"{}".to_vec())]),
            &[("--reader", &reader)],
            json!({"reader":reader}),
            2,
        );
        assert_eq!(
            error,
            json!({"code":code, "key":"input.json", "pointer":pointer, "next":next})
        );
    }
}

#[test]
fn transformation_products_require_the_selected_schema_in_both_transports() {
    let metrics = "regen.transformation-metrics/2";
    let trace = "regen.element-trace/2";
    let source = include_bytes!("../examples/score-exchange/delivery/before/export-trace.json");
    let mut changed: serde_json::Value = serde_json::from_slice(source).unwrap();
    changed["steps"][0]["evidence"] = json!([{
        "role":"inventory","id":"outputs","bytes":0,"sha256":"0".repeat(64)
    }]);
    for (reader, body, exit) in [
        (trace, source.to_vec(), 0),
        (metrics, source.to_vec(), 1),
        (trace, serde_json::to_vec(&changed).unwrap(), 1),
        (
            metrics,
            br#"{"format":"regen.transformation-metrics/2","format":"other"}"#.to_vec(),
            1,
        ),
    ] {
        let (exam, _) = compare(
            "measurement",
            "report",
            "product.json",
            support::Files::from([("product.json".into(), body)]),
            &[("--reader", reader)],
            json!({"reader":reader}),
            exit,
        );
        assert!(
            exam["readers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["build"] == "regen-core@2.2.0")
        );
        assert_eq!(
            exam["obligations"][0]["outcome"],
            if exit == 0 { "pass" } else { "fail" }
        );
    }
}

#[cfg(feature = "transformation-receipts")]
#[test]
fn oversized_receipt_selection_is_a_limit_refusal() {
    let reader = critx_cert::transformation::INPUT_FORMAT;
    let input = vec![b' '; critx_cert::transformation::MAX_MANIFEST_BYTES + 1];
    let (error, _) = compare(
        "receipt-limit",
        "verify",
        "input.json",
        support::Files::from([("input.json".into(), input)]),
        &[("--reader", reader)],
        json!({"reader":reader}),
        2,
    );
    assert_eq!(error["code"], json!(critx_cert::Code::Limit));
    assert_eq!(error["pointer"], "/transformation");
}

fn assert_review_readers(exam: &serde_json::Value) {
    assert_eq!(
        exam["readers"],
        json!([
            {"id":"critx-wire","version":"0.4.0","build":"critx-wire@0.4.0"},
            {"id":"critx-protocol","version":"0.4.0","build":"critx-protocol@0.4.0"}
        ])
    );
}

/// Verifies: AC-02-2
#[test]
fn ac02_2_analyze_resolution_from_git_originals() -> Result<(), String> {
    let repo = support::Scratch::new("git-fix");
    let git = |args: &[&str]| {
        let mut cmd = std::process::Command::new("git");
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("GIT_") {
                cmd.env_remove(key);
            }
        }
        let out = cmd
            .current_dir(&repo.0)
            .env("HOME", &repo.0)
            .env("XDG_CONFIG_HOME", &repo.0)
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", repo.0.join("empty-config"))
            .args([
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
            ])
            .args(args)
            .output()
            .map_err(|e| format!("could not run git: {e}; install Git and put it on PATH"))?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok::<_, String>(out.stdout)
    };
    git(&["init", "--template=", "-b", "main"])?;
    std::fs::create_dir(repo.0.join("repo")).unwrap();
    let path = repo.0.join("repo/draft.md");
    let draft = include_str!("fixtures/review/draft.md");
    for (message, body) in [
        ("draft", draft.to_owned()),
        ("fix", draft.replace("blocked", "ready")),
    ] {
        std::fs::write(&path, body).unwrap();
        git(&["add", "--", "repo/draft.md"])?;
        git(&["commit", "-m", message])?;
    }
    let before = git(&["show", "HEAD^:repo/draft.md"])?;
    let after = git(&["show", "HEAD:repo/draft.md"])?;
    let mut files = scenarios::reviews(true, false, false, false, false);
    files.insert("originals/draft-2.md".into(), after.clone());
    for (label, baseline, edit, finding) in [
        ("git-originals", before, "pass", "pass"),
        ("git-substitution", after, "unknown", "fail"),
    ] {
        files.insert("originals/draft-1.md".into(), baseline);
        support::seal(&mut files);
        let (exam, _) = compare(
            label,
            "analyze",
            "review.json",
            files.clone(),
            &[
                ("--input", "inventory.json"),
                ("--requirements", "requirements.json"),
            ],
            json!({"input":"inventory.json","requirements":"requirements.json"}),
            1,
        );
        let rows = exam["obligations"].as_array().unwrap();
        assert!(
            rows.iter()
                .any(|r| r["criterion"] == "edit" && r["target"] == "fix" && r["outcome"] == edit)
        );
        assert!(
            rows.iter()
                .any(|r| r["target"] == "still-blocked" && r["outcome"] == finding)
        );
    }
    Ok(())
}

/// Verifies: AC-02-3
#[test]
fn ac02_3_published_requirements_expose_omitted_and_stale_judgements() {
    for (package, entry, expected) in [
        ("omitted", "review.json", "missing_unit"),
        ("omitted", "rendered.json", "never_judged"),
        ("clean", "review.json", "clean by notes; attribution only"),
        ("changed", "review.json", "stale"),
    ] {
        let path = Path::new(ROOT).join(format!("tests/fixtures/review-coverage/{package}.json"));
        let members: std::collections::BTreeMap<String, String> =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let req = critx_protocol::review::Requirements::decode(
            members["requirements.json"].as_bytes(),
            &critx_cert::Limits::default(),
        )
        .unwrap();
        let notice = &req
            .units
            .iter()
            .find(|r| r.judge && r.unit.subject.as_str() == "notice.md")
            .unwrap()
            .unit
            .id;
        let saved: serde_json::Value = serde_json::from_str(&members[entry]).unwrap();
        if entry == "rendered.json" {
            assert!(
                saved["observations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|o| o["unit"] == *notice && o["observed"] == "rendered")
            );
        }
        let clean = package == "clean";
        let (exam, _) = compare(
            package,
            "analyze",
            entry,
            members
                .into_iter()
                .map(|(k, s)| (k, s.into_bytes()))
                .collect(),
            &[
                ("--input", "inventory.json"),
                ("--requirements", "requirements.json"),
            ],
            json!({"input":"inventory.json","requirements":"requirements.json"}),
            i32::from(!clean),
        );
        assert_review_readers(&exam);
        let rows = exam["obligations"].as_array().unwrap();
        assert!(rows.iter().any(|r| r["target"] == *notice
            && r["reason"] == expected
            && r["criterion"] == if clean { "judgement" } else { "review-unit" }
            && r["outcome"] == if clean { "pass" } else { "unknown" }));
        assert_eq!(
            rows.iter()
                .any(|r| r["target"] == *notice && r["criterion"] == "judgement"),
            clean
        );
    }
}

#[test]
fn audit_review_and_packet_selection_parity() {
    let mut files = scenarios::audit();
    files.insert("extra".into(), b"extra".to_vec());
    compare(
        "audit-extra",
        "audit",
        "inventory.json",
        files,
        &[("--offered", "extra")],
        json!({"offered":["extra"]}),
        1,
    );
    for (label, fix, wrong, clean, stale, reverse) in [
        ("fix", true, false, false, false, false),
        ("wrong", true, true, false, false, false),
        ("clean", false, false, true, false, false),
        ("stale", false, false, true, true, false),
        ("reverse", false, false, true, false, true),
    ] {
        let mut args = vec![
            ("--input", "inventory.json"),
            ("--requirements", "requirements.json"),
        ];
        if clean {
            args.push(("--independent", ""));
        }
        compare(
            label,
            "analyze",
            "review.json",
            scenarios::reviews(fix, wrong, clean, stale, reverse),
            &args,
            json!({"input":"inventory.json","requirements":"requirements.json","independent":clean}),
            1,
        );
    }
    let dir = Path::new(ROOT).join("examples/packet");
    let inv: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("inventory.json")).unwrap()).unwrap();
    let files = inv["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["key"].as_str().unwrap())
        .chain(["inventory.json"])
        .map(|k| (k.to_owned(), std::fs::read(dir.join(k)).unwrap()))
        .collect();
    compare(
        "packet",
        "analyze",
        "packet.json",
        files,
        &[
            ("--input", "inventory.json"),
            ("--reader", critx_wire::packet::PACKET_FORMAT),
            ("--packet-base", "packet.json"),
        ],
        json!({"input":"inventory.json","reader":critx_wire::packet::PACKET_FORMAT,"packet_base":"packet.json"}),
        1,
    );
}
#[test]
fn two_dispatches_witness_one_review() {
    let (files, host) = support::route_package("recovery");
    let review = host["examined_review"]["key"].as_str().unwrap();
    let req = host["requirements"]["key"].as_str().unwrap();
    let selected = host["selected_routes"].as_array().unwrap();
    let mut routes = [&selected[0], &selected[1]];
    routes.sort_by_key(|route| route["witnessed"].as_array().unwrap().len());
    let a = [
        routes[0]["admission"].to_string(),
        routes[1]["admission"].to_string(),
    ];
    let r = [
        routes[0]["receipt"].to_string(),
        routes[1]["receipt"].to_string(),
    ];
    let (exam, _) = compare(
        "recovered",
        "analyze",
        review,
        files,
        &[
            ("--input", "inventory.json"),
            ("--requirements", req),
            ("--examined-review", &host["examined_review"].to_string()),
            ("--requirements-binding", &host["requirements"].to_string()),
            ("--independent", ""),
            ("--route-admission", &a[0]),
            ("--route-receipt", &r[0]),
            ("--route-admission", &a[1]),
            ("--route-receipt", &r[1]),
        ],
        json!({"input":"inventory.json","requirements":req,"examined_review":host["examined_review"].to_string(),"requirements_binding":host["requirements"].to_string(),"independent":true,"route_admission":a,"route_receipt":r}),
        0,
    );
    assert_review_readers(&exam);
    for (route, count) in [(routes[0], 5), (routes[1], 1)] {
        let reason = format!(
            "clean by {} (provider/m0), witnessed by its dispatch",
            route["origin"].as_str().unwrap()
        );
        assert_eq!(
            exam["obligations"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|o| o["criterion"] == "independent-review"
                    && o["reason"] == reason
                    && o["outcome"] == "pass"
                    && o["evidence"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|b| b["key"] == route["receipt"]["key"]))
                .count(),
            count
        );
    }
    let additional: Vec<_> = exam["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o["criterion"] == "independent-witness")
        .collect();
    assert_eq!(additional.len(), 5);
    assert!(additional.iter().all(|o| {
        o["required"] == false
            && o["outcome"] == "pass"
            && o["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .any(|b| b["key"] == routes[1]["receipt"]["key"])
    }));
}

/// Verifies: AC-02-4
#[test]
fn decision_bindings_refuse_changes_to_the_examination_input() {
    let (original, host) = support::route_package("claimed-closure");
    let entry = host["examined_review"]["key"].as_str().unwrap();
    let req = host["requirements"]["key"].as_str().unwrap();
    let review_pin = host["examined_review"].to_string();
    let req_pin = host["requirements"].to_string();
    let route = &host["selected_routes"][0];
    let admission = route["admission"].to_string();
    let receipt = route["receipt"].to_string();
    for (case, pointer) in [
        ("original", None),
        ("drop-findings", Some("/examined_review")),
        ("restore-closing", Some("/examined_review")),
        ("drop-unit", Some("/requirements_binding")),
        (
            "no-review-pin",
            Some("/--examined-review/decide/result/examined_review"),
        ),
        (
            "no-req-pin",
            Some("/--requirements-binding/decide/result/requirements"),
        ),
        ("changed-snapshot", Some("/input")),
    ] {
        let mut files = original.clone();
        let key = if case == "drop-unit" { req } else { entry };
        let mut body: serde_json::Value = serde_json::from_slice(&files[key]).unwrap();
        match case {
            "drop-findings" => body["remarks"] = json!([]),
            "restore-closing" => {
                body["dispositions"] = json!([{"id":"prior","remark":"one","actor":"reader","action":{"reject":{"reason":"checked"}}}]);
            }
            "drop-unit" => {
                body["units"].as_array_mut().unwrap().pop().unwrap();
            }
            _ => {}
        }
        if matches!(case, "drop-findings" | "restore-closing" | "drop-unit") {
            files.insert(key.into(), serde_json::to_vec(&body).unwrap());
            let mut rows = critx_wire::read_inventory(
                &files["inventory.json"],
                &critx_cert::Limits::default(),
            )
            .unwrap();
            let row = rows.iter_mut().find(|r| r.key.as_str() == key).unwrap();
            *row = critx_cert::Bytes::of(row.key.clone(), &files[key]);
            files.insert(
                "inventory.json".into(),
                critx_wire::inventory_bytes(&rows, &critx_cert::Limits::default()).unwrap(),
            );
        }
        let snapshot = support::route_snapshot(&host);
        let mut inventory = files.remove("inventory.json").unwrap();
        if case == "changed-snapshot" {
            inventory.push(b'!');
        }
        files.insert(snapshot.into(), inventory);
        let mut args = vec![
            ("--input", snapshot),
            ("--requirements", req),
            ("--independent", ""),
            ("--route-admission", &admission),
            ("--route-receipt", &receipt),
        ];
        let mut opts = json!({"input":snapshot,"requirements":req,"independent":true,"route_admission":admission,"route_receipt":receipt});
        let snapshot_pin = host["snapshot"].to_string();
        for (include, flag, name, pin) in [
            (
                case != "no-review-pin",
                "--examined-review",
                "examined_review",
                &review_pin,
            ),
            (
                case != "no-req-pin",
                "--requirements-binding",
                "requirements_binding",
                &req_pin,
            ),
            (
                matches!(case, "original" | "changed-snapshot"),
                "--snapshot-binding",
                "snapshot_binding",
                &snapshot_pin,
            ),
        ] {
            if include {
                args.push((flag, pin));
                opts[name] = json!(pin);
            }
        }
        let (record, _) = compare(
            case,
            "analyze",
            entry,
            files.clone(),
            &args,
            opts,
            if pointer.is_some() { 2 } else { 1 },
        );
        if let Some(pointer) = pointer {
            assert_eq!(record["pointer"], pointer);
            assert_eq!(
                record["code"],
                if case.starts_with("no-") {
                    "invalid_relationship"
                } else {
                    "binding_mismatch"
                }
            );
        }
        if matches!(
            case,
            "original" | "drop-findings" | "restore-closing" | "drop-unit"
        ) {
            use critx_cert::{BindingViews, Limits, Purpose, Selection, ViewId, examine};
            let selected = Selection {
                inventory: Some(support::binding(
                    snapshot,
                    &files[snapshot],
                    critx_wire::INVENTORY_FORMAT,
                )),
                subjects: vec![serde_json::from_value(host["examined_review"].clone()).unwrap()],
                requirements: Some(serde_json::from_value(host["requirements"].clone()).unwrap()),
                independent: true,
                review_route: vec![(
                    serde_json::from_value(route["admission"].clone()).unwrap(),
                    serde_json::from_value(route["receipt"].clone()).unwrap(),
                )],
                ..Default::default()
            };
            let mut views = BindingViews::default();
            views.sets.insert(ViewId::Delivery, support::set(&files));
            let library = examine(Purpose::Analyze, &selected, views, &Limits::default());
            let expected = match library {
                Ok(exam) => json!(exam),
                Err(err) => json!(err),
            };
            assert_eq!(record, expected);
        }
    }
}

#[test]
fn route_selection_refusals_name_the_option() {
    let (files, host) = support::route_package("clean-first");
    let entry = host["examined_review"]["key"].as_str().unwrap();
    let route = &host["selected_routes"][0];
    let req = host["requirements"]["key"].as_str().unwrap();
    let review_pin = host["examined_review"].to_string();
    let req_pin = host["requirements"].to_string();
    let a = route["admission"].to_string();
    let r = route["receipt"].to_string();
    let changed = |member: &str, value| {
        let mut pin = route["admission"].clone();
        pin[member] = value;
        pin.to_string()
    };
    for (op, independent, admission, receipt, code, pointer) in [
        (
            "analyze",
            true,
            String::new(),
            r.clone(),
            "invalid_relationship",
            "/route_admission",
        ),
        (
            "analyze",
            true,
            a.clone(),
            String::new(),
            "invalid_relationship",
            "/route_receipt",
        ),
        (
            "analyze",
            true,
            "{".into(),
            r.clone(),
            "malformed_input",
            "/route_admission",
        ),
        (
            "analyze",
            true,
            changed("extra", json!(true)),
            r.clone(),
            "malformed_input",
            "/route_admission/extra",
        ),
        (
            "analyze",
            true,
            changed(&format!("PRIVATE\n{}", "x".repeat(4096)), json!("PRIVATE")),
            r.clone(),
            "malformed_input",
            "/route_admission",
        ),
        (
            "analyze",
            true,
            changed("sha256", json!("abc")),
            r.clone(),
            "malformed_input",
            "/route_admission/sha256",
        ),
        (
            "analyze",
            true,
            changed("key", json!("a".repeat(1025))),
            r.clone(),
            "limit",
            "/route_admission/key",
        ),
        (
            "analyze",
            false,
            a.clone(),
            r.clone(),
            "invalid_relationship",
            "/route_admission",
        ),
        (
            "verify",
            true,
            a.clone(),
            r.clone(),
            "invalid_relationship",
            "/route_admission",
        ),
        (
            "analyze",
            true,
            r.clone(),
            a.clone(),
            "unsupported_format",
            "/route_admission/format",
        ),
        (
            "analyze",
            true,
            changed("sha256", json!("0".repeat(64))),
            r.clone(),
            "binding_mismatch",
            "/route_admission/sha256",
        ),
        (
            "analyze",
            true,
            changed("key", json!("missing")),
            r,
            "missing_artifact",
            "/route_admission",
        ),
    ] {
        let mut args = vec![("--input", "inventory.json"), ("--requirements", req)];
        let mut opts =
            json!({"input":"inventory.json","independent":independent,"requirements":req});
        if op == "analyze" {
            args.extend([
                ("--examined-review", review_pin.as_str()),
                ("--requirements-binding", req_pin.as_str()),
            ]);
            opts["examined_review"] = json!(review_pin);
            opts["requirements_binding"] = json!(req_pin);
        }
        if !admission.is_empty() {
            args.push(("--route-admission", admission.as_str()));
            opts["route_admission"] = json!(admission);
        }
        if independent {
            args.push(("--independent", ""));
        }
        if !receipt.is_empty() {
            args.push(("--route-receipt", receipt.as_str()));
            opts["route_receipt"] = json!(receipt);
        }
        let (err, _) = compare("bad-route", op, entry, files.clone(), &args, opts, 2);
        assert_eq!(err["code"], code);
        assert_eq!(err.get("node_pointer").unwrap_or(&err["pointer"]), pointer);
    }
    let (err, _) = compare(
        "no-requirements",
        "analyze",
        entry,
        files,
        &[("--input", "inventory.json"), ("--independent", "")],
        json!({"input":"inventory.json","independent":true}),
        2,
    );
    assert_eq!(err["code"], "invalid_relationship");
    assert_eq!(err["pointer"], "/requirements");
}

#[test]
fn repeated_dispatch_bytes_refuse_even_under_new_keys() {
    let (mut files, host) = support::route_package("recovery");
    let routes = &host["selected_routes"];
    let entry = host["examined_review"]["key"].as_str().unwrap();
    let req = host["requirements"]["key"].as_str().unwrap();
    for member in ["pair", "admission", "receipt"] {
        let a = routes[0]["admission"].to_string();
        let r = routes[0]["receipt"].to_string();
        let mut second = routes[usize::from(member != "pair")].clone();
        if member != "pair" {
            let pin = &routes[0][member];
            files.insert(
                "alias.json".into(),
                files[pin["key"].as_str().unwrap()].clone(),
            );
            second[member] = pin.clone();
            second[member]["key"] = json!("alias.json");
        }
        support::seal(&mut files);
        let b = second["admission"].to_string();
        let s = second["receipt"].to_string();
        let (err, _) = compare(
            "duplicate",
            "analyze",
            entry,
            files.clone(),
            &[
                ("--input", "inventory.json"),
                ("--requirements", req),
                ("--examined-review", &host["examined_review"].to_string()),
                ("--requirements-binding", &host["requirements"].to_string()),
                ("--independent", ""),
                ("--route-admission", &a),
                ("--route-receipt", &r),
                ("--route-admission", &b),
                ("--route-receipt", &s),
            ],
            json!({"input":"inventory.json","requirements":req,"examined_review":host["examined_review"].to_string(),"requirements_binding":host["requirements"].to_string(),"independent":true,"route_admission":[a,b],"route_receipt":[r,s]}),
            2,
        );
        assert_eq!(err["code"], "invalid_relationship");
        assert_eq!(
            err["pointer"],
            if member == "receipt" {
                "/route_receipt"
            } else {
                "/route_admission"
            }
        );
    }
}

#[test]
fn per_item_and_independent_review_parity() {
    for reverse in [false, true] {
        let (e, views) = compare(
            "separate-agent-run",
            "analyze",
            "review.json",
            scenarios::separate_review_run(reverse),
            &[
                ("--input", "inventory.json"),
                ("--requirements", "requirements.json"),
                ("--independent", ""),
            ],
            json!({"input":"inventory.json","requirements":"requirements.json","independent":true}),
            1,
        );
        let rows = e["obligations"].as_array().unwrap();
        assert!(rows.iter().any(|r| r["target"] == "status"
            && r["criterion"] == "independent-review"
            && r["outcome"] == "unknown"
            && r["evidence"][0]["key"] == "review.json"));
        assert!(rows.iter().any(|r| {
            r["target"] == "release-blocker"
                && r["outcome"] == "fail"
                && r["finding"]["unit"] == "status"
                && r["finding"]["cites"] == json!(["still-blocked"])
        }));
        for view in views {
            let line = view
                .lines()
                .find(|line| line.contains("release-blocker"))
                .unwrap();
            assert!(
                line.contains("still-blocked") && line.contains("status"),
                "{line}"
            );
        }
    }
    let (files, plan) = scenarios::review_packet(true);
    let (exam, views) = compare(
        "partial-packet",
        "analyze",
        "packet.json",
        files,
        &[
            ("--reader", critx_wire::packet::PACKET_FORMAT),
            ("--input", "inventory.json"),
            ("--packet-plan-sha256", plan.as_str()),
            ("--packet-review", "clean"),
            ("--pins", "pins.json"),
        ],
        json!({"reader":critx_wire::packet::PACKET_FORMAT,"input":"inventory.json","packet_plan_sha256":plan,"packet_reviews":["clean"],"pins":"pins.json"}),
        1,
    );
    assert_review_readers(&exam);
    for view in views {
        let mut rows = view.lines().filter(|l| l.contains("packet-review"));
        assert!(rows.next().unwrap().contains("packet-review-set"));
        let kernel = rows.find(|l| l.contains("kernel")).unwrap();
        for detail in ["clean.json", "whole-file", "reviewer", "src/kernel.rs"] {
            assert!(kernel.contains(detail), "{kernel}");
        }
        assert!(!rows.any(|l| l.contains("kernel")));
    }
}
#[test]
fn decision_and_run_view_parity() {
    for label in [
        "supported",
        "placeholder",
        "missing",
        "historical",
        "native",
        "future",
        "uncited",
        "divergent",
        "changed",
    ] {
        let test = matches!(label, "divergent" | "changed");
        let old = label == "historical";
        let f = scenarios::Life::with_examination(
            old,
            label == "missing",
            label == "changed",
            label != "placeholder",
        );
        let mut paths = Vec::new();
        let mut files = support::Files::new();
        let mut add = |prefix: &str, source: &support::Files| {
            for (k, b) in source {
                files.insert(format!("{prefix}/{k}"), b.clone());
            }
        };
        add("delivery", &f.delivery);
        add("baseline", &f.baseline);
        paths.push("baseline:plan.json=baseline/inventory.json".to_owned());
        let judged = if old { "historical.json" } else { "run.json" };
        if label == "future" {
            paths.clear();
        } else {
            let mut keys = if test {
                vec!["run.json", "failure.json"]
            } else {
                vec![judged, "critic-run.json", "implementation.json"]
            };
            if label == "uncited" {
                keys.push("failure.json");
            }
            for k in keys {
                add(k, &f.attempts[k]);
                paths.push(format!("attempt:{k}={k}/inventory.json"));
            }
            if !test {
                add("inputs", &f.initial);
                paths.push("inputs:implementation.json=inputs/inventory.json".into());
            }
        }
        let mut opts = json!({"input":"delivery/inventory.json","views":paths});
        let mut args = vec![("--input", "delivery/inventory.json")];
        args.extend(paths.iter().map(|s| ("--view", s.as_str())));
        if test {
            args.extend([("--run", "failure.json"), ("--plan", "plan.json")]);
            opts["runs"] = json!(["failure.json"]);
            opts["plan"] = json!("plan.json");
        }
        if label == "native" {
            let n = "implementation-native.json=critx.review/1";
            args.push(("--native", n));
            opts["native"] = json!([n]);
        }
        if label == "future" {
            args.push(("--reader", "critx.decision/2"));
            opts["reader"] = json!("critx.decision/2");
        }
        let refused = matches!(label, "historical" | "missing" | "future" | "uncited");
        let (e, _) = compare(
            label,
            if test { "test" } else { "validate" },
            if test { "run.json" } else { "decision.json" },
            files,
            &args,
            opts,
            if refused { 2 } else { 1 },
        );
        if !refused {
            assert!(e["options"]["views"]["baseline:plan.json"]["sha256"].is_string());
        }
        if label == "uncited" {
            assert_eq!(e["pointer"], "/views/attempt:failure.json");
        }
        if label == "native" {
            assert!(e["options"]["native_bindings"][0]["selected"]["sha256"].is_string());
        }
    }
}

#[test]
fn qualified_members_are_identical_inline_and_rooted() {
    let mut f = support::Files::from([
        (
            "suite.xml".into(),
            br#"<testsuite name="A"><testcase name="parse"><flakyFailure/></testcase></testsuite>"#
                .to_vec(),
        ),
        (
            "discovery.json".into(),
            br#"{"rust-suites":{"A":{"status":"listed","testcases":{"parse":{}}},"B":{"status":"listed","testcases":{"parse":{}}}}}"#
                .to_vec(),
        ),
    ]);
    support::seal(&mut f);
    let (e, _) = compare(
        "recorded-members",
        "test",
        "suite.xml",
        f,
        &[
            ("--input", "inventory.json"),
            ("--reader", "nextest-junit"),
            ("--preset", "required-tests-passed"),
            ("--discovery", "discovery.json"),
        ],
        json!({"input":"inventory.json","reader":"nextest-junit","preset":"required-tests-passed","discovery":["discovery.json"]}),
        1,
    );
    let rows = e["obligations"].as_array().unwrap();
    for (target, status, why) in [
        (r#"["A","parse"]"#, "fail", "divergent"),
        (r#"["B","parse"]"#, "unknown", "missing_member"),
    ] {
        assert!(
            rows.iter()
                .any(|r| r["target"] == target && r["outcome"] == status && r["reason"] == why)
        );
    }
}

#[test]
fn catalog_and_flagship_docs_bind_to_producer_free_examiner() {
    let repo = Path::new(ROOT);
    let catalog_bytes = std::fs::read(repo.join("docs/artifact-catalog.json")).unwrap();
    let catalog: serde_json::Value = serde_json::from_slice(&catalog_bytes).unwrap();
    assert_eq!(catalog["format"], "critx-doc-artifacts/1");
    for entry in catalog["artifacts"].as_array().unwrap() {
        let rel = entry["source"].as_str().unwrap();
        let bytes = std::fs::read(repo.join(rel)).unwrap();
        assert!(!bytes.is_empty(), "{rel}");
        if entry.get("schema").and_then(serde_json::Value::as_str)
            == Some("cert-examination-schema")
            && entry.get("kind").and_then(serde_json::Value::as_str) != Some("schema")
        {
            critx_cert::Examination::decode(&bytes, &critx_cert::Limits::default()).unwrap();
        }
    }

    let valid_subcommands = [
        "audit",
        "report",
        "assess",
        "analyze",
        "validate",
        "verify",
        "test",
        "assurance-case-check",
        "capabilities",
        "--help",
        "--version",
    ];
    for id in [
        "satellite",
        "automotive",
        "medical",
        "amr",
        "isolette",
        "cfs-monitor",
        "fprime-health",
        "score-delivery",
    ] {
        let page = std::fs::read_to_string(
            repo.join("docs/content/en/pages/examples")
                .join(format!("{id}.md")),
        )
        .unwrap();
        assert!(page.contains(&format!("flagship = \"{id}\"")), "{id}");
        assert!(page.contains(&format!(":::project-chain id={id}")), "{id}");
        assert!(page.contains(":::project-note kind=measurement"), "{id}");
        let mut diagrams = 0usize;
        for block in page.split("```regen-diagram\n").skip(1) {
            diagrams += 1;
            let raw = block.split("\n```").next().unwrap();
            let book: serde_json::Value = serde_json::from_str(raw).unwrap();
            assert_eq!(book["format"], "regen.diagram/1", "{id}");
            for view in book["views"].as_array().unwrap() {
                assert!(view["nodes"].as_array().unwrap().len() <= 10, "{id}");
            }
        }
        assert!(diagrams >= 1, "{id}");
        for line in page.lines() {
            if let Some(rest) = line.trim().strip_prefix("critx-cert ")
                && let Some(verb) = rest.split_whitespace().next()
            {
                assert!(valid_subcommands.contains(&verb), "{id}: {verb}");
            }
        }
    }

    // Copy only inventoried GSN /2 and compliance originals into an isolated scratch
    // directory outside any Git workspace, and run CLI + MCP with cleared environment.
    let isolated = support::Scratch::new("producer-free-doc-check");
    let iso_src = repo.join("examples/isolette-assurance");
    let iso_dst = isolated.0.join("isolette");
    std::fs::create_dir_all(&iso_dst).unwrap();
    let inv_bytes = std::fs::read(iso_src.join("inventory.json")).unwrap();
    std::fs::write(iso_dst.join("inventory.json"), &inv_bytes).unwrap();
    let inv: serde_json::Value = serde_json::from_slice(&inv_bytes).unwrap();
    for entry in inv["entries"].as_array().unwrap() {
        let key = entry["key"].as_str().unwrap();
        let target = iso_dst.join(key);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&target, std::fs::read(iso_src.join(key)).unwrap()).unwrap();
    }
    let comp_dst = isolated.0.join("compliance");
    std::fs::create_dir_all(&comp_dst).unwrap();
    let mut comp_entries = Vec::new();
    for name in [
        "events-otr-1.xml",
        "sbom-cyclonedx-1.6.json",
        "workload-review-v2.json",
    ] {
        let data = std::fs::read(repo.join("tests/fixtures/compliance").join(name)).unwrap();
        let hex = critx_wire::sha256_digest(&data)
            .as_str()
            .trim_start_matches("sha256:")
            .to_owned();
        std::fs::write(comp_dst.join(name), &data).unwrap();
        comp_entries.push(json!({"key": name, "byte_len": data.len(), "sha256": hex}));
    }
    std::fs::write(
        comp_dst.join("inventory.json"),
        serde_json::to_vec(&json!({"format": "critx.inventory/1", "entries": comp_entries}))
            .unwrap(),
    )
    .unwrap();

    let (gate_code, gate_cli) = command(
        &iso_dst,
        &[
            "assurance-case-check",
            "case.json",
            "--input",
            "inventory.json",
        ],
    );
    assert_eq!(gate_code, 1);
    let gate_mcp = server(
        &["--root", iso_dst.to_str().unwrap()],
        &[(
            "critx_cert_evaluate",
            json!({"operation":"analyze","entry":"case.json","options":{"input":"inventory.json","assurance_case_check":true}}),
        )],
    )
    .remove(0);
    assert!(!gate_mcp.is_error);
    assert_eq!(gate_cli, gate_mcp.record);

    let (assess_code, assess_cli) = command(
        &iso_dst,
        &[
            "assess",
            "case.json",
            "--input",
            "inventory.json",
            "--policy",
            "policy.json",
        ],
    );
    assert_eq!(assess_code, 1);
    // The saved assessment identifies the all-features build. Only the
    // checker's feature list varies in the portable CLI/MCP matrix.
    let saved = std::fs::read_to_string(iso_src.join("assess.json")).unwrap();
    let recorded =
        r#""checker":"critx-cert@0.3.0+archive,db-snapshots,review-graph,transformation-receipts""#;
    assert_eq!(saved.matches(recorded).count(), 1);
    let checker = format!(
        r#""checker":"critx-cert@0.3.0{}""#,
        env!("CERT_READER_FEATURES")
    );
    assert_eq!(assess_cli, saved.replace(recorded, &checker).as_bytes());

    for (op, entry, reader) in [
        ("test", "events-otr-1.xml", "otr@1"),
        ("verify", "sbom-cyclonedx-1.6.json", "cyclonedx@1.6"),
        (
            "report",
            "workload-review-v2.json",
            "critx.workload-review/2",
        ),
    ] {
        let (code, cli_bytes) = command(
            &comp_dst,
            &[op, entry, "--input", "inventory.json", "--reader", reader],
        );
        assert_eq!(code, 0, "{entry}");
        let mcp_res = server(
            &["--root", comp_dst.to_str().unwrap()],
            &[(
                "critx_cert_evaluate",
                json!({"operation": op, "entry": entry, "options": {"input": "inventory.json", "reader": reader}}),
            )],
        )
        .remove(0);
        assert!(!mcp_res.is_error, "{entry}");
        assert_eq!(cli_bytes, mcp_res.record, "{entry}");
    }
}

/// Verifies: AC-14-5, AC-14-6
#[test]
fn detached_observations_match_cli_and_mcp() {
    for (name, entry, criterion, outcome) in [
        (
            "target-measurement",
            "target-required.json",
            "measurement-environment",
            "unknown",
        ),
        (
            "instrumentation-equivalence",
            "probe-effect.json",
            "equivalence-behavior",
            "fail",
        ),
    ] {
        let dir = Path::new(ROOT).join("examples").join(name);
        let mut files = support::example_files(&dir);
        files.insert(entry.to_owned(), std::fs::read(dir.join(entry)).unwrap());
        let reader = format!("critx.{name}/1");
        let (result, _) = compare(
            name,
            "verify",
            entry,
            files,
            &[("--input", "inventory.json"), ("--reader", &reader)],
            json!({"input":"inventory.json","reader":reader}),
            1,
        );
        assert!(
            result["obligations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["criterion"] == criterion
                    && r["outcome"] == outcome
                    && r["required"] == true)
        );
    }
}
