#![expect(
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::items_after_statements,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
use critx_cert::*;
mod support;
use serde_json::json;
use support::*;

fn observations(reader: &str, body: &[u8]) -> ExamResult<tool_report::Observations> {
    let files = Files::from([("report".into(), body.to_vec())]);
    tool_report::read(
        reader,
        &Bytes::of(key("report"), body),
        None,
        &set(&files),
        &Limits::default(),
    )
    .map_err(Into::into)
}
#[test]
fn xml_counts_retries_and_indirection() {
    let xml=br#"<testsuites tests="1"><testsuite name="bin"><testcase name="test" classname="class"><flakyFailure/></testcase></testsuite></testsuites>"#;
    let r = observations("nextest-junit", xml).unwrap();
    let row = &r.runs[0].rows[0];
    assert_eq!(row.outcomes, ["failed", "passed"]);
    assert_eq!(row.id, ["bin", "class", "test"]);
    let at = row.source["markers"][0].as_u64().unwrap() as usize;
    assert!(xml[at..].starts_with(b"<flakyFailure"));
    for invalid in [
        "<testsuite name='a'><testcase name='b'><unknown/></testcase></testsuite>",
        "<testsuite><testsuite>",
        "<testsuite/><testsuite/>",
    ] {
        assert!(
            observations("junit", invalid.as_bytes()).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn junit_preserves_member_whitespace() {
    let xml = b"<testsuite name='a\tb'><testcase name='c&amp;d'/></testsuite>";
    let report = observations("junit", xml).unwrap();
    assert_eq!(report.runs[0].rows[0].id, ["a\tb", "", "c&d"]);
}
#[test]
fn junit_refusals_are_located() {
    let mut flood = String::from("<testsuite");
    use std::fmt::Write;
    for n in 0..16_384 {
        write!(flood, " attr{n}='x'").unwrap();
    }
    flood.push_str("/>");
    let depth = Limits::default().json.max_depth;
    let nested = format!(
        "{}{}",
        "<testsuite>".repeat(depth + 1),
        "</testsuite>".repeat(depth + 1)
    );
    let depth_pointer = format!("/xml/{}", "<testsuite>".len() * depth);
    use Code::{Limit, MalformedInput};
    for (case, xml, code, pointer) in [
        ("DTD", "<!DOCTYPE x><testsuite/>", MalformedInput, "/xml/0"),
        ("PI", "<?pi x?><testsuite/>", MalformedInput, "/xml/0"),
        (
            "attribute entity",
            "<testsuite name='&unknown;'/>",
            MalformedInput,
            "/xml/0",
        ),
        (
            "attribute reference",
            "<testsuite name='&#0;'/>",
            MalformedInput,
            "/xml/0",
        ),
        (
            "text entity",
            "<testsuite>&unknown;</testsuite>",
            MalformedInput,
            "/xml/11",
        ),
        (
            "text reference",
            "<testsuite>&#0;</testsuite>",
            MalformedInput,
            "/xml/11",
        ),
        (
            "count",
            "<testsuite tests='2' name='bin'><testcase name='x'/></testsuite>",
            MalformedInput,
            "/xml/0/counts",
        ),
        ("attribute flood", flood.as_str(), Limit, "/xml/0"),
        ("depth", nested.as_str(), Limit, depth_pointer.as_str()),
        (
            "duplicate attribute",
            "<testsuite name='a' name='b'/>",
            MalformedInput,
            "/xml/0",
        ),
    ] {
        for reader in ["junit", "nextest-junit"] {
            let refusal = observations(reader, xml.as_bytes()).unwrap_err();
            assert_eq!(refusal.code, code, "{reader}: {case}");
            assert_eq!(refusal.pointer, pointer, "{reader}: {case}");
        }
    }
}
#[test]
fn sarif_never_fetches_results_and_does_not_credit_an_artifact_list() {
    let mut v = json!({"version":"2.1.0","runs":[{"tool":{"driver":{"name":"analyzer"}},"invocations":[{"executionSuccessful":true}],"artifacts":[{"location":{"uri":"A"}}],"results":[{"ruleId":"r","level":"warning","message":{"text":"bad"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"A"}}}]}]}]});
    let o = observations("sarif@2.1.0", v.to_string().as_bytes()).unwrap();
    let run = &o.runs[0];
    assert_eq!(run.completion, Some(true));
    assert!(run.completed_subjects.is_none());
    assert_eq!(run.source["reported_artifacts"], json!(["A"]));
    assert_eq!(run.rows[0].id, ["analyzer", "r"]);
    assert_eq!(run.rows[0].source["pointer"], "/runs/0/results/0");
    v["runs"][0]["externalPropertyFileReferences"] =
        json!({"results":[{"location":{"uri":"elsewhere"}}]});
    assert_eq!(
        observations("sarif@2.1.0", v.to_string().as_bytes())
            .unwrap_err()
            .code,
        Code::UnsupportedFormat
    );
}
#[test]
fn grammar_source_is_selected_by_the_bound_mapping() {
    for (source, body, rows) in [
        (
            "json",
            r#"{"findings":[{"id":"rule","level":"error"}]}"#,
            "$.findings",
        ),
        (
            "yaml",
            "findings:\n  - id: rule\n    level: error\n",
            "$.findings",
        ),
        (
            "toml",
            "[[findings]]\nid='rule'\nlevel='error'\n",
            "$.findings",
        ),
        ("jsonl", r#"{"id":"rule","level":"error"}"#, "$"),
    ] {
        let map = format!(
            "source='{source}'\ndialect='sarif@2.1.0'\nrows='{rows}'\n[fields]\nrule='id:string'\nlevel='level:string'\n"
        );
        let b = Bytes::of(key("raw"), body.as_bytes());
        let m = Bytes::of(key("map"), map.as_bytes());
        let f = Files::from([
            ("map".into(), map.into_bytes()),
            ("raw".into(), body.as_bytes().to_vec()),
        ]);
        let r =
            tool_report::read("sarif@2.1.0", &b, Some(&m), &set(&f), &Limits::default()).unwrap();
        let row = &r.runs[0].rows[0];
        assert_eq!(row.id, ["", "rule"]);
        let range = &row.source["fields"]["rule"]["bytes"];
        assert!(
            body[range["start"].as_u64().unwrap() as usize
                ..range["end"].as_u64().unwrap() as usize]
                .contains("rule")
        );
    }
}

#[test]
fn an_unlocated_error_is_not_a_violation_at_every_subject() {
    let mut f=Files::from([
        ("scan".into(),br#"{"done":true,"scope":["A"],"rows":[{"rule":"r","level":"error"}]}"#.to_vec()),
        ("map".into(),b"source='json'\ndialect='sarif@2.1.0'\nrows='$.rows'\ncompletion='$.done:boolean'\ncompleted_subjects='$.scope[*]:string'\n[fields]\nrule='rule:string'\nlevel='level:string'\n".to_vec()),
        ("A".into(),vec![0]),("B".into(),vec![1])
    ]);
    let s = Selection {
        inventory: Some(seal(&mut f)),
        subjects: vec![binding("scan", &f["scan"], "sarif@2.1.0")],
        mapping: Some(Bytes::of(key("map"), &f["map"])),
        scan_subjects: ["A", "B"].map(|k| Bytes::of(key(k), &f[k])).to_vec(),
        preset: Some("no-error-findings".into()),
        ..Default::default()
    };
    let e = evaluate(Purpose::Assess, &s, &f).unwrap();
    assert!(
        e.obligations
            .iter()
            .any(|r| r.criterion == "finding" && r.outcome == Outcome::Fail)
    );
    for k in ["A", "B"] {
        assert!(
            e.obligations
                .iter()
                .any(|r| r.criterion == "no-error-findings"
                    && r.target == k
                    && r.outcome == Outcome::Unknown)
        );
    }
}

fn portable() -> serde_json::Value {
    json!({"format":"critx.test-discovery/1","producer":"cmake-ctest","suites":[
        {"suite":"medical-clock-c","status":"listed","cases":[
            {"classname":"clock","name":"clock_units_and_floor","ignored":false}]}]})
}

fn junit_exam(xml: &str, list: &serde_json::Value) -> ExamResult<Examination> {
    let mut files = Files::from([
        ("report.xml".into(), xml.as_bytes().to_vec()),
        ("list.json".into(), serde_json::to_vec(list).unwrap()),
    ]);
    let s = Selection {
        subjects: vec![binding("report.xml", &files["report.xml"], "junit")],
        discovery: vec![Bytes::of(key("list.json"), &files["list.json"])],
        preset: Some("required-tests-passed".into()),
        inventory: Some(seal(&mut files)),
        ..Default::default()
    };
    evaluate(Purpose::Test, &s, &files)
}

const CLOCK: &str = "<testsuite name='medical-clock-c'><testcase classname='clock' name='clock_units_and_floor'/></testsuite>";

/// Verifies: AC-14-3
#[test]
fn suite_counters_require_matching_case_outcomes() {
    let suite = |counts: &str, marker: &str| {
        CLOCK
            .replace(
                "testsuite name",
                &format!("testsuite tests='1' {counts} name"),
            )
            .replace("/>", &format!(" {marker}/>"))
    };
    let list = portable();
    for (counts, case, expected) in [
        ("disabled='0'", "", Outcome::Pass),
        ("", "disabled='true'", Outcome::Unknown),
        ("disabled='1'", "status='notrun'", Outcome::Unknown),
    ] {
        let exam = junit_exam(&suite(counts, case), &list).unwrap();
        assert_eq!(exam.complete(), expected == Outcome::Pass);
        assert!(
            exam.obligations
                .iter()
                .any(|r| r.criterion == "test-member" && r.outcome == expected)
        );
    }
    for counter in ["disabled", "skipped", "failures", "errors"] {
        let xml = suite(&format!("{counter}='1'"), "");
        for body in [
            xml.clone(),
            format!("<testsuites {counter}='1'>{CLOCK}</testsuites>"),
        ] {
            assert_eq!(
                junit_exam(&body, &list).unwrap_err().code,
                Code::MalformedInput,
                "{body}"
            );
        }
    }
}

/// Verifies: AC-14-3
#[test]
fn xml_grammar_applies_to_ignored_content() {
    for invalid in [
        "<system-out>\0</system-out>",
        "<system-out>\u{b}</system-out>",
        "<system-out>&#1;</system-out>",
        "<system-out>a & b</system-out>",
        "<system-out>]]></system-out>",
        "<system-out unused='<'/>",
        "<system-out unused='&'/>",
        "<system-out unused='&#xFFFF;'/>",
        "<system-out a='1'b='2'/>",
        "<system-out 1bad='value'/>",
        "<!-- bad -- comment -->",
    ] {
        let body = CLOCK.replace("/>", &format!(">{invalid}</testcase>"));
        for reader in ["junit", "nextest-junit"] {
            assert_eq!(
                observations(reader, body.as_bytes()).unwrap_err().code,
                Code::MalformedInput,
                "{invalid:?}"
            );
        }
    }
    let valid = CLOCK.replace(
        "/>",
        "><system-out unused='&lt;'>&amp;<![CDATA[<&]]></system-out></testcase>",
    );
    assert!(junit_exam(&valid, &portable()).unwrap().complete());
}

#[test]
fn google_test_execution_is_required_even_without_a_child_marker() {
    for (attr, expected) in [
        ("time='0.01'", true),
        ("status='run' result='completed'", true),
        ("status='notrun' result='suppressed'", false),
        ("disabled='true'", false),
        ("skipped='1'", false),
        ("executed='false'", false),
        ("enabled='0'", false),
        ("result='suppressed'", false),
    ] {
        let xml = CLOCK.replace("/>", &format!(" {attr}/>"));
        let e = junit_exam(&xml, &portable()).unwrap();
        assert_eq!(e.complete(), expected, "{attr}");
        assert!(e.obligations.iter().any(|r| r.criterion == "test-member"
            && r.required
            && r.reason
                == if expected {
                    "observed_pass"
                } else {
                    "not_executed"
                }
            && r.outcome
                == if expected {
                    Outcome::Pass
                } else {
                    Outcome::Unknown
                }));
    }
    for xml in [
        "<?xml version='1.0'?><?xml version='1.0'?><testsuite/>",
        "<![CDATA[x]]><testsuite/>",
        "<testsuite/><![CDATA[ ]]>",
    ] {
        assert_eq!(
            observations("junit", xml.as_bytes()).unwrap_err().code,
            Code::MalformedInput
        );
    }
}

#[test]
fn passing_clock_does_not_cover_an_unavailable_rust_gate() {
    let mut manifest = portable();
    assert!(junit_exam(CLOCK, &manifest).unwrap().complete());
    assert!(
        !junit_exam(&CLOCK.replace("'clock'", "'another'"), &manifest)
            .unwrap()
            .complete()
    );
    manifest["suites"]
        .as_array_mut()
        .unwrap()
        .push(json!({"suite":"medical-gate-rust","status":"unavailable","cases":[]}));
    let exam = junit_exam(CLOCK, &manifest).unwrap();
    assert!(!exam.complete());
    assert!(exam.obligations.iter().any(|r| r.required
        && r.outcome == Outcome::Unknown
        && r.reason == "suite_not_listed:unavailable"));
    assert!(exam.obligations.iter().any(|r| r.target
        == r#"["medical-clock-c","clock","clock_units_and_floor"]"#
        && r.outcome == Outcome::Pass));
}

#[test]
fn discovery_rejects_duplicate_and_unrecognized_declarations() {
    for field in ["extra", "producer", "suite", "case", "status"] {
        let mut m = portable();
        match field {
            "extra" => m["suites"][0]["cases"][0]["extra"] = json!(true),
            "producer" => m["producer"] = json!(" "),
            "suite" => m["suites"] = json!([m["suites"][0], m["suites"][0]]),
            "case" => {
                m["suites"][0]["cases"] =
                    json!([m["suites"][0]["cases"][0], m["suites"][0]["cases"][0]]);
            }
            _ => m["suites"][0]["status"] = json!("partial"),
        }
        assert_eq!(
            junit_exam(CLOCK, &m).unwrap_err().code,
            Code::MalformedInput
        );
    }
}

#[test]
fn expression_filter_does_not_remove_a_required_member() {
    let m = json!({"rust-suites":{"medical-clock-c":{"status":"listed","testcases":{
        "clock_units_and_floor":{}, "required":{"filter-match":{"status":"mismatch","reason":"expression"}}
    }}}});
    let e = junit_exam(CLOCK, &m).unwrap();
    assert!(!e.complete());
    assert!(
        e.obligations
            .iter()
            .any(|r| r.required && r.reason == "filtered_out" && r.outcome == Outcome::Unknown)
    );
}

fn scan(report: &serde_json::Value, preset: &str) -> ExamResult<Examination> {
    let mut files = Files::from([
        ("scan".into(), serde_json::to_vec(report).unwrap()),
        ("A".into(), vec![0]),
    ]);
    let s = Selection {
        inventory: Some(seal(&mut files)),
        subjects: vec![binding("scan", &files["scan"], "sarif@2.1.0")],
        preset: Some(preset.into()),
        scan_subjects: vec![Bytes::of(key("A"), &files["A"])],
        ..Default::default()
    };
    evaluate(Purpose::Assess, &s, &files)
}

fn sarif_run() -> serde_json::Value {
    json!({"tool":{"driver":{"name":"scan"}},"invocations":[{"executionSuccessful":true}],"results":[]})
}

#[test]
fn review_and_suppression_remain_visible_per_occurrence() {
    let mut report = json!({"version":"2.1.0","runs":[sarif_run()]});
    let finding = json!({"ruleId":"r","message":{"text":"review"},"level":"error","baselineState":"unchanged",
        "suppressions":[{"kind":"external","status":"accepted","justification":"producer statement"}]});
    let results = report["runs"][0]["results"].as_array_mut().unwrap();
    results.extend([finding.clone(), finding]);
    for kind in [
        "fail",
        "pass",
        "review",
        "open",
        "informational",
        "notApplicable",
    ] {
        results.push(json!({"ruleId":"r","kind":kind,"message":{},"level":"note"}));
    }
    let e = scan(&report, "no-error-findings").unwrap();
    for reason in ["review_required", "suppressed_error_unreviewed"] {
        assert_eq!(
            e.obligations
                .iter()
                .filter(|r| r.reason == reason && r.required && r.outcome == Outcome::Unknown)
                .count(),
            2
        );
    }
    let rows = &e.options["reports"][0]["observations"]["runs"][0]["rows"];
    assert_eq!(rows[0]["source"]["kind"], "fail");
    assert_eq!(rows[0]["source"]["baselineState"], "unchanged");
    assert_eq!(rows[1]["source"]["suppressions"][0]["status"], "accepted");
    report["runs"][0]["results"][0]["kind"] = json!("unknown");
    assert_eq!(
        scan(&report, "no-error-findings").unwrap_err().code,
        Code::MalformedInput
    );
}

#[test]
fn an_error_notification_or_failed_sibling_blocks_completion() {
    for invocation in [
        json!({"executionSuccessful":false}),
        json!({"executionSuccessful":true,"toolExecutionNotifications":[{"level":"error"}]}),
        json!({"executionSuccessful":true,"toolConfigurationNotifications":[{"level":"error"}]}),
    ] {
        let mut report = json!({"version":"2.1.0","runs":[sarif_run(),sarif_run()]});
        report["runs"][1]["invocations"][0] = invocation;
        let e = scan(&report, "no-error-findings").unwrap();
        assert!(!e.complete());
        assert!(e.obligations.iter().any(|r| r.required
            && r.reason == "reported_incomplete"
            && r.outcome == Outcome::Unknown));
    }
}

#[test]
fn failed_or_aborted_sarif_invocation_never_earns_pass_under_either_preset() {
    let warning = json!({"ruleId":"r","level":"warning","message":{"text":"warn"}});
    for (invocations, results) in [
        (
            json!([{"executionSuccessful":false}]),
            Some(json!([warning])),
        ),
        (
            json!([{"executionSuccessful":true},{"executionSuccessful":false}]),
            Some(json!([warning])),
        ),
        (
            json!([{"executionSuccessful":true,"toolExecutionNotifications":[{"level":"error"}]}]),
            Some(json!([warning])),
        ),
        (
            json!([{"executionSuccessful":true,"toolConfigurationNotifications":[{"level":"error"}]}]),
            Some(json!([warning])),
        ),
        (json!([{"executionSuccessful":false}]), None),
    ] {
        let mut run = json!({
            "tool":{"driver":{"name":"scan"}},
            "invocations": invocations
        });
        if let Some(res) = results {
            run["results"] = res;
        }
        let report = json!({"version":"2.1.0","runs":[run]});
        for preset in ["no-error-findings", "lint-ratchet"] {
            let mut files = Files::from([
                ("scan".into(), serde_json::to_vec(&report).unwrap()),
                ("A".into(), vec![0]),
            ]);
            let s = Selection {
                inventory: Some(seal(&mut files)),
                subjects: vec![binding("scan", &files["scan"], "sarif@2.1.0")],
                preset: Some(preset.into()),
                scan_subjects: if preset == "no-error-findings" {
                    vec![Bytes::of(key("A"), &files["A"])]
                } else {
                    vec![]
                },
                ..Default::default()
            };
            let e = evaluate(Purpose::Assess, &s, &files).unwrap();
            assert!(!e.complete(), "{preset}");
            assert!(
                e.obligations.iter().any(|r| r.required
                    && r.criterion == "completion"
                    && r.reason == "reported_incomplete"
                    && r.outcome == Outcome::Unknown),
                "{preset}"
            );
            assert!(
                !e.obligations
                    .iter()
                    .any(|r| r.criterion == preset && r.outcome == Outcome::Pass),
                "{preset}"
            );
        }
    }
    let missing_flag = json!({"version":"2.1.0","runs":[{"tool":{"driver":{"name":"scan"}},"invocations":[{}],"results":[]}]});
    assert_eq!(
        observations("sarif@2.1.0", missing_flag.to_string().as_bytes())
            .unwrap_err()
            .code,
        Code::MalformedInput
    );
    let missing_results_on_pass = json!({"version":"2.1.0","runs":[{"tool":{"driver":{"name":"scan"}},"invocations":[{"executionSuccessful":true}]}]});
    assert_eq!(
        observations(
            "sarif@2.1.0",
            missing_results_on_pass.to_string().as_bytes()
        )
        .unwrap_err()
        .code,
        Code::MalformedInput
    );
}

#[test]
fn native_sarif_cannot_supply_a_mapped_location() {
    let mut report = json!({"version":"2.1.0","runs":[sarif_run()]});
    report["runs"][0]["results"] = json!([{"ruleId":"r","message":{},"level":"error",
        "locations":[{"file":{"value":"A"},"physicalLocation":{"artifactLocation":{"uri":"B"}}}]}]);
    let e = scan(&report, "no-error-findings").unwrap();
    assert!(
        e.obligations
            .iter()
            .any(|r| r.criterion == "no-error-findings"
                && r.target == "A"
                && r.outcome == Outcome::Unknown)
    );
}

#[test]
fn empty_lint_population_is_unknown_even_with_an_empty_baseline() {
    for runs in [json!([]), json!([sarif_run()])] {
        let report = json!({"version":"2.1.0","runs":runs});
        let mut files = Files::from([
            ("scan".into(), serde_json::to_vec(&report).unwrap()),
            ("classes".into(), br#"{"classes":[]}"#.to_vec()),
        ]);
        let context = json!({"report":Bytes::of(key("scan"),&files["scan"]),"target":"x","features":[],
            "baseline":[],"items":[],"suppressions":[],"classes":Bytes::of(key("classes"),&files["classes"])});
        files.insert("context".into(), serde_json::to_vec(&context).unwrap());
        let s = Selection {
            inventory: Some(seal(&mut files)),
            subjects: vec![binding("scan", &files["scan"], "sarif@2.1.0")],
            preset: Some("lint-ratchet".into()),
            lint_context: Some(Bytes::of(key("context"), &files["context"])),
            ..Default::default()
        };
        let e = evaluate(Purpose::Assess, &s, &files).unwrap();
        assert!(!e.complete());
        assert!(
            e.obligations
                .iter()
                .any(|r| r.required && r.reason == "empty_run" && r.outcome == Outcome::Unknown)
        );
    }
}

#[test]
fn bound_map_fields_preserve_execution_and_review_markers() {
    let source = br#"{"rows":[{"suite":"s","name":"n","outcome":"passed","status":"notrun","kind":"review","level":"note","state":"new"}]}"#;
    for (reader, fields) in [
        (
            "junit",
            "suite='suite:string'\ncase='name:string'\noutcome='outcome:string'\nstatus='status:string'",
        ),
        (
            "sarif@2.1.0",
            "rule='name:string'\nkind='kind:string'\nlevel='level:string'\nbaselineState='state:string'",
        ),
    ] {
        let map = format!("source='json'\ndialect='{reader}'\nrows='$.rows'\n[fields]\n{fields}\n");
        let files = Files::from([
            ("raw".into(), source.to_vec()),
            ("map".into(), map.as_bytes().to_vec()),
        ]);
        let result = tool_report::read(
            reader,
            &Bytes::of(key("raw"), source),
            Some(&Bytes::of(key("map"), map.as_bytes())),
            &set(&files),
            &Limits::default(),
        )
        .unwrap();
        let row = &result.runs[0].rows[0];
        if reader == "junit" {
            assert_eq!(row.outcomes, ["not_executed"]);
        } else {
            assert_eq!(row.source["kind"], "review");
            assert_eq!(row.source["baselineState"], "new");
        }
    }
}

#[test]
fn mapped_sarif_aborted_invocation_never_earns_pass() {
    let mapping = concat!(
        "source='sarif@2.1.0'\n",
        "dialect='sarif@2.1.0'\n",
        "rows='$.results'\n",
        "completion='$.properties.complete:boolean'\n",
        "completed_subjects='$.runs[*].artifacts[*].location.uri:string'\n",
        "[fields]\n",
        "rule='ruleId:string'\n",
        "level='level:string'\n",
    );
    let eval_mapped = |report: &serde_json::Value, preset: &str| {
        let mut files = Files::from([
            ("scan.sarif".into(), serde_json::to_vec(report).unwrap()),
            ("map.toml".into(), mapping.as_bytes().to_vec()),
            ("A".into(), vec![0]),
        ]);
        let s = Selection {
            inventory: Some(seal(&mut files)),
            subjects: vec![binding("scan.sarif", &files["scan.sarif"], "sarif@2.1.0")],
            mapping: Some(Bytes::of(key("map.toml"), &files["map.toml"])),
            preset: Some(preset.into()),
            scan_subjects: if preset == "no-error-findings" {
                vec![Bytes::of(key("A"), &files["A"])]
            } else {
                vec![]
            },
            ..Default::default()
        };
        evaluate(Purpose::Assess, &s, &files).unwrap()
    };

    // Control: successful SARIF invocation with empty results passes no-error-findings.
    let mut clean_run = sarif_run();
    clean_run["artifacts"] = json!([{"location": {"uri": "A"}}]);
    let clean = json!({"version":"2.1.0","properties":{"complete":true},"runs":[clean_run]});
    assert!(eval_mapped(&clean, "no-error-findings").complete());

    // Failed executionSuccessful (single or sibling run) or error notification blocks Pass
    // even when results is empty and the mapping itself selects a true completion flag.
    for runs in [
        json!([{
            "tool": {"driver": {"name": "scan"}},
            "invocations": [{"executionSuccessful": false}],
            "artifacts": [{"location": {"uri": "A"}}],
            "results": []
        }]),
        json!([
            {
                "tool": {"driver": {"name": "scan"}},
                "invocations": [{"executionSuccessful": true}],
                "artifacts": [{"location": {"uri": "A"}}],
                "results": []
            },
            {
                "tool": {"driver": {"name": "scan"}},
                "invocations": [{"executionSuccessful": false}],
                "artifacts": [],
                "results": []
            }
        ]),
        json!([{
            "tool": {"driver": {"name": "scan"}},
            "invocations": [{"executionSuccessful": true, "toolExecutionNotifications": [{"level": "error"}]}],
            "artifacts": [{"location": {"uri": "A"}}],
            "results": []
        }]),
    ] {
        let aborted = json!({"version": "2.1.0", "properties": {"complete": true}, "runs": runs});
        for preset in ["no-error-findings", "lint-ratchet"] {
            let e = eval_mapped(&aborted, preset);
            assert!(!e.complete(), "{preset}");
            assert!(
                e.obligations.iter().any(|r| {
                    r.required
                        && r.criterion == "completion"
                        && r.reason == "reported_incomplete"
                        && r.outcome == Outcome::Unknown
                }),
                "{preset}"
            );
            assert!(
                !e.obligations
                    .iter()
                    .any(|r| r.criterion == preset && r.outcome == Outcome::Pass),
                "{preset}"
            );
        }
    }
}

/// Verifies: AC-14-2
#[test]
fn verification_mappers_preserve_scope_locations_and_unverified_properties() {
    let ctest = br#"<Site><Testing><TestList><Test>ok</Test><Test>lost</Test></TestList><Test Status="passed"><Name>ok</Name></Test><Test Status="notrun"><Name>skip</Name></Test></Testing></Site>"#;
    let cpp = br#"<results version="2"><errors><error id="bounds" severity="error" msg="index"><location file="a.cc" line="2"/></error></errors></results>"#;
    let tidy = b"a.cc:2:1: error: index [bounds]";
    let cbmc = br#"{"properties":[{"property":"p","status":"UNKNOWN"}],"cProverStatus":"SUCCESS"}"#;
    let kani =
        br#"{"checks":[{"property":"p","status":"UNDETERMINED"}],"verification":"SUCCESSFUL"}"#;
    for (reader, body) in [
        ("ctest-xml", ctest.as_slice()),
        ("cppcheck-xml", cpp),
        ("clang-tidy", tidy),
        ("cbmc-json", cbmc),
        ("kani-json", kani),
    ] {
        let f = Files::from([
            ("report".into(), body.to_vec()),
            ("a.cc".into(), b"\nint i;".to_vec()),
        ]);
        let mut s = Selection {
            subjects: vec![binding("report", body, reader)],
            ..Default::default()
        };
        let report = evaluate(Purpose::Report, &s, &f).unwrap();
        assert!(
            report
                .readers
                .iter()
                .any(|r| r.build == "regen-formats@2.2.0")
        );
        let run = &report.options["reports"][0]["observations"]["runs"][0];
        let row = &run["rows"][0];
        if reader == "ctest-xml" {
            assert_eq!(run["completed_subjects"], json!(["ok"]));
            assert_eq!(run["omissions"], json!(["lost", "skip"]));
            assert_eq!(run["completion"], false);
            s.preset = Some("required-tests-passed".into());
        } else {
            if reader.ends_with("-json") {
                assert_eq!(run["completion"], false);
                assert_eq!(run["omissions"], json!(["p"]));
                assert_eq!(row["source"]["kind"], "review");
            } else {
                assert!(run["completion"].is_null());
                assert_eq!(row["locations"][0]["file"]["value"], "a.cc");
                assert_eq!(row["outcomes"], json!(["error"]));
            }
            s.scan_subjects.push(Bytes::of(key("a.cc"), &f["a.cc"]));
            s.preset = Some("lint-ratchet".into());
            assert!(!evaluate(Purpose::Assess, &s, &f).unwrap().complete());
            s.preset = Some("no-error-findings".into());
        }
        let assessment = evaluate(Purpose::Assess, &s, &f).unwrap();
        assert!(!assessment.complete());
        if matches!(reader, "clang-tidy" | "cppcheck-xml") {
            assert!(
                assessment
                    .obligations
                    .iter()
                    .any(|o| o.target == "a.cc" && o.outcome == Outcome::Fail)
            );
        }
        let r = observations(reader, b"broken input").unwrap_err();
        assert!(r.pointer.starts_with("/mapping/"), "{r:?}");
    }
}
