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
