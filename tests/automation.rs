#![expect(
    clippy::indexing_slicing,
    clippy::needless_pass_by_value,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
mod support;
use critx_cert::*;
use serde_json::{Value, json};
use support::*;
fn assess(
    path: &str,
    body: &[u8],
    criteria: Value,
    metrics: Value,
    change: bool,
) -> ExamResult<Examination> {
    let mut files = Files::from([
        (
            "profile.json".into(),
            include_bytes!("fixtures/lifecycle/profile.json").to_vec(),
        ),
        (path.into(), body.to_vec()),
    ]);
    let p = json!({"format":"critx-cert-policy/1","release":"Hephaestus","metrics":metrics,"criteria":criteria});
    files.insert("policy.json".into(), serde_json::to_vec(&p).unwrap());
    let s = Selection {
        inventory: Some(seal(&mut files)),
        policy: Some(binding(
            "policy.json",
            &files["policy.json"],
            "critx-cert-policy/1",
        )),
        subjects: vec![binding(
            "profile.json",
            &files["profile.json"],
            critx_protocol::Profile::FORMAT,
        )],
        ..Default::default()
    };
    if change {
        files.insert(path.into(), b"changed".to_vec());
    }
    evaluate(Purpose::Assess, &s, &files)
}
const MEASUREMENT: &[u8] =
    include_bytes!("../examples/score-exchange/delivery/after/receive-metrics.json");
const METRICS: &str = "regen.transformation-metrics/2";
const TRACE: &str = "regen.element-trace/2";
const SET: &str = "regen.transformation-metrics-set/2";
const RETURN_TRACE: &[u8] =
    include_bytes!("../examples/score-exchange/delivery/after/receive-trace.json");

fn report(body: &[u8], reader: &str) -> Examination {
    let files = Files::from([("product.json".into(), body.to_vec())]);
    let selection = Selection {
        subjects: vec![binding("product.json", body, reader)],
        ..Default::default()
    };
    evaluate(Purpose::Report, &selection, &files).unwrap()
}

#[test]
fn product_reader_checks_revision_and_scope_before_policy_uses_counts() {
    let mut product: Value = serde_json::from_slice(MEASUREMENT).unwrap();
    let policy = json!({
        "format":"critx-cert-policy/1","release":"Hephaestus",
        "metrics":{"total":{"source":"artifact","artifact_id":"product.json","pointer":"/metrics/0/of"}},
        "criteria":[
            {"id":"valid","check":"artifact_valid","artifact_id":"product.json"},
            {"id":"coverage","check":"declared_field_equals","artifact_id":"product.json",
             "pointer":"/metrics/0/id","expected":"coverage.typed_values"},
            {"id":"population","check":"metric","expression":{"metric":"total","op":"eq","value":{"literal":308}}}
        ]
    });
    let mut files = Files::from([
        ("product.json".into(), MEASUREMENT.to_vec()),
        ("policy.json".into(), serde_json::to_vec(&policy).unwrap()),
    ]);
    for admitted in [true, false] {
        if !admitted {
            product["implementation"] = Value::Null;
            files.insert("product.json".into(), serde_json::to_vec(&product).unwrap());
        }
        let selection = Selection {
            inventory: Some(seal(&mut files)),
            subjects: vec![binding("product.json", &files["product.json"], METRICS)],
            policy: Some(binding(
                "policy.json",
                &files["policy.json"],
                "critx-cert-policy/1",
            )),
            ..Default::default()
        };
        let exam = evaluate(Purpose::Assess, &selection, &files).unwrap();
        assert_eq!(exam.options["metrics"]["total"]["available"], admitted);
        assert_eq!(exam.complete(), admitted);
    }
}

#[test]
fn assess_uses_the_selected_trace_reader_even_with_a_yaml_suffix() {
    for key in ["receive-trace.json", "receive-trace.yaml"] {
        let policy = json!({
            "format":"critx-cert-policy/1","release":"Hephaestus",
            "metrics":{"total":{"source":"artifact","artifact_id":key,"pointer":"/steps/0/scope/measured"}},
            "criteria":[
                {"id":"valid","check":"artifact_valid","artifact_id":key},
                {"id":"last","check":"declared_field_equals","artifact_id":key,
                 "pointer":"/layers/0/elements/307/address","expected":"/documents/0/reqif/last-change"},
                {"id":"population","check":"metric","expression":{"metric":"total","op":"eq","value":{"literal":308}}}
            ]
        });
        let mut files = Files::from([
            (key.into(), RETURN_TRACE.to_vec()),
            ("policy.json".into(), serde_json::to_vec(&policy).unwrap()),
        ]);
        let selection = Selection {
            inventory: Some(seal(&mut files)),
            subjects: vec![binding(key, RETURN_TRACE, TRACE)],
            policy: Some(binding(
                "policy.json",
                &files["policy.json"],
                "critx-cert-policy/1",
            )),
            ..Default::default()
        };
        let exam = evaluate(Purpose::Assess, &selection, &files).unwrap();
        assert_eq!(exam.options["metrics"]["total"]["value"], 308);
        assert!(exam.complete(), "{:?}", exam.obligations);
    }
}

#[test]
fn mixed_products_cannot_pass_as_a_measurement_set() {
    let record: Value = serde_json::from_slice(MEASUREMENT).unwrap();
    let mut set = json!({
        "format":SET,"title":"Return",
        "population":{"cases":1,"completed":1,"refused":0,"invalid":0,"failed":0,
                      "held":0,"missing":0,"manifest_sha256":"0".repeat(64)},
        "members":[{"id":"convert","label":"Convert","disposition":"completed",
                    "record_sha256":regen_core::sha256(MEASUREMENT)}],
        "records":[record],"adapters":[{"id":"table","source":"a","target":"b",
            "table":{"rules":0,"sha256":null,"held_by":[]},"metrics":[],"rules":[]}],"metrics":[]
    });
    let check = |value: &Value| report(&serde_json::to_vec(value).unwrap(), SET).complete();
    assert!(check(&set));
    assert!(!report(MEASUREMENT, SET).complete());
    let retained = json!({"id":"size.record_bytes","question":"efficiency","form":"count",
        "value":1,"unit":"bytes","basis":"observation","scope":"input","checked_by":"host"});
    for pointer in ["/metrics", "/members/0/headline", "/adapters/0/metrics"] {
        let mut changed = set.clone();
        changed["members"][0]["headline"] = json!([]);
        *changed.pointer_mut(pointer).unwrap() = json!([retained]);
        assert!(!check(&changed), "{pointer}");
    }
    for (pointer, value) in [
        ("/population/cases", json!(2)),
        ("/population/completed", json!(0)),
        ("/members/0/disposition", json!("unsupported")),
        ("/members/0/record_sha256", json!("0".repeat(64))),
        ("/members/0/label", json!("Other")),
        ("/members/0/id", json!("other")),
        ("/adapters/0/table/rules", json!(1)),
    ] {
        let mut changed = set.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        assert!(!check(&changed), "{pointer}");
    }
    let mut held = set.clone();
    held["population"]["completed"] = json!(0);
    held["population"]["held"] = json!(1);
    assert!(check(&held));
    for (field, invalid) in [
        ("format", json!("regen.transformation-metrics/1")),
        ("timing", Value::Null),
        ("metrics", json!([])),
    ] {
        let mut changed = set.clone();
        changed["records"][0][field] = invalid;
        assert!(!check(&changed));
    }
    set["records"][0]["metrics"][0]["id"] = json!("size.record_bytes");
    assert!(!check(&set));
}

#[test]
fn missing_cases_count_toward_the_set_bound() {
    let member =
        json!({"label":"Missing","disposition":"dependency_incomplete","record_sha256":null});
    let mut members = Vec::new();
    for i in 0..257 {
        let mut item = member.clone();
        item["id"] = json!(format!("case-{i}"));
        members.push(item);
        let count = members.len();
        if count >= 255 {
            let set = json!({
                "format":SET,"title":"Missing cases","members":members,"metrics":[],"adapters":[],
                "population":{"cases":count,"completed":0,"refused":0,"invalid":0,
                    "failed":0,"held":0,"missing":count,"manifest_sha256":"0".repeat(64)}
            });
            assert_eq!(
                report(&serde_json::to_vec(&set).unwrap(), SET).complete(),
                count <= 256
            );
        }
    }
}

#[test]
fn sampled_bundles_count_toward_totals_but_not_listed_links() {
    let mut trace: Value = serde_json::from_slice(RETURN_TRACE).unwrap();
    let link = trace["steps"][0]["links"].as_array_mut().unwrap().remove(1);
    let index = |field: &str| usize::try_from(link[field].as_u64().unwrap()).unwrap();
    let source = &trace["layers"][0]["elements"][index("from")];
    let target = &trace["layers"][1]["elements"][index("to")];
    trace["steps"][0]["bundles"] = json!([{"from_group":source["group"],"to_group":target["group"],
        "count":1,"rule":link["rule"]}]);
    trace["listing"]["links_listed"] = json!(103);
    trace["listing"]["method"] = json!("first_per_group_and_rule");
    trace["listing"]["mode"] = json!("sampled");
    let check = |v: &Value| report(&serde_json::to_vec(v).unwrap(), TRACE).complete();
    assert!(!check(&trace));
    trace["listing"]["per_stratum"] = json!(1);
    assert!(check(&trace));
    trace["listing"]["mode"] = json!("complete");
    assert!(!check(&trace));
    trace["listing"]["mode"] = json!("sampled");
    trace["steps"][0]["bundles"][0]["count"] = json!(2);
    assert!(!check(&trace));
}

#[test]
fn only_side_inputs_may_share_the_target_rank() {
    let mut trace: Value = serde_json::from_slice(RETURN_TRACE).unwrap();
    trace["layers"][0]["rank"] = trace["layers"][1]["rank"].clone();
    assert!(!report(&serde_json::to_vec(&trace).unwrap(), TRACE).complete());
    trace["layers"][0]["role"] = json!("side_input");
    assert!(report(&serde_json::to_vec(&trace).unwrap(), TRACE).complete());
}

#[test]
fn rejects_contradictory_metric_forms_anchors_and_dispositions() {
    let mut value: Value = serde_json::from_slice(MEASUREMENT).unwrap();
    let check = |v: &Value| report(&serde_json::to_vec(v).unwrap(), METRICS).complete();
    for (pointer, invalid) in [
        ("/metrics/0/value", json!(309)),
        ("/metrics/0/anchor/step", json!("elsewhere")),
        ("/metrics/0/form", json!("verdict")),
        ("/metrics/0/form", json!("grade")),
        ("/metrics/1/id", json!("coverage.typed_values")),
        ("/rules/0/index", json!(1)),
        ("/disposition", json!("unsupported")),
        ("/output/id", json!("input")),
        ("/kinds/0/total", json!(0)),
    ] {
        let mut changed = value.clone();
        *changed.pointer_mut(pointer).unwrap() = invalid;
        assert!(!check(&changed), "{pointer}");
    }
    let m = &mut value["metrics"][0];
    m["value"] = json!(0);
    m["of"] = json!(0);
    assert!(!check(&value));
    value["metrics"][0]["state"] = json!("not_applicable");
    assert!(check(&value));
    value["metrics"][0]["anchor"]["rule"] = json!(64);
    assert!(!check(&value));
    value["metrics"][0]["anchor"]["rule"] = json!(63);
    value["metrics"][0]["state"] = json!("unsupported");
    value["metrics"][0]["of"] = json!(1);
    assert!(!check(&value));
    value["metrics"][0]["reason"] = json!("no comparator");
    assert!(check(&value));
}

#[test]
fn trace_links_spans_roles_and_totals_must_agree() {
    let trace: Value = serde_json::from_slice(RETURN_TRACE).unwrap();
    for (pointer, value) in [
        ("/layers/0/elements/0/span/end", json!(13976)),
        ("/layers/0/elements/0/group", json!(1023)),
        ("/layers/0/groups/0/parent", json!(1)),
        ("/layers/0/totals/listed", json!(307)),
        ("/layers/1/rank", json!(0)),
        ("/layers/1/id", json!("input")),
        ("/steps/0/sources/0", json!("absent")),
        ("/steps/0/links/0/from", json!(308)),
        ("/steps/0/links/0/to", json!(104)),
        ("/steps/0/links/0/rule", json!(47)),
        ("/steps/0/ends/0/rule", json!(0)),
        ("/steps/0/ends/0/element", json!(308)),
        ("/steps/0/rules/0/count", json!(2)),
        ("/steps/0/scope/outside", json!(1)),
        ("/steps/0/totals/carried", json!(103)),
        ("/steps/0/totals/ended", json!(204)),
        ("/steps/0/totals/started", json!(0)),
        ("/listing/links_total", json!(103)),
        (
            "/steps/0/evidence",
            json!([{"id":"raw","role":"provenance","bytes":0,"sha256":"0".repeat(64)}]),
        ),
    ] {
        let mut changed = trace.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        assert!(
            !report(&serde_json::to_vec(&changed).unwrap(), TRACE).complete(),
            "{pointer}"
        );
    }
}

fn bounded_report(body: &[u8], reader: &str, limits: &Limits) -> ExamResult<Examination> {
    let mut views = BindingViews::default();
    views.sets.insert(
        ViewId::Delivery,
        ArtifactSet::new(
            &[SealedArtifact {
                key: "product",
                bytes: body,
            }],
            limits.artifacts,
        )?,
    );
    examine(
        Purpose::Report,
        &Selection {
            subjects: vec![binding("product", body, reader)],
            ..Default::default()
        },
        views,
        limits,
    )
}

#[test]
fn measurement_json_limits_are_inclusive_and_trace_ceiling_is_fixed() {
    // Root at depth 0; six key/value pairs, eight population fields,
    // one member with four fields: 13 + 16 + 9 nodes including keys.
    let set = serde_json::to_vec(&json!({
        "format":SET,"title":"Absent",
        "population":{"cases":1,"completed":0,"refused":0,"invalid":0,
            "failed":0,"held":0,"missing":1,"manifest_sha256":"0".repeat(64)},
        "members":[{"id":"missing","label":"Absent","disposition":"dependency_incomplete","record_sha256":null}],
        "adapters":[],"metrics":[]
    })).unwrap();
    let mut limits = Limits::default();
    for adjustment in [-1, 0, 1] {
        for field in ["bytes", "depth", "nodes", "string", "entries"] {
            limits.json = critx_wire::JsonLimits::default();
            let (limit, needed): (&mut usize, usize) = match field {
                "bytes" => (&mut limits.json.max_bytes, set.len()),
                "depth" => (&mut limits.json.max_depth, 3),
                "nodes" => (&mut limits.json.max_nodes, 38),
                "string" => (&mut limits.json.max_string_bytes, 64),
                _ => (&mut limits.json.max_container_entries, 8),
            };
            *limit = needed.checked_add_signed(adjustment).unwrap();
            let result = bounded_report(&set, SET, &limits);
            if adjustment < 0 {
                assert_eq!(result.unwrap_err().code, Code::Limit, "{field}");
            } else {
                assert!(result.unwrap().complete(), "{field}");
            }
        }
    }
    let mut trace = RETURN_TRACE.to_vec();
    for ceiling in [RETURN_TRACE.len() + 1, 4 << 20] {
        limits.json = critx_wire::JsonLimits::default();
        limits.json.max_bytes = if ceiling == 4 << 20 { 8 << 20 } else { ceiling };
        for size in [ceiling - 1, ceiling, ceiling + 1] {
            trace.resize(size, b' ');
            let result = bounded_report(&trace, TRACE, &limits);
            if size > ceiling {
                assert_eq!(result.unwrap_err().code, Code::Limit);
            } else {
                assert!(result.unwrap().complete());
            }
        }
    }
}

fn valid() -> Value {
    json!({"id":"valid","check":"artifact_valid","artifact_id":"profile.json"})
}
#[test]
fn supplied_metric_documents_and_pointer_distinctions() {
    for (path, body) in [
        (
            "data.JSON",
            br#"{"x":null,"n":9007199254740993,"a":[42]}"#.as_slice(),
        ),
        (
            "data.yaml",
            b"x: null\nn: 9007199254740993\na: [42]\n".as_slice(),
        ),
    ] {
        let mut c = vec![valid()];
        for (id, ptr, value) in [
            ("null", "/x", Value::Null),
            ("absent", "/nothing", Value::Null),
            ("signed", "/a/+0", json!(42)),
            ("int", "/n", json!(9_007_199_254_740_993_u64)),
        ] {
            c.push(json!({"id":id,"check":"binding_field_equals","path":path,"pointer":ptr,"expected":value}));
        }
        let r = assess(path, body, json!(c), json!({}), false).unwrap();
        for (id, o) in [
            ("null", Outcome::Pass),
            ("int", Outcome::Pass),
            ("absent", Outcome::Fail),
            ("signed", Outcome::Fail),
        ] {
            assert_eq!(
                r.obligations
                    .iter()
                    .find(|r| r.criterion == id)
                    .unwrap()
                    .outcome,
                o
            );
        }
    }
}
#[test]
fn no_logic_can_hide_unavailable_metric_or_binding_mismatch() {
    let yes = json!({"metric":"cert.artifacts.valid","op":"eq","value":{"literal":1}});
    let x = json!({"metric":"x","op":"eq","value":{"literal":null}});
    for changed in [false, true] {
        let c = json!([valid(),{"id":"one","check":"metric","expression":{"any":[yes,x]}}]);
        let r = assess(
            "d.json",
            b"{}",
            c,
            json!({"x":{"source":"binding","path":"d.json","pointer":"/v"}}),
            changed,
        )
        .unwrap();
        assert!(!r.complete());
        assert_eq!(
            r.obligations
                .iter()
                .find(|r| r.criterion == "one")
                .unwrap()
                .outcome,
            Outcome::Fail
        );
    }
}
#[test]
fn all_native_roots_remain_in_policy_denominator() {
    let c = json!([{"id":"one","check":"metric","expression":{"metric":"cert.artifacts.valid","op":"eq","value":{"literal":1}}}]);
    let r = assess("d.json", b"{}", c, json!({}), false).unwrap();
    assert_eq!(
        r.options["metrics"]["cert.artifacts.valid"],
        json!({"available":true,"value":1,"source":"inventory","denominator":3})
    );
    assert!(
        r.obligations
            .iter()
            .any(|o| o.criterion == "one" && o.reason.contains("\"cert.artifacts.valid\":1"))
    );
    assert!(
        r.obligations
            .iter()
            .any(|r| r.criterion == "policy-coverage" && r.outcome == Outcome::Unknown)
    );
}
#[test]
fn incomplete_policy_or_invalid_documents_do_not_pass() {
    for (path, body) in [
        ("bad.json", b"{".as_slice()),
        (
            "bad.yaml",
            b"outer:\n  \"1\": approved\n  1: rejected\n".as_slice(),
        ),
    ] {
        let c = json!([valid(),{"id":"one","check":"binding_field_equals","path":path,"pointer":"/outer/1","expected":"approved"}]);
        assert!(!assess(path, body, c, json!({}), false).unwrap().complete());
    }
    assert!(
        assess(
            "ok.json",
            b"{}",
            json!([valid()]),
            json!({"x":{"source":"binding","path":"elsewhere","pointer":""}}),
            false
        )
        .is_err()
    );
}

#[test]
fn missing_required_body_is_named_without_an_invented_digest() {
    let r = assess(
        "d.json",
        b"{}",
        json!([valid(),{"id":"other","check":"binding_matches","path":"absent.json"}]),
        json!({}),
        false,
    )
    .unwrap();
    let row = r
        .obligations
        .iter()
        .find(|o| o.criterion == "other")
        .unwrap();
    assert_eq!(row.target, "absent.json");
    assert_eq!(row.outcome, Outcome::Unknown);
    assert!(row.evidence.iter().all(|e| e.key.as_str() != "absent.json"));
}
