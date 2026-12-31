#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: malformed fixtures and missing obligations must fail these checks."
)]
mod support;
use critx_cert::*;
use critx_protocol::equivalence::INSTRUMENTATION_EQUIVALENCE_FORMAT as EQUIVALENCE;
use critx_protocol::measurement::TARGET_MEASUREMENT_FORMAT as MEASUREMENT;
use serde_json::{Value, json};
use std::path::Path;
use support::*;

struct Package {
    files: Files,
    record: Value,
    reader: &'static str,
}

impl Package {
    fn new(name: &str, reader: &'static str) -> Self {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("examples")
            .join(name);
        let files = example_files(&dir);
        let record =
            serde_json::from_slice(&std::fs::read(dir.join(format!("{name}.json"))).unwrap())
                .unwrap();
        Self {
            files,
            record,
            reader,
        }
    }

    fn measurement() -> Self {
        Self::new("target-measurement", MEASUREMENT)
    }

    fn equivalence() -> Self {
        Self::new("instrumentation-equivalence", EQUIVALENCE)
    }

    fn trace(&mut self, field: &str, change: impl FnOnce(&mut Vec<Value>)) {
        let name = self.record.pointer(field).unwrap()["key"].as_str().unwrap();
        let mut rows: Vec<Value> = std::str::from_utf8(&self.files[name])
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        change(&mut rows);
        self.replace(
            field,
            rows.iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n")
                .into_bytes(),
        );
    }

    fn replace(&mut self, field: &str, bytes: Vec<u8>) {
        let pin = self.record.pointer_mut(field).unwrap();
        let name = pin["key"].as_str().unwrap().to_owned();
        *pin = json!(Bytes::of(key(&name), &bytes));
        self.files.insert(name, bytes);
        self.record["inventory"] = json!(seal(&mut self.files));
    }

    fn select(&self) -> (Selection, Files) {
        let mut files = self.files.clone();
        let body = serde_json::to_vec(&self.record).unwrap();
        let s = Selection {
            subjects: vec![binding("record.json", &body, self.reader)],
            inventory: Some(binding(
                "inventory.json",
                &files["inventory.json"],
                critx_wire::INVENTORY_FORMAT,
            )),
            ..Default::default()
        };
        files.insert("record.json".into(), body);
        (s, files)
    }

    fn verify(&self) -> ExamResult<Examination> {
        let (s, files) = self.select();
        evaluate(Purpose::Verify, &s, &files)
    }
}

fn check(out: &Examination, criterion: &str, status: Outcome, reason: &str) {
    assert!(
        out.obligations.iter().any(|r| r.required
            && r.criterion == criterion
            && r.outcome == status
            && r.reason == reason),
        "{criterion} {reason}: {:?}",
        out.obligations
    );
    if status != Outcome::Pass {
        assert!(!out.complete());
    }
}

fn check_selections(selection: &Selection, files: &Files) {
    for purpose in [Purpose::Verify, Purpose::Analyze, Purpose::Validate] {
        let out = evaluate(purpose, selection, files).unwrap();
        assert!(out.complete(), "{out:?}");
        assert_eq!(
            Examination::decode(&out.canonical_bytes().unwrap(), &Limits::default()).unwrap(),
            out
        );
        let mut standalone = Selection {
            subjects: selection.subjects.clone(),
            ..Default::default()
        };
        assert_eq!(
            evaluate(purpose, &standalone, files).unwrap_err().pointer,
            "/inventory"
        );
        standalone.inventory.clone_from(&selection.inventory);
        standalone.discovery.push(raw(&selection.subjects[0]));
        assert!(evaluate(purpose, &standalone, files).is_err());
        #[cfg(feature = "db-snapshots")]
        {
            standalone.discovery.clear();
            standalone.database = Some(database::Selection {
                snapshot: "snap".into(),
                schema: "schema".into(),
                policy: "policy".into(),
                tables: vec![],
            });
            assert_eq!(
                evaluate(purpose, &standalone, files).unwrap_err().pointer,
                "/database"
            );
        }
    }
}

/// Verifies: AC-14-5, AC-14-6
#[test]
fn observation_selection_binds_both_inventories() {
    for mut package in [Package::measurement(), Package::equivalence()] {
        let reader = json!(package.reader);
        let cap = capabilities::record();
        for purpose in ["verify", "analyze", "validate", "report", "assess"] {
            assert!(
                cap["purposes"][purpose]
                    .as_array()
                    .unwrap()
                    .contains(&reader)
            );
        }
        assert!(cap["validate_native"].as_array().unwrap().contains(&reader));
        let (mut selection, mut files) = package.select();
        check_selections(&selection, &files);
        let policy = json!({"format":"critx-cert-policy/1","release":"Hephaestus",
            "criteria":[{"id":"shape","check":"artifact_valid","artifact_id":"record.json"}]});
        files.insert("policy.json".into(), serde_json::to_vec(&policy).unwrap());
        let outer = |files: &Files| {
            let entries: Vec<_> = files
                .iter()
                .filter(|(k, _)| *k != "outer.json")
                .map(|(k, b)| Bytes::of(key(k), b))
                .collect();
            critx_wire::inventory_bytes(&entries, &Limits::default()).unwrap()
        };
        files.insert("outer.json".into(), outer(&files));
        selection.inventory = Some(binding(
            "outer.json",
            &files["outer.json"],
            critx_wire::INVENTORY_FORMAT,
        ));
        assert!(
            evaluate(Purpose::Verify, &selection, &files)
                .unwrap()
                .complete()
        );
        for purpose in [Purpose::Report, Purpose::Assess] {
            if purpose == Purpose::Assess {
                selection.policy = Some(binding(
                    "policy.json",
                    &files["policy.json"],
                    "critx-cert-policy/1",
                ));
            }
            let out = evaluate(purpose, &selection, &files).unwrap();
            assert!(out.complete());
            check(&out, "native", Outcome::Pass, "typed structure");
        }
        // Re-seal the package, including an inner inventory missing an original.
        let (key, source) = package.files.pop_first().unwrap();
        package.record["inventory"] = json!(seal(&mut package.files));
        package.files.insert(key, source);
        let (mut invalid, mut changed) = package.select();
        changed.insert("outer.json".into(), outer(&changed));
        invalid.inventory = Some(binding(
            "outer.json",
            &changed["outer.json"],
            critx_wire::INVENTORY_FORMAT,
        ));
        let error = evaluate(Purpose::Verify, &invalid, &changed).unwrap_err();
        assert_eq!(
            (error.code, error.pointer.as_str()),
            (Code::BindingMismatch, "/inventory")
        );
        package.record["inventory"]["byte_len"] = json!(0);
        assert_eq!(package.verify().unwrap_err().code, Code::BindingMismatch);
    }
}

/// Verifies: AC-14-5
#[test]
fn channel_limits_and_target_credit_are_separate() {
    let mut p = Package::measurement();
    let pass = p.verify().unwrap();
    assert!(pass.complete());
    check(&pass, "measurement-stream", Outcome::Pass, "sample_count:6");
    assert_eq!(
        pass.options["target_measurement"]["channels"]["clock-skew"],
        json!({"count":6, "min":-350, "max":50, "unit":"us", "scale":100, "requirement_ids":["CLOCK-01"]})
    );
    p.record["required_environment"] = json!("hil_bench");
    let sil = p.verify().unwrap();
    check(
        &sil,
        "measurement-environment",
        Outcome::Unknown,
        "target_environment_unobserved:observed=sil_simulation,required=hil_bench",
    );
    assert_eq!(
        sil.obligations
            .iter()
            .filter(|r| r.outcome != Outcome::Pass)
            .count(),
        1
    );
    p.record["environment"] = json!("embedded_target");
    assert!(p.verify().unwrap().complete());
    p.record["channels"][0]["min_value"] = json!(-349);
    p.record["channels"][1]["min_samples"] = json!(7);
    let fail = p.verify().unwrap();
    check(
        &fail,
        "measurement-channel",
        Outcome::Fail,
        "budget_exceeded:-350..50",
    );
    check(
        &fail,
        "measurement-channel",
        Outcome::Fail,
        "insufficient_samples:6/7",
    );
    p.record["authority"]["target_qualified"] = json!(true);
    assert!(p.verify().is_err());
}

/// Verifies: AC-14-5
#[test]
fn csv_records_require_unique_columns_and_ordered_counters() {
    let mut p = Package::measurement();
    p.record["channels"][0]["min_samples"] = json!(2);
    p.record["channels"][1]["min_samples"] = json!(2);
    let header = "sequence,timestamp_us,skew_us,age_us";
    let quoted = format!(
        "{header},note\r\n1,-1,\"-4.00\",0,\"a,\"\"b\"\"\r\nc\"\r\n18446744073709551615,-1,4,2000,d"
    );
    p.replace("/samples/source", quoted.into_bytes());
    assert!(p.verify().unwrap().complete());
    for (stream, why) in [
        (
            format!("{header},skew_us\n1,0,0,1,1"),
            "malformed_sample_row",
        ),
        (
            "sequence,timestamp_us,skew_us\n1,0,0".into(),
            "malformed_sample_row",
        ),
        (format!("{header}\n1,0,0"), "malformed_sample_row"),
        (format!("{header}\n1,0,0,1,9"), "malformed_sample_row"),
        (
            format!("{header}\n18446744073709551616,0,0,1"),
            "malformed_sample_row",
        ),
        (
            format!("{header}\n1,0,0,1\n1,1,0,1"),
            "non_monotonic_sequence",
        ),
        (
            format!("{header}\n1,0,0,1\n2,-1,0,1"),
            "non_monotonic_timestamp",
        ),
    ] {
        p.replace("/samples/source", stream.into_bytes());
        check(
            &p.verify().unwrap(),
            "measurement-stream",
            Outcome::Fail,
            why,
        );
    }
    for file in ["gate.img", "restart.json", "frames.csv"] {
        let original = p.files.remove(file).unwrap();
        let out = p.verify().unwrap();
        check(
            &out,
            "measurement-provenance",
            Outcome::Fail,
            &format!("missing_or_mismatched_binding:{file}"),
        );
        p.files.insert(file.into(), original);
    }
}

/// Verifies: AC-14-5
#[test]
fn jsonl_preserves_decimal_lexemes() {
    let mut p = Package::measurement();
    p.record["samples"]["stream_format"] = json!("jsonl");
    p.record["channels"].as_array_mut().unwrap().truncate(1);
    let channel = &mut p.record["channels"][0];
    channel["min_samples"] = json!(1);
    channel["max_value"] = json!(9_007_199_254_740_992_i64);
    let row = |v| format!(r#"{{"sequence":3,"timestamp_us":9,"skew_us":{v}}}"#);
    p.replace("/samples/source", row("90071992547409.92").into_bytes());
    assert!(p.verify().unwrap().complete());
    p.replace("/samples/source", row("90071992547409.93").into_bytes());
    check(
        &p.verify().unwrap(),
        "measurement-channel",
        Outcome::Fail,
        "budget_exceeded:9007199254740993..9007199254740993",
    );
    for value in ["1.000", "1e0", "false", "92233720368547758.08"] {
        p.replace("/samples/source", row(value).into_bytes());
        check(
            &p.verify().unwrap(),
            "measurement-channel",
            Outcome::Fail,
            "unparseable_sample_value",
        );
    }
    for (line, why) in [
        (
            r#"{"sequence":4,"timestamp_us":9,"skew_us":2,"skew_\u0075s":2}"#,
            "malformed_sample_row",
        ),
        (
            r#"{"sequence":4,"timestamp_us":8,"skew_us":0}"#,
            "non_monotonic_timestamp",
        ),
        (
            r#"{"sequence":2,"timestamp_us":9,"skew_us":0}"#,
            "non_monotonic_sequence",
        ),
        ("[]", "malformed_sample_row"),
    ] {
        p.replace(
            "/samples/source",
            format!("{}\n{line}\n", row("1")).into_bytes(),
        );
        check(
            &p.verify().unwrap(),
            "measurement-stream",
            Outcome::Fail,
            why,
        );
    }
}

/// Verifies: AC-14-5
#[test]
fn both_streams_honor_the_selected_row_limit() {
    let mut limits = Limits::default();
    limits.json.max_container_entries = 32;
    for format in ["telemetry_csv", "jsonl"] {
        let mut p = Package::measurement();
        p.record["samples"]["stream_format"] = json!(format);
        let mut samples = String::new();
        if format == "telemetry_csv" {
            samples.push_str("sequence,timestamp_us,skew_us,age_us\n");
        }
        for index in 1..=33 {
            use std::fmt::Write;
            if format == "telemetry_csv" {
                writeln!(samples, "{index},0,0,1").unwrap();
            } else {
                writeln!(
                    samples,
                    "{}",
                    json!({"sequence":index,"timestamp_us":0,"skew_us":0,"age_us":1})
                )
                .unwrap();
            }
            if index >= 32 {
                p.replace("/samples/source", samples.as_bytes().to_vec());
                let (selection, files) = p.select();
                let views = BindingViews {
                    sets: std::collections::BTreeMap::from([(ViewId::Delivery, set(&files))]),
                    ..Default::default()
                };
                let result = examine(Purpose::Verify, &selection, views, &limits);
                if index == 32 {
                    assert!(result.unwrap().complete());
                } else {
                    let refusal = result.unwrap_err();
                    assert_eq!(refusal.code, Code::Limit, "{format}");
                    assert_eq!(refusal.pointer, "/limits/json/max_container_entries");
                    assert_eq!(refusal.key, Some(key("frames.csv")));
                }
            }
        }
    }
}

const BASE: &str = "/uninstrumented_trace";
const PROBE: &str = "/instrumented_trace";

/// Verifies: AC-14-6
#[test]
fn paired_traces_need_distinct_builds_and_verified_originals() {
    for (field, value) in [
        ("/isolation/shared_mutable_control_state", json!(true)),
        ("/isolation/allocates_in_control_loop", json!(true)),
        ("/authority/target_wcet_established", json!(true)),
        ("/authority/certified", json!(true)),
        ("/authority/authorized", json!(true)),
        (
            "/instrumented_artifact/sha256",
            Package::equivalence().record["uninstrumented_artifact"]["sha256"].clone(),
        ),
    ] {
        let mut p = Package::equivalence();
        *p.record.pointer_mut(field).unwrap() = value;
        assert!(p.verify().is_err(), "{field}");
    }
    for file in [
        "gate-release.img",
        "gate-coverage.img",
        "stimuli.jsonl",
        "release.jsonl",
        "coverage.jsonl",
    ] {
        let mut p = Package::equivalence();
        let bytes = p.files.remove(file).unwrap();
        p.record["inventory"] = json!(seal(&mut p.files));
        p.files.insert(file.into(), bytes);
        let out = p.verify().unwrap();
        check(
            &out,
            "equivalence-provenance",
            Outcome::Fail,
            &format!("missing_or_mismatched_binding:{file}"),
        );
        check(
            &out,
            "equivalence-behavior",
            Outcome::Unknown,
            "unverified_originals",
        );
    }
    let mut p = Package::equivalence();
    p.record["required_environment"] = json!("embedded_target");
    let out = p.verify().unwrap();
    check(
        &out,
        "equivalence-environment",
        Outcome::Unknown,
        "target_environment_unobserved:observed=hil_bench,required=embedded_target",
    );
    check(
        &out,
        "equivalence-behavior",
        Outcome::Pass,
        "functionally_equivalent",
    );
}

/// Verifies: AC-14-6
#[test]
fn both_traces_must_cover_the_ordered_corpus() {
    for mutation in ["omit", "extra", "reorder"] {
        let mut p = Package::equivalence();
        for field in [PROBE, BASE] {
            p.trace(field, |rows| match mutation {
                "omit" => {
                    rows.pop();
                }
                "extra" => {
                    let mut extra = rows[0].clone();
                    extra["stimulus_id"] = json!("extra");
                    rows.push(extra);
                }
                _ => rows.swap(1, 2),
            });
            let out = p.verify().unwrap();
            check(
                &out,
                "equivalence-coverage",
                Outcome::Fail,
                "stimulus_mismatch",
            );
            check(
                &out,
                "equivalence-behavior",
                Outcome::Unknown,
                "stimulus_mismatch",
            );
            check(
                &out,
                "equivalence-timing",
                Outcome::Unknown,
                "stimulus_mismatch",
            );
        }
    }
    let mut p = Package::equivalence();
    p.trace(PROBE, |rows| rows.push(rows[0].clone()));
    assert_eq!(p.verify().unwrap_err().key, Some(key("coverage.jsonl")));
}

/// Verifies: AC-14-6
#[test]
fn behavior_compares_every_control_field_and_counts_divergences() {
    for (field, value) in [
        ("decision", json!("reject")),
        ("outputs", json!({"forward_frame":0})),
        ("final_state", json!("aborted")),
        ("fault_latched", json!(true)),
        ("exit_code", json!(1)),
    ] {
        let mut p = Package::equivalence();
        p.trace(PROBE, |rows| {
            rows[0][field] = value;
            rows[3]["exit_code"] = json!(2);
        });
        let out = p.verify().unwrap();
        check(
            &out,
            "equivalence-behavior",
            Outcome::Fail,
            "behavioral_divergence:nominal",
        );
        assert_eq!(
            out.options["instrumentation_equivalence"]["comparison"]["diverging_stimuli"],
            2
        );
        assert_eq!(
            out.obligations
                .iter()
                .filter(|r| r.outcome != Outcome::Pass)
                .count(),
            1
        );
    }
}

fn check_partial_timing() {
    for (absent, measured, why) in [
        (BASE, PROBE, "probe_induced_deadline_miss:nominal"),
        (PROBE, BASE, "uninstrumented_deadline_exceeded:nominal"),
    ] {
        let mut pair = Package::equivalence();
        pair.trace(absent, |rows| {
            rows[0].as_object_mut().unwrap().remove("elapsed_us");
        });
        pair.trace(measured, |rows| rows[0]["elapsed_us"] = json!(21));
        check(
            &pair.verify().unwrap(),
            "equivalence-timing",
            Outcome::Fail,
            why,
        );
        if absent == BASE {
            pair.record["timing_budget"]["require_instrumented_within_deadline"] = json!(false);
            check(
                &pair.verify().unwrap(),
                "equivalence-timing",
                Outcome::Unknown,
                "missing_elapsed_us:nominal",
            );
        }
    }
    for (gap, breach, why) in [
        (0, 1, "probe_overhead_exceeded:age-limit"),
        (1, 0, "probe_overhead_exceeded:nominal"),
    ] {
        let mut pair = Package::equivalence();
        pair.trace(PROBE, |rows| {
            rows[gap].as_object_mut().unwrap().remove("elapsed_us");
            rows[breach]["elapsed_us"] = json!(17);
        });
        let result = pair.verify().unwrap();
        check(&result, "equivalence-timing", Outcome::Fail, why);
        let timing = &result.options["instrumentation_equivalence"]["comparison"]["timing"];
        assert_eq!(timing["max_overhead_us"], Value::Null);
        assert_eq!(timing["max_instrumented_us"], Value::Null);
        assert_eq!(timing["max_uninstrumented_us"], 15);
    }
}

/// Verifies: AC-14-6
#[test]
fn timing_is_optional_and_independent_of_control_parity() {
    check_partial_timing();
    let mut p = Package::equivalence();
    let out = p.verify().unwrap();
    assert_eq!(
        out.options["instrumentation_equivalence"]["comparison"]["timing"],
        json!({"max_uninstrumented_us":15, "max_instrumented_us":19, "max_overhead_us":4,
             "uninstrumented_within_deadline":true, "instrumented_within_deadline":true,
             "overhead_within_budget":true, "require_instrumented_within_deadline":true,
             "cx_verify_equiv_timing_satisfied":true, "policy_basis":"both_runs_within_deadline"})
    );
    for (field, elapsed, why) in [
        (BASE, None, "missing_elapsed_us:nominal"),
        (PROBE, None, "missing_elapsed_us:nominal"),
        (BASE, Some(21), "uninstrumented_deadline_exceeded:nominal"),
        (PROBE, Some(21), "probe_induced_deadline_miss:nominal"),
        (PROBE, Some(16), "probe_overhead_exceeded:nominal"),
    ] {
        let mut pair = Package::equivalence();
        pair.trace(field, |rows| {
            if let Some(duration) = elapsed {
                rows[0]["elapsed_us"] = json!(duration);
            } else {
                rows[0].as_object_mut().unwrap().remove("elapsed_us");
            }
        });
        let result = pair.verify().unwrap();
        check(
            &result,
            "equivalence-behavior",
            Outcome::Pass,
            "functionally_equivalent",
        );
        let expected = if elapsed.is_some() {
            Outcome::Fail
        } else {
            Outcome::Unknown
        };
        check(&result, "equivalence-timing", expected, why);
        let timing = &result.options["instrumentation_equivalence"]["comparison"]["timing"];
        assert_eq!(timing["cx_verify_equiv_timing_satisfied"], false);
        assert_eq!(timing["require_instrumented_within_deadline"], true);
        if field == PROBE && elapsed == Some(16) {
            assert_eq!(timing["instrumented_within_deadline"], true);
            assert_eq!(timing["overhead_within_budget"], false);
        }
        pair.record.as_object_mut().unwrap().remove("timing_budget");
        let untimed = pair.verify().unwrap();
        assert!(untimed.complete());
        let timing = &untimed.options["instrumentation_equivalence"]["comparison"]["timing"];
        assert_eq!(timing["policy_basis"], "no_timing_budget");
        assert_eq!(timing["cx_verify_equiv_timing_satisfied"], false);
        assert!(
            !untimed
                .obligations
                .iter()
                .any(|r| r.criterion == "equivalence-timing")
        );
    }
    p.trace(BASE, |rows| rows[0]["elapsed_us"] = json!(20));
    assert!(p.verify().unwrap().complete());
    p.record["timing_budget"]["require_instrumented_within_deadline"] = json!(false);
    for duration in [20, 24] {
        p.trace(PROBE, |rows| rows[0]["elapsed_us"] = json!(duration));
        let result = p.verify().unwrap();
        assert!(result.complete());
        let timing = &result.options["instrumentation_equivalence"]["comparison"]["timing"];
        assert_eq!(
            timing["policy_basis"],
            "uninstrumented_only_weaker_than_cx_verify_equiv"
        );
        assert_eq!(timing["uninstrumented_within_deadline"], true);
        assert_eq!(timing["instrumented_within_deadline"], duration == 20);
        assert_eq!(timing["overhead_within_budget"], true);
        assert_eq!(timing["require_instrumented_within_deadline"], false);
        assert_eq!(timing["cx_verify_equiv_timing_satisfied"], false);
    }
    p.trace(PROBE, |rows| rows[0]["elapsed_us"] = json!(25));
    check(
        &p.verify().unwrap(),
        "equivalence-timing",
        Outcome::Fail,
        "probe_overhead_exceeded:nominal",
    );
    p.trace(BASE, |rows| rows[0]["elapsed_us"] = json!(21));
    check(
        &p.verify().unwrap(),
        "equivalence-timing",
        Outcome::Fail,
        "uninstrumented_deadline_exceeded:nominal",
    );
}
