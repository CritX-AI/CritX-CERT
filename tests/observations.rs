#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: malformed fixtures and missing obligations must fail these checks."
)]
mod support;
use critx_cert::*;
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

/// Verifies: AC-14-5
#[test]
fn observation_selection_binds_both_inventories() {
    for mut package in [Package::measurement()] {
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
        for purpose in [Purpose::Verify, Purpose::Analyze, Purpose::Validate] {
            let out = evaluate(purpose, &selection, &files).unwrap();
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
                evaluate(purpose, &standalone, &files).unwrap_err().pointer,
                "/inventory"
            );
            standalone.inventory.clone_from(&selection.inventory);
            standalone.discovery.push(raw(&selection.subjects[0]));
            assert!(evaluate(purpose, &standalone, &files).is_err());
        }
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
        package.files.pop_first();
        package.record["inventory"] = json!(seal(&mut package.files));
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
