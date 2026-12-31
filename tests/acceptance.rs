#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
mod support;
use support::*;
#[path = "support/scenarios.rs"]
mod scenarios;
use critx_cert::*;
fn selected(f: &Files, k: &str, id: &str) -> Selection {
    Selection {
        subjects: vec![binding(k, &f[k], id)],
        inventory: Some(binding(
            "inventory.json",
            &f["inventory.json"],
            critx_wire::INVENTORY_FORMAT,
        )),
        ..Default::default()
    }
}
#[test]
fn ac04_2_ac11_2_inventory_is_flat() {
    let f = scenarios::audit();
    let s = Selection {
        inventory: Some(binding(
            "inventory.json",
            &f["inventory.json"],
            critx_wire::INVENTORY_FORMAT,
        )),
        ..Default::default()
    };
    let r = evaluate(Purpose::Audit, &s, &f).unwrap();
    assert_eq!(r.obligations.len(), 256);
    assert_eq!(
        r.obligations
            .iter()
            .filter(|r| r.outcome == Outcome::Pass)
            .count(),
        254
    );
    for (i, out, why) in [
        (0, Outcome::Unknown, "missing_body"),
        (1, Outcome::Fail, "binding_mismatch"),
    ] {
        let row = &r.obligations[i];
        assert_eq!(
            (&row.target, row.outcome, row.reason.as_str()),
            (&format!("{i:03}.txt"), out, why)
        );
    }
    assert!(
        r.obligations
            .iter()
            .any(|r| r.target == "docs/Review notes.md" && r.outcome == Outcome::Pass)
    );
}
#[test]
fn examination_bounds_reader_locations_without_changing_the_outcome() {
    let mut limits = Limits::default();
    limits.artifacts.max_key_bytes = 8;
    for len in [4095, 4096, 4097] {
        let parent = "/a~1b~0\n";
        let field = format!("{}é", "x".repeat(len - parent.len() - 3));
        let body = format!(r#"{{"a/b~\n":{{"{field}":1,"{field}":2}}}}"#);
        let files = Files::from([("run.json".into(), body.into_bytes())]);
        let run = |purpose, limits: &Limits| {
            let mut views = BindingViews::default();
            views.sets.insert(ViewId::Delivery, set(&files));
            let selection = Selection {
                subjects: vec![binding(
                    "run.json",
                    &files["run.json"],
                    critx_protocol::Run::FORMAT,
                )],
                ..Default::default()
            };
            examine(purpose, &selection, views, limits)
        };
        let expected = if len > 4096 {
            parent.to_owned()
        } else {
            format!("{parent}/{field}")
        };
        let error = run(Purpose::Validate, &limits).unwrap_err();
        assert_eq!(error.code, Code::MalformedInput);
        assert_eq!(error.key, Some(key("run.json")));
        assert_eq!(error.pointer, expected);
        let report = run(Purpose::Report, &limits).unwrap();
        let row = report
            .obligations
            .iter()
            .find(|r| r.criterion == "native")
            .unwrap();
        assert_eq!(row.outcome, Outcome::Fail);
        let reason: serde_json::Value = serde_json::from_str(&row.reason).unwrap();
        assert_eq!(reason["pointer"], expected);
        assert_eq!(reason["key"], "run.json");
        let mut tighter = limits;
        tighter.artifacts.max_key_bytes -= 1;
        assert_eq!(run(Purpose::Validate, &tighter).unwrap_err().key, None);
        let report = run(Purpose::Report, &tighter).unwrap();
        let row = report
            .obligations
            .iter()
            .find(|r| r.criterion == "native")
            .unwrap();
        let reason: serde_json::Value = serde_json::from_str(&row.reason).unwrap();
        assert!(reason["key"].is_null());
    }
}

#[test]
fn unmatched_view_uses_one_pointer_token_within_the_callers_key_limit() {
    let files = Files::new();
    let run = |limit| {
        let mut limits = Limits::default();
        limits.artifacts.max_key_bytes = limit;
        let mut views = BindingViews::default();
        views.sets.insert(ViewId::Delivery, set(&files));
        views.sets.insert(ViewId::Attempt(key("a~/b")), set(&files));
        examine(Purpose::Report, &Selection::default(), views, &limits).unwrap_err()
    };
    assert_eq!(run(4).pointer, "/views/attempt:a~0~1b");
    assert_eq!(
        run(3),
        Refusal::limit("artifacts/max_key_bytes", None, "/views")
    );
}

#[test]
fn ac04_3_views_and_selected_native() {
    for (old, omit, code) in [
        (false, false, None),
        (false, true, Some(Code::MissingArtifact)),
        (true, false, Some(Code::BindingMismatch)),
    ] {
        let f = scenarios::Life::new(old, omit, false);
        let mut s = selected(
            &f.delivery,
            "decision.json",
            critx_protocol::Decision::FORMAT,
        );
        let judged = if old { "historical.json" } else { "run.json" };
        let run = |s: &mut Selection| {
            let views = f.views(s, &[judged, "implementation.json", "critic-run.json"], true);
            examine(Purpose::Validate, s, views, &Limits::default())
        };
        if let Some(code) = code {
            let e = run(&mut s).unwrap_err();
            assert_eq!(e.code, code);
            assert_eq!(
                e.pointer,
                if omit {
                    "/scope/subjects/0"
                } else {
                    "/outputs/0"
                }
            );
        } else {
            let e = run(&mut s).unwrap();
            assert!(!e.complete());
            assert!(e.obligations.iter().any(|o| o.criterion == "external"
                && o.required
                && o.outcome == Outcome::NotChecked));
            // The historical run omits the plan's lock from its input inventory.
            assert!(e.obligations.iter().any(|o| o.criterion == "AC-1"
                && o.target == "linux"
                && o.outcome == Outcome::Unknown));
            s.native.insert(
                key("implementation-native.json"),
                critx_protocol::review::FORMAT.into(),
            );
            assert!(
                run(&mut s)
                    .unwrap()
                    .obligations
                    .iter()
                    .any(|o| o.criterion == "native"
                        && o.target == "implementation.json#/native/0"
                        && o.outcome == Outcome::Fail)
            );
            s.views.clear();
            s.subjects[0].format = "critx.decision/2".into();
            assert_eq!(
                evaluate(Purpose::Validate, &s, &f.delivery)
                    .unwrap_err()
                    .code,
                Code::UnsupportedFormat
            );
        }
    }
}
#[test]
fn release_plan_requires_severe_risk() {
    let mut f = scenarios::Life::new(false, false, false);
    let mut plan: serde_json::Value = serde_json::from_slice(&f.delivery["plan.json"]).unwrap();
    for (risk, refusal) in [
        ("severe", None),
        ("consequential", Some(Code::InvalidRelationship)),
        ("high_consequence", Some(Code::MalformedInput)),
    ] {
        plan["context"]["risk_class"] = risk.into();
        f.delivery
            .insert("plan.json".into(), serde_json::to_vec(&plan).unwrap());
        seal(&mut f.delivery);
        let mut s = selected(&f.delivery, "plan.json", critx_protocol::Plan::FORMAT);
        let views = f.views(&mut s, &[], false);
        let result = examine(Purpose::Validate, &s, views, &Limits::default());
        if let Some(code) = refusal {
            let err = result.unwrap_err();
            assert_eq!(err.code, code);
            assert_eq!(err.pointer, "/context/risk_class");
            assert_eq!(err.next, critx_wire::Action::FixInput);
        } else {
            assert!(result.unwrap().obligations.iter().any(|o| {
                o.criterion == "lifecycle" && o.target == "plan.json" && o.outcome == Outcome::Pass
            }));
        }
    }
}

#[test]
fn placeholder_never_supports_a_decision() {
    let f = scenarios::Life::with_examination(false, false, false, false);
    let mut s = selected(
        &f.delivery,
        "decision.json",
        critx_protocol::Decision::FORMAT,
    );
    s.native.insert(key("exam.json"), FORMAT.into());
    let views = f.views(
        &mut s,
        &["run.json", "implementation.json", "critic-run.json"],
        true,
    );
    let e = examine(Purpose::Validate, &s, views, &Limits::default()).unwrap();
    assert!(!e.complete());
    assert!(
        e.obligations
            .iter()
            .any(|o| o.criterion == "AC-1" && o.outcome == Outcome::Unknown)
    );
}
#[test]
fn unmatched_plan_check_remains_in_denominator() {
    let mut f = scenarios::Life::new(false, false, false);
    let mut run: serde_json::Value = serde_json::from_slice(&f.delivery["run.json"]).unwrap();
    run["selection"]["subjects"] = serde_json::json!({"source":["tool.toml"]});
    f.delivery
        .insert("run.json".into(), serde_json::to_vec(&run).unwrap());
    seal(&mut f.delivery);
    let mut s = selected(&f.delivery, "run.json", critx_protocol::Run::FORMAT);
    let views = f.views(&mut s, &["run.json"], false);
    let e = examine(Purpose::Test, &s, views, &Limits::default()).unwrap();
    assert!(e.obligations.iter().any(|o| o.required
        && o.criterion == "AC-1"
        && o.target == "linux"
        && o.reason.contains("check-1")
        && o.outcome == Outcome::Unknown));
}
#[test]
fn ac02_2_originals_support_resolution() {
    for wrong in [false, true] {
        let f = scenarios::reviews(true, wrong, false, false, false);
        let mut s = selected(&f, "review.json", critx_protocol::review::FORMAT);
        s.requirements = Some(binding(
            "requirements.json",
            &f["requirements.json"],
            critx_protocol::review::REQUIREMENTS_FORMAT,
        ));
        let r = evaluate(Purpose::Analyze, &s, &f).unwrap();
        let find = |id| {
            r.obligations
                .iter()
                .find(|o| o.target == id)
                .unwrap()
                .outcome
        };
        assert_eq!(
            find("fix"),
            if wrong {
                Outcome::Unknown
            } else {
                Outcome::Pass
            }
        );
        assert_eq!(
            find("still-blocked"),
            if wrong { Outcome::Fail } else { Outcome::Pass }
        );
    }
}
#[test]
fn blocking_reject_requires_withdrawal_or_person_disposition_pin() {
    use serde_json::json;
    for (actor, role, outcome) in [
        ("editor", "author", Outcome::Unknown),
        ("editor", "dispose-findings", Outcome::Pass),
        ("reviewer", "author", Outcome::Pass),
    ] {
        let mut f = scenarios::reviews(false, false, false, false, false);
        let mut r: serde_json::Value = serde_json::from_slice(&f["review.json"]).unwrap();
        r["dispositions"][0]["actor"] = json!(actor);
        r["dispositions"][0]["action"] = json!({"reject":{"reason":"not reproduced"}});
        f.insert("review.json".into(), serde_json::to_vec(&r).unwrap());
        f.insert("pins.json".into(),serde_json::to_vec(&json!({"format":critx_wire::packet::PINS_FORMAT,"id":"pins","pins":[{"signer":actor,"role":role,"class":"person"}]})).unwrap());
        seal(&mut f);
        let mut s = selected(&f, "review.json", critx_protocol::review::FORMAT);
        s.pins = Some(binding(
            "pins.json",
            &f["pins.json"],
            critx_wire::packet::PINS_FORMAT,
        ));
        let e = evaluate(Purpose::Analyze, &s, &f).unwrap();
        assert!(e.obligations.iter().any(|o| o.target == "still-blocked"
            && o.outcome == outcome
            && o.finding.as_ref().unwrap().rejecting_actor.as_deref() == Some(actor)));
    }
}
#[test]
fn ac02_3_4_independent_denominator_and_attribution() {
    for (stale, reverse) in [(false, false), (false, true), (true, false)] {
        let f = scenarios::reviews(false, false, true, stale, reverse);
        let mut s = selected(&f, "review.json", critx_protocol::review::FORMAT);
        s.independent = true;
        s.requirements = Some(binding(
            "requirements.json",
            &f["requirements.json"],
            critx_protocol::review::REQUIREMENTS_FORMAT,
        ));
        let r = evaluate(Purpose::Analyze, &s, &f).unwrap();
        assert!(
            r.obligations
                .iter()
                .any(|o| o.target.starts_with("u4-") && o.outcome == Outcome::Unknown)
        );
        assert_eq!(
            r.obligations
                .iter()
                .any(|o| o.target == "status" && o.reason.contains("clean by other")),
            !stale
        );
        assert!(
            r.obligations
                .iter()
                .any(|o| o.target == "still-blocked" && o.outcome == Outcome::Fail)
        );
        assert!(
            r.obligations
                .iter()
                .filter(|o| o.criterion == "independent-review")
                .all(|o| o.outcome == Outcome::Unknown && o.reason == "route_not_selected")
        );
    }
}
#[test]
fn ac11_5_all_attempts_on_their_inputs() {
    for fixed in [false, true] {
        let f = scenarios::Life::new(false, false, fixed);
        let mut s = selected(&f.delivery, "run.json", critx_protocol::Run::FORMAT);
        s.subjects.push(binding(
            "failure.json",
            &f.delivery["failure.json"],
            critx_protocol::Run::FORMAT,
        ));
        let views = f.views(&mut s, &["run.json", "failure.json"], false);
        let r = examine(Purpose::Test, &s, views, &Limits::default()).unwrap();
        assert_eq!(
            r.obligations.iter().any(|o| o.reason.contains("divergent")),
            !fixed
        );
        assert!(
            r.obligations
                .iter()
                .any(|o| o.target == "failed-attempt" && o.outcome == Outcome::Fail)
        );
        assert_eq!(
            r.obligations
                .iter()
                .any(|o| o.criterion == "recorded-stage" && o.outcome == Outcome::Pass),
            fixed
        );
    }
}

#[test]
fn decodable_examination_for_another_predicate_is_not_support() {
    use serde_json::{Value, json};
    let mut f = scenarios::Life::new(false, false, false);
    let mut exam: Value = serde_json::from_slice(&f.delivery["exam.json"]).unwrap();
    exam["checks"][0]["check"]["predicate"] = json!("another predicate");
    let bytes = critx_wire::canonical_json_bytes(&exam).unwrap();
    let rr = binding("exam.json", &bytes, FORMAT);
    f.delivery.insert("exam.json".into(), bytes);
    let mut snap: Value = serde_json::from_slice(&f.delivery["snapshot.json"]).unwrap();
    *snap["entries"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|b| b["key"] == "exam.json")
        .unwrap() = json!(raw(&rr));
    let bytes = critx_wire::canonical_json_bytes(&snap).unwrap();
    let snapshot = binding("snapshot.json", &bytes, critx_wire::INVENTORY_FORMAT);
    f.delivery.insert("snapshot.json".into(), bytes);
    let mut decision: Value = serde_json::from_slice(&f.delivery["decision.json"]).unwrap();
    decision["snapshot"] = json!(snapshot);
    decision["results"]["AC-1"]["support"][0] = json!(rr);
    f.delivery.insert(
        "decision.json".into(),
        critx_wire::canonical_json_bytes(&decision).unwrap(),
    );
    seal(&mut f.delivery);
    let mut s = selected(
        &f.delivery,
        "decision.json",
        critx_protocol::Decision::FORMAT,
    );
    s.native.insert(key("exam.json"), FORMAT.into());
    let views = f.views(
        &mut s,
        &["run.json", "implementation.json", "critic-run.json"],
        true,
    );
    let e = examine(Purpose::Validate, &s, views, &Limits::default()).unwrap();
    assert!(
        e.obligations
            .iter()
            .any(|o| o.criterion == "cited-examination" && o.outcome == Outcome::Pass)
    );
    assert!(
        e.obligations
            .iter()
            .any(|o| o.criterion == "AC-1" && o.outcome == Outcome::Unknown)
    );
}
#[test]
fn covered_review_partition_is_not_reported_as_needing_review() {
    for outstanding in [true, false] {
        let (files, plan_hash) = scenarios::review_packet(outstanding);
        let mut s = Selection {
            pins: Some(binding(
                "pins.json",
                &files["pins.json"],
                critx_wire::packet::PINS_FORMAT,
            )),
            packet_plan: Some(plan_hash),
            packet_reviews: vec!["clean".into()],
            ..selected(&files, "packet.json", critx_wire::packet::PACKET_FORMAT)
        };
        let result = on_examination_stack(|| evaluate(Purpose::Analyze, &s, &files))
            .unwrap()
            .unwrap();
        let rows: Vec<_> = result
            .obligations
            .iter()
            .filter(|r| r.criterion.starts_with("packet-review"))
            .collect();
        assert_eq!(rows[0].criterion, "packet-review-set");
        assert_eq!(
            rows[0].outcome,
            if outstanding {
                Outcome::Unknown
            } else {
                Outcome::Pass
            }
        );
        let covered = rows.iter().find(|r| r.target == "kernel").unwrap();
        assert_eq!(covered.outcome, Outcome::Pass);
        assert_eq!(covered.reason, "current_clean_judgement");
        assert_eq!(
            covered.judged,
            Some(JudgedUnit {
                unit: "whole-file".into(),
                user: "reviewer".into()
            })
        );
        assert_eq!(
            covered.evidence,
            ["clean.json", "src/kernel.rs"].map(|k| Bytes::of(key(k), &files[k]))
        );
        if outstanding {
            assert!(rows.iter().any(|r| r.target == "spec"
                && r.outcome == Outcome::Unknown
                && r.judged.is_none()));
        }
        let pins = s.pins.take();
        let advisory = on_examination_stack(|| evaluate(Purpose::Analyze, &s, &files))
            .unwrap()
            .unwrap();
        let mut rows = advisory
            .obligations
            .iter()
            .filter(|r| r.criterion == "review-advisory");
        let note = rows.next().unwrap();
        assert!(rows.next().is_none());
        assert_eq!(note.target, "clean");
        assert_eq!(note.outcome, Outcome::Unknown);
        assert!(!note.required);
        assert!(note.reason.contains("no pins selected"));
        assert_eq!(
            note.evidence,
            ["packet.json", "clean.json"].map(|k| Bytes::of(key(k), &files[k]))
        );
        s.pins = pins;
        s.packet_plan = None;
        let unselected = on_examination_stack(|| evaluate(Purpose::Analyze, &s, &files))
            .unwrap()
            .unwrap();
        assert!(
            unselected
                .obligations
                .iter()
                .any(|r| r.criterion == "packet-review"
                    && r.target == "kernel"
                    && r.outcome == Outcome::Unknown
                    && r.judged.is_none())
        );
    }
}

#[test]
fn unpacked_review_packages_match_inventory_bindings() {
    for (name, count) in [
        ("clean-first", 19),
        ("finding-first", 19),
        ("recovery", 22),
        ("earlier-delivery", 6),
        ("claimed-closure", 16),
    ] {
        let scratch = Scratch::new(name);
        let directory = scratch.0.join("a".repeat(180));
        std::fs::create_dir(&directory).unwrap();
        let directory = directory.canonicalize().unwrap();
        let (members, host) = unpack_route_package(name, &directory);
        let snapshot = route_snapshot(&host);
        let pin: RecordRef = serde_json::from_value(host["snapshot"].clone()).unwrap();
        let body = std::fs::read(directory.join(snapshot)).unwrap();
        assert_eq!(
            binding(pin.key.as_str(), &body, critx_wire::INVENTORY_FORMAT),
            pin
        );

        // The exports are excerpts; their inventories also list unsupplied members.
        let mut bound = std::collections::BTreeSet::new();
        for inventory in [
            Some(snapshot),
            matches!(name, "clean-first" | "finding-first").then_some("separate-inventory.json"),
        ]
        .into_iter()
        .flatten()
        {
            bound.insert(key(inventory));
            let body = std::fs::read(directory.join(inventory)).unwrap();
            for row in critx_wire::read_inventory(&body, &Limits::default()).unwrap() {
                if members.contains(&row.key) {
                    let body = std::fs::read(member_path(&directory, row.key.as_str())).unwrap();
                    assert_eq!(Bytes::of(row.key.clone(), &body), row);
                    bound.insert(row.key);
                }
            }
        }
        assert_eq!(members, bound);
        assert_eq!(members.len(), count);
    }
}

fn examine_host_review(files: &Files, host: &serde_json::Value) -> Examination {
    let selection = Selection {
        independent: true,
        subjects: vec![serde_json::from_value(host["examined_review"].clone()).unwrap()],
        requirements: Some(serde_json::from_value(host["requirements"].clone()).unwrap()),
        review_route: host["selected_routes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| !r["witnessed"].as_array().unwrap().is_empty())
            .map(|r| {
                (
                    serde_json::from_value(r["admission"].clone()).unwrap(),
                    serde_json::from_value(r["receipt"].clone()).unwrap(),
                )
            })
            .collect(),
        inventory: Some(binding(
            "inventory.json",
            &files["inventory.json"],
            critx_wire::INVENTORY_FORMAT,
        )),
        ..Selection::default()
    };
    evaluate(Purpose::Analyze, &selection, files).unwrap()
}

#[test]
fn earlier_person_judgement_does_not_cover_the_changed_passage() {
    let (files, host) = route_package("earlier-delivery");
    let review: serde_json::Value =
        serde_json::from_slice(&files[host["examined_review"]["key"].as_str().unwrap()]).unwrap();
    let stated = &review["judgements"][0];
    let origin = review["origins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["id"] == stated["origin"])
        .unwrap();
    assert!(
        review["actors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["id"] == origin["actor"] && a["kind"] == "person")
    );
    assert_eq!(stated["verdict"], "clean");
    let old = stated["revision"]["key"].as_str().unwrap();
    assert!(old.contains("/review-context/"));
    assert_eq!(
        files[old],
        b"# Record handling\n\nRecords bind original bytes.\n"
    );
    let current = review["subjects"][0]["original"]["key"].as_str().unwrap();
    assert_eq!(files[current], b"# Changed heading\n\nDifferent passage.\n");
    let result = examine_host_review(&files, &host);
    let unit = result
        .obligations
        .iter()
        .find(|r| r.criterion == "review-unit")
        .unwrap();
    assert_ne!(unit.target, stated["unit"].as_str().unwrap());
    assert_eq!(unit.outcome, Outcome::Unknown);
    assert_eq!(unit.reason, "never_judged");
}

#[test]
fn host_omits_unreceipted_closures_and_findings_stay_open() {
    let (files, host) = route_package("claimed-closure");
    let review: serde_json::Value =
        serde_json::from_slice(&files[host["examined_review"]["key"].as_str().unwrap()]).unwrap();
    assert_eq!(review["dispositions"], serde_json::json!([]));
    let result = examine_host_review(&files, &host);
    assert_eq!(
        result
            .obligations
            .iter()
            .filter(|r| r.criterion == "independent-review" && r.outcome == Outcome::Pass)
            .count(),
        6
    );
    for target in ["one", "second"] {
        assert!(
            host["unreceipted_closures"]
                .as_array()
                .unwrap()
                .iter()
                .any(|claim| claim["remark"] == target)
        );
        let row = result
            .obligations
            .iter()
            .find(|r| r.criterion == "finding" && r.target == target)
            .unwrap();
        assert_eq!(row.outcome, Outcome::Fail);
        assert_eq!(row.reason, "finding_open");
    }
}

#[cfg(feature = "cli")]
fn examine_dispatch(
    dir: &std::path::Path,
    review: &serde_json::Value,
    inventory: &str,
    requirements: &serde_json::Value,
    admission: &serde_json::Value,
    receipt: &serde_json::Value,
) -> Examination {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_critx-cert"))
        .current_dir(dir)
        .args([
            "analyze",
            review["key"].as_str().unwrap(),
            "--examined-review",
            &review.to_string(),
            "--input",
            inventory,
            "--requirements",
            requirements["key"].as_str().unwrap(),
            "--requirements-binding",
            &requirements.to_string(),
            "--independent",
            "--route-admission",
            &admission.to_string(),
            "--route-receipt",
            &receipt.to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    Examination::decode(&output.stdout, &Limits::default()).unwrap()
}

#[cfg(feature = "cli")]
#[test]
fn ac02_4_analyze_packaged_review_in_either_order() {
    for order in ["clean-first", "finding-first"] {
        let dir = Scratch::new(order);
        let (_, selected) = unpack_route_package(order, &dir.0);
        let review = &selected["examined_review"];
        let requirements = &selected["requirements"];
        // Separate-turn control: independently select that review, not the host's examined review.
        let separate = serde_json::json!(binding(
            "separate.json",
            &std::fs::read(dir.0.join("separate.json")).unwrap(),
            critx_protocol::review::FORMAT
        ));
        let snapshot = route_snapshot(&selected);
        let pins = &selected["selected_routes"][0];
        let origin = pins["origin"].as_str().unwrap();
        for (entry, inventory, admission, denial) in [
            (review, snapshot, &pins["admission"], None),
            (
                &separate,
                "separate-inventory.json",
                &pins["admission"],
                Some("another_run"),
            ),
        ] {
            let result = examine_dispatch(
                &dir.0,
                entry,
                inventory,
                requirements,
                admission,
                &pins["receipt"],
            );
            let row = |criterion, target| {
                result
                    .obligations
                    .iter()
                    .find(|r| r.criterion == criterion && r.target == target)
                    .unwrap()
            };
            let open = row("finding", "blocker");
            assert_eq!(open.outcome, Outcome::Fail);
            assert_eq!(open.reason, "finding_open");
            let finding = open.finding.as_ref().unwrap();
            let unit = finding.unit.as_deref().unwrap();
            assert_eq!(finding.origin, "other");
            assert_eq!(finding.cites, ["deferred"]);
            assert!(!finding.closed);
            let deferred = row("finding", "deferred");
            assert_eq!(deferred.outcome, Outcome::Fail);
            assert_eq!(deferred.finding.as_ref().unwrap().disposition, "defer");
            let credit = row("independent-review", unit);
            let expected = if denial.is_some() {
                Outcome::Unknown
            } else {
                Outcome::Pass
            };
            let required: Vec<_> = result
                .obligations
                .iter()
                .filter(|o| o.criterion == "independent-review")
                .collect();
            assert_eq!(required.len(), 6);
            assert!(required.iter().all(|o| o.outcome == expected));
            if let Some(reason) = denial {
                assert!(required.iter().all(|o| o.reason == "not_witnessed"));
                let reason = format!("{origin}: {reason}");
                for unit in required {
                    assert!(
                        result
                            .obligations
                            .iter()
                            .any(|o| o.criterion == "independent-origin"
                                && o.target == unit.target
                                && o.reason == reason)
                    );
                }
            } else {
                for key in ["admission", "receipt"] {
                    let pin: RecordRef = serde_json::from_value(pins[key].clone()).unwrap();
                    assert!(credit.evidence.contains(&raw(&pin)));
                }
                assert_eq!(
                    credit.reason,
                    format!("clean by {origin} (provider/m0), witnessed by its dispatch")
                );
                assert!(
                    !result
                        .obligations
                        .iter()
                        .any(|o| o.criterion == "independent-origin"
                            && o.reason.starts_with("other:"))
                );
                assert!(result.obligations.iter().any(|o| o.target == unit
                    && o.reason == format!("clean by {origin}; attribution only")));
            }
        }
    }
}

#[test]
fn ac02_4_missing_run_does_not_hide_a_different_turn() {
    for order in ["clean-first", "finding-first"] {
        let (mut files, host) = route_package(order);
        let review = host["examined_review"]["key"].as_str().unwrap();
        let route = &host["selected_routes"][0];
        let original: serde_json::Value = serde_json::from_slice(&files[review]).unwrap();
        for mismatch in ["none", "run_id", "model", "actor"] {
            for missing_key in [false, true] {
                let mut body = original.clone();
                let o = body["origins"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|o| o["id"] == route["origin"])
                    .unwrap();
                if missing_key {
                    o["agent"]["run"]["key"] = serde_json::json!("missing.json");
                } else {
                    o["agent"].as_object_mut().unwrap().remove("run");
                }
                match mismatch {
                    "run_id" => o["run_id"] = serde_json::json!("separate-acp-turn"),
                    "model" => o["agent"]["model"] = serde_json::json!("different"),
                    "actor" => {
                        let id = o["actor"].clone();
                        let actor = body["actors"]
                            .as_array_mut()
                            .unwrap()
                            .iter_mut()
                            .find(|a| a["id"] == id)
                            .unwrap();
                        actor["user"] = serde_json::json!("another/m0");
                    }
                    _ => {}
                }
                files.insert(review.into(), serde_json::to_vec(&body).unwrap());
                seal(&mut files);
                let s = Selection {
                    independent: true,
                    requirements: Some(
                        serde_json::from_value(host["requirements"].clone()).unwrap(),
                    ),
                    review_route: vec![(
                        serde_json::from_value(route["admission"].clone()).unwrap(),
                        serde_json::from_value(route["receipt"].clone()).unwrap(),
                    )],
                    ..selected(&files, review, critx_protocol::review::FORMAT)
                };
                let exam = evaluate(Purpose::Analyze, &s, &files).unwrap();
                let code = if mismatch == "none" {
                    "unbound_run"
                } else {
                    "another_run"
                };
                let reason = format!("{}: {code}", route["origin"].as_str().unwrap());
                assert_eq!(
                    exam.obligations
                        .iter()
                        .filter(|r| r.criterion == "independent-origin" && r.reason == reason)
                        .count(),
                    6
                );
            }
        }
    }
}

#[test]
fn ac02_4_claim_and_wrong_dispatch_do_not_earn_credit() {
    use serde_json::{Value, json};
    let (mut files, host) = route_package("clean-first");
    let route = &host["selected_routes"][0];
    let review = host["examined_review"]["key"].as_str().unwrap();
    let mut body: Value = serde_json::from_slice(&files[review]).unwrap();
    let mut claim = body["origins"][0].clone();
    claim.as_object_mut().unwrap().remove("agent");
    claim["id"] = json!("claim");
    let mut actor = body["actors"][0].clone();
    actor["id"] = json!("claim-actor");
    claim["actor"] = actor["id"].clone();
    body["actors"].as_array_mut().unwrap().push(actor);
    body["origins"].as_array_mut().unwrap().push(claim);
    let mut judgement = body["judgements"][0].clone();
    judgement["origin"] = json!("claim");
    body["judgements"].as_array_mut().unwrap().push(judgement);
    files.insert(review.into(), serde_json::to_vec(&body).unwrap());
    let (other_files, other_host) = route_package("finding-first");
    let wrong: RecordRef =
        serde_json::from_value(other_host["selected_routes"][0]["admission"].clone()).unwrap();
    files.insert(
        wrong.key.to_string(),
        other_files[wrong.key.as_str()].clone(),
    );
    seal(&mut files);
    let mut s = selected(&files, review, critx_protocol::review::FORMAT);
    s.independent = true;
    s.requirements = Some(serde_json::from_value(host["requirements"].clone()).unwrap());
    let admission = serde_json::from_value(route["admission"].clone()).unwrap();
    let receipt: RecordRef = serde_json::from_value(route["receipt"].clone()).unwrap();
    for (pin, expected) in [(wrong, 0), (admission, 6)] {
        s.review_route = vec![(pin, receipt.clone())];
        let result = evaluate(Purpose::Analyze, &s, &files).unwrap();
        assert_eq!(
            result
                .obligations
                .iter()
                .filter(|r| r.criterion == "independent-review" && r.outcome == Outcome::Pass)
                .count(),
            expected
        );
        assert!(
            result
                .obligations
                .iter()
                .any(|r| r.reason == "claim: no_admission")
        );
        if expected == 0 {
            assert!(result.obligations.iter().any(|r| r.criterion == "independent-route" && r.reason == "no_witnessed_units"));
        }
    }
    files.remove(route["run"]["key"].as_str().unwrap());
    let result = evaluate(Purpose::Analyze, &s, &files).unwrap();
    assert_eq!(
        result
            .obligations
            .iter()
            .filter(|r| r.reason.ends_with(": unbound_run"))
            .count(),
        6
    );
    // A selected key with a different digest does not identify that receipt.
    let agent = &mut body["origins"][0]["agent"];
    agent["route_receipt"]["sha256"] = json!("0".repeat(64));
    files.insert(review.into(), serde_json::to_vec(&body).unwrap());
    seal(&mut files);
    s = Selection {
        independent: true,
        requirements: s.requirements,
        review_route: s.review_route,
        ..selected(&files, review, critx_protocol::review::FORMAT)
    };
    let result = evaluate(Purpose::Analyze, &s, &files).unwrap();
    let reason = format!("{}: no_admission", route["origin"].as_str().unwrap());
    assert_eq!(
        result
            .obligations
            .iter()
            .filter(|r| r.reason == reason)
            .count(),
        6
    );
}

#[test]
fn resolving_an_endorsement_requires_its_cited_disposition_to_close() {
    use serde_json::{Value, json};
    let mut files = scenarios::separate_review_run(false);
    let mut review: Value = serde_json::from_slice(&files["review.json"]).unwrap();
    review["dispositions"].as_array_mut().unwrap().push(json!({
        "id":"close", "actor":"reviewer", "remark":"release-blocker",
        "action":{"resolve":{"reason":"cited disposition","support":{"disposition":"agree"}}}
    }));
    let refused =
        critx_protocol::review::decode(&serde_json::to_vec(&review).unwrap(), &Limits::default())
            .unwrap_err();
    assert_eq!(refused.pointer, "/dispositions/1/action");

    // Same resolve; only the origin actor's disposition changes from deferral to withdrawal.
    review["dispositions"][0]["action"] = json!({"reject":{"reason":"withdrawn by origin"}});
    files.insert("review.json".into(), serde_json::to_vec(&review).unwrap());
    seal(&mut files);
    let selection = selected(&files, "review.json", critx_protocol::review::FORMAT);
    let result = evaluate(Purpose::Analyze, &selection, &files).unwrap();
    for id in ["still-blocked", "release-blocker"] {
        assert!(
            result
                .obligations
                .iter()
                .any(|row| row.target == id && row.outcome == Outcome::Pass)
        );
    }
}

#[test]
fn judged_row_requires_attribution_and_exact_ordered_evidence() {
    use serde_json::{Value, json};
    let (files, plan) = scenarios::review_packet(true);
    let s = Selection {
        pins: Some(binding(
            "pins.json",
            &files["pins.json"],
            critx_wire::packet::PINS_FORMAT,
        )),
        packet_plan: Some(plan),
        packet_reviews: vec!["clean".into()],
        ..selected(&files, "packet.json", critx_wire::packet::PACKET_FORMAT)
    };
    let result = on_examination_stack(|| evaluate(Purpose::Analyze, &s, &files))
        .unwrap()
        .unwrap();
    let good = serde_json::to_value(&result).unwrap();
    let schema: Value = serde_json::from_slice(SCHEMA).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(validator.is_valid(&good));
    assert!(Examination::decode(&result.canonical_bytes().unwrap(), &Limits::default()).is_ok());
    let i = result
        .obligations
        .iter()
        .position(|r| r.judged.is_some())
        .unwrap();
    let evidence = &good["obligations"][i]["evidence"];
    for (field, bad, shape_invalid) in [
        ("/judged/unit", json!(""), true),
        ("/judged/user", json!(""), true),
        ("/criterion", json!("occurrence"), true),
        ("/evidence", json!([evidence[0]]), true),
        (
            "/evidence",
            json!([evidence[0], evidence[1], evidence[0]]),
            true,
        ),
        ("/evidence", json!([evidence[1], evidence[0]]), false),
        ("/evidence/1/byte_len", json!(0), false),
    ] {
        let mut bad_record = good.clone();
        *bad_record["obligations"][i].pointer_mut(field).unwrap() = bad;
        if shape_invalid {
            assert!(!validator.is_valid(&bad_record), "{field}");
        }
        assert!(
            Examination::decode(
                &serde_json::to_vec(&bad_record).unwrap(),
                &Limits::default()
            )
            .is_err(),
            "{field}"
        );
    }
}
