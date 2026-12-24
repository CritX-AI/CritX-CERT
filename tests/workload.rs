#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes."
)]
mod support;
use critx_cert::*;
use serde_json::{Value, json};
use support::*;

const IMAGE: &str = "review.registry.invalid/staging/widget_v2@sha256:8899aabbccddeeff00112233445566778899aabbccddeeff0011223344556677";

fn sha(bytes: &[u8]) -> String {
    critx_wire::sha256_hex(bytes).to_string()
}

fn originals() -> Files {
    Files::from([
        ("source.c".into(), b"int main(void) {}".to_vec()),
        ("spec.md".into(), b"| ID | Shall | Acceptance | Strength |\n| REQ-HTH-2 | Report a missed deadline. | Test HTH-002 passes. | V3 |\n".to_vec()),
        ("input.json".into(), b"{\"z\":9007199254740993,\"a\":false}\n".to_vec()),
        ("forward.toml".into(), b"z = 9007199254740993\na = false\n".to_vec()),
        ("reconstructed.json".into(), b"{\"z\":9007199254740993,\"a\":false}\n".to_vec()),
        ("formatted.json".into(), b"{\"z\":9007199254740993,\"a\":false}\n".to_vec()),
        ("source.pod.json".into(), b"{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"attic-7\"}}\n".to_vec()),
        ("candidate.nixos.json".into(), b"{\"backend\":\"podman\",\"containers\":{\"attic-7\":{}}}\n".to_vec()),
        ("candidate.nix".into(), b"# Review candidate only. No Nix evaluation performed.\n{}\n".to_vec()),
        ("candidate".into(), b"projection".to_vec()),
        ("plan.json".into(), b"{\"generation\":1,\"catalog\":[[\"quadlet\",8,1,1],[\"quadlet\",8,1,2]],\"selected\":[[\"quadlet\",8,1,1],[\"quadlet\",8,1,2]],\"edges\":[]}\n".to_vec()),
        ("observations.json".into(), b"[{\"generation\":1,\"boundary\":1,\"passed\":true}]\n".to_vec()),
        ("mapping.json".into(), b"{\"HTH-002\":{\"id\":\"REQ-HTH-2\",\"acceptance\":\"Test passes\"}}\n".to_vec()),
        ("plan".into(), b"approved".to_vec()),
        (
            "health.xml".into(),
            b"<testsuite name='health'><testcase name='ISF-HTH-002'/></testsuite>".to_vec(),
        ),
        (
            "clock.xml".into(),
            b"<testsuite name='clock'><testcase name='floor'/></testsuite>".to_vec(),
        ),
    ])
}

fn pin(f: &Files, name: &str) -> Bytes {
    Bytes::of(key(name), &f[name])
}

fn verify_as(f: &Files, format: &str, record: &Value) -> ExamResult<Examination> {
    let mut files = f.clone();
    files.insert("record.json".into(), serde_json::to_vec(record).unwrap());
    let s = Selection {
        subjects: vec![binding("record.json", &files["record.json"], format)],
        inventory: Some(seal(&mut files)),
        ..Default::default()
    };
    evaluate(Purpose::Verify, &s, &files)
}

fn verify(f: &Files, record: &Value) -> ExamResult<Examination> {
    let format = record
        .get("format")
        .or_else(|| record.get("profile"))
        .and_then(Value::as_str)
        .unwrap();
    verify_as(f, format, record)
}

#[test]
fn capability_list_matches_the_explicit_reader_selections() {
    let c = capabilities::record();
    let verify = c["purposes"]["verify"].as_array().unwrap();
    let report = c["purposes"]["report"].as_array().unwrap();
    let test = c["purposes"]["test"].as_array().unwrap();
    for reader in [
        "regen.roundtrip/2",
        "regen.requirement-set/1",
        "critx.public-workload/1",
        "critx.workload-review/2",
        "critx.stack-verdict/1",
        "critx.rollout-review/1",
        "cyclonedx@1.6",
        "otr@1",
    ] {
        assert!(verify.contains(&json!(reader)) && report.contains(&json!(reader)));
    }
    assert!(test.contains(&json!("otr@1")));
    for reader in ["critx.trace-plan/1", "critx.coverage-report/1"] {
        assert!(verify.contains(&json!(reader)));
    }
    assert!(
        c["discovery"]
            .as_array()
            .unwrap()
            .contains(&json!("critx.test-discovery/1"))
    );
}

fn real_roundtrip(f: &Files) -> Value {
    json!({
        "format": "regen.roundtrip/2",
        "transformation": {
            "source_format": "json",
            "via_format": "toml",
            "forward": "json-to-toml",
            "inverse": "toml-to-json",
            "preformat": "native"
        },
        "input": {
            "path": "input.json",
            "sha256": sha(&f["input.json"]),
            "bytes": f["input.json"].len()
        },
        "relation": {
            "selected": "json-values",
            "verdict": "pass",
            "object_order": "significant",
            "number": "exact_lexeme",
            "scope": "actual selected forward and inverse implementation outputs"
        },
        "forward_output": {
            "id": "forward.toml",
            "profile": "toml",
            "media_type": "application/toml",
            "bytes": f["forward.toml"].len(),
            "sha256": sha(&f["forward.toml"])
        },
        "reconstructed_output": {
            "id": "reconstructed.json",
            "profile": "json",
            "media_type": "application/json",
            "bytes": f["reconstructed.json"].len(),
            "sha256": sha(&f["reconstructed.json"])
        },
        "checks": {
            "forward_format_validity": "pass",
            "reconstruction_format_validity": "pass",
            "selected_reconstruction_relation": "pass",
            "forward_domain_validation": "not_run",
            "independent_implementation_equivalence": "not_run"
        },
        "qualification": "not_claimed",
        "receiver_hazards": {
            "binary64_inexact": 1,
            "first_inexact_byte": 5,
            "negative_zeros": 0,
            "unchecked_numbers": 0
        },
        "preformat": {
            "mode": "native",
            "profile": "json",
            "original_bytes": "retained at input.json",
            "formatted_output": {
                "id": "formatted.json",
                "profile": "json",
                "media_type": "application/json",
                "bytes": f["formatted.json"].len(),
                "sha256": sha(&f["formatted.json"])
            },
            "compared_input": "formatted_output",
            "typed_values": {"kept": 2, "total": 2},
            "other_units_excluded": 0,
            "stable_when_formatted_again": true,
            "original_relations": {"json-values": true, "bytes": true}
        }
    })
}

fn real_requirement_set(f: &Files) -> Value {
    json!({
        "format": "regen.requirement-set/1",
        "sources": [pin(f, "spec.md")],
        "requirements": [{
            "id": "REQ-HTH-2",
            "shall": "The monitor shall report a missed deadline.",
            "acceptance": "Test HTH-002 observes the alarm.",
            "strength": "V3",
            "domain": "health",
            "targets": ["monitor-core"]
        }]
    })
}

fn legacy_requirements(f: &Files) -> Value {
    json!({"format":"regen.requirement-set/1","sources":[pin(f,"source.c")],"mapping":pin(f,"plan"),
        "requirements":[{"id":"HTH-002","text":"Report a missed deadline."}]})
}

#[test]
fn roundtrip_and_requirement_set_bind_real_regen_originals() {
    let f = originals();
    let mut trip = real_roundtrip(&f);
    assert!(verify(&f, &trip).unwrap().complete());

    trip["relation"]["verdict"] = json!("fail");
    let failed = verify(&f, &trip).unwrap();
    assert!(!failed.complete());
    assert!(
        failed
            .obligations
            .iter()
            .any(|o| o.criterion == "regen.roundtrip/2" && o.outcome == Outcome::Fail)
    );

    trip["relation"]["verdict"] = json!("not_run");
    let unknown = verify(&f, &trip).unwrap();
    assert!(!unknown.complete());
    assert!(
        unknown
            .obligations
            .iter()
            .any(|o| o.criterion == "regen.roundtrip/2" && o.outcome == Outcome::Unknown)
    );

    trip["relation"]["verdict"] = json!("pass");
    trip["checks"]["selected_reconstruction_relation"] = json!("fail");
    assert_eq!(verify(&f, &trip).unwrap_err().code, Code::MalformedInput);

    trip = real_roundtrip(&f);
    trip["extra"] = json!(true);
    assert_eq!(verify(&f, &trip).unwrap_err().code, Code::MalformedInput);

    for tampered in [
        "input.json",
        "forward.toml",
        "reconstructed.json",
        "formatted.json",
    ] {
        let mut changed = originals();
        changed.insert(tampered.into(), b"tampered".to_vec());
        assert_eq!(
            verify(&changed, &real_roundtrip(&f)).unwrap_err().code,
            Code::BindingMismatch
        );
    }

    let req = real_requirement_set(&f);
    assert!(verify(&f, &req).unwrap().complete());
    let mut with_mapping = req.clone();
    with_mapping["mapping"] = json!(pin(&f, "mapping.json"));
    with_mapping["requirements"][0]["mapped_claims"] = json!(["acceptance"]);
    assert!(verify(&f, &with_mapping).unwrap().complete());

    let mut unmapped_claim = req.clone();
    unmapped_claim["requirements"][0]["mapped_claims"] = json!(["acceptance"]);
    assert_eq!(
        verify(&f, &unmapped_claim).unwrap_err().code,
        Code::MalformedInput
    );

    for bad_req in [
        json!([{"id":"REQ-HTH-2","shall":"a","acceptance":"b","strength":"V1"},{"id":"REQ-HTH-2","shall":"c","acceptance":"d","strength":"V1"}]),
        json!([{"id":" ","shall":"a","acceptance":"b","strength":"V1"}]),
        json!([{"id":"REQ-HTH-2","shall":" ","acceptance":"b","strength":"V1"}]),
        json!([{"id":"REQ-HTH-2","shall":"a","acceptance":" ","strength":"V1"}]),
        json!([{"id":"REQ-HTH-2","shall":"a","acceptance":"b","strength":"V9"}]),
    ] {
        let mut malformed = req.clone();
        malformed["requirements"] = bad_req;
        assert_eq!(
            verify(&f, &malformed).unwrap_err().code,
            Code::MalformedInput
        );
    }

    let mut singular_source = json!({
        "format": "regen.requirement-set/1",
        "source": {"format": "markdown", "profile": "commonmark", "key": "spec.md", "bytes": f["spec.md"].len(), "sha256": sha(&f["spec.md"])},
        "requirements": [{"id": "REQ-HTH-2", "shall": "Must report.", "acceptance": "Observed.", "strength": "V2"}]
    });
    assert!(verify(&f, &singular_source).unwrap().complete());
    singular_source["source"]["sha256"] = json!("0".repeat(64));
    assert_eq!(
        verify(&f, &singular_source).unwrap_err().code,
        Code::BindingMismatch
    );

    let mut changed_spec = originals();
    changed_spec.insert("spec.md".into(), vec![1]);
    assert_eq!(
        verify(&changed_spec, &req).unwrap_err().code,
        Code::BindingMismatch
    );
}

fn real_public_workload(f: &Files) -> Value {
    let src_bytes = &f["source.pod.json"];
    let cand_bytes = &f["candidate.nixos.json"];
    let supp_bytes = &f["candidate.nix"];
    json!({
        "profile": "critx.public-workload/1",
        "decision": "projection-only-review",
        "applied": false,
        "attestations": {"projection_only": true, "public_literals": true},
        "source": {
            "format": "pod",
            "bytes": src_bytes.len(),
            "sha256": sha(src_bytes),
            "residual": {"binding": {"metadata.name": "attic-7"}, "fixed": {}, "outside": []}
        },
        "candidate": {
            "format": "nixos",
            "name": "candidate.nixos.json",
            "bytes": cand_bytes.len(),
            "sha256": sha(cand_bytes),
            "residual": {"binding": {"containers attribute key": "attic-7"}, "fixed": {}, "outside": []}
        },
        "projection": {
            "workload_id": "attic-7",
            "image": IMAGE,
            "args": ["open", "--view=brief"],
            "env": {"PUBLIC_LAYOUT": "wide"}
        },
        "projection_digest": sha(b"projection-canonical"),
        "supplement": {
            "name": "candidate.nix",
            "evaluated": false,
            "bytes": supp_bytes.len(),
            "sha256": sha(supp_bytes)
        },
        "checks": {
            "canonical_source": true,
            "canonical_target": true,
            "equal_projection": true,
            "exact_reverse_bytes": true,
            "reverse": {"bytes": src_bytes.len(), "sha256": sha(src_bytes)}
        },
        "excluded": ["runtime equivalence", "deployment authorization"]
    })
}

fn real_workload_review_v2(f: &Files) -> Value {
    let src_bytes = &f["source.pod.json"];
    let cand_bytes = &f["candidate.nixos.json"];
    let supp_bytes = &f["candidate.nix"];
    json!({
        "format": "critx.workload-review/2",
        "profile": "critx.workload-spec/2",
        "decision": "projection-only-review",
        "applied": false,
        "attestations": {"projection_only": true, "public_literals": true},
        "source": {
            "format": "compose",
            "key": "source.pod.json",
            "bytes": src_bytes.len(),
            "sha256": sha(src_bytes)
        },
        "candidate": {
            "format": "nixos",
            "name": "candidate.nixos.json",
            "bytes": cand_bytes.len(),
            "sha256": sha(cand_bytes)
        },
        "supplement": {
            "name": "candidate.nix",
            "evaluated": false,
            "bytes": supp_bytes.len(),
            "sha256": sha(supp_bytes)
        },
        "services": [{"id": "attic-7", "image": IMAGE}],
        "dispositions": {
            "preserved": ["image", "args"],
            "reconstructed": ["env"],
            "context_only": ["labels"],
            "blocked": []
        },
        "checks": {
            "secret_screen_passed": true,
            "readback_equal": true,
            "port_conflicts": [],
            "mount_conflicts": []
        },
        "excluded": ["runtime equivalence", "deployment authorization"]
    })
}

#[test]
fn public_workload_v1_fails_closed_and_binds_originals() {
    let f = originals();
    let public = real_public_workload(&f);
    assert!(verify(&f, &public).unwrap().complete());

    let mut quadlet_public = public.clone();
    quadlet_public["supplement"] = Value::Null;
    quadlet_public["candidate"]["format"] = json!("quadlet");
    quadlet_public["candidate"]["name"] = json!("candidate.container.review");
    assert!(verify(&f, &quadlet_public).unwrap().complete());

    for (path, value) in [
        ("/applied", json!(true)),
        ("/attestations/projection_only", json!(false)),
        ("/attestations/public_literals", json!(false)),
        ("/supplement/evaluated", json!(true)),
        ("/decision", json!("approve")),
    ] {
        let mut bad = public.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert_eq!(verify(&f, &bad).unwrap_err().code, Code::MalformedInput);
    }

    let mut blocked = public.clone();
    blocked["decision"] = json!("blocked");
    assert!(!verify(&f, &blocked).unwrap().complete());

    let mut mismatch_comp = public.clone();
    mismatch_comp["comparison"] = json!({"equal": false, "differences": ["image"], "observed": {"bytes": 1, "sha256": "a".repeat(64)}});
    assert!(!verify(&f, &mismatch_comp).unwrap().complete());

    let mut inv_mismatch = public.clone();
    inv_mismatch["inventory_matches"] = json!(false);
    assert!(!verify(&f, &inv_mismatch).unwrap().complete());

    for name in ["candidate.nixos.json", "candidate.nix"] {
        let mut changed = originals();
        changed.insert(name.into(), b"tampered".to_vec());
        assert_eq!(
            verify(&changed, &public).unwrap_err().code,
            Code::BindingMismatch
        );
    }
}

#[test]
fn workload_review_v2_fails_closed_and_binds_originals() {
    let f = originals();
    let review2 = real_workload_review_v2(&f);
    assert!(verify(&f, &review2).unwrap().complete());

    for (path, value) in [
        ("/applied", json!(true)),
        ("/attestations/projection_only", json!(false)),
        ("/attestations/public_literals", json!(false)),
        ("/supplement/evaluated", json!(true)),
        ("/decision", json!("approve")),
    ] {
        let mut bad = review2.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert_eq!(verify(&f, &bad).unwrap_err().code, Code::MalformedInput);
    }

    for (mutate, expected_reason) in [
        (
            Box::new(|v: &mut Value| v["decision"] = json!("blocked")) as Box<dyn Fn(&mut Value)>,
            "blocked",
        ),
        (
            Box::new(|v: &mut Value| v["decision"] = json!("partial-review-with-loss")),
            "partial-review-with-loss",
        ),
        (
            Box::new(|v: &mut Value| v["dispositions"]["blocked"] = json!(["privileged"])),
            "blocked_dispositions",
        ),
        (
            Box::new(|v: &mut Value| v["checks"]["secret_screen_passed"] = json!(false)),
            "secret_screen_failed",
        ),
        (
            Box::new(|v: &mut Value| v["checks"]["readback_equal"] = json!(false)),
            "readback_mismatch",
        ),
        (
            Box::new(|v: &mut Value| v["checks"]["port_conflicts"] = json!(["8080/tcp"])),
            "port_conflicts",
        ),
        (
            Box::new(|v: &mut Value| v["checks"]["mount_conflicts"] = json!(["/data"])),
            "mount_conflicts",
        ),
        (
            Box::new(|v: &mut Value| v["inventory_matches"] = json!(false)),
            "inventory_mismatch",
        ),
    ] {
        let mut failed = review2.clone();
        mutate(&mut failed);
        let exam = verify(&f, &failed).unwrap();
        assert!(!exam.complete(), "{expected_reason}");
        assert!(
            exam.obligations
                .iter()
                .any(|o| o.outcome == Outcome::Fail && o.reason == expected_reason),
            "{expected_reason}: {:?}",
            exam.obligations
        );
    }

    for name in ["source.pod.json", "candidate.nixos.json", "candidate.nix"] {
        let mut changed = originals();
        changed.insert(name.into(), b"tampered".to_vec());
        assert_eq!(
            verify(&changed, &review2).unwrap_err().code,
            Code::BindingMismatch
        );
    }

    // Missing keyed candidate in Verify mode must refuse with MissingArtifact.
    let mut missing_cand = originals();
    missing_cand.remove("candidate.nixos.json");
    assert_eq!(
        verify(&missing_cand, &review2).unwrap_err().code,
        Code::MissingArtifact
    );
}

#[test]
fn workload_review_v2_reconciles_dual_trace_refs() {
    let trace_bytes =
        br#"{"format":"regen.element-trace/1","layers":[{"id":"src"}],"steps":[{"id":"s1"}]}"#;
    let mut f = originals();
    f.insert("element-trace.json".into(), trace_bytes.to_vec());
    let trace_ref = json!({
        "format": "regen.element-trace/1",
        "name": "element-trace.json",
        "bytes": trace_bytes.len(),
        "sha256": sha(trace_bytes)
    });

    // Identical element_trace and trace deduplicate cleanly without tripping duplicate-key refusal.
    let mut same = real_workload_review_v2(&f);
    same["element_trace"] = trace_ref.clone();
    same["trace"] = trace_ref.clone();
    assert!(verify(&f, &same).unwrap().complete());

    // Divergent digest, byte length, or key between element_trace and trace refuses at /trace.
    for (field, bad) in [
        ("sha256", json!("f".repeat(64))),
        ("bytes", json!(trace_bytes.len() + 1)),
        ("name", json!("other-trace.json")),
    ] {
        let mut conflict = same.clone();
        conflict["trace"][field] = bad;
        let err = verify(&f, &conflict).unwrap_err();
        assert_eq!(err.code, Code::MalformedInput, "{field}");
        assert_eq!(err.pointer, "/trace", "{field}");
    }
}

#[test]
fn rollout_manifest_deadlock_diagnostic_with_service_fails_closed() {
    let f = originals();
    let mut deadlocked = real_rollout_review(&f, "unsupported");
    deadlocked["diagnostics"] = json!([{
        "code": "rollout_availability_deadlock",
        "service": "api"
    }]);
    deadlocked["rollout_availability"] = json!([{"service": "api", "deadlocked": true}]);

    let exam = verify(&f, &deadlocked).unwrap();
    assert!(!exam.complete());
    assert!(exam.obligations.iter().any(|o| {
        o.criterion == "rollout-diagnostic"
            && o.target == "api"
            && o.reason == "rollout_availability_deadlock"
            && o.outcome == Outcome::Fail
    }));
    assert!(
        exam.obligations
            .iter()
            .any(|o| o.criterion == "rollout" && o.outcome == Outcome::Fail)
    );

    deadlocked["diagnostics"][0]["service"] = json!("   ");
    let err = verify(&f, &deadlocked).unwrap_err();
    assert_eq!(err.code, Code::MalformedInput);
    assert_eq!(err.pointer, "/diagnostics");
}

fn real_stack_verdict(f: &Files) -> Value {
    json!({
        "format": "critx.stack-verdict/1",
        "status": "BLOCKED",
        "input_sha256": sha(&f["plan.json"]),
        "launch_fixture_sha256": sha(&f["source.pod.json"]),
        "profile": "critx.public-workload/1",
        "scope": {"authority": "orchid-east", "namespace": "pond", "snapshot": 23},
        "objects": [
            ["orchid-east", 23, "pond", "ConfigMap", "route-config", 13],
            ["orchid-east", 23, "pond", "Deployment", "reviewer", 11]
        ],
        "edges": [
            {
                "serial": 7,
                "provider": ["orchid-east", 23, "pond", "ConfigMap", "route-config", 13],
                "consumer": ["orchid-east", 23, "pond", "Deployment", "reviewer", 11],
                "condition": "required-key-availability",
                "evidence": "unobserved"
            }
        ],
        "policy": {"desired": 4, "extra": 2, "floor": 3, "distinct_hosts_at_full_overlap": 6},
        "shared_fields": ["logical", "image", "argv", "env"],
        "requested": ["argv", "image", "replicas", "service"],
        "routes": [
            {
                "target": "nixos",
                "status": "BLOCKED",
                "reason": "no-stack-adapter",
                "unresolved": [
                    {"need": "configBinding", "basis": "key-update-and-delivery"},
                    {"need": "service", "basis": "routing-and-membership"}
                ],
                "candidate": null,
                "applied": false
            },
            {
                "target": "quadlet",
                "status": "BLOCKED",
                "reason": "no-stack-adapter",
                "unresolved": [
                    {"need": "service", "basis": "routing-and-membership"}
                ],
                "candidate": null,
                "applied": false
            }
        ],
        "diagram": {"format": "regen.diagram/1", "id": "stack-review"}
    })
}

#[test]
fn real_stack_verdict_surfaces_per_route_obligations_and_refuses_application() {
    let f = originals();
    let stack = real_stack_verdict(&f);
    let e = verify(&f, &stack).unwrap();
    assert!(!e.complete());
    assert_eq!(
        e.obligations
            .iter()
            .filter(|o| o.criterion == "unresolved" && o.outcome == Outcome::Fail && o.required)
            .count(),
        3
    );
    assert!(e.obligations.iter().any(|o| o.criterion == "unresolved"
        && o.target == "nixos:configBinding"
        && o.reason == "unresolved_obligation:key-update-and-delivery"));

    let mut applied = stack.clone();
    applied["routes"][0]["applied"] = json!(true);
    assert_eq!(verify(&f, &applied).unwrap_err().code, Code::MalformedInput);

    let mut bad_candidate = stack.clone();
    bad_candidate["routes"][0]["candidate"] = json!("candidate.nix");
    assert_eq!(
        verify(&f, &bad_candidate).unwrap_err().code,
        Code::MalformedInput
    );

    let mut ready = stack;
    ready["status"] = json!("READY");
    for route in ready["routes"].as_array_mut().unwrap() {
        route["status"] = json!("READY");
        route["reason"] = json!("projection-ready");
        route["unresolved"] = json!([]);
    }
    assert!(verify(&f, &ready).unwrap().complete());
}

fn real_rollout_review(f: &Files, status: &str) -> Value {
    let (evidence, outstanding, diagnostics) = match status {
        "proposal" => (Value::Null, json!([2, 1]), json!([])),
        "supported" => (
            json!({"bytes": f["observations.json"].len(), "sha256": sha(&f["observations.json"])}),
            json!([]),
            json!([]),
        ),
        _ => (
            json!({"bytes": f["observations.json"].len(), "sha256": sha(&f["observations.json"])}),
            json!([2]),
            json!([{"code": "observation_negative", "row": 1, "serial": 2}]),
        ),
    };
    json!({
        "format": "critx.rollout-review/1",
        "generation": 1,
        "status": status,
        "applied": false,
        "scope": "Offline only. Supplied rows are not authenticated; no deployment or activation was performed.",
        "input": {"bytes": f["plan.json"].len(), "sha256": sha(&f["plan.json"])},
        "evidence": evidence,
        "slots": [
            {"key": ["quadlet", 8, 1, 1], "wave": 0},
            {"key": ["quadlet", 8, 1, 2], "wave": 1}
        ],
        "strict_dependencies": [],
        "membership": [],
        "advisories": [],
        "external_providers": [],
        "obligations": [],
        "outstanding": outstanding,
        "diagnostics": diagnostics,
        "diagram": null,
        "diagram_omitted": null
    })
}

#[test]
fn real_rollout_review_distinguishes_proposal_supported_unsupported_and_extensions() {
    let f = originals();
    let proposal = real_rollout_review(&f, "proposal");
    let exam = verify(&f, &proposal).unwrap();
    assert!(!exam.complete());
    assert!(
        exam.obligations
            .iter()
            .any(|o| o.reason == "unobserved_proposal" && o.outcome == Outcome::Unknown)
    );
    assert_eq!(
        exam.obligations
            .iter()
            .filter(|o| o.criterion == "guard" && o.outcome == Outcome::Unknown)
            .count(),
        2
    );

    let unsupported = real_rollout_review(&f, "unsupported");
    let exam = verify(&f, &unsupported).unwrap();
    assert!(!exam.complete());
    assert!(
        exam.obligations
            .iter()
            .any(|o| o.criterion == "rollout-diagnostic"
                && o.target == "2"
                && o.reason == "observation_negative"
                && o.outcome == Outcome::Fail)
    );

    let supported = real_rollout_review(&f, "supported");
    assert!(verify(&f, &supported).unwrap().complete());

    let mut applied = supported.clone();
    applied["applied"] = json!(true);
    assert_eq!(verify(&f, &applied).unwrap_err().code, Code::MalformedInput);

    let mut conflicted = supported.clone();
    conflicted["conflicts"] = json!([{"reason": "shared_port"}]);
    let exam = verify(&f, &conflicted).unwrap();
    assert!(!exam.complete());
    assert!(
        exam.obligations
            .iter()
            .any(|o| o.criterion == "rollout-conflict" && o.outcome == Outcome::Fail)
    );

    let mut deadlocked = supported.clone();
    deadlocked["availability"] = json!({"deadlocked": true, "budget": "pdb-floor"});
    let exam = verify(&f, &deadlocked).unwrap();
    assert!(!exam.complete());
    assert!(
        exam.obligations
            .iter()
            .any(|o| o.criterion == "rollout-availability" && o.outcome == Outcome::Fail)
    );

    let mut keyed = supported;
    keyed["input"]["key"] = json!("plan.json");
    keyed["evidence"]["key"] = json!("observations.json");
    assert!(verify(&f, &keyed).unwrap().complete());

    let mut missing_obs = originals();
    missing_obs.remove("observations.json");
    assert_eq!(
        verify(&missing_obs, &keyed).unwrap_err().code,
        Code::MissingArtifact
    );

    let mut tampered_obs = originals();
    tampered_obs.insert("observations.json".into(), b"tampered".to_vec());
    assert_eq!(
        verify(&tampered_obs, &keyed).unwrap_err().code,
        Code::BindingMismatch
    );

    // Unkeyed rollout evidence still catches a tampered body whose original digest is sealed in the inventory.
    let unkeyed_supported = real_rollout_review(&f, "supported");
    let mut files_with_stale_body = originals();
    files_with_stale_body.insert(
        "record.json".into(),
        serde_json::to_vec(&unkeyed_supported).unwrap(),
    );
    let inv = seal(&mut files_with_stale_body);
    files_with_stale_body.insert("observations.json".into(), b"tampered-after-seal".to_vec());
    let sel = Selection {
        subjects: vec![binding(
            "record.json",
            &files_with_stale_body["record.json"],
            "critx.rollout-review/1",
        )],
        inventory: Some(inv),
        ..Default::default()
    };
    assert_eq!(
        evaluate(Purpose::Verify, &sel, &files_with_stale_body)
            .unwrap_err()
            .code,
        Code::BindingMismatch
    );
}

fn trace(f: &Files) -> Value {
    json!({"format":"critx.trace-plan/1","scope":"health","requirements":["HTH-002"],
        "reports":[pin(f,"health.xml"),pin(f,"clock.xml")],
        "links":[{"serial":1,"requirement_id":"HTH-002","test_key":"health.xml","test_case":"ISF-HTH-002","origin":"recorded"}]})
}

#[test]
fn directed_trace_cannot_borrow_a_pass_or_credit_an_inference() {
    let mut f = originals();
    assert!(verify(&f, &trace(&f)).unwrap().complete());
    let mut swapped = trace(&f);
    swapped["links"][0]["test_key"] = json!("clock.xml");
    assert!(!verify(&f, &swapped).unwrap().complete());
    let mut inferred = trace(&f);
    inferred["links"][0]["origin"] = json!("inferred");
    assert!(
        verify(&f, &inferred)
            .unwrap()
            .obligations
            .iter()
            .any(|o| o.reason == "inferred_link_unverified"
                && o.required
                && o.outcome == Outcome::Unknown)
    );
    let mut extra = trace(&f);
    extra["requirements"] = json!(["HTH-002", "HTH-003"]);
    assert!(!verify(&f, &extra).unwrap().complete());
    for attr in ["disabled='true'", "status='notrun' result='suppressed'"] {
        f.insert(
            "health.xml".into(),
            format!("<testsuite name='health'><testcase name='ISF-HTH-002' {attr}/></testsuite>")
                .into_bytes(),
        );
        assert!(!verify(&f, &trace(&f)).unwrap().complete());
    }
}

#[test]
fn trace_rejects_repeated_serials_edges_and_stale_reports() {
    let mut f = originals();
    let mut plan = trace(&f);
    f.insert(
        "requirements".into(),
        serde_json::to_vec(&legacy_requirements(&f)).unwrap(),
    );
    plan["requirements"] = json!(pin(&f, "requirements"));
    assert!(verify(&f, &plan).unwrap().complete());
    let mut duplicate = plan.clone();
    duplicate["links"] = json!([plan["links"][0], plan["links"][0]]);
    duplicate["links"][1]["serial"] = json!(2);
    assert!(verify(&f, &duplicate).is_err());
    duplicate["links"][1]["serial"] = json!(1);
    duplicate["links"][1]["test_case"] = json!("another");
    assert!(verify(&f, &duplicate).is_err());
    f.insert("health.xml".into(), vec![2]);
    assert_eq!(verify(&f, &plan).unwrap_err().code, Code::BindingMismatch);
}

#[test]
fn trace_binds_real_regen_requirement_set_without_mapping() {
    let mut f = originals();
    f.insert(
        "reqset.json".into(),
        serde_json::to_vec(&real_requirement_set(&f)).unwrap(),
    );
    let plan = json!({
        "format": "critx.trace-plan/1",
        "scope": "health",
        "requirements": pin(&f, "reqset.json"),
        "reports": [pin(&f, "health.xml")],
        "links": [{
            "serial": 1,
            "requirement_id": "REQ-HTH-2",
            "test_key": "health.xml",
            "test_case": "ISF-HTH-002",
            "origin": "recorded"
        }]
    });
    assert!(verify(&f, &plan).unwrap().complete());
}

#[test]
fn trace_can_read_a_bound_canonical_test_examination() {
    let mut f = originals();
    let s = Selection {
        subjects: vec![binding("health.xml", &f["health.xml"], "junit")],
        preset: Some("required-tests-passed".into()),
        ..Default::default()
    };
    let e = evaluate(Purpose::Test, &s, &f).unwrap();
    f.insert("saved".into(), e.canonical_bytes().unwrap());
    let mut plan = trace(&f);
    plan["reports"] = json!([pin(&f, "saved")]);
    plan["links"][0]["test_key"] = json!("saved");
    assert!(verify(&f, &plan).unwrap().complete());
}

#[test]
fn exact_file_coverage_needs_the_examined_revision() {
    let mut f = originals();
    let mut c = json!({"format":"critx.coverage-report/1","tool":"gcov","minimum_line_percent":6666,"minimum_branch_percent":5000,
        "files":[{"source":pin(&f,"source.c"),"eligible_lines":3,"covered_lines":2,"excluded_regions":0,"eligible_branches":2,"covered_branches":1}]});
    assert!(verify(&f, &c).unwrap().complete());
    c["minimum_line_percent"] = json!(6667);
    assert!(!verify(&f, &c).unwrap().complete());
    c["minimum_line_percent"] = json!(6666);
    c["minimum_branch_percent"] = json!(5001);
    assert!(!verify(&f, &c).unwrap().complete());
    c["minimum_branch_percent"] = json!(5000);
    for (field, value) in [
        ("covered_lines", 4),
        ("eligible_lines", 0),
        ("covered_branches", 3),
    ] {
        let mut bad = c.clone();
        bad["files"][0][field] = json!(value);
        assert!(verify(&f, &bad).is_err());
    }
    let mut no_branch = c.clone();
    no_branch["files"][0]
        .as_object_mut()
        .unwrap()
        .remove("covered_branches");
    assert!(verify(&f, &no_branch).is_err());
    no_branch["files"][0]
        .as_object_mut()
        .unwrap()
        .remove("eligible_branches");
    assert!(!verify(&f, &no_branch).unwrap().complete());
    f.insert("source.c".into(), b"edited".to_vec());
    assert_eq!(verify(&f, &c).unwrap_err().code, Code::BindingMismatch);
    f.remove("source.c");
    assert_eq!(verify(&f, &c).unwrap_err().code, Code::MissingArtifact);
}
