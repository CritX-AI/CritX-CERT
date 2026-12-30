#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes."
)]
mod support;
use critx_cert::*;
use serde_json::{Value, json};
use support::*;

fn examine_single(
    purpose: Purpose,
    reader: &str,
    name: &str,
    body: &[u8],
) -> ExamResult<Examination> {
    let mut files = Files::from([(name.into(), body.to_vec())]);
    let s = Selection {
        subjects: vec![binding(name, &files[name], reader)],
        inventory: Some(seal(&mut files)),
        ..Default::default()
    };
    evaluate(purpose, &s, &files)
}

fn valid_sbom(spec_version: &str) -> Value {
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "critx-cert",
                "bom-ref": "app-root",
                "hashes": [
                    {"alg": "SHA-256", "content": "a".repeat(64)}
                ]
            }
        },
        "components": [
            {
                "type": "library",
                "name": "serde",
                "bom-ref": "pkg-serde",
                "hashes": [
                    {"alg": "SHA-256", "content": "0123456789abcdef".repeat(4)},
                    {"alg": "SHA-384", "content": "0123456789abcdef".repeat(6)},
                    {"alg": "SHA-512", "content": "0123456789abcdef".repeat(8)}
                ],
                "components": [
                    {
                        "type": "library",
                        "name": "serde-derive",
                        "bom-ref": "pkg-serde-derive"
                    }
                ]
            }
        ],
        "dependencies": [
            {"ref": "app-root", "dependsOn": ["pkg-serde"]},
            {"ref": "pkg-serde", "dependsOn": ["pkg-serde-derive"]},
            {"ref": "pkg-serde-derive", "dependsOn": []}
        ],
        "compositions": [
            {"aggregate": "complete", "assemblies": ["app-root"]}
        ]
    })
}

#[test]
fn cyclonedx_accepts_complete_1_5_and_1_6_sboms() {
    for version in ["1.5", "1.6"] {
        let bytes = serde_json::to_vec(&valid_sbom(version)).unwrap();
        for purpose in [Purpose::Verify, Purpose::Report] {
            let exam = examine_single(purpose, "cyclonedx@1.6", "sbom.json", &bytes).unwrap();
            assert!(exam.complete(), "{version} {purpose:?}");
            assert_eq!(exam.options["sbom"]["spec_version"], version);
            assert_eq!(exam.options["sbom"]["components"], 3);
            assert_eq!(exam.options["sbom"]["bom_refs"], 3);
            assert!(exam.obligations.iter().any(|o| {
                o.criterion == "cyclonedx@1.6"
                    && o.outcome == Outcome::Pass
                    && o.reason == "complete_sbom"
            }));
        }
    }
}

#[test]
fn cyclonedx_rejects_duplicate_bom_refs_dangling_deps_and_self_cycles() {
    let malformed = |sbom: &Value| {
        assert_eq!(
            examine_single(
                Purpose::Verify,
                "cyclonedx@1.6",
                "sbom.json",
                &serde_json::to_vec(sbom).unwrap(),
            )
            .unwrap_err()
            .code,
            Code::MalformedInput
        );
    };

    let mut dup_top = valid_sbom("1.6");
    dup_top["components"][0]["bom-ref"] = json!("app-root");
    malformed(&dup_top);

    let mut dup_nested = valid_sbom("1.6");
    dup_nested["components"][0]["components"][0]["bom-ref"] = json!("pkg-serde");
    malformed(&dup_nested);

    let mut dangling_ref = valid_sbom("1.6");
    dangling_ref["dependencies"][0]["ref"] = json!("missing-component");
    malformed(&dangling_ref);

    let mut dangling_dep = valid_sbom("1.6");
    dangling_dep["dependencies"][0]["dependsOn"] = json!(["ghost-dep"]);
    malformed(&dangling_dep);

    let mut self_cycle = valid_sbom("1.6");
    self_cycle["dependencies"][1]["dependsOn"] = json!(["pkg-serde"]);
    malformed(&self_cycle);
}

#[test]
fn cyclonedx_rejects_malformed_hashes_and_unsupported_versions() {
    for (alg, content) in [
        ("SHA-256", "a".repeat(63)),
        ("SHA-256", "A".repeat(64)),
        ("SHA-384", "a".repeat(64)),
        ("SHA-512", "a".repeat(127)),
        ("SHA-256", "g".repeat(64)),
        ("UNKNOWN-ALG", "a".repeat(64)),
    ] {
        let mut bad_hash = valid_sbom("1.6");
        bad_hash["metadata"]["component"]["hashes"] = json!([{"alg": alg, "content": content}]);
        assert_eq!(
            examine_single(
                Purpose::Verify,
                "cyclonedx@1.6",
                "sbom.json",
                &serde_json::to_vec(&bad_hash).unwrap()
            )
            .unwrap_err()
            .code,
            Code::MalformedInput,
            "{alg}"
        );
    }

    for version in ["1.4", "1.7"] {
        let bad_ver = valid_sbom(version);
        assert_eq!(
            examine_single(
                Purpose::Verify,
                "cyclonedx@1.6",
                "sbom.json",
                &serde_json::to_vec(&bad_ver).unwrap()
            )
            .unwrap_err()
            .code,
            Code::MalformedInput
        );
    }
}

#[test]
fn cyclonedx_withholds_pass_when_compositions_are_incomplete_or_unknown() {
    for aggregate in [
        "incomplete",
        "incomplete_first_party_only",
        "incomplete_third_party_only",
        "unknown",
    ] {
        let mut sbom = valid_sbom("1.6");
        sbom["compositions"] = json!([
            {"bom-ref": "comp-third-party", "aggregate": aggregate, "assemblies": ["pkg-serde"]}
        ]);
        let exam = examine_single(
            Purpose::Verify,
            "cyclonedx@1.6",
            "sbom.json",
            &serde_json::to_vec(&sbom).unwrap(),
        )
        .unwrap();
        assert!(!exam.complete(), "{aggregate}");
        assert!(exam.obligations.iter().any(|o| {
            o.criterion == "sbom-composition"
                && o.target == "comp-third-party"
                && o.outcome == Outcome::Unknown
                && o.reason == format!("incomplete_composition:{aggregate}")
        }));
        assert!(exam.obligations.iter().any(|o| {
            o.criterion == "cyclonedx@1.6"
                && o.outcome == Outcome::Unknown
                && o.reason == "incomplete_composition"
        }));
    }
}

#[test]
fn otr_accepts_closed_histories_across_namespaces_and_separates_outcomes() {
    let valid_cases = [
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"<e:events xmlns:e="https://schemas.opentest4j.org/reporting/events/0.2.0" xmlns:c="https://schemas.opentest4j.org/reporting/core/0.2.0">"#,
            r#"<c:infrastructure><c:hostName>ci-1</c:hostName></c:infrastructure>"#,
            r#"<e:started id="1" name="SuiteA" time="2026-01-01T00:00:00Z"/>"#,
            r#"<e:started id="2" parentId="1" name="test_ok" time="2026-01-01T00:00:01Z"/>"#,
            r#"<e:finished id="2" time="2026-01-01T00:00:02Z"><c:result status="SUCCESSFUL"/></e:finished>"#,
            r#"<e:finished id="1" time="2026-01-01T00:00:03Z"><c:result status="SUCCESSFUL"/></e:finished>"#,
            r#"</e:events>"#
        ),
        concat!(
            r#"<e:events xmlns:e="https://schemas.opentest4j.org/reporting/events/0.1.0">"#,
            r#"<e:started id="1" name="only_test" time="2026-01-01T00:00:00Z"/>"#,
            r#"<e:finished id="1" time="2026-01-01T00:00:01Z"><result status="SUCCESSFUL"/></e:finished>"#,
            r#"</e:events>"#
        ),
        concat!(
            r#"<e:events xmlns:e="https://schemas.opentest4j.org/reporting/events/git/1">"#,
            r#"<started id="1" name="root"/><finished id="1"><result status="SUCCESSFUL"/></finished>"#,
            r#"</e:events>"#
        ),
        r#"<events><started id="1" name="plain"/><finished id="1"><result status="SUCCESSFUL"/></finished></events>"#,
    ];
    for xml in valid_cases {
        for purpose in [Purpose::Test, Purpose::Verify, Purpose::Report] {
            let exam = examine_single(purpose, "otr@1", "events.xml", xml.as_bytes()).unwrap();
            assert!(exam.complete(), "{purpose:?}: {xml}");
            assert_eq!(exam.options["otr"]["closed"], true);
            assert!(exam.obligations.iter().any(|o| {
                o.criterion == "otr@1" && o.outcome == Outcome::Pass && o.reason == "all_successful"
            }));
        }
    }

    let failed_xml = concat!(
        r#"<events>"#,
        r#"<started id="1" name="SuiteA"/>"#,
        r#"<started id="2" parentId="1" name="test_fail"/>"#,
        r#"<finished id="2"><result status="FAILED"/></finished>"#,
        r#"<finished id="1"><result status="SUCCESSFUL"/></finished>"#,
        r#"</events>"#
    );
    let failed =
        examine_single(Purpose::Test, "otr@1", "events.xml", failed_xml.as_bytes()).unwrap();
    assert!(!failed.complete());
    assert!(failed.obligations.iter().any(|o| {
        o.criterion == "otr-test"
            && o.target == r#"["SuiteA","test_fail"]"#
            && o.outcome == Outcome::Fail
    }));
    assert!(
        failed
            .obligations
            .iter()
            .any(|o| o.criterion == "otr@1" && o.outcome == Outcome::Fail)
    );

    for status in ["ABORTED", "SKIPPED"] {
        let xml = format!(
            r#"<events><started id="1" name="SuiteA"/><started id="2" parentId="1" name="case"/><finished id="2"><result status="{status}"/></finished><finished id="1"><result status="SUCCESSFUL"/></finished></events>"#
        );
        let exam = examine_single(Purpose::Test, "otr@1", "events.xml", xml.as_bytes()).unwrap();
        assert!(!exam.complete(), "{status}");
        assert!(
            exam.obligations
                .iter()
                .any(|o| o.criterion == "otr@1" && o.outcome == Outcome::Unknown),
            "{status}"
        );
    }

    let empty = examine_single(Purpose::Test, "otr@1", "events.xml", b"<events/>").unwrap();
    assert!(!empty.complete());
    assert!(empty.obligations.iter().any(|o| {
        o.criterion == "otr@1" && o.outcome == Outcome::Unknown && o.reason == "no_leaf_tests"
    }));

    let container_fail = concat!(
        r#"<events>"#,
        r#"<started id="1" name="SuiteA"/>"#,
        r#"<started id="2" parentId="1" name="leaf_ok"/>"#,
        r#"<finished id="2"><result status="SUCCESSFUL"/></finished>"#,
        r#"<finished id="1"><result status="FAILED"/></finished>"#,
        r#"</events>"#
    );
    let exam = examine_single(
        Purpose::Test,
        "otr@1",
        "events.xml",
        container_fail.as_bytes(),
    )
    .unwrap();
    assert!(!exam.complete());
    assert!(
        exam.obligations
            .iter()
            .any(|o| o.criterion == "otr-container" && o.outcome == Outcome::Fail)
    );
}

#[test]
fn otr_enforces_closed_history_and_xml_security_invariants() {
    let invalid_cases = [
        (
            "duplicate started id",
            r#"<events><started id="1" name="a"/><started id="1" name="b"/><finished id="1"><result status="SUCCESSFUL"/></finished></events>"#,
        ),
        (
            "undeclared parentId",
            r#"<events><started id="2" parentId="1" name="child"/><finished id="2"><result status="SUCCESSFUL"/></finished></events>"#,
        ),
        (
            "self parentId cycle",
            r#"<events><started id="1" parentId="1" name="self"/><finished id="1"><result status="SUCCESSFUL"/></finished></events>"#,
        ),
        (
            "orphan unclosed started",
            r#"<events><started id="1" name="open"/></events>"#,
        ),
        (
            "finished without started",
            r#"<events><finished id="99"><result status="SUCCESSFUL"/></finished></events>"#,
        ),
        (
            "duplicate finished",
            r#"<events><started id="1" name="a"/><finished id="1"><result status="SUCCESSFUL"/></finished><finished id="1"><result status="SUCCESSFUL"/></finished></events>"#,
        ),
        (
            "finished missing result",
            r#"<events><started id="1" name="a"/><finished id="1"/></events>"#,
        ),
        (
            "invalid result status",
            r#"<events><started id="1" name="a"/><finished id="1"><result status="PASSED"/></finished></events>"#,
        ),
        (
            "DTD rejected",
            r#"<!DOCTYPE events [<!ENTITY xxe "bad">]><events/>"#,
        ),
        ("PI rejected", "<?pi x?><events/>"),
        ("unescaped attribute", "<events unused='<'/>"),
        (
            "illegal character",
            "<events><reported>\0</reported></events>",
        ),
        ("invalid markup", "<events><reported 1bad='x'/></events>"),
        (
            "external entity rejected",
            r#"<events><started id="1" name="&xxe;"/><finished id="1"><result status="SUCCESSFUL"/></finished></events>"#,
        ),
        (
            "wrong namespace rejected",
            r#"<e:events xmlns:e="https://example.invalid/other"/>"#,
        ),
    ];
    for (label, xml) in invalid_cases {
        let err = examine_single(Purpose::Test, "otr@1", "events.xml", xml.as_bytes()).unwrap_err();
        assert_eq!(err.code, Code::MalformedInput, "{label}");
    }

    let depth = Limits::default().json.max_depth;
    let nested = format!(
        "<events><started id='1' name='a'>{}{}</started><finished id='1'><result status='SUCCESSFUL'/></finished></events>",
        "<m>".repeat(depth),
        "</m>".repeat(depth)
    );
    let err = examine_single(Purpose::Test, "otr@1", "events.xml", nested.as_bytes()).unwrap_err();
    assert_eq!(err.code, Code::Limit);
}

#[test]
fn cyclonedx_enforces_bounded_json_limits() {
    let depth = Limits::default().json.max_depth;
    let mut nested = json!({"type": "library", "name": "leaf", "bom-ref": "leaf"});
    for i in 0..depth {
        nested = json!({
            "type": "library",
            "name": format!("layer-{i}"),
            "bom-ref": format!("ref-{i}"),
            "components": [nested]
        });
    }
    let sbom = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [nested]
    });
    let err = examine_single(
        Purpose::Verify,
        "cyclonedx@1.6",
        "sbom.json",
        &serde_json::to_vec(&sbom).unwrap(),
    )
    .unwrap_err();
    assert_eq!(err.code, Code::Limit);
}

#[test]
fn catalog_compliance_fixtures_pass_their_readers() {
    let review = include_bytes!("fixtures/compliance/workload-review-v2.json");
    assert!(
        examine_single(
            Purpose::Report,
            "critx.workload-review/2",
            "workload-review-v2.json",
            review,
        )
        .unwrap()
        .complete()
    );
    let sbom = include_bytes!("fixtures/compliance/sbom-cyclonedx-1.6.json");
    assert!(
        examine_single(
            Purpose::Verify,
            "cyclonedx@1.6",
            "sbom-cyclonedx-1.6.json",
            sbom,
        )
        .unwrap()
        .complete()
    );
    let otr = include_bytes!("fixtures/compliance/events-otr-1.xml");
    assert!(
        examine_single(Purpose::Test, "otr@1", "events-otr-1.xml", otr)
            .unwrap()
            .complete()
    );
}

#[cfg(feature = "cli")]
#[test]
fn cli_runs_workload_review_v2_cyclonedx_and_otr_end_to_end() {
    let exe = env!("CARGO_BIN_EXE_critx-cert");
    for (args, expected_exit) in [
        (
            &[
                "report",
                "tests/fixtures/compliance/workload-review-v2.json",
                "--reader",
                "critx.workload-review/2",
            ][..],
            0,
        ),
        (
            &[
                "verify",
                "tests/fixtures/compliance/sbom-cyclonedx-1.6.json",
                "--reader",
                "cyclonedx@1.6",
            ][..],
            0,
        ),
        (
            &[
                "test",
                "tests/fixtures/compliance/events-otr-1.xml",
                "--reader",
                "otr@1",
            ][..],
            0,
        ),
    ] {
        let out = std::process::Command::new(exe).args(args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(expected_exit),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[cfg(feature = "mcp")]
#[test]
fn mcp_evaluates_workload_review_v2_cyclonedx_and_otr() {
    for (op, entry, reader, content) in [
        (
            "report",
            "review.json",
            "critx.workload-review/2",
            include_str!("fixtures/compliance/workload-review-v2.json"),
        ),
        (
            "verify",
            "sbom.json",
            "cyclonedx@1.6",
            include_str!("fixtures/compliance/sbom-cyclonedx-1.6.json"),
        ),
        (
            "test",
            "events.xml",
            "otr@1",
            include_str!("fixtures/compliance/events-otr-1.xml"),
        ),
    ] {
        let req = json!({
            "operation": op,
            "entry": entry,
            "options": {"reader": reader},
            "artifacts": [{"path": entry, "content": content}]
        });
        let (code, body) = mcp::evaluate(serde_json::from_value(req).unwrap(), None);
        assert_eq!(code, 0, "{reader}: {}", String::from_utf8_lossy(&body));
    }
}

#[test]
fn workload_review_v2_accepts_all_ten_deployment_formats_and_element_trace_refs() {
    let formats = [
        ("ansible", "candidate.ansible.yaml"),
        ("terraform", "candidate.tf"),
        ("puppet", "candidate.pp"),
        ("chef", "candidate.rb"),
        ("salt", "candidate.sls"),
        ("compose", "candidate.compose.yaml"),
        ("quadlet", "candidate.container.review"),
        ("k8s", "candidate.k8s.yaml"),
        ("pod", "candidate.pod.json"),
        ("nixos", "candidate.nixos.json"),
    ];
    for (idx, &(src_fmt, _)) in formats.iter().enumerate() {
        let (dst_fmt, dst_name) = formats[(idx + 1) % formats.len()];
        let receipt = json!({
            "format": "critx.workload-review/2",
            "profile": "critx.workload-spec/2",
            "decision": "projection-only-review",
            "applied": false,
            "attestations": {"projection_only": true, "public_literals": true},
            "source": {
                "format": src_fmt,
                "bytes": 128,
                "sha256": "1111111111111111111111111111111111111111111111111111111111111111"
            },
            "candidate": {
                "format": dst_fmt,
                "name": dst_name,
                "bytes": 256,
                "sha256": "2222222222222222222222222222222222222222222222222222222222222222"
            },
            "element_trace": {
                "format": "regen.element-trace/1",
                "name": "element-trace.json",
                "bytes": 512,
                "sha256": "3333333333333333333333333333333333333333333333333333333333333333"
            },
            "services": [{"id": "ledger", "image": "ghcr.io/critx/ledger@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}],
            "dispositions": {"preserved": ["image"], "reconstructed": [], "context_only": [], "blocked": []},
            "checks": {"secret_screen_passed": true, "readback_equal": true, "port_conflicts": [], "mount_conflicts": []},
            "excluded": ["runtime equivalence", "deployment authorization"]
        });
        let exam = examine_single(
            Purpose::Report,
            "critx.workload-review/2",
            "receipt.json",
            &serde_json::to_vec(&receipt).unwrap(),
        )
        .unwrap();
        assert!(exam.complete(), "{src_fmt} -> {dst_fmt} failed in CERT");
    }

    verify_workload_review_v2_element_trace_binding();
}

fn verify_workload_review_v2_element_trace_binding() {
    // Verify mode (Purpose::Verify against sealed inventory) requires the referenced element_trace
    // body to exist and match its SHA-256 binding, rejecting missing or tampered traces (ADV1-05).
    let src_bytes = b"services:\n  ledger:\n    image: ghcr.io/critx/ledger@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
    let cand_bytes = b"resource \"docker_container\" \"ledger\" {}\n";
    let trace_bytes =
        br#"{"format":"regen.element-trace/1","layers":[{"id":"s"}],"steps":[{"id":"p"}]}"#;
    let hex_digest = |b: &[u8]| Bytes::of(key("x"), b).sha256.as_str().to_owned();
    let make_receipt = |trace_sha: String| {
        serde_json::to_vec(&json!({
            "format": "critx.workload-review/2",
            "profile": "critx.workload-spec/2",
            "decision": "projection-only-review",
            "applied": false,
            "attestations": {"projection_only": true, "public_literals": true},
            "source": {"format": "compose", "bytes": src_bytes.len(), "sha256": hex_digest(src_bytes)},
            "candidate": {"format": "terraform", "name": "candidate.tf", "bytes": cand_bytes.len(), "sha256": hex_digest(cand_bytes)},
            "element_trace": {"format": "regen.element-trace/1", "name": "element-trace.json", "bytes": trace_bytes.len(), "sha256": trace_sha},
            "services": [{"id": "ledger", "image": "ghcr.io/critx/ledger@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}],
            "dispositions": {"preserved": ["image"], "reconstructed": [], "context_only": [], "blocked": []},
            "checks": {"secret_screen_passed": true, "readback_equal": true, "port_conflicts": [], "mount_conflicts": []},
            "excluded": ["runtime equivalence", "deployment authorization"]
        }))
        .unwrap()
    };

    let verify_receipt = |mut files: Files| {
        let s = Selection {
            subjects: vec![binding(
                "receipt.json",
                &files["receipt.json"],
                "critx.workload-review/2",
            )],
            inventory: Some(seal(&mut files)),
            ..Default::default()
        };
        evaluate(Purpose::Verify, &s, &files)
    };

    let valid_receipt = make_receipt(hex_digest(trace_bytes));
    let ok_exam = verify_receipt(Files::from([
        ("source.compose.yaml".into(), src_bytes.to_vec()),
        ("candidate.tf".into(), cand_bytes.to_vec()),
        ("element-trace.json".into(), trace_bytes.to_vec()),
        ("receipt.json".into(), valid_receipt.clone()),
    ]))
    .unwrap();
    assert!(ok_exam.complete());

    // Missing trace body in inventory must refuse with MissingArtifact.
    let err_missing = verify_receipt(Files::from([
        ("source.compose.yaml".into(), src_bytes.to_vec()),
        ("candidate.tf".into(), cand_bytes.to_vec()),
        ("receipt.json".into(), valid_receipt),
    ]))
    .unwrap_err();
    assert_eq!(err_missing.code, Code::MissingArtifact);

    // Tampered trace digest in receipt must refuse with BindingMismatch.
    let bad_receipt = make_receipt("f".repeat(64));
    let err_mismatch = verify_receipt(Files::from([
        ("source.compose.yaml".into(), src_bytes.to_vec()),
        ("candidate.tf".into(), cand_bytes.to_vec()),
        ("element-trace.json".into(), trace_bytes.to_vec()),
        ("receipt.json".into(), bad_receipt),
    ]))
    .unwrap_err();
    assert_eq!(err_mismatch.code, Code::BindingMismatch);
}

#[cfg(all(feature = "cli", feature = "archive"))]
#[test]
fn cli_tar_missing_second_inventory_member_fails_examination() {
    let dir = Scratch::new("xmembers-tar");
    let a_bytes = b"alpha\n";
    let b_bytes = b"beta\n";
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_ustar();
    header.set_size(a_bytes.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, "a.txt", &a_bytes[..])
        .unwrap();
    let tar_bytes = builder.into_inner().unwrap();

    let mut files = Files::from([
        ("a.txt".into(), a_bytes.to_vec()),
        ("b.txt".into(), b_bytes.to_vec()),
        ("bundle.tar".into(), tar_bytes),
    ]);
    seal(&mut files);
    for (name, bytes) in &files {
        std::fs::write(dir.0.join(name), bytes).unwrap();
    }

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_critx-cert"))
        .current_dir(&dir.0)
        .args([
            "verify",
            "bundle.tar",
            "--input",
            "inventory.json",
            "--reader",
            "archive",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "archive missing b.txt must fail with exit 1: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let exam: Value = serde_json::from_slice(&out.stdout).unwrap();
    let obligations = exam["obligations"].as_array().unwrap();
    assert!(obligations.iter().any(|row| {
        row["criterion"] == "member"
            && row["target"] == "a.txt"
            && row["outcome"] == "pass"
            && row["required"] == true
    }));
    assert!(obligations.iter().any(|row| {
        row["criterion"] == "member"
            && row["target"] == "b.txt"
            && row["outcome"] == "fail"
            && row["reason"] == "missing_member"
            && row["required"] == true
    }));
}

#[cfg(feature = "cli")]
fn prepared_run_files() -> Files {
    Files::from([
        (
            "plan-r1.json".into(),
            include_bytes!("fixtures/lifecycle/plan-r1.json").to_vec(),
        ),
        (
            "guidelines.lock".into(),
            include_bytes!("fixtures/lifecycle/guidelines.lock").to_vec(),
        ),
        (
            "family-map.json".into(),
            include_bytes!("fixtures/lifecycle/family-map.json").to_vec(),
        ),
        (
            "plan.json".into(),
            include_bytes!("support/run/plan.json").to_vec(),
        ),
        (
            "tool.toml".into(),
            include_bytes!("support/run/tool.toml").to_vec(),
        ),
        (
            "policy.json".into(),
            include_bytes!("support/run/policy.json").to_vec(),
        ),
        (
            "inputs.json".into(),
            include_bytes!("support/run/inputs.json").to_vec(),
        ),
        (
            "suite.xml".into(),
            include_bytes!("support/run/suite.xml").to_vec(),
        ),
        (
            "requested.json".into(),
            include_bytes!("support/run/requested.json").to_vec(),
        ),
        (
            "observed.json".into(),
            include_bytes!("support/run/observed.json").to_vec(),
        ),
        (
            "list.json".into(),
            include_bytes!("support/run/list.json").to_vec(),
        ),
        ("repo/src/lib.rs".into(), b"B".to_vec()),
    ])
}

#[cfg(feature = "cli")]
fn write_sealed_dir(root: &std::path::Path, sub: &str, mut files: Files) {
    seal(&mut files);
    for (name, bytes) in &files {
        let path = member_path(&root.join(sub), name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
}

#[cfg(feature = "cli")]
fn rebind_run_outputs(files: &Files, run: &mut Value) {
    for entry in run["outputs"].as_array_mut().unwrap() {
        let name = entry["key"].as_str().unwrap();
        *entry = json!(Bytes::of(key(name), &files[name]));
    }
}

#[cfg(feature = "cli")]
fn verify_run_relation(dir: &std::path::Path, relation: &str) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_critx-cert"))
        .current_dir(dir)
        .args([
            "verify",
            "run2.json",
            "--input",
            "run2/inventory.json",
            "--reader",
            "critx.run/1",
            "--view",
            "baseline:plan.json=base/inventory.json",
            "--view",
            "attempt:run2.json=run2/inventory.json",
            "--view",
            "attempt:run1.json=run1/inventory.json",
            "--original",
            "run1.json",
            "--relation",
            relation,
            "--output",
            "report=suite.xml=nextest-junit",
            "--format",
            "json",
        ])
        .output()
        .unwrap()
}

#[cfg(feature = "cli")]
#[test]
fn cli_exact_bytes_rejects_trailing_newline_that_member_outcomes_accepts() {
    let mut template = prepared_run_files();
    let mut base = template.clone();
    base.insert("repo/src/lib.rs".into(), b"A".to_vec());

    let mut run1_record: Value =
        serde_json::from_slice(include_bytes!("support/run/run-1.json")).unwrap();
    let mut run2_record = run1_record.clone();
    run1_record["id"] = json!("previous");
    rebind_run_outputs(&template, &mut run1_record);
    let mut run1_files = template.clone();
    run1_files.insert(
        "run1.json".into(),
        serde_json::to_vec(&run1_record).unwrap(),
    );

    template.get_mut("suite.xml").unwrap().push(b'\n');
    rebind_run_outputs(&template, &mut run2_record);
    let mut run2_files = template;
    run2_files.insert(
        "run1.json".into(),
        serde_json::to_vec(&run1_record).unwrap(),
    );
    run2_files.insert(
        "run2.json".into(),
        serde_json::to_vec(&run2_record).unwrap(),
    );

    let dir = Scratch::new("xrelation");
    write_sealed_dir(&dir.0, "base", base);
    write_sealed_dir(&dir.0, "run1", run1_files);
    write_sealed_dir(&dir.0, "run2", run2_files);

    let member_out = verify_run_relation(&dir.0, "member-outcomes");
    assert_eq!(
        member_out.status.code(),
        Some(0),
        "member-outcomes should pass with identical test outcomes: {}",
        String::from_utf8_lossy(&member_out.stdout)
    );
    let member_exam: Value = serde_json::from_slice(&member_out.stdout).unwrap();
    assert!(
        member_exam["obligations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| {
                row["criterion"] == "receipt-comparison"
                    && row["target"] == "run2.json"
                    && row["outcome"] == "pass"
            })
    );

    let exact_out = verify_run_relation(&dir.0, "exact-bytes");
    assert_eq!(
        exact_out.status.code(),
        Some(1),
        "exact-bytes must reject trailing newline drift with exit 1: {}",
        String::from_utf8_lossy(&exact_out.stdout)
    );
    let exact_exam: Value = serde_json::from_slice(&exact_out.stdout).unwrap();
    let obligations = exact_exam["obligations"].as_array().unwrap();
    assert!(obligations.iter().any(|row| {
        row["criterion"] == "receipt-comparison"
            && row["target"] == "run2.json"
            && row["outcome"] == "fail"
    }));
    assert!(obligations.iter().any(|row| {
        row["criterion"] == "receipt-field"
            && row["target"] == "report:suite.xml"
            && row["outcome"] == "fail"
    }));
}

#[test]
fn regen_v22_coverage_report_binds_sources_and_refuses_null_or_tampered() {
    let src_bytes = b"pub fn f() -> u32 {\n    42\n}\n";
    let lcov_bytes = b"TN:unit\nSF:src/lib.rs\nDA:1,1\nDA:2,1\nDA:3,0\nLF:3\nLH:2\nend_of_record\n";
    let src_sha = Bytes::of(key("src/lib.rs"), src_bytes)
        .sha256
        .as_str()
        .to_owned();
    let lcov_sha = Bytes::of(key("cov.info"), lcov_bytes)
        .sha256
        .as_str()
        .to_owned();
    let regen_report = json!({
        "format": "critx.coverage-report/1",
        "producer_format": "lcov",
        "input": {"bytes": lcov_bytes.len(), "sha256": lcov_sha},
        "sources": [{"uri": "src/lib.rs", "sha256": src_sha, "length": src_bytes.len()}],
        "summary": {
            "files": 1,
            "lines_found": 3,
            "lines_hit": 2,
            "branches_found": 0,
            "branches_hit": 0
        },
        "files": [{
            "path": "src/lib.rs",
            "source_sha256": src_sha,
            "lines_found": 3,
            "lines_hit": 2,
            "branches_found": 0,
            "branches_hit": 0,
            "uncovered_lines": [3],
            "uncovered_branches": []
        }],
        "scope": "Offline parsed coverage inventory. No test execution or certification authority."
    });
    let verify_cov = |report: &Value, lib_body: &[u8]| {
        let mut files = Files::from([
            ("src/lib.rs".into(), lib_body.to_vec()),
            ("coverage.json".into(), serde_json::to_vec(report).unwrap()),
        ]);
        let s = Selection {
            subjects: vec![binding(
                "coverage.json",
                &files["coverage.json"],
                "critx.coverage-report/1",
            )],
            inventory: Some(seal(&mut files)),
            ..Default::default()
        };
        evaluate(Purpose::Verify, &s, &files)
    };

    let ok = verify_cov(&regen_report, src_bytes).unwrap();
    assert!(ok.complete());
    assert!(ok.obligations.iter().any(|row| {
        row.criterion == "coverage" && row.target == "src/lib.rs" && row.outcome == Outcome::Pass
    }));

    // Extended ReGen shape with path/bytes and ppm rates also passes.
    let mut with_ppm = regen_report.clone();
    with_ppm["sources"] = json!([{
        "uri": "file:///repo/src/lib.rs",
        "path": "src/lib.rs",
        "bytes": src_bytes.len(),
        "sha256": src_sha
    }]);
    with_ppm["summary"]["line_rate_ppm"] = json!(666_666);
    with_ppm["summary"]["branch_rate_ppm"] = json!(0);
    assert!(verify_cov(&with_ppm, src_bytes).unwrap().complete());

    // 1-byte source drift must refuse with BindingMismatch.
    let mut tampered = src_bytes.to_vec();
    tampered[0] = b'P';
    assert_eq!(
        verify_cov(&regen_report, &tampered).unwrap_err().code,
        Code::BindingMismatch
    );

    // Unbound source_sha256: null must be refused fail-closed.
    let mut unbound = regen_report.clone();
    unbound["files"][0]["source_sha256"] = Value::Null;
    assert_eq!(
        verify_cov(&unbound, src_bytes).unwrap_err().code,
        Code::MissingArtifact
    );

    // Mixed legacy + ReGen fields and inconsistent summary totals must refuse.
    let mut mixed = regen_report.clone();
    mixed["tool"] = json!("lcov");
    assert_eq!(
        verify_cov(&mixed, src_bytes).unwrap_err().code,
        Code::MalformedInput
    );
    let mut bad_summary = regen_report;
    bad_summary["summary"]["lines_hit"] = json!(3);
    assert_eq!(
        verify_cov(&bad_summary, src_bytes).unwrap_err().code,
        Code::MalformedInput
    );
}

#[test]
fn contract_reader_compatibility_metadata_and_semver_bounds() {
    let caps = capabilities::record();
    assert_eq!(caps["version"], json!(env!("CARGO_PKG_VERSION")));
    assert_eq!(caps["contract_version"], json!("1"));
    assert_eq!(caps["compatible_reader_series"], json!(["0.2", "0.3"]));
    let supported = caps["supported_formats"].as_array().unwrap();
    assert!(supported.contains(&json!("critx.inventory/1")));
    assert!(supported.contains(&json!("critx-cert-policy/1")));
    assert!(supported.contains(&json!("critx.run/1")));
    assert!(supported.contains(&json!("critx.add-bundle/2")));

    for (ver, build) in [
        ("0.2.0", "critx-cert@0.2.0"),
        ("0.2.9", "critx-cert@0.2.9+archive"),
        ("0.3.0", "critx-cert@0.3.0"),
        (
            "0.3.0",
            "critx-cert@0.3.0+archive,db-snapshots,review-graph,transformation-receipts",
        ),
        ("0.3.4", "critx-cert@0.3.4+review-graph"),
    ] {
        assert!(
            capabilities::is_compatible_reader(ver, build),
            "expected ({ver}, {build}) to be compatible"
        );
    }

    for (ver, build) in [
        ("0.1.0", "critx-cert@0.1.0"),
        ("0.4.0", "critx-cert@0.4.0"),
        ("1.0.0", "critx-cert@1.0.0"),
        ("0.3", "critx-cert@0.3"),
        ("0.03.0", "critx-cert@0.03.0"),
        ("0.3.0-rc1", "critx-cert@0.3.0-rc1"),
        ("0.3.0", "critx-cert@0.2.0"),
        ("0.2.0", "critx-cert@0.3.0"),
        ("0.3.0", "other-tool@0.3.0"),
        ("0.3.0", "critx-cert@0.3.0+"),
        ("0.3.0", "critx-cert@0.3.0+archive,"),
        ("0.3.0", "critx-cert@0.3.0+bad/token"),
    ] {
        assert!(
            !capabilities::is_compatible_reader(ver, build),
            "expected ({ver}, {build}) to be rejected"
        );
    }
}

#[cfg(feature = "cli")]
#[test]
fn run_compare_accepts_compatible_reader_series_and_rejects_incompatible_readers() {
    let run_with_readers = |r1_reader: Value, r2_reader: Value| -> std::process::Output {
        let template = prepared_run_files();
        let mut base = template.clone();
        base.insert("repo/src/lib.rs".into(), b"A".to_vec());

        let mut run1_record: Value =
            serde_json::from_slice(include_bytes!("support/run/run-1.json")).unwrap();
        let mut run2_record = run1_record.clone();
        run1_record["selection"]["reader"] = r1_reader;
        run2_record["selection"]["reader"] = r2_reader;
        run1_record["id"] = json!("previous");
        rebind_run_outputs(&template, &mut run1_record);
        rebind_run_outputs(&template, &mut run2_record);

        let mut run1_files = template.clone();
        run1_files.insert(
            "run1.json".into(),
            serde_json::to_vec(&run1_record).unwrap(),
        );
        let mut run2_files = template;
        run2_files.insert(
            "run1.json".into(),
            serde_json::to_vec(&run1_record).unwrap(),
        );
        run2_files.insert(
            "run2.json".into(),
            serde_json::to_vec(&run2_record).unwrap(),
        );

        let dir = Scratch::new("xreader-compat");
        write_sealed_dir(&dir.0, "base", base);
        write_sealed_dir(&dir.0, "run1", run1_files);
        write_sealed_dir(&dir.0, "run2", run2_files);
        verify_run_relation(&dir.0, "member-outcomes")
    };

    for (r1, r2) in [
        (
            json!({"id": "nextest-junit", "version": "0.2.0", "build": "critx-cert@0.2.0"}),
            json!({"id": "nextest-junit", "version": "0.2.0", "build": "critx-cert@0.2.0"}),
        ),
        (
            json!({"id": "nextest-junit", "version": "0.3.0", "build": "critx-cert@0.3.0"}),
            json!({"id": "nextest-junit", "version": "0.3.0", "build": "critx-cert@0.3.0"}),
        ),
        (
            json!({"id": "nextest-junit", "version": "0.2.0", "build": "critx-cert@0.2.0"}),
            json!({
                "id": "nextest-junit",
                "version": "0.3.0",
                "build": "critx-cert@0.3.0+archive,review-graph"
            }),
        ),
    ] {
        let out = run_with_readers(r1.clone(), r2.clone());
        assert_eq!(
            out.status.code(),
            Some(0),
            "expected readers ({r1}, {r2}) to pass: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    for rejected in [
        json!({"id": "nextest-junit", "version": "0.1.0", "build": "critx-cert@0.1.0"}),
        json!({"id": "nextest-junit", "version": "1.0.0", "build": "critx-cert@1.0.0"}),
        json!({"id": "nextest-junit", "version": "0.3.0", "build": "critx-cert@0.2.0"}),
        json!({"id": "nextest-junit", "version": "0.3.0", "build": "other@0.3.0"}),
        json!({"id": "unknown-junit", "version": "0.3.0", "build": "critx-cert@0.3.0"}),
    ] {
        let out = run_with_readers(rejected.clone(), rejected.clone());
        assert_ne!(
            out.status.code(),
            Some(0),
            "expected reader {rejected} to fail closed"
        );
        let exam: Value = serde_json::from_slice(&out.stdout).unwrap();
        let failed_output = exam["obligations"].as_array().unwrap().iter().any(|row| {
            row["criterion"] == "required-output"
                && row["outcome"] == "fail"
                && row["reason"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("/selection/reader")
        });
        assert!(
            failed_output,
            "expected /selection/reader failure for {rejected}, got: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}
