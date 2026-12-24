//! Closed acquisition and owning-native rejection. The synthetic DB wrapper
//! tests share the sealed package fixture in `tests/database.rs`.
#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "J-TEST: these synthetic fixtures require fixed keys and valid setup. A broken fixture must fail the test."
)]
use super::*;
use critx_wire::{ArtifactLimits, SealedArtifact};
use serde_json::{Value, json};

struct Fixture {
    input: Value,
    payloads: Vec<(&'static str, Vec<u8>)>,
}
impl Fixture {
    fn new(report: &[u8]) -> Self {
        let profile = regen_core::BindingStorage::new(
            "urn:regen:contract:common:1",
            "1.0.0",
            regen_build::COMMON_SCHEMA_SHA256,
        )
        .unwrap();
        let payloads = vec![
            ("receipt.json", report.to_vec()),
            ("manifest.json", b"{}".to_vec()),
            ("invocation.json", b"{}".to_vec()),
        ];
        let artifacts = payloads.iter().zip([("report", "transformation-receipt"), ("manifest", "manifest"), ("invocation", "invocation")])
            .map(|((path, bytes), (id, role))| json!({"path":path,
                "artifact":ArtifactStorage::capture(id, role, "application/json", profile.clone(), bytes).unwrap()})).collect::<Vec<_>>();
        Self {
            input: json!({"format":INPUT_FORMAT,"report":"report","manifest":"manifest","invocation":"invocation","artifacts":artifacts}),
            payloads,
        }
    }
    fn with(&self, inspect: impl FnOnce(&ArtifactSet<'_>)) {
        let input = serde_json::to_vec(&self.input).unwrap();
        let mut held = vec![SealedArtifact {
            key: "input.json",
            bytes: &input,
        }];
        held.extend(
            self.payloads
                .iter()
                .map(|(path, bytes)| SealedArtifact { key: path, bytes }),
        );
        let set = ArtifactSet::new(&held, ArtifactLimits::default()).unwrap();
        inspect(&set);
    }
    fn parse(&self) -> Result<Manifest, CertError> {
        Manifest::parse(
            &serde_json::to_vec(&self.input).unwrap(),
            Path::new("input.json"),
        )
    }
}
#[test]
fn closed_manifest_preserves_full_native_metadata_without_relabeling_original_bytes() {
    let raw = b" { \"format\": \"future.receipt/1\" }\n";
    let fixture = Fixture::new(raw);
    let manifest = fixture.parse().unwrap();
    assert_eq!(manifest.artifacts().len(), 3);
    assert_eq!(
        manifest.artifacts()[0].artifact.digest(),
        regen_core::sha256(raw)
    );
    assert_eq!(manifest.artifacts()[0].artifact.len(), raw.len() as u64);
    assert!(
        serde_json::to_value(&manifest)
            .unwrap()
            .get("admitted")
            .is_none()
    );
    assert_eq!(fixture.payloads[0].1, raw);
}
#[test]
fn workflow_interchange_keeps_original_native_occurrences_and_rejects_aliases() {
    let mut fixture = Fixture::new(b" {\"format\":\"future.receipt/1\"}\n");
    fixture.input["format"] = json!(WORKFLOW_INPUT_FORMAT);
    let manifest = fixture.parse().unwrap();
    assert_eq!(
        manifest.artifacts()[0].artifact.digest(),
        regen_core::sha256(&fixture.payloads[0].1)
    );
    fixture.with(|set| {
        assert!(examine(set, &manifest).is_err());
    });
    fixture.input["artifacts"][1]["artifact"]["id"] =
        fixture.input["artifacts"][0]["artifact"]["id"].clone();
    assert!(fixture.parse().is_err());
}
#[test]
fn unknown_fields_formats_and_duplicate_control_keys_are_not_admitted() {
    let fixture = Fixture::new(b"{}");
    for change in [0, 1, 2] {
        let mut input = fixture.input.clone();
        if change == 0 {
            input["format"] = json!("other");
        }
        if change == 1 {
            input["assurance_established"] = json!(true);
        }
        if change == 2 {
            input["artifacts"][0]["artifact"]["assurance_established"] = json!(true);
        }
        assert!(
            Manifest::parse(
                &serde_json::to_vec(&input).unwrap(),
                Path::new("input.json")
            )
            .is_err()
        );
    }
    let mut duplicate = serde_json::to_vec(&fixture.input).unwrap();
    duplicate.pop();
    duplicate.extend_from_slice(b",\"format\":\"critx-cert-transformation-input/1\"}");
    assert!(Manifest::parse(&duplicate, Path::new("input.json")).is_err());
}
#[test]
fn native_occurrences_source_keys_and_selected_originals_cannot_be_aliased() {
    for change in 0..7 {
        let mut fixture = Fixture::new(b"{}");
        match change {
            0 => fixture.input["artifacts"][1]["path"] = json!("receipt.json"),
            1 => fixture.input["artifacts"][1]["artifact"]["id"] = json!("report"),
            2 => fixture.input["artifacts"][0]["path"] = json!("../receipt.json"),
            3 => fixture.input["artifacts"][0]["path"] = json!("input.json"),
            4 => fixture.input["artifacts"][0]["path"] = json!("input.json/child"),
            5 => fixture.input["manifest"] = json!("report"),
            _ => fixture.input["invocation"] = json!("unmapped"),
        }
        assert!(fixture.parse().is_err(), "accepted alias case {change}");
    }
}
#[test]
fn transformation_refuses_a_parent_beside_its_child_with_a_key_between() {
    // `.` sorts below `/`, so `report.json` lies between the file key `report`
    // and its child `report/units.json` in byte order.
    let keys = ["report", "report.json", "report/units.json"];
    let mut fixture = Fixture::new(b"{}");
    for (index, key) in keys.into_iter().enumerate() {
        fixture.input["artifacts"][index]["path"] = json!(key);
    }
    let error = fixture
        .parse()
        .map(drop)
        .expect_err("a file key beside its own child was admitted");
    assert_eq!(error.code(), "unsafe_path");
    assert_eq!(
        error.to_string(),
        "unsafe CERT path: transformation mappings have a file-prefix conflict"
    );
}
#[test]
fn transformation_accepts_sibling_keys_that_share_a_name_prefix() {
    // No key followed by `/` is a prefix of another: `reports/` is not `report/`.
    let keys = ["report.json", "report2.json", "reports/a.json"];
    let mut fixture = Fixture::new(br#"{"format":"future.receipt/1"}"#);
    for (index, key) in keys.into_iter().enumerate() {
        fixture.input["artifacts"][index]["path"] = json!(key);
        fixture.payloads[index].0 = key;
    }
    let manifest = fixture
        .parse()
        .expect("sibling keys without a parent were refused");
    let admitted = manifest
        .artifacts()
        .iter()
        .map(|mapping| mapping.path.as_str());
    assert_eq!(admitted.collect::<Vec<_>>(), keys);
    // The bytes are read under these keys; the placeholder receipt is then
    // refused by the owning native verifier, not by key admission.
    fixture.with(|sources| {
        let refusal = examine(sources, &manifest).err();
        assert!(matches!(refusal, Some(TransformationError::Native(_))));
    });
}
#[test]
fn existing_sealed_file_total_and_population_limits_are_not_raised() {
    let oversized_input = vec![b' '; MAX_MANIFEST_BYTES + 1];
    assert!(matches!(
        Manifest::parse(&oversized_input, Path::new("input.json")),
        Err(CertError::BoundExceeded { .. })
    ));
    let mut fixture = Fixture::new(b"{}");
    fixture.input["artifacts"][0]["artifact"]["bytes"] = json!(MAX_ARTIFACT_BYTES + 1);
    assert!(matches!(
        fixture.parse(),
        Err(CertError::BoundExceeded { .. })
    ));
    let mut fixture = Fixture::new(b"{}");
    let template = fixture.input["artifacts"][0].clone();
    for index in 0..9 {
        let mut mapping = template.clone();
        mapping["path"] = json!(format!("large-{index}.bin"));
        mapping["artifact"]["id"] = json!(format!("large-{index}"));
        mapping["artifact"]["bytes"] = json!(MAX_ARTIFACT_BYTES);
        fixture.input["artifacts"]
            .as_array_mut()
            .unwrap()
            .push(mapping);
    }
    assert!(matches!(
        fixture.parse(),
        Err(CertError::BoundExceeded { .. })
    ));
    let mut fixture = Fixture::new(b"{}");
    let template = fixture.input["artifacts"][0].clone();
    for index in 0..MAX_ARTIFACTS {
        let mut mapping = template.clone();
        mapping["path"] = json!(format!("small-{index}.json"));
        mapping["artifact"]["id"] = json!(format!("small-{index}"));
        fixture.input["artifacts"]
            .as_array_mut()
            .unwrap()
            .push(mapping);
    }
    assert!(matches!(
        fixture.parse(),
        Err(CertError::BoundExceeded { .. })
    ));
}
#[test]
fn serde_mapping_decode_alone_does_not_bypass_bounded_constructor() {
    let fixture = Fixture::new(b"{}");
    let unadmitted: Manifest = serde_json::from_value(fixture.input.clone()).unwrap();
    fixture.with(|sources| {
        assert!(matches!(
            examine(sources, &unadmitted),
            Err(TransformationError::Cert(CertError::InvalidInput { .. }))
        ));
    });
}
#[test]
fn mere_json_validity_is_not_native_receipt_admission_or_authority() {
    for report in [
        b"{}".as_slice(),
        br#"{"format":"regen.assurance/1","disposition":"completed"}"#.as_slice(),
    ] {
        let fixture = Fixture::new(report);
        fixture.with(|sources| {
            assert!(examine(sources, &fixture.parse().unwrap()).is_err());
        });
    }
}
#[test]
fn owning_native_unavailable_disposition_and_diagnostic_are_retained() {
    let fixture = Fixture::new(br#"{"format":"future.receipt/1"}"#);
    fixture.with(|sources| {
        let manifest = fixture.parse().unwrap();
        let native = examine(sources, &manifest)
            .err()
            .and_then(|error| {
                if let TransformationError::Native(native) = error {
                    Some(native)
                } else {
                    None
                }
            })
            .expect("unknown native receipt accepted or error replaced");
        assert_eq!(
            native.disposition,
            regen_core::contracts::Disposition::Unsupported
        );
        assert_ne!(native.code, "");
    });
}
#[test]
fn changed_or_missing_original_bytes_do_not_become_a_receipt() {
    let mut changed = Fixture::new(br#"{"format":"future.receipt/1"}"#);
    changed.payloads[0].1[0] = b'[';
    changed.with(|sources| {
        let manifest = changed.parse().unwrap();
        assert!(matches!(
            examine(sources, &manifest),
            Err(TransformationError::Native(_))
        ));
    });
    let mut missing = Fixture::new(b"{}");
    missing.payloads.pop();
    missing.with(|sources| {
        let manifest = missing.parse().unwrap();
        assert!(matches!(
            examine(sources, &manifest),
            Err(TransformationError::Cert(CertError::SourceRead { .. }))
        ));
    });
}

#[test]
fn outer_receipt_profile_requires_the_exact_shipped_contract() -> regen_core::Result<()> {
    use regen_core::CommonContract::{V1, V2};
    let bytes = b"supplied bytes";
    let limits = Limits::bounded();
    for contract in [V1, V2] {
        for digest in [V1.digest(), V2.digest()] {
            let profile =
                regen_core::BindingStorage::new(contract.id(), contract.version(), digest)?;
            let metadata = ArtifactStorage::capture(
                "receipt",
                "transformation-receipt",
                "application/json",
                profile,
                bytes,
            )?;
            let result = supplied_reader(
                &[SuppliedArtifact {
                    metadata: &metadata,
                    bytes,
                }],
                &limits,
            );
            assert_eq!(result.is_ok(), digest == contract.digest());
        }
    }
    Ok(())
}

#[test]
fn a_wrapper_label_alone_does_not_invoke_the_database_reader()
-> Result<(), Box<dyn std::error::Error>> {
    let f = Fixture::new(br#"{"format":"regen.db.verification/1","assurance":{}}"#);
    let manifest = f.parse()?;
    let key = crate::Key::parse("input.json")?;
    let input = serde_json::to_vec(&f.input)?;
    let r = crate::reference(&crate::Bytes::of(key, &input), INPUT_FORMAT);
    let mut out = crate::Examination::new(crate::Purpose::Verify);
    f.with(|set| {
        let result = compare(
            &r,
            set,
            &manifest,
            critx_wire::JsonLimits::default(),
            &mut out,
        );
        assert!(result.is_ok(), "{result:?}");
    });
    assert!(out.readers.iter().any(|r| r.id == "regen-build"));
    assert!(!out.readers.iter().any(|r| r.id == "regen-db"));
    assert!(
        out.obligations
            .iter()
            .any(|o| o.criterion == "receipt" && o.outcome == crate::Outcome::Fail)
    );
    assert!(!out.options.contains_key("verified_report"));
    Ok(())
}

#[test]
fn rejected_native_report_remains_a_failed_comparison() {
    let fixture = Fixture::new(b"{}");
    let manifest = fixture.parse().unwrap();
    fixture.with(|set| {
        let key = crate::Key::parse("input.json").unwrap();
        let reference = crate::reference(
            &crate::Bytes::of(key.clone(), set.get(&key).unwrap()),
            INPUT_FORMAT,
        );
        let mut report = crate::Examination::new(crate::Purpose::Verify);
        assert!(
            compare(
                &reference,
                set,
                &manifest,
                critx_wire::JsonLimits::default(),
                &mut report
            )
            .is_ok()
        );
        assert_eq!(report.obligations[0].outcome, crate::Outcome::Fail);
        assert_eq!(
            report.obligations[0].evidence[1].key.as_str(),
            "receipt.json"
        );
    });
}

#[test]
fn each_provider_and_host_comparison_is_required() -> crate::ExamResult<()> {
    let mut exam = crate::Examination::new(crate::Purpose::Verify);
    let record = json!({"provider":{"dimensions":[{"dimension":"isolation","verdict":"unknown"}]},
        "host":{"byte_comparisons":[{"verdict":"pass"},{"verdict":"fail"}]}});
    verdicts(&record, &[], &mut exam)?;
    assert!(exam.obligations.iter().all(|o| o.required));
    assert!(exam.obligations.iter().map(|o| o.outcome).eq([
        crate::Outcome::Unknown,
        crate::Outcome::Pass,
        crate::Outcome::Fail
    ]));
    assert!(!exam.complete());
    Ok(())
}
