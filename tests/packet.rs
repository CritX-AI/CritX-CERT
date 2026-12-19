#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
mod support;
use critx_cert::*;
use std::path::Path;
use support::*;
#[test]
fn supplied_packet_facts_and_signer_count_are_distinct() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/packet");
    let mut f = Files::new();
    for k in [
        "packet.json",
        "plan.json",
        "spec.md",
        "runs/kernel.txt",
        "src/kernel.rs",
        "contract.yaml",
        "verdict.json",
        "pins.json",
    ] {
        f.insert(k.into(), std::fs::read(dir.join(k)).unwrap());
    }
    let mut s = Selection {
        inventory: Some(seal(&mut f)),
        subjects: vec![binding(
            "packet.json",
            &f["packet.json"],
            critx_wire::packet::PACKET_FORMAT,
        )],
        ..Default::default()
    };
    s.carriers.insert(
        key("verdict.json"),
        critx_wire::packet::ATTESTATION_FORMAT.into(),
    );
    s.pins = Some(binding(
        "pins.json",
        &f["pins.json"],
        critx_wire::packet::PINS_FORMAT,
    ));
    s.as_of = Some(1_794_909_600_000);
    let r = on_examination_stack(|| evaluate(Purpose::Analyze, &s, &f))
        .unwrap()
        .unwrap();
    assert!(
        r.obligations
            .iter()
            .any(|r| r.criterion == "occurrence" && r.outcome == Outcome::Pass)
    );
    assert!(
        r.obligations
            .iter()
            .any(|o| o.criterion == "critic-verdict" && o.outcome == Outcome::NotChecked)
    );
    s.packet_plan = Some(critx_wire::sha256_hex(&f["plan.json"]));
    s.packet_base = Some(s.subjects[0].clone());
    let r = on_examination_stack(|| evaluate(Purpose::Analyze, &s, &f))
        .unwrap()
        .unwrap();
    assert!(
        r.obligations
            .iter()
            .any(|o| o.criterion == "critic-verdict" && o.outcome == Outcome::Pass)
    );
    assert!(r.obligations.iter().any(|o| o.criterion == "packet-review"
        && o.target == "spec"
        && o.outcome == Outcome::Unknown));
    assert_eq!(r.options["packet_base"], serde_json::json!(s.subjects[0]));
    s.packet_plan = Some(critx_wire::sha256_hex(b"weaker plan"));
    let e = on_examination_stack(|| evaluate(Purpose::Analyze, &s, &f))
        .unwrap()
        .unwrap_err();
    assert_eq!(e.code, Code::BindingMismatch);
    assert!(e.pointer.starts_with("/occurrences/"));
    s.packet_base = None;
    s.packet_plan = None;
    s.packet_level = Some(critx_wire::packet::Level::Declared);
    f.remove("spec.md");
    let r = on_examination_stack(|| evaluate(Purpose::Analyze, &s, &f))
        .unwrap()
        .unwrap();
    assert!(
        r.obligations
            .iter()
            .any(|r| r.target == "spec" && r.outcome == Outcome::Unknown)
    );
}

fn score_examination(attack: Option<&str>) -> Examination {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/score-exchange");
    let mut files = example_files(&dir);
    let policy = critx_wire::sha256_hex(&files["policy.json"]);
    let mut inventory = binding(
        "inventory.json",
        &files["inventory.json"],
        critx_wire::INVENTORY_FORMAT,
    );
    if let Some(name) = attack {
        let attacks: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../examples/score-exchange/attacks/index.json"
        ))
        .unwrap();
        for (path, replacement) in attacks[name]["replace"].as_object().unwrap() {
            if let Some(source) = replacement.as_str() {
                files.insert(path.clone(), std::fs::read(dir.join(source)).unwrap());
            } else {
                files.remove(path);
            }
        }
        inventory = seal(&mut files);
    }
    let mut selection = Selection {
        inventory: Some(inventory),
        subjects: vec![binding(
            "packet.json",
            &files["packet.json"],
            critx_wire::packet::PACKET_FORMAT,
        )],
        pins: Some(binding(
            "pins.json",
            &files["pins.json"],
            critx_wire::packet::PINS_FORMAT,
        )),
        packet_plan: Some(policy),
        as_of: Some(1_797_076_800_000),
        ..Default::default()
    };
    selection.carriers.insert(
        key("declaration.json"),
        critx_wire::packet::ATTESTATION_FORMAT.into(),
    );
    on_examination_stack(|| evaluate(Purpose::Analyze, &selection, &files))
        .unwrap()
        .unwrap()
}

#[test]
fn score_receiver_distinguishes_packaging_from_authentication() {
    let result = score_examination(None);
    let rows = &result.obligations;
    assert!(!rows.iter().any(|row| row.outcome == Outcome::Fail));
    assert_eq!(
        rows.iter()
            .filter(|row| row.criterion == "occurrence" && row.outcome == Outcome::Pass)
            .count(),
        45
    );
    assert!(
        rows.iter()
            .any(|row| row.criterion == "packaging-declaration" && row.outcome == Outcome::Pass)
    );
    assert!(
        rows.iter()
            .any(|row| row.criterion == "signature-receipt" && row.outcome == Outcome::NotChecked)
    );
}

#[test]
fn score_receiver_identifies_the_affected_binding() {
    for (name, target, reason) in [
        ("wrong-baseline", "baseline", "binding mismatch"),
        ("incomplete-transfer", "tests", "missing"),
        ("changed-unit", "delivery", "binding mismatch"),
        ("active-payload", "tests", "binding mismatch"),
    ] {
        let result = score_examination(Some(name));
        let outcome = if reason == "missing" {
            Outcome::Unknown
        } else {
            Outcome::Fail
        };
        assert!(
            result
                .obligations
                .iter()
                .any(|row| row.criterion == "occurrence"
                    && row.target == target
                    && row.reason == reason
                    && row.outcome == outcome)
        );
        assert!(
            result
                .obligations
                .iter()
                .any(|row| row.criterion == "closure" && row.outcome == Outcome::Fail)
        );
    }
}

#[test]
fn score_stale_acceptance_fails_even_with_intact_member_hashes() {
    let result = score_examination(Some("stale-acceptance"));
    for row in &result.obligations {
        if row.criterion == "occurrence" {
            assert_eq!(row.outcome, Outcome::Pass);
        }
    }
    for criterion in ["attestation-binding", "packaging-declaration"] {
        assert!(
            result
                .obligations
                .iter()
                .any(|row| row.criterion == criterion && row.outcome == Outcome::Fail)
        );
    }
}

#[test]
fn public_opening_binds_disclosure_and_private_bytes() {
    use serde_json::json;
    let private = b"withheld";
    let hash = critx_wire::sha256_digest(private);
    let original = critx_wire::sha256_hex(b"original");
    let mut material = vec![0u8; 32];
    for i in (0..64).step_by(2) {
        material.push(u8::from_str_radix(&original.as_str()[i..i + 2], 16).unwrap());
    }
    let disclosure=serde_json::to_vec(&json!({"format":critx_wire::packet::DISCLOSURE_FORMAT,"id":"disclosure","original":{"commitment":critx_wire::sha256_digest(&material)},"omissions":[{"occurrence":"secret","class":"restricted","bytes":private.len(),"sha256":hash}]})).unwrap();
    let entry = json!({"format":critx_wire::packet::PACKET_FORMAT,"id":"public","roots":["secret"],"occurrences":[{"id":"secret","kind":"source","role":"source","path":"secret.txt","bytes":private.len(),"sha256":hash,"disclosure":"restricted","opaque":true,"withheld":{"class":"restricted"}},{"id":"disclosure","kind":"evidence","role":"disclosure","path":"disclosure.json","bytes":disclosure.len(),"sha256":critx_wire::sha256_digest(&disclosure),"disclosure":"public","opaque":true}],"relations":[]});
    for mismatch in [false, true] {
        let op = json!({"format":critx_wire::packet::OPENINGS_FORMAT,"id":"openings","disclosure":critx_wire::packet::ByteBinding::of(&disclosure),"original":{"bytes":8,"sha256":original.to_artifact_digest(),"salt":(if mismatch{"ab"}else{"00"}).repeat(32)},"openings":[]});
        let mut f = Files::from([
            ("public.json".into(), serde_json::to_vec(&entry).unwrap()),
            ("disclosure.json".into(), disclosure.clone()),
            ("opened.json".into(), serde_json::to_vec(&op).unwrap()),
            ("private.txt".into(), private.to_vec()),
        ]);
        let s = Selection {
            inventory: Some(seal(&mut f)),
            subjects: vec![binding(
                "public.json",
                &f["public.json"],
                critx_wire::packet::PACKET_FORMAT,
            )],
            openings: Some(binding(
                "opened.json",
                &f["opened.json"],
                critx_wire::packet::OPENINGS_FORMAT,
            )),
            withheld: std::collections::BTreeMap::from([(
                key("secret.txt"),
                Bytes::of(key("private.txt"), private),
            )]),
            ..Default::default()
        };
        let result = on_examination_stack(|| evaluate(Purpose::Analyze, &s, &f)).unwrap();
        if mismatch {
            assert_eq!(result.unwrap_err().pointer, "/original");
        } else {
            assert!(
                result
                    .unwrap()
                    .obligations
                    .iter()
                    .any(|o| o.target == "secret" && o.outcome == Outcome::Pass)
            );
        }
    }
}

#[test]
fn internal_file_and_region_openings_check_each_commitment_and_body() {
    use critx_wire::packet as w;
    use serde_json::json;
    let private = br#"{"key":"hidden"}"#;
    let value = br#""hidden""#;
    let salt = "00".repeat(32);
    let commit = |body: &[u8]| {
        let hex = critx_wire::sha256_hex(body);
        let mut material = vec![0; 32];
        material.extend(
            (0..64)
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex.as_str()[i..i + 2], 16).unwrap()),
        );
        critx_wire::sha256_digest(&material)
    };
    let projected =
        json!({"key":{w::WITHHELD_MARKER:{"class":"internal","commitment":commit(value)}}})
            .to_string()
            .into_bytes();
    let omissions = json!([{"occurrence":"secret","class":"internal","commitment":commit(private)},{"occurrence":"secret","pointer":"/key","class":"internal","commitment":commit(value)}]);
    let disclosure=json!({"format":w::DISCLOSURE_FORMAT,"id":"disclosure","original":{"commitment":commit(b"original")},"omissions":omissions}).to_string().into_bytes();
    let entry = json!({"format":w::PACKET_FORMAT,"id":"public","roots":["secret.public"],"relations":[],"occurrences":[
        {"id":"secret","kind":"source","role":"source","path":"secret.json","disclosure":"internal","opaque":true,"withheld":{"class":"internal","commitment":commit(private)}},
        {"id":"secret.public","kind":"report","role":"public-projection","path":"secret.public.json","bytes":projected.len(),"sha256":critx_wire::sha256_digest(&projected),"disclosure":"public","opaque":true},
        {"id":"disclosure","kind":"evidence","role":"disclosure","path":"disclosure.json","bytes":disclosure.len(),"sha256":critx_wire::sha256_digest(&disclosure),"disclosure":"public","opaque":true}
    ]});
    for (mode, expected) in [
        ("good", ""),
        ("file-salt", "/openings/0"),
        ("region-salt", "/openings/1"),
        ("body", "/openings/1"),
    ] {
        let openings = json!({"format":w::OPENINGS_FORMAT,"id":"openings","disclosure":w::ByteBinding::of(&disclosure),"original":{"sha256":critx_wire::sha256_digest(b"original"),"salt":salt,"bytes":8},"openings":[
            {"occurrence":"secret","sha256":critx_wire::sha256_digest(private),"bytes":private.len(),"salt":if mode=="file-salt"{"ab".repeat(32)}else{salt.clone()}},
            {"occurrence":"secret","pointer":"/key","sha256":critx_wire::sha256_digest(value),"bytes":value.len(),"salt":if mode=="region-salt"{"ab".repeat(32)}else{salt.clone()}}
        ]});
        let mut f = Files::from([
            ("public.json".into(), entry.to_string().into_bytes()),
            ("opened.json".into(), openings.to_string().into_bytes()),
            ("secret.public.json".into(), projected.clone()),
            ("disclosure.json".into(), disclosure.clone()),
            (
                "private.json".into(),
                if mode == "body" {
                    br#"{"key":"wrong"}"#.to_vec()
                } else {
                    private.to_vec()
                },
            ),
        ]);
        let s = Selection {
            inventory: Some(seal(&mut f)),
            subjects: vec![binding("public.json", &f["public.json"], w::PACKET_FORMAT)],
            openings: Some(binding(
                "opened.json",
                &f["opened.json"],
                w::OPENINGS_FORMAT,
            )),
            withheld: [(
                key("secret.json"),
                Bytes::of(key("private.json"), &f["private.json"]),
            )]
            .into(),
            ..Default::default()
        };
        let result = on_examination_stack(|| evaluate(Purpose::Analyze, &s, &f)).unwrap();
        if expected.is_empty() {
            assert!(
                result
                    .unwrap()
                    .obligations
                    .iter()
                    .any(|o| o.criterion == "openings" && o.outcome == Outcome::Pass)
            );
        } else {
            let e = result.unwrap_err();
            assert_eq!(
                (e.code, e.pointer.as_str()),
                (Code::BindingMismatch, expected)
            );
        }
    }
}
