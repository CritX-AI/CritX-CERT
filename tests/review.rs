#![cfg(feature = "review-graph")]
#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
use critx_wire::{ArtifactLimits, ArtifactSet, SealedArtifact};
use serde_json::{Value, json};
use std::path::Path;
fn binding(path: &str, bytes: &[u8]) -> Value {
    json!({"path":path,"sha256":critx_wire::sha256_digest(bytes),"bytes":bytes.len()})
}
#[test]
fn positive_exported_review_claims_do_not_authenticate_or_cover_missing_origins() {
    let graph = include_bytes!("fixtures/graph/graph.synthetic.json");
    let mut traversal: Value =
        serde_json::from_slice(include_bytes!("fixtures/graph/traversal.synthetic.json")).unwrap();
    traversal["graph"]["digest"] = json!(critx_wire::sha256_digest(graph));
    let traversal = serde_json::to_vec(&traversal).unwrap();
    let input=serde_json::to_vec(&json!({"format":"critx-cert.review-inspect/1","graph":binding("graph.json",graph),"traversal":binding("traversal.json",&traversal),"sources":[],"risk":null})).unwrap();
    let held = [
        SealedArtifact {
            key: "input.json",
            bytes: &input,
        },
        SealedArtifact {
            key: "graph.json",
            bytes: graph,
        },
        SealedArtifact {
            key: "traversal.json",
            bytes: &traversal,
        },
    ];
    let set = ArtifactSet::new(&held, ArtifactLimits::default()).unwrap();
    let result = critx_cert::review::inspect(&set, Path::new("input.json")).unwrap();
    assert!(!result.complete);
    let key = critx_cert::Key::parse("input.json").unwrap();
    let s = critx_cert::Selection {
        subjects: vec![critx_cert::reference(
            &critx_cert::Bytes::of(key, &input),
            "critx-cert.review-inspect/1",
        )],
        ..Default::default()
    };
    let views = critx_cert::BindingViews {
        sets: std::collections::BTreeMap::from([(critx_cert::ViewId::Delivery, set)]),
        ..Default::default()
    };
    let e = critx_cert::examine(
        critx_cert::Purpose::Analyze,
        &s,
        views,
        &critx_wire::Limits::default(),
    )
    .unwrap();
    assert_eq!(
        json!(e.readers),
        json!([{"id":"critx-protocol","version":"0.3.0","build":"critx-protocol@0.3.0"}])
    );
    assert_ne!(result.claim_mismatches, [] as [&str; 0]);
    for id in result.claim_mismatches {
        assert!(
            e.obligations
                .iter()
                .any(|o| o.target == id && o.outcome == critx_cert::Outcome::Fail)
        );
    }
    assert_eq!(result.authentication, "not_established");
    assert_eq!(result.authority, "not_established");
    assert_eq!(result.domain_acceptance, "not_established");
    assert!(
        result.traversal["frontier"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| matches!(
                f["reason"].as_str(),
                Some("missing" | "inaccessible" | "unreviewed")
            ))
    );
}
#[test]
fn review_manifest_raw_hash_mismatch_is_rejected_before_graph_claims() {
    let input=serde_json::to_vec(&json!({"format":"critx-cert.review-inspect/1","graph":binding("graph.json",b"old"),"traversal":binding("traversal.json",b"{}"),"sources":[],"risk":null})).unwrap();
    let held = [
        SealedArtifact {
            key: "input.json",
            bytes: &input,
        },
        SealedArtifact {
            key: "graph.json",
            bytes: b"new",
        },
        SealedArtifact {
            key: "traversal.json",
            bytes: b"{}",
        },
    ];
    let set = ArtifactSet::new(&held, ArtifactLimits::default()).unwrap();
    assert!(critx_cert::review::inspect(&set, Path::new("input.json")).is_err());
}
