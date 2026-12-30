//! Mutate one original at a time. Recompute the enclosing bindings so mutations
//! reach the selected reader even after an edit changes the original's size.
use critx_cert::{
    ArtifactSet, BindingViews, Bytes, Key, Limits, Purpose, SealedArtifact, Selection, ViewId,
    add_bundle::FORMAT, examine, reference,
};
use critx_wire::{canonical_value_bytes, inventory_bytes, sha256_hex};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const BUNDLE: &[u8] = include_bytes!("../../../examples/add-bundle/bundle.json");
const GRAPH: &[u8] = include_bytes!("../../../examples/add-bundle/repo-graph.json");
const OVERLAY: &[u8] = include_bytes!("../../../examples/add-bundle/overlay.json");

pub fn exercise(bytes: &[u8]) {
    match bytes.split_first() {
        Some((b'G', graph_bytes)) => graph(graph_bytes),
        Some((b'O', overlay)) => run(None, GRAPH, overlay, None),
        Some((b'M', manifest)) => run(None, GRAPH, OVERLAY, Some((manifest, b"[{\"id"))),
        Some((b'C', chunk)) => run(
            None,
            GRAPH,
            OVERLAY,
            Some((
                &include_bytes!("../../corpus/add_bundle/manifest")[1..],
                chunk,
            )),
        ),
        _ => run(Some(bytes), GRAPH, OVERLAY, None),
    }
}

pub fn graph(bytes: &[u8]) {
    run(None, bytes, OVERLAY, None);
}

fn pin(key: &str, body: &[u8]) -> Bytes {
    Bytes::of(Key::parse(key).unwrap(), body)
}

fn run(bundle: Option<&[u8]>, graph: &[u8], overlay: &[u8], capture: Option<(&[u8], &[u8])>) {
    let limits = Limits::default();
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::from([
        ("repo-graph.json".into(), graph.to_vec()),
        ("overlay.json".into(), overlay.to_vec()),
        (
            "argument/case.json".into(),
            include_bytes!("../../../examples/add-bundle/argument/case.json").to_vec(),
        ),
        (
            "critx-guidelines.lock".into(),
            include_bytes!("../../../examples/add-bundle/critx-guidelines.lock").to_vec(),
        ),
        (
            "src/alarm.c".into(),
            include_bytes!("../../../examples/add-bundle/src/alarm.c").to_vec(),
        ),
        (
            "checks/boundary.txt".into(),
            include_bytes!("../../../examples/add-bundle/checks/boundary.txt").to_vec(),
        ),
    ]);
    let mut omit = None;
    if let Some((manifest, chunk)) = capture {
        let prefix = format!("captures/{}", sha256_hex(manifest));
        let raw = format!("{prefix}/raw");
        files.insert(raw.clone(), br#"[{"id":1}]"#.to_vec());
        files.insert(format!("{prefix}/manifest"), manifest.to_vec());
        for body in [chunk, b"\":1}]"] {
            files.insert(
                format!("{prefix}/chunks/{}", sha256_hex(body)),
                body.to_vec(),
            );
        }
        let mut note: Value = serde_json::from_slice(OVERLAY).unwrap();
        note["annotations"][0]["citations"] = json!([{"source_key":raw,"byte_offset":4,
            "byte_len":2,"sha256":sha256_hex(b"d\"")}]);
        files.insert("overlay.json".into(), canonical_value_bytes(&note).unwrap());
        omit = Some(raw);
    }
    let body = bundle.map_or_else(
        || {
            let mut handoff: Value = serde_json::from_slice(BUNDLE).unwrap();
            for (field, key) in [
                ("repo_graph", "repo-graph.json"),
                ("repo_graph_overlay", "overlay.json"),
            ] {
                let hash = pin(key, &files[key]);
                handoff[field]["sha256"] = json!(hash.sha256);
                handoff[field]["byte_len"] = json!(hash.byte_len);
            }
            handoff["gates"][3]["evidence"] = json!(
                files
                    .iter()
                    .filter(|(k, _)| !matches!(
                        k.as_str(),
                        "critx-guidelines.lock" | "argument/case.json"
                    ))
                    .map(|(k, b)| pin(k, b))
                    .collect::<Vec<_>>()
            );
            canonical_value_bytes(&handoff).unwrap()
        },
        <[u8]>::to_vec,
    );
    let subject = reference(&pin("bundle.json", &body), FORMAT);
    files.insert("bundle.json".into(), body);
    let entries: Vec<_> = files.iter().map(|(k, b)| pin(k, b)).collect();
    let inventory = inventory_bytes(&entries, &limits).unwrap();
    let selection = Selection {
        subjects: vec![subject],
        inventory: Some(reference(
            &pin("inventory.json", &inventory),
            critx_wire::INVENTORY_FORMAT,
        )),
        ..Selection::default()
    };
    files.insert("inventory.json".into(), inventory);
    if let Some(key) = omit {
        files.remove(&key);
    }
    let artifacts: Vec<_> = files
        .iter()
        .map(|(key, bytes)| SealedArtifact { key, bytes })
        .collect();
    let read = || {
        let mut views = BindingViews::default();
        views.sets.insert(
            ViewId::Delivery,
            ArtifactSet::new(&artifacts, limits.artifacts).unwrap(),
        );
        examine(Purpose::Verify, &selection, views, &limits).and_then(|e| e.canonical_bytes())
    };
    assert_eq!(read(), read());
}
