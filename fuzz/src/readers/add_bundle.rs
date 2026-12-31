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
const TAIL: &[u8] = b"\":1}]";
const CHUNK_BYTES: usize = 256 * 1024;

enum Capture<'a> {
    Manifest(&'a [u8]),
    Chunk(&'a [u8]),
}

pub fn exercise(bytes: &[u8]) {
    match bytes.split_first() {
        Some((b'G', graph_bytes)) => graph(graph_bytes),
        Some((b'O', overlay)) => run(None, GRAPH, overlay, None),
        Some((b'M', manifest)) => run(None, GRAPH, OVERLAY, Some(Capture::Manifest(manifest))),
        Some((b'C', chunk)) => {
            // Preserve a one-byte overrun and the empty chunk as invalid inputs.
            let chunk = &chunk[..chunk.len().min(CHUNK_BYTES + 1)];
            run(None, GRAPH, OVERLAY, Some(Capture::Chunk(chunk)));
        }
        _ => run(Some(bytes), GRAPH, OVERLAY, None),
    }
}

pub fn graph(bytes: &[u8]) {
    run(None, bytes, OVERLAY, None);
}

fn pin(key: &str, body: &[u8]) -> Bytes {
    Bytes::of(Key::parse(key).unwrap(), body)
}

fn run(bundle: Option<&[u8]>, graph: &[u8], overlay: &[u8], capture: Option<Capture<'_>>) {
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
    let mut expect_match = false;
    if let Some(capture) = capture {
        let chunk = match capture {
            Capture::Manifest(_) => b"[{\"id".as_slice(),
            Capture::Chunk(chunk) => chunk,
        };
        let bytes = [chunk, TAIL].concat();
        let manifest = match capture {
            Capture::Manifest(body) => body.to_vec(),
            Capture::Chunk(_) => {
                expect_match = (1..=CHUNK_BYTES).contains(&chunk.len());
                canonical_value_bytes(&json!({
                    "format":"critx.context.capture/1",
                    "origin":{"installation":"example","subject":{"id":"sample","kind":"session"}},
                    "raw_sha256":sha256_hex(&bytes), "bytes":bytes.len(), "messages":1,
                    "chunks":[{"id":sha256_hex(chunk),"bytes":chunk.len()},
                              {"id":sha256_hex(TAIL),"bytes":TAIL.len()}]
                }))
                .unwrap()
            }
        };
        let prefix = format!("captures/{}", sha256_hex(&manifest));
        let raw = format!("{prefix}/raw");
        files.insert(format!("{prefix}/manifest"), manifest);
        for body in [chunk, TAIL] {
            files.insert(
                format!("{prefix}/chunks/{}", sha256_hex(body)),
                body.to_vec(),
            );
        }
        // Every nonempty mutation contributes one byte to the crossing span.
        let offset = chunk.len().saturating_sub(1);
        let mut note: Value = serde_json::from_slice(OVERLAY).unwrap();
        note["annotations"][0]["citations"] = json!([{"source_key":raw,"byte_offset":offset,
            "byte_len":2,"sha256":sha256_hex(&bytes[offset..offset+2])}]);
        files.insert(raw.clone(), bytes);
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
        let result = examine(Purpose::Verify, &selection, views, &limits);
        if expect_match {
            assert!(result.as_ref().is_ok_and(|e| e.complete()));
        }
        result.and_then(|e| e.canonical_bytes())
    };
    assert_eq!(read(), read());
}
