// libFuzzer owns a readable buffer for the duration of each call. Linking its
// installed compiler runtime keeps the harness out of the shipped crate graph.
#[macro_export]
macro_rules! target {
    ($body:expr) => {
        #[unsafe(no_mangle)]
        unsafe extern "C" fn LLVMFuzzerTestOneInput(data: *const u8, size: usize) -> i32 {
            // SAFETY: buffer and lifetime are guaranteed by the libFuzzer ABI.
            let bytes = unsafe { std::slice::from_raw_parts(data, size) };
            ($body)(bytes);
            0
        }
    };
}

use critx_cert::*;

fn bytes(key: &str, body: &[u8]) -> Bytes {
    Bytes::of(Key::parse(key).unwrap(), body)
}
fn set<'a>(files: &[(&'a str, &'a [u8])]) -> ArtifactSet<'a> {
    ArtifactSet::new(
        &files
            .iter()
            .map(|&(key, bytes)| SealedArtifact { key, bytes })
            .collect::<Vec<_>>(),
        Limits::default().artifacts,
    )
    .unwrap()
}
pub fn report(reader: &str, body: &[u8], map: Option<&[u8]>) {
    let input = set(&[("raw", body), ("map", map.unwrap_or_default())]);
    let raw = bytes("raw", body);
    let mapping = map.map(|m| bytes("map", m));
    let read = || {
        tool_report::read(reader, &raw, mapping.as_ref(), &input, &Limits::default())
            .map(|o| serde_json::to_vec(&o).unwrap())
            .map_err(Refusal::from)
    };
    assert_eq!(read(), read());
}
pub fn selected(kind: &str, body: &[u8]) {
    let limits = Limits::default();
    let xml = include_bytes!("../corpus/junit/seed");
    let raw = bytes("raw", body);
    let report = bytes("report", xml);
    let inventory = critx_wire::inventory_bytes(&[raw.clone(), report.clone()], &limits).unwrap();
    let mut s = Selection {
        inventory: Some(reference(
            &bytes("inventory", &inventory),
            critx_wire::INVENTORY_FORMAT,
        )),
        ..Default::default()
    };
    let purpose = match kind {
        "discovery" => {
            s.discovery.push(raw);
            s.preset = Some("required-tests-passed".into());
            s.subjects.push(reference(&report, "nextest-junit"));
            Purpose::Test
        }
        "policy" => {
            s.policy = Some(reference(&raw, "critx-cert-policy/1"));
            Purpose::Assess
        }
        "review" => {
            s.subjects.push(reference(&raw, "critx.review/1"));
            Purpose::Analyze
        }
        _ => unreachable!(),
    };
    let read = || {
        let mut v = BindingViews::default();
        v.sets.insert(
            ViewId::Delivery,
            set(&[("raw", body), ("inventory", &inventory), ("report", xml)]),
        );
        examine(purpose, &s, v, &limits).and_then(|e| e.canonical_bytes())
    };
    assert_eq!(read(), read());
}
pub fn graph(body: &[u8]) {
    let s = set(&[
        ("input", body),
        (
            "graph.json",
            include_bytes!("../../tests/fixtures/graph/graph.synthetic.json"),
        ),
        (
            "traversal.json",
            include_bytes!("../fixtures/traversal.json"),
        ),
    ]);
    let read = || {
        review::inspect(&s, "input".as_ref())
            .map(|x| serde_json::to_vec(&x).unwrap())
            .map_err(|e| e.to_string())
    };
    assert_eq!(read(), read());
}
