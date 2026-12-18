#![expect(
    clippy::unwrap_used,
    dead_code,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
use critx_cert::{
    ArtifactSet, BindingViews, Bytes, ExamResult, Examination, Key, Limits, Purpose, RecordRef,
    SealedArtifact, Selection, ViewId, examine, reference,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};
pub type Files = BTreeMap<String, Vec<u8>>;

pub struct Scratch(pub PathBuf);
impl Scratch {
    pub fn new(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::path::absolute(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "cert-{}-{}-{name}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn member_path(directory: &Path, key: &str) -> PathBuf {
    let mut path = directory.to_path_buf();
    path.extend(key.split('/'));
    path
}

pub fn unpack_route_package(name: &str, directory: &Path) -> (BTreeSet<Key>, serde_json::Value) {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/review-route");
    let members: BTreeMap<Key, String> =
        serde_json::from_slice(&fs::read(fixtures.join(format!("{name}.json"))).unwrap()).unwrap();
    let decision: serde_json::Value =
        serde_json::from_slice(&fs::read(fixtures.join(format!("{name}.decide.json"))).unwrap())
            .unwrap();
    // On Windows canonicalize supplies a verbatim absolute path for long member names.
    let directory = directory.canonicalize().unwrap();
    for (key, body) in &members {
        key.check_destination().unwrap();
        let path = member_path(&directory, key.as_str());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body.as_bytes()).unwrap();
    }
    (
        members.into_keys().collect(),
        decision.get("result").unwrap().clone(),
    )
}

pub fn route_snapshot(host: &serde_json::Value) -> &str {
    host.pointer("/snapshot/key")
        .unwrap()
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
}

pub fn route_package(name: &str) -> (Files, serde_json::Value) {
    let dir = Scratch::new(name);
    let (members, host) = unpack_route_package(name, &dir.0);
    let inventory = fs::read(dir.0.join(route_snapshot(&host))).unwrap();
    let mut files: Files = critx_wire::read_inventory(&inventory, &Limits::default())
        .unwrap()
        .into_iter()
        .filter(|row| members.contains(&row.key))
        .map(|row| {
            let body = fs::read(member_path(&dir.0, row.key.as_str())).unwrap();
            (row.key.to_string(), body)
        })
        .collect();
    files.insert("inventory.json".into(), inventory);
    (files, host)
}
pub fn key(k: &str) -> Key {
    Key::parse(k).unwrap()
}
pub fn binding(k: &str, b: &[u8], id: &str) -> RecordRef {
    reference(&Bytes::of(key(k), b), id)
}
pub fn example_files(dir: &Path) -> Files {
    let inventory = fs::read(dir.join("inventory.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_slice(&inventory).unwrap();
    let mut files = Files::new();
    for entry in manifest.get("entries").unwrap().as_array().unwrap() {
        let path = entry.get("key").unwrap().as_str().unwrap();
        files.insert(path.to_owned(), fs::read(member_path(dir, path)).unwrap());
    }
    files.insert("inventory.json".into(), inventory);
    files
}

pub fn seal(files: &mut Files) -> RecordRef {
    files.remove("inventory.json");
    let rows: Vec<_> = files.iter().map(|(k, b)| Bytes::of(key(k), b)).collect();
    let b = critx_wire::inventory_bytes(&rows, &Limits::default()).unwrap();
    let r = binding("inventory.json", &b, critx_wire::INVENTORY_FORMAT);
    files.insert("inventory.json".into(), b);
    r
}
pub fn set(files: &Files) -> ArtifactSet<'_> {
    let mut held: Vec<_> = files
        .iter()
        .map(|(key, bytes)| SealedArtifact { key, bytes })
        .collect();
    critx_protocol::add_installed_profiles(&mut held);
    ArtifactSet::new(&held, critx_wire::ArtifactLimits::default()).unwrap()
}
pub fn evaluate(p: Purpose, s: &Selection, f: &Files) -> ExamResult<Examination> {
    let views = BindingViews {
        sets: BTreeMap::from([(ViewId::Delivery, set(f))]),
        ..Default::default()
    };
    examine(p, s, views, &Limits::default())
}

pub fn empty_golden() -> Vec<u8> {
    let golden = include_str!("../fixtures/empty/examination.json");
    golden
        .replace(
            "critx-cert@0.2.0",
            concat!(
                "critx-cert@",
                env!("CARGO_PKG_VERSION"),
                env!("CERT_READER_FEATURES")
            ),
        )
        .into_bytes()
}
