//! Synthetic originals for the command demonstrations. No product writer or binder.
#![expect(
    clippy::fn_params_excessive_bools,
    clippy::indexing_slicing,
    clippy::needless_pass_by_value,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
use crate::support::{Files, binding, key, seal, set};
use critx_cert::{BindingViews, Bytes, FORMAT, Selection, ViewId};
use critx_protocol::review;
use serde_json::{Value, json};
use std::collections::BTreeMap;
pub fn audit() -> Files {
    let mut f: Files = (0..253)
        .map(|i| (format!("{i:03}.txt"), format!("body {i}").into_bytes()))
        .collect();
    f.insert("docs/Review notes.md".into(), b"notes".to_vec());
    f.insert(
        "packet.json".into(),
        include_bytes!("../../examples/packet/packet.json").to_vec(),
    );
    f.insert("zzz".into(), vec![]);
    seal(&mut f);
    f.remove("000.txt");
    f.insert("001.txt".into(), b"changed".to_vec());
    f
}
fn put(f: &mut Files, key: &str, v: Value) {
    f.insert(key.into(), critx_wire::canonical_json_bytes(&v).unwrap());
}
fn value(f: &Files, k: &str) -> Value {
    serde_json::from_slice(&f[k]).unwrap()
}
fn rr(f: &Files, k: &str, format: &str) -> Value {
    json!(binding(k, &f[k], format))
}
pub fn reviews(fixed: bool, wrong: bool, clean: bool, stale: bool, reverse: bool) -> Files {
    let mut f = Files::from([
        (
            "originals/draft-1.md".into(),
            include_bytes!("../fixtures/review/draft.md").to_vec(),
        ),
        (
            "originals/draft-2.md".into(),
            include_bytes!("../fixtures/review/fixed.md").to_vec(),
        ),
        (
            "source.json".into(),
            include_bytes!("../fixtures/review/source.json").to_vec(),
        ),
    ]);
    let mut r: Value =
        serde_json::from_slice(include_bytes!("../fixtures/review/review-r1.json")).unwrap();
    let before = r["subjects"][0]["original"].clone();
    let after = json!(Bytes::of(
        key("originals/draft-2.md"),
        &f["originals/draft-2.md"]
    ));
    let anchor = r["units"][0]["anchor"].clone();
    // The unit population comes from selected originals, never from the saved units.
    let path = key("repo/draft.md");
    let subject = |k: &str| review::Subject {
        path: path.clone(),
        original: Bytes::of(key(k), &f[k]),
    };
    let original = subject("originals/draft-1.md");
    let delivered = subject("originals/draft-2.md");
    let sources = set(&f);
    let mut requirements = review::derive_requirements(
        (std::slice::from_ref(&delivered), &sources),
        Some((std::slice::from_ref(&original), &sources)),
        &["available".into()],
    )
    .unwrap();
    let (subject, quote) = if stale {
        (delivered, "ready")
    } else {
        (original, "blocked")
    };
    requirements.units.push(
        review::Unit {
            id: "status".into(),
            subject: path.clone(),
            criterion: Some("available".into()),
            consequential: true,
            item_sha256: critx_wire::sha256_hex(quote.as_bytes()),
            anchor: review::Anchor {
                document: path,
                revision: subject.original,
                target: review::Target::Quote {
                    quote: quote.into(),
                    section: Some("Delivery".into()),
                    occurrence: None,
                },
            },
        }
        .into(),
    );
    f.insert(
        "requirements.json".into(),
        requirements.canonical_bytes().unwrap(),
    );
    if fixed {
        r["baselines"] = r["subjects"].clone();
        r["subjects"][0]["original"] = after.clone();
        r["edits"] = json!([{"id":"fix","actor":"editor","document":"repo/draft.md","before":before,"after":after,"replacements":[{"target":anchor["target"],"replacement":"ready"}]}]);
        r["dispositions"][0]["action"] =
            json!({"resolve":{"reason":"fixed in delivery","support":{"edit":"fix"}}});
    }
    if wrong {
        f.insert(
            "originals/draft-1.md".into(),
            f["originals/draft-2.md"].clone(),
        );
    }
    if clean {
        let mut o = r["origins"][0].clone();
        o["id"] = json!("other");
        o["run_id"] = json!("run-2");
        r["origins"].as_array_mut().unwrap().push(o);
        let mut j = r["judgements"][0].clone();
        j["origin"] = json!("other");
        j["remarks"] = json!([]);
        j["verdict"] = json!("clean");
        r["judgements"].as_array_mut().unwrap().push(j);
        r["dispositions"][0]["action"] = json!({"defer":{"reason":"outstanding","to":"next"}});
        if reverse {
            r["judgements"].as_array_mut().unwrap().reverse();
        }
    }
    put(&mut f, "review.json", r);
    seal(&mut f);
    f
}
/// A claimed ACP clean cites the other run of the very same agent. The
/// separate person's blocking finding endorses only a deferred remark.
pub fn separate_review_run(reverse: bool) -> Files {
    let mut files = reviews(false, false, true, false, reverse);
    let mut review = value(&files, "review.json");
    review["actors"].as_array_mut().unwrap().push(json!({
        "id":"agent","kind":"agent","user":"example/critic-model"
    }));
    let origin = &mut review["origins"][1];
    origin["actor"] = json!("agent");
    origin["run_id"] = json!("acp");
    let mut answer = review["judgements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|j| j["verdict"] == "clean")
        .unwrap()
        .clone();
    answer.as_object_mut().unwrap().remove("origin");
    put(&mut files, "answer.json", json!([answer]));
    let receipt = json!({"format":"critx.delegation-run/1","role":"review","run":"delegated",
        "inputs":review["origins"][1]["source"],"answer":Bytes::of(key("answer.json"), &files["answer.json"]),
        "observed":{"provider":"example","model":"critic-model"}});
    put(&mut files, "receipt.json", receipt);
    let receipt = rr(&files, "receipt.json", "critx.delegation-run/1");
    let mut run: Value =
        serde_json::from_slice(include_bytes!("../fixtures/lifecycle/critic-run.json")).unwrap();
    run["id"] = json!("delegated");
    run["activity"] = json!("review");
    run["inputs"] = review["origins"][1]["source"].clone();
    run["outputs"] = json!([Bytes::of(key("answer.json"), &files["answer.json"])]);
    run["native"] = json!([receipt]);
    put(&mut files, "run.json", run);
    review["origins"][1]["agent"] = json!({"model":"critic-model","harness":"acp","effort":"high",
        "route_receipt":receipt,"run":rr(&files, "run.json","critx.run/1")});
    let mut delegated = review["origins"][1].clone();
    delegated["id"] = json!("delegated");
    delegated["run_id"] = json!("delegated");
    review["origins"].as_array_mut().unwrap().push(delegated);
    let mut blocker = review["remarks"][0].clone();
    blocker["id"] = json!("release-blocker");
    blocker["kind"] = json!("review finding");
    blocker["cites"] = json!(["still-blocked"]);
    review["remarks"].as_array_mut().unwrap().push(blocker);
    for j in review["judgements"].as_array_mut().unwrap() {
        if j["verdict"] == "finding" {
            j["remarks"] = json!(["release-blocker"]);
        }
    }
    put(&mut files, "review.json", review);
    seal(&mut files);
    files
}
pub fn review_packet(outstanding: bool) -> (Files, critx_wire::Sha256Hex) {
    let mut files = Files::new();
    let mut manifest: Value =
        serde_json::from_slice(include_bytes!("../../examples/packet/packet.json")).unwrap();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/packet");
    for occ in manifest["occurrences"].as_array().unwrap() {
        let path = occ["path"].as_str().unwrap();
        files.insert(path.into(), std::fs::read(dir.join(path)).unwrap());
    }
    let mut plan = value(&files, "plan.json");
    plan["classes"] = json!([{"class":"source","kinds":["source","requirement"],"reviewed":true,"floor":true,"admits":["carried"]},{"class":"other","kinds":["policy","evidence","contract","review"],"reviewed":false}]);
    plan["rules"] = json!([]);
    let bytes = plan.to_string().into_bytes();
    files.insert("plan.json".into(), bytes.clone());
    let contract = format!("plan: {}\n", critx_wire::sha256_digest(&bytes)).into_bytes();
    files.insert("contract.yaml".into(), contract);
    let source = &files["src/kernel.rs"];
    let binding = Bytes::of(key("src/kernel.rs"), source);
    let inv = critx_wire::inventory_bytes(
        std::slice::from_ref(&binding),
        &critx_wire::Limits::default(),
    )
    .unwrap();
    files.insert("review-snapshot.json".into(), inv);
    let mut rev: Value =
        serde_json::from_slice(include_bytes!("../fixtures/review/review-r1.json")).unwrap();
    rev["subjects"] = json!([{"path":"src/kernel.rs","original":binding}]);
    rev["scope"]["subjects"] = json!(["src/kernel.rs"]);
    rev["origins"][0]["source"] = rr(&files, "review-snapshot.json", critx_wire::INVENTORY_FORMAT);
    rev["origins"][0]["actor"] = json!("local");
    rev["actors"][0]["id"] = json!("local");
    for k in [
        "remarks",
        "dispositions",
        "comments",
        "waivers",
        "observations",
    ] {
        rev[k] = json!([]);
    }
    let anchor = json!({"document":"src/kernel.rs","revision":binding,"target":{"kind":"span","span":{"start":0,"end":binding.byte_len}}});
    rev["units"] = json!([{"id":"whole-file","subject":"src/kernel.rs","anchor":anchor,"item_sha256":binding.sha256,"consequential":true}]);
    rev["judgements"] = json!([{"origin":rev["origins"][0]["id"],"unit":"whole-file","revision":binding,"item_sha256":binding.sha256,"verdict":"clean","remarks":[]}]);
    let body = rev.to_string().into_bytes();
    files.insert("clean.json".into(), body.clone());
    for occ in manifest["occurrences"].as_array_mut().unwrap() {
        let b = &files[occ["path"].as_str().unwrap()];
        occ["bytes"] = json!(b.len());
        occ["sha256"] = json!(critx_wire::sha256_digest(b));
    }
    manifest["occurrences"].as_array_mut().unwrap().push(json!({"id":"clean","role":"review","format":review::FORMAT,"kind":"review","path":"clean.json","bytes":body.len(),"sha256":critx_wire::sha256_digest(&body),"disclosure":"public","reader":{"reader_id":"declared","names":[]}}));
    manifest["occurrences"].as_array_mut().unwrap().retain(|v| {
        ["kernel", "clean", "contract", "plan"].contains(&v["id"].as_str().unwrap())
            || (outstanding && v["id"] == "spec")
    });
    manifest["roots"] = json!(["kernel"]);
    manifest["relations"]
        .as_array_mut()
        .unwrap()
        .retain(|r| r["id"] == "r-binds");
    files.insert("pins.json".into(),br#"{"format":"critx-wire.trust-pins/1","id":"pins","pins":[{"signer":"reviewer","role":"reviewer","class":"person"}]}"#.to_vec());
    files.insert("packet.json".into(), manifest.to_string().into_bytes());
    seal(&mut files);
    (files, critx_wire::sha256_hex(&bytes))
}
const SOURCE: &str = "repo/src/lib.rs";
pub struct Life {
    pub delivery: Files,
    pub baseline: Files,
    pub initial: Files,
    pub attempts: BTreeMap<String, Files>,
}
impl Life {
    pub fn new(old_judged: bool, omit: bool, fix: bool) -> Self {
        Self::with_examination(old_judged, omit, fix, true)
    }
    pub fn with_examination(old_judged: bool, omit: bool, fix: bool, supported: bool) -> Self {
        let mut f = Files::new();
        macro_rules! add{($($f:literal),*)=>{$(f.insert($f.into(),include_bytes!(concat!("../fixtures/lifecycle/",$f)).to_vec());)*}}
        add!(
            "answer.json",
            "argument.json",
            "candidate.json",
            "critic-inputs.json",
            "critic-run.json",
            "critic-verdict.json",
            "decision.json",
            "exam.json",
            "family-map.json",
            "guidelines.lock",
            "implementation-inputs.json",
            "implementation-native.json",
            "implementation.json",
            "inputs.json",
            "instruction",
            "native.json",
            "plan-r1.json",
            "plan.json",
            "policy.json",
            "profile.json",
            "release-authorization.json",
            "report.json",
            "review.json",
            "run.json",
            "snapshot.json",
            "tool.toml"
        );
        if supported {
            let mut e: Value =
                serde_json::from_slice(include_bytes!("../fixtures/examination-check.json"))
                    .unwrap();
            e["obligations"].as_array_mut().unwrap().truncate(1);
            e["obligations"][0]["target"] = json!("linux");
            e["expected"] = json!([{ "id":"linux", "binding":e["checks"][0]["subject"] }]);
            put(&mut f, "exam.json", e);
            let mut snap = value(&f, "snapshot.json");
            for row in snap["entries"].as_array_mut().unwrap() {
                if row["key"] == "exam.json" {
                    *row = json!(Bytes::of(key("exam.json"), &f["exam.json"]));
                }
            }
            put(&mut f, "snapshot.json", snap);
            let mut d = value(&f, "decision.json");
            d["results"]["AC-1"]["support"][0] = rr(&f, "exam.json", FORMAT);
            d["snapshot"] = rr(&f, "snapshot.json", critx_wire::INVENTORY_FORMAT);
            put(&mut f, "decision.json", d);
        }
        f.insert(SOURCE.into(), b"B".to_vec());
        let mut initial = f.clone();
        initial.insert(SOURCE.into(), b"A".to_vec());
        let mut baseline = initial.clone();
        if omit {
            baseline.remove(SOURCE);
        }
        let mut failed = value(&f, "run.json");
        failed["id"] = json!("failed-attempt");
        failed["outcome"] = json!("failed");
        failed["tool_receipt"]["termination"] = json!({"code":1});
        let mut prior = f.clone();
        if fix {
            let mut inv = value(&prior, "inputs.json");
            for b in inv["entries"].as_array_mut().unwrap() {
                if b["key"] == SOURCE {
                    *b = json!(Bytes::of(key(SOURCE), b"A"));
                }
            }
            put(&mut prior, "inputs.json", inv);
            prior.insert(SOURCE.into(), b"A".to_vec());
            failed["inputs"] = rr(&prior, "inputs.json", critx_wire::INVENTORY_FORMAT);
        }
        put(&mut prior, "failure.json", failed.clone());
        put(&mut f, "failure.json", failed);
        let mut old = value(&f, "run.json");
        old["id"] = json!("historical");
        old["outputs"] = json!([Bytes::of(key(SOURCE), b"A")]);
        put(&mut f, "historical.json", old);
        let mut historical = f.clone();
        historical.insert(SOURCE.into(), b"A".to_vec());
        if old_judged {
            let mut snap = value(&f, "snapshot.json");
            snap["entries"]
                .as_array_mut()
                .unwrap()
                .push(json!(Bytes::of(
                    key("historical.json"),
                    &f["historical.json"]
                )));
            snap["entries"]
                .as_array_mut()
                .unwrap()
                .sort_by(|a, b| a["key"].as_str().cmp(&b["key"].as_str()));
            put(&mut f, "snapshot.json", snap);
            let mut d = value(&f, "decision.json");
            d["snapshot"] = rr(&f, "snapshot.json", critx_wire::INVENTORY_FORMAT);
            d["results"]["AC-1"]["support"][1] =
                rr(&f, "historical.json", critx_protocol::Run::FORMAT);
            put(&mut f, "decision.json", d);
        }
        let mut attempts: BTreeMap<_, _> = ["run.json", "implementation.json", "critic-run.json"]
            .into_iter()
            .map(|k| (k.into(), f.clone()))
            .collect();
        attempts.insert("failure.json".into(), prior);
        attempts.insert("historical.json".into(), historical);
        for files in attempts.values_mut() {
            seal(files);
        }
        seal(&mut f);
        seal(&mut initial);
        seal(&mut baseline);
        Self {
            delivery: f,
            baseline,
            initial,
            attempts,
        }
    }
    pub fn views(
        &self,
        s: &mut Selection,
        run_keys: &[&str],
        implementation: bool,
    ) -> BindingViews<'_> {
        let mut v = BindingViews::default();
        v.sets.insert(ViewId::Delivery, set(&self.delivery));
        v.sets
            .insert(ViewId::Baseline(key("plan.json")), set(&self.baseline));
        if implementation {
            v.sets.insert(
                ViewId::AttemptInputs(key("implementation.json")),
                set(&self.initial),
            );
        }
        for (k, f) in &self.attempts {
            if run_keys.contains(&k.as_str()) {
                v.sets.insert(ViewId::Attempt(key(k)), set(f));
            }
        }
        for (id, set) in &v.sets {
            if *id != ViewId::Delivery {
                s.views.insert(
                    id.clone(),
                    binding(
                        "inventory.json",
                        set.get(&key("inventory.json")).unwrap(),
                        critx_wire::INVENTORY_FORMAT,
                    ),
                );
            }
        }
        v
    }
}
