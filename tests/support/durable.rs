//! Synthetic exports exercise the directory, rooted MCP and inline MCP readers.
use super::{
    compare,
    support::{Files, key, seal},
};
use critx_wire::{Bytes, Digest, canonical_json_bytes};
use serde_json::{Value, json};

const READER: &str = "critx.durable-handoff/1";
const SCAN: &[u8] =
    br#"{"format":"critx.scan-report/2","exposure":"clear","hits":[],"source":"example"}"#;
fn canonical(v: &Value) -> Vec<u8> {
    canonical_json_bytes(v).unwrap()
}
fn hash(v: &Value) -> Digest {
    Digest::from_bytes(&canonical(v))
}
fn object(files: &mut Files, label: &str, body: &[u8]) -> Value {
    let b = Bytes::of(key(label), body);
    files.insert(format!("objects/{}", b.sha256), body.to_vec());
    json!(b)
}

#[derive(Clone)]
struct Export {
    files: Files,
    journal: Vec<Value>,
    status: Value,
}
impl Export {
    fn new() -> Self {
        let mut files = Files::new();
        let description = object(&mut files, "description.json", br#"{"format":"critx.release-description/1","id":"reader","version":"1.0.0","steps":[{"id":"scan","kind":"history.scan","destination":null,"params":{"source":"example"}}],"validation":{"visible":{}}}"#);
        let bindings = object(&mut files, "bindings.json", br#"{"environment":"lab"}"#);
        let pins = object(&mut files, "pins.json", b"{}");
        let id = Digest::from_bytes(b"lab");
        let membership = json!({"round":"trial","worker":"test","environment":"lab","product":"reader","version":"1.0.0",
            "description":description,"bindings":bindings,"history":id,"provider":{"implementation":"test","namespace":"lab","version":"1","binding":id},
            "steps":{"scan":{"kind":"history.scan","needs":[],"target":null}},"probes":["visible"],"batches":{},"leases":{},"registrations":{}});
        let revision = json!({"pins":pins,"parent":null,"correction":null});
        let head = hash(&json!([membership, revision]));
        let status = json!({"sequence":1,"genesis":head,"head":head,"revision":revision,"membership":membership,
            "instance":format!("train-{}", Digest::from_bytes(b"trial")),"preparation":null,"closure":null,"sheet":null,
            "steps":{"scan":{"claim":null,"observed":null,"attempts":0,"precondition_read":false}},"answer_sequence":0,
            "answers":{},"owner_time_us":{},"latest_ms":0,"held":{},"sent":[],"orchestration":"not_found","enqueue_fenced":true});
        let mut export = Self {
            files,
            journal: vec![],
            status,
        };
        export.push(json!({"entry":"admission","membership":membership,"revision":revision}));
        export
    }
    fn push(&mut self, entry: Value) {
        self.status["sequence"] = json!(self.journal.len() + 1);
        self.journal.push(
            json!({"sequence":self.status["sequence"],"head":self.status["head"],"entry":entry}),
        );
    }
    fn replace_original(&mut self, name: &str, body: &[u8]) {
        let old = &self.status["membership"][name];
        self.files
            .remove(&format!("objects/{}", old["sha256"].as_str().unwrap()));
        self.status["membership"][name] =
            object(&mut self.files, old["key"].as_str().unwrap(), body);
    }
    fn admit(&mut self) {
        let m = &self.status["membership"];
        let head = hash(&json!([m, self.status["revision"]]));
        self.journal[0]["entry"]["membership"] = m.clone();
        self.journal[0]["head"] = json!(head);
        self.status["head"] = json!(head);
        self.status["genesis"] = json!(head);
    }
    fn prepare(&mut self) {
        let mut plan = object(
            &mut self.files,
            "plan.json",
            include_bytes!("../fixtures/lifecycle/plan.json"),
        );
        plan["format"] = json!("critx.plan/1");
        let verdict = object(
            &mut self.files,
            "verdict.json",
            include_bytes!("../fixtures/lifecycle/critic-verdict.json"),
        );
        let prepared = object(
            &mut self.files,
            "prepared.json",
            &canonical(&json!({"format":"critx.release-prepared/1",
            "head":self.status["head"],"pins":self.status["revision"]["pins"],"description":self.status["membership"]["description"],
            "round":"trial","work":"release-1","plan":plan,"deployments":{}})),
        );
        let prep = json!({"step":null,"outcome":"prepared","fence":0,"state":null,"correlation":"","retry_after_ms":null,"evidence":[prepared,verdict]});
        self.push(json!({"entry":"observation","observed":prep}));
        self.status["preparation"] = prep;
    }
    fn claim(&mut self) {
        self.prepare();
        let claim = json!({"worker":"test","claimed_at_ms":10,"lease_until_ms":50,"attempt":1,"fence":self.journal.len()+1,
            "intent":{"step":"scan","effect":hash(&json!(["trial", self.status["head"], "scan"])),"target":null,"coverage":null,
            "before":null,"after":Digest::from_bytes(b"result"),"request":null,"sealed":[]}});
        self.push(json!({"entry":"intent","claim":claim}));
        self.status["steps"]["scan"]["attempts"] = json!(1);
        self.status["steps"]["scan"]["claim"] = claim;
        self.status["latest_ms"] = json!(10);
    }
    fn observe(&mut self) {
        let evidence = object(&mut self.files, "scan.json", SCAN);
        let observed = json!({"step":"scan","outcome":"read","fence":self.journal.len(),"state":null,"correlation":"","retry_after_ms":null,"evidence":[evidence]});
        self.push(json!({"entry":"observation","observed":observed}));
        self.status["steps"]["scan"]["observed"] = observed;
    }
    fn scanned() -> Self {
        let mut e = Self::new();
        e.claim();
        e.observe();
        e
    }
    fn close(&mut self) {
        let probe = object(&mut self.files, "probe.json", b"visible");
        let closure = json!({"state":"verified","probes":{"visible":probe},"read_at_ms":90});
        self.push(json!({"entry":"closed","closure":closure}));
        self.status["closure"] = closure;
        self.status["latest_ms"] = json!(90);
    }
    fn package(mut self) -> Files {
        let mut lines = vec![];
        for entry in self.journal {
            lines.extend(canonical(&entry));
            lines.push(b'\n');
        }
        self.files.insert("journal.jsonl".into(), lines);
        self.files
            .insert("status.json".into(), canonical(&self.status));
        seal(&mut self.files);
        self.files
    }
}

fn verify(files: Files, exit: i32) -> Value {
    compare(
        "durable",
        "verify",
        "status.json",
        files,
        &[("--reader", READER), ("--input", "inventory.json")],
        json!({"reader":READER,"input":"inventory.json"}),
        exit,
    )
    .0
}
fn outcomes(files: Files, consistency: &str, completion: &str) {
    let e = verify(files, i32::from(completion != "pass"));
    for (name, expected) in [
        ("durable-journal-status", consistency),
        ("durable-recorded-completion", completion),
    ] {
        let row = e["obligations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["criterion"] == name)
            .unwrap();
        assert_eq!(row["outcome"], expected, "{row}");
        assert_eq!(row["required"], true);
    }
}

#[test]
fn interrupted_and_late_snapshots_do_not_complete_the_round() {
    let mut retired = Export::new();
    retired.push(json!({"entry":"closed","closure":{"state":"retired"}}));
    retired.status["closure"] = json!({"state":"retired"});
    outcomes(retired.package(), "pass", "unknown");
    let mut stale = Export::scanned();
    stale.close();
    stale.status["latest_ms"] = json!(10);
    stale.status["closure"]["read_at_ms"] = json!(9);
    stale.journal[4]["entry"]["closure"]["read_at_ms"] = json!(9);
    outcomes(stale.package(), "pass", "unknown");
    let mut e = Export::new();
    e.claim();
    e.status["orchestration"] = json!("completed");
    outcomes(e.package(), "pass", "unknown");
    outcomes(Export::scanned().package(), "pass", "unknown");
    let mut e = Export::scanned();
    e.close();
    outcomes(e.package(), "pass", "pass");
    for outcome in ["not_run", "uncertain", "failed"] {
        let mut e = Export::scanned();
        let o = &mut e.journal[3]["entry"]["observed"];
        o["outcome"] = json!(outcome);
        o["reason"] = json!({"category":"unreconciled"});
        e.status["steps"]["scan"]["observed"] = o.clone();
        e.close();
        outcomes(e.package(), "fail", "unknown");
    }
    let mut e = Export::scanned();
    e.close();
    e.journal[4]["entry"]["closure"]["probes"] = json!({});
    e.status["closure"]["probes"] = json!({});
    outcomes(e.package(), "fail", "unknown");
}

#[test]
fn rebinds_are_not_an_independent_status_or_fence() {
    let mut e = Export::scanned();
    e.journal[3]["entry"]["observed"]["outcome"] = json!("failed");
    let files = e.package();
    let (plain, _) = compare(
        "bytes-only",
        "verify",
        "status.json",
        files.clone(),
        &[("--input", "inventory.json")],
        json!({"input":"inventory.json"}),
        0,
    );
    assert_eq!(plain["obligations"][0]["criterion"], "bytes");
    outcomes(files, "fail", "unknown");
    let mut e = Export::scanned();
    e.status["steps"]["scan"]["observed"]["outcome"] = json!("failed");
    outcomes(e.package(), "fail", "unknown");
    let mut e = Export::scanned();
    e.status["steps"]["scan"]["observed"]["fence"] = json!(2);
    e.journal[3]["entry"]["observed"]["fence"] = json!(2);
    outcomes(e.package(), "fail", "unknown");
    let mut e = Export::scanned();
    e.journal.swap(1, 2);
    outcomes(e.package(), "fail", "unknown");
    let mut e = Export::scanned();
    e.status["membership"]["round"] = json!("substitute");
    outcomes(e.package(), "fail", "unknown");
}

#[test]
fn exact_originals_are_required_even_for_transitive_plan_evidence() {
    let label = format!("objects/{}", critx_wire::sha256_hex(SCAN));
    let mut e = Export::scanned();
    e.files.remove(&label);
    let held = object(
        &mut e.files,
        "scan.json",
        br#"{"format":"critx.scan-report/2","exposure":"held","hits":[{}],"source":"example"}"#,
    );
    e.status["steps"]["scan"]["observed"]["evidence"] = json!([held]);
    e.journal[3]["entry"]["observed"]["evidence"] = json!([held]);
    outcomes(e.package(), "fail", "unknown");
    let mut files = Export::scanned().package();
    files.insert(label.clone(), b"change".to_vec());
    outcomes(files.clone(), "fail", "unknown");
    seal(&mut files);
    outcomes(files, "fail", "unknown");
    let mut files = Export::scanned().package();
    files.remove(&label);
    outcomes(files, "unknown", "unknown");
    let mut files = Export::scanned().package();
    let plan = format!(
        "objects/{}",
        critx_wire::sha256_hex(include_bytes!("../fixtures/lifecycle/plan.json"))
    );
    files.remove(&plan);
    seal(&mut files);
    outcomes(files, "unknown", "unknown");
    let mut e = Export::scanned();
    object(&mut e.files, "extra", b"unreferenced");
    outcomes(e.package(), "fail", "unknown");
}

#[test]
fn corrections_cite_old_head_then_switch_and_keep_old_inputs() {
    let mut e = Export::new();
    e.push(json!({"entry":"observation","observed":{"step":null,"fence":0,"outcome":"refused","state":null,"correlation":"","evidence":[],"retry_after_ms":null}}));
    let pins = object(&mut e.files, "pins.json", b"{\"rev\":2}");
    let correction = object(&mut e.files, "change.json", b"change");
    let revision = json!({"pins":pins,"parent":e.status["head"],"correction":correction});
    e.push(json!({"entry":"admission","membership":null,"revision":revision}));
    e.status["head"] = json!(hash(&json!([e.status["membership"], revision])));
    e.status["revision"] = revision;
    e.claim();
    e.observe();
    outcomes(e.clone().package(), "pass", "unknown");
    e.journal[3]["head"] = e.status["genesis"].clone();
    outcomes(e.package(), "fail", "unknown");
}

impl Export {
    fn writer() -> Self {
        let mut e = Self::new();
        e.replace_original("description",br#"{"format":"critx.release-description/1","id":"reader","version":"1.0.0",
            "steps":[{"id":"scan","kind":"worker.deploy","destination":"main","authority":"owner"}],
            "destinations":{"main":{"target":"store","coordinate":"v1","audience":"lab"}},"validation":{"visible":{}}}"#);
        e.replace_original("bindings",br#"{"environment":"lab","targets":{"store":"test"},"authorities":{"owner":"publisher"}}"#);
        let m = &mut e.status["membership"];
        m["steps"]["scan"] = json!({"kind":"worker.deploy","needs":[],"target":{
            "authority":"publisher","service":"test","coordinate":"v1","audience":"lab"}});
        m["registrations"]["worker.deploy"] =
            json!({"duplicate_harmless":true,"second_send":"same contents"});
        e.admit();
        e
    }
    fn sheet(&mut self, n: u64) -> Value {
        let mut decision = object(
            &mut self.files,
            "decision.json",
            include_bytes!("../fixtures/lifecycle/decision.json"),
        );
        decision["format"] = json!("critx.decision/1");
        json!({"round":"trial","head":self.status["head"],"number":n,"decision":decision,
            "rows":{"scan":{"target":self.status["membership"]["steps"]["scan"]["target"],
            "entries":[object(&mut self.files,"binary",b"retained")]}}})
    }
    fn answer(&mut self, sheet: &Value, id: &str, second: u64, allow: bool) {
        let row = &sheet["rows"]["scan"];
        let binding = &self.status["membership"]["bindings"];
        let rr = |mut b: Value, format: &str| {
            b["format"] = json!(format);
            b
        };
        let answer = json!({"format":"critx.release-authorization/2","work_id":"release-1","revision":1,"id":id,
            "round":"trial","description":rr(self.status["membership"]["description"].clone(),"critx.release-description/1"),
            "decision":sheet["decision"],"sheet":{"number":sheet["number"],"sha256":critx_wire::sha256_hex(&canonical(sheet))},
            "environment":{"kind":"lab","binding":binding},"members":[{"step":"scan","entries":row["entries"]}],
            "corrections":"none","authority":row["target"]["authority"],"channel":"terminal","instruction":"Synthetic fixture",
            "answered_at":format!("2026-01-01T00:00:{second:02}Z"),"answer":if allow {"allow"} else {"deny"},
            "candidate":rr(json!(Bytes::of(key("candidate.json"), b"{}")),"critx.inventory/1"),
            "argument":rr(json!(Bytes::of(key("case.json"), b"{}")),"critx.assurance-case/2")}).to_string();
        self.status["answers"]["scan"] = json!({"answer":Digest::from_bytes(answer.as_bytes()),
            "sheet":hash(sheet),"sheet_number":sheet["number"],
            "decision":format!("sha256:{}",sheet["decision"]["sha256"].as_str().unwrap()),
            "round":"trial","head":sheet["head"],"environment":binding,
            "step":"scan","target":row["target"],"entries":row["entries"],"allow":allow,"expires_ms":null});
        self.push(json!({"entry":"answer","sheet":sheet,"authorization":answer}));
        self.status["owner_time_us"]["scan"] = json!((1_767_225_600 + second) * 1_000_000);
        self.status["answer_sequence"] = json!(self.journal.len());
        self.status["sheet"] = json!([sheet["number"], hash(sheet)]);
    }
    fn send(&mut self, at: u64) {
        let coverage = &self.status["answers"]["scan"];
        let attempt = self.status["steps"]["scan"]["attempts"].as_u64().unwrap() + 1;
        let claim = json!({"worker":"test","claimed_at_ms":at,"lease_until_ms":at+40,
            "attempt":attempt,"fence":self.journal.len()+1,
            "intent":{"step":"scan","effect":hash(&json!(["trial",self.status["head"],"scan"])),
            "target":coverage["target"],"coverage":coverage,"sealed":coverage["entries"],
            "before":null,"after":Digest::from_bytes(b"result"),"request":null}});
        self.push(json!({"entry":"intent","claim":claim}));
        let step = &mut self.status["steps"]["scan"];
        step["attempts"] = json!(attempt);
        step["claim"] = claim;
        step["observed"] = Value::Null;
        step.as_object_mut().unwrap().remove("wait_until_ms");
        self.status["latest_ms"] = json!(at);
    }
    fn sent() -> Self {
        let mut e = Self::writer();
        e.prepare();
        let sheet = e.sheet(1);
        e.answer(&sheet, "response", 1, true);
        e.send(10);
        e
    }
    fn result(&mut self, outcome: &str) {
        let evidence = object(&mut self.files, "receipt", b"receipt");
        let step = &mut self.status["steps"]["scan"];
        let fence = step["claim"]["fence"].clone();
        let mut o = json!({"step":"scan","fence":fence,"outcome":outcome,"state":null,
            "correlation":"","retry_after_ms":null,"evidence":[evidence]});
        match outcome {
            "applied" | "correspondence" => {
                o["state"] = step["claim"]["intent"]["after"].clone();
                if outcome == "applied" {
                    o["correlation"] = step["claim"]["intent"]["effect"].clone();
                    if step.get("in_flight") == Some(&json!([fence])) {
                        step.as_object_mut().unwrap().remove("in_flight");
                    }
                }
            }
            "uncertain" => step["in_flight"] = json!([fence]),
            "not_applied" => {
                o["retry_after_ms"] = json!(30);
                step["wait_until_ms"] = json!(30);
            }
            "not_run" => o["reason"] = json!({"category":"unreconciled"}),
            _ => (),
        }
        step["observed"] = o.clone();
        self.status["held"] = if outcome == "uncertain" {
            json!({"scan":{"fence":fence}})
        } else {
            json!({})
        };
        if outcome != "not_run" {
            self.status["sent"] = json!(["scan"]);
        }
        self.push(json!({"entry":"observation","observed":o}));
    }
    fn return_to_intent(&mut self) {
        let evidence = object(&mut self.files, "reading", b"absent");
        let fence = self.status["steps"]["scan"]["claim"]["fence"].clone();
        self.push(json!({"entry":"returned","step":"scan","fence":fence,"at_ms":50,"state":null,"evidence":evidence}));
        self.status["steps"]["scan"]["observed"] = json!({"step":"scan","fence":fence,"outcome":"returned",
            "at_ms":50,"state":null,"evidence":[evidence],"correlation":"","retry_after_ms":null});
        self.status["steps"]["scan"]["in_flight"] = json!([fence]);
        self.status["held"] = json!({});
        self.status["sent"] = json!(["scan"]);
        self.status["latest_ms"] = json!(50);
    }
    fn correct_write(&mut self) {
        let pins = object(&mut self.files, "pins.json", b"{\"rev\":2}");
        let correction = object(&mut self.files, "change.json", b"change");
        let revision = json!({"pins":pins,"parent":self.status["head"],"correction":correction});
        self.push(json!({"entry":"admission","membership":null,"revision":revision}));
        let step = &self.status["steps"]["scan"];
        let mut old = json!({"head":self.status["head"],"sequence":self.journal.len(),"step":"scan",
            "claim":step["claim"],"outcome":step["observed"]["outcome"]});
        if let Some(fences) = step.get("in_flight") {
            old["in_flight"] = fences.clone();
        }
        self.status["replaced"] = json!([old]);
        self.status["steps"]["scan"] =
            json!({"claim":null,"observed":null,"attempts":0,"precondition_read":false});
        self.status["head"] = json!(hash(&json!([self.status["membership"], revision])));
        self.status["revision"] = revision;
        self.prepare();
        let sheet = self.sheet(2);
        self.answer(&sheet, "corrected", 2, true);
        self.send(60);
        self.result("applied");
        self.close();
    }
}

#[test]
fn write_coverage_and_outstanding_fences_cannot_be_substituted() {
    let mut e = Export::sent();
    e.result("uncertain");
    outcomes(e.clone().package(), "pass", "unknown");
    let mut other = e.clone();
    other.status["answers"]["scan"]["allow"] = json!(false);
    outcomes(other.package(), "fail", "unknown");
    e.result("correspondence");
    e.close();
    outcomes(e.clone().package(), "pass", "unknown");
    e.status["steps"]["scan"]
        .as_object_mut()
        .unwrap()
        .remove("in_flight");
    outcomes(e.package(), "fail", "unknown");
}

#[test]
fn an_uncertain_send_cannot_be_erased_by_a_failure_or_retry() {
    let mut held = Export::sent();
    held.result("uncertain");
    for outcome in ["failed", "refused", "missing", "not_run", "not_applied"] {
        let mut e = held.clone();
        e.result(outcome);
        if outcome == "failed" {
            e.correct_write();
        }
        outcomes(e.package(), "fail", "unknown");
    }
    held.result("uncertain");
    held.result("applied");
    held.close();
    outcomes(held.package(), "pass", "pass");
}

#[test]
fn a_correction_does_not_clear_a_replaced_fence() {
    let mut e = Export::sent();
    let mut clear = e.clone();
    clear.result("failed");
    clear.correct_write();
    outcomes(clear.clone().package(), "pass", "pass");
    clear.status["replaced"][0]["in_flight"] = json!([4]);
    outcomes(clear.package(), "fail", "unknown");

    e.result("uncertain");
    e.return_to_intent();
    e.send(50);
    e.result("failed");
    e.correct_write();
    outcomes(e.clone().package(), "pass", "unknown");
    let mut missing = e.clone();
    missing.status.as_object_mut().unwrap().remove("replaced");
    outcomes(missing.package(), "fail", "unknown");
    e.status["replaced"][0]
        .as_object_mut()
        .unwrap()
        .remove("in_flight");
    outcomes(e.package(), "fail", "unknown");
}

#[test]
fn admission_must_resolve_the_exact_write_and_authority_from_the_originals() {
    for name in ["service", "coordinate", "authority", "audience", "extra"] {
        let mut e = Export::writer();
        e.status["membership"]["steps"]["scan"]["target"][name] = json!("substitute");
        e.admit();
        e.prepare();
        let sheet = e.sheet(1);
        e.answer(&sheet, "grant", 1, true);
        e.send(10);
        e.result("applied");
        e.close();
        if name == "extra" {
            assert_eq!(verify(e.package(), 2)["pointer"], "/records/1/steps/target");
        } else {
            outcomes(e.package(), "fail", "unknown");
        }
    }
    let mut e = Export::writer();
    e.status["membership"]["steps"]["scan"]["target"]
        .as_object_mut()
        .unwrap()
        .remove("service");
    e.admit();
    assert_eq!(verify(e.package(), 2)["pointer"], "/records/1/service");
    let mut e = Export::new();
    e.replace_original("description",br#"{"format":"other","id":"reader","version":"1.0.0","steps":[{"id":"scan","kind":"history.scan","params":{"source":"example"}}],"validation":{"visible":{}}}"#);
    e.admit();
    outcomes(e.package(), "fail", "unknown");
}

#[test]
fn a_denial_cannot_be_overwritten_by_replaying_an_earlier_answer() {
    let mut denied = Export::writer();
    denied.prepare();
    let first = denied.sheet(1);
    denied.answer(&first, "initial", 1, true);
    let second = denied.sheet(2);
    denied.answer(&second, "denial", 2, false);
    for (sheet, id, given, expected) in [
        (&first, "initial", 1, "fail"),
        (&first, "later", 3, "fail"),
        (&second, "initial", 3, "fail"),
        (&second, "later", 2, "fail"),
        (&second, "later", 3, "pass"),
    ] {
        let mut e = denied.clone();
        e.answer(sheet, id, given, true);
        e.send(10);
        e.result("applied");
        e.close();
        outcomes(
            e.package(),
            expected,
            if expected == "pass" {
                "pass"
            } else {
                "unknown"
            },
        );
    }
    let mut changed = second;
    changed["rows"]["scan"]["entries"] = json!([object(&mut denied.files, "binary", b"changed")]);
    // The superseded sheet never led to an intent, so its entries are not exported.
    denied
        .files
        .remove(&format!("objects/{}", critx_wire::sha256_hex(b"retained")));
    denied.answer(&changed, "later", 3, true);
    denied.send(10);
    denied.result("applied");
    denied.close();
    outcomes(denied.package(), "fail", "unknown");
}

#[test]
fn sheet_checks_apply_to_unselected_rows_and_unknown_fields() {
    let mut e = Export::writer();
    e.replace_original("description",br#"{"format":"critx.release-description/1","id":"reader","version":"1.0.0",
        "steps":[{"id":"scan","kind":"worker.deploy","destination":"main","authority":"owner"},
                 {"id":"other","kind":"worker.deploy","destination":"other","authority":"owner"}],
        "destinations":{"main":{"target":"store","coordinate":"v1","audience":"lab"},
        "other":{"target":"store","coordinate":"v2","audience":"lab"}},"validation":{"visible":{}}}"#);
    let m = &mut e.status["membership"];
    m["steps"]["other"] = m["steps"]["scan"].clone();
    m["steps"]["other"]["target"]["coordinate"] = json!("v2");
    e.status["steps"]["other"] = e.status["steps"]["scan"].clone();
    e.admit();
    e.prepare();
    let mut sheet = e.sheet(1);
    sheet["rows"]["other"] = sheet["rows"]["scan"].clone();
    sheet["rows"]["other"]["target"]["coordinate"] = json!("v2");
    for path in ["", "/rows/other", "/rows/other/target", "/rows/scan"] {
        let mut changed = sheet.clone();
        let mut copy = e.clone();
        changed.pointer_mut(path).unwrap()["extra"] = json!(true);
        copy.answer(&changed, "first", 1, true);
        copy.send(10);
        if path.ends_with("target") {
            outcomes(copy.package(), "fail", "unknown");
        } else {
            assert_eq!(verify(copy.package(), 2)["key"], "journal.jsonl");
        }
    }
    let mut valid = e.clone();
    valid.answer(&sheet, "first", 1, true);
    valid.send(10);
    outcomes(valid.package(), "pass", "unknown");
    sheet["rows"]["other"]["target"]["service"] = json!("different");
    e.answer(&sheet, "first", 1, true);
    e.send(10);
    outcomes(e.package(), "fail", "unknown");
}

#[test]
fn a_held_sheet_names_the_exact_fence_but_does_not_prove_a_retry() {
    let mut e = Export::sent();
    e.result("uncertain");
    let reading =
        json!({"read":"absent","at_ms":20,"evidence":object(&mut e.files,"reading",b"absent")});
    e.journal.last_mut().unwrap()["entry"]["observed"]["reading"] = reading.clone();
    let step = &mut e.status["steps"]["scan"];
    step["observed"]["reading"] = reading.clone();
    step["last_read"] = reading.clone();
    step["precondition_read"] = json!(true);
    e.status["latest_ms"] = json!(20);
    e.status["held"]["scan"] = json!({"fence":4,"last_read":reading,"unreadable_at_ms":null,
        "second_send":"same contents","releasable":true});
    let mut sheet = e.sheet(2);
    for fence in [None, Some(3), Some(4)] {
        let mut copy = e.clone();
        if let Some(n) = fence {
            sheet["rows"]["scan"]["held"] = e.status["held"]["scan"].clone();
            sheet["rows"]["scan"]["held"]["fence"] = json!(n);
            copy.status["steps"]["scan"]["released"] = json!(4);
        }
        copy.answer(&sheet, "again", 2, true);
        outcomes(
            copy.package(),
            if fence == Some(4) { "pass" } else { "fail" },
            "unknown",
        );
    }
    e.answer(&sheet, "again", 2, true);
    e.send(50);
    e.result("applied");
    e.close();
    outcomes(e.package(), "fail", "unknown");
}

#[test]
fn retries_preserve_payload_and_respect_the_provider_wait() {
    let mut refused = Export::sent();
    refused.result("not_applied");
    outcomes(refused.clone().package(), "pass", "unknown");
    let mut wrong_wait = refused.clone();
    wrong_wait.status["steps"]["scan"]["wait_until_ms"] = json!(29);
    outcomes(wrong_wait.package(), "fail", "unknown");
    for at in [29, 30] {
        let mut e = refused.clone();
        let renewed = e.sheet(2);
        e.answer(&renewed, "renewed", 2, true);
        e.send(at);
        e.result("applied");
        e.close();
        if at == 30 {
            outcomes(e.package(), "pass", "pass");
        } else {
            outcomes(e.package(), "fail", "unknown");
        }
    }
    let mut returned = Export::sent();
    returned.return_to_intent();
    outcomes(returned.clone().package(), "pass", "unknown");
    for base in [refused, returned.clone()] {
        for name in ["before", "after", "request", "sealed"] {
            let mut e = base.clone();
            if name == "sealed" {
                let mut sheet = e.sheet(2);
                sheet["rows"]["scan"]["entries"] =
                    json!([object(&mut e.files, "binary", b"replacement")]);
                e.answer(&sheet, "changed", 2, true);
            }
            e.send(50);
            let claim = &mut e.journal.last_mut().unwrap()["entry"]["claim"];
            let intent = &mut claim["intent"];
            match name {
                "request" => {
                    intent[name] = json!(format!(
                        "new.{}",
                        intent["effect"]
                            .as_str()
                            .unwrap()
                            .strip_prefix("sha256:")
                            .unwrap()
                    ));
                }
                "sealed" => (),
                _ => intent[name] = json!(Digest::from_bytes(b"changed")),
            }
            e.status["steps"]["scan"]["claim"] = claim.clone();
            e.result("applied");
            e.close();
            outcomes(e.package(), "fail", "unknown");
        }
    }
    returned.send(50);
    for outcome in ["not_run", "not_applied"] {
        let mut e = returned.clone();
        e.result(outcome);
        outcomes(e.package(), "fail", "unknown");
    }
    returned.result("applied");
    returned.close();
    outcomes(returned.package(), "pass", "unknown");
}

#[test]
fn refusals_identify_the_offending_status_or_admission_object() {
    let mut e = Export::new();
    e.status["unknown"] = json!(true);
    let refusal = verify(e.package(), 2);
    assert_eq!(refusal["key"], "status.json");
    assert_eq!(refusal["pointer"], "/status");
    for name in ["status", "description", "bindings"] {
        let mut e = Export::new();
        let expected = if name == "status" {
            "status.json".to_owned()
        } else {
            e.replace_original(name, b"{");
            e.admit();
            format!("objects/{}", critx_wire::sha256_hex(b"{"))
        };
        let mut files = e.package();
        if name == "status" {
            files.insert(expected.clone(), b"{".to_vec());
            seal(&mut files);
        }
        let r = verify(files, 2);
        assert_eq!(r["key"], expected);
        assert_eq!(r["next"], "fix_input");
        assert!(!r["pointer"].as_str().unwrap().starts_with("/records/"));
    }
    let mut files = Export::new().package();
    files.get_mut("status.json").unwrap().push(b'\n');
    seal(&mut files);
    let r = verify(files, 2);
    assert_eq!(r["key"], "status.json");
    assert_eq!(r["pointer"], "/canonical");
}

#[test]
fn journal_and_status_share_the_selected_node_budget() {
    use super::support::{binding, set};
    use critx_cert::{BindingViews, Code, Limits, Purpose, Selection, ViewId, examine};
    let files = Export::scanned().package();
    let s = Selection {
        subjects: vec![binding("status.json", &files["status.json"], READER)],
        inventory: Some(binding(
            "inventory.json",
            &files["inventory.json"],
            critx_wire::INVENTORY_FORMAT,
        )),
        ..Selection::default()
    };
    let mut limits = Limits::default();
    let mut nodes = limits.json.max_nodes;
    critx_wire::parse_bounded_json_with_budget(&files["status.json"], limits.json, &mut nodes)
        .unwrap();
    let status_nodes = limits.json.max_nodes - nodes;
    let first = files["journal.jsonl"]
        .split(|b| *b == b'\n')
        .next()
        .unwrap();
    let admission =
        critx_wire::parse_bounded_json_with_budget(first, limits.json, &mut nodes).unwrap();
    let object_key = |name: &str| {
        format!(
            "objects/{}",
            admission["entry"]["membership"][name]["sha256"]
                .as_str()
                .unwrap()
        )
    };
    let description = object_key("description");
    let before_description = limits.json.max_nodes - nodes;
    critx_wire::parse_bounded_json_with_budget(&files[&description], limits.json, &mut nodes)
        .unwrap();
    for (budget, expected) in [
        (status_nodes - 1, "status.json".to_owned()),
        (status_nodes, "journal.jsonl".to_owned()),
        (before_description, description),
        (limits.json.max_nodes - nodes, object_key("bindings")),
    ] {
        limits.json.max_nodes = budget;
        let mut views = BindingViews::default();
        views.sets.insert(ViewId::Delivery, set(&files));
        let err = examine(Purpose::Verify, &s, views, &limits).unwrap_err();
        assert_eq!(err.code, Code::Limit);
        assert_eq!(err.key, Some(key(&expected)));
    }
}

#[test]
fn only_the_selected_status_and_known_canonical_journal_are_admitted() {
    let files = Export::scanned().package();
    let (r, _) = compare(
        "role",
        "verify",
        "journal.jsonl",
        files,
        &[("--reader", READER), ("--input", "inventory.json")],
        json!({"reader":READER,"input":"inventory.json"}),
        2,
    );
    assert_eq!(r["pointer"], "/handoff/status.json");
    let mut e = Export::scanned();
    e.push(json!({"entry":"unknown"}));
    let r = verify(e.package(), 2);
    assert_eq!(r["code"], "malformed_input");
    assert_eq!(r["key"], "journal.jsonl");
    assert_eq!(r["pointer"], "/records/5/entry");
    assert_eq!(r["next"], "fix_input");
    for line in [
        b"{\"sequence\":1,\"sequence\":1}\n".as_slice(),
        b"{}",
        b"\n",
    ] {
        let mut files = Export::scanned().package();
        files.insert("journal.jsonl".into(), line.to_vec());
        seal(&mut files);
        assert_eq!(verify(files, 2)["code"], "malformed_input");
    }
}
