//! Selected projections of a retained release round. No provider, clock or dispatch logic.
use crate::{
    ArtifactSet, Bytes, Code, ExamResult, Examination, Key, Limits, Outcome, Refusal, examine,
};
use critx_protocol::{CriticVerdict, Plan, Record, Verdict};
use critx_wire::{BodyStatus, Digest, canonical_json_bytes, canonical_value_bytes};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

mod round;

pub(super) const READER: &str = "critx.durable-handoff/1";
const STATUS: &str = "status.json";
const JOURNAL: &str = "journal.jsonl";

fn require(ok: bool, pointer: &str) -> ExamResult<()> {
    if ok {
        Ok(())
    } else {
        Err(Refusal::new(Code::InvalidRelationship, None, pointer))
    }
}

fn at(mut e: Refusal, key: &Key, prefix: &str) -> Refusal {
    if e.key.is_none() {
        e.key = Some(key.clone());
        if e.code == Code::Limit {
            e.node_pointer.get_or_insert_default().insert_str(0, prefix);
        } else {
            e.pointer.insert_str(0, prefix);
        }
    }
    e
}

fn typed<'a, T: Deserialize<'a>>(value: &'a Value, pointer: &str) -> ExamResult<T> {
    T::deserialize(value).map_err(|_shape| examine::invalid(pointer))
}

// The caller has already compared every inventory row with the sealed bytes. Never
// resolve a journal label against the filesystem, an installed profile or another view.
struct Originals<'a> {
    set: &'a ArtifactSet<'a>,
    members: &'a BTreeMap<&'a Key, (&'a Bytes, BodyStatus)>,
    used: BTreeSet<&'a Key>,
    limits: &'a Limits,
    nodes: usize,
    remaining: u64,
    record_bytes: usize,
    protocol: bool,
}

impl<'a> Originals<'a> {
    fn member(&mut self, key: Key) -> ExamResult<(&'a Bytes, &'a [u8])> {
        let Some(&(b, status)) = self.members.get(&key) else {
            return Err(Refusal::new(Code::MissingArtifact, Some(key), "/inventory"));
        };
        let code = match status {
            BodyStatus::Match => {
                self.used.insert(&b.key);
                return Ok((b, self.set.get(&b.key)?));
            }
            BodyStatus::MissingBody => Code::MissingArtifact,
            BodyStatus::BindingMismatch => Code::BindingMismatch,
        };
        Err(Refusal::new(code, Some(key), "/inventory"))
    }

    fn object(&mut self, b: &Bytes) -> ExamResult<(&'a Key, &'a [u8])> {
        let (actual, body) = self.member(Key::parse(&format!("objects/{}", b.sha256))?)?;
        if actual.sha256 != b.sha256 || actual.byte_len != b.byte_len {
            return Err(Refusal::new(
                Code::BindingMismatch,
                Some(actual.key.clone()),
                "/object",
            ));
        }
        Ok((&actual.key, body))
    }

    // Repeated decodes and repeated membership hashes across corrections also cost bytes.
    fn charge(&mut self, size: usize) -> ExamResult<()> {
        self.remaining = self
            .remaining
            .checked_sub(size as u64)
            .ok_or_else(|| Refusal::limit("artifacts/max_total_bytes", None, "/handoff"))?;
        Ok(())
    }

    fn json(&mut self, body: &[u8]) -> ExamResult<Value> {
        self.charge(body.len())?;
        Ok(critx_wire::parse_bounded_json_with_budget(
            body,
            self.limits.json,
            &mut self.nodes,
        )?)
    }

    fn json_object(&mut self, binding: &Bytes) -> ExamResult<Value> {
        let (key, body) = self.object(binding)?;
        self.json(body).map_err(|e| at(e, key, ""))
    }

    fn record(&mut self, format: &str, body: &[u8]) -> ExamResult<Record> {
        self.charge(body.len())?;
        self.record_bytes = self
            .record_bytes
            .checked_sub(body.len())
            .ok_or_else(|| Refusal::limit("json/max_bytes", None, "/handoff/records"))?;
        self.protocol = true;
        critx_protocol::decode(format, body, self.limits)
    }

    fn prepared(&mut self, round: &round::Round, evidence: &[Bytes]) -> ExamResult<()> {
        let [prepared, verdict] = evidence else {
            return Err(examine::invalid("/preparation/evidence"));
        };
        let data = self.json_object(prepared)?;
        let plan: crate::RecordRef = typed(
            data.get("plan").ok_or_else(|| examine::invalid("/plan"))?,
            "/plan",
        )?;
        require(
            data.get("format") == Some(&json!("critx.release-prepared/1"))
                && data.get("round") == Some(&json!(round.membership.round))
                && data.get("head") == Some(&json!(round.head))
                && data.get("description") == Some(&json!(round.membership.description))
                && data.get("pins") == Some(&json!(round.revision.pins))
                && plan.format == Plan::FORMAT,
            "/preparation",
        )?;
        let (key, body) = self.object(&crate::raw(&plan))?;
        let Record::Plan(p) = self
            .record(Plan::FORMAT, body)
            .map_err(|e| at(e, key, ""))?
        else {
            return Err(examine::invalid("/plan"));
        };
        let (key, body) = self.object(verdict)?;
        let Record::CriticVerdict(v) = self
            .record(CriticVerdict::FORMAT, body)
            .map_err(|e| at(e, key, ""))?
        else {
            return Err(examine::invalid("/verdict"));
        };
        require(
            v.plan == plan
                && v.verdict == Verdict::Approve
                && v.work_id == p.work_id
                && data.get("work").and_then(Value::as_str) == Some(&p.work_id),
            "/preparation/plan",
        )
    }

    fn check(&mut self, status: &[u8]) -> ExamResult<bool> {
        let status_value = self.json(status)?;
        if canonical_value_bytes(&status_value)? != status {
            return Err(examine::invalid("/canonical"));
        }
        let (journal, bytes) = self.member(Key::parse(JOURNAL)?)?;
        if bytes.len() > self.limits.json.max_bytes {
            return Err(Refusal::limit(
                "json/max_bytes",
                Some(journal.key.clone()),
                "/journal",
            ));
        }
        let lines = bytes.strip_suffix(b"\n").ok_or_else(|| {
            Refusal::new(Code::MalformedInput, Some(journal.key.clone()), "/journal")
        })?;
        let mut round = None;
        let mut sequence = 0;
        for line in lines.split(|b| *b == b'\n') {
            sequence += 1;
            if sequence > 65_536 {
                return Err(Refusal::limit(
                    "journal/entries",
                    Some(journal.key.clone()),
                    "/journal",
                ));
            }
            round = Some(
                round::next(self, round, sequence, line)
                    .map_err(|e| at(e, &journal.key, &format!("/records/{sequence}")))?,
            );
        }
        let state = round.ok_or_else(|| examine::invalid("/journal"))?;
        require(
            self.used.len() + 1 == self.members.len(),
            "/inventory/objects",
        )?;
        state.compare(&status_value, sequence)
    }
}

pub(super) fn verify(
    subject: &Bytes,
    body: &[u8],
    members: &BTreeMap<&Key, (&Bytes, BodyStatus)>,
    set: &ArtifactSet<'_>,
    limits: &Limits,
    out: &mut Examination,
) -> ExamResult<()> {
    if subject.key.as_str() != STATUS || out.inventory.is_none() {
        return Err(examine::invalid("/handoff/status.json"));
    }
    out.reader("critx-cert");
    out.options.insert("reader".into(), json!(READER));
    let mut originals = Originals {
        set,
        members,
        used: BTreeSet::new(),
        limits,
        nodes: limits.json.max_nodes,
        remaining: limits.artifacts.max_total_bytes,
        record_bytes: limits.json.max_bytes,
        protocol: false,
    };
    let result = originals.check(body);
    if originals.protocol {
        out.reader("critx-protocol");
    }
    let mut evidence = vec![subject.clone()];
    if let Some((b, BodyStatus::Match)) = members.get(&Key::parse(JOURNAL)?) {
        evidence.push((*b).clone());
    }
    let (outcome, reason, complete) = match result {
        Ok(complete) => (
            Outcome::Pass,
            "admission, heads, claims, observations, closure and retained bindings agree".into(),
            complete,
        ),
        Err(e)
            if matches!(
                e.code,
                Code::InvalidRelationship | Code::MissingArtifact | Code::BindingMismatch
            ) =>
        {
            let outcome = if e.code == Code::MissingArtifact {
                Outcome::Unknown
            } else {
                Outcome::Fail
            };
            (
                outcome,
                examine::reason(at(e, &subject.key, ""), limits),
                false,
            )
        }
        Err(e) => return Err(at(e, &subject.key, "")),
    };
    out.row(
        "durable-journal-status",
        STATUS,
        outcome,
        reason,
        evidence.clone(),
    );
    let (outcome, reason) = if complete {
        (
            Outcome::Pass,
            "verified closure recorded for current settled steps and bound probes; no effects rechecked",
        )
    } else {
        (
            Outcome::Unknown,
            "no consistent verified closure for current settled steps and bound probes",
        )
    };
    out.row(
        "durable-recorded-completion",
        STATUS,
        outcome,
        reason,
        evidence,
    );
    Ok(())
}
