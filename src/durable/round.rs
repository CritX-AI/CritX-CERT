use super::{
    Bytes, Digest, ExamResult, Originals, Value, canonical_json_bytes, examine, json, require,
    typed,
};
use crate::{Code, Refusal};
use critx_protocol::{Record, ReleaseAuthorizationV2};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Row {
    sequence: u64,
    head: Digest,
    entry: Entry,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "entry", rename_all = "snake_case", deny_unknown_fields)]
enum Entry {
    Admission {
        membership: Value,
        revision: Box<Revision>,
    },
    Observation {
        observed: Value,
    },
    Intent {
        claim: Value,
    },
    Answer {
        sheet: Value,
        authorization: String,
    },
    Returned {
        step: String,
        fence: u64,
        at_ms: u64,
        state: Option<Digest>,
        evidence: Bytes,
    },
    Closed {
        closure: Value,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Revision {
    pub(super) pins: Bytes,
    parent: Option<Digest>,
    correction: Option<Bytes>,
}

#[derive(Deserialize)]
pub(super) struct Membership {
    pub(super) round: String,
    pub(super) description: Bytes,
    bindings: Bytes,
    worker: String,
    environment: String,
    product: String,
    version: String,
    steps: BTreeMap<String, Member>,
    probes: Vec<String>,
}

#[derive(Deserialize)]
struct Member {
    kind: String,
    target: Value,
    #[serde(skip)]
    scan_source: Option<String>,
}

impl Member {
    fn check_target(&self, step: &Value, description: &Value, bindings: &Value) -> ExamResult<()> {
        if step.get("destination").is_none_or(Value::is_null) {
            return require(self.target.is_null(), "/steps/target");
        }
        let name = text(step, "destination")?;
        let dest = field(field(description, "destinations")?, name)?;
        let service = text(field(bindings, "targets")?, text(dest, "target")?)?;
        let authority = text(field(bindings, "authorities")?, text(step, "authority")?)?;
        fields(
            &self.target,
            &["service", "coordinate", "audience", "authority"],
            "/steps/target",
        )?;
        require(
            text(&self.target, "service")? == service
                && text(&self.target, "coordinate")? == text(dest, "coordinate")?
                && text(&self.target, "audience")? == text(dest, "audience")?
                && text(&self.target, "authority")? == authority,
            "/steps/target",
        )
    }

    fn check_read(
        &self,
        files: &mut Originals<'_>,
        evidence: &[Bytes],
        state: Option<&Digest>,
        intent: &Value,
    ) -> ExamResult<()> {
        if let Some(source) = &self.scan_source {
            let [report] = evidence else {
                return Err(examine::invalid("/scan/evidence"));
            };
            let scan = files.json_object(report)?;
            require(
                text(&scan, "format")? == "critx.scan-report/2"
                    && text(&scan, "source")? == source
                    && text(&scan, "exposure")? == "clear"
                    && field(&scan, "hits")?.as_array().is_some_and(Vec::is_empty),
                "/scan",
            )?;
        } else if self.kind == "history.project" {
            let [projection] = evidence else {
                return Err(examine::invalid("/projection/evidence"));
            };
            let digest = projection.sha256.to_artifact_digest();
            require(
                state == Some(&digest) && text(intent, "after")? == digest.as_str(),
                "/projection",
            )?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Step {
    claim: Value,
    observed: Value,
    attempts: u64,
    stale: bool,
    in_flight: BTreeSet<u64>,
}

impl Step {
    fn outcome(&self) -> Option<&str> {
        self.observed.get("outcome")?.as_str()
    }

    fn wait_until(&self) -> Option<u64> {
        self.observed.get("retry_after_ms")?.as_u64()
    }

    fn check_retry(&self, intent: &Value, at: u64) -> ExamResult<()> {
        require(
            self.wait_until().is_none_or(|t| at >= t),
            "/claim/claimed_at_ms",
        )?;
        if matches!(self.outcome(), Some("not_applied" | "returned")) {
            // The head, step, effect and target are already fixed. Coverage may be renewed.
            let previous = field(&self.claim, "intent")?;
            require(
                ["request", "before", "after", "sealed"]
                    .iter()
                    .all(|key| previous.get(key) == intent.get(key)),
                "/claim/intent",
            )?;
        }
        Ok(())
    }

    fn check_write_outcome(&self, outcome: &str) -> ExamResult<()> {
        let supported = if self.outcome() == Some("uncertain") {
            matches!(outcome, "applied" | "correspondence" | "uncertain")
        } else {
            // A retry that sent nothing restores its returned predecessor. This reader
            // cannot treat the later attempt as the current claim.
            self.in_flight.is_empty() || !matches!(outcome, "not_run" | "not_applied")
        };
        require(supported, "/observed/outcome")
    }

    fn settled(&self) -> bool {
        matches!(self.outcome(), Some("read" | "applied" | "correspondence"))
    }
}

struct Replaced {
    head: Digest,
    sequence: u64,
    step: String,
    claim: Value,
    outcome: String,
    in_flight: BTreeSet<u64>,
}

fn fences_match(actual: &Value, expected: &BTreeSet<u64>) -> bool {
    match actual.get("in_flight") {
        None => expected.is_empty(),
        Some(fences) => !expected.is_empty() && *fences == json!(expected),
    }
}

pub(super) struct Round {
    pub(super) membership: Membership,
    admitted: Value,
    admission_bytes: usize,
    pub(super) revision: Box<Revision>,
    pub(super) head: Digest,
    genesis: Digest,
    preparation: Value,
    steps: BTreeMap<String, Step>,
    replaced: Vec<Replaced>,
    held: BTreeMap<String, u64>,
    answers: BTreeMap<String, Value>,
    answer_ids: BTreeSet<String>,
    owner_time_us: BTreeMap<String, i64>,
    answer_sequence: u64,
    sheet: Option<(u64, Digest)>,
    closure: Value,
    latest_ms: u64,
    sent: BTreeSet<String>,
}

fn field<'a>(v: &'a Value, key: &str) -> ExamResult<&'a Value> {
    v.get(key)
        .ok_or_else(|| examine::invalid(&format!("/{key}")))
}
fn text<'a>(v: &'a Value, key: &str) -> ExamResult<&'a str> {
    field(v, key)?
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| examine::invalid(&format!("/{key}")))
}
fn number(v: &Value, key: &str) -> ExamResult<u64> {
    field(v, key)?
        .as_u64()
        .ok_or_else(|| examine::invalid(&format!("/{key}")))
}
fn fields(value: &Value, allowed: &[&str], pointer: &str) -> ExamResult<()> {
    if value
        .as_object()
        .is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str())))
    {
        Ok(())
    } else {
        Err(examine::invalid(pointer))
    }
}
fn digest<T: Serialize>(v: &T) -> ExamResult<Digest> {
    Ok(Digest::from_bytes(&canonical_json_bytes(v)?))
}

pub(super) fn next(
    files: &mut Originals<'_>,
    prior: Option<Round>,
    sequence: u64,
    line: &[u8],
) -> ExamResult<Round> {
    let row: Row =
        serde_json::from_value(files.json(line)?).map_err(|_shape| examine::invalid("/entry"))?;
    if canonical_json_bytes(&row)? != line {
        return Err(examine::invalid("/canonical"));
    }
    require(row.sequence == sequence, "/sequence")?;
    let Some(mut round) = prior else {
        let Entry::Admission {
            membership,
            revision,
        } = row.entry
        else {
            return Err(examine::invalid("/admission"));
        };
        return Round::first(files, membership, revision, row.head, line.len());
    };
    require(row.head == round.head && round.closure.is_null(), "/head")?;
    match row.entry {
        Entry::Admission {
            membership,
            revision,
        } => {
            require(membership.is_null(), "/membership")?;
            round.correct(files, sequence, revision)?;
        }
        Entry::Intent { claim } => round.claim(files, sequence, claim)?,
        Entry::Observation { observed } => round.observe(files, observed)?,
        Entry::Answer {
            sheet,
            authorization,
        } => round.answer(files, sequence, &sheet, &authorization)?,
        Entry::Returned {
            step,
            fence,
            at_ms,
            state,
            evidence,
        } => {
            let kind = &round
                .membership
                .steps
                .get(&step)
                .ok_or_else(|| examine::invalid("/step"))?
                .kind;
            require(
                field(&round.admitted, "registrations")?
                    .get(kind)
                    .and_then(|r| r.get("duplicate_harmless"))
                    .and_then(Value::as_bool)
                    == Some(true),
                "/returned",
            )?;
            let current = round
                .steps
                .get_mut(&step)
                .ok_or_else(|| examine::invalid("/step"))?;
            let intent = field(&current.claim, "intent")?;
            require(
                number(&current.claim, "fence")? == fence
                    && !field(intent, "target")?.is_null()
                    && matches!(current.outcome(), None | Some("uncertain"))
                    && at_ms >= number(&current.claim, "lease_until_ms")?
                    && field(intent, "before")? == &json!(state)
                    && evidence.byte_len > 0,
                "/returned",
            )?;
            files.object(&evidence)?;
            round.latest_ms = round.latest_ms.max(at_ms);
            current.in_flight.insert(fence);
            round.held.remove(&step);
            round.sent.insert(step.clone());
            current.observed = json!({"step":step,"fence":fence,"outcome":"returned","at_ms":at_ms,
                "state":state,"evidence":[evidence],"correlation":"","retry_after_ms":null});
        }
        Entry::Closed { closure } => round.close(files, closure)?,
    }
    Ok(round)
}

impl Round {
    fn first(
        files: &mut Originals<'_>,
        admitted: Value,
        revision: Box<Revision>,
        head: Digest,
        admission_bytes: usize,
    ) -> ExamResult<Self> {
        let mut membership: Membership = typed(&admitted, "/membership")?;
        require(
            revision.parent.is_none()
                && revision.correction.is_none()
                && digest(&(&admitted, &revision))? == head
                && !membership.round.is_empty()
                && !membership.worker.is_empty()
                && !membership.steps.is_empty(),
            "/admission",
        )?;
        let _: Digest = typed(field(&admitted, "history")?, "/history")?;
        let provider = field(&admitted, "provider")?;
        let _: Digest = typed(field(provider, "binding")?, "/provider/binding")?;
        for name in ["implementation", "version", "namespace"] {
            text(provider, name)?;
        }
        let description = files.json_object(&membership.description)?;
        let bindings = files.json_object(&membership.bindings)?;
        files.object(&revision.pins)?;
        let declared = field(&description, "steps")?
            .as_array()
            .ok_or_else(|| examine::invalid("/steps"))?;
        let probes = field(&description, "validation")?
            .as_object()
            .ok_or_else(|| examine::invalid("/validation"))?;
        require(
            text(&description, "format")? == "critx.release-description/1"
                && text(&description, "id")? == membership.product
                && text(&description, "version")? == membership.version
                && text(&bindings, "environment")? == membership.environment
                && probes.keys().eq(&membership.probes)
                && declared.len() == membership.steps.len(),
            "/membership",
        )?;
        let mut steps = BTreeMap::new();
        for step in declared {
            let id = text(step, "id")?;
            let member = membership
                .steps
                .get_mut(id)
                .ok_or_else(|| examine::invalid("/steps"))?;
            if member.kind == "history.scan" {
                member.scan_source = Some(text(field(step, "params")?, "source")?.to_owned());
            }
            member.check_target(step, &description, &bindings)?;
            require(
                member.kind == text(step, "kind")?
                    && steps.insert(id.to_owned(), Step::default()).is_none(),
                "/steps",
            )?;
        }
        Ok(Self {
            membership,
            admitted,
            admission_bytes,
            revision,
            genesis: head.clone(),
            head,
            steps,
            preparation: Value::Null,
            replaced: Vec::new(),
            held: BTreeMap::new(),
            answers: BTreeMap::new(),
            answer_ids: BTreeSet::new(),
            owner_time_us: BTreeMap::new(),
            answer_sequence: 0,
            sheet: None,
            closure: Value::Null,
            latest_ms: 0,
            sent: BTreeSet::new(),
        })
    }

    fn prepared(&self) -> bool {
        self.preparation.get("outcome").and_then(Value::as_str) == Some("prepared")
    }

    fn correct(
        &mut self,
        files: &mut Originals<'_>,
        sequence: u64,
        revision: Box<Revision>,
    ) -> ExamResult<()> {
        let correction = revision
            .correction
            .as_ref()
            .ok_or_else(|| examine::invalid("/correction"))?;
        // The correction row cites its parent. Only subsequent rows use the new head.
        files.charge(self.admission_bytes)?;
        require(
            revision.parent.as_ref() == Some(&self.head)
                && revision.pins != self.revision.pins
                && (self.preparation.get("outcome").and_then(Value::as_str) == Some("refused")
                    || self
                        .steps
                        .values()
                        .any(|s| matches!(s.outcome(), Some("failed" | "refused" | "missing")))),
            "/revision",
        )?;
        files.object(&revision.pins)?;
        files.object(correction)?;
        for (id, step) in &mut self.steps {
            if step.claim.is_null() {
                continue;
            }
            match step.outcome() {
                None | Some("uncertain" | "returned") => return require(false, "/steps"),
                Some("applied" | "correspondence") => step.stale = true,
                Some(outcome) => {
                    let outcome = outcome.to_owned();
                    let old = std::mem::take(step);
                    self.replaced.push(Replaced {
                        head: self.head.clone(),
                        sequence,
                        step: id.clone(),
                        claim: old.claim,
                        outcome,
                        in_flight: old.in_flight,
                    });
                }
            }
        }
        self.head = digest(&(&self.admitted, &revision))?;
        self.revision = revision;
        self.preparation = Value::Null;
        self.answers.clear();
        Ok(())
    }

    fn claim(&mut self, files: &mut Originals<'_>, sequence: u64, claim: Value) -> ExamResult<()> {
        let intent = field(&claim, "intent")?;
        fields(
            &claim,
            &[
                "intent",
                "attempt",
                "fence",
                "worker",
                "claimed_at_ms",
                "lease_until_ms",
            ],
            "/claim",
        )?;
        fields(
            intent,
            &[
                "effect", "request", "step", "target", "before", "after", "sealed", "coverage",
            ],
            "/intent",
        )?;
        let id = text(intent, "step")?;
        let member = self
            .membership
            .steps
            .get(id)
            .ok_or_else(|| examine::invalid("/step"))?;
        let at = number(&claim, "claimed_at_ms")?;
        files.charge(self.membership.round.len())?;
        let effect = digest(&(&self.membership.round, &self.head, id))?;
        let _: Digest = typed(field(intent, "after")?, "/after")?;
        let _: Option<Digest> = typed(field(intent, "before")?, "/before")?;
        if let Some(request) = typed::<Option<&str>>(field(intent, "request")?, "/request")? {
            require(
                request.split_once('.').is_some_and(|(label, suffix)| {
                    (1..=32).contains(&label.len())
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                        && effect.as_str().strip_prefix("sha256:") == Some(suffix)
                }),
                "/request",
            )?;
        }
        require(
            self.prepared()
                && number(&claim, "fence")? == sequence
                && text(&claim, "worker")? == self.membership.worker
                && number(&claim, "lease_until_ms")? > at
                && text(intent, "effect")? == effect.as_str()
                && field(intent, "target")? == &member.target,
            "/claim",
        )?;
        let coverage = field(intent, "coverage")?;
        let sealed = field(intent, "sealed")?;
        if member.target.is_null() {
            require(coverage.is_null(), "/coverage")?;
        } else {
            require(
                self.answers.get(id) == Some(coverage)
                    && field(coverage, "allow")?.as_bool() == Some(true)
                    && field(coverage, "entries")? == sealed
                    && field(coverage, "expires_ms")?
                        .as_u64()
                        .is_none_or(|end| end > at),
                "/coverage",
            )?;
        }
        for b in typed::<Vec<Bytes>>(sealed, "/sealed")? {
            files.object(&b)?;
        }
        let current = self
            .steps
            .get_mut(id)
            .ok_or_else(|| examine::invalid("/step"))?;
        let attempt = number(&claim, "attempt")?;
        require(
            attempt == current.attempts + 1
                && attempt <= 3
                && (current.claim.is_null()
                    || matches!(
                        current.outcome(),
                        Some("not_run" | "not_applied" | "returned")
                    )
                    || member.target.is_null()
                        && matches!(current.outcome(), Some("failed" | "missing"))),
            "/attempt",
        )?;
        current.check_retry(intent, at)?;
        self.latest_ms = self.latest_ms.max(at);
        current.attempts = attempt;
        current.claim = claim;
        current.observed = Value::Null;
        Ok(())
    }

    fn observation_evidence(
        &mut self,
        files: &mut Originals<'_>,
        observed: &Value,
    ) -> ExamResult<Vec<Bytes>> {
        fields(
            observed,
            &[
                "step",
                "fence",
                "outcome",
                "state",
                "correlation",
                "evidence",
                "reason",
                "retry_after_ms",
                "at_ms",
                "handed_over_at_ms",
                "acknowledged_at_ms",
                "returned",
                "reading",
                "read_before",
            ],
            "/observed",
        )?;
        let outcome = text(observed, "outcome")?;
        let evidence: Vec<Bytes> = typed(field(observed, "evidence")?, "/evidence")?;
        require(evidence.iter().all(|b| b.byte_len > 0), "/observation")?;
        for b in &evidence {
            files.object(b)?;
        }
        for key in ["read_before", "reading"] {
            if let Some(reading) = observed.get(key) {
                require(
                    outcome == "uncertain" || key == "reading" && outcome == "not_run",
                    "/reading",
                )?;
                if text(reading, "read")? == "present" {
                    let _: Digest = typed(field(reading, "digest")?, "/reading/digest")?;
                }
                self.latest_ms = self.latest_ms.max(number(reading, "at_ms")?);
                match text(reading, "read")? {
                    "absent" | "present" => {
                        let b: Bytes = typed(field(reading, "evidence")?, "/reading/evidence")?;
                        require(b.byte_len > 0, "/reading/evidence")?;
                        files.object(&b)?;
                    }
                    "unreadable" if key == "reading" => (),
                    _ => return Err(examine::invalid("/reading")),
                }
            }
        }
        Ok(evidence)
    }

    fn observe(&mut self, files: &mut Originals<'_>, observed: Value) -> ExamResult<()> {
        let evidence = self.observation_evidence(files, &observed)?;
        let outcome = text(&observed, "outcome")?;
        let fence = number(&observed, "fence")?;
        let state: Option<Digest> = typed(field(&observed, "state")?, "/state")?;
        let retry: Option<u64> = typed(field(&observed, "retry_after_ms")?, "/retry_after_ms")?;
        let correlation: &str = typed(field(&observed, "correlation")?, "/correlation")?;
        let at = observed
            .get("at_ms")
            .map(|_| number(&observed, "at_ms"))
            .transpose()?;
        self.latest_ms = self.latest_ms.max(at.unwrap_or_default());
        require(
            (outcome == "not_applied") == retry.is_some(),
            "/retry_after_ms",
        )?;
        if field(&observed, "step")?.is_null() {
            require(
                self.preparation.is_null()
                    && fence == 0
                    && state.is_none()
                    && correlation.is_empty(),
                "/preparation",
            )?;
            match outcome {
                "prepared" => files.prepared(self, &evidence)?,
                "refused" if evidence.is_empty() => (),
                _ => return Err(examine::invalid("/preparation/outcome")),
            }
            self.preparation = observed;
            return Ok(());
        }
        let id = text(&observed, "step")?;
        let step = self
            .steps
            .get_mut(id)
            .ok_or_else(|| examine::invalid("/step"))?;
        require(
            !step.claim.is_null()
                && matches!(step.outcome(), None | Some("uncertain"))
                && number(&step.claim, "fence")? == fence,
            "/fence",
        )?;
        let start = number(&step.claim, "claimed_at_ms")?;
        let intent = field(&step.claim, "intent")?;
        let write = !field(intent, "target")?.is_null();
        if write {
            step.check_write_outcome(outcome)?;
        } else {
            require(
                ["handed_over_at_ms", "acknowledged_at_ms", "returned"]
                    .iter()
                    .all(|key| observed.get(key).is_none()),
                "/observed",
            )?;
        }
        let valid = match outcome {
            "read" => {
                let member = self
                    .membership
                    .steps
                    .get(id)
                    .ok_or_else(|| examine::invalid("/step"))?;
                member.check_read(files, &evidence, state.as_ref(), intent)?;
                !write && !evidence.is_empty()
            }
            "applied" | "correspondence" => {
                write
                    && !evidence.is_empty()
                    && field(&observed, "state")? == field(intent, "after")?
                    && (outcome != "applied"
                        || correlation == text(intent, "effect")?
                        || Some(correlation) == field(intent, "request")?.as_str())
            }
            "not_applied" => write && !evidence.is_empty() && retry.is_some_and(|t| t > start),
            "not_run" => observed.get("reason").is_some_and(Value::is_object),
            "failed" | "missing" | "refused" | "uncertain" => true,
            _ => return Err(examine::invalid("/outcome")),
        };
        require(valid && at.is_none_or(|t| t >= start), "/outcome")?;
        if write {
            if outcome != "not_run" {
                self.sent.insert(id.to_owned());
            }
            if outcome == "uncertain" {
                step.in_flight.insert(fence);
                self.held.insert(id.to_owned(), fence);
            } else if matches!(outcome, "applied" | "correspondence") {
                self.held.remove(id);
                if outcome == "applied" {
                    step.in_flight.remove(&fence);
                }
            }
        }
        step.observed = observed;
        Ok(())
    }

    fn check_rows(&self, rows: &Value) -> ExamResult<()> {
        let mut shown = 0;
        for (id, row) in rows
            .as_object()
            .ok_or_else(|| examine::invalid("/sheet/rows"))?
        {
            fields(row, &["target", "entries", "held"], "/sheet/rows")?;
            let target = field(row, "target")?;
            require(
                !target.is_null()
                    && self
                        .membership
                        .steps
                        .get(id)
                        .is_some_and(|s| s.target == *target),
                "/sheet/rows/target",
            )?;
            let entries = field(row, "entries")?
                .as_array()
                .ok_or_else(|| examine::invalid("/sheet/rows/entries"))?;
            for entry in entries {
                let _: Bytes = typed(entry, "/sheet/rows/entries")?;
            }
            if let Some(held) = row.get("held") {
                fields(
                    held,
                    &[
                        "fence",
                        "last_read",
                        "unreadable_at_ms",
                        "second_send",
                        "releasable",
                        "latest_read_failed",
                        "acknowledged_at_ms",
                        "budget_used",
                    ],
                    "/sheet/rows/held",
                )?;
                require(
                    self.held.get(id) == Some(&number(held, "fence")?),
                    "/sheet/rows/held",
                )?;
                shown += 1;
            }
        }
        require(shown == self.held.len(), "/sheet/rows/held")
    }

    fn answer(
        &mut self,
        files: &mut Originals<'_>,
        sequence: u64,
        sheet: &Value,
        raw: &str,
    ) -> ExamResult<()> {
        let Record::ReleaseAuthorizationV2(a) =
            files.record(ReleaseAuthorizationV2::FORMAT, raw.as_bytes())?
        else {
            return Err(examine::invalid("/authorization"));
        };
        fields(
            sheet,
            &["round", "head", "number", "decision", "rows"],
            "/sheet",
        )?;
        let hash = digest(sheet)?;
        let n = number(sheet, "number")?;
        let rows = field(sheet, "rows")?;
        let m = &self.membership;
        require(
            self.prepared()
                && text(sheet, "head")? == self.head.as_str()
                && text(sheet, "round")? == m.round
                && a.round.as_str() == m.round
                && a.sheet.number.get() == n
                && a.sheet.sha256.to_artifact_digest() == hash
                && self
                    .sheet
                    .as_ref()
                    .is_none_or(|(last, prior)| n > *last || n == *last && hash == *prior)
                && a.environment.binding == m.bindings
                && a.environment.kind.as_str() == m.environment
                && crate::raw(&a.description) == m.description
                && field(sheet, "decision")? == &json!(a.decision),
            "/sheet",
        )?;
        self.check_rows(rows)?;
        require(self.answer_ids.insert(a.id), "/authorization/id")?;
        // Protocol validation selects said_at only for a conversation.
        let given = a.said_at.as_ref().unwrap_or(&a.answered_at);
        let time = i64::try_from(critx_wire::parse_utc_micros(given.as_str(), "owner time")?)
            .map_err(|_range| examine::invalid("/authorization/answered_at"))?;
        files.object(&crate::raw(&a.decision))?;
        let expires = a
            .expires
            .map(|t| critx_wire::parse_utc_micros(t.as_str(), "expires").map(|us| us.max(0) / 1000))
            .transpose()?;
        let decision = a.decision.sha256.to_artifact_digest();
        files.charge(self.answers.len().saturating_mul(64))?;
        self.answers.retain(|id, old| {
            old.get("decision").and_then(Value::as_str) == Some(decision.as_str())
                && rows.get(id).is_some_and(|row| {
                    row.get("target") == old.get("target")
                        && row.get("entries") == old.get("entries")
                })
        });
        let answer = Digest::from_bytes(raw.as_bytes());
        for member in a.members {
            let id = member.step.as_str();
            // The one environment and round on the sheet expand once per selected row.
            files.record_bytes = files
                .record_bytes
                .checked_sub(m.round.len() + m.bindings.key.as_str().len())
                .ok_or_else(|| Refusal::limit("json/max_bytes", None, "/handoff/records"))?;
            let row = field(rows, id)?;
            let target = field(row, "target")?;
            require(
                text(target, "authority")? == a.authority
                    && field(row, "entries")? == &json!(member.entries),
                "/sheet/rows",
            )?;
            require(
                self.owner_time_us
                    .insert(id.into(), time)
                    .is_none_or(|old| time > old),
                "/authorization/owner_time_us",
            )?;
            self.answers.insert(id.into(), json!({"answer":answer,"decision":decision,"sheet":hash,"sheet_number":n,
                "round":m.round,"head":self.head,"environment":m.bindings,"step":id,"target":target,
                "entries":member.entries,"allow":a.answer == critx_protocol::Permission::Allow,"expires_ms":expires}));
        }
        self.answer_sequence = sequence;
        self.sheet = Some((n, hash));
        Ok(())
    }

    fn close(&mut self, files: &mut Originals<'_>, closure: Value) -> ExamResult<()> {
        require(
            self.steps
                .values()
                .all(|s| s.claim.is_null() || !s.observed.is_null()),
            "/closure/claims",
        )?;
        match text(&closure, "state")? {
            "verified" => {
                fields(&closure, &["state", "read_at_ms", "probes"], "/closure")?;
                let probes: BTreeMap<String, Bytes> = typed(field(&closure, "probes")?, "/probes")?;
                require(
                    self.prepared()
                        && self.steps.values().all(Step::settled)
                        && probes.keys().eq(&self.membership.probes)
                        && probes.values().all(|b| b.byte_len > 0),
                    "/closure/verified",
                )?;
                for b in probes.values() {
                    files.object(b)?;
                }
                self.latest_ms = self.latest_ms.max(number(&closure, "read_at_ms")?);
            }
            "retired" => fields(&closure, &["state"], "/closure")?,
            _ => return Err(examine::invalid("/closure/state")),
        }
        self.closure = closure;
        Ok(())
    }

    pub(super) fn compare(&self, status: &Value, sequence: u64) -> ExamResult<bool> {
        fields(
            status,
            &[
                "sequence",
                "membership",
                "genesis",
                "head",
                "revision",
                "preparation",
                "steps",
                "closure",
                "current_follower",
                "sheet",
                "answers",
                "owner_time_us",
                "answer_sequence",
                "sent",
                "held",
                "latest_ms",
                "replaced",
                "version_disposition",
                "lineage",
                "instance",
                "enqueue_fenced",
                "orchestration",
            ],
            "/status",
        )?;
        let instance = format!(
            "train-{}",
            Digest::from_bytes(self.membership.round.as_bytes())
        );
        require(
            number(status, "sequence")? == sequence
                && text(status, "genesis")? == self.genesis.as_str()
                && text(status, "head")? == self.head.as_str()
                && text(status, "instance")? == instance
                && field(status, "membership")? == &self.admitted
                && field(status, "revision")? == &json!(self.revision),
            "/admission",
        )?;
        require(
            field(status, "preparation")? == &self.preparation
                && field(status, "closure")? == &self.closure
                && field(status, "sheet")? == &json!(self.sheet)
                && field(status, "owner_time_us")? == &json!(self.owner_time_us)
                && number(status, "answer_sequence")? == self.answer_sequence
                && field(status, "answers")?
                    .as_object()
                    .is_some_and(|answers| {
                        answers.len() == self.answers.len()
                            && self
                                .answers
                                .iter()
                                .all(|(id, answer)| answers.get(id) == Some(answer))
                    })
                && number(status, "latest_ms")? == self.latest_ms,
            "/status",
        )?;
        // A later history sample is not a transition in this journal.
        if !matches!(
            text(status, "orchestration")?,
            "not_found" | "running" | "completed" | "failed"
        ) || !field(status, "enqueue_fenced")?.is_boolean()
        {
            return Err(examine::invalid("/orchestration"));
        }
        self.compare_steps(status)
    }

    fn compare_replaced(&self, status: &Value) -> ExamResult<bool> {
        let Some(rows) = status.get("replaced") else {
            require(self.replaced.is_empty(), "/replaced")?;
            return Ok(true);
        };
        let rows = rows
            .as_array()
            .ok_or_else(|| examine::invalid("/replaced"))?;
        require(rows.len() == self.replaced.len(), "/replaced")?;
        let mut clear = true;
        for (row, old) in rows.iter().zip(&self.replaced) {
            require(
                text(row, "head")? == old.head.as_str()
                    && number(row, "sequence")? == old.sequence
                    && text(row, "step")? == old.step
                    && field(row, "claim")? == &old.claim
                    && text(row, "outcome")? == old.outcome
                    && fences_match(row, &old.in_flight),
                "/replaced",
            )?;
            clear &= old.in_flight.is_empty();
        }
        Ok(clear)
    }

    fn compare_steps(&self, status: &Value) -> ExamResult<bool> {
        let steps = field(status, "steps")?
            .as_object()
            .ok_or_else(|| examine::invalid("/steps"))?;
        require(steps.len() == self.steps.len(), "/steps")?;
        let held = field(status, "held")?
            .as_object()
            .ok_or_else(|| examine::invalid("/held"))?;
        require(field(status, "sent")? == &json!(self.sent), "/sent")?;
        require(
            held.len() == self.held.len()
                && self.held.iter().all(|(id, fence)| {
                    held.get(id)
                        .and_then(|h| h.get("fence"))
                        .and_then(Value::as_u64)
                        == Some(*fence)
                }),
            "/held",
        )?;
        let replaced_clear = self.compare_replaced(status)?;
        // A probe sample older than a recorded effect cannot establish its completion.
        let mut complete = self.closure.get("state").and_then(Value::as_str) == Some("verified")
            && number(&self.closure, "read_at_ms")? == self.latest_ms
            && !self.membership.probes.is_empty()
            && held.is_empty()
            && replaced_clear;
        for (id, step) in &self.steps {
            let actual = steps
                .get(id)
                .ok_or_else(|| Refusal::new(Code::InvalidRelationship, None, "/steps"))?;
            fields(
                actual,
                &[
                    "claim",
                    "observed",
                    "attempts",
                    "released",
                    "wait_until_ms",
                    "predecessor",
                    "last_read",
                    "unreadable_at_ms",
                    "precondition_read",
                    "in_flight",
                    "latest_read_failed",
                    "handed_over",
                    "unsent",
                ],
                "/steps",
            )?;
            if !field(actual, "precondition_read")?.is_boolean() {
                return Err(examine::invalid("/steps/precondition_read"));
            }
            require(
                field(actual, "claim")? == &step.claim
                    && field(actual, "observed")? == &step.observed
                    && number(actual, "attempts")? == step.attempts,
                "/steps",
            )?;
            require(fences_match(actual, &step.in_flight), "/steps/in_flight")?;
            require(
                actual.get("wait_until_ms") == step.wait_until().map(Value::from).as_ref(),
                "/steps/wait_until_ms",
            )?;
            complete &= !step.stale
                && ![
                    "in_flight",
                    "predecessor",
                    "unsent",
                    "released",
                    "wait_until_ms",
                    "latest_read_failed",
                ]
                .iter()
                .any(|key| actual.get(key).is_some());
        }
        Ok(complete)
    }
}
