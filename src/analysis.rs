//! Review coverage, proof bindings, and comparisons over recorded (never executed) attempts.
use crate::examine::{invalid, unavailable};
use crate::{
    ArtifactSet, Basis, BindingViews, Bytes, Code, ExamResult, Examination, Expected, FORMAT,
    FrozenCheck, Key, Limits, Outcome, RecordRef, Refusal, Selection, ViewId, examine, raw,
    reference,
};
#[cfg(test)]
use crate::{Purpose, SealedArtifact};
use critx_protocol as p;
use p::review::route::{NoWitness, route_witnesses};
use p::review::{Action, Resolution};
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};
pub(crate) fn review(
    r: &RecordRef,
    body: &[u8],
    s: &Selection,
    set: &ArtifactSet<'_>,
    limits: &Limits,
    out: &mut Examination,
) -> ExamResult<()> {
    let review = p::review::decode(body, limits)?;
    out.reader("critx-protocol");
    let pins = s
        .pins
        .as_ref()
        .map(|rr| -> ExamResult<_> {
            if rr.format != critx_wire::packet::PINS_FORMAT {
                return Err(unavailable(rr));
            }
            out.options.insert("pins".into(), serde_json::json!(rr));
            Ok(critx_wire::read_pins(set.bind(rr)?, limits)?)
        })
        .transpose()?;
    let req = if let Some(rr) = &s.requirements {
        if rr.format != p::review::REQUIREMENTS_FORMAT {
            return Err(unavailable(rr));
        }
        out.options
            .insert("requirements".into(), serde_json::json!(rr));
        p::review::Requirements::decode(set.bind(rr)?, limits)?
    } else {
        out.row(
            "requirements",
            r.key.as_str(),
            Outcome::Unknown,
            "independent selection not supplied",
            vec![],
        );
        p::review::Requirements::default()
    };
    let c = p::review::check(&review, set, &req).map_err(|mut e| {
        if e.code == Code::BindingMismatch {
            e.next = critx_wire::Action::FixInput;
        }
        e
    })?;
    coverage_rows(r, &req, &c, out);
    if s.independent {
        independent_rows(r, &review, &req, &s.review_route, set, limits, out)?;
    }
    review_findings(r, &review, &c, pins.as_ref(), set, out);
    for id in c.checked_edits {
        out.row(
            "edit",
            id,
            Outcome::Pass,
            "before and after originals witness replacements",
            vec![raw(r)],
        );
    }
    for id in c.unsupported_edits {
        out.row(
            "edit",
            id,
            Outcome::Unknown,
            "unsupported edit endpoints",
            vec![raw(r)],
        );
    }
    Ok(())
}

fn coverage_rows(
    r: &RecordRef,
    req: &p::review::Requirements,
    c: &p::review::Coverage<'_>,
    out: &mut Examination,
) {
    for q in &req.units {
        out.expected.push(Expected {
            id: q.unit.id.clone(),
            binding: Some(q.unit.anchor.revision.clone()),
        });
    }
    for (id, reason) in &c.unjudged {
        out.row(
            "review-unit",
            id,
            Outcome::Unknown,
            match reason {
                p::review::Unjudged::MissingUnit => "missing_unit",
                p::review::Unjudged::Stale => "stale",
                p::review::Unjudged::NeverJudged => "never_judged",
                p::review::Unjudged::Waived => "waived",
            },
            vec![raw(r)],
        );
    }
    for ((unit, origin), j) in &c.current {
        out.row(
            "judgement",
            unit,
            Outcome::Pass,
            format!("{} by {origin}; attribution only", verdict(j.verdict)),
            vec![raw(r), j.revision.clone()],
        );
    }
}

fn verdict(v: p::review::Verdict) -> &'static str {
    match v {
        p::review::Verdict::Clean => "clean",
        p::review::Verdict::Finding => "finding",
    }
}

fn bind_pin(set: &ArtifactSet<'_>, pin: &RecordRef, format: &str, option: &str) -> ExamResult<()> {
    if pin.format != format {
        let mut e = Refusal::new(
            Code::UnsupportedFormat,
            Some(pin.key.clone()),
            format!("{option}/format"),
        );
        e.next = critx_wire::Action::FixInput;
        return Err(e);
    }
    set.bind(pin).map_err(|e| {
        let mut e = Refusal::from(e);
        e.pointer.insert_str(0, option);
        e
    })?;
    Ok(())
}

fn select_routes(
    pairs: &[(RecordRef, RecordRef)],
    set: &ArtifactSet<'_>,
    out: &mut Examination,
) -> ExamResult<()> {
    out.options.insert("independent".into(), true.into());
    let mut admissions = BTreeSet::new();
    let mut receipts = BTreeSet::new();
    for (admission, receipt) in pairs {
        bind_pin(
            set,
            admission,
            "critx.critic-admission/1",
            "/route_admission",
        )?;
        bind_pin(set, receipt, "critx.delegation-run/1", "/route_receipt")?;
        for (fresh, pin, option) in [
            (
                admissions.insert(&admission.sha256),
                admission,
                "/route_admission",
            ),
            (receipts.insert(&receipt.sha256), receipt, "/route_receipt"),
        ] {
            if !fresh {
                return Err(Refusal::new(
                    Code::InvalidRelationship,
                    Some(pin.key.clone()),
                    option,
                ));
            }
        }
    }
    if !pairs.is_empty() {
        let (admissions, receipts): (Vec<_>, Vec<_>) = pairs.iter().map(|(a, r)| (a, r)).unzip();
        out.options
            .insert("route_admission".into(), serde_json::json!(admissions));
        out.options
            .insert("route_receipt".into(), serde_json::json!(receipts));
    }
    Ok(())
}

// Refine Protocol's AnotherRun diagnostic only; route_witnesses decides credit.
fn matches_dispatch(d: &serde_json::Value, run: &str, user: &str, model: &str) -> bool {
    let observed = &d["observed"];
    d["run"].as_str() == Some(run)
        && observed["model"].as_str() == Some(model)
        && observed["provider"]
            .as_str()
            .and_then(|p| user.strip_prefix(p))
            .and_then(|s| s.strip_prefix('/'))
            == Some(model)
}

fn independent_rows(
    review: &RecordRef,
    body: &p::review::Review,
    req: &p::review::Requirements,
    pairs: &[(RecordRef, RecordRef)],
    set: &ArtifactSet<'_>,
    limits: &Limits,
    out: &mut Examination,
) -> ExamResult<()> {
    select_routes(pairs, set, out)?;
    let mut witnessed: BTreeMap<_, _> = req
        .units
        .iter()
        .filter(|q| q.judge)
        .map(|q| (q.unit.id.as_str(), false))
        .collect();
    let selected_receipts: BTreeMap<_, _> = pairs.iter().map(|(_, r)| (&r.key, r)).collect();
    let actors: BTreeMap<_, _> = body.actors.iter().map(|a| (&a.id, a)).collect();
    let origins: BTreeMap<_, _> = body.origins.iter().map(|o| (o.id.as_str(), o)).collect();
    for (admission, receipt) in pairs {
        let rows = route_witnesses(review, req, set, admission, receipt, limits)?;
        // Only refine AnotherRun after the witness reader has accepted this receipt.
        let dispatch = if rows
            .values()
            .any(|r| matches!(r, Err(NoWitness::AnotherRun)))
        {
            Some(critx_wire::parse_bounded_json(
                set.bind(receipt)?,
                limits.json,
            )?)
        } else {
            None
        };
        if !rows.values().any(Result::is_ok) {
            advisory(
                out,
                "independent-route",
                receipt.key.as_str(),
                Outcome::Unknown,
                "no_witnessed_units".into(),
                vec![raw(admission), raw(receipt)],
            );
        }
        for ((unit, origin), result) in rows {
            match result {
                Ok(w) => {
                    if let Some(seen) = witnessed.get_mut(unit.as_str()) {
                        witness_row(out, &unit, &origin, w, !*seen);
                        *seen = true;
                    }
                }
                Err(reason) => {
                    let o = origins.get(origin.as_str());
                    let actor = o.and_then(|o| actors.get(&o.actor));
                    if actor.is_some_and(|a| a.kind == p::review::ActorKind::Person) {
                        continue;
                    }
                    let agent = o.and_then(|o| o.agent.as_ref());
                    if reason == NoWitness::NoAdmission
                        && agent
                            .and_then(|a| a.route_receipt.as_ref())
                            .is_some_and(|r| {
                                r != receipt && selected_receipts.get(&r.key) == Some(&r)
                            })
                    {
                        continue;
                    }
                    let code = if reason == NoWitness::AnotherRun
                        && let (Some(o), Some(actor), Some(a), Some(d)) =
                            (o, actor, agent, &dispatch)
                        && matches_dispatch(d, &o.run_id, &actor.user, &a.model)
                        && a.route_receipt.as_ref() == Some(receipt)
                        && a.run.as_ref().is_none_or(|r| set.get(&r.key).is_err())
                    {
                        "unbound_run"
                    } else {
                        reason.code()
                    };
                    advisory(
                        out,
                        "independent-origin",
                        &unit,
                        Outcome::Unknown,
                        format!("{origin}: {code}"),
                        vec![raw(review), raw(admission), raw(receipt)],
                    );
                }
            }
        }
    }
    for q in req.units.iter().filter(|q| q.judge) {
        if witnessed.get(q.unit.id.as_str()) == Some(&false) {
            out.row(
                "independent-review",
                &q.unit.id,
                Outcome::Unknown,
                if pairs.is_empty() {
                    "route_not_selected"
                } else {
                    "not_witnessed"
                },
                vec![raw(review), q.unit.anchor.revision.clone()],
            );
        }
    }
    Ok(())
}

fn witness_row(
    out: &mut Examination,
    unit: &str,
    origin: &str,
    w: p::review::route::RouteWitness,
    first: bool,
) {
    let run = &w.route;
    let reason = format!(
        "{} by {origin} ({}/{}), witnessed by its dispatch",
        verdict(w.verdict),
        run.provider,
        run.model
    );
    let evidence = vec![
        raw(&run.review),
        w.revision,
        raw(&run.run),
        raw(&run.source),
        raw(&run.admission),
        raw(&run.receipt),
        run.answer.clone(),
    ];
    if first {
        out.row("independent-review", unit, Outcome::Pass, reason, evidence);
    } else {
        advisory(
            out,
            "independent-witness",
            unit,
            Outcome::Pass,
            reason,
            evidence,
        );
    }
}

fn advisory(
    out: &mut Examination,
    criterion: &str,
    target: &str,
    outcome: Outcome,
    reason: String,
    evidence: Vec<Bytes>,
) {
    out.obligations.push(crate::Obligation {
        criterion: criterion.into(),
        target: target.into(),
        check: None,
        required: false,
        outcome,
        reason,
        evidence,
        judged: None,
        finding: None,
    });
}

// Memoize shared resolution tails. The protocol admits only acyclic
// chains. Mark a pending tail before following it to bound the walk.
pub(crate) fn disposition_roots(
    review: &p::review::Review,
) -> BTreeMap<&str, &p::review::Disposition> {
    let by_id: BTreeMap<_, _> = review
        .dispositions
        .iter()
        .map(|d| (d.id.as_str(), d))
        .collect();
    let mut roots = BTreeMap::new();
    for start in &review.dispositions {
        let mut current = start;
        let mut path = Vec::new();
        loop {
            if let Some(&known) = roots.get(current.id.as_str()) {
                current = known;
                break;
            }
            let Action::Resolve {
                support: Resolution::Disposition(id),
                ..
            } = &current.action
            else {
                break;
            };
            let Some(&next) = by_id.get(id.as_str()) else {
                break;
            };
            roots.insert(current.id.as_str(), current);
            path.push(current.id.as_str());
            current = next;
        }
        for id in path {
            roots.insert(id, current);
        }
        roots.insert(start.id.as_str(), current);
    }
    roots
}

fn review_findings(
    r: &RecordRef,
    review: &p::review::Review,
    c: &p::review::Coverage<'_>,
    pins: Option<&critx_wire::packet::TrustPins>,
    set: &ArtifactSet<'_>,
    out: &mut Examination,
) {
    let closed = p::review::closed_remarks(c, |a, b| {
        a.text == b.text && a.kind == b.kind && a.criterion == b.criterion && a.anchor == b.anchor
    });
    let roots = disposition_roots(review);
    let mut by_remark = BTreeMap::new();
    for d in &review.dispositions {
        by_remark.entry(d.remark.as_str()).or_insert(d);
    }
    let evidence: BTreeMap<_, _> = review.evidence.iter().map(|e| (e.key(), e)).collect();
    for m in &review.remarks {
        let disposition = by_remark.get(m.id.as_str()).copied();
        let is_closed = closed.contains(m.id.as_str());
        let rejection = disposition
            .and_then(|d| roots.get(d.id.as_str()).copied())
            .filter(|d| matches!(d.action, Action::Reject { .. }));
        let entitled = rejection.is_none_or(|d| {
            review
                .origins
                .iter()
                .any(|o| o.id == m.origin && o.actor == d.actor)
                || review.actors.iter().any(|a| {
                    a.id == d.actor
                        && a.kind == p::review::ActorKind::Person
                        && pins.is_some_and(|p| {
                            p.pins.iter().any(|pin| {
                                pin.signer == a.user
                                    && pin.class == critx_wire::packet::PrincipalClass::Person
                                    && pin.role == "dispose-findings"
                            })
                        })
                })
        });
        let mut ev = vec![raw(r)];
        for key in &m.evidence {
            if let Some(&e) = evidence.get(key) {
                let b = match e {
                    p::review::Evidence::Record(r) => raw(r),
                    p::review::Evidence::Raw(b) => b.clone(),
                };
                if set.bind_bytes(&b).is_ok() {
                    ev.push(b);
                }
            }
        }
        let outcome = if is_closed && m.severity == p::review::Severity::Blocking && !entitled {
            Outcome::Unknown
        } else if is_closed {
            Outcome::Pass
        } else if m.severity == p::review::Severity::Blocking {
            Outcome::Fail
        } else {
            Outcome::Unknown
        };
        out.obligations.push(crate::Obligation {
            criterion: m.criterion.as_deref().unwrap_or("finding").into(),
            check: None,
            target: m.id.clone(),
            required: true,
            outcome,
            reason: match outcome {
                Outcome::Pass => "finding_closed",
                Outcome::Unknown if is_closed => "rejection_not_entitled",
                _ => "finding_open",
            }
            .into(),
            evidence: ev,
            judged: None,
            finding: Some(crate::Finding {
                unit: m.unit.clone(),
                cites: m.cites.clone().unwrap_or_default(),
                origin: m.origin.clone(),
                severity: m.severity,
                text: m.text.clone(),
                disposition: match disposition.map(|d| &d.action) {
                    None => "none",
                    Some(Action::Accept) => "accept",
                    Some(Action::Apply { .. }) => "apply",
                    Some(Action::Reject { .. }) => "reject",
                    Some(Action::Defer { .. }) => "defer",
                    Some(Action::Resolve { .. }) => "resolve",
                }
                .into(),
                closed: is_closed,
                orphaned: c.orphaned_remarks.contains_key(m.id.as_str()),
                rejecting_actor: rejection.map(|d| d.actor.clone()),
                entitled,
            }),
        });
    }
}
pub(crate) fn proof_bindings(
    p: &p::checks::ProofReceipt,
) -> impl Iterator<Item = &p::checks::ArtifactBinding> {
    std::iter::once(&p.statement)
        .chain(&p.model)
        .chain(&p.assumptions)
        .chain(&p.inputs)
        .chain(&p.outputs)
        .chain(&p.logs)
        .chain([&p.tool.executable, &p.execution.environment])
        .chain(&p.execution.receipt)
        .chain(&p.execution.observation)
        .chain(&p.execution.bounds)
}

pub(crate) fn proof(
    r: &RecordRef,
    body: &[u8],
    rows: &[(Bytes, critx_wire::BodyStatus)],
    limits: &Limits,
    out: &mut Examination,
) -> ExamResult<()> {
    use critx_wire::BodyStatus;
    let p = p::checks::ProofReceipt::decode(body, limits)?;
    out.reader("critx-protocol");
    let by_digest: BTreeMap<_, _> = rows
        .iter()
        .filter(|(_, s)| *s == BodyStatus::Match)
        .map(|(b, _)| ((b.byte_len, b.sha256.as_str()), b))
        .collect();
    for b in proof_bindings(&p) {
        let matched = by_digest.get(&(b.bytes, b.digest.as_str().trim_start_matches("sha256:")));
        out.row(
            "proof-binding",
            &b.id,
            if matched.is_some() {
                Outcome::Pass
            } else {
                Outcome::Unknown
            },
            "length and digest in verified inventory; no role or theorem credit",
            matched.into_iter().map(|b| (**b).clone()).collect(),
        );
    }
    for (id, ok) in [
        (
            "effective-configuration",
            p.inputs.iter().any(|b| {
                b.digest == p.effective_configuration
                    && by_digest
                        .contains_key(&(b.bytes, b.digest.as_str().trim_start_matches("sha256:")))
            }),
        ),
        (
            "checked-assumptions",
            p.execution.assumptions_checked == p.assumptions,
        ),
        (
            "execution-observation",
            p.execution.observation.is_some()
                && p.execution.started_at_ms.is_some()
                && p.execution.completed_at_ms.is_some(),
        ),
    ] {
        out.row(
            id,
            &p.id,
            if ok { Outcome::Pass } else { Outcome::Unknown },
            if id == "effective-configuration" {
                if ok {
                    "effective configuration digest is among the bound inputs"
                } else {
                    "effective configuration digest not among the bound inputs"
                }
            } else {
                "declared by the receipt; not re-checked"
            },
            vec![raw(r)],
        );
    }
    if p.model.is_some() {
        out.row(
            "V5-code-agreement",
            &p.id,
            Outcome::Unknown,
            "model_receipt_does_not_establish_full_domain_code_agreement_or_complementary_method",
            vec![raw(r)],
        );
    }
    Ok(())
}
fn targets(c: &p::Criterion) -> Vec<&str> {
    match &c.claim {
        p::Claim::Technical(t) if !t.targets.is_empty() => {
            t.targets.iter().map(String::as_str).collect()
        }
        _ => vec![c.subject.as_str()],
    }
}
fn selected_check(
    c: &p::Criterion,
    check: &p::Check,
    run: &p::Run,
    entries: &BTreeMap<Key, Bytes>,
) -> Option<FrozenCheck> {
    let selection = run.selection.as_ref()?;
    if !selection
        .subjects
        .values()
        .flatten()
        .any(|k| k == &c.subject)
        || selection.catalog_entry != check.definition.key
        || entries.get(&selection.catalog_entry) != Some(&check.definition)
        || selection.policy != check.policy.key
        || entries.get(&selection.policy) != Some(&raw(&check.policy))
        || selection.mapping.as_ref() != check.mapping.as_ref().map(|m| &m.key)
        || check
            .mapping
            .as_ref()
            .is_some_and(|m| entries.get(&m.key) != Some(m))
    {
        return None;
    }
    Some(FrozenCheck {
        subject: (*entries.get(&c.subject)?).clone(),
        check: check.clone(),
        inputs: run.inputs.clone(),
    })
}
pub(super) fn input_set<'v, 'a>(
    views: &'v BindingViews<'a>,
    k: &Key,
) -> ExamResult<(&'v ViewId, &'v ArtifactSet<'a>)> {
    views
        .sets
        .get_key_value(&ViewId::AttemptInputs(k.clone()))
        .or_else(|| views.sets.get_key_value(&ViewId::Attempt(k.clone())))
        .ok_or_else(|| Refusal::new(Code::MissingArtifact, Some(k.clone()), "/views"))
}
type Citation = (Key, critx_wire::Sha256Hex, u64);
fn citation(rr: &RecordRef) -> Citation {
    (rr.key.clone(), rr.sha256.clone(), rr.byte_len)
}
type IndexedRows = BTreeMap<(String, String, critx_wire::Sha256Hex), Option<Vec<Bytes>>>;
type Members<'a> = BTreeMap<&'a Key, (&'a Bytes, critx_wire::BodyStatus)>;
struct IndexedExam {
    policy: Option<RecordRef>,
    profile: Option<RecordRef>,
    rows: IndexedRows,
}
#[derive(Default)]
pub(crate) struct SupportCache {
    exams: BTreeMap<Citation, Option<IndexedExam>>,
    records: BTreeMap<Citation, Rc<p::Record>>,
    inventories: BTreeMap<Citation, Rc<BTreeMap<Key, Bytes>>>,
    input_identities: BTreeMap<Citation, critx_wire::Sha256Hex>,
    bound: BTreeSet<(ViewId, Citation, String)>,
    native_results: BTreeMap<(Citation, String), ExamResult<()>>,
    provider_bytes: u64,
    #[cfg(test)]
    binds: usize,
    pub(crate) nodes: usize,
}
impl SupportCache {
    pub(crate) fn new(limits: &Limits) -> Self {
        Self {
            nodes: limits.json.max_nodes,
            provider_bytes: limits.artifacts.max_total_bytes,
            ..Default::default()
        }
    }
    fn spend_bytes(&mut self, rr: &RecordRef, bytes: u64) -> ExamResult<()> {
        self.provider_bytes = self.provider_bytes.checked_sub(bytes).ok_or_else(|| {
            Refusal::new(
                Code::Limit,
                Some(rr.key.clone()),
                "/limits/artifacts/max_total_bytes",
            )
        })?;
        Ok(())
    }
    fn charge_bind(&mut self, rr: &RecordRef, set: &ArtifactSet<'_>) -> ExamResult<()> {
        #[cfg(test)]
        {
            self.binds += 1;
        }
        // The provider hashes only equal-length bodies; preserve its mismatch diagnostic.
        if set.get(&rr.key)?.len() as u64 == rr.byte_len {
            self.spend_bytes(rr, rr.byte_len)?;
        }
        Ok(())
    }
    pub(super) fn bind<'a>(
        &mut self,
        rr: &RecordRef,
        view: &ViewId,
        set: &ArtifactSet<'a>,
    ) -> ExamResult<&'a [u8]> {
        let key = (view.clone(), citation(rr), rr.format.clone());
        if self.bound.contains(&key) {
            return Ok(set.get(&rr.key)?);
        }
        self.charge_bind(rr, set)?;
        let body = set.bind(rr)?;
        self.bound.insert(key);
        Ok(body)
    }
    pub(crate) fn validate(
        &mut self,
        rr: &RecordRef,
        views: &BindingViews<'_>,
        limits: &Limits,
    ) -> ExamResult<p::Checked<p::Record>> {
        if rr.format == p::Run::FORMAT {
            let record = self.record(rr, &ViewId::Delivery, examine::delivery(views)?, limits)?;
            let p::Record::Run(run) = record.as_ref() else {
                return Err(invalid("/format"));
            };
            for bytes in [
                rr.byte_len,
                run.inputs.byte_len,
                run.plan.as_ref().map_or(0, |p| p.byte_len),
            ] {
                self.spend_bytes(rr, bytes)?;
            }
        }
        p::validate(&rr.format, (ViewId::Delivery, &rr.key), views, limits)
    }
    pub(crate) fn native(
        &mut self,
        r: &RecordRef,
        view: &ViewId,
        set: &ArtifactSet<'_>,
        limits: &Limits,
    ) -> ExamResult<()> {
        let body = self.bind(r, view, set)?;
        let key = (citation(r), r.format.clone());
        if let Some(result) = self.native_results.get(&key) {
            return result.clone();
        }
        let result = if matches!(r.format.as_str(), p::Run::FORMAT | p::Plan::FORMAT) {
            self.record(r, view, set, limits).map(|_| ())
        } else {
            self.spend_bytes(r, r.byte_len)?;
            examine::decode_native(r, body, set, limits, &mut self.nodes)
        };
        let result = result.map_err(|e| examine::bound_location(e, limits.artifacts.max_key_bytes));
        self.native_results.insert(key, result.clone());
        result
    }
    #[expect(
        clippy::map_err_ignore,
        reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
    )]
    pub(crate) fn record(
        &mut self,
        rr: &RecordRef,
        view: &ViewId,
        set: &ArtifactSet<'_>,
        limits: &Limits,
    ) -> ExamResult<Rc<p::Record>> {
        let body = self.bind(rr, view, set)?;
        let slot = self.records.entry(citation(rr));
        if let std::collections::btree_map::Entry::Occupied(o) = slot {
            if o.get().format() != rr.format {
                return Err(Refusal::new(
                    Code::MalformedInput,
                    Some(rr.key.clone()),
                    "/format",
                ));
            }
            return Ok(o.get().clone());
        }
        let at_record = |mut e: Refusal| {
            e.key.get_or_insert_with(|| rr.key.clone());
            e
        };
        let record = if matches!(rr.format.as_str(), p::Plan::FORMAT | p::Run::FORMAT) {
            let mut v =
                critx_wire::parse_bounded_json_with_budget(body, limits.json, &mut self.nodes)
                    .map_err(|e| at_record(e.into()))?;
            if v.as_object_mut()
                .and_then(|o| o.remove("format"))
                .as_ref()
                .and_then(|f| f.as_str())
                != Some(&rr.format)
            {
                return Err(at_record(invalid("/format")));
            }
            match rr.format.as_str() {
                p::Plan::FORMAT => serde_json::from_value(v).map(p::Record::Plan),
                _ => serde_json::from_value(v).map(p::Record::Run),
            }
            .map_err(|_| {
                at_record(
                    p::decode(&rr.format, body, limits)
                        .err()
                        .unwrap_or_else(|| invalid("/format")),
                )
            })?
        } else {
            p::decode(&rr.format, body, limits).map_err(at_record)?
        };
        Ok(slot.or_insert(Rc::new(record)).clone())
    }
    pub(crate) fn inventory(
        &mut self,
        rr: &RecordRef,
        view: Option<&ViewId>,
        set: &ArtifactSet<'_>,
        limits: &Limits,
    ) -> ExamResult<Rc<BTreeMap<Key, Bytes>>> {
        if rr.format != critx_wire::INVENTORY_FORMAT {
            return Err(Refusal::new(
                Code::UnsupportedFormat,
                Some(rr.key.clone()),
                "/format",
            ));
        }
        let binding = view.map(|v| (v.clone(), citation(rr), rr.format.clone()));
        let already_bound = binding.as_ref().is_some_and(|k| self.bound.contains(k));
        if !already_bound {
            self.charge_bind(rr, set)?;
        }
        match self.inventories.entry(citation(rr)) {
            std::collections::btree_map::Entry::Occupied(o) => {
                if !already_bound {
                    set.bind(rr)?;
                    self.bound.extend(binding);
                }
                if o.get().len() > limits.artifacts.max_files {
                    return Err(Refusal::limit(
                        "artifacts/max_files",
                        Some(rr.key.clone()),
                        "/entries",
                    ));
                }
                Ok(o.get().clone())
            }
            std::collections::btree_map::Entry::Vacant(o) => {
                let entries =
                    critx_wire::read_bound_inventory_with_budget(rr, set, limits, &mut self.nodes)?;
                self.bound.extend(binding);
                Ok(o.insert(Rc::new(
                    entries.into_iter().map(|b| (b.key.clone(), b)).collect(),
                ))
                .clone())
            }
        }
    }
}
fn check_hash(c: &FrozenCheck) -> ExamResult<critx_wire::Sha256Hex> {
    Ok(critx_wire::sha256_hex(&critx_wire::canonical_json_bytes(
        c,
    )?))
}
fn policy_sha256(
    pin: &Bytes,
    view: &ViewId,
    views: &BindingViews<'_>,
    cache: &mut SupportCache,
    limits: &Limits,
) -> ExamResult<Option<critx_wire::Sha256Hex>> {
    let Some(set) = views.sets.get(view) else {
        return Ok(None);
    };
    if set.get(&pin.key).is_err() {
        return Ok(None);
    }
    let body = match cache.bind(&reference(pin, "bytes"), view, set) {
        Ok(body) => body,
        Err(e) if e.code == Code::Limit => return Err(e),
        Err(_) => return Ok(None),
    };
    let lock = match critx_wire::parse_bounded_json_with_budget(body, limits.json, &mut cache.nodes)
    {
        Ok(lock) => lock,
        Err(error) => {
            let error = Refusal::from(error);
            return if error.code == Code::Limit {
                Err(error)
            } else {
                Ok(None)
            };
        }
    };
    Ok(lock
        .get("policy_sha256")
        .and_then(serde_json::Value::as_str)
        .and_then(|sha| critx_wire::Sha256Hex::parse(sha).ok()))
}

// The attempt's plan selects its own normative slot. A different file at the
// current plan's path cannot replace a missing historical input.
fn current_run_lock(
    (key, run): (&Key, &p::Run),
    (decision, target): (&p::Decision, &p::Plan),
    current: Option<&critx_wire::Sha256Hex>,
    entries: &BTreeMap<Key, Bytes>,
    views: &BindingViews<'_>,
    cache: &mut SupportCache,
    limits: &Limits,
) -> ExamResult<Option<Key>> {
    let (Some(plan), Some(current)) = (&run.plan, current) else {
        return Ok(None);
    };
    if run.selection.is_none() {
        return Ok(None);
    }
    let historical;
    let context = if plan == &decision.plan {
        &target.context
    } else {
        let view = ViewId::Attempt(key.clone());
        let Some(attempt) = views.sets.get(&view) else {
            return Ok(None);
        };
        historical = cache.record(plan, &view, attempt, limits)?;
        let p::Record::Plan(previous) = historical.as_ref() else {
            return Err(invalid("/plan"));
        };
        &previous.context
    };
    let pin = &context.guidelines;
    if context.profile != target.context.profile || entries.get(&pin.key) != Some(pin) {
        return Ok(None);
    }
    let (view, _) = input_set(views, key)?;
    Ok(
        (policy_sha256(pin, view, views, cache, limits)?.as_ref() == Some(current))
            .then(|| pin.key.clone()),
    )
}

fn verifier_inputs_current(
    c: &p::Criterion,
    plan: &p::Plan,
    run: &p::Run,
    lock_key: &Key,
    entries: &BTreeMap<Key, Bytes>,
    snapshot: &BTreeMap<Key, Bytes>,
) -> bool {
    if let Some(run_profile) = entries.get(&plan.context.profile.key)
        && run_profile != &raw(&plan.context.profile)
    {
        return false;
    }
    for (key, run_entry) in entries {
        let is_subject = key == &c.subject
            || run
                .selection
                .as_ref()
                .is_some_and(|sel| sel.subjects.values().flatten().any(|s| s == key));
        if is_subject {
            continue;
        }
        let Some(snap_entry) = snapshot.get(key) else {
            continue;
        };
        if run_entry == snap_entry {
            continue;
        }
        if key == lock_key && snap_entry == &plan.context.guidelines {
            continue;
        }
        return false;
    }
    true
}
#[expect(
    clippy::too_many_lines,
    reason = "baseline site (ci/lint-sites.toml): checks the complete decision denominator in plan order against its cited evidence."
)]
pub(crate) fn decision_support(
    d: &p::Decision,
    views: &BindingViews<'_>,
    members: &Members<'_>,
    limits: &Limits,
    cache: &mut SupportCache,
    out: &mut Examination,
) -> ExamResult<BTreeSet<Key>> {
    let set = examine::delivery(views)?;
    let plan = cache.record(&d.plan, &ViewId::Delivery, set, limits)?;
    let p::Record::Plan(plan) = plan.as_ref() else {
        return Err(invalid("/plan"));
    };
    let snapshot = cache.inventory(&d.snapshot, Some(&ViewId::Delivery), set, limits)?;
    let current = policy_sha256(
        &plan.context.guidelines,
        &ViewId::Baseline(d.plan.key.clone()),
        views,
        cache,
        limits,
    )?;
    let mut attempts = BTreeMap::new();
    let mut examined = BTreeSet::new();
    for result in d
        .results
        .values()
        .filter(|v| v.status == p::Status::AcceptedOnEvidence)
    {
        cache.nodes = cache
            .nodes
            .checked_sub(result.support.len())
            .ok_or_else(|| Refusal::new(Code::Limit, None, "/support"))?;
        for rr in &result.support {
            if rr.format == FORMAT {
                examined.insert(rr.key.clone());
                let std::collections::btree_map::Entry::Vacant(slot) =
                    cache.exams.entry(citation(rr))
                else {
                    continue;
                };
                let (exam, outcome, reason) =
                    match Examination::read_bound_budget(rr, set, limits, &mut cache.nodes) {
                        Ok(e) => (Some(e), Outcome::Pass, "bound canonical examination".into()),
                        Err(e) if e.code == Code::Limit => return Err(e),
                        Err(e) => (None, Outcome::Fail, examine::reason(e, limits)),
                    };
                out.row(
                    "cited-examination",
                    rr.key.as_str(),
                    outcome,
                    reason,
                    vec![raw(rr)],
                );
                let indexed = if let Some(e) = exam {
                    let hashes = e
                        .checks
                        .iter()
                        .map(check_hash)
                        .collect::<ExamResult<Vec<_>>>()?;
                    let mut rows = IndexedRows::new();
                    for row in e.obligations.into_iter().filter(|r| r.required) {
                        if let Some(i) = row.check {
                            let evidence = rows
                                .entry((
                                    row.criterion,
                                    row.target,
                                    hashes.get(i).ok_or_else(|| invalid("/checks"))?.clone(),
                                ))
                                .or_insert_with(|| Some(Vec::new()));
                            if row.outcome != Outcome::Pass || row.evidence.is_empty() {
                                *evidence = None;
                            } else if let Some(pins) = evidence {
                                pins.extend(row.evidence);
                            }
                        }
                    }
                    Some(IndexedExam {
                        policy: e.policy,
                        profile: e.profile,
                        rows,
                    })
                } else {
                    None
                };
                slot.insert(indexed);
            } else if rr.format == p::Run::FORMAT {
                let std::collections::btree_map::Entry::Vacant(slot) = attempts.entry(citation(rr))
                else {
                    continue;
                };
                let record = cache.record(rr, &ViewId::Delivery, set, limits)?;
                let p::Record::Run(run) = record.as_ref() else {
                    return Err(invalid("/support"));
                };
                let (view, inputs) = input_set(views, &rr.key)?;
                let entries = cache.inventory(&run.inputs, Some(view), inputs, limits)?;
                let lock_key = current_run_lock(
                    (&rr.key, run),
                    (d, plan),
                    current.as_ref(),
                    &entries,
                    views,
                    cache,
                    limits,
                )?;
                slot.insert((record, entries, lock_key));
            }
        }
    }
    for c in &plan.criteria {
        let result = d.results.get(&c.id).ok_or_else(|| invalid("/results"))?;
        if result.status != p::Status::AcceptedOnEvidence {
            continue;
        }
        let mut unique = BTreeSet::new();
        let exams: Vec<_> = result
            .support
            .iter()
            .filter(|r| r.format == FORMAT)
            .filter(|r| unique.insert(citation(r)))
            .map(|r| {
                Ok((
                    r,
                    cache
                        .exams
                        .get(&citation(r))
                        .ok_or_else(|| invalid("/support"))?,
                ))
            })
            .collect::<ExamResult<_>>()?;
        unique.clear();
        let runs: Vec<_> = result
            .support
            .iter()
            .filter(|r| r.format == p::Run::FORMAT)
            .filter(|r| unique.insert(citation(r)))
            .map(|r| {
                Ok((
                    r,
                    attempts
                        .get(&citation(r))
                        .ok_or_else(|| invalid("/support"))?,
                ))
            })
            .collect::<ExamResult<_>>()?;
        if c.checks.is_empty() {
            out.row(
                &c.id,
                c.subject.as_str(),
                Outcome::Unknown,
                "no frozen criterion check",
                vec![],
            );
        }
        for check in &c.checks {
            for target in targets(c) {
                let mut matched = false;
                for (rr, (record, entries, lock_key)) in &runs {
                    let p::Record::Run(run) = record.as_ref() else {
                        return Err(invalid("/support"));
                    };
                    cache.nodes = cache
                        .nodes
                        .checked_sub(1 + exams.len())
                        .ok_or_else(|| Refusal::new(Code::Limit, None, "/support"))?;
                    if matches!(&c.claim, p::Claim::Technical(_)) && run.target != target {
                        continue;
                    }
                    let Some(frozen) = selected_check(c, check, run, entries) else {
                        continue;
                    };
                    if snapshot.get(&frozen.subject.key) != Some(&frozen.subject) {
                        continue;
                    }
                    matched = true;
                    let index = (c.id.clone(), target.to_owned(), check_hash(&frozen)?);
                    let mut supported = run.outcome == p::Outcome::Completed
                        && lock_key.as_ref().is_some_and(|key| {
                            verifier_inputs_current(c, plan, run, key, entries, &snapshot)
                        })
                        && !exams.is_empty();
                    for (_, exam) in &exams {
                        let Some(pins) = exam
                            .as_ref()
                            .filter(|e| {
                                e.policy.as_ref() == Some(&check.policy)
                                    && e.profile
                                        .as_ref()
                                        .is_none_or(|prof| prof == &plan.context.profile)
                            })
                            .and_then(|e| e.rows.get(&index))
                            .and_then(Option::as_ref)
                        else {
                            supported = false;
                            break;
                        };
                        cache.nodes = cache
                            .nodes
                            .checked_sub(pins.len())
                            .ok_or_else(|| Refusal::new(Code::Limit, None, "/support/evidence"))?;
                        // Protocol has bound the decision snapshot and this run's
                        // inputs. Other delivery originals need a matching audit row.
                        supported &= pins.iter().all(|pin| {
                            if let Some(bound) = snapshot.get(&pin.key) {
                                bound == pin
                            } else if let Some(bound) = entries.get(&pin.key) {
                                bound == pin
                            } else {
                                members.get(&pin.key).is_some_and(|(b, status)| {
                                    *b == pin && *status == critx_wire::BodyStatus::Match
                                })
                            }
                        });
                    }
                    let i = out.check_index(frozen);
                    out.row(
                        &c.id,
                        target,
                        if supported {
                            Outcome::Pass
                        } else {
                            Outcome::Unknown
                        },
                        if supported {
                            "cited criterion support"
                        } else {
                            "no current positive criterion support"
                        },
                        std::iter::once(raw(rr))
                            .chain(exams.iter().map(|(r, _)| raw(r)))
                            .collect(),
                    );
                    out.obligations
                        .last_mut()
                        .ok_or_else(|| invalid("/obligations"))?
                        .check = Some(i);
                }
                if !matched {
                    out.row(
                        &c.id,
                        target,
                        Outcome::Unknown,
                        format!("no judged selection for check {}", check.id),
                        vec![],
                    );
                }
            }
        }
    }
    Ok(examined)
}
pub(crate) fn attempt_id(run: &p::Run) -> (&str, &str) {
    (&run.work_id, &run.id)
}
#[expect(
    clippy::too_many_lines,
    reason = "baseline site (ci/lint-sites.toml): reconciles planned cells and all recorded attempts in one ordered census."
)]
pub(crate) fn runs(
    mut runs: Vec<(&RecordRef, Box<p::Run>)>,
    views: &BindingViews<'_>,
    limits: &Limits,
    cache: &mut SupportCache,
    predicates: &BTreeMap<Key, (Outcome, std::ops::Range<usize>)>,
    preset: Option<&str>,
    out: &mut Examination,
) -> ExamResult<()> {
    out.reader("critx-protocol");
    runs.sort_by(|(a, _), (b, _)| a.key.cmp(&b.key));
    let mut attempts = BTreeSet::new();
    let mut groups = BTreeMap::<Vec<u8>, Vec<(Bytes, Outcome, String)>>::new();
    let mut members = BTreeMap::<(critx_wire::Sha256Hex, String), Vec<(Bytes, Outcome)>>::new();
    let mut expected_cells = BTreeSet::new();
    let mut observed_cells: BTreeMap<String, Vec<(Bytes, Outcome)>> = BTreeMap::new();
    let mut planned = BTreeSet::new();
    let mut covered = BTreeSet::new();
    let mut emitted = BTreeSet::new();
    for (r, run) in &runs {
        if !attempts.insert(attempt_id(run)) {
            return Err(Refusal::new(
                Code::InvalidRelationship,
                Some(r.key.clone()),
                "/id",
            ));
        }
        let sel = run.selection.as_ref();
        let view = ViewId::Attempt(r.key.clone());
        let (input_view, inputs) = input_set(views, &r.key)?;
        let entries = cache.inventory(&run.inputs, Some(input_view), inputs, limits)?;
        let mut predicate = predicates.get(&r.key).map_or(Outcome::Unknown, |v| v.0);
        let mut anchored = false;
        if let Some(plan_ref) = &run.plan {
            let plan_view = views.sets.get(&view).ok_or_else(|| invalid("/plan"))?;
            let record = cache.record(plan_ref, &view, plan_view, limits)?;
            let p::Record::Plan(plan) = record.as_ref() else {
                return Err(invalid("/plan"));
            };
            out.profile = Some(plan.context.profile.clone());
            for cell in plan.cells.iter().flatten() {
                cache.nodes = cache
                    .nodes
                    .checked_sub(1)
                    .ok_or_else(|| Refusal::new(Code::Limit, Some(r.key.clone()), "/cells"))?;
                expected_cells.insert(cell.id.clone());
                if run.cell_id.as_deref() == Some(&cell.id)
                    && sel.is_none_or(|s| s.features != cell.features)
                {
                    predicate = Outcome::Unknown;
                }
            }
            for c in &plan.criteria {
                if c.checks.is_empty()
                    && emitted.insert((c.id.clone(), None, c.subject.to_string()))
                {
                    out.row(
                        &c.id,
                        c.subject.as_str(),
                        Outcome::Unknown,
                        "no frozen criterion check",
                        vec![],
                    );
                }
                for check in &c.checks {
                    for target in targets(c) {
                        cache.nodes = cache.nodes.checked_sub(1).ok_or_else(|| {
                            Refusal::new(Code::Limit, Some(r.key.clone()), "/checks")
                        })?;
                        let obligation = (c.id.clone(), check.id.clone(), target.to_owned());
                        planned.insert(obligation.clone());
                        if matches!(&c.claim, p::Claim::Technical(_)) && target != run.target {
                            continue;
                        }
                        let Some(frozen) = selected_check(c, check, run, &entries) else {
                            continue;
                        };
                        covered.insert(obligation);
                        let i = out.check_index(frozen);
                        let evaluated = preset == Some(check.predicate.as_str())
                            && predicates.contains_key(&r.key)
                            && (!matches!(preset, Some("no-error-findings" | "lint-ratchet"))
                                || sel
                                    .and_then(|s| s.scan_subjects.as_ref())
                                    .is_some_and(|keys| keys.contains(&c.subject)))
                            && !matches!(&c.claim,p::Claim::Technical(t) if matches!(t.strength,p::Strength::V4|p::Strength::V5));
                        anchored |= evaluated;
                        if evaluated || emitted.insert((c.id.clone(), Some(i), target.to_owned())) {
                            let status = if evaluated {
                                predicate
                            } else {
                                Outcome::Unknown
                            };
                            out.row(&c.id,target,status,if evaluated{"compared_report_predicate"}else{"stage receipt alone cannot establish the selected pass predicate; report reader required"},vec![raw(r),raw(&run.inputs)]);
                            out.obligations
                                .last_mut()
                                .ok_or_else(|| invalid("/obligations"))?
                                .check = Some(i);
                        }
                        if out.policy.as_ref().is_none_or(|p| p == &check.policy) {
                            out.policy = Some(check.policy.clone());
                        } else {
                            return Err(Refusal::new(
                                Code::InvalidRelationship,
                                Some(check.policy.key.clone()),
                                "/policy",
                            ));
                        }
                    }
                }
            }
        } else if let Some(ctx) = &run.context {
            out.profile = Some(ctx.profile.clone());
        }
        if let Some(cell) = &run.cell_id {
            observed_cells.entry(cell.clone()).or_default().push((
                raw(r),
                if anchored {
                    predicate
                } else {
                    Outcome::Unknown
                },
            ));
        }
        let receipt = run.tool_receipt.as_ref();
        let status = match (run.outcome, receipt.map(|t| &t.termination)) {
            (p::Outcome::Failed, _) => Outcome::Fail,
            (p::Outcome::Completed, Some(p::Termination::Code(0)))
                if receipt.is_some_and(|t| {
                    t.omissions.is_empty()
                        && sel.is_some_and(|sel| {
                            sel.required_outputs
                                .iter()
                                .all(|o| t.outputs.get(o).is_some_and(|keys| !keys.is_empty()))
                        })
                }) =>
            {
                Outcome::Pass
            }
            (p::Outcome::Completed, Some(p::Termination::Code(n))) if *n != 0 => Outcome::Fail,
            _ => Outcome::Unknown,
        };
        let target = run.cell_id.as_deref().unwrap_or(&run.target);
        let context = if let Some(plan) = &run.plan {
            Basis::Plan(plan.clone())
        } else {
            Basis::Context(run.context.clone().ok_or_else(|| invalid("/context"))?)
        };
        if out.basis != Basis::Standalone && out.basis != context {
            return Err(Refusal::new(
                Code::InvalidRelationship,
                Some(r.key.clone()),
                "/basis",
            ));
        }
        out.basis = context;
        // Equivalent input bindings group together even if inventory whitespace differs.
        let inputs_id = match cache.input_identities.entry(citation(&run.inputs)) {
            std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
            std::collections::btree_map::Entry::Vacant(o) => o.insert(critx_wire::sha256_hex(
                &critx_wire::canonical_json_bytes(entries.as_ref())?,
            )),
        };
        let identity = critx_wire::canonical_json_bytes(&(
            &run.work_id,
            &run.activity,
            &run.role,
            &run.cell_id,
            &run.stage_id,
            &run.target,
            &run.observed_commits,
            sel,
            inputs_id,
            receipt.map(|t| (&t.tool, &t.argv, &t.configuration)),
        ))?;
        if let Some((_, range)) = predicates.get(&r.key) {
            let id = critx_wire::sha256_hex(&identity);
            for row in out
                .obligations
                .get(range.clone())
                .ok_or_else(|| invalid("/obligations"))?
                .iter()
                .filter(|o| o.criterion == "test-member")
            {
                members
                    .entry((id.clone(), row.target.clone()))
                    .or_default()
                    .push((raw(r), row.outcome));
            }
        }
        groups
            .entry(identity)
            .or_default()
            .push((raw(r), status, target.to_owned()));
        out.row(
            "recorded-attempt",
            &run.id,
            status,
            format!(
                "{}; recorded termination {}, not test-member evidence",
                serde_json::json!(run.outcome),
                serde_json::json!(receipt.map(|t| &t.termination))
            ),
            vec![raw(r), raw(&run.inputs)],
        );
    }
    for ((_, member), attempts) in members {
        if attempts.iter().any(|a| a.1 == Outcome::Fail)
            && attempts.iter().any(|a| a.1 == Outcome::Pass)
        {
            out.row(
                "test-member-attempts",
                &member,
                Outcome::Fail,
                "divergent",
                attempts.into_iter().map(|a| a.0).collect(),
            );
        }
    }
    for (criterion, check, target) in planned.difference(&covered) {
        out.row(
            criterion,
            target,
            Outcome::Unknown,
            format!("no selected run for check {check}"),
            vec![],
        );
    }
    for id in expected_cells {
        out.expected.push(Expected {
            id: id.clone(),
            binding: None,
        });
        if let Some(attempts) = observed_cells.get(&id) {
            let status = if attempts.iter().any(|(_, o)| *o == Outcome::Fail) {
                Outcome::Fail
            } else if attempts.iter().all(|(_, o)| *o == Outcome::Pass) {
                Outcome::Pass
            } else {
                Outcome::Unknown
            };
            out.row(
                "planned-cell",
                &id,
                status,
                "selected_attempt_predicates",
                attempts.iter().map(|(b, _)| b.clone()).collect(),
            );
        } else {
            out.row(
                "planned-cell",
                &id,
                Outcome::Unknown,
                "no selected run",
                vec![],
            );
        }
    }
    for (id, rows) in groups {
        let failed = rows.iter().any(|(_, s, _)| *s == Outcome::Fail);
        let passed = rows.iter().any(|(_, s, _)| *s == Outcome::Pass);
        let unknown = rows.iter().any(|(_, s, _)| *s == Outcome::Unknown);
        let o = if failed {
            Outcome::Fail
        } else if unknown || !passed {
            Outcome::Unknown
        } else {
            Outcome::Pass
        };
        let reason = if failed && passed {
            "divergent"
        } else if failed {
            "recorded failure"
        } else if o == Outcome::Pass {
            "recorded completion on these inputs only"
        } else {
            "incomplete"
        };
        out.row(
            "recorded-stage",
            &rows.first().ok_or_else(|| invalid("/runs"))?.2,
            o,
            format!("{reason}; verifier inputs {}", critx_wire::sha256_hex(&id)),
            rows.iter().map(|(b, _, _)| b.clone()).collect(),
        );
    }
    Ok(())
}

#[cfg(test)]
#[test]
#[expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
fn support_projections_share_one_allowance_and_rebind_each_view() {
    let plan = include_bytes!("../tests/fixtures/lifecycle/plan.json");
    let run = include_bytes!("../tests/fixtures/lifecycle/run.json");
    let inv = include_bytes!("../tests/fixtures/lifecycle/inputs.json");
    let l = Limits::default();
    let originals = [
        ("plan", plan.as_slice()),
        ("run", run.as_slice()),
        ("inputs", inv.as_slice()),
    ]
    .map(|(key, bytes)| SealedArtifact { key, bytes });
    let set = ArtifactSet::new(&originals, l.artifacts).unwrap();
    let mut c = SupportCache::new(&l);
    for (i, id) in [
        p::Plan::FORMAT,
        p::Run::FORMAT,
        critx_wire::INVENTORY_FORMAT,
    ]
    .into_iter()
    .enumerate()
    {
        let a = &originals[i];
        let r = reference(&Bytes::of(Key::parse(a.key).unwrap(), a.bytes), id);
        let get = |c: &mut SupportCache, s: &ArtifactSet<'_>| -> ExamResult<()> {
            if i == 2 {
                c.inventory(&r, Some(&ViewId::Delivery), s, &l)?;
            } else {
                c.record(&r, &ViewId::Delivery, s, &l)?;
            }
            Ok(())
        };
        let start = c.nodes;
        get(&mut c, &set).unwrap();
        assert!(c.nodes < start);
        let left = c.nodes;
        c.nodes = 0;
        get(&mut c, &set).unwrap();
        let empty = ArtifactSet::new(&[], l.artifacts).unwrap();
        let other = ViewId::Attempt(r.key.clone());
        let missing = if i == 2 {
            c.inventory(&r, Some(&other), &empty, &l).map(|_| ())
        } else {
            c.record(&r, &other, &empty, &l).map(|_| ())
        };
        assert_eq!(missing.unwrap_err().code, Code::MissingArtifact);
        let mut fresh = SupportCache::default();
        assert_eq!(get(&mut fresh, &set).unwrap_err().code, Code::Limit);
        c.nodes = left;
    }
}

#[cfg(test)]
#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
fn revising_a_record_does_not_make_another_attempt() {
    let p::Record::Run(run) = p::decode(
        p::Run::FORMAT,
        include_bytes!("../tests/fixtures/lifecycle/run.json"),
        &Limits::default(),
    )
    .unwrap() else {
        unreachable!()
    };
    let mut next = run.clone();
    next.revision = 2.try_into().unwrap();
    assert_eq!(attempt_id(&run), attempt_id(&next));
    next.id.push_str("-retry");
    assert_ne!(attempt_id(&run), attempt_id(&next));
}

#[cfg(test)]
#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
fn repeated_decision_support_binds_once_and_spends_its_allowance() {
    let limits = Limits::default();
    let mut run = include_bytes!("../tests/fixtures/lifecycle/run.json").to_vec();
    run.resize(256 * 1024, b' ');
    let inputs = include_bytes!("../tests/fixtures/lifecycle/inputs.json");
    let originals = [
        (
            "plan.json",
            include_bytes!("../tests/fixtures/lifecycle/plan.json").as_slice(),
        ),
        (
            "snapshot.json",
            include_bytes!("../tests/fixtures/lifecycle/snapshot.json").as_slice(),
        ),
        ("run.json", run.as_slice()),
        ("inputs.json", inputs.as_slice()),
    ]
    .map(|(key, bytes)| SealedArtifact { key, bytes });
    let rr = reference(
        &Bytes::of(Key::parse("run.json").unwrap(), &run),
        p::Run::FORMAT,
    );
    let mut views = BindingViews::default();
    for id in [ViewId::Delivery, ViewId::Attempt(rr.key.clone())] {
        views
            .sets
            .insert(id, ArtifactSet::new(&originals, limits.artifacts).unwrap());
    }
    let p::Record::Decision(mut decision) = p::decode(
        p::Decision::FORMAT,
        include_bytes!("../tests/fixtures/lifecycle/decision.json"),
        &limits,
    )
    .unwrap() else {
        unreachable!()
    };
    let n = 300_000;
    decision.results.get_mut("AC-1").unwrap().support = vec![rr.clone(); n];
    let mut cache = SupportCache::new(&limits);
    let mut out = Examination::new(Purpose::Validate);
    decision_support(
        &decision,
        &views,
        &Members::new(),
        &limits,
        &mut cache,
        &mut out,
    )
    .unwrap();
    // Delivery plan, snapshot and run, plus the attempt's input inventory.
    assert_eq!(cache.binds, 4);
    cache.nodes = n - 1;
    let err = decision_support(
        &decision,
        &views,
        &Members::new(),
        &limits,
        &mut cache,
        &mut out,
    )
    .unwrap_err();
    assert_eq!((err.code, err.pointer.as_str()), (Code::Limit, "/support"));
    assert_eq!(cache.binds, 4);
    // The census still binds the plan in the attempt view, but reuses both projections.
    let record = cache
        .record(
            &rr,
            &ViewId::Delivery,
            examine::delivery(&views).unwrap(),
            &limits,
        )
        .unwrap();
    let p::Record::Run(head) = record.as_ref() else {
        unreachable!()
    };
    cache.nodes = 2; // one cell and one check, no allowance for a new projection
    runs(
        vec![(&rr, head.clone())],
        &views,
        &limits,
        &mut cache,
        &BTreeMap::new(),
        None,
        &mut Examination::new(Purpose::Test),
    )
    .unwrap();
    assert_eq!((cache.nodes, cache.binds), (0, 5));

    // Even though the projections are warm, each provider walk has a byte cost.
    cache.provider_bytes = rr.byte_len + inputs.len() as u64 + decision.plan.byte_len - 1;
    let e = cache.validate(&rr, &views, &limits).unwrap_err();
    assert_eq!(
        (e.code, e.key, e.pointer.as_str()),
        (
            Code::Limit,
            Some(rr.key),
            "/limits/artifacts/max_total_bytes"
        )
    );
}

#[cfg(test)]
#[test]
#[expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
fn malformed_support_names_the_record_and_field() {
    let limits = Limits::default();
    for (format, json) in [
        (
            p::Plan::FORMAT,
            include_bytes!("../tests/fixtures/lifecycle/plan.json").as_slice(),
        ),
        (
            p::Run::FORMAT,
            include_bytes!("../tests/fixtures/lifecycle/run.json").as_slice(),
        ),
    ] {
        let mut value: serde_json::Value = serde_json::from_slice(json).unwrap();
        value["work_id"] = serde_json::json!([]);
        let bytes = serde_json::to_vec(&value).unwrap();
        let set = ArtifactSet::new(
            &[SealedArtifact {
                key: "cited",
                bytes: &bytes,
            }],
            limits.artifacts,
        )
        .unwrap();
        let rr = reference(&Bytes::of(Key::parse("cited").unwrap(), &bytes), format);
        let e = SupportCache::new(&limits)
            .record(&rr, &ViewId::Delivery, &set, &limits)
            .unwrap_err();
        assert_eq!(
            (e.code, e.key, e.pointer.as_str()),
            (Code::MalformedInput, Some(rr.key), "/work_id")
        );
    }
}
