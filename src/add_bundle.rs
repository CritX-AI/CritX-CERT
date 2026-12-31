//! Examine one Assurance-Driven Design handoff against the selected delivery.
//! Implements: AC-13-1. Only inventory matches can supply an original.
use crate::{
    ArtifactSet, BindingViews, Bytes, Code, ExamResult, Examination, GsnSelection, Key, Limits,
    Outcome, Purpose, RecordRef, Refusal, Selection, ViewId, assurance_case, assurance_set,
    examine::{invalid, reason},
    kernels::{combine, reconcile},
    raw,
};
use critx_protocol::{
    Record, Verdict,
    add::{AddBundle, AddGateStatus},
    repo_graph::{self, GraphOverlay, RepoGraph},
    review,
};
use critx_wire::{BodyStatus, Sha256Hex, parse_bounded_json_with_budget};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fmt::Write};

mod capture;

/// Message captures and observation sources have separate per-manifest bounds.
/// `max_raw_bytes` covers all reconstructions in one examination, including Pi JSONL.
pub(crate) fn limits() -> Value {
    json!({
        "max_bundle_bytes": critx_protocol::add::MAX_ADD_BUNDLE_BYTES,
        "max_graph_bytes": repo_graph::MAX_REPO_GRAPH_BYTES,
        "max_overlay_bytes": repo_graph::MAX_GRAPH_OVERLAY_BYTES,
        "max_range_bytes": critx_protocol::span::MAX_RANGE_BYTES,
        "max_range_work": critx_protocol::span::MAX_RANGE_WORK,
        "max_manifest_bytes": capture::MAX_MANIFEST_BYTES,
        "max_messages": capture::MAX_MESSAGES,
        "max_capture_bytes": capture::MAX_CAPTURE_BYTES,
        "max_capture_chunks": capture::MAX_CAPTURE_CHUNKS,
        "max_observation_bytes": capture::MAX_OBSERVATION_BYTES,
        "max_chunk_bytes": crate::kernels::MAX_CHUNK_BYTES,
        "max_raw_bytes": capture::MAX_RECONSTRUCTED_BYTES
    })
}

pub(crate) fn selected(purpose: Purpose, reader: &str) -> bool {
    reader == FORMAT
        && matches!(
            purpose,
            Purpose::Analyze | Purpose::Verify | Purpose::Validate
        )
}

/// Explicit reader for the shared handoff contract.
pub const FORMAT: &str = critx_protocol::add::ADD_BUNDLE_FORMAT;
const CHALLENGE: &str = "CX-ADD-CHALLENGE";
const CLAIM: &str = "CX-ADD-CLAIM-FIRST";
const IMPACT: &str = "CX-ADD-GRAPH-IMPACT";
const RULES: [&str; 6] = [
    "CX-ADD-BUNDLE-GATE",
    CHALLENGE,
    CLAIM,
    IMPACT,
    "CX-ADD-SEPARATION",
    "CX-ADD-TRANSFORM",
];

type Members<'a> = BTreeMap<&'a Key, (&'a Bytes, BodyStatus)>;

fn passes(bundle: &AddBundle, rule: &str) -> bool {
    bundle
        .gates
        .iter()
        .any(|g| g.rule_id == rule && g.status == AddGateStatus::Pass)
}

// Legacy review and infrastructure readers parse again after budget measurement.
// ADD, graph and overlay readers expose their remaining allowance directly.
fn protocol_json(body: &[u8], limits: &Limits, nodes: &mut usize) -> ExamResult<Value> {
    let before = *nodes;
    let value = parse_bounded_json_with_budget(body, limits.json, nodes)?;
    *nodes = nodes
        .checked_sub(before - *nodes)
        .ok_or_else(|| Refusal::limit("json/max_nodes", None, "/handoff"))?;
    Ok(value)
}

pub(crate) fn decode(body: &[u8], limits: &Limits, nodes: &mut usize) -> ExamResult<AddBundle> {
    let bundle = AddBundle::decode_with_budget(body, limits, nodes)?;
    canonical(body, &bundle)?;
    Ok(bundle)
}

fn canonical(body: &[u8], record: &impl serde::Serialize) -> ExamResult<()> {
    if critx_wire::canonical_json_bytes(record)? != body {
        return Err(invalid("/canonical"));
    }
    Ok(())
}

struct Check {
    outcome: Outcome,
    reason: String,
}

impl Check {
    fn test(ok: bool, reason: impl Into<String>) -> Self {
        Self {
            outcome: if ok { Outcome::Pass } else { Outcome::Fail },
            reason: reason.into(),
        }
    }

    fn result(result: ExamResult<Self>, limits: &Limits) -> ExamResult<Self> {
        match result {
            Ok(check) => Ok(check),
            Err(error) if error.code == Code::Limit => Err(error),
            Err(error) => Ok(Self {
                outcome: if error.code == Code::MissingArtifact {
                    Outcome::Unknown
                } else {
                    Outcome::Fail
                },
                reason: reason(error, limits),
            }),
        }
    }
}

fn status(members: &Members<'_>, expected: &Bytes) -> BodyStatus {
    match members.get(&expected.key) {
        Some((actual, _)) if **actual != *expected => BodyStatus::BindingMismatch,
        Some((_, found)) => *found,
        None => BodyStatus::MissingBody,
    }
}

fn outcome(status: BodyStatus) -> Outcome {
    match status {
        BodyStatus::Match => Outcome::Pass,
        BodyStatus::MissingBody => Outcome::Unknown,
        BodyStatus::BindingMismatch => Outcome::Fail,
    }
}

fn binding_status(members: &Members<'_>, expected: &Bytes) -> Outcome {
    outcome(status(members, expected))
}

struct Originals<'a> {
    set: &'a ArtifactSet<'a>,
    members: &'a Members<'a>,
    limits: Limits,
    nodes: &'a mut usize,
}

impl<'a> Originals<'a> {
    fn body(&self, pin: &Bytes) -> ExamResult<&'a [u8]> {
        let code = match binding_status(self.members, pin) {
            Outcome::Pass => return Ok(self.set.get(&pin.key)?),
            Outcome::Fail => Code::BindingMismatch,
            _ => Code::MissingArtifact,
        };
        Err(Refusal::new(code, Some(pin.key.clone()), "/inventory"))
    }

    fn charge(&mut self, pin: &Bytes, passes: u64) -> ExamResult<()> {
        let left = &mut self.limits.artifacts.max_total_bytes;
        let overflow = || {
            Refusal::limit(
                "artifacts/max_total_bytes",
                Some(pin.key.clone()),
                "/handoff",
            )
        };
        let cost = pin.byte_len.checked_mul(passes).ok_or_else(overflow)?;
        *left = left.checked_sub(cost).ok_or_else(overflow)?;
        Ok(())
    }

    fn record<T: serde::Serialize>(
        &mut self,
        reference: &RecordRef,
        read: fn(&[u8], &Limits, &mut usize) -> ExamResult<T>,
    ) -> ExamResult<Option<T>> {
        let pin = raw(reference);
        if status(self.members, &pin) != BodyStatus::Match {
            return Ok(None);
        }
        let body = self.body(&pin)?;
        self.charge(&pin, 1)?;
        let at = |mut e: Refusal| {
            e.key = Some(pin.key.clone());
            e
        };
        let record = read(body, &self.limits, self.nodes).map_err(at)?;
        canonical(body, &record).map_err(at)?;
        Ok(Some(record))
    }

    fn protocol_body(&mut self, pin: &Bytes) -> ExamResult<&'a [u8]> {
        let body = self.body(pin)?;
        self.charge(pin, 2)?;
        protocol_json(body, &self.limits, self.nodes).map_err(|mut error| {
            error.key = Some(pin.key.clone());
            error
        })?;
        Ok(body)
    }

    fn bindings(&mut self, expected: &[Bytes], infra: Option<&RecordRef>) -> ExamResult<Check> {
        let members = self.members;
        let mut missing = 0;
        let mut mismatched = 0;
        for (_, status) in members.values() {
            match status {
                BodyStatus::Match => {}
                BodyStatus::MissingBody => missing += 1,
                BodyStatus::BindingMismatch => mismatched += 1,
            }
        }
        // Bodies are counted once above. Reconcile each independent declaration
        // with its inventory row even if the body itself is unavailable.
        let mut compare = |pin: &Bytes| match members.get(&pin.key) {
            None => missing += 1,
            Some((actual, _)) if **actual != *pin => mismatched += 1,
            _ => {}
        };
        for pin in expected {
            compare(pin);
        }
        if let Some(infra) = infra {
            let pin = raw(infra);
            if binding_status(members, &pin) == Outcome::Pass {
                let limits = self.limits;
                let entries = critx_wire::read_inventory(self.protocol_body(&pin)?, &limits)?;
                if entries.is_empty() {
                    return Err(invalid("/infra_inventory/entries"));
                }
                let parent = pin.key.as_str().rsplit_once('/');
                for mut entry in entries {
                    if let Some((dir, _)) = parent {
                        entry.key = Key::parse(&format!("{dir}/{}", entry.key))?;
                    }
                    compare(&entry);
                }
            }
        }
        Ok(Check {
            outcome: if mismatched > 0 {
                Outcome::Fail
            } else if missing > 0 {
                Outcome::Unknown
            } else {
                Outcome::Pass
            },
            reason: format!(
                "{} delivery members, {missing} missing, {mismatched} mismatched",
                members.len()
            ),
        })
    }

    fn json(&mut self, pin: &Bytes) -> ExamResult<Value> {
        let body = self.body(pin)?;
        self.charge(pin, 1)?;
        parse_bounded_json_with_budget(body, self.limits.json, self.nodes).map_err(|error| {
            let mut error = Refusal::from(error);
            error.key = Some(pin.key.clone());
            error
        })
    }

    fn policy(&mut self, bundle: &AddBundle) -> ExamResult<Check> {
        let lock = self.json(&bundle.guidelines_lock)?;
        let version = lock.get("version").and_then(Value::as_str);
        let commit = lock.get("commit").and_then(Value::as_str);
        let valid = version == Some(&bundle.policy_version)
            && commit.is_some_and(|s| {
                matches!(s.len(), 40 | 64) && s.bytes().all(|c| c.is_ascii_hexdigit())
            })
            && ["policy_sha256", "inventory_sha256"].iter().all(|k| {
                lock.get(k)
                    .and_then(Value::as_str)
                    .is_some_and(|s| Sha256Hex::parse(s).is_ok())
            });
        Ok(Check::test(
            valid,
            format!(
                "Guidelines {} version, commit and SHA-256 pins",
                bundle.policy_version
            ),
        ))
    }

    fn review(
        &mut self,
        reference: &RecordRef,
        scope: &ReviewScope<'_>,
        witnesses: &ArtifactSet<'_>,
    ) -> ExamResult<Judgment> {
        let body = self.protocol_body(&raw(reference))?;
        if reference.format == review::FORMAT {
            let saved = review::decode(body, &self.limits)?;
            return self.saved_review(&saved, scope, witnesses);
        }
        let Record::CriticVerdict(verdict) =
            critx_protocol::decode(&reference.format, body, &self.limits)?
        else {
            return Err(invalid("/reviews"));
        };
        if verdict.verdict != Verdict::Approve {
            return Ok(Judgment::Objection);
        }
        // The verdict cannot introduce its own subject. Its plan must already
        // be an original in the handoff, independently of the review list.
        let plan = raw(&verdict.plan);
        if scope.gates.get(&plan.key).copied() != Some(&plan) {
            return Ok(Judgment::NoApproval);
        }
        // ADD is flat. Let Protocol check the exact plan, work, completed
        // critic run, input inventory and recorded answer in that delivery.
        for pin in [&plan, &raw(&verdict.critic_run)] {
            self.protocol_body(pin)?;
        }
        // Each critic builds three independent indices over the flat inventory.
        *self.nodes = self
            .nodes
            .checked_sub(scope.matched.len().saturating_mul(3))
            .ok_or_else(|| Refusal::new(Code::Limit, None, "/reviews"))?;
        let mut available = scope.matched.clone();
        for &(key, bytes) in critx_protocol::BUILTIN_PROFILES {
            if !self.members.contains_key(&Key::parse(key)?) {
                available.push(crate::SealedArtifact { key, bytes });
            }
        }
        let mut views = BindingViews::default();
        for view in [
            ViewId::Delivery,
            ViewId::Baseline(plan.key.clone()),
            ViewId::Attempt(verdict.critic_run.key.clone()),
        ] {
            views
                .sets
                .insert(view, ArtifactSet::new(&available, scope.limits.artifacts)?);
        }
        let mut limits = self.limits;
        limits.json.max_nodes = *self.nodes;
        critx_protocol::validate(
            &reference.format,
            (ViewId::Delivery, &reference.key),
            &views,
            &limits,
        )?;
        Ok(Judgment::Approval)
    }

    fn saved_review(
        &mut self,
        saved: &review::Review,
        scope: &ReviewScope<'_>,
        witnesses: &ArtifactSet<'_>,
    ) -> ExamResult<Judgment> {
        // Acceptance acknowledges a finding. Only the protocol's disposition
        // traversal and checked edit witnesses can establish closure.
        let candidates: std::collections::BTreeSet<_> = saved
            .dispositions
            .iter()
            .filter(|d| {
                !matches!(
                    d.action,
                    review::Action::Accept | review::Action::Defer { .. }
                )
            })
            .map(|d| d.remark.as_str())
            .collect();
        let blocking = saved
            .remarks
            .iter()
            .filter(|m| m.severity == review::Severity::Blocking);
        if blocking
            .clone()
            .any(|m| !candidates.contains(m.id.as_str()))
        {
            return Ok(Judgment::Blocked);
        }
        // Select only units anchored to a current handoff original. This
        // checks the cited unit, without inferring a required population.
        let subjects: BTreeMap<_, _> = saved
            .subjects
            .iter()
            .filter(|s| scope.subjects.get(&s.original.key) == Some(&s.original))
            .map(|s| (&s.path, &s.original))
            .collect();
        let selected = review::Requirements {
            units: saved
                .units
                .iter()
                .filter(|u| subjects.get(&u.subject).copied() == Some(&u.anchor.revision))
                .cloned()
                .map(Into::into)
                .collect(),
        };
        let clean = !saved.judgements.is_empty()
            && saved
                .judgements
                .iter()
                .all(|j| j.verdict == review::Verdict::Clean);
        let has_blockers = blocking.clone().next().is_some();
        if !has_blockers && (!clean || selected.units.is_empty()) {
            return Ok(Judgment::NoApproval);
        }
        // The coverage reader parses each distinct origin inventory once.
        let mut sources = std::collections::BTreeSet::new();
        for origin in &saved.origins {
            if sources.insert(&origin.source.key) {
                self.protocol_body(&raw(&origin.source))?;
            }
        }
        let budget = usize::try_from(self.limits.artifacts.max_total_bytes).unwrap_or(usize::MAX);
        let coverage = review::check_with_budget(saved, witnesses, &selected, budget)?;
        if has_blockers && !Self::blockers_closed(saved, &coverage) {
            return Ok(Judgment::Blocked);
        }
        if !clean || coverage.current.is_empty() {
            return Ok(Judgment::NoApproval);
        }
        // Protocol checks the actor and origin inventory for each current
        // judgment. Bind any cited delegation records in the same delivery.
        let origins: BTreeMap<_, _> = saved.origins.iter().map(|o| (o.id.as_str(), o)).collect();
        for (_, origin) in coverage.current.keys() {
            if let Some(agent) = origins.get(origin).and_then(|o| o.agent.as_ref()) {
                for pin in agent.run.iter().chain(&agent.route_receipt) {
                    self.body(&raw(pin))?;
                }
            }
        }
        Ok(Judgment::Approval)
    }

    fn blockers_closed(saved: &review::Review, coverage: &review::Coverage<'_>) -> bool {
        let closed = review::closed_remarks(coverage, |a, b| {
            a.text == b.text
                && a.kind == b.kind
                && a.criterion == b.criterion
                && a.anchor == b.anchor
        });
        let roots = crate::analysis::disposition_roots(saved);
        let mut by_remark = BTreeMap::new();
        for d in &saved.dispositions {
            by_remark.entry(d.remark.as_str()).or_insert(d);
        }
        saved
            .remarks
            .iter()
            .filter(|m| m.severity == review::Severity::Blocking)
            .all(|m| {
                if !closed.contains(m.id.as_str()) {
                    return false;
                }
                let rejection = by_remark
                    .get(m.id.as_str())
                    .copied()
                    .and_then(|d| roots.get(d.id.as_str()).copied())
                    .filter(|d| matches!(d.action, review::Action::Reject { .. }));
                rejection.is_none_or(|d| {
                    saved
                        .origins
                        .iter()
                        .any(|o| o.id == m.origin && o.actor == d.actor)
                })
            })
    }

    fn reviews(
        &mut self,
        bundle: &AddBundle,
        graph: Option<&RepoGraph>,
        limits: &Limits,
    ) -> ExamResult<Reviews> {
        let mut reviews = Reviews::default();
        if bundle.reviews.is_empty() {
            return Ok(reviews);
        }
        let scope = ReviewScope::new(self, bundle, graph, limits)?;
        let witnesses = ArtifactSet::new(&scope.matched, limits.artifacts)?;
        for reference in &bundle.reviews {
            match self.review(reference, &scope, &witnesses) {
                Ok(Judgment::Approval) => reviews.approved += 1,
                Ok(Judgment::Objection) => reviews.objections += 1,
                Ok(Judgment::Blocked) => reviews.blocked += 1,
                Ok(Judgment::NoApproval) => {}
                Err(error) if error.code == Code::Limit => return Err(error),
                Err(error) => {
                    if reference.format != review::FORMAT {
                        reviews.unknown_critics += 1;
                    }
                    if error.code == Code::MissingArtifact {
                        reviews.absent += 1;
                    } else {
                        reviews.invalid += 1;
                    }
                }
            }
        }
        Ok(reviews)
    }

    // Consume the remaining byte and node budgets with the existing whole-case
    // and set readers. Their common GSN engine uses only matched original digests.
    fn argument(
        self,
        bundle: &AddBundle,
        report: &mut Examination,
    ) -> ExamResult<Option<assurance_case::Argument>> {
        let case = &bundle.assurance_case;
        let body = self.body(&raw(case))?;
        if case.format == assurance_case::FORMAT {
            assurance_set::single(
                case,
                body,
                self.members,
                &self.limits,
                self.nodes,
                &GsnSelection::case_check(None)?,
                report,
            )
        } else {
            let selection = Selection {
                subjects: vec![case.clone()],
                ..Selection::default()
            };
            assurance_set::examine(
                &selection,
                body,
                self.set,
                self.members,
                &self.limits,
                self.nodes,
                report,
            )
        }
    }
}

struct ReviewScope<'a> {
    subjects: BTreeMap<Key, Bytes>,
    gates: BTreeMap<&'a Key, &'a Bytes>,
    matched: Vec<crate::SealedArtifact<'a>>,
    limits: &'a Limits,
}

impl<'a> ReviewScope<'a> {
    fn new(
        originals: &Originals<'a>,
        bundle: &'a AddBundle,
        graph: Option<&RepoGraph>,
        limits: &'a Limits,
    ) -> ExamResult<Self> {
        let gates: BTreeMap<_, _> = bundle
            .gates
            .iter()
            .flat_map(|g| &g.evidence)
            .map(|b| (&b.key, b))
            .collect();
        let sources = graph
            .into_iter()
            .flat_map(|g| &g.nodes)
            .filter_map(|n| n.source.as_ref())
            .filter(|b| gates.get(&b.key).copied() == Some(*b));
        let case = raw(&bundle.assurance_case);
        let subjects = [&case, &bundle.guidelines_lock]
            .into_iter()
            .chain(sources)
            .filter(|pin| status(originals.members, pin) == BodyStatus::Match)
            .map(|b| (b.key.clone(), b.clone()))
            .collect();
        let mut matched = Vec::new();
        for (pin, status) in originals.members.values() {
            if *status == BodyStatus::Match {
                matched.push(crate::SealedArtifact {
                    key: pin.key.as_str(),
                    bytes: originals.set.get(&pin.key)?,
                });
            }
        }
        Ok(Self {
            subjects,
            gates,
            matched,
            limits,
        })
    }
}

enum Judgment {
    Approval,
    Objection,
    Blocked,
    NoApproval,
}

#[derive(Default)]
struct Reviews {
    approved: usize,
    objections: usize,
    blocked: usize,
    absent: usize,
    invalid: usize,
    unknown_critics: usize,
}

impl Reviews {
    fn argument(
        &self,
        bundle: &AddBundle,
        facts: Option<assurance_case::Argument>,
        report: &Examination,
    ) -> Check {
        let declared = bundle.trace_summary.unresolved_challenges;
        let known = self.objections + facts.map_or(0, |f| f.unresolved);
        let counted = facts.is_some() && self.unknown_critics == 0;
        let contradiction = known as u64 > declared || (counted && known as u64 != declared);
        let failure = report
            .obligations
            .iter()
            .find(|r| r.outcome == Outcome::Fail);
        let outcome = if contradiction || failure.is_some() {
            Outcome::Fail
        } else if !counted || !report.complete() {
            Outcome::Unknown
        } else {
            Outcome::Pass
        };
        let observed = if counted {
            known.to_string()
        } else {
            format!("at least {known}")
        };
        let mut reason = format!("unresolved challenges {observed}, declared {declared}");
        if let Some(row) = failure.or_else(|| {
            report
                .obligations
                .iter()
                .find(|r| r.outcome != Outcome::Pass)
        }) {
            let _ = write!(
                reason,
                ", {} [{}] {}",
                row.criterion, row.target, row.reason
            );
        }
        Check { outcome, reason }
    }

    fn gates(&self, bundle: &AddBundle, facts: Option<assurance_case::Argument>) -> Check {
        let missing = RULES
            .iter()
            .filter(|&&id| !bundle.gates.iter().any(|g| g.rule_id == id))
            .count();
        let count = |status| bundle.gates.iter().filter(|g| g.status == status).count();
        let unmet = count(AddGateStatus::Unmet);
        let deferred = count(AddGateStatus::Deferred);
        let mut reason = format!(
            "{missing} missing gates, {unmet} unmet, {deferred} deferred, {} absent reviews, {} invalid, {} blocked, {} non-approving critics",
            self.absent, self.invalid, self.blocked, self.objections
        );
        let mut failed = missing + unmet + self.invalid + self.blocked + self.objections > 0;
        if let Some(facts) = facts {
            if passes(bundle, CLAIM) && !facts.bounded {
                failed = true;
                reason.push_str(", CLAIM-FIRST lacks a supported root with context and assumption");
            }
            if passes(bundle, CHALLENGE)
                && (facts.unresolved > 0
                    || (facts.challenges == 0 && self.approved == 0 && self.absent == 0))
            {
                failed = true;
                reason.push_str(", CHALLENGE unresolved or missing challenge evidence");
            }
        }
        let outcome = if failed {
            Outcome::Fail
        } else if deferred + self.absent > 0 || facts.is_none() {
            Outcome::Unknown
        } else {
            Outcome::Pass
        };
        Check { outcome, reason }
    }
}

pub(crate) fn examine(
    subject: &RecordRef,
    body: &[u8],
    set: &ArtifactSet<'_>,
    members: &Members<'_>,
    limits: &Limits,
    nodes: &mut usize,
    out: &mut Examination,
) -> ExamResult<()> {
    let mut originals = Originals {
        set,
        members,
        limits: *limits,
        nodes,
    };
    let pin = raw(subject);
    originals.charge(&pin, 1)?;
    let bundle = decode(body, limits, originals.nodes).map_err(|mut error| {
        error.key = Some(subject.key.clone());
        error
    })?;
    let graph = originals.record(&bundle.repo_graph, RepoGraph::decode_with_budget)?;
    let overlay = match &bundle.repo_graph_overlay {
        Some(reference) => originals.record(reference, GraphOverlay::decode_with_budget)?,
        None => None,
    };
    let mut impact = Impact::new(&bundle);
    let mut delivery = members.clone();
    let captures = capture::prepare(&mut originals, overlay.as_ref(), &mut impact, &mut delivery)?;
    let augmented;
    let set = if captures.is_empty() {
        set
    } else {
        augmented = capture::delivery(set, &delivery, &captures, limits)?;
        &augmented
    };
    let members = &delivery;
    let originals = Originals {
        set,
        members,
        limits: originals.limits,
        nodes: originals.nodes,
    };
    let (freshness, trace) =
        impact.check(&originals, &bundle, graph.as_ref(), overlay.as_ref(), out)?;
    finish(
        subject,
        &bundle,
        originals,
        limits,
        (freshness, trace),
        graph.as_ref(),
        out,
    )
}

fn finish(
    subject: &RecordRef,
    bundle: &AddBundle,
    mut originals: Originals<'_>,
    limits: &Limits,
    (freshness, trace): (Check, Check),
    graph: Option<&RepoGraph>,
    out: &mut Examination,
) -> ExamResult<()> {
    let members = originals.members;
    let pin = raw(subject);
    let expected = bundle.all_bindings()?;
    out.reader("critx-cert");
    out.reader("critx-protocol");
    out.options.insert("reader".into(), json!(FORMAT));

    let mut row = |id, check: Check, evidence: &[Bytes]| {
        let matched = evidence
            .iter()
            .filter(|b| binding_status(members, b) == Outcome::Pass);
        let cited = std::iter::once(pin.clone())
            .chain(matched.cloned())
            .collect();
        out.row(id, subject.key.as_str(), check.outcome, check.reason, cited);
    };
    row(
        "add-bundle-contract",
        Check::test(true, "canonical ADD contract and authority boundary"),
        &[],
    );
    row(
        "add-bundle-bindings",
        Check::result(
            originals.bindings(&expected, bundle.infra_inventory.as_ref()),
            limits,
        )?,
        &expected,
    );
    row(
        "add-policy-lock",
        Check::result(originals.policy(bundle), limits)?,
        std::slice::from_ref(&bundle.guidelines_lock),
    );
    let reviews = originals.reviews(bundle, graph, limits)?;
    let mut report = Examination::new(Purpose::Analyze);
    let facts = originals.argument(bundle, &mut report);
    let observed = facts.as_ref().ok().copied().flatten();
    let gates = reviews.gates(bundle, observed);
    let basis = if reviews.approved > 0 {
        "review_backed"
    } else if observed.is_some_and(|f| f.challenges > 0) {
        "gsn_only"
    } else {
        "none"
    };
    let argument = Check::result(facts.map(|f| reviews.argument(bundle, f, &report)), limits)?;
    row(
        "add-assurance-argument",
        argument,
        &[raw(&bundle.assurance_case)],
    );
    let graphs: Vec<_> = std::iter::once(&bundle.repo_graph)
        .chain(&bundle.repo_graph_overlay)
        .map(raw)
        .collect();
    row("add-repo-graph-freshness", freshness, &graphs);
    row("add-trace-closure", trace, &[raw(&bundle.repo_graph)]);
    row(
        "add-gates-complete",
        gates,
        &bundle.reviews.iter().map(raw).collect::<Vec<_>>(),
    );
    out.options.insert("challenge_basis".into(), json!(basis));
    out.options
        .insert("supplied_reviews".into(), json!(bundle.reviews.len()));
    Ok(())
}

/// Gate evidence is a separate assertion. The graph and overlay determine which
/// keys must be present even if all the direct references happen to match.
struct Impact<'a> {
    evidence: BTreeMap<&'a Key, &'a Bytes>,
    transport: BodyStatus,
}

impl<'a> Impact<'a> {
    fn new(bundle: &'a AddBundle) -> Self {
        Self {
            evidence: bundle
                .gates
                .iter()
                .find(|g| g.rule_id == IMPACT)
                .into_iter()
                .flat_map(|g| &g.evidence)
                .map(|pin| (&pin.key, pin))
                .collect(),
            transport: BodyStatus::Match,
        }
    }

    fn required(&self, key: &Key, members: &Members<'_>) -> BodyStatus {
        self.evidence
            .get(key)
            .map_or(BodyStatus::BindingMismatch, |pin| status(members, pin))
    }

    fn original(&self, pin: &Bytes, members: &Members<'_>) -> BodyStatus {
        if self.evidence.get(&pin.key).copied() != Some(pin) {
            return BodyStatus::BindingMismatch;
        }
        status(members, pin)
    }

    fn check(
        self,
        originals: &Originals<'_>,
        bundle: &AddBundle,
        graph: Option<&RepoGraph>,
        overlay: Option<&GraphOverlay>,
        out: &mut Examination,
    ) -> ExamResult<(Check, Check)> {
        let members = originals.members;
        let mut records = self.original(&raw(&bundle.repo_graph), members);
        if let Some(reference) = &bundle.repo_graph_overlay {
            records = combine(records, self.original(&raw(reference), members));
        }
        let mut pins = combine(records, self.transport);
        for pin in self.evidence.values() {
            pins = combine(pins, status(members, pin));
        }
        // GraphOverlay::decode_with_budget already enforces a single CitationBudget
        // over all notes. Report only the cited interval and its outcome.
        let mut citations = Vec::new();
        for span in overlay
            .into_iter()
            .flat_map(|o| &o.annotations)
            .flat_map(|n| &n.citations)
        {
            let key = &span.source_key;
            let mut observed = self.required(key, members);
            if observed == BodyStatus::Match
                && let Err(mut e) = span.verify_bytes(originals.set.get(key)?)
            {
                if e.code != Code::BindingMismatch {
                    e.key = Some(key.clone());
                    return Err(e);
                }
                observed = BodyStatus::BindingMismatch;
            }
            pins = combine(pins, observed);
            citations.push(json!({"source_key":key,"byte_offset":span.byte_offset,
                "byte_len":span.byte_len,"outcome":outcome(observed)}));
        }
        out.options
            .insert("graph_citations".into(), Value::Array(citations));
        let declared = &bundle.trace_summary;
        let Some(graph) = graph else {
            let unavailable = |result| Check {
                outcome: outcome(reconcile(result, None, declared.stale_overlay_notes, false)),
                reason: format!(
                    "repository graph unavailable or inconsistent with its binding, {} declared stale overlay notes",
                    declared.stale_overlay_notes
                ),
            };
            return Ok((unavailable(pins), unavailable(records)));
        };
        // resolve expands every exact and tree input against graph sources. Check
        // all of those originals, including ones no note or declaration mentions.
        let resolved = repo_graph::resolve(graph, overlay).map_err(|mut error| {
            error.key = bundle.repo_graph_overlay.as_ref().map(|r| r.key.clone());
            error
        })?;
        let trace = repo_graph::trace(&resolved);
        for source in graph.nodes.iter().filter_map(|node| node.source.as_ref()) {
            pins = combine(pins, self.original(source, members));
        }
        let stale = (overlay.is_some() || bundle.repo_graph_overlay.is_none())
            .then_some(trace.stale_overlay_notes as u64);
        let incomplete = !graph.complete || !graph.omitted_sources.is_empty();
        let fresh = reconcile(pins, stale, declared.stale_overlay_notes, incomplete);
        let total = trace.requirements.len() as u64;
        let implemented = trace.implemented.len() as u64;
        let verified = trace.verified.len() as u64;
        let contradicted = !trace.passes
            || total != declared.requirements_total
            || implemented != declared.implemented_count
            || verified != declared.verified_count;
        let closure = reconcile(records, stale, declared.stale_overlay_notes, contradicted);
        let notes = stale.map_or_else(|| "unknown".into(), |n| n.to_string());
        let staleness = format!(
            "{notes} stale overlay notes, declared {}",
            declared.stale_overlay_notes
        );
        Ok((
            Check {
                outcome: outcome(fresh),
                reason: format!(
                    "graph and citation bindings {pins:?}, complete {}, {staleness}",
                    !incomplete
                ),
            },
            Check {
                outcome: outcome(closure),
                reason: format!(
                    "requirements {total}, implemented {implemented}, verified {verified}, graph impact {}, {staleness}",
                    trace.passes
                ),
            },
        ))
    }
}
