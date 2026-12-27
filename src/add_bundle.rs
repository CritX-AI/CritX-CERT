//! Examine one Assurance-Driven Design handoff against the selected delivery.
//! Implements: AC-13-1. Only inventory matches can supply an original.
use crate::{
    ArtifactSet, Bytes, Code, ExamResult, Examination, GsnSelection, Key, Limits, Outcome, Purpose,
    RecordRef, Refusal, Selection, assurance_case, assurance_set,
    examine::{invalid, reason},
    raw,
};
use critx_protocol::{
    Record, Verdict,
    add::{AddBundle, AddGateStatus, MAX_ADD_BUNDLE_BYTES},
    review,
};
use critx_wire::{BodyStatus, Sha256Hex, parse_bounded_json_with_budget};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fmt::Write};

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

// The protocol decoders do not expose their remaining node allowance. The
// Wire pass measures the same unique-key tree, so debit both parses.
fn protocol_json(body: &[u8], limits: &Limits, nodes: &mut usize) -> ExamResult<Value> {
    let before = *nodes;
    let value = parse_bounded_json_with_budget(body, limits.json, nodes)?;
    *nodes = nodes
        .checked_sub(before - *nodes)
        .ok_or_else(|| Refusal::limit("json/max_nodes", None, "/handoff"))?;
    Ok(value)
}

pub(crate) fn decode(body: &[u8], limits: &Limits, nodes: &mut usize) -> ExamResult<AddBundle> {
    if body.len() > MAX_ADD_BUNDLE_BYTES {
        return Err(Refusal::new(
            Code::Limit,
            None,
            "/limits/add/max_bundle_bytes",
        ));
    }
    let mut bounded = *limits;
    bounded.json.max_nodes = bounded.json.max_nodes.min(*nodes);
    if bounded.json.max_nodes == 0 {
        return Err(Refusal::limit("json/max_nodes", None, "/handoff"));
    }
    // Canonicalize the supplied value, retaining explicitly present empty arrays.
    let value = protocol_json(body, &bounded, nodes)?;
    if critx_wire::canonical_value_bytes(&value)? != body {
        return Err(invalid("/canonical"));
    }
    drop(value);
    AddBundle::decode(body, &bounded)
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

fn binding_status(members: &Members<'_>, expected: &Bytes) -> Outcome {
    match members.get(&expected.key) {
        Some((actual, _)) if **actual != *expected => Outcome::Fail,
        Some((_, BodyStatus::Match)) => Outcome::Pass,
        Some((_, BodyStatus::BindingMismatch)) => Outcome::Fail,
        Some((_, BodyStatus::MissingBody)) | None => Outcome::Unknown,
    }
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
        witnesses: &ArtifactSet<'_>,
    ) -> ExamResult<Judgment> {
        let body = self.protocol_body(&raw(reference))?;
        if reference.format == review::FORMAT {
            let saved = review::decode(body, &self.limits)?;
            if saved
                .remarks
                .iter()
                .any(|m| m.severity == review::Severity::Blocking)
                && !self.blockers_closed(&saved, witnesses)?
            {
                return Ok(Judgment::Blocked);
            }
            // A saved review has unit judgments, no overall verdict. A visit,
            // waiver or an empty list supplies no positive challenge evidence.
            return Ok(
                if !saved.judgements.is_empty()
                    && saved
                        .judgements
                        .iter()
                        .all(|j| j.verdict == review::Verdict::Clean)
                {
                    Judgment::Approval
                } else {
                    Judgment::NoApproval
                },
            );
        }
        let Record::CriticVerdict(verdict) =
            critx_protocol::decode(&reference.format, body, &self.limits)?
        else {
            return Err(invalid("/reviews"));
        };
        Ok(if verdict.verdict == Verdict::Approve {
            Judgment::Approval
        } else {
            Judgment::Objection
        })
    }

    fn blockers_closed(
        &mut self,
        saved: &review::Review,
        witnesses: &ArtifactSet<'_>,
    ) -> ExamResult<bool> {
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
            return Ok(false);
        }
        // The coverage reader parses each distinct origin inventory once.
        let mut sources = std::collections::BTreeSet::new();
        for origin in &saved.origins {
            if sources.insert(&origin.source.key) {
                self.protocol_body(&raw(&origin.source))?;
            }
        }
        let budget = usize::try_from(self.limits.artifacts.max_total_bytes).unwrap_or(usize::MAX);
        let coverage =
            review::check_with_budget(saved, witnesses, &review::Requirements::default(), budget)?;
        let closed = review::closed_remarks(&coverage, |a, b| {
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
        Ok(blocking.into_iter().all(|m| {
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
        }))
    }

    fn reviews(&mut self, bundle: &AddBundle, limits: &Limits) -> ExamResult<Reviews> {
        let mut reviews = Reviews::default();
        let mut matched = Vec::new();
        if bundle.reviews.iter().any(|r| r.format == review::FORMAT) {
            for (pin, status) in self.members.values() {
                if *status == BodyStatus::Match {
                    matched.push(crate::SealedArtifact {
                        key: pin.key.as_str(),
                        bytes: self.set.get(&pin.key)?,
                    });
                }
            }
        }
        let witnesses = ArtifactSet::new(&matched, limits.artifacts)?;
        for reference in &bundle.reviews {
            match self.review(reference, &witnesses) {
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
    originals.charge(&pin, 2)?;
    let bundle = decode(body, limits, originals.nodes)?;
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
        Check::result(originals.policy(&bundle), limits)?,
        std::slice::from_ref(&bundle.guidelines_lock),
    );
    let (freshness, trace) = graph::examine(&mut originals, &bundle)?;
    let reviews = originals.reviews(&bundle, limits)?;
    let mut report = Examination::new(Purpose::Analyze);
    let facts = originals.argument(&bundle, &mut report);
    let observed = facts.as_ref().ok().copied().flatten();
    let gates = reviews.gates(&bundle, observed);
    let basis = if reviews.approved > 0 {
        "review_backed"
    } else if observed.is_some_and(|f| f.challenges > 0) {
        "gsn_only"
    } else {
        "none"
    };
    let argument = Check::result(facts.map(|f| reviews.argument(&bundle, f, &report)), limits)?;
    row(
        "add-assurance-argument",
        argument,
        &[raw(&bundle.assurance_case)],
    );
    let graphs: Vec<_> = std::iter::once(&bundle.repo_graph)
        .chain(&bundle.repo_graph_forge)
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

mod graph {
    //! Reconcile the graph with selected source bytes and count covered requirement
    //! IDs. A second link to the same requirement never covers a different one.
    use super::{AddBundle, BodyStatus, Check, IMPACT, Members, Originals, passes};
    use crate::{ExamResult, Key, Outcome, examine::invalid, raw};
    use critx_wire::Sha256Hex;
    use serde_json::Value;
    use std::{
        collections::{BTreeMap, BTreeSet},
        fmt::Write,
    };

    fn text<'a>(item: &'a Value, field: &str) -> ExamResult<&'a str> {
        item.get(field)
            .and_then(Value::as_str)
            .ok_or_else(|| invalid(&format!("/{field}")))
    }

    fn id<'a>(item: &'a Value, field: &str) -> ExamResult<&'a str> {
        let value = text(item, field)?;
        if value.trim().is_empty() {
            return Err(invalid(&format!("/{field}")));
        }
        Ok(value)
    }

    fn optional<'a>(item: &'a Value, field: &str) -> ExamResult<Option<&'a str>> {
        item.get(field)
            .filter(|v| !v.is_null())
            .map(|_| text(item, field))
            .transpose()
    }

    fn digest<'a>(item: &'a Value, field: &str) -> ExamResult<Option<&'a str>> {
        optional(item, field)?
            .map(|value| {
                let hash = value.strip_prefix("sha256:").unwrap_or(value);
                Sha256Hex::parse(hash)?;
                Ok(hash)
            })
            .transpose()
    }

    fn list<'a>(doc: &'a Value, field: &str) -> ExamResult<&'a [Value]> {
        doc.get(field)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .ok_or_else(|| invalid(&format!("/{field}")))
    }

    // Workflow omits empty graph annotations and subsystems. Forge defaults
    // all three lists to empty. A present field must still be an array.
    fn entries<'a>(doc: &'a Value, field: &str) -> ExamResult<&'a [Value]> {
        if doc.get(field).is_none() {
            return Ok(&[]);
        }
        list(doc, field)
    }

    fn strings<'a>(item: &'a Value, field: &str) -> ExamResult<Vec<&'a str>> {
        entries(item, field)?
            .iter()
            .map(|v| v.as_str().ok_or_else(|| invalid(&format!("/{field}"))))
            .collect()
    }

    fn author(item: &Value) -> ExamResult<&str> {
        match text(item, "author")? {
            kind @ ("human" | "agent") => Ok(kind),
            _ => Err(invalid("/author")),
        }
    }

    fn subsystems(doc: &Value) -> ExamResult<()> {
        for subsystem in entries(doc, "subsystems")? {
            id(subsystem, "id")?;
            text(subsystem, "title")?;
            text(subsystem, "summary")?;
            strings(subsystem, "invariants")?;
            strings(subsystem, "members")?;
        }
        Ok(())
    }

    struct Node<'a> {
        kind: &'a str,
        hash: Option<&'a str>,
        source: Outcome,
    }

    impl<'a> Node<'a> {
        fn read(node: &'a Value, members: &Members<'_>) -> ExamResult<Self> {
            let kind = text(node, "kind")?;
            if !matches!(
                kind,
                "package"
                    | "module"
                    | "test"
                    | "contract"
                    | "requirement"
                    | "gsn_goal"
                    | "gsn_solution"
                    | "subsystem"
            ) {
                return Err(invalid("/nodes/kind"));
            }
            text(node, "label")?;
            for name in ["language", "package", "summary"] {
                optional(node, name)?;
            }
            if node
                .get("line")
                .is_some_and(|v| !v.is_null() && !v.is_u64())
            {
                return Err(invalid("/nodes/line"));
            }
            for symbol in entries(node, "symbols")? {
                text(symbol, "name")?;
                text(symbol, "kind")?;
                if !symbol.get("line").is_some_and(Value::is_u64) {
                    return Err(invalid("/nodes/symbols/line"));
                }
            }
            let path = optional(node, "path")?.map(Key::parse).transpose()?;
            let hash = digest(node, "sha256")?;
            let len = node
                .get("byte_len")
                .filter(|v| !v.is_null())
                .map(|v| v.as_u64().ok_or_else(|| invalid("/nodes/byte_len")))
                .transpose()?;
            let source = match (path, hash) {
                (Some(key), Some(hash)) => match members.get(&key) {
                    None | Some((_, BodyStatus::MissingBody)) => Outcome::Unknown,
                    Some((pin, BodyStatus::Match))
                        if pin.sha256.as_str() == hash && len.is_none_or(|n| n == pin.byte_len) =>
                    {
                        Outcome::Pass
                    }
                    Some(_) => Outcome::Fail,
                },
                (None, Some(_)) => Outcome::Fail,
                // A promoted test, requirement or GSN goal can have a source
                // location without declaring a digest for the containing file.
                (_, None)
                    if len.is_some()
                        || matches!(kind, "module" | "package" | "contract" | "gsn_solution") =>
                {
                    Outcome::Unknown
                }
                (_, None) => Outcome::Pass,
            };
            Ok(Self { kind, hash, source })
        }
    }

    // The fields copied by Workflow from a forged to an evaluated annotation.
    // Compare the entire multiset so duplicate entries cannot reuse one match.
    #[derive(Eq, Ord, PartialEq, PartialOrd)]
    struct Note<'a> {
        target: &'a str,
        author: &'a str,
        role: Option<&'a str>,
        summary: &'a str,
        invariants: Vec<&'a str>,
        bound: Option<&'a str>,
    }

    impl<'a> Note<'a> {
        fn read(note: &'a Value) -> ExamResult<Self> {
            Ok(Self {
                target: id(note, "target_id")?,
                author: author(note)?,
                role: optional(note, "role")?,
                summary: text(note, "summary")?,
                invariants: strings(note, "invariants")?,
                bound: digest(note, "bound_sha256")?,
            })
        }

        fn stale_target(&self, nodes: &BTreeMap<&str, Node<'_>>) -> bool {
            // The node check already compared the normalized digest and
            // length to the original. Missing bytes stay unknown.
            nodes.get(self.target).is_none_or(|node| {
                self.bound
                    .is_some_and(|bound| node.hash != Some(bound) || node.source == Outcome::Fail)
            })
        }

        fn stale(&self, evaluated: &Value, nodes: &BTreeMap<&str, Node<'_>>) -> ExamResult<bool> {
            let current = digest(evaluated, "current_sha256")?;
            let status = text(evaluated, "status")?;
            Ok(self.stale_target(nodes)
                || current
                    .is_some_and(|sha| nodes.get(self.target).and_then(|n| n.hash) != Some(sha))
                || !matches!((status, self.bound), ("fresh", Some(_)) | ("unbound", None)))
        }
    }

    fn check_forge<'a>(
        doc: &'a Value,
        format: &str,
        nodes: &BTreeMap<&str, Node<'_>>,
        mut evaluated: BTreeMap<Note<'a>, usize>,
        stale: &mut u64,
    ) -> ExamResult<bool> {
        if text(doc, "format")? != format || doc.get("notes").is_some() {
            return Err(invalid("/repo_graph_forge"));
        }
        subsystems(doc)?;
        for link in entries(doc, "links")? {
            id(link, "from")?;
            id(link, "to")?;
            text(link, "kind")?;
            text(link, "rationale")?;
            author(link)?;
        }
        let mut matched = true;
        for entry in entries(doc, "annotations")? {
            let note = Note::read(entry)?;
            if let Some(count) = evaluated.get_mut(&note)
                && *count > 0
            {
                *count -= 1;
            } else {
                // Matched notes were counted at their evaluated entries.
                *stale += u64::from(note.stale_target(nodes));
                matched = false;
            }
        }
        Ok(matched && evaluated.values().all(|n| *n == 0))
    }

    struct Graph<'a> {
        doc: &'a Value,
        nodes: BTreeMap<&'a str, Node<'a>>,
        edges: &'a [Value],
    }

    impl<'a> Graph<'a> {
        fn read(doc: &'a Value, format: &str, members: &Members<'_>) -> ExamResult<Self> {
            if text(doc, "format")? != format || doc.get("files").is_some() {
                return Err(invalid("/repo_graph"));
            }
            // Older complete graphs omit both fields. An explicitly partial
            // scan cannot establish freshness or close the requirement count.
            if doc
                .get("complete")
                .is_some_and(|v| v.as_bool() != Some(true))
            {
                return Err(invalid("/repo_graph/complete"));
            }
            if !entries(doc, "omitted_sources")?.is_empty() {
                return Err(invalid("/repo_graph/omitted_sources"));
            }
            text(doc, "workspace_name")?;
            subsystems(doc)?;
            let mut nodes = BTreeMap::new();
            for node in list(doc, "nodes")? {
                if nodes
                    .insert(id(node, "id")?, Node::read(node, members)?)
                    .is_some()
                {
                    return Err(invalid("/nodes/id"));
                }
            }
            Ok(Self {
                doc,
                nodes,
                edges: list(doc, "edges")?,
            })
        }

        fn trace(&self, bundle: &AddBundle) -> ExamResult<Check> {
            let mut implementations = BTreeSet::new();
            let mut verifications = BTreeSet::new();
            let mut ids = BTreeSet::new();
            for edge in self.edges {
                if !ids.insert(id(edge, "id")?) {
                    return Err(invalid("/edges/id"));
                }
                optional(edge, "detail")?;
                let from = id(edge, "from")?;
                let to = id(edge, "to")?;
                let source = self.nodes.get(from).ok_or_else(|| invalid("/edges/from"))?;
                let target = self.nodes.get(to).ok_or_else(|| invalid("/edges/to"))?;
                // scan.rs emits module-level Verifies tags and falls back to
                // the module when a test is not promoted to its own node.
                let covered = match text(edge, "kind")? {
                    "implements_requirement" if source.kind == "module" => &mut implementations,
                    "verifies_requirement" if matches!(source.kind, "module" | "test") => {
                        &mut verifications
                    }
                    "depends_on" | "contains" | "imports" | "evidences_goal" | "forged_link" => {
                        continue;
                    }
                    _ => return Err(invalid("/edges/kind")),
                };
                if from == to || target.kind != "requirement" {
                    return Err(invalid("/edges/to"));
                }
                covered.insert(to);
            }
            let total = self
                .nodes
                .values()
                .filter(|n| n.kind == "requirement")
                .count() as u64;
            let implemented = implementations.len() as u64;
            let verified = verifications.len() as u64;
            let declared = &bundle.trace_summary;
            Ok(Check::test(
                total == declared.requirements_total
                    && implemented == declared.implemented_count
                    && verified == declared.verified_count
                    && (!passes(bundle, IMPACT) || (implemented == total && verified == total)),
                format!("requirements {total}, implemented {implemented}, verified {verified}"),
            ))
        }

        fn freshness(
            &self,
            originals: &mut Originals<'_>,
            bundle: &AddBundle,
        ) -> ExamResult<Check> {
            let count = |outcome| self.nodes.values().filter(|n| n.source == outcome).count();
            let changed = count(Outcome::Fail);
            let mut missing = count(Outcome::Unknown);
            let mut stale = 0;
            let mut evaluated = BTreeMap::new();
            for entry in entries(self.doc, "annotations")? {
                let note = Note::read(entry)?;
                stale += u64::from(note.stale(entry, &self.nodes)?);
                *evaluated.entry(note).or_default() += 1;
            }
            let declared = bundle.trace_summary.stale_forged_notes;
            let stats = self
                .doc
                .get("stats")
                .map(|s| {
                    s.get("stale_annotations")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| invalid("/stats/stale_annotations"))
                })
                .transpose()?;
            let mut mismatch = false;
            if let Some(forge) = &bundle.repo_graph_forge {
                match originals.json(&raw(forge)) {
                    Ok(doc) => {
                        mismatch =
                            !check_forge(&doc, &forge.format, &self.nodes, evaluated, &mut stale)?;
                    }
                    Err(error) if error.code == crate::Code::MissingArtifact => missing += 1,
                    Err(error) => return Err(error),
                }
            }
            let outcome = if changed != 0
                || stale != 0
                || stale != declared
                || stats.is_some_and(|n| n != stale)
                || mismatch
            {
                Outcome::Fail
            } else if missing > 0 {
                Outcome::Unknown
            } else {
                Outcome::Pass
            };
            let mut reason = format!(
                "{changed} changed sources, {missing} missing bindings, {stale} stale forged notes, declared {declared}"
            );
            if let Some(count) = stats {
                let _ = write!(reason, ", graph reports {count}");
            }
            if mismatch {
                reason.push_str(", forge annotations differ from graph");
            }
            Ok(Check { outcome, reason })
        }
    }

    pub(super) fn examine(
        originals: &mut Originals<'_>,
        bundle: &AddBundle,
    ) -> ExamResult<(Check, Check)> {
        let doc = originals.json(&raw(&bundle.repo_graph));
        let graph = doc
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|v| Graph::read(v, &bundle.repo_graph.format, originals.members));
        let (freshness, trace) = match graph {
            Ok(graph) => (graph.freshness(originals, bundle), graph.trace(bundle)),
            Err(error) => (Err(error.clone()), Err(error)),
        };
        Ok((
            Check::result(freshness, &originals.limits)?,
            Check::result(trace, &originals.limits)?,
        ))
    }
}
