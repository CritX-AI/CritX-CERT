//! Wire resolves only bound packet members; policy, pins and reader choices are caller inputs.
use crate::{
    ArtifactSet, Bytes, Code, ExamResult, Examination, Key, Limits, Outcome, RecordRef, Refusal,
    Selection, carrier, examine, raw, signers,
};
#[cfg(test)]
use crate::{Purpose, reference};
use critx_protocol::review::packet::{CoveringReview, PacketReview, ReviewInputs, Statement};
use critx_wire::packet as w;
use std::collections::{BTreeMap, BTreeSet};

/// # Errors
/// Refuses invalid packet bindings, selections or openings, or a packet beyond the supplied limits.
#[expect(
    clippy::too_many_arguments,
    reason = "baseline site (ci/lint-sites.toml): the caller supplies the subject, evidence, policy selections and limits independently."
)]
pub fn analyze(
    record: &RecordRef,
    set: &ArtifactSet<'_>,
    readers: &w::Readers<'_>,
    limits: &Limits,
    out: &mut Examination,
    pins: Option<&w::TrustPins>,
    selection: &Selection,
    base_set: &ArtifactSet<'_>,
) -> ExamResult<()> {
    let level = selection.packet_level.unwrap_or(w::Level::Content);
    let facts = w::examine(record, set, level, readers, limits)?;
    let packet = w::read_bound_packet(record, set, facts.profile.as_ref(), limits)?;
    out.reader("critx-wire");
    check_pins(record, &packet, &facts, selection, level, out)?;
    let selected = plan_selected(&packet, selection);
    let opened = openings(record, &packet, &facts, set, selection, limits, out)?;
    let advisory = if selection.packet_base.is_some() || !selection.packet_reviews.is_empty() {
        if level != w::Level::Content {
            return Err(Refusal::new(
                Code::InvalidRelationship,
                Some(record.key.clone()),
                "/packet_level",
            ));
        }
        let ids: Vec<_> = selection
            .packet_reviews
            .iter()
            .map(String::as_str)
            .collect();
        let (mut result, covered) = PacketReview::with_coverage(
            record,
            set,
            selection.packet_base.as_ref().map(|b| (b, base_set)),
            &ReviewInputs {
                pins,
                readers: readers.clone(),
                reviews: &ids,
                ..Default::default()
            },
            limits,
        )?;
        out.options.insert(
            "packet_base".into(),
            serde_json::json!(selection.packet_base),
        );
        out.options
            .insert("packet_reviews".into(), serde_json::json!(ids));
        let advisory = std::mem::take(&mut result.advisory);
        review_rows(result, covered, selected, out);
        advisory
    } else {
        BTreeSet::new()
    };
    disclosure_rows(record, &packet, &facts, selected, out);
    occurrence_rows(record, &packet, &facts, &opened, &advisory, pins, out)?;
    let signed = attestation_rows(record, &packet, &facts, pins, limits, out)?;
    glossary_rows(record, &facts, selection, limits, out);
    rule_rows(record, &packet, &facts, selection, pins, &signed, out);
    content_rows(record, &packet, facts, readers, out)
}

fn plan_selected(packet: &w::Packet, selection: &Selection) -> bool {
    selection.packet_plan.is_some()
        && (packet.profile.is_none() || selection.packet_profile.is_some())
}

fn check_pins(
    record: &RecordRef,
    packet: &w::Packet,
    facts: &w::PacketFacts<'_>,
    selection: &Selection,
    level: w::Level,
    out: &mut Examination,
) -> ExamResult<()> {
    if let Some(pins) = out
        .options
        .get("pins")
        .and_then(|record| record.get("key"))
        .and_then(serde_json::Value::as_str)
        && packet.occurrences.iter().any(|o| o.path == pins)
    {
        return Err(examine::invalid("/pins"));
    }
    out.options
        .insert("packet_level".into(), serde_json::json!(level));
    for (field, id, pin) in [
        ("plan", &packet.plan, &selection.packet_plan),
        ("profile", &packet.profile, &selection.packet_profile),
    ] {
        if let Some(pin) = pin {
            let site = id
                .as_ref()
                .and_then(|id| packet.occurrences.iter().position(|o| o.id == *id));
            let Some(i) = site else {
                return Err(Refusal::new(
                    Code::BindingMismatch,
                    Some(record.key.clone()),
                    format!("/{field}"),
                ));
            };
            if packet
                .occurrences
                .get(i)
                .and_then(|occ| occ.sha256.as_ref())
                != Some(&pin.to_artifact_digest())
                || facts.files.get(i).and_then(|file| file.bytes()).is_none()
            {
                return Err(Refusal::new(
                    Code::BindingMismatch,
                    Some(record.key.clone()),
                    format!("/occurrences/{i}/sha256"),
                ));
            }
            out.options
                .insert(format!("packet_{field}_sha256"), serde_json::json!(pin));
        }
    }
    Ok(())
}

fn disclosure_rows(
    record: &RecordRef,
    packet: &w::Packet,
    facts: &w::PacketFacts<'_>,
    selected: bool,
    out: &mut Examination,
) {
    if let Some(plan) = &facts.plan
        && selected
    {
        for occ in &packet.occurrences {
            if occ.disclosure
                < plan.minimum_disclosure_written(occ.kind_name.as_deref(), occ.kind, &occ.role)
            {
                out.row(
                    "disclosure-plan",
                    &occ.id,
                    Outcome::Fail,
                    "below selected disclosure minimum",
                    vec![raw(record)],
                );
            }
        }
    }
}

fn occurrence_rows(
    record: &RecordRef,
    packet: &w::Packet,
    facts: &w::PacketFacts<'_>,
    opened: &BTreeSet<String>,
    advisory: &BTreeSet<String>,
    pins: Option<&w::TrustPins>,
    out: &mut Examination,
) -> ExamResult<()> {
    for (occ, file) in packet.occurrences.iter().zip(&facts.files) {
        let (o, why) = match file {
            w::FileState::Withheld if opened.contains(&occ.path) => {
                (Outcome::Pass, "opened bytes matched")
            }
            w::FileState::Verified(_) => (Outcome::Pass, "matched"),
            w::FileState::Missing => (Outcome::Unknown, "missing"),
            w::FileState::BindingMismatch => (Outcome::Fail, "binding mismatch"),
            _ => (Outcome::NotChecked, "withheld or unsupported"),
        };
        let mut ev = vec![raw(record)];
        if let Some(b) = file.bytes() {
            ev.push(Bytes::of(Key::parse(&occ.path)?, b));
        }
        if advisory.contains(&occ.id) {
            // The provider names the review, not a failing unit or a more specific cause.
            let reason = if file.bytes().is_none() {
                "supply the bound review bytes"
            } else if pins.is_none() {
                "no pins selected; check the review and supply matching pins"
            } else {
                "check the selected pins, current judgements and outstanding concerns"
            };
            let mut evidence = ev.clone();
            if file.bytes().is_none()
                && let (Some(byte_len), Some(digest)) = (occ.bytes, &occ.sha256)
            {
                evidence.push(Bytes {
                    key: Key::parse(&occ.path)?,
                    byte_len,
                    sha256: critx_wire::Sha256Hex::parse(
                        digest.as_str().trim_start_matches("sha256:"),
                    )?,
                });
            }
            out.obligations.push(crate::Obligation {
                criterion: "review-advisory".into(),
                target: occ.id.clone(),
                check: None,
                required: false,
                outcome: Outcome::Unknown,
                reason: reason.into(),
                evidence,
                judged: None,
                finding: None,
            });
        }
        out.row("occurrence", &occ.id, o, why, ev);
    }
    Ok(())
}

fn attestation_rows<'a>(
    record: &RecordRef,
    packet: &w::Packet,
    facts: &'a w::PacketFacts<'_>,
    pins: Option<&w::TrustPins>,
    limits: &Limits,
    out: &mut Examination,
) -> ExamResult<Vec<signers::Signed<'a>>> {
    let mut signed = Vec::new();
    for (i, b) in &facts.binders {
        if let w::Binder::Attestation(a) = b {
            let who = &packet
                .occurrences
                .get(*i)
                .ok_or_else(|| examine::invalid("/occurrences"))?
                .id;
            let ok = a
                .subjects
                .iter()
                .all(|s| packet.digest_of(&s.occurrence) == Some(Some(&s.sha256)));
            out.row(
                "attestation-binding",
                who,
                if ok { Outcome::Pass } else { Outcome::Fail },
                "declared subject digests",
                vec![raw(record)],
            );
            let v = facts
                .attestations
                .get(i)
                .map(|s| signers::attestation_verified(s, a, pins, limits.json));
            let verified = v == Some(signers::Verdict::Pass);
            out.row(
                "signature-receipt",
                who,
                if verified {
                    Outcome::Pass
                } else {
                    Outcome::NotChecked
                },
                match v {
                    Some(signers::Verdict::Pass) => "verified_assertion",
                    Some(signers::Verdict::Fail(code) | signers::Verdict::NotChecked(code)) => code,
                    None => "no_assertion",
                },
                vec![raw(record)],
            );
            out.obligations
                .last_mut()
                .ok_or_else(|| examine::invalid("/obligations"))?
                .required = false;
            signed.push(signers::Signed {
                attestation: a,
                verified,
            });
        }
    }
    Ok(signed)
}

fn glossary_rows(
    record: &RecordRef,
    facts: &w::PacketFacts<'_>,
    selection: &Selection,
    limits: &Limits,
    out: &mut Examination,
) {
    if let Some(profile) = &facts.profile {
        let terms = profile.terms();
        if !terms.is_empty() {
            let entries = facts
                .glossary
                .and_then(|i| facts.files.get(i)?.bytes())
                .and_then(|b| critx_wire::parse_bounded_json(b, limits.json).ok())
                .and_then(|v| carrier::glossary_entries(&v).ok());
            for term in terms {
                let ok = entries.as_ref().is_some_and(|e| e.contains(term));
                out.row(
                    "glossary",
                    term,
                    if selection.packet_profile.is_none() {
                        Outcome::NotChecked
                    } else if ok {
                        Outcome::Pass
                    } else {
                        Outcome::Fail
                    },
                    "profile term",
                    vec![raw(record)],
                );
            }
        }
    }
}

fn rule_rows(
    record: &RecordRef,
    packet: &w::Packet,
    facts: &w::PacketFacts<'_>,
    selection: &Selection,
    pins: Option<&w::TrustPins>,
    signed: &[signers::Signed<'_>],
    out: &mut Examination,
) {
    let table = w::Table::of(packet, facts.profile.as_ref());
    let as_of = selection.as_of;
    let selected = plan_selected(packet, selection);
    if let Some(plan) = &facts.plan {
        for rule in &plan.rules {
            for occ in &packet.occurrences {
                let mut targets = Vec::new();
                if rule
                    .subject
                    .selects_written(occ.kind_name.as_deref(), occ.kind, &occ.role)
                {
                    targets.push((occ.id.as_str(), occ.sha256.as_ref()));
                }
                if rule.elements {
                    for e in &occ.elements {
                        let (n, k, role) = occ.element_class(e);
                        if rule.subject.selects_written(n, k, role) {
                            targets.push((e.id.as_str(), Some(&e.sha256)));
                        }
                    }
                }
                for (id, d) in targets {
                    let v = table
                        .id(id)
                        .zip(d)
                        .filter(|_| selected)
                        .map(|s| signers::rule_outcome(rule, s, signed, &table, pins, as_of));
                    let o = match v {
                        Some(signers::RuleOutcome::Met) => Outcome::Pass,
                        Some(signers::RuleOutcome::Unmet) => Outcome::Fail,
                        None if !selected => Outcome::NotChecked,
                        _ => Outcome::Unknown,
                    };
                    out.row(
                        &rule.id,
                        id,
                        o,
                        match v {
                            Some(signers::RuleOutcome::Met) => "met",
                            Some(signers::RuleOutcome::Unmet) => "unmet",
                            Some(signers::RuleOutcome::NoTime) => "no_time",
                            Some(signers::RuleOutcome::NoPins) => "no_pins",
                            None if !selected => "unselected_plan_or_profile",
                            None => "missing_subject",
                        },
                        vec![raw(record)],
                    );
                }
            }
        }
    }
}

fn content_rows(
    record: &RecordRef,
    packet: &w::Packet,
    facts: w::PacketFacts<'_>,
    readers: &w::Readers<'_>,
    out: &mut Examination,
) -> ExamResult<()> {
    for occ in &packet.occurrences {
        if occ.reader_id().is_some() && !readers.contains_key(&Key::parse(&occ.path)?) {
            out.row(
                "carrier-content",
                &occ.id,
                Outcome::NotChecked,
                "no independently selected reader",
                vec![raw(record)],
            );
        }
    }
    for (i, c) in facts.content {
        let (o, s) = match c {
            w::ContentFact::Agrees => (Outcome::Pass, "agrees"),
            w::ContentFact::Differs(why) => (Outcome::Fail, fact_code(why)),
            w::ContentFact::Unknown(why) => (Outcome::Unknown, fact_code(why)),
            _ => (Outcome::NotChecked, "unsupported content fact"),
        };
        out.row(
            "carrier-content",
            &packet
                .occurrences
                .get(i)
                .ok_or_else(|| examine::invalid("/occurrences"))?
                .id,
            o,
            s,
            vec![raw(record)],
        );
    }
    for (i, ok) in facts.elements {
        out.row(
            "elements",
            &packet
                .occurrences
                .get(i)
                .ok_or_else(|| examine::invalid("/occurrences"))?
                .id,
            if ok.is_ok() {
                Outcome::Pass
            } else {
                Outcome::Fail
            },
            ok.err().map_or("matched", fact_code),
            vec![raw(record)],
        );
    }
    for (name, c) in facts.closures {
        out.row(
            "closure",
            &name,
            match c {
                w::ClosureFact::Bound(_) => Outcome::Pass,
                w::ClosureFact::Withheld => Outcome::Unknown,
                w::ClosureFact::Unresolved(_) => Outcome::Fail,
            },
            match c {
                w::ClosureFact::Bound(_) => "bound",
                w::ClosureFact::Withheld => "withheld",
                w::ClosureFact::Unresolved(reason) => match reason {
                    critx_wire::kernel::closure::Refusal::Missing => "missing",
                    critx_wire::kernel::closure::Refusal::Unverified => "unverified",
                    critx_wire::kernel::closure::Refusal::Depth => "depth",
                    critx_wire::kernel::closure::Refusal::NodeBudget => "node_budget",
                    critx_wire::kernel::closure::Refusal::EdgeBudget => "edge_budget",
                    critx_wire::kernel::closure::Refusal::Capacity => "capacity",
                },
            },
            vec![raw(record)],
        );
    }
    for (name, ok) in [("functional", facts.functional), ("acyclic", facts.acyclic)] {
        out.row(
            name,
            &packet.id,
            if ok { Outcome::Pass } else { Outcome::Fail },
            "declared relation graph",
            vec![raw(record)],
        );
    }
    Ok(())
}

fn fact_code(reason: w::FactReason) -> &'static str {
    match reason {
        w::FactReason::UnmappedName => "unmapped_name",
        w::FactReason::UndeclaredOccurrence => "undeclared_occurrence",
        w::FactReason::UnstatedRelation => "unstated_relation",
        w::FactReason::WithheldSubject => "withheld_subject",
        w::FactReason::DigestNotMentioned => "digest_not_mentioned",
        w::FactReason::DigestDiffers => "digest_differs",
        w::FactReason::LengthDiffers => "length_differs",
        w::FactReason::UndeclaredRelation => "undeclared_relation",
        w::FactReason::FormatMismatch => "format_mismatch",
        w::FactReason::UnreadableCarrier => "unreadable_carrier",
        w::FactReason::UndeclaredMention => "undeclared_mention",
        w::FactReason::UnmentionedRelation => "unmentioned_relation",
        w::FactReason::KindMismatch => "kind_mismatch",
        w::FactReason::NotJson => "not_json",
        w::FactReason::ElementUnresolved => "element_unresolved",
        w::FactReason::ElementDigestDiffers => "element_digest_differs",
        w::FactReason::FrameDigestDiffers => "frame_digest_differs",
        w::FactReason::OpaqueHolder => "opaque_holder",
        w::FactReason::MissingFile => "missing_file",
        w::FactReason::BindingMismatch => "binding_mismatch",
        w::FactReason::Withheld => "withheld",
        w::FactReason::WithheldRegion => "withheld_region",
        _ => "unsupported_fact",
    }
}
fn review_rows(
    result: PacketReview,
    mut covered: BTreeMap<String, CoveringReview>,
    selected: bool,
    out: &mut Examination,
) {
    use critx_protocol::review::reduction::{Basis, Decision};
    out.reader("critx-protocol");
    let complete = selected
        && result.complete
        && result.limiting.is_empty()
        && result
            .waived
            .values()
            .all(|s| matches!(s.statement, Statement::Carried(_)));
    out.row(
        "packet-review-set",
        result.head.key.as_str(),
        if complete {
            Outcome::Pass
        } else {
            Outcome::Unknown
        },
        "selected records, not independent route credit",
        vec![raw(&result.head)],
    );
    let mut waived = result.waived;
    let mut statements = BTreeMap::new();
    for (id, decision) in result.decisions {
        match decision {
            Decision::Review if selected && let Some(w) = covered.remove(&id) => {
                out.obligations.push(crate::Obligation {
                    criterion: "packet-review".into(),
                    check: None,
                    target: id,
                    required: true,
                    outcome: Outcome::Pass,
                    reason: "current_clean_judgement".into(),
                    evidence: vec![raw(&w.review), w.revision],
                    judged: Some(crate::JudgedUnit {
                        unit: w.unit,
                        user: w.user,
                    }),
                    finding: None,
                });
            }
            Decision::Review => out.row(
                "packet-review",
                &id,
                Outcome::Unknown,
                "in review set; not shown reviewed",
                vec![raw(&result.head)],
            ),
            Decision::Waived(b) => {
                let Some(source) = waived.remove(&id) else {
                    continue;
                };
                let basis = match b {
                    Basis::Carried => "carried",
                    Basis::Verified { .. } => "verified",
                    Basis::Proved { .. } => "proved",
                    Basis::Sampled { .. } => "sampled",
                    Basis::Excluded => "excluded",
                };
                let (statement, carried) = match &source.statement {
                    Statement::Waiver(w) => (serde_json::json!(w), false),
                    Statement::Carried(j) => (serde_json::json!(j), true),
                };
                statements.insert(
                    id.clone(),
                    serde_json::json!({"basis":basis,"statement":statement,"review":source.review}),
                );
                out.row(
                    "packet-review",
                    &id,
                    if selected && carried {
                        Outcome::Pass
                    } else {
                        Outcome::NotChecked
                    },
                    format!("{basis} by {}", source.user),
                    vec![raw(&source.review)],
                );
            }
        }
    }
    out.options
        .insert("review_statements".into(), serde_json::json!(statements));
    for site in result.limiting {
        out.row(
            "review-limit",
            &site,
            Outcome::Unknown,
            "limiting packet fact",
            vec![raw(&result.head)],
        );
    }
}
#[cfg(test)]
#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
fn complete_partition_with_missing_bytes_is_not_review_credit() {
    let head = reference(
        &Bytes::of(Key::parse("packet.json").unwrap(), b"packet"),
        w::PACKET_FORMAT,
    );
    for limited in [false, true] {
        let partition = PacketReview {
            head: head.clone(),
            base: None,
            complete: true,
            limiting: limited.then(|| "bytes:kernel".into()).into_iter().collect(),
            classification: BTreeMap::default(),
            decisions: [(
                "kernel".into(),
                critx_protocol::review::reduction::Decision::Review,
            )]
            .into(),
            waived: BTreeMap::default(),
            pending: BTreeMap::default(),
            queue: vec![],
            advisory: BTreeSet::default(),
        };
        let mut out = Examination::new(Purpose::Analyze);
        review_rows(partition, BTreeMap::new(), true, &mut out);
        for (id, expected) in [
            ("packet-review", Outcome::Unknown),
            (
                "packet-review-set",
                if limited {
                    Outcome::Unknown
                } else {
                    Outcome::Pass
                },
            ),
        ] {
            assert!(
                out.obligations
                    .iter()
                    .any(|r| r.criterion == id && r.outcome == expected)
            );
        }
    }
}
#[expect(
    clippy::expect_used,
    reason = "J-FALSE-POSITIVE: the typed digest guarantees a 64-digit hex payload."
)]
fn commitment(salt: &[u8; 32], d: &critx_wire::Digest) -> critx_wire::Digest {
    let mut bytes = [0u8; 64];
    bytes[..32].copy_from_slice(salt);
    for (i, b) in bytes[32..].iter_mut().enumerate() {
        let start = 7 + 2 * i;
        *b = u8::from_str_radix(&d.as_str()[start..start + 2], 16).expect("typed digest");
    }
    critx_wire::Digest::from_bytes(&bytes)
}
fn read_disclosure(
    rr: &RecordRef,
    packet: &w::Packet,
    facts: &w::PacketFacts<'_>,
    set: &ArtifactSet<'_>,
    selection: &Selection,
    limits: &Limits,
) -> ExamResult<(w::OpeningsRecord, w::DisclosureRecord)> {
    let mismatch = |ptr: &str| Refusal::new(Code::BindingMismatch, Some(rr.key.clone()), ptr);
    if rr.format != w::OPENINGS_FORMAT
        || packet.occurrences.iter().any(|o| {
            o.path == rr.key.as_str()
                || selection
                    .withheld
                    .values()
                    .any(|b| b.key.as_str() == o.path)
        })
    {
        return Err(Refusal::new(
            Code::InvalidRelationship,
            Some(rr.key.clone()),
            "/packet_openings",
        ));
    }
    let w::Binder::Openings(op) = w::read_binder(w::OPENINGS_FORMAT, set.bind(rr)?, None, limits)?
    else {
        return Err(mismatch("/format"));
    };
    let disclosure = facts
        .files
        .iter()
        .filter_map(|v| v.bytes())
        .find(|b| w::ByteBinding::of(b) == op.disclosure)
        .ok_or_else(|| mismatch("/disclosure"))?;
    let w::Binder::Disclosure(disclosure_record) =
        w::read_binder(w::DISCLOSURE_FORMAT, disclosure, None, limits)?
    else {
        return Err(mismatch("/disclosure"));
    };
    if commitment(&op.original.salt, &op.original.sha256) != disclosure_record.original {
        return Err(mismatch("/original"));
    }
    Ok((op, disclosure_record))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum OpeningDoc<'a> {
    Public(&'a str),
    Private(&'a str),
}

struct OpeningCache<'a> {
    docs: BTreeMap<OpeningDoc<'a>, serde_json::Value>,
    json: critx_wire::JsonLimits,
    remaining_cache_nodes: usize,
}

impl<'a> OpeningCache<'a> {
    fn new(json: critx_wire::JsonLimits) -> Self {
        Self {
            docs: BTreeMap::new(),
            json,
            remaining_cache_nodes: json.max_nodes,
        }
    }

    fn document<'b>(
        &mut self,
        key: OpeningDoc<'a>,
        bytes: impl FnOnce() -> ExamResult<&'b [u8]>,
    ) -> ExamResult<Option<&serde_json::Value>> {
        if self.docs.contains_key(&key) {
            return Ok(self.docs.get(&key));
        }
        // One budget for retained documents and one for the incoming document.
        // Eviction must never reduce the allowance for a single occurrence.
        let mut doc_budget = self.json.max_nodes;
        let doc =
            match critx_wire::parse_bounded_json_with_budget(bytes()?, self.json, &mut doc_budget)
                .map_err(Refusal::from)
            {
                Ok(doc) => doc,
                Err(err) if matches!(key, OpeningDoc::Public(_)) && err.code != Code::Limit => {
                    return Ok(None);
                }
                Err(err) => return Err(err),
            };
        let used_nodes = self.json.max_nodes - doc_budget;
        if used_nodes > self.remaining_cache_nodes {
            self.docs.clear();
            self.remaining_cache_nodes = self.json.max_nodes;
        }
        self.remaining_cache_nodes -= used_nodes;
        Ok(Some(self.docs.entry(key).or_insert(doc)))
    }
}

fn openings(
    record: &RecordRef,
    packet: &w::Packet,
    facts: &w::PacketFacts<'_>,
    set: &ArtifactSet<'_>,
    selection: &Selection,
    limits: &Limits,
    out: &mut Examination,
) -> ExamResult<BTreeSet<String>> {
    let Some(rr) = &selection.openings else {
        if !selection.withheld.is_empty() {
            return Err(Refusal::new(
                Code::InvalidRelationship,
                Some(record.key.clone()),
                "/packet_openings",
            ));
        }
        return Ok(BTreeSet::new());
    };
    let (op, disclosure_record) = read_disclosure(rr, packet, facts, set, selection, limits)?;
    let mismatch = |ptr: &str| Refusal::new(Code::BindingMismatch, Some(rr.key.clone()), ptr);
    out.options
        .insert("packet_openings".into(), serde_json::json!(rr));
    out.options.insert(
        "packet_withheld".into(),
        serde_json::json!(selection.withheld),
    );
    let mut lengths = BTreeMap::new();
    lengths.insert(
        record.key.as_str(),
        (op.original.bytes, &op.original.sha256),
    );
    for occ in &packet.occurrences {
        if occ.withheld.is_some()
            && let (Some(n), Some(hash)) = (occ.bytes, &occ.sha256)
        {
            lengths.insert(&occ.path, (n, hash));
        }
    }
    let mut cache = OpeningCache::new(limits.json);
    for (i, o) in op.openings.iter().enumerate() {
        let at = format!("/openings/{i}");
        let hash = commitment(&o.salt, &o.sha256);
        let occ = packet
            .occurrence(&o.occurrence)
            .ok_or_else(|| mismatch(&at))?;
        if !disclosure_record.omissions.iter().any(|x| {
            x.occurrence == o.occurrence
                && x.pointer == o.pointer
                && x.commitment.as_ref() == Some(&hash)
        }) {
            return Err(mismatch(&at));
        }
        if let Some(ptr) = &o.pointer {
            let marker = cache.document(OpeningDoc::Public(&o.occurrence), || {
                let public = format!("{}.public", o.occurrence);
                packet
                    .occurrences
                    .iter()
                    .position(|x| x.id == public)
                    .and_then(|i| facts.files.get(i)?.bytes())
                    .ok_or_else(|| mismatch(&at))
            })?;
            if marker
                .and_then(|v| v.pointer(ptr))
                .and_then(|v| v.get(w::WITHHELD_MARKER)?.get("commitment")?.as_str())
                != Some(hash.as_str())
            {
                return Err(mismatch(&at));
            }
            if let Some(b) = selection.withheld.get(&Key::parse(&occ.path)?) {
                let value = cache
                    .document(OpeningDoc::Private(&occ.path), || {
                        set.bind_bytes(b).map_err(Refusal::from)
                    })?
                    .and_then(|doc| doc.pointer(ptr))
                    .ok_or_else(|| mismatch(&at))?;
                let bytes = critx_wire::canonical_value_bytes(value)?;
                if bytes.len() as u64 != o.bytes
                    || critx_wire::Digest::from_bytes(&bytes) != o.sha256
                {
                    return Err(mismatch(&at));
                }
            }
        } else {
            if occ.withheld.as_ref().and_then(|w| w.commitment.as_ref()) != Some(&hash) {
                return Err(mismatch(&at));
            }
            lengths.insert(&occ.path, (o.bytes, &o.sha256));
        }
    }
    let opened = check_withheld(&selection.withheld, &lengths, set)?;
    out.row(
        "openings",
        rr.key.as_str(),
        Outcome::Pass,
        "matched disclosure commitments",
        vec![raw(rr)],
    );
    Ok(opened)
}

fn check_withheld(
    withheld: &BTreeMap<Key, Bytes>,
    lengths: &BTreeMap<&str, (u64, &critx_wire::Digest)>,
    set: &ArtifactSet<'_>,
) -> ExamResult<BTreeSet<String>> {
    let mut opened = BTreeSet::new();
    for (path, b) in withheld {
        let bytes = set.bind_bytes(b)?;
        if lengths.get(path.as_str()) != Some(&(bytes.len() as u64, &b.sha256.to_artifact_digest()))
        {
            return Err(Refusal::new(
                Code::BindingMismatch,
                Some(b.key.clone()),
                "/packet_withheld",
            ));
        }
        opened.insert(path.to_string());
    }
    Ok(opened)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_cache_evicts_across_public_and_private_occurrences() -> ExamResult<()> {
        let mut cache = OpeningCache::new(critx_wire::JsonLimits {
            max_nodes: 6,
            ..Default::default()
        });
        // Each object costs three nodes (object, key, value).
        let first = OpeningDoc::Public("one");
        let private = OpeningDoc::Private("one");
        let second = OpeningDoc::Public("two");
        cache.document(first, || Ok(br#"{"a":1}"#))?;
        cache.document(private, || Ok(br#"{"a":2}"#))?;
        assert_eq!(cache.docs.len(), 2);
        assert_eq!(cache.remaining_cache_nodes, 0);
        cache.document(second, || Ok(br#"{"a":3}"#))?;
        assert_eq!(cache.docs.len(), 1);
        assert!(cache.docs.contains_key(&second));
        assert_eq!(cache.remaining_cache_nodes, 3);
        let reloaded = cache.document(first, || Ok(br#"{"a":1}"#))?;
        assert_eq!(reloaded, Some(&serde_json::json!({"a":1})));
        Ok(())
    }

    #[test]
    fn public_opening_propagates_node_limit_and_refuses_non_json() {
        let mut limits = Limits::default();
        limits.json.max_nodes = 256;
        let oversized = serde_json::json!(vec![0; 256]).to_string();
        for (public, code, pointer) in [
            (oversized.as_str(), Code::Limit, "/limits/json/max_nodes"),
            ("not JSON", Code::BindingMismatch, "/openings/1"),
        ] {
            let result = analyze_projection(public, &limits);
            assert_eq!(
                result.err().map(|e| (e.code, e.pointer)),
                Some((code, pointer.into()))
            );
        }
    }

    #[test]
    fn shared_documents_check_each_pointer_commitment() -> ExamResult<()> {
        let commit = |bytes| commitment(&[0; 32], &critx_wire::sha256_digest(bytes));
        for mismatch in [false, true] {
            let public = serde_json::json!({
                "padding":"x".repeat(256 * 1024),
                "a":{w::WITHHELD_MARKER:{"class":"internal","commitment":commit(b"1")}},
                "b":{w::WITHHELD_MARKER:{"class":"internal","commitment":commit(if mismatch { b"1" } else { b"2" })}}
            }).to_string();
            let result = analyze_projection(&public, &Limits::default());
            if mismatch {
                assert_eq!(
                    result.err().map(|e| (e.code, e.pointer)),
                    Some((Code::BindingMismatch, "/openings/2".into()))
                );
            } else {
                assert!(
                    result?
                        .obligations
                        .iter()
                        .any(|r| r.criterion == "openings" && r.outcome == Outcome::Pass)
                );
            }
        }
        Ok(())
    }

    fn analyze_projection(public: &str, limits: &Limits) -> ExamResult<Examination> {
        use critx_wire::sha256_digest;
        use serde_json::json;
        let commit = |bytes| commitment(&[0; 32], &sha256_digest(bytes));
        let padding = "x".repeat(256 * 1024);
        let private = json!({"a":1,"b":2,"padding":padding}).to_string();
        let disclosure = json!({
            "format":w::DISCLOSURE_FORMAT,"id":"disclosure","original":{"commitment":commit(b"original")},
            "omissions":[
                {"occurrence":"secret","class":"internal","commitment":commit(private.as_bytes())},
                {"occurrence":"secret","pointer":"/a","class":"internal","commitment":commit(b"1")},
                {"occurrence":"secret","pointer":"/b","class":"internal","commitment":commit(b"2")}
            ]
        }).to_string();
        let salt = "00".repeat(32);
        let opened = json!({
            "format":w::OPENINGS_FORMAT,"id":"openings","disclosure":w::ByteBinding::of(disclosure.as_bytes()),
            "original":{"sha256":sha256_digest(b"original"),"salt":salt,"bytes":8},
            "openings":[
                {"occurrence":"secret","sha256":sha256_digest(private.as_bytes()),"bytes":private.len(),"salt":salt},
                {"occurrence":"secret","pointer":"/a","sha256":sha256_digest(b"1"),"bytes":1,"salt":salt},
                {"occurrence":"secret","pointer":"/b","sha256":sha256_digest(b"2"),"bytes":1,"salt":salt}
            ]
        }).to_string();
        let selection = Selection {
            openings: Some(reference(
                &Bytes::of(Key::parse("opened")?, opened.as_bytes()),
                w::OPENINGS_FORMAT,
            )),
            withheld: [(
                Key::parse("secret")?,
                Bytes::of(Key::parse("private")?, private.as_bytes()),
            )]
            .into(),
            ..Default::default()
        };
        let packet = json!({
            "format":w::PACKET_FORMAT,"id":"public","roots":["secret.public"],"relations":[],
            "occurrences":[
                {"id":"secret","kind":"source","role":"source","path":"secret","disclosure":"internal",
                 "opaque":true,"withheld":{"class":"internal","commitment":commit(private.as_bytes())}},
                {"id":"secret.public","kind":"report","role":"public-projection","path":"projection",
                 "bytes":public.len(),"sha256":sha256_digest(public.as_bytes()),"disclosure":"public","opaque":true},
                {"id":"disclosure","kind":"evidence","role":"disclosure","path":"disclosure",
                 "bytes":disclosure.len(),"sha256":sha256_digest(disclosure.as_bytes()),"disclosure":"public","opaque":true}
            ]
        }).to_string();
        let files = [
            ("packet", packet.as_str()),
            ("projection", public),
            ("disclosure", &disclosure),
            ("opened", &opened),
            ("private", &private),
        ]
        .map(|(key, body)| crate::SealedArtifact {
            key,
            bytes: body.as_bytes(),
        });
        let set = ArtifactSet::new(&files, limits.artifacts)?;
        let record = reference(
            &Bytes::of(Key::parse("packet")?, packet.as_bytes()),
            w::PACKET_FORMAT,
        );
        let mut out = Examination::new(Purpose::Analyze);
        analyze(
            &record,
            &set,
            &w::Readers::default(),
            limits,
            &mut out,
            None,
            &selection,
            &set,
        )?;
        Ok(out)
    }

    #[test]
    #[expect(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
    )]
    fn waived_review_is_not_complete_even_if_provider_partition_is_complete() {
        use critx_protocol::review::{
            FORMAT, Waiver, WaiverClass,
            packet::WaiverSource,
            reduction::{Basis, Decision},
        };
        let b = Bytes::of(Key::parse("review.json").unwrap(), b"review");
        let rr = reference(&b, FORMAT);
        let waiver = Waiver {
            actor: "person".into(),
            unit: "one".into(),
            revision: b.clone(),
            item_sha256: b.sha256.clone(),
            class: WaiverClass::Excluded,
            reason: "outside scope".into(),
        };
        let result = PacketReview {
            head: reference(
                &Bytes::of(Key::parse("head").unwrap(), b"head"),
                w::PACKET_FORMAT,
            ),
            base: None,
            limiting: BTreeSet::default(),
            classification: BTreeMap::default(),
            decisions: [("item".into(), Decision::Waived(Basis::Excluded))].into(),
            waived: [(
                "item".into(),
                WaiverSource {
                    review: rr.clone(),
                    user: "person".into(),
                    statement: Statement::Waiver(waiver),
                },
            )]
            .into(),
            pending: BTreeMap::default(),
            queue: vec![],
            complete: true,
            advisory: BTreeSet::default(),
        };
        let mut e = Examination::new(Purpose::Analyze);
        review_rows(result, BTreeMap::new(), true, &mut e);
        assert_eq!(
            e.options["review_statements"]["item"]["statement"]["reason"],
            "outside scope"
        );
        assert_eq!(e.obligations[0].outcome, Outcome::Unknown);
        assert_eq!(e.obligations[1].evidence, [raw(&rr)]);
    }
}
