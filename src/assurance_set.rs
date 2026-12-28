//! Examine pinned cases and their cross-case support in `critx.assurance-set/1`.
//!
//! Select [`FORMAT`] on the single delivery subject of [`crate::examine`] for
//! `analyze`, `verify` or `validate`. The inventory and descriptor independently
//! pin each original. Only matched inventory members can supply evidence.
use crate::assurance_case::Argument;
use crate::{
    ArtifactSet, Bytes, Code, ExamResult, Examination, Expected, GsnSelection, Key, Limits,
    Outcome, RecordRef, Refusal, SealedArtifact, Selection, assurance_case, examine::invalid, raw,
};
use critx_wire::{BodyStatus, Sha256Hex};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

mod graph;

/// Explicit reader ID. A set is neither a lifecycle view nor a native edge reader.
pub const FORMAT: &str = "critx.assurance-set/1";
const MAX_CASES: usize = 32;
pub(crate) const MAX_BYTES: usize = 1 << 20;
const MAX_TOTAL: u64 = 16 << 20;
const MAX_ITEMS: usize = 4096;

pub(crate) fn limits() -> Value {
    json!({"max_cases":MAX_CASES,"max_descriptor_bytes":MAX_BYTES,"max_case_bytes":MAX_BYTES,
        "max_case_bytes_total":MAX_TOTAL,"max_nodes_per_case":assurance_case::MAX_ITEMS,
        "max_links_per_case":assurance_case::MAX_ITEMS,"max_nodes":MAX_ITEMS,"max_links":MAX_ITEMS,
        "max_container_entries":assurance_case::MAX_ITEMS})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    format: String,
    root: String,
    cases: Vec<Pin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    id: String,
    key: Key,
    byte_len: u64,
    sha256: Sha256Hex,
}

struct Budget<'a> {
    limits: &'a Limits,
    remaining: &'a mut usize,
    bytes: u64,
    nodes: usize,
    links: usize,
    bindings: Option<usize>,
}

impl<'a> Budget<'a> {
    fn new(limits: &'a Limits, remaining: &'a mut usize, focused: bool) -> Self {
        Self {
            limits,
            remaining,
            bytes: limits.artifacts.max_total_bytes,
            nodes: MAX_ITEMS,
            links: MAX_ITEMS,
            bindings: focused.then_some(crate::gsn::MAX_BINDINGS),
        }
    }

    fn parse(&mut self, key: &Key, bytes: &[u8]) -> ExamResult<Value> {
        self.bytes = self.bytes.checked_sub(bytes.len() as u64).ok_or_else(|| {
            Refusal::limit("artifacts/max_total_bytes", Some(key.clone()), "/cases")
        })?;
        let mut json = self.limits.json;
        json.max_bytes = json.max_bytes.min(MAX_BYTES);
        json.max_container_entries = json.max_container_entries.min(assurance_case::MAX_ITEMS);
        critx_wire::parse_bounded_json_with_budget(bytes, json, self.remaining).map_err(|e| {
            let mut error = Refusal::from(e);
            error.key = Some(key.clone());
            error
        })
    }

    fn charge(&mut self, key: &Key, doc: &Value) -> ExamResult<()> {
        for (at, left) in [("/nodes", &mut self.nodes), ("/links", &mut self.links)] {
            let count = doc
                .pointer(at)
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            if count > assurance_case::MAX_ITEMS || count > *left {
                return Err(Refusal::new(Code::Limit, Some(key.clone()), at));
            }
            *left -= count;
        }
        // Each citation can repeat a long resolved inventory key and its case binding.
        if let Some(left) = &mut self.bindings {
            for node in doc
                .get("nodes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let count = usize::from(node.get("evidence").is_some())
                    + node
                        .get("cites")
                        .and_then(Value::as_array)
                        .map_or(0, Vec::len);
                *left = left.checked_sub(count).ok_or_else(|| {
                    Refusal::limit("gsn/max_bindings", Some(key.clone()), "/nodes")
                })?;
            }
        }
        Ok(())
    }
}

pub(crate) fn case_id(id: &str) -> bool {
    id.starts_with(|c: char| c.is_ascii_alphabetic())
        && assurance_case::element_id(Some(id)).is_some()
}

impl Descriptor {
    fn read(value: Value, subject: &Key, limits: &Limits) -> ExamResult<Self> {
        if subject.as_str().contains('/') {
            return Err(invalid("/subjects"));
        }
        subject.check_destination()?;
        let Some(cases) = value.get("cases").and_then(Value::as_array) else {
            return Err(invalid("/cases"));
        };
        if cases.len() > MAX_CASES {
            return Err(Refusal::new(Code::Limit, None, "/cases"));
        }
        // Derived struct deserialization also accepts positional arrays.
        if let Some(index) = cases.iter().position(|pin| !pin.is_object()) {
            return Err(invalid(&format!("/cases/{index}")));
        }
        let Ok(mut descriptor) = serde_json::from_value::<Self>(value) else {
            return Err(invalid("/descriptor"));
        };
        if descriptor.format != FORMAT {
            return Err(invalid("/format"));
        }
        let mut ids = BTreeSet::new();
        let mut keys = vec![SealedArtifact {
            key: subject.as_str(),
            bytes: &[],
        }];
        let mut left = MAX_TOTAL;
        for (index, pin) in descriptor.cases.iter().enumerate() {
            if !case_id(&pin.id) || !ids.insert(pin.id.as_str()) {
                return Err(invalid(&format!("/cases/{index}/id")));
            }
            pin.key.check_destination()?;
            keys.push(SealedArtifact {
                key: pin.key.as_str(),
                bytes: &[],
            });
            if pin.byte_len > MAX_BYTES as u64 || pin.byte_len > left {
                return Err(Refusal::new(
                    Code::Limit,
                    None,
                    format!("/cases/{index}/byte_len"),
                ));
            }
            left -= pin.byte_len;
        }
        if !ids.contains(descriptor.root.as_str()) {
            return Err(invalid("/root"));
        }
        // Check alias and file/directory conflicts even for absent members.
        ArtifactSet::new(&keys, limits.artifacts)?;
        descriptor.cases.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        Ok(descriptor)
    }
}

type Members<'a> = BTreeMap<&'a Key, (&'a Bytes, BodyStatus)>;

struct Case {
    binding: Bytes,
    document: Value,
    local: assurance_case::Examination,
    argument: Argument,
}

// The inventory pass has already checked the length and digest of this
// exact key in the delivery view. A declared digest alone is not evidence.
fn matched_digest(members: &Members<'_>, path: &str) -> Option<String> {
    let key = Key::parse(path).ok()?;
    let (entry, BodyStatus::Match) = members.get(&key)? else {
        return None;
    };
    Some(entry.sha256.to_artifact_digest().to_string())
}

pub(crate) fn standalone(
    subject: &RecordRef,
    body: &[u8],
    members: &Members<'_>,
) -> ExamResult<assurance_case::Examination> {
    // Keep the standalone reader's strict bounds and structural defect rows.
    // Neither supported revision can substitute for the one selected.
    let document = crate::parse_strict_json(body).ok();
    if let Some(format @ (assurance_case::FORMAT | assurance_case::FORMAT_V1)) = document
        .as_ref()
        .and_then(|doc| doc.get("format"))
        .and_then(Value::as_str)
        && format != subject.format
    {
        return Err(Refusal::new(
            Code::MalformedInput,
            Some(subject.key.clone()),
            "/format",
        ));
    }
    Ok(assurance_case::examine_document(
        subject.key.as_str(),
        document.as_ref(),
        None,
        &mut |path| matched_digest(members, path),
    ))
}

fn read_case(binding: Bytes, document: Value, members: &Members<'_>) -> Case {
    let mut argument = Argument::default();
    let local = assurance_case::examine_document(
        binding.key.as_str(),
        Some(&document),
        Some(&mut argument),
        &mut |path| matched_digest(members, path),
    );
    Case {
        binding,
        document,
        local,
        argument,
    }
}

fn evidence(
    id: &str,
    binding: &Bytes,
    local: &mut assurance_case::Examination,
    members: &Members<'_>,
    out: &mut Examination,
) {
    for (criterion, bindings) in [
        ("solution", &mut local.bindings),
        ("citation", &mut local.citations),
    ] {
        for row in bindings {
            let member = row
                .key
                .as_deref()
                .and_then(|k| Key::parse(k).ok())
                .and_then(|key| members.get(&key));
            let mut cited = vec![binding.clone()];
            let (outcome, status) = match member {
                Some((original, BodyStatus::Match)) => {
                    cited.push((*original).clone());
                    (
                        if row.status == "matched" {
                            Outcome::Pass
                        } else {
                            Outcome::Fail
                        },
                        row.status,
                    )
                }
                Some((_, BodyStatus::BindingMismatch)) => (Outcome::Fail, "inventory_mismatch"),
                _ if row.key.is_none() => (Outcome::Fail, row.status),
                _ => (Outcome::Unknown, "absent"),
            };
            row.status = status;
            out.row(
                criterion,
                &graph::name(id, &row.solution),
                outcome,
                format!("{status}: {}", row.key.as_deref().unwrap_or(&row.path)),
                cited,
            );
        }
    }
}

fn original(
    pin: Pin,
    descriptor: &Bytes,
    set: &ArtifactSet<'_>,
    members: &Members<'_>,
    budget: &mut Budget<'_>,
    out: &mut Examination,
) -> ExamResult<Option<Case>> {
    let binding = Bytes {
        key: pin.key,
        byte_len: pin.byte_len,
        sha256: pin.sha256,
    };
    out.expected.push(Expected {
        id: pin.id.clone(),
        binding: Some(binding.clone()),
    });
    let mut cited = vec![descriptor.clone()];
    let (outcome, reason) = match members.get(&binding.key) {
        None => (Outcome::Unknown, "not_in_inventory"),
        Some((_, BodyStatus::MissingBody)) => (Outcome::Unknown, "missing_body"),
        Some((_, BodyStatus::BindingMismatch)) => {
            cited.push(Bytes::of(binding.key.clone(), set.get(&binding.key)?));
            (Outcome::Fail, "inventory_mismatch")
        }
        Some((actual, BodyStatus::Match)) => {
            cited.push((*actual).clone());
            if **actual == binding {
                (Outcome::Pass, "matched")
            } else {
                (Outcome::Fail, "pin_mismatch")
            }
        }
    };
    out.row("case-original", &pin.id, outcome, reason, cited);
    if outcome != Outcome::Pass {
        return Ok(None);
    }
    let document = budget.parse(&binding.key, set.get(&binding.key)?)?;
    budget.charge(&binding.key, &document)?;
    if document.get("format").and_then(Value::as_str) != Some(assurance_case::FORMAT) {
        out.row(
            "case-format",
            &pin.id,
            Outcome::Fail,
            "expected critx.assurance-case/2",
            vec![binding],
        );
        return Ok(None);
    }
    let mut case = read_case(binding, document, members);
    let Case { binding, local, .. } = &mut case;
    let identified = local.case_id.as_deref() == Some(&pin.id);
    if !identified {
        out.row(
            "case-id",
            &pin.id,
            Outcome::Fail,
            "case.id differs from descriptor",
            vec![binding.clone()],
        );
    }
    for defect in &local.defects {
        out.row(
            defect.code,
            &format!("{}:{}", pin.id, defect.element),
            Outcome::Fail,
            defect.detail,
            vec![binding.clone()],
        );
    }
    evidence(&pin.id, binding, local, members, out);
    if !identified || !local.structure_ok() {
        return Ok(None);
    }
    Ok(Some(case))
}

pub(crate) fn single(
    subject: &RecordRef,
    body: &[u8],
    members: &Members<'_>,
    limits: &Limits,
    remaining: &mut usize,
    selection: &GsnSelection,
    out: &mut Examination,
) -> ExamResult<Option<Argument>> {
    // Do not admit a wider container than the standalone strict JSON reader.
    let mut single = *limits;
    single.json.max_container_entries = limits
        .json
        .max_container_entries
        .min(crate::policy::MAX_SELECTED_FILES);
    let mut budget = Budget::new(&single, remaining, true);
    let document = budget.parse(&subject.key, body)?;
    if document.get("format").and_then(Value::as_str) != Some(assurance_case::FORMAT) {
        return Err(invalid("/format"));
    }
    budget.charge(&subject.key, &document)?;
    let mut case = read_case(raw(subject), document, members);
    if selection.case_check {
        out.options.insert(
            "assurance_case_check".into(),
            json!({"reader":assurance_case::FORMAT,"limits":crate::gsn::limits()}),
        );
    }
    let focus = selection.focus.as_ref();
    case.local.record(subject, out, false);
    let mut argument = case.local.structure_ok().then_some(case.argument);
    if let Some(facts) = &mut argument {
        evidence("", &case.binding, &mut case.local, members, out);
        facts.bounded &= graph::single(case, focus, out)?;
    } else if let Some(focus) = focus {
        focus.unexamined(out, "invalid case structure");
    }
    // A selected premise can stand while other required case checks remain open.
    let outcome = if out.complete() {
        Outcome::Pass
    } else if out.obligations.iter().any(|r| r.outcome == Outcome::Fail) {
        Outcome::Fail
    } else {
        Outcome::Unknown
    };
    out.row(
        "completeness",
        subject.key.as_str(),
        outcome,
        "completeness",
        vec![raw(subject)],
    );
    Ok(argument)
}

pub(crate) fn examine(
    selection: &Selection,
    body: &[u8],
    set: &ArtifactSet<'_>,
    members: &Members<'_>,
    limits: &Limits,
    remaining: &mut usize,
    out: &mut Examination,
) -> ExamResult<Option<Argument>> {
    let [subject] = selection.subjects.as_slice() else {
        return Err(invalid("/subjects"));
    };
    let focus = selection.gsn.as_ref().and_then(|s| s.focus.as_ref());
    let mut budget = Budget::new(limits, remaining, focus.is_some());
    let descriptor = Descriptor::read(budget.parse(&subject.key, body)?, &subject.key, limits)?;
    let binding = raw(subject);
    out.reader("critx-cert");
    out.options.insert(
        "assurance_set".into(),
        json!({"reader":FORMAT,"root":descriptor.root,"limits":self::limits()}),
    );
    let mut cases = BTreeMap::new();
    let selected: BTreeSet<_> = descriptor.cases.iter().map(|pin| pin.id.clone()).collect();
    for pin in descriptor.cases {
        let id = pin.id.clone();
        if let Some(case) = original(pin, &binding, set, members, &mut budget, out)? {
            cases.insert(id, case);
        }
    }
    let supported = graph::evaluate(&descriptor.root, &binding, &selected, &cases, focus, out)?;
    // Missing or malformed members leave the challenge population unknown.
    Ok((cases.len() == selected.len()).then(|| Argument {
        bounded: supported
            && cases
                .get(&descriptor.root)
                .is_some_and(|case| case.argument.bounded),
        challenges: cases.values().map(|case| case.argument.challenges).sum(),
        unresolved: cases.values().map(|case| case.argument.unresolved).sum(),
    }))
}

#[cfg(test)]
#[test]
fn focused_binding_budget_counts_citations_and_solutions_across_cases() -> ExamResult<()> {
    let limits = Limits::default();
    let mut remaining = limits.json.max_nodes;
    let mut budget = Budget::new(&limits, &mut remaining, true);
    // Charge just the shapes read by the budget, without materializing 16,384 evidence rows.
    let context = json!({"cites": vec![Value::Null; 64]});
    let batch = json!({"nodes": vec![context; 16]});
    for i in 0..16 {
        budget.charge(&Key::parse(&format!("case{i}.json"))?, &batch)?;
    }
    let key = Key::parse("last.json")?;
    let extra = json!({"nodes":[{"evidence":{}}]});
    assert!(matches!(budget.charge(&key, &extra), Err(e)
        if e.code == Code::Limit && e.key == Some(key)
            && e.node_pointer.as_deref() == Some("/nodes")
            && e.next == critx_wire::Action::SelectLess));
    Ok(())
}
