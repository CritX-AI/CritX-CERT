//! Purpose dispatch never selects a reader from a supplied document's format field.
#[cfg(feature = "archive")]
use crate::archive;
#[cfg(feature = "db-snapshots")]
use crate::database;
#[cfg(feature = "review-graph")]
use crate::review;
#[cfg(feature = "transformation-receipts")]
use crate::transformation;
use crate::{
    ArtifactSet, Basis, BindingViews, Bytes, Code, ExamResult, Examination, Expected, FORMAT, Key,
    Limits, Outcome, Purpose, RecordRef, Refusal, SealedArtifact, ViewId, analysis, assurance_case,
    assurance_set, capabilities, guidelines, lints, packet, policy, raw, reference, report_policy,
    run_compare, tool_report,
};
use critx_protocol as protocol;
use critx_wire::BodyStatus;
use std::collections::BTreeMap;

#[derive(Debug, Default)]
pub struct Selection {
    pub inventory: Option<RecordRef>,
    pub subjects: Vec<RecordRef>,
    /// Select a whole-case check or a focused case or set analysis with [`crate::GsnSelection`].
    pub gsn: Option<crate::GsnSelection>,
    /// Supplied keys when the transport has a population; directories are never enumerated.
    pub offered: std::collections::BTreeSet<Key>,
    pub views: BTreeMap<ViewId, RecordRef>,
    pub packet_plan: Option<critx_wire::Sha256Hex>,
    pub packet_profile: Option<critx_wire::Sha256Hex>,
    pub packet_level: Option<critx_wire::packet::Level>,
    pub packet_base: Option<RecordRef>,
    pub openings: Option<RecordRef>,
    /// Public occurrence path to independently selected private body.
    pub withheld: BTreeMap<Key, Bytes>,
    pub policy: Option<RecordRef>,
    pub preset: Option<String>,
    pub lint_context: Option<Bytes>,
    pub mapping: Option<Bytes>,
    pub discovery: Vec<Bytes>,
    pub scan_subjects: Vec<Bytes>,
    pub original: Option<RecordRef>,
    pub relation: Option<String>,
    /// Independently selected role -> (output key, validator ID).
    pub outputs: BTreeMap<String, BTreeMap<Key, String>>,
    pub plan: Option<RecordRef>,
    pub requirements: Option<RecordRef>,
    /// Required interpretations of external lifecycle edges, by original key.
    pub native: BTreeMap<Key, String>,
    pub independent: bool,
    /// Admission and receipt pairs selected in matching order by the caller.
    /// With these pairs, supply the host's examined review in `subjects` and its bound `requirements`.
    pub review_route: Vec<(RecordRef, RecordRef)>,
    pub pins: Option<RecordRef>,
    pub as_of: Option<u64>,
    pub carriers: BTreeMap<Key, String>,
    pub packet_reviews: Vec<String>,
    pub parameters: Vec<String>,
    #[cfg(feature = "db-snapshots")]
    pub database: Option<database::Selection>,
}
pub(crate) fn invalid(pointer: &str) -> Refusal {
    Refusal::new(Code::MalformedInput, None, pointer)
}
// Never turn a prefix into a different key. For a long pointer retain the
// nearest complete ancestor, without keeping the rejected string's allocation.
pub(crate) fn bound_location(mut r: Refusal, max_key_bytes: usize) -> Refusal {
    let oversized = |k: &Key| k.as_str().len() > max_key_bytes;
    if r.key.as_ref().is_some_and(oversized) {
        r.key = None;
    }
    if r.inventory_key.as_deref().is_some_and(oversized) {
        r.inventory_key = None;
    }
    for site in std::iter::once(&mut r.pointer).chain(&mut r.node_pointer) {
        const MAX_POINTER: usize = 4096;
        if site.len() > MAX_POINTER {
            let prefix = &site[..site.floor_char_boundary(MAX_POINTER + 1)];
            *site = prefix
                .rsplit_once('/')
                .map_or("", |(parent, _)| parent)
                .into();
        }
    }
    r
}

pub(crate) fn reason(e: Refusal, limits: &Limits) -> String {
    let e = bound_location(e, limits.artifacts.max_key_bytes);
    let mut location = serde_json::Map::from_iter([
        ("code".into(), serde_json::json!(e.code)),
        ("key".into(), serde_json::json!(e.key)),
        ("pointer".into(), serde_json::json!(e.pointer)),
    ]);
    if let Some(site) = &e.node_pointer {
        location.insert("node_pointer".into(), serde_json::json!(site));
    }
    if let Some(inventory) = &e.inventory_key {
        location.insert("inventory_key".into(), serde_json::json!(inventory));
    }
    if let Some(position) = &e.position {
        location.insert("position".into(), serde_json::json!(position));
    }
    serde_json::Value::Object(location).to_string()
}
pub(crate) fn unavailable(r: &RecordRef) -> Refusal {
    // An unrecognized reader argument is not an admitted identifier.
    Refusal::new(Code::UnsupportedFormat, Some(r.key.clone()), "/readers")
}
pub(crate) fn delivery<'v, 'a>(v: &'v BindingViews<'a>) -> ExamResult<&'v ArtifactSet<'a>> {
    v.sets
        .get(&ViewId::Delivery)
        .ok_or_else(|| Refusal::new(Code::MissingArtifact, None, "/delivery"))
}
fn native_reader(id: &str) -> Option<&'static str> {
    match id {
        FORMAT | assurance_case::FORMAT | assurance_case::FORMAT_V1 => Some("critx-cert"),
        "critx-native/2"
        | critx_wire::PROOF_RECEIPT_FORMAT
        | protocol::review::FORMAT
        | protocol::equivalence::INSTRUMENTATION_EQUIVALENCE_FORMAT
        | protocol::measurement::TARGET_MEASUREMENT_FORMAT
        | crate::add_bundle::FORMAT => Some("critx-protocol"),
        id if capabilities::LIFECYCLE.contains(&id) => Some("critx-protocol"),
        id if crate::measurement::READERS.contains(&id) => Some("regen-core"),
        _ => None,
    }
}
pub(crate) fn decode_native(
    r: &RecordRef,
    body: &[u8],
    set: &ArtifactSet<'_>,
    limits: &Limits,
    nodes: &mut usize,
) -> ExamResult<()> {
    match r.format.as_str() {
        id if crate::measurement::READERS.contains(&id) => {
            crate::measurement::check(r, body, limits)?;
        }
        "critx-native/2" => {
            // The only installed native envelope contract in this build is proof_receipt.
            // Classify the kind without publishing input names before typed admission.
            let header = critx_wire::parse_record_json(body, limits.json, |parent, field| {
                parent.is_empty() && matches!(field, "format" | "kind" | "payload")
            })?;
            if header.get("format").and_then(serde_json::Value::as_str) == Some("critx-native/2")
                && header
                    .get("kind")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|k| !k.is_empty() && k != "proof_receipt")
            {
                return Err(Refusal::new(
                    Code::UnsupportedFormat,
                    Some(r.key.clone()),
                    "/kind",
                ));
            }
            protocol::checks::ProofReceipt::decode_native(
                body,
                limits,
                critx_wire::ReleaseBinding::Independent,
                &[],
            )?;
        }
        protocol::review::FORMAT => {
            protocol::review::decode(body, limits)?;
        }
        protocol::equivalence::INSTRUMENTATION_EQUIVALENCE_FORMAT => {
            protocol::equivalence::InstrumentationEquivalence::decode_with_limits(body, limits)?;
        }
        protocol::measurement::TARGET_MEASUREMENT_FORMAT => {
            protocol::measurement::TargetMeasurement::decode_with_limits(body, limits)?;
        }
        crate::add_bundle::FORMAT => {
            crate::add_bundle::decode(body, limits, nodes)?;
        }
        FORMAT => {
            Examination::decode(body, limits)?;
        }
        critx_wire::PROOF_RECEIPT_FORMAT => {
            protocol::checks::ProofReceipt::decode(body, limits)?;
        }
        assurance_case::FORMAT | assurance_case::FORMAT_V1 => {
            let case = assurance_case::examine(r.key.as_str(), body, &|k| {
                Key::parse(k).ok().and_then(|key| set.get(&key).ok())
            });
            if !case.structure_ok()
                || critx_wire::parse_bounded_json(body, limits.json)?
                    .get("format")
                    .and_then(serde_json::Value::as_str)
                    != Some(r.format.as_str())
            {
                return Err(invalid("/format"));
            }
        }
        _ => {
            protocol::decode(&r.format, body, limits).map_err(|e| {
                if e.code == Code::UnsupportedFormat {
                    unavailable(r)
                } else {
                    e
                }
            })?;
        }
    }
    Ok(())
}
pub(crate) fn check_view(id: &ViewId, limits: &Limits) -> ExamResult<()> {
    if let ViewId::Baseline(k) | ViewId::Attempt(k) | ViewId::AttemptInputs(k) = id
        && k.as_str().len() > limits.artifacts.max_key_bytes
    {
        return Err(Refusal::limit("artifacts/max_key_bytes", None, "/views"));
    }
    Ok(())
}

fn view_pointer(name: &str) -> String {
    format!("/views/{}", name.replace('~', "~0").replace('/', "~1"))
}

fn view_name(id: &ViewId) -> String {
    match id {
        ViewId::Baseline(k) => format!("baseline:{k}"),
        ViewId::Attempt(k) => format!("attempt:{k}"),
        ViewId::AttemptInputs(k) => format!("inputs:{k}"),
        ViewId::Delivery => "delivery".into(),
    }
}
#[expect(
    clippy::too_many_lines,
    reason = "baseline site (ci/lint-sites.toml): records the effective inputs, limits and views for the canonical examination."
)]
fn record_selections(
    purpose: Purpose,
    s: &Selection,
    views: &BindingViews<'_>,
    limits: &Limits,
    cache: &mut analysis::SupportCache,
    out: &mut Examination,
) -> ExamResult<()> {
    use std::collections::BTreeSet;
    out.options
        .insert("limits".into(), capabilities::limits(limits));
    if !s.offered.is_empty() && purpose != Purpose::Audit {
        return Err(invalid("/offered"));
    }
    if purpose == Purpose::Audit {
        out.options
            .insert("offered".into(), serde_json::json!(s.offered));
    }
    if !s.native.is_empty() {
        out.options
            .insert("native".into(), serde_json::json!(s.native));
    }
    if views.sets.len() == 1 && s.views.is_empty() {
        return Ok(());
    }
    // Follow the protocol's typed references; inventory membership alone never cites a view.
    let mut used = BTreeSet::new();
    if let Some(base) = &s.packet_base {
        used.insert(ViewId::Baseline(base.key.clone()));
    }
    if purpose == Purpose::Assess {
        used.extend(
            s.subjects
                .iter()
                .filter(|r| r.format == "critx.guidelines/2")
                .map(|r| ViewId::Baseline(r.key.clone())),
        );
    }
    let mut seen = BTreeSet::new();
    let mut todo: Vec<_> = s
        .subjects
        .iter()
        .chain(&s.original)
        .cloned()
        .map(|r| (ViewId::Delivery, r))
        .collect();
    while let Some((parent, r)) = todo.pop() {
        if !matches!(
            purpose,
            Purpose::Validate
                | Purpose::Test
                | Purpose::Analyze
                | Purpose::Verify
                | Purpose::Assess
        ) || !capabilities::LIFECYCLE.contains(&r.format.as_str())
        {
            continue;
        }
        let loc = match r.format.as_str() {
            protocol::Plan::FORMAT => ViewId::Baseline(r.key.clone()),
            protocol::Run::FORMAT => ViewId::Attempt(r.key.clone()),
            _ => parent.clone(),
        };
        used.insert(loc.clone());
        if r.format == protocol::Run::FORMAT {
            used.insert(ViewId::AttemptInputs(r.key.clone()));
        }
        let Some(set) = views.sets.get(&parent) else {
            continue;
        };
        let record = cache.record(&r, &parent, set, limits)?;
        // Bind in each citing view, but follow a record's edges in its owning view once.
        if !seen.insert((loc.clone(), r.key.clone(), r.sha256.clone(), r.byte_len)) {
            continue;
        }
        let mut queued = BTreeSet::new();
        for (role, edge) in protocol::references(&record) {
            if let protocol::EdgeRef::Typed(rr) = edge
                && (role
                    .expected
                    .is_some_and(|f| capabilities::LIFECYCLE.contains(&f))
                    || (matches!(record.as_ref(), protocol::Record::Decision(_))
                        && role.pointer.starts_with("/results/")
                        && rr.format == protocol::Run::FORMAT))
                && !(role.pointer == "/predecessor" && rr.format == protocol::Plan::FORMAT)
            {
                cache.nodes = cache
                    .nodes
                    .checked_sub(1)
                    .ok_or_else(|| Refusal::new(Code::Limit, Some(r.key.clone()), "/references"))?;
                if !queued.insert((&rr.key, &rr.sha256, rr.byte_len, &rr.format)) {
                    continue;
                }
                todo.push((loc.clone(), rr.clone()));
            }
        }
    }
    let mut bindings = BTreeMap::new();
    for id in views
        .sets
        .keys()
        .filter(|v| **v != ViewId::Delivery)
        .chain(s.views.keys())
    {
        let name = view_name(id);
        let err = || {
            let key = match id {
                ViewId::Baseline(k) | ViewId::Attempt(k) | ViewId::AttemptInputs(k) => {
                    Some(k.clone())
                }
                ViewId::Delivery => None,
            };
            Refusal::new(Code::InvalidRelationship, key, view_pointer(&name))
        };
        if !used.contains(id) {
            return Err(err());
        }
        if bindings.contains_key(&name) {
            continue;
        }
        let rr = s.views.get(id).ok_or_else(err)?;
        views.sets.get(id).ok_or_else(err)?;
        bindings.insert(name, rr);
    }
    out.options
        .insert("views".into(), serde_json::json!(bindings));
    Ok(())
}
/// Inspect only the caller's bindings. Consumers holding a citation pass it unchanged.
/// Run the examination inside [`crate::on_examination_stack`]; a platform main
/// thread or caller-created thread may not have enough stack for packet reviews.
/// # Errors
/// Returns a refusal if the selection cannot be examined under the supplied views and limits.
pub fn examine(
    purpose: Purpose,
    s: &Selection,
    views: BindingViews<'_>,
    limits: &Limits,
) -> ExamResult<Examination> {
    examine_cached(
        purpose,
        s,
        views,
        limits,
        &mut analysis::SupportCache::new(limits),
    )
}
pub(crate) fn examine_cached(
    purpose: Purpose,
    s: &Selection,
    views: BindingViews<'_>,
    limits: &Limits,
    cache: &mut analysis::SupportCache,
) -> ExamResult<Examination> {
    examine_views(purpose, s, views, limits, cache).map_err(|mut e| {
        if e.key.is_none() {
            e.key = s
                .subjects
                .first()
                .or(s.inventory.as_ref())
                .filter(|r| r.key.as_str().len() <= limits.artifacts.max_key_bytes)
                .map(|r| r.key.clone());
        }
        if e.pointer.is_empty() {
            e.pointer = "/entry".into();
        }
        bound_location(e, limits.artifacts.max_key_bytes)
    })
}
fn examine_views(
    purpose: Purpose,
    s: &Selection,
    mut views: BindingViews<'_>,
    limits: &Limits,
    cache: &mut analysis::SupportCache,
) -> ExamResult<Examination> {
    if let Some(focus) = &s.gsn {
        let [subject] = s.subjects.as_slice() else {
            return Err(invalid("/subjects"));
        };
        focus.check(purpose, Some(&subject.format), s.inventory.is_some())?;
        if !s.views.is_empty() {
            return Err(focus.incompatible("/views"));
        }
        if s.plan.is_some() {
            return Err(focus.incompatible("/plan"));
        }
    }
    for id in s.views.keys().chain(views.sets.keys()) {
        check_view(id, limits)?;
    }
    // Keep the original delivery index. For other views only inventory members may be read.
    let manifests = s
        .views
        .iter()
        .map(|(id, r)| {
            let set = views.sets.get(id).ok_or_else(|| {
                Refusal::new(Code::MissingArtifact, Some(r.key.clone()), "/views")
            })?;
            Ok((id, r, cache.inventory(r, None, set, limits)?))
        })
        .collect::<ExamResult<Vec<_>>>()?;
    let mut bounded = BindingViews {
        other_decisions: views.other_decisions,
        other_plans: views.other_plans,
        other_verdicts: views.other_verdicts,
        ..Default::default()
    };
    for (id, r, entries) in &manifests {
        if **id == ViewId::Delivery {
            return Err(invalid("/views/delivery"));
        }
        let set = views.sets.remove(*id).ok_or_else(|| invalid("/views"))?;
        let mut originals = Vec::with_capacity(entries.len() + 1);
        for b in entries.values() {
            originals.push(SealedArtifact {
                key: b.key.as_str(),
                bytes: set.bind_bytes(b)?,
            });
        }
        originals.push(SealedArtifact {
            key: r.key.as_str(),
            bytes: set.bind(r)?,
        });
        for &(key, bytes) in critx_protocol::BUILTIN_PROFILES {
            if !entries.contains_key(&Key::parse(key)?) {
                originals.push(SealedArtifact { key, bytes });
            }
        }
        bounded.sets.insert(
            (*id).clone(),
            ArtifactSet::new(&originals, limits.artifacts)?,
        );
    }
    bounded.sets.insert(
        ViewId::Delivery,
        views
            .sets
            .remove(&ViewId::Delivery)
            .ok_or_else(|| invalid("/delivery"))?,
    );
    if let Some(id) = views.sets.keys().next() {
        return Err(Refusal::new(
            Code::InvalidRelationship,
            None,
            view_pointer(&view_name(id)),
        ));
    }
    examine_selected(purpose, s, &bounded, limits, cache)
}
#[expect(
    clippy::too_many_lines,
    reason = "baseline site (ci/lint-sites.toml): dispatches the seven purposes and appends their ordered obligations to the same examination."
)]
#[cfg_attr(
    any(feature = "review-graph", feature = "archive"),
    expect(
        clippy::map_err_ignore,
        reason = "J-INTERFACE: optional reader failures become fixed refusal categories."
    )
)]
fn examine_selected(
    purpose: Purpose,
    s: &Selection,
    views: &BindingViews<'_>,
    limits: &Limits,
    cache: &mut analysis::SupportCache,
) -> ExamResult<Examination> {
    let set = delivery(views)?;
    let mut out = Examination::new(purpose);
    out.inventory.clone_from(&s.inventory);
    out.subjects = s.subjects.iter().map(raw).collect();
    out.policy.clone_from(&s.policy);
    if s.subjects
        .iter()
        .map(|r| &r.key)
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != s.subjects.len()
    {
        return Err(invalid("/subjects"));
    }
    let declaration = s
        .subjects
        .iter()
        .any(|r| crate::declaration::limit(purpose, &r.format).is_some());
    let recipe = declaration
        && s.subjects
            .iter()
            .any(|r| r.format == protocol::verification::VERIFICATION_RECIPE_FORMAT);
    let multi = declaration
        || s.subjects.iter().any(|r| {
            r.format == assurance_set::FORMAT
                || (r.format == crate::add_bundle::FORMAT
                    && matches!(
                        purpose,
                        Purpose::Analyze | Purpose::Verify | Purpose::Validate
                    ))
        });
    if multi {
        if s.subjects.len() != 1 {
            return Err(invalid("/subjects"));
        }
        if s.inventory.is_none() {
            return Err(invalid("/inventory"));
        }
        if s.plan.is_some() {
            return Err(invalid("/plan"));
        }
    }
    let packet = s
        .subjects
        .iter()
        .any(|r| r.format == critx_wire::packet::PACKET_FORMAT)
        && purpose == Purpose::Analyze;
    let review = purpose == Purpose::Analyze
        && s.subjects
            .iter()
            .any(|r| r.format == protocol::review::FORMAT);
    let tool = !s.subjects.is_empty()
        && s.subjects
            .iter()
            .all(|r| tool_report::READERS.contains(&r.format.as_str()));
    let run =
        !s.subjects.is_empty() && s.subjects.iter().all(|r| r.format == protocol::Run::FORMAT);
    for (bad, ptr) in [
        #[cfg(feature = "db-snapshots")]
        (declaration && s.database.is_some(), "/database"),
        (!packet && s.as_of.is_some(), "/as_of"),
        (!packet && s.packet_plan.is_some(), "/packet_plan"),
        (!packet && s.packet_profile.is_some(), "/packet_profile"),
        (!packet && s.packet_level.is_some(), "/packet_level"),
        (!packet && s.packet_base.is_some(), "/packet_base"),
        (!packet && s.openings.is_some(), "/packet_openings"),
        (!packet && !s.withheld.is_empty(), "/packet_withheld"),
        (!packet && !s.carriers.is_empty(), "/carriers"),
        (!packet && !s.packet_reviews.is_empty(), "/packet_reviews"),
        (!packet && !review && s.pins.is_some(), "/pins"),
        (
            (s.policy.is_some() && purpose != Purpose::Assess)
                || (purpose == Purpose::Assess && s.policy.is_none() && s.preset.is_none()),
            "/policy",
        ),
        (
            !recipe
                && s.lint_context.is_some()
                && (!tool || s.preset.as_deref() != Some("lint-ratchet")),
            "/lint_context",
        ),
        (
            s.preset.is_some()
                && (!matches!(purpose, Purpose::Assess | Purpose::Test) || !(run || tool)),
            "/preset",
        ),
        (
            s.preset.as_deref().is_some_and(|p| {
                !tool_report::PRESETS.contains(&p)
                    || (purpose == Purpose::Test && p != "required-tests-passed")
            }),
            "/preset",
        ),
        (
            (s.mapping.is_some()
                || (!recipe && !s.discovery.is_empty())
                || !s.scan_subjects.is_empty())
                && (!tool || s.preset.is_none()),
            "/preset",
        ),
        (
            s.original.is_some() != s.relation.is_some()
                || (s.original.is_some() && !(run && purpose == Purpose::Verify)),
            "/original",
        ),
        (
            s.relation
                .as_deref()
                .is_some_and(|r| !matches!(r, "exact-bytes" | "member-outcomes")),
            "/relation",
        ),
        (
            !(s.outputs.is_empty()
                || run && matches!(purpose, Purpose::Verify | Purpose::Test | Purpose::Assess)),
            "/outputs",
        ),
        (
            !s.parameters.is_empty() && purpose != Purpose::Assess,
            "/parameters",
        ),
        (
            !(s.review_route.is_empty() || review && s.independent),
            "/route_admission",
        ),
        (s.independent && !review, "/independent"),
        (s.independent && s.requirements.is_none(), "/requirements"),
        (s.requirements.is_some() && !review, "/requirements"),
        (
            !s.native.is_empty() && (purpose != Purpose::Validate || multi),
            "/native",
        ),
    ] {
        if bad {
            return Err(Refusal::new(
                Code::InvalidRelationship,
                s.subjects.first().map(|r| r.key.clone()),
                ptr,
            ));
        }
    }
    record_selections(purpose, s, views, limits, cache, &mut out)?;
    let rows: Vec<_> = if let Some(inv) = &s.inventory {
        out.reader("critx-wire");
        let entries = cache.inventory(inv, Some(&ViewId::Delivery), set, limits)?;
        entries
            .values()
            .map(|b| {
                let status = if set.get(&b.key).is_err() {
                    BodyStatus::MissingBody
                } else if set.bind_bytes(b).is_ok() {
                    BodyStatus::Match
                } else {
                    BodyStatus::BindingMismatch
                };
                (b.clone(), status)
            })
            .collect()
    } else {
        Vec::new()
    };
    let members: BTreeMap<_, _> = rows
        .iter()
        .map(|(b, status)| (&b.key, (b, *status)))
        .collect();
    if !s.review_route.is_empty()
        && s.inventory.is_some()
        && let Some(pin) = &s.requirements
        && !members
            .get(&pin.key)
            .is_some_and(|(b, _)| b.byte_len == pin.byte_len && b.sha256 == pin.sha256)
    {
        return Err(Refusal::new(
            Code::BindingMismatch,
            Some(pin.key.clone()),
            "/requirements_binding",
        ));
    }
    if (purpose == Purpose::Audit || (purpose == Purpose::Assess && s.policy.is_some()))
        && s.inventory.is_none()
    {
        return Err(invalid("/inventory"));
    }
    if purpose == Purpose::Audit {
        for k in &s.offered {
            if !members.contains_key(k) && s.inventory.as_ref().is_none_or(|r| r.key != *k) {
                out.row(
                    "extra",
                    k.as_str(),
                    Outcome::NotChecked,
                    "offered key outside selected inventory; body not checked",
                    vec![],
                );
                out.obligations
                    .last_mut()
                    .ok_or_else(|| invalid("/obligations"))?
                    .required = false;
            }
        }
    }
    if purpose == Purpose::Audit && !s.subjects.is_empty() {
        return Err(invalid("/subjects"));
    }
    if purpose != Purpose::Audit && s.subjects.is_empty() && purpose != Purpose::Assess {
        return Err(invalid("/subjects"));
    }
    if let Some(plan) = &s.plan {
        if !matches!(purpose, Purpose::Test | Purpose::Analyze)
            || plan.format != protocol::Plan::FORMAT
        {
            return Err(invalid("/plan"));
        }
        cache.bind(plan, &ViewId::Delivery, set)?;
        out.basis = Basis::Plan(plan.clone());
    }
    if purpose == Purpose::Verify && s.subjects.len() != 1 {
        return Err(invalid("/subjects"));
    }
    if matches!(purpose, Purpose::Audit | Purpose::Report | Purpose::Assess) {
        for (b, status) in &rows {
            let (o, why) = match status {
                BodyStatus::Match => (Outcome::Pass, "matched"),
                BodyStatus::MissingBody => (Outcome::Unknown, "missing_body"),
                BodyStatus::BindingMismatch => (Outcome::Fail, "binding_mismatch"),
            };
            out.expected.push(Expected {
                id: b.key.to_string(),
                binding: Some(b.clone()),
            });
            out.row(
                "bytes",
                b.key.as_str(),
                o,
                why,
                if *status == BodyStatus::Match {
                    vec![b.clone()]
                } else {
                    vec![]
                },
            );
        }
    }
    if declaration {
        let [subject] = s.subjects.as_slice() else {
            return Err(invalid("/subjects"));
        };
        // Even a detached declaration cannot replace an existing inventory member.
        if members
            .get(&subject.key)
            .is_some_and(|(b, _)| **b != raw(subject))
        {
            return Err(Refusal::new(
                Code::BindingMismatch,
                Some(subject.key.clone()),
                "/subjects",
            ));
        }
        let body = cache.bind(subject, &ViewId::Delivery, set)?;
        let verified = rows
            .iter()
            .filter(|(_, status)| *status == BodyStatus::Match)
            .map(|(b, _)| (&b.key, b))
            .collect();
        let originals = crate::declaration::Originals {
            subject,
            inventory: s.inventory.as_ref().ok_or_else(|| invalid("/input"))?,
            verified: &verified,
            set,
            limits,
        };
        match subject.format.as_str() {
            protocol::verification::VERIFICATION_RECIPE_FORMAT => {
                crate::verification_recipe::examine(body, s, &originals, &mut out)?;
            }
            protocol::equivalence::INSTRUMENTATION_EQUIVALENCE_FORMAT => {
                crate::instrumentation_equivalence::examine(body, &originals, &mut out)?;
            }
            protocol::measurement::TARGET_MEASUREMENT_FORMAT => {
                crate::target_measurement::examine(body, &originals, &mut out)?;
            }
            _ => return Err(unavailable(subject)),
        }
        return Ok(out);
    }
    let mut native = BTreeMap::new();
    let mut guidelines_case = None;
    let mut runs = Vec::new();
    let mut predicates = BTreeMap::new();
    #[cfg(feature = "db-snapshots")]
    if let Some(db) = &s.database {
        let [r] = s.subjects.as_slice() else {
            return Err(invalid("/subjects"));
        };
        if r.format != database::INPUT_FORMAT
            || !matches!(
                purpose,
                Purpose::Report | Purpose::Analyze | Purpose::Validate | Purpose::Assess
            )
        {
            return Err(unavailable(r));
        }
        if let Some(p) = &s.policy {
            if p.format != "critx-cert-policy/1"
                || !members.get(&p.key).is_some_and(|(b, _)| **b == raw(p))
            {
                return Err(invalid("/policy"));
            }
            set.bind(p)?;
        }
        if s.inventory.is_some() && !members.get(&r.key).is_some_and(|(b, _)| **b == raw(r)) {
            return Err(invalid("/subjects"));
        }
        database::evaluate(
            r,
            set,
            db,
            s.policy.as_ref(),
            &s.parameters,
            limits.json,
            &mut out,
        )?;
        return Ok(out);
    }
    for r in &s.subjects {
        if s.inventory.is_some() && !members.get(&r.key).is_some_and(|(b, _)| **b == raw(r)) {
            return Err(Refusal::new(
                Code::BindingMismatch,
                Some(r.key.clone()),
                if s.review_route.is_empty() {
                    "/subjects"
                } else {
                    "/examined_review"
                },
            ));
        }
        let body = match cache.bind(r, &ViewId::Delivery, set) {
            Ok(b) => b,
            Err(e)
                if e.code != Code::Limit
                    && matches!(purpose, Purpose::Report | Purpose::Assess | Purpose::Verify) =>
            {
                out.row(
                    "subject",
                    r.key.as_str(),
                    if e.code == Code::MissingArtifact {
                        Outcome::Unknown
                    } else {
                        Outcome::Fail
                    },
                    reason(e, limits),
                    vec![],
                );
                continue;
            }
            Err(e) => return Err(e),
        };
        let ev = || vec![raw(r)];
        match purpose {
            Purpose::Assess if r.format == "critx.guidelines/2" => {
                let (ok, case, valid) = guidelines::assess(
                    r,
                    body,
                    &rows,
                    set,
                    (
                        s.policy.as_ref().ok_or_else(|| invalid("/policy"))?,
                        views
                            .sets
                            .get(&ViewId::Baseline(r.key.clone()))
                            .ok_or_else(|| {
                                Refusal::new(
                                    Code::MissingArtifact,
                                    Some(r.key.clone()),
                                    "/views/baseline",
                                )
                            })?,
                    ),
                    limits,
                    &mut out,
                )?;
                native.insert(r.key.to_string(), (ok, Some(limits.json)));
                if guidelines_case.replace((case, valid)).is_some() {
                    return Err(invalid("/guidelines_case"));
                }
            }
            Purpose::Report if tool_report::READERS.contains(&r.format.as_str()) => {
                let obs = tool_report::read(&r.format, &raw(r), None, set, limits)?;
                out.reader("critx-cert");
                if obs.mapped() {
                    out.reader("regen-formats");
                }
                out.options
                    .entry("reports".into())
                    .or_insert_with(|| serde_json::json!([]))
                    .as_array_mut()
                    .ok_or_else(|| invalid("/options/reports"))?
                    .push(serde_json::json!({"observations":obs}));
                out.row("report", r.key.as_str(), Outcome::Pass, "decoded", ev());
            }
            Purpose::Test | Purpose::Assess
                if tool_report::READERS.contains(&r.format.as_str()) =>
            {
                let preset = s.preset.as_deref().ok_or_else(|| invalid("/preset"))?;
                let obs = match tool_report::read_scoped(
                    &r.format,
                    &raw(r),
                    s.mapping.as_ref(),
                    set,
                    limits,
                    &s.scan_subjects,
                ) {
                    Ok(o) => o,
                    Err(e @ tool_report::ReadError::Mapping(_)) => {
                        let error = e.record(&mut out);
                        out.row(
                            "mapped-report",
                            r.key.as_str(),
                            Outcome::Fail,
                            reason(error, limits),
                            ev(),
                        );
                        for b in &s.scan_subjects {
                            out.row(
                                preset,
                                b.key.as_str(),
                                Outcome::Unknown,
                                "report_not_read",
                                vec![],
                            );
                        }
                        native.insert(r.key.to_string(), (false, None));
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
                if let Some(context) = &s.lint_context {
                    lints::compare(context, &obs, None, set, limits, &mut out)?;
                } else if s.preset.as_deref() == Some("lint-ratchet") {
                    out.row(
                        "lint-baseline",
                        r.key.as_str(),
                        Outcome::Unknown,
                        "no_selected_baseline",
                        vec![],
                    );
                }
                report_policy::apply(
                    preset,
                    &obs,
                    report_policy::Scope {
                        subjects: &s.scan_subjects,
                        discovery: &s.discovery,
                        whole_input: false,
                    },
                    set,
                    limits,
                    &mut out,
                )?;
                native.insert(r.key.to_string(), (true, None));
            }
            Purpose::Assess | Purpose::Verify | Purpose::Test
                if r.format == protocol::Run::FORMAT
                    && (s.preset.is_some()
                        || purpose == Purpose::Verify
                        || !s.outputs.is_empty()) =>
            {
                let checked = cache.validate(r, views, limits)?;
                let protocol::Record::Run(run) = checked.record else {
                    return Err(invalid("/format"));
                };
                let start = out.obligations.len();
                run_compare::examine_run(r, &run, s, views, limits, cache, &mut out)?;
                if s.preset.is_some() {
                    let attempt = raw(r);
                    for row in out.obligations.iter_mut().skip(start) {
                        if !row.evidence.contains(&attempt) {
                            row.evidence.push(attempt.clone());
                        }
                    }
                    let rows = out
                        .obligations
                        .get(start..)
                        .ok_or_else(|| invalid("/obligations"))?;
                    let receipt_ok = run.tool_receipt.as_ref().is_some_and(|t| {
                        t.omissions.is_empty()
                            && t.termination == protocol::Termination::Code(0)
                            && run.selection.as_ref().is_some_and(|s| s.inputs == t.inputs)
                    });
                    let status = if run.outcome == protocol::Outcome::Failed
                        || rows
                            .iter()
                            .any(|o| o.required && o.outcome == Outcome::Fail)
                    {
                        Outcome::Fail
                    } else if receipt_ok
                        && run.outcome == protocol::Outcome::Completed
                        && rows
                            .iter()
                            .all(|o| !o.required || o.outcome == Outcome::Pass)
                        && rows.iter().any(|o| {
                            matches!(
                                o.criterion.as_str(),
                                "no-error-findings" | "test-member" | "lint-ratchet"
                            ) && o.outcome == Outcome::Pass
                        })
                    {
                        Outcome::Pass
                    } else {
                        Outcome::Unknown
                    };
                    predicates.insert(r.key.clone(), (status, start..out.obligations.len()));
                }
                if purpose != Purpose::Verify {
                    runs.push((r, run));
                }
            }
            Purpose::Report | Purpose::Verify
                if crate::workload::READERS.contains(&r.format.as_str()) =>
            {
                crate::workload::examine(r, body, &members, limits, &mut out)?;
            }
            Purpose::Report | Purpose::Verify if r.format == crate::sbom::FORMAT => {
                crate::sbom::examine(r, body, limits, &mut out)?;
            }
            Purpose::Test | Purpose::Report | Purpose::Verify if r.format == crate::otr::FORMAT => {
                crate::otr::examine(r, body, limits, &mut out)?;
            }
            Purpose::Verify if r.format == crate::coverage::FORMAT => {
                crate::coverage::examine(r, body, &members, limits, &mut out)?;
            }
            Purpose::Verify if r.format == crate::requirement_trace::FORMAT => {
                crate::requirement_trace::examine(r, body, &members, set, limits, &mut out)?;
            }
            Purpose::Report | Purpose::Assess => {
                let decoded = cache.native(r, &ViewId::Delivery, set, limits);
                if let Err(e) = &decoded
                    && e.code == Code::Limit
                {
                    return Err(e.clone());
                }
                if !matches!(&decoded,Err(e) if e.code==Code::UnsupportedFormat) {
                    native.insert(r.key.to_string(), (decoded.is_ok(), Some(limits.json)));
                }
                if let Some(id) = native_reader(&r.format) {
                    out.reader(id);
                }
                if crate::measurement::READERS.contains(&r.format.as_str()) {
                    out.reader("regen-formats");
                }
                out.row(
                    "native",
                    r.key.as_str(),
                    match &decoded {
                        Ok(()) => Outcome::Pass,
                        Err(e) if e.code == Code::UnsupportedFormat => Outcome::NotChecked,
                        Err(_) => Outcome::Fail,
                    },
                    decoded.map_or_else(|e| reason(e, limits), |()| "typed structure".into()),
                    ev(),
                );
            }
            Purpose::Analyze | Purpose::Verify | Purpose::Validate
                if r.format == crate::add_bundle::FORMAT =>
            {
                crate::add_bundle::examine(
                    r,
                    body,
                    set,
                    &members,
                    limits,
                    &mut cache.nodes,
                    &mut out,
                )?;
            }
            Purpose::Analyze | Purpose::Verify | Purpose::Validate
                if r.format == assurance_set::FORMAT =>
            {
                assurance_set::examine(s, body, set, &members, limits, &mut cache.nodes, &mut out)?;
            }
            Purpose::Validate => {
                let checked = cache.validate(r, views, limits).map_err(|e| {
                    if e.code == Code::UnsupportedFormat && e.key.as_ref() == Some(&r.key) {
                        unavailable(r)
                    } else {
                        e
                    }
                })?;
                out.reader("critx-protocol");
                out.row(
                    "lifecycle",
                    r.key.as_str(),
                    Outcome::Pass,
                    "bindings and lifecycle relationships",
                    ev(),
                );
                let mut seen = std::collections::BTreeSet::new();
                let mut decisions = std::collections::BTreeSet::new();
                let mut examined = std::collections::BTreeSet::new();
                for edge in &checked.bound_only {
                    if edge.role.pointer.starts_with("/results/")
                        && decisions.insert(edge.source.clone())
                    {
                        let protocol::Record::Decision(d) = protocol::decode(
                            protocol::Decision::FORMAT,
                            set.get(&edge.source)?,
                            limits,
                        )?
                        else {
                            return Err(invalid("/results"));
                        };
                        for key in analysis::decision_support(&d, views, limits, cache, &mut out)? {
                            examined.insert((edge.source.clone(), key));
                        }
                    }
                }
                for edge in checked.bound_only {
                    let rr = &edge.reference;
                    let target = format!("{}#{}", edge.source, edge.role.pointer);
                    if let Some(id) = s.native.get(&rr.key) {
                        seen.insert(rr.key.clone());
                        if let Some(provider) = native_reader(id) {
                            out.reader(provider);
                        }
                        let expected = reference(&raw(rr), id);
                        out.options.entry("native_bindings".into()).or_insert_with(||serde_json::json!([])).as_array_mut().ok_or_else(|| invalid("/options/native_bindings"))?.push(serde_json::json!({"view":view_name(&edge.view),"selected":expected,"cited":rr}));
                        let check = if id == &rr.format {
                            let v = views
                                .sets
                                .get(&edge.view)
                                .ok_or_else(|| invalid("/views"))?;
                            cache.native(&expected, &edge.view, v, limits)
                        } else {
                            Err(Refusal::new(
                                Code::InvalidRelationship,
                                Some(rr.key.clone()),
                                "/format",
                            ))
                        };
                        if let Err(e) = &check
                            && e.code == Code::Limit
                        {
                            return Err(e.clone());
                        }
                        out.row(
                            "native",
                            &target,
                            if matches!(&check,Err(e) if e.code==Code::UnsupportedFormat) {
                                Outcome::NotChecked
                            } else if check.is_ok() {
                                Outcome::Pass
                            } else {
                                Outcome::Fail
                            },
                            check.map_or_else(
                                |e| reason(e, limits),
                                |()| "selected reader matched".into(),
                            ),
                            vec![raw(rr)],
                        );
                    } else if !examined.contains(&(edge.source.clone(), rr.key.clone())) {
                        out.row(
                            "external",
                            &target,
                            Outcome::NotChecked,
                            "bound only; no content reader selected",
                            vec![raw(rr)],
                        );
                    }
                }
                for k in s.native.keys().filter(|k| !seen.contains(*k)) {
                    out.row(
                        "native",
                        k.as_str(),
                        Outcome::Unknown,
                        "required edge absent",
                        vec![],
                    );
                }
            }
            Purpose::Analyze if r.format == protocol::review::FORMAT => {
                analysis::review(r, body, s, set, limits, &mut out)?;
            }
            Purpose::Analyze if r.format == critx_wire::packet::PACKET_FORMAT => {
                let mut readers = critx_wire::Readers::new();
                for (k, id) in &s.carriers {
                    use crate::carrier::Carrier;
                    use critx_wire::SelectedReader as R;
                    let selected = match id.as_str() {
                        "critx-wire.digest-mention/1" => R::DigestMention,
                        "critx.assurance-case/2" => R::Content {
                            id,
                            reader: &Carrier::Case,
                        },
                        "critx-signed-release" => R::Content {
                            id,
                            reader: &Carrier::Signed,
                        },
                        "regen.outputs" => R::Content {
                            id,
                            reader: &Carrier::Outputs,
                        },
                        "regen.glossary/1" => R::Content {
                            id,
                            reader: &Carrier::Glossary,
                        },
                        f if [
                            critx_wire::packet::ATTESTATION_FORMAT,
                            critx_wire::packet::DERIVATION_FORMAT,
                            critx_wire::packet::DISCLOSURE_FORMAT,
                        ]
                        .contains(&f) =>
                        {
                            R::Binder { format: f }
                        }
                        _ => return Err(invalid("/carriers")),
                    };
                    readers.insert(k.clone(), selected);
                }
                let pins = if let Some(rr) = &s.pins {
                    if rr.format != critx_wire::packet::PINS_FORMAT {
                        return Err(unavailable(rr));
                    }
                    out.options.insert("pins".into(), serde_json::json!(rr));
                    Some(critx_wire::read_pins(set.bind(rr)?, limits)?)
                } else {
                    None
                };
                if let Some(t) = s.as_of {
                    out.options.insert("as_of".into(), t.into());
                }
                out.options
                    .insert("carriers".into(), serde_json::json!(s.carriers));
                packet::analyze(
                    r,
                    set,
                    &readers,
                    limits,
                    &mut out,
                    pins.as_ref(),
                    s,
                    s.packet_base
                        .as_ref()
                        .and_then(|b| views.sets.get(&ViewId::Baseline(b.key.clone())))
                        .unwrap_or(set),
                )?;
            }
            Purpose::Analyze
                if r.format == assurance_case::FORMAT || r.format == assurance_case::FORMAT_V1 =>
            {
                if let Some(focus) = &s.gsn {
                    assurance_set::single(
                        r,
                        body,
                        &members,
                        limits,
                        &mut cache.nodes,
                        focus,
                        &mut out,
                    )?;
                } else {
                    let case = assurance_case::examine(r.key.as_str(), body, &|k| {
                        let key = Key::parse(k).ok()?;
                        let (b, _) = members.get(&key)?;
                        set.bind_bytes(b).ok()
                    });
                    case.record(r, &mut out, true);
                }
            }
            #[cfg(feature = "review-graph")]
            Purpose::Analyze if r.format == "critx-cert.review-inspect/1" => {
                let i =
                    review::inspect(set, std::path::Path::new(r.key.as_str())).map_err(|_| {
                        Refusal::new(Code::MalformedInput, Some(r.key.clone()), "/graph")
                    })?;
                out.reader("critx-protocol");
                for claim in &i.claim_mismatches {
                    out.row("graph-claim", claim, Outcome::Fail, "claim_mismatch", ev());
                }
                out.row(
                    "graph",
                    r.key.as_str(),
                    if !i.claim_mismatches.is_empty() {
                        Outcome::Fail
                    } else if i.complete {
                        Outcome::Pass
                    } else {
                        Outcome::Unknown
                    },
                    "graph, traversal and risk declarations",
                    ev(),
                );
            }
            Purpose::Verify if r.format == "bytes" => {
                if s.inventory.is_none() {
                    return Err(invalid("/inventory"));
                }
                out.row("bytes", r.key.as_str(), Outcome::Pass, "matched", ev());
            }
            Purpose::Verify if r.format == crate::durable::READER => {
                crate::durable::verify(&raw(r), body, &members, set, limits, &mut out)?;
            }
            Purpose::Verify if r.format == critx_wire::PROOF_RECEIPT_FORMAT => {
                analysis::proof(r, body, &rows, limits, &mut out)?;
            }
            #[cfg(feature = "transformation-receipts")]
            Purpose::Verify if r.format == transformation::INPUT_FORMAT => {
                if body.len() > transformation::MAX_MANIFEST_BYTES {
                    return Err(Refusal::new(
                        Code::Limit,
                        Some(r.key.clone()),
                        "/transformation",
                    ));
                }
                let value = critx_wire::parse_bounded_json(body, limits.json).map_err(|error| {
                    let mut refusal = Refusal::from(error);
                    refusal.key = Some(r.key.clone());
                    if refusal.code != Code::Limit {
                        refusal.pointer = "/transformation".into();
                    }
                    refusal
                })?;
                let m = transformation::Manifest::admit(
                    value,
                    body.len(),
                    std::path::Path::new(r.key.as_str()),
                )
                .map_err(|error| {
                    let code = match error {
                        crate::CertError::BoundExceeded { .. } => Code::Limit,
                        _ => Code::MalformedInput,
                    };
                    Refusal::new(code, Some(r.key.clone()), "/transformation")
                })?;
                transformation::compare(r, set, &m, limits.json, &mut out)?;
            }
            #[cfg(feature = "archive")]
            Purpose::Verify if r.format == "archive" => {
                out.reader("critx-cert");
                let inv = archive::inspect_archive(body).map_err(|error| {
                    let (code, pointer) = match error {
                        crate::CertError::ArchiveLimit { pointer } => (Code::Limit, pointer),
                        crate::CertError::Archive { pointer } => (Code::MalformedInput, pointer),
                        _ => (Code::MalformedInput, "/archive".into()),
                    };
                    Refusal::new(code, Some(r.key.clone()), pointer)
                })?;
                out.row(
                    "archive",
                    r.key.as_str(),
                    Outcome::Pass,
                    "bounded archive; not restored",
                    ev(),
                );
                let mut missing: std::collections::BTreeSet<_> = members.keys().copied().collect();
                missing.remove(&r.key);
                for m in inv.members {
                    let key = Key::parse(&m.path)?;
                    missing.remove(&key);
                    let expected = members.get(&key);
                    let outcome = expected.map_or(Outcome::NotChecked, |(b, _)| {
                        if b.byte_len == m.bytes
                            && b.sha256.to_artifact_digest().as_str() == m.sha256
                        {
                            Outcome::Pass
                        } else {
                            Outcome::Fail
                        }
                    });
                    out.row(
                        "member",
                        &m.path,
                        outcome,
                        format!("{} bytes {}", m.bytes, m.sha256),
                        ev(),
                    );
                    out.obligations
                        .last_mut()
                        .ok_or_else(|| invalid("/obligations"))?
                        .required = expected.is_some();
                }
                for key in missing {
                    out.row(
                        "member",
                        key.as_str(),
                        Outcome::Fail,
                        "missing_member",
                        ev(),
                    );
                }
            }
            Purpose::Test | Purpose::Analyze if r.format == protocol::Run::FORMAT => {
                if !views.sets.contains_key(&ViewId::Attempt(r.key.clone())) {
                    return Err(Refusal::new(
                        Code::MissingArtifact,
                        Some(r.key.clone()),
                        "/views",
                    ));
                }
                let checked = cache.validate(r, views, limits)?;
                let protocol::Record::Run(run) = checked.record else {
                    return Err(invalid("/format"));
                };
                runs.push((r, run));
            }
            _ => return Err(unavailable(r)),
        }
    }
    if !runs.is_empty() {
        analysis::runs(
            runs,
            views,
            limits,
            cache,
            &predicates,
            s.preset.as_deref(),
            &mut out,
        )?;
    }
    if let Some(p) = &s.policy {
        if p.format != "critx-cert-policy/1"
            || !members.get(&p.key).is_some_and(|(b, _)| **b == raw(p))
        {
            return Err(Refusal::new(
                Code::BindingMismatch,
                Some(p.key.clone()),
                "/policy",
            ));
        }
        policy::assess(
            set,
            p,
            &rows,
            &native,
            guidelines_case.as_ref(),
            &s.parameters,
            &mut out,
        )?;
    }
    if s.gsn.is_some() {
        crate::gsn::check_size(&out, limits)?;
    }
    Ok(out)
}
