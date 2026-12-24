//! Closed records selected by the caller. A projection never applies a change.
use crate::{
    Bytes, Code, ExamResult, Examination, Key, Limits, Outcome, Purpose, RecordRef, Refusal,
    examine::invalid, raw,
};
use critx_wire::{BodyStatus, Sha256Hex};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const ROUNDTRIP: &str = "regen.roundtrip/2";
pub(super) const REQUIREMENTS: &str = "regen.requirement-set/1";
const PUBLIC: &str = "critx.public-workload/1";
const WORKLOAD_REVIEW: &str = "critx.workload-review/2";
const STACK: &str = "critx.stack-verdict/1";
const ROLLOUT: &str = "critx.rollout-review/1";
pub(super) const READERS: &[&str] = &[
    ROUNDTRIP,
    REQUIREMENTS,
    PUBLIC,
    WORKLOAD_REVIEW,
    STACK,
    ROLLOUT,
];
pub(super) type Members<'a> = BTreeMap<&'a Key, (&'a Bytes, BodyStatus)>;

pub(super) fn decode<T: serde::de::DeserializeOwned>(
    body: &[u8],
    limits: &Limits,
    format: &str,
) -> ExamResult<T> {
    let v = critx_wire::parse_bounded_json(body, limits.json)?;
    if v.get("format").and_then(Value::as_str) != Some(format) {
        return Err(invalid("/format"));
    }
    serde_json::from_value(v).map_err(|_shape| invalid("/record"))
}

// The inventory and the sealed body must agree with the selected pin.
// A same-digest file under a different key is never a substitute.
pub(super) fn matched(pin: &Bytes, members: &Members<'_>, pointer: &str) -> ExamResult<()> {
    let code = match members.get(&pin.key) {
        None | Some((_, BodyStatus::MissingBody)) => Code::MissingArtifact,
        Some((b, BodyStatus::Match)) if *b == pin => return Ok(()),
        _ => Code::BindingMismatch,
    };
    Err(Refusal::new(code, Some(pin.key.clone()), pointer))
}

fn non_blank(value: Option<&str>, pointer: &str) -> ExamResult<()> {
    if value.is_some_and(|text| text.trim().is_empty()) {
        return Err(invalid(pointer));
    }
    Ok(())
}

fn resolve_len(bytes: Option<u64>, byte_len: Option<u64>, pointer: &str) -> ExamResult<u64> {
    match (bytes, byte_len) {
        (Some(a), Some(b)) if a == b => Ok(a),
        (Some(a), None) | (None, Some(a)) => Ok(a),
        _ => Err(invalid(pointer)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactRef {
    key: Option<Key>,
    path: Option<String>,
    id: Option<String>,
    name: Option<String>,
    profile: Option<String>,
    format: Option<String>,
    media_type: Option<String>,
    bytes: Option<u64>,
    byte_len: Option<u64>,
    sha256: Sha256Hex,
    #[serde(rename = "residual")]
    _residual: Option<Value>,
}

impl ArtifactRef {
    fn validate(&self, pointer: &str) -> ExamResult<u64> {
        for field in [
            self.path.as_deref(),
            self.id.as_deref(),
            self.name.as_deref(),
            self.profile.as_deref(),
            self.format.as_deref(),
            self.media_type.as_deref(),
        ] {
            non_blank(field, pointer)?;
        }
        resolve_len(self.bytes, self.byte_len, pointer)
    }

    fn candidate_key(&self) -> Option<Key> {
        if let Some(key) = &self.key {
            return Some(key.clone());
        }
        for candidate in [
            self.name.as_deref(),
            self.path.as_deref(),
            self.id.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if let Ok(key) = Key::parse(candidate) {
                return Some(key);
            }
        }
        None
    }

    fn bind_in_inventory(
        &self,
        members: Option<&Members<'_>>,
        seen: &mut BTreeSet<Key>,
        evidence: &mut Vec<Bytes>,
        pointer: &str,
        require_when_keyed: bool,
        check_unkeyed_digest: bool,
    ) -> ExamResult<()> {
        let byte_len = self.validate(pointer)?;
        if let Some(key) = self.candidate_key() {
            if !seen.insert(key.clone()) {
                return Err(invalid(pointer));
            }
            if let Some(m) = members
                && (require_when_keyed || m.contains_key(&key))
            {
                let pin = Bytes {
                    key,
                    byte_len,
                    sha256: self.sha256.clone(),
                };
                matched(&pin, m, pointer)?;
                evidence.push(pin);
            }
            return Ok(());
        }
        if check_unkeyed_digest && let Some(m) = members {
            for (member, status) in m.values() {
                if member.byte_len == byte_len && member.sha256 == self.sha256 {
                    match status {
                        BodyStatus::Match => {
                            if seen.insert(member.key.clone()) {
                                evidence.push((*member).clone());
                            }
                        }
                        BodyStatus::MissingBody => {
                            return Err(Refusal::new(
                                Code::MissingArtifact,
                                Some(member.key.clone()),
                                pointer,
                            ));
                        }
                        BodyStatus::BindingMismatch => {
                            return Err(Refusal::new(
                                Code::BindingMismatch,
                                Some(member.key.clone()),
                                pointer,
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoundtripTransformation {
    source_format: String,
    via_format: String,
    forward: String,
    inverse: String,
    preformat: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoundtripRelation {
    selected: String,
    verdict: String,
    object_order: Option<String>,
    number: Option<String>,
    scope: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoundtripChecks {
    forward_format_validity: Option<String>,
    reconstruction_format_validity: Option<String>,
    selected_reconstruction_relation: Option<String>,
    #[serde(rename = "forward_domain_validation")]
    _forward_domain_validation: Option<String>,
    #[serde(rename = "independent_implementation_equivalence")]
    _independent_implementation_equivalence: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoundtripPreformat {
    mode: String,
    profile: String,
    #[serde(rename = "original_bytes")]
    _original_bytes: Option<String>,
    formatted_output: ArtifactRef,
    #[serde(rename = "compared_input")]
    _compared_input: Option<String>,
    #[serde(rename = "typed_values")]
    _typed_values: Option<Value>,
    #[serde(rename = "other_units_excluded")]
    _other_units_excluded: Option<Value>,
    #[serde(rename = "stable_when_formatted_again")]
    _stable_when_formatted_again: Option<bool>,
    #[serde(rename = "original_relations")]
    _original_relations: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Roundtrip {
    #[serde(rename = "format")]
    _format: String,
    verdict: Option<String>,
    #[serde(default)]
    artifacts: Vec<Bytes>,
    source: Option<Bytes>,
    candidate: Option<Bytes>,
    transformation: Option<RoundtripTransformation>,
    input: Option<ArtifactRef>,
    relation: Option<RoundtripRelation>,
    forward_output: Option<ArtifactRef>,
    reconstructed_output: Option<ArtifactRef>,
    checks: Option<RoundtripChecks>,
    #[serde(rename = "qualification")]
    _qualification: Option<String>,
    #[serde(rename = "receiver_hazards")]
    _receiver_hazards: Option<Value>,
    preformat: Option<RoundtripPreformat>,
    #[serde(rename = "diagnostics")]
    _diagnostics: Option<Vec<Value>>,
    #[serde(rename = "comparison")]
    _comparison: Option<Value>,
}

fn check_roundtrip_relation(
    record: &Roundtrip,
    relation: &RoundtripRelation,
    verify: Option<&Members<'_>>,
    seen: &mut BTreeSet<Key>,
    evidence: &mut Vec<Bytes>,
) -> ExamResult<()> {
    if relation.selected.trim().is_empty() || relation.verdict.trim().is_empty() {
        return Err(invalid("/relation"));
    }
    non_blank(relation.object_order.as_deref(), "/relation")?;
    non_blank(relation.number.as_deref(), "/relation")?;
    non_blank(relation.scope.as_deref(), "/relation")?;
    let tx = record
        .transformation
        .as_ref()
        .ok_or_else(|| invalid("/transformation"))?;
    if tx.source_format.trim().is_empty()
        || tx.via_format.trim().is_empty()
        || tx.forward.trim().is_empty()
        || tx.inverse.trim().is_empty()
        || tx
            .preformat
            .as_deref()
            .is_some_and(|mode| !matches!(mode, "none" | "native"))
    {
        return Err(invalid("/transformation"));
    }
    let input = record.input.as_ref().ok_or_else(|| invalid("/input"))?;
    let forward = record
        .forward_output
        .as_ref()
        .ok_or_else(|| invalid("/forward_output"))?;
    let reconstructed = record
        .reconstructed_output
        .as_ref()
        .ok_or_else(|| invalid("/reconstructed_output"))?;
    input.bind_in_inventory(verify, seen, evidence, "/input", false, false)?;
    forward.bind_in_inventory(verify, seen, evidence, "/forward_output", false, false)?;
    reconstructed.bind_in_inventory(
        verify,
        seen,
        evidence,
        "/reconstructed_output",
        false,
        false,
    )?;
    if let Some(pre) = &record.preformat {
        if pre.mode.trim().is_empty() || pre.profile.trim().is_empty() {
            return Err(invalid("/preformat"));
        }
        pre.formatted_output.bind_in_inventory(
            verify,
            seen,
            evidence,
            "/preformat/formatted_output",
            false,
            false,
        )?;
    }
    if let Some(checks) = &record.checks {
        let any_fail = [
            checks.forward_format_validity.as_deref(),
            checks.reconstruction_format_validity.as_deref(),
            checks.selected_reconstruction_relation.as_deref(),
        ]
        .into_iter()
        .any(|status| status == Some("fail"));
        if any_fail && relation.verdict == "pass" {
            return Err(invalid("/checks"));
        }
    }
    Ok(())
}

fn roundtrip(
    body: &[u8],
    limits: &Limits,
    verify: Option<&Members<'_>>,
    seen: &mut BTreeSet<Key>,
    evidence: &mut Vec<Bytes>,
) -> ExamResult<(Outcome, &'static str)> {
    let record: Roundtrip = decode(body, limits, ROUNDTRIP)?;
    let verdict = match (&record.relation, &record.verdict) {
        (Some(relation), None) => {
            check_roundtrip_relation(&record, relation, verify, seen, evidence)?;
            relation.verdict.as_str()
        }
        (None, Some(verdict)) => {
            if verdict.trim().is_empty() {
                return Err(invalid("/verdict"));
            }
            for (pin, pointer) in [
                (&record.input, "/input"),
                (&record.forward_output, "/forward_output"),
                (&record.reconstructed_output, "/reconstructed_output"),
            ] {
                if let Some(artifact) = pin {
                    artifact.bind_in_inventory(verify, seen, evidence, pointer, false, false)?;
                }
            }
            verdict.as_str()
        }
        _ => return Err(invalid("/verdict")),
    };
    for pin in record
        .artifacts
        .into_iter()
        .chain(record.source)
        .chain(record.candidate)
    {
        if !seen.insert(pin.key.clone()) {
            return Err(invalid("/artifacts"));
        }
        if let Some(m) = verify
            && m.contains_key(&pin.key)
        {
            matched(&pin, m, "/artifacts")?;
            evidence.push(pin);
        }
    }
    Ok(match verdict {
        "pass" => (Outcome::Pass, "pass"),
        "fail" => (Outcome::Fail, "fail"),
        _ => (Outcome::Unknown, "unknown"),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequirementProperty {
    record: RecordRef,
    element_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Requirement {
    id: String,
    shall: Option<String>,
    acceptance: Option<String>,
    strength: Option<String>,
    domain: Option<String>,
    targets: Option<Vec<String>>,
    property: Option<RequirementProperty>,
    mapped_claims: Option<Vec<String>>,
    text: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequirementSetRecord {
    #[serde(rename = "format")]
    _format: String,
    #[serde(default)]
    sources: Vec<Bytes>,
    source: Option<ArtifactRef>,
    mapping: Option<Bytes>,
    requirements: Vec<Requirement>,
}

fn validate_requirement(
    requirement: &Requirement,
    has_mapping: bool,
    members: Option<&Members<'_>>,
    ids: &mut BTreeSet<String>,
) -> ExamResult<()> {
    if requirement.id.trim().is_empty() || !ids.insert(requirement.id.clone()) {
        return Err(invalid("/requirements/id"));
    }
    if requirement.shall.is_some() && requirement.text.is_some() {
        return Err(invalid("/requirements/shall"));
    }
    if let Some(shall) = &requirement.shall {
        if shall.trim().is_empty() {
            return Err(invalid("/requirements/shall"));
        }
        if requirement
            .acceptance
            .as_deref()
            .is_none_or(|a| a.trim().is_empty())
        {
            return Err(invalid("/requirements/acceptance"));
        }
    } else if requirement
        .acceptance
        .as_deref()
        .is_some_and(|a| a.trim().is_empty())
    {
        return Err(invalid("/requirements/acceptance"));
    }
    non_blank(requirement.text.as_deref(), "/requirements/text")?;
    if requirement
        .strength
        .as_deref()
        .is_some_and(|s| !matches!(s, "V1" | "V2" | "V3" | "V4" | "V5"))
    {
        return Err(invalid("/requirements/strength"));
    }
    non_blank(requirement.domain.as_deref(), "/requirements/domain")?;
    if let Some(targets) = &requirement.targets {
        let mut unique = BTreeSet::new();
        if targets.is_empty()
            || targets
                .iter()
                .any(|target| target.trim().is_empty() || !unique.insert(target))
        {
            return Err(invalid("/requirements/targets"));
        }
    }
    if let Some(claims) = &requirement.mapped_claims {
        let valid_claims = matches!(
            claims
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .as_slice(),
            ["acceptance" | "strength"] | ["acceptance", "strength"]
        );
        if !has_mapping || !valid_claims {
            return Err(invalid("/requirements/mapped_claims"));
        }
    }
    if let Some(property) = &requirement.property {
        if property.element_id.trim().is_empty() {
            return Err(invalid("/requirements/property"));
        }
        if let Some(m) = members
            && m.contains_key(&property.record.key)
        {
            matched(&raw(&property.record), m, "/requirements/property")?;
        }
    }
    Ok(())
}

fn requirements_with_evidence(
    body: &[u8],
    limits: &Limits,
    members: Option<&Members<'_>>,
) -> ExamResult<(BTreeSet<String>, Vec<Bytes>)> {
    let record: RequirementSetRecord = decode(body, limits, REQUIREMENTS)?;
    if (record.sources.is_empty() && record.source.is_none()) || record.requirements.is_empty() {
        return Err(invalid("/requirements"));
    }
    let mut keys = BTreeSet::new();
    let mut evidence = Vec::new();
    for pin in &record.sources {
        if !keys.insert(pin.key.clone()) {
            return Err(invalid("/sources"));
        }
        if let Some(m) = members {
            matched(pin, m, "/sources")?;
            evidence.push(pin.clone());
        }
    }
    if let Some(source) = &record.source {
        source.bind_in_inventory(
            members,
            &mut keys,
            &mut evidence,
            "/source",
            source.key.is_some(),
            true,
        )?;
    }
    if let Some(mapping) = &record.mapping {
        if !keys.insert(mapping.key.clone()) {
            return Err(invalid("/mapping"));
        }
        if let Some(m) = members {
            matched(mapping, m, "/mapping")?;
            evidence.push(mapping.clone());
        }
    }
    let mut ids = BTreeSet::new();
    for requirement in &record.requirements {
        validate_requirement(requirement, record.mapping.is_some(), members, &mut ids)?;
    }
    Ok((ids, evidence))
}

pub(super) fn requirements(
    body: &[u8],
    limits: &Limits,
    members: Option<&Members<'_>>,
) -> ExamResult<BTreeSet<String>> {
    requirements_with_evidence(body, limits, members).map(|(ids, _)| ids)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attestations {
    projection_only: bool,
    public_literals: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Supplement {
    name: String,
    evaluated: bool,
    key: Option<Key>,
    path: Option<String>,
    bytes: Option<u64>,
    byte_len: Option<u64>,
    sha256: Sha256Hex,
}

impl Supplement {
    fn validate(&self) -> ExamResult<u64> {
        if self.name.trim().is_empty() {
            return Err(invalid("/supplement/name"));
        }
        if self.evaluated {
            return Err(invalid("/supplement/evaluated"));
        }
        non_blank(self.path.as_deref(), "/supplement")?;
        resolve_len(self.bytes, self.byte_len, "/supplement")
    }

    fn bind_in_inventory(
        &self,
        members: Option<&Members<'_>>,
        seen: &mut BTreeSet<Key>,
        evidence: &mut Vec<Bytes>,
    ) -> ExamResult<()> {
        let byte_len = self.validate()?;
        let candidate_key = self
            .key
            .clone()
            .or_else(|| Key::parse(&self.name).ok())
            .or_else(|| self.path.as_deref().and_then(|p| Key::parse(p).ok()));
        if let Some(key) = candidate_key {
            if !seen.insert(key.clone()) {
                return Err(invalid("/supplement"));
            }
            if let Some(m) = members
                && m.contains_key(&key)
            {
                let pin = Bytes {
                    key,
                    byte_len,
                    sha256: self.sha256.clone(),
                };
                matched(&pin, m, "/supplement")?;
                evidence.push(pin);
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReverseCheck {
    bytes: Option<u64>,
    byte_len: Option<u64>,
    sha256: Sha256Hex,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "J-INTERFACE: mirrors the four boolean check fields in ReGen's critx.public-workload/1 receipt."
)]
struct PublicChecks {
    canonical_source: bool,
    canonical_target: bool,
    equal_projection: bool,
    exact_reverse_bytes: bool,
    reverse: ReverseCheck,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadComparison {
    equal: bool,
    #[serde(default)]
    differences: Vec<Value>,
    observed: Option<ArtifactRef>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicProjection {
    workload_id: String,
    image: String,
    #[serde(rename = "args")]
    _args: Vec<String>,
    #[serde(rename = "env")]
    _env: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicWorkload {
    #[serde(rename = "format")]
    _format: Option<String>,
    profile: Option<String>,
    applied: bool,
    decision: String,
    attestations: Option<Attestations>,
    source: Option<ArtifactRef>,
    candidate: Option<ArtifactRef>,
    projection: Option<PublicProjection>,
    projection_digest: Option<Sha256Hex>,
    supplement: Option<Supplement>,
    checks: Option<PublicChecks>,
    comparison: Option<WorkloadComparison>,
    inventory_matches: Option<bool>,
    #[serde(default, rename = "excluded")]
    _excluded: Vec<String>,
    #[serde(rename = "installation")]
    _installation: Option<Value>,
    #[serde(rename = "installation_initial")]
    _installation_initial: Option<Value>,
}

fn validate_public_workload(record: &PublicWorkload) -> ExamResult<bool> {
    if record.applied {
        return Err(invalid("/applied"));
    }
    if record.profile.is_some()
        && (record.attestations.is_none()
            || record.source.is_none()
            || record.candidate.is_none()
            || record.projection.is_none()
            || record.projection_digest.is_none()
            || record.checks.is_none())
    {
        return Err(invalid("/record"));
    }
    if let Some(att) = &record.attestations
        && (!att.projection_only || !att.public_literals)
    {
        return Err(invalid("/attestations"));
    }
    if let Some(projection) = &record.projection
        && (projection.workload_id.trim().is_empty() || projection.image.trim().is_empty())
    {
        return Err(invalid("/projection"));
    }
    if let Some(supp) = &record.supplement {
        supp.validate()?;
    }
    let source_len = record
        .source
        .as_ref()
        .map(|src| src.validate("/source"))
        .transpose()?;
    if let Some(cand) = &record.candidate {
        cand.validate("/candidate")?;
    }
    if let Some(comp) = &record.comparison
        && let Some(obs) = &comp.observed
    {
        obs.validate("/comparison/observed")?;
    }
    if let Some(checks) = &record.checks {
        let rev_len = resolve_len(
            checks.reverse.bytes,
            checks.reverse.byte_len,
            "/checks/reverse",
        )?;
        if checks.exact_reverse_bytes
            && let (Some(src), Some(src_len)) = (&record.source, source_len)
            && (rev_len != src_len || checks.reverse.sha256 != src.sha256)
        {
            return Err(invalid("/checks/reverse"));
        }
        return Ok(!(checks.canonical_source
            && checks.canonical_target
            && checks.equal_projection
            && checks.exact_reverse_bytes));
    }
    Ok(false)
}

fn public_workload(
    body: &[u8],
    limits: &Limits,
    verify: Option<&Members<'_>>,
    seen: &mut BTreeSet<Key>,
    evidence: &mut Vec<Bytes>,
) -> ExamResult<(Outcome, &'static str)> {
    let value = critx_wire::parse_bounded_json(body, limits.json)?;
    let format = value.get("format").and_then(Value::as_str);
    let profile = value.get("profile").and_then(Value::as_str);
    let valid_tag = (format == Some(PUBLIC) || profile == Some(PUBLIC))
        && format.is_none_or(|f| f == PUBLIC)
        && profile.is_none_or(|p| p == PUBLIC);
    if !valid_tag {
        return Err(invalid("/format"));
    }
    let record: PublicWorkload =
        serde_json::from_value(value).map_err(|_shape| invalid("/record"))?;
    let checks_failed = validate_public_workload(&record)?;
    let comparison_failed = record
        .comparison
        .as_ref()
        .is_some_and(|c| !c.equal || !c.differences.is_empty());
    let inventory_failed = record.inventory_matches == Some(false);
    match record.decision.as_str() {
        "blocked" => Ok((Outcome::Fail, "blocked")),
        "projection-only-review" => {
            if comparison_failed {
                return Ok((Outcome::Fail, "comparison_mismatch"));
            }
            if inventory_failed {
                return Ok((Outcome::Fail, "inventory_mismatch"));
            }
            if checks_failed {
                return Ok((Outcome::Fail, "checks_failed"));
            }
            if let Some(src) = &record.source {
                src.bind_in_inventory(verify, seen, evidence, "/source", false, true)?;
            }
            if let Some(cand) = &record.candidate {
                cand.bind_in_inventory(verify, seen, evidence, "/candidate", false, false)?;
            }
            if let Some(supp) = &record.supplement {
                supp.bind_in_inventory(verify, seen, evidence)?;
            }
            Ok((Outcome::Pass, "projection-only-review"))
        }
        _ => Err(invalid("/decision")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadDispositions {
    #[serde(default, rename = "preserved")]
    _preserved: Vec<Value>,
    #[serde(default, rename = "reconstructed")]
    _reconstructed: Vec<Value>,
    #[serde(default, rename = "context_only")]
    _context_only: Vec<Value>,
    #[serde(default)]
    blocked: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadReviewChecks {
    secret_screen_passed: bool,
    readback_equal: bool,
    #[serde(default)]
    port_conflicts: Vec<Value>,
    #[serde(default)]
    mount_conflicts: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadReview {
    #[serde(rename = "format")]
    _format: String,
    profile: Option<String>,
    decision: String,
    applied: bool,
    attestations: Attestations,
    source: ArtifactRef,
    candidate: Option<ArtifactRef>,
    supplement: Option<Supplement>,
    element_trace: Option<Value>,
    trace: Option<Value>,
    #[serde(rename = "services")]
    _services: Vec<Value>,
    dispositions: WorkloadDispositions,
    checks: WorkloadReviewChecks,
    comparison: Option<WorkloadComparison>,
    inventory_matches: Option<bool>,
    #[serde(default, rename = "excluded")]
    _excluded: Vec<String>,
    #[serde(rename = "installation")]
    _installation: Option<Value>,
    #[serde(rename = "installation_initial")]
    _installation_initial: Option<Value>,
}

fn record_review_failures(record: &WorkloadReview, subject: &Bytes, out: &mut Examination) -> bool {
    let mut failed = false;
    for (condition, criterion, target, reason) in [
        (
            !record.checks.secret_screen_passed,
            "workload-check",
            "secret_screen",
            "secret_screen_failed",
        ),
        (
            !record.checks.readback_equal,
            "workload-check",
            "readback",
            "readback_mismatch",
        ),
        (
            !record.checks.port_conflicts.is_empty(),
            "workload-check",
            "port_conflicts",
            "port_conflicts",
        ),
        (
            !record.checks.mount_conflicts.is_empty(),
            "workload-check",
            "mount_conflicts",
            "mount_conflicts",
        ),
        (
            !record.dispositions.blocked.is_empty(),
            "workload-disposition",
            "blocked",
            "blocked_dispositions",
        ),
        (
            record
                .comparison
                .as_ref()
                .is_some_and(|c| !c.equal || !c.differences.is_empty()),
            "workload-comparison",
            "candidate",
            "comparison_mismatch",
        ),
        (
            record.inventory_matches == Some(false),
            "workload-inventory",
            "inventory_matches",
            "inventory_mismatch",
        ),
    ] {
        if condition {
            failed = true;
            out.row(
                criterion,
                target,
                Outcome::Fail,
                reason,
                vec![subject.clone()],
            );
        }
    }
    failed
}

fn parse_workload_trace_field(
    value: &Value,
    pointer: &'static str,
) -> ExamResult<Option<ArtifactRef>> {
    if value.get("layers").is_some() || value.get("steps").is_some() {
        let valid_inline = matches!(
            value.get("format").and_then(Value::as_str),
            Some("regen.element-trace/1" | "regen.element-trace/2")
        ) && value
            .get("layers")
            .and_then(Value::as_array)
            .is_some_and(|layers| !layers.is_empty())
            && value
                .get("steps")
                .and_then(Value::as_array)
                .is_some_and(|steps| !steps.is_empty())
            && value.get("sha256").is_none()
            && value.get("bytes").is_none()
            && value.get("byte_len").is_none();
        if !valid_inline {
            return Err(invalid(pointer));
        }
        return Ok(None);
    }
    let r: ArtifactRef =
        serde_json::from_value(value.clone()).map_err(|_shape| invalid(pointer))?;
    r.validate(pointer)?;
    Ok(Some(r))
}

fn reconcile_workload_traces(
    element_trace: Option<&Value>,
    trace: Option<&Value>,
) -> ExamResult<Option<(&'static str, ArtifactRef)>> {
    let primary = element_trace
        .map(|v| parse_workload_trace_field(v, "/element_trace"))
        .transpose()?
        .flatten();
    let secondary = trace
        .map(|v| parse_workload_trace_field(v, "/trace"))
        .transpose()?
        .flatten();
    match (primary, secondary) {
        (Some(a), Some(b)) => {
            let a_id = (a.candidate_key(), a.validate("/element_trace")?, &a.sha256);
            let b_id = (b.candidate_key(), b.validate("/trace")?, &b.sha256);
            if a_id != b_id {
                return Err(invalid("/trace"));
            }
            Ok(Some(("/element_trace", a)))
        }
        (Some(a), None) => Ok(Some(("/element_trace", a))),
        (None, Some(b)) => Ok(Some(("/trace", b))),
        (None, None) => Ok(None),
    }
}

fn workload_review(
    body: &[u8],
    subject: &Bytes,
    limits: &Limits,
    verify: Option<&Members<'_>>,
    seen: &mut BTreeSet<Key>,
    evidence: &mut Vec<Bytes>,
    out: &mut Examination,
) -> ExamResult<(Outcome, &'static str)> {
    let record: WorkloadReview = decode(body, limits, WORKLOAD_REVIEW)?;
    if record
        .profile
        .as_deref()
        .is_some_and(|p| p != "critx.workload-spec/2")
    {
        return Err(invalid("/profile"));
    }
    if record.applied {
        return Err(invalid("/applied"));
    }
    if !record.attestations.projection_only || !record.attestations.public_literals {
        return Err(invalid("/attestations"));
    }
    if !matches!(
        record.decision.as_str(),
        "projection-only-review" | "blocked" | "partial-review-with-loss"
    ) {
        return Err(invalid("/decision"));
    }
    record.source.validate("/source")?;
    if let Some(cand) = &record.candidate {
        cand.validate("/candidate")?;
    }
    if let Some(supp) = &record.supplement {
        supp.validate()?;
    }
    let trace_ref =
        reconcile_workload_traces(record.element_trace.as_ref(), record.trace.as_ref())?;
    if let Some(comp) = &record.comparison
        && let Some(obs) = &comp.observed
    {
        obs.validate("/comparison/observed")?;
    }
    let failed = record_review_failures(&record, subject, out);
    match record.decision.as_str() {
        "blocked" => Ok((Outcome::Fail, "blocked")),
        "partial-review-with-loss" => Ok((Outcome::Fail, "partial-review-with-loss")),
        "projection-only-review" if failed => Ok((Outcome::Fail, "checks_failed")),
        "projection-only-review" => {
            let cand = record
                .candidate
                .as_ref()
                .ok_or_else(|| invalid("/candidate"))?;
            record
                .source
                .bind_in_inventory(verify, seen, evidence, "/source", false, true)?;
            cand.bind_in_inventory(
                verify,
                seen,
                evidence,
                "/candidate",
                cand.candidate_key().is_some(),
                false,
            )?;
            if let Some(supp) = &record.supplement {
                supp.bind_in_inventory(verify, seen, evidence)?;
            }
            if let Some((ptr, tr)) = &trace_ref {
                tr.bind_in_inventory(
                    verify,
                    seen,
                    evidence,
                    ptr,
                    tr.candidate_key().is_some(),
                    true,
                )?;
            }
            Ok((Outcome::Pass, "projection-only-review"))
        }
        _ => Err(invalid("/decision")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StackScope {
    authority: String,
    namespace: String,
    #[serde(rename = "snapshot")]
    _snapshot: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StackPolicy {
    #[serde(rename = "desired")]
    _desired: u64,
    #[serde(rename = "extra")]
    _extra: u64,
    #[serde(rename = "floor")]
    _floor: u64,
    #[serde(rename = "distinct_hosts_at_full_overlap")]
    _distinct_hosts_at_full_overlap: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StackObligation {
    need: String,
    basis: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StackRoute {
    target: String,
    status: String,
    reason: String,
    unresolved: Vec<StackObligation>,
    candidate: Value,
    applied: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StackVerdict {
    #[serde(rename = "format")]
    _format: String,
    status: String,
    #[serde(rename = "input_sha256")]
    _input_sha256: Sha256Hex,
    #[serde(rename = "launch_fixture_sha256")]
    _launch_fixture_sha256: Sha256Hex,
    profile: String,
    scope: StackScope,
    #[serde(rename = "objects")]
    _objects: Vec<Value>,
    #[serde(rename = "edges")]
    _edges: Vec<Value>,
    #[serde(rename = "policy")]
    _policy: StackPolicy,
    #[serde(rename = "shared_fields")]
    _shared_fields: Vec<String>,
    #[serde(rename = "requested")]
    _requested: Vec<String>,
    routes: Vec<StackRoute>,
    #[serde(rename = "diagram")]
    _diagram: Option<Value>,
}

fn stack_verdict(
    body: &[u8],
    subject: &Bytes,
    limits: &Limits,
    out: &mut Examination,
) -> ExamResult<(Outcome, &'static str)> {
    let record: StackVerdict = decode(body, limits, STACK)?;
    if !matches!(record.status.as_str(), "BLOCKED" | "READY") {
        return Err(invalid("/status"));
    }
    if record.profile.trim().is_empty()
        || record.scope.authority.trim().is_empty()
        || record.scope.namespace.trim().is_empty()
        || record.routes.is_empty()
    {
        return Err(invalid("/routes"));
    }
    let mut targets = BTreeSet::new();
    let mut any_blocked = record.status == "BLOCKED";
    for route in record.routes {
        if route.applied {
            return Err(invalid("/routes/applied"));
        }
        if route.target.trim().is_empty() || !targets.insert(route.target.clone()) {
            return Err(invalid("/routes/target"));
        }
        if !matches!(route.status.as_str(), "BLOCKED" | "READY") {
            return Err(invalid("/routes/status"));
        }
        if route.reason.trim().is_empty() {
            return Err(invalid("/routes/reason"));
        }
        if route.status == "BLOCKED" && !route.candidate.is_null() {
            return Err(invalid("/routes/candidate"));
        }
        let route_blocked = route.status == "BLOCKED" || !route.unresolved.is_empty();
        for obligation in route.unresolved {
            if obligation.need.trim().is_empty() || obligation.basis.trim().is_empty() {
                return Err(invalid("/routes/unresolved"));
            }
            out.row(
                "unresolved",
                &format!("{}:{}", route.target, obligation.need),
                Outcome::Fail,
                format!("unresolved_obligation:{}", obligation.basis),
                vec![subject.clone()],
            );
        }
        if route_blocked {
            any_blocked = true;
            out.row(
                "stack-route",
                &route.target,
                Outcome::Fail,
                route.reason,
                vec![subject.clone()],
            );
        } else if record.status == "READY" {
            out.row(
                "stack-route",
                &route.target,
                Outcome::Pass,
                route.reason,
                vec![subject.clone()],
            );
        } else {
            out.row(
                "stack-route",
                &route.target,
                Outcome::Fail,
                "stack_blocked",
                vec![subject.clone()],
            );
        }
    }
    Ok(if any_blocked {
        (Outcome::Fail, "blocked")
    } else {
        (Outcome::Pass, "ready")
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RolloutSlot {
    key: Value,
    #[serde(rename = "wave")]
    _wave: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RolloutDiagnostic {
    code: String,
    #[serde(rename = "row")]
    _row: Option<u64>,
    serial: Option<u64>,
    service: Option<String>,
    #[serde(rename = "message")]
    _message: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RolloutReview {
    #[serde(rename = "format")]
    _format: String,
    #[serde(rename = "generation")]
    _generation: u64,
    status: String,
    applied: bool,
    scope: String,
    input: ArtifactRef,
    evidence: Option<ArtifactRef>,
    slots: Vec<RolloutSlot>,
    #[serde(default, rename = "strict_dependencies")]
    _strict_dependencies: Vec<Value>,
    #[serde(default, rename = "membership")]
    _membership: Vec<Value>,
    #[serde(default, rename = "advisories")]
    _advisories: Vec<Value>,
    #[serde(default, rename = "external_providers")]
    _external_providers: Vec<Value>,
    #[serde(default, rename = "obligations")]
    _obligations: Vec<Value>,
    #[serde(default)]
    outstanding: Vec<u64>,
    #[serde(default)]
    diagnostics: Vec<RolloutDiagnostic>,
    #[serde(rename = "diagram")]
    _diagram: Option<Value>,
    #[serde(rename = "diagram_omitted")]
    _diagram_omitted: Option<String>,
    #[serde(rename = "source_format")]
    _source_format: Option<String>,
    #[serde(rename = "key_dictionary")]
    _key_dictionary: Option<Value>,
    #[serde(rename = "condition_dictionary")]
    _condition_dictionary: Option<Value>,
    conflicts: Option<Vec<Value>>,
    port_conflicts: Option<Vec<Value>>,
    mount_conflicts: Option<Vec<Value>>,
    availability: Option<Value>,
    rollout_availability: Option<Value>,
}

fn availability_deadlocked(value: &Value) -> bool {
    match value {
        Value::Bool(ok) => !ok,
        Value::String(text) => matches!(
            text.to_ascii_lowercase().as_str(),
            "deadlocked" | "deadlock" | "blocked" | "unavailable" | "unsatisfiable"
        ),
        Value::Array(items) => items.iter().any(availability_deadlocked),
        Value::Object(map) => {
            map.get("deadlocked").and_then(Value::as_bool) == Some(true)
                || map.get("deadlock").and_then(Value::as_bool) == Some(true)
                || map.get("available").and_then(Value::as_bool) == Some(false)
                || map.get("feasible").and_then(Value::as_bool) == Some(false)
                || map.get("satisfied").and_then(Value::as_bool) == Some(false)
                || map.get("status").is_some_and(availability_deadlocked)
                || map
                    .get("deadlocks")
                    .and_then(Value::as_array)
                    .is_some_and(|items| !items.is_empty())
                || ["waves", "slots", "budgets", "entries"]
                    .into_iter()
                    .filter_map(|key| map.get(key))
                    .any(availability_deadlocked)
        }
        Value::Null | Value::Number(_) => false,
    }
}

fn validate_rollout_structure(record: &RolloutReview) -> ExamResult<BTreeSet<u64>> {
    if record.applied {
        return Err(invalid("/applied"));
    }
    if record.scope.trim().is_empty() {
        return Err(invalid("/scope"));
    }
    if record.slots.is_empty() {
        return Err(invalid("/slots"));
    }
    if !matches!(
        record.status.as_str(),
        "proposal" | "supported" | "unsupported"
    ) {
        return Err(invalid("/status"));
    }
    let mut slot_keys = BTreeSet::new();
    for slot in &record.slots {
        if slot.key.is_null() {
            return Err(invalid("/slots"));
        }
        let encoded = serde_json::to_string(&slot.key).map_err(|_shape| invalid("/slots"))?;
        if !slot_keys.insert(encoded) {
            return Err(invalid("/slots"));
        }
    }
    let mut outstanding = BTreeSet::new();
    for &serial in &record.outstanding {
        if !outstanding.insert(serial) {
            return Err(invalid("/outstanding"));
        }
    }
    for diagnostic in &record.diagnostics {
        if diagnostic.code.trim().is_empty() {
            return Err(invalid("/diagnostics"));
        }
        non_blank(diagnostic.service.as_deref(), "/diagnostics")?;
    }
    record.input.validate("/input")?;
    if let Some(ev) = &record.evidence {
        ev.validate("/evidence")?;
        if let (Some(in_key), Some(ev_key)) = (record.input.candidate_key(), ev.candidate_key())
            && in_key == ev_key
        {
            return Err(invalid("/evidence"));
        }
    }
    Ok(outstanding)
}

fn emit_rollout_findings(
    record: &RolloutReview,
    subject: &Bytes,
    out: &mut Examination,
) -> (bool, bool, bool) {
    let all_conflicts: Vec<&Value> = record
        .conflicts
        .iter()
        .chain(&record.port_conflicts)
        .chain(&record.mount_conflicts)
        .flatten()
        .collect();
    let has_diagnostics = !record.diagnostics.is_empty();
    let has_conflicts = !all_conflicts.is_empty();
    let has_deadlock = record
        .availability
        .as_ref()
        .is_some_and(availability_deadlocked)
        || record
            .rollout_availability
            .as_ref()
            .is_some_and(availability_deadlocked);
    for diagnostic in &record.diagnostics {
        let target = diagnostic
            .serial
            .map(|serial| serial.to_string())
            .or_else(|| diagnostic.service.clone())
            .unwrap_or_else(|| diagnostic.code.clone());
        out.row(
            "rollout-diagnostic",
            &target,
            Outcome::Fail,
            diagnostic.code.as_str(),
            vec![subject.clone()],
        );
    }
    for (index, _) in all_conflicts.iter().enumerate() {
        out.row(
            "rollout-conflict",
            &index.to_string(),
            Outcome::Fail,
            "rollout_conflict",
            vec![subject.clone()],
        );
    }
    if has_deadlock {
        out.row(
            "rollout-availability",
            subject.key.as_str(),
            Outcome::Fail,
            "availability_deadlock",
            vec![subject.clone()],
        );
    }
    (has_diagnostics, has_conflicts, has_deadlock)
}

fn rollout(
    record: &RolloutReview,
    subject: &Bytes,
    members: Option<&Members<'_>>,
    out: &mut Examination,
) -> ExamResult<()> {
    let outstanding = validate_rollout_structure(record)?;
    let mut evidence = vec![subject.clone()];
    let mut seen = BTreeSet::new();
    let (has_diagnostics, has_conflicts, has_deadlock) =
        emit_rollout_findings(record, subject, out);
    let (status, reason) =
        if record.status == "unsupported" || has_diagnostics || has_conflicts || has_deadlock {
            let why = if record.status == "unsupported" {
                "unsupported"
            } else if has_deadlock {
                "availability_deadlock"
            } else if has_conflicts {
                "rollout_conflicts"
            } else {
                "rollout_diagnostics"
            };
            (Outcome::Fail, why)
        } else if record.status == "proposal" {
            (Outcome::Unknown, "unobserved_proposal")
        } else {
            if !outstanding.is_empty() {
                return Err(invalid("/status"));
            }
            let obs = record
                .evidence
                .as_ref()
                .ok_or_else(|| invalid("/evidence"))?;
            record.input.bind_in_inventory(
                members,
                &mut seen,
                &mut evidence,
                "/input",
                record.input.key.is_some(),
                true,
            )?;
            obs.bind_in_inventory(
                members,
                &mut seen,
                &mut evidence,
                "/evidence",
                obs.key.is_some(),
                true,
            )?;
            (Outcome::Pass, "supported")
        };
    if status != Outcome::Pass {
        record
            .input
            .bind_in_inventory(members, &mut seen, &mut evidence, "/input", false, true)?;
        if let Some(obs) = &record.evidence {
            obs.bind_in_inventory(members, &mut seen, &mut evidence, "/evidence", false, true)?;
        }
    }
    for guard in outstanding {
        out.row(
            "guard",
            &guard.to_string(),
            status,
            "outstanding_guard",
            vec![subject.clone()],
        );
    }
    out.row("rollout", subject.key.as_str(), status, reason, evidence);
    Ok(())
}

pub(super) fn examine(
    r: &RecordRef,
    body: &[u8],
    members: &Members<'_>,
    limits: &Limits,
    out: &mut Examination,
) -> ExamResult<()> {
    let verify = (out.purpose == Purpose::Verify).then_some(members);
    out.reader("critx-cert");
    let subject = raw(r);
    let mut evidence = vec![subject.clone()];
    let mut seen = BTreeSet::new();
    let (status, reason) = match r.format.as_str() {
        ROUNDTRIP => roundtrip(body, limits, verify, &mut seen, &mut evidence)?,
        REQUIREMENTS => {
            let (ids, bound) = requirements_with_evidence(body, limits, verify)?;
            evidence.extend(bound);
            for id in ids {
                out.row(
                    "requirement",
                    &id,
                    Outcome::Pass,
                    "declared_requirement",
                    vec![subject.clone()],
                );
            }
            (Outcome::Pass, "unique_requirements")
        }
        PUBLIC => public_workload(body, limits, verify, &mut seen, &mut evidence)?,
        WORKLOAD_REVIEW => workload_review(
            body,
            &subject,
            limits,
            verify,
            &mut seen,
            &mut evidence,
            out,
        )?,
        STACK => stack_verdict(body, &subject, limits, out)?,
        ROLLOUT => return rollout(&decode(body, limits, ROLLOUT)?, &subject, verify, out),
        _ => return Err(invalid("/format")),
    };
    out.row(&r.format, r.key.as_str(), status, reason, evidence);
    Ok(())
}
