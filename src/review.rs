//! Read-only graph/traversal/risk inspection, with no native authentication facts.
use crate::CertError;
use critx_protocol::review::graph::{
    Graph, Policy, ReviewBudget, ReviewDocument, ReviewLimits, ReviewRecordKind, RiskEvaluator,
    SourceArtifact, SourceSet, TraversalAnalysis,
};
use critx_wire::ArtifactSet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    path: String,
    sha256: String,
    bytes: usize,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    record_id: String,
    format: String,
    binding: Binding,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RiskInput {
    risk: Binding,
    policy: Binding,
    implementation: Value,
    rules: Value,
    configuration: Value,
    evaluated_at: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    format: String,
    graph: Binding,
    traversal: Binding,
    sources: Vec<Source>,
    risk: Option<RiskInput>,
    recorded_checks: Option<Binding>,
}
#[derive(Debug, Serialize)]
pub struct Inspection {
    pub graph_sha256: String,
    pub traversal_sha256: String,
    pub complete: bool,
    pub claim_mismatches: Vec<&'static str>,
    pub traversal: Value,
    pub reference_components: Vec<Vec<String>>,
    pub risk: Option<Value>,
    pub recorded_checks: Option<String>,
    pub inventory: Value,
    #[serde(skip_serializing)]
    pub selected_ids: Vec<String>,
    pub authentication: &'static str,
    pub authority: &'static str,
    pub domain_acceptance: &'static str,
}
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
fn document(kind: ReviewRecordKind, raw: &[u8]) -> Result<ReviewDocument, CertError> {
    ReviewDocument::new(
        kind,
        critx_wire::parse_bounded_json(raw, critx_wire::JsonLimits::default())
            .map_err(|_| invalid())?,
        critx_wire::sha256_digest(raw),
    )
    .map_err(|_| invalid())
}
fn invalid() -> CertError {
    CertError::InvalidInput {
        detail: "invalid, unbound or inconsistent review inspection closure",
    }
}
fn get<'a>(set: &ArtifactSet<'a>, binding: &Binding, max: usize) -> Result<&'a [u8], CertError> {
    let bytes = crate::supplied(set, Path::new(&binding.path), max)?;
    if binding.bytes != bytes.len() || binding.sha256 != crate::sha256_text(bytes) {
        return Err(invalid());
    }
    Ok(bytes)
}
/// Explicit profile: 32 MiB graph, 8 MiB declaration, 256 files/128 MiB closure.
/// # Errors
/// Returns an error for missing, malformed, over-limit or mismatched review graph inputs.
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
pub fn inspect(set: &ArtifactSet<'_>, entry: &Path) -> Result<Inspection, CertError> {
    let raw = crate::supplied(set, entry, 1024 * 1024)?;
    let value = critx_wire::parse_bounded_json(raw, critx_wire::JsonLimits::default())
        .map_err(|_| invalid())?;
    let input: Input = serde_json::from_value(value).map_err(|_| invalid())?;
    if input.format != "critx-cert.review-inspect/1" || input.sources.len() > 250 {
        return Err(invalid());
    }
    let graph_bytes = get(set, &input.graph, 32 * 1024 * 1024)?;
    let traversal_bytes = get(set, &input.traversal, 8 * 1024 * 1024)?;
    let graph_doc = document(ReviewRecordKind::Graph, graph_bytes).map_err(|_| invalid())?;
    let traversal_doc =
        document(ReviewRecordKind::Traversal, traversal_bytes).map_err(|_| invalid())?;
    let mut total = raw.len() + graph_bytes.len() + traversal_bytes.len();
    let mut count = 3usize;
    if let Some(binding) = &input.recorded_checks {
        total += get(set, binding, 1024 * 1024)?.len();
        count += 1;
    }
    let mut source_entries = Vec::with_capacity(input.sources.len());
    for source in &input.sources {
        let bytes = get(set, &source.binding, 32 * 1024 * 1024)?;
        total = total
            .checked_add(bytes.len())
            .filter(|&n| n <= 128 * 1024 * 1024)
            .ok_or_else(invalid)?;
        count += 1;
        source_entries.push(SourceArtifact {
            record_id: &source.record_id,
            format: &source.format,
            bytes,
            units: None,
            projection: None,
        });
    }
    if total > 128 * 1024 * 1024 || count > 256 {
        return Err(invalid());
    }
    let sources = SourceSet::new(&source_entries).map_err(|_| invalid())?;
    let mut budget =
        ReviewBudget::new(ReviewLimits::default(), &|| false).map_err(|_| invalid())?;
    let graph = Graph::new(&graph_doc, &mut budget).map_err(|_| invalid())?;
    let traversal = graph
        .analyze_traversal(&traversal_doc, &sources, &mut budget)
        .map_err(|_| invalid())?;
    let mut complete = traversal.claims_match();
    let mut claim_mismatches = traversal.claim_mismatches.clone();
    let risk = if let Some(input) = &input.risk {
        let risk = inspect_risk(
            set,
            input,
            (total, count),
            &graph,
            &traversal,
            &sources,
            &mut budget,
        )?;
        complete &= risk.complete;
        claim_mismatches.extend(risk.claim_mismatches);
        Some(risk.value)
    } else {
        None
    };
    let inventory = serde_json::json!({"manifest":{"path":entry,"sha256":crate::sha256_text(raw),"bytes":raw.len()},"selection":input});
    let mut selected_ids: Vec<_> = input.sources.iter().map(|s| s.record_id.clone()).collect();
    for document in [&graph_doc, &traversal_doc] {
        if let Some(id) = document.value().get("record_id").and_then(Value::as_str) {
            selected_ids.push(id.into());
        }
    }
    Ok(Inspection {
        graph_sha256: crate::sha256_text(graph_bytes),
        traversal_sha256: crate::sha256_text(traversal_bytes),
        complete,
        claim_mismatches,
        traversal: serde_json::to_value(&traversal).map_err(|_| invalid())?,
        reference_components: graph
            .reference_components()
            .iter()
            .map(|c| c.occurrences.iter().map(|s| (*s).to_owned()).collect())
            .collect(),
        risk,
        recorded_checks: input.recorded_checks.as_ref().map(|b| b.path.clone()),
        inventory,
        selected_ids,
        authentication: "not_established",
        authority: "not_established",
        domain_acceptance: "not_established",
    })
}

struct RiskInspection {
    complete: bool,
    claim_mismatches: Vec<&'static str>,
    value: Value,
}

#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: provider errors share the review inspection refusal."
)]
fn inspect_risk(
    set: &ArtifactSet<'_>,
    input: &RiskInput,
    (total, count): (usize, usize),
    graph: &Graph<'_>,
    traversal: &TraversalAnalysis<'_>,
    sources: &SourceSet<'_>,
    budget: &mut ReviewBudget<'_>,
) -> Result<RiskInspection, CertError> {
    let risk_bytes = get(set, &input.risk, 8 * 1024 * 1024)?;
    let policy_bytes = get(set, &input.policy, 1024 * 1024)?;
    let total = total
        .checked_add(risk_bytes.len())
        .and_then(|n| n.checked_add(policy_bytes.len()))
        .ok_or_else(invalid)?;
    let count = count.checked_add(2).ok_or_else(invalid)?;
    if total > 128 * 1024 * 1024 || count > 256 {
        return Err(invalid());
    }
    let risk_doc = document(ReviewRecordKind::Risk, risk_bytes).map_err(|_| invalid())?;
    let policy = Policy::new(
        critx_wire::parse_bounded_json(policy_bytes, critx_wire::JsonLimits::default())
            .map_err(|_| invalid())?,
        critx_wire::sha256_digest(policy_bytes),
    )
    .map_err(|_| invalid())?;
    // Supplied JSON cannot populate native EvidenceAssessment or HostPrincipal.
    let evaluator = RiskEvaluator::new(
        &input.implementation,
        &input.rules,
        &input.configuration,
        &input.evaluated_at,
        &[],
    )
    .map_err(|_| invalid())?;
    let result = evaluator
        .assess(graph, traversal, &risk_doc, &policy, sources, budget)
        .map_err(|_| invalid())?;
    Ok(RiskInspection {
        complete: result.claim_mismatches.is_empty() && result.required_obligations_satisfied,
        value: serde_json::to_value(&result).map_err(|_| invalid())?,
        claim_mismatches: result.claim_mismatches,
    })
}
