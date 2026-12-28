//! Evaluate every criterion in the caller-selected policy over verified originals.
use crate::{ArtifactSet, Bytes, Examination, Key, Outcome, RecordRef, assurance_case};
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use thiserror::Error;
#[path = "kernels.rs"]
mod kernels;
#[path = "metrics.rs"]
mod metrics;
#[path = "runtime.rs"]
mod runtime;
use crate::sha256_text;
use runtime::{RuntimeConfiguration, RuntimeOptions};
#[cfg(test)]
const WORKFLOW_RELEASE: &str = "Hephaestus";
/// Exact declarative policy shape. Reader admission additionally resolves
/// original artifact IDs against their owning admitted context.
pub const POLICY_SCHEMA: &[u8] = include_bytes!("../schemas/policy-v1.schema.json");
const POLICY_FORMAT: &str = "critx-cert-policy/1";
const MAX_CONFIG_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_SELECTED_FILES: usize = 256;
const MAX_JSON_DEPTH: usize = 32;
const MAX_VALUE_STRING: usize = 16 * 1024;
const MAX_ID_LENGTH: usize = 128;
const MAX_POINTER_LENGTH: usize = 2048;
/// Safe, stable failures at the CERT configuration and I/O boundary.
///
/// Archive errors may carry an escaped member name and a refusal reason, never
/// the member contents. No variant stores a host path or upstream error.
/// For machine handling use [`CertError::code`].
#[derive(Debug, Error)]
pub enum CertError {
    #[error("invalid CERT input: {detail}")]
    InvalidInput { detail: &'static str },

    #[cfg(feature = "archive")]
    #[error("invalid CERT archive at {pointer}")]
    Archive { pointer: String },

    #[cfg(feature = "archive")]
    #[error("CERT archive bound exceeded at {pointer}")]
    ArchiveLimit { pointer: String },

    #[error("invalid CERT policy: {detail}")]
    InvalidPolicy { detail: &'static str },

    #[error("invalid CERT runtime configuration: {detail}")]
    InvalidConfiguration { detail: &'static str },

    #[error("unsafe CERT path: {detail}")]
    UnsafePath { detail: &'static str },

    #[error("CERT source read failed: {detail}")]
    SourceRead { detail: &'static str },

    #[error("required CERT capability is unavailable: {detail}")]
    CapabilityUnavailable { detail: &'static str },

    #[error("CERT inspection bound exceeded: {detail}")]
    BoundExceeded { detail: &'static str },

    #[error("CERT native validation setup failed: {detail}")]
    NativeSetup { detail: &'static str },
}

impl CertError {
    /// Stable machine-readable error code; diagnostics are intentionally bounded.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput { .. } => "invalid_input",
            #[cfg(feature = "archive")]
            Self::Archive { .. } => "invalid_input",
            #[cfg(feature = "archive")]
            Self::ArchiveLimit { .. } => "limit_exceeded",
            Self::InvalidPolicy { .. } => "invalid_policy",
            Self::InvalidConfiguration { .. } => "invalid_configuration",
            Self::UnsafePath { .. } => "unsafe_path",
            Self::SourceRead { .. } => "source_read",
            Self::CapabilityUnavailable { .. } => "capability_unavailable",
            Self::BoundExceeded { .. } => "limit_exceeded",
            Self::NativeSetup { .. } => "native_setup",
        }
    }
}
struct BindingSpec {
    path: String,
}
struct NativeOutcome(bool);
impl NativeOutcome {
    fn is_valid(&self) -> bool {
        self.0
    }
}
struct CriterionRow {
    id: String,
    check: &'static str,
    status: &'static str,
    detail: &'static str,
    artifact_id: Option<String>,
    path: Option<String>,
    pointer: Option<String>,
}
/// Borrowed evidence coordinates, independent of the owning artifact grammar.
struct PolicyArtifact<'a> {
    path: &'a str,
    required_validity: bool,
}
struct PolicyContext<'a> {
    artifacts: BTreeMap<&'a str, PolicyArtifact<'a>>,
    bindings: &'a [BindingSpec],
    /// Only an explicitly selected owning profile may raise the top-level
    /// criterion population; nested data/expression bounds remain unchanged.
    criterion_limit: usize,
}
struct PolicyFile<'a> {
    path: &'a str,
    /// None is an intentionally unavailable document view, never empty content.
    bytes: Option<&'a [u8]>,
    digest_match: bool,
    length_match: bool,
    policy_criteria_limit: Option<usize>,
    /// The selected JSON reader owns document bounds, independently of
    /// policy literals and the spelling of the artifact key.
    native_json: Option<critx_wire::JsonLimits>,
}

#[derive(Clone, Debug)]
enum Criterion {
    ArtifactValid {
        id: String,
        artifact_id: String,
    },
    BindingMatches {
        id: String,
        path: String,
    },
    BindingFieldEquals {
        id: String,
        path: String,
        pointer: String,
        expected: Value,
    },
    DeclaredFieldEquals {
        id: String,
        artifact_id: String,
        pointer: String,
        expected: Value,
    },
    Metric {
        id: String,
        expression: metrics::Expression,
    },
    /// One of the three separate verdicts on an assurance case.
    AssuranceCase {
        id: String,
        artifact_id: String,
        aspect: CaseAspect,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CaseAspect {
    Structure,
    EvidenceBinding,
    Completeness,
}

impl Criterion {
    fn id(&self) -> &str {
        match self {
            Self::ArtifactValid { id, .. }
            | Self::BindingMatches { id, .. }
            | Self::BindingFieldEquals { id, .. }
            | Self::DeclaredFieldEquals { id, .. }
            | Self::Metric { id, .. }
            | Self::AssuranceCase { id, .. } => id,
        }
    }

    fn check(&self) -> &'static str {
        match self {
            Self::ArtifactValid { .. } => "artifact_valid",
            Self::BindingMatches { .. } => "binding_matches",
            Self::BindingFieldEquals { .. } => "binding_field_equals",
            Self::DeclaredFieldEquals { .. } => "declared_field_equals",
            Self::Metric { .. } => "metric",
            Self::AssuranceCase {
                aspect: CaseAspect::Structure,
                ..
            } => "assurance_case_structure",
            Self::AssuranceCase {
                aspect: CaseAspect::EvidenceBinding,
                ..
            } => "assurance_case_evidence_binding",
            Self::AssuranceCase {
                aspect: CaseAspect::Completeness,
                ..
            } => "assurance_case_completeness",
        }
    }

    fn artifact_id(&self) -> Option<&str> {
        match self {
            Self::ArtifactValid { artifact_id, .. }
            | Self::DeclaredFieldEquals { artifact_id, .. }
            | Self::AssuranceCase { artifact_id, .. } => Some(artifact_id),
            Self::BindingMatches { .. } | Self::BindingFieldEquals { .. } | Self::Metric { .. } => {
                None
            }
        }
    }

    fn path(&self) -> Option<&str> {
        match self {
            Self::BindingMatches { path, .. } | Self::BindingFieldEquals { path, .. } => Some(path),
            _ => None,
        }
    }

    fn pointer(&self) -> Option<&str> {
        match self {
            Self::BindingFieldEquals { pointer, .. }
            | Self::DeclaredFieldEquals { pointer, .. } => Some(pointer),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct PolicyConfig {
    criteria: Vec<Criterion>,
    metrics: BTreeMap<String, MetricSource>,
    runtime: RuntimeConfiguration,
}

#[derive(Debug)]
enum MetricSource {
    Binding {
        path: String,
        pointer: String,
    },
    Artifact {
        artifact_id: String,
        pointer: String,
    },
}

const BUILTIN_METRICS: [&str; 7] = [
    "cert.files.count",
    "cert.files.bytes",
    "cert.files.digest_mismatches",
    "cert.artifacts.count",
    "cert.artifacts.valid",
    "cert.artifacts.invalid",
    "cert.artifacts.not_checked",
];

fn path_identity_matches(left: &str, right: &str) -> bool {
    left == right
}

fn canonical_binding_path<'a>(bindings: &'a [BindingSpec], requested: &str) -> Option<&'a str> {
    bindings
        .iter()
        .find(|binding| path_identity_matches(&binding.path, requested))
        .map(|binding| binding.path.as_str())
}

fn parse_metric_sources(
    value: Option<&Value>,
    artifact_ids: &BTreeMap<&str, PolicyArtifact<'_>>,
    bindings: &[BindingSpec],
) -> Result<BTreeMap<String, MetricSource>, CertError> {
    let mut sources = BTreeMap::new();
    let Some(value) = value else {
        return Ok(sources);
    };
    let object = value.as_object().ok_or(CertError::InvalidPolicy {
        detail: "metrics must be an object",
    })?;
    for (id, value) in object {
        if bounded_token(id).is_err() || id.starts_with("cert.") {
            return Err(CertError::InvalidPolicy {
                detail: "metric id is invalid or uses the reserved cert. namespace",
            });
        }
        let object = value.as_object().ok_or(CertError::InvalidPolicy {
            detail: "metric source must be an object",
        })?;
        let pointer = object
            .get("pointer")
            .and_then(Value::as_str)
            .and_then(|pointer| bounded_pointer(pointer).ok())
            .ok_or(CertError::InvalidPolicy {
                detail: "metric pointer is invalid",
            })?;
        let source = match object.get("source").and_then(Value::as_str) {
            Some("binding") => {
                require_fields(object, &["source", "path", "pointer"])?;
                let requested =
                    field_string(object, "path").map_err(|()| CertError::InvalidPolicy {
                        detail: "metric binding path is invalid",
                    })?;
                let path = canonical_binding_path(bindings, requested).ok_or(
                    CertError::InvalidPolicy {
                        detail: "metric targets an unknown binding",
                    },
                )?;
                MetricSource::Binding {
                    path: path.to_owned(),
                    pointer: pointer.to_owned(),
                }
            }
            Some("artifact") => {
                require_fields(object, &["source", "artifact_id", "pointer"])?;
                let artifact_id =
                    field_string(object, "artifact_id").map_err(|()| CertError::InvalidPolicy {
                        detail: "metric artifact id is invalid",
                    })?;
                if !artifact_ids.contains_key(artifact_id) {
                    return Err(CertError::InvalidPolicy {
                        detail: "metric targets an unknown artifact",
                    });
                }
                MetricSource::Artifact {
                    artifact_id: artifact_id.to_owned(),
                    pointer: pointer.to_owned(),
                }
            }
            _ => {
                return Err(CertError::InvalidPolicy {
                    detail: "metric source is unknown",
                });
            }
        };
        sources.insert(id.clone(), source);
    }
    Ok(sources)
}

pub(crate) fn parse_strict_json(bytes: &[u8]) -> Result<Value, ()> {
    parse_strict_json_with_policy_limit(bytes, None)
}

#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
fn parse_strict_json_with_policy_limit(bytes: &[u8], criteria: Option<usize>) -> Result<Value, ()> {
    if !json_depth_is_bounded(bytes) {
        return Err(());
    }
    let value = critx_wire::parse_unique_json(bytes).map_err(|_| ())?;
    ensure_value_bounds_for_policy(&value, 0, criteria)?;
    Ok(value)
}

fn json_depth_is_bounded(bytes: &[u8]) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for byte in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match *byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > MAX_JSON_DEPTH {
                    return false;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    !in_string && !escaped
}

fn ensure_value_bounds(value: &Value, depth: usize) -> Result<(), ()> {
    ensure_value_bounds_for_policy(value, depth, None)
}

fn ensure_value_bounds_for_policy(
    value: &Value,
    depth: usize,
    criteria: Option<usize>,
) -> Result<(), ()> {
    if depth > MAX_JSON_DEPTH {
        return Err(());
    }
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
        Value::String(value) => (value.len() <= MAX_VALUE_STRING).then_some(()).ok_or(()),
        Value::Array(values) => {
            let maximum = if depth == 1 {
                criteria.unwrap_or(MAX_SELECTED_FILES)
            } else {
                MAX_SELECTED_FILES
            };
            if values.len() > maximum {
                return Err(());
            }
            for value in values {
                ensure_value_bounds(value, depth + 1)?;
            }
            Ok(())
        }
        Value::Object(values) => {
            if values.len() > MAX_SELECTED_FILES {
                return Err(());
            }
            for (key, value) in values {
                if key.len() > MAX_VALUE_STRING {
                    return Err(());
                }
                let criteria = if depth == 0 && key == "criteria" {
                    criteria
                } else {
                    None
                };
                ensure_value_bounds_for_policy(value, depth + 1, criteria)?;
            }
            Ok(())
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "baseline site (ci/lint-sites.toml): admits the closed policy grammar in declaration order."
)]
fn parse_policy(
    bytes: &[u8],
    input: &PolicyContext<'_>,
    runtime_options: &RuntimeOptions<'_>,
) -> Result<PolicyConfig, CertError> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(CertError::InvalidPolicy {
            detail: "policy exceeds 1 MiB byte bound",
        });
    }
    let value =
        parse_strict_json_with_policy_limit(bytes, Some(input.criterion_limit)).map_err(|()| {
            CertError::InvalidPolicy {
                detail: "policy must be bounded duplicate-key-free JSON",
            }
        })?;
    let object = value.as_object().ok_or(CertError::InvalidPolicy {
        detail: "policy must be an object",
    })?;
    if object.keys().any(|key| {
        !["format", "release", "criteria", "parameters", "metrics"].contains(&key.as_str())
    }) {
        return Err(CertError::InvalidPolicy {
            detail: "policy has unknown top-level fields",
        });
    }
    exact_string(object, "format", POLICY_FORMAT).map_err(|()| CertError::InvalidPolicy {
        detail: "policy has the wrong format",
    })?;
    let release = field_string(object, "release").map_err(|()| CertError::InvalidPolicy {
        detail: "policy has the wrong release",
    })?;
    let release_bytes = release.as_bytes();
    let valid_release = (1..=128).contains(&release_bytes.len())
        && release_bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && release_bytes
            .last()
            .is_some_and(|b| !b.is_ascii_whitespace())
        && release_bytes.iter().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(*b, b' ' | b'_' | b'.' | b'+' | b':' | b'/' | b'-')
        });
    if !valid_release {
        return Err(CertError::InvalidPolicy {
            detail: "policy has the wrong release",
        });
    }
    let criteria_value = field(object, "criteria").ok_or(CertError::InvalidPolicy {
        detail: "policy criteria are missing",
    })?;
    let criteria_array = criteria_value
        .as_array()
        .filter(|criteria| !criteria.is_empty() && criteria.len() <= input.criterion_limit)
        .ok_or(CertError::InvalidPolicy {
            detail: "policy criteria must be a nonempty bounded array",
        })?;

    let artifact_ids = &input.artifacts;
    let runtime = runtime::resolve(object.get("parameters"), runtime_options)?;
    let metrics = parse_metric_sources(object.get("metrics"), artifact_ids, input.bindings)?;
    let metric_names: BTreeSet<&str> = BUILTIN_METRICS
        .iter()
        .copied()
        .chain(metrics.keys().map(String::as_str))
        .collect();
    let mut seen_ids = BTreeSet::new();
    let mut criteria = Vec::with_capacity(criteria_array.len());
    for value in criteria_array {
        let object = object_map(value).map_err(|()| CertError::InvalidPolicy {
            detail: "criterion must be an object",
        })?;
        let check = field_string(object, "check").map_err(|()| CertError::InvalidPolicy {
            detail: "criterion check is missing or invalid",
        })?;
        let criterion = match check {
            "artifact_valid" => {
                require_fields(object, &["id", "check", "artifact_id"])?;
                let id = criterion_id(object)?;
                // Identity grammar belongs to the admitted context (protocol
                // input IDs or original native IDs); never alias/rekey it.
                let artifact_id =
                    field_string(object, "artifact_id").map_err(|()| CertError::InvalidPolicy {
                        detail: "criterion artifact id is invalid",
                    })?;
                if !artifact_ids.contains_key(artifact_id) && Key::parse(artifact_id).is_err() {
                    return Err(CertError::InvalidPolicy {
                        detail: "invalid required target key",
                    });
                }
                Criterion::ArtifactValid {
                    id,
                    artifact_id: artifact_id.to_owned(),
                }
            }
            "binding_matches" => {
                require_fields(object, &["id", "check", "path"])?;
                let id = criterion_id(object)?;
                let requested =
                    bounded_relative_path(field_string(object, "path").map_err(|()| {
                        CertError::InvalidPolicy {
                            detail: "criterion binding path is invalid",
                        }
                    })?)
                    .map_err(|()| CertError::InvalidPolicy {
                        detail: "criterion binding path is invalid",
                    })?;
                let path = canonical_binding_path(input.bindings, requested).unwrap_or(requested);
                Criterion::BindingMatches {
                    id,
                    path: path.to_owned(),
                }
            }
            "binding_field_equals" => {
                require_fields(object, &["id", "check", "path", "pointer", "expected"])?;
                let id = criterion_id(object)?;
                let requested =
                    bounded_relative_path(field_string(object, "path").map_err(|()| {
                        CertError::InvalidPolicy {
                            detail: "criterion binding path is invalid",
                        }
                    })?)
                    .map_err(|()| CertError::InvalidPolicy {
                        detail: "criterion binding path is invalid",
                    })?;
                let path = canonical_binding_path(input.bindings, requested).unwrap_or(requested);
                let pointer = bounded_pointer(field_string(object, "pointer").map_err(|()| {
                    CertError::InvalidPolicy {
                        detail: "criterion JSON Pointer is invalid",
                    }
                })?)
                .map_err(|()| CertError::InvalidPolicy {
                    detail: "criterion JSON Pointer is invalid",
                })?;
                let expected = field(object, "expected")
                    .ok_or(CertError::InvalidPolicy {
                        detail: "criterion expected value is missing",
                    })?
                    .clone();
                Criterion::BindingFieldEquals {
                    id,
                    path: path.to_owned(),
                    pointer: pointer.to_owned(),
                    expected,
                }
            }
            "declared_field_equals" => {
                require_fields(
                    object,
                    &["id", "check", "artifact_id", "pointer", "expected"],
                )?;
                let id = criterion_id(object)?;
                let artifact_id =
                    field_string(object, "artifact_id").map_err(|()| CertError::InvalidPolicy {
                        detail: "criterion artifact id is invalid",
                    })?;
                if !artifact_ids.contains_key(artifact_id) && Key::parse(artifact_id).is_err() {
                    return Err(CertError::InvalidPolicy {
                        detail: "invalid required target key",
                    });
                }
                let pointer = bounded_pointer(field_string(object, "pointer").map_err(|()| {
                    CertError::InvalidPolicy {
                        detail: "criterion JSON Pointer is invalid",
                    }
                })?)
                .map_err(|()| CertError::InvalidPolicy {
                    detail: "criterion JSON Pointer is invalid",
                })?;
                let expected = field(object, "expected")
                    .ok_or(CertError::InvalidPolicy {
                        detail: "criterion expected value is missing",
                    })?
                    .clone();
                Criterion::DeclaredFieldEquals {
                    id,
                    artifact_id: artifact_id.to_owned(),
                    pointer: pointer.to_owned(),
                    expected,
                }
            }
            "assurance_case_structure"
            | "assurance_case_evidence_binding"
            | "assurance_case_completeness" => {
                require_fields(object, &["id", "check", "artifact_id"])?;
                let id = criterion_id(object)?;
                let artifact_id =
                    field_string(object, "artifact_id").map_err(|()| CertError::InvalidPolicy {
                        detail: "criterion artifact id is invalid",
                    })?;
                if !artifact_ids.contains_key(artifact_id) && Key::parse(artifact_id).is_err() {
                    return Err(CertError::InvalidPolicy {
                        detail: "invalid required target key",
                    });
                }
                let aspect = match check {
                    "assurance_case_structure" => CaseAspect::Structure,
                    "assurance_case_evidence_binding" => CaseAspect::EvidenceBinding,
                    _ => CaseAspect::Completeness,
                };
                Criterion::AssuranceCase {
                    id,
                    artifact_id: artifact_id.to_owned(),
                    aspect,
                }
            }
            "metric" => {
                require_fields(object, &["id", "check", "expression"])?;
                Criterion::Metric {
                    id: criterion_id(object)?,
                    expression: metrics::parse(
                        &object["expression"],
                        &metric_names,
                        &runtime.parameters,
                    )?,
                }
            }
            _ => {
                return Err(CertError::InvalidPolicy {
                    detail: "criterion check is unknown",
                });
            }
        };
        if !seen_ids.insert(criterion.id().to_owned()) {
            return Err(CertError::InvalidPolicy {
                detail: "criterion ids must be unique",
            });
        }
        criteria.push(criterion);
    }
    criteria.sort_by(|left, right| left.id().cmp(right.id()));
    Ok(PolicyConfig {
        criteria,
        metrics,
        runtime,
    })
}

fn criterion_id(object: &Map<String, Value>) -> Result<String, CertError> {
    let id = field_string(object, "id").map_err(|()| CertError::InvalidPolicy {
        detail: "criterion id is invalid",
    })?;
    bounded_token(id)
        .map(str::to_owned)
        .map_err(|()| CertError::InvalidPolicy {
            detail: "criterion id is invalid",
        })
}

fn evaluate_criteria(
    policy: &PolicyConfig,
    input: &PolicyContext<'_>,
    staged: &[PolicyFile<'_>],
    native_results: &BTreeMap<String, NativeOutcome>,
    metric_values: &mut BTreeMap<String, Option<Value>>,
) -> (Vec<CriterionRow>, Option<bool>) {
    let file_by_path: BTreeMap<&str, &PolicyFile<'_>> =
        staged.iter().map(|file| (file.path, file)).collect();
    let coverage_complete = input.artifacts.iter().filter(|(_, artifact)| artifact.required_validity).all(|(id, _)| {
        policy.criteria.iter().any(|criterion| {
            matches!(criterion, Criterion::ArtifactValid { artifact_id, .. } if artifact_id.as_str() == *id)
        })
    });

    let (declared_documents, binding_documents) =
        criterion_documents(policy, input, &file_by_path, native_results, metric_values);
    let examinations = case_examinations(policy, input, &file_by_path, native_results);
    let rows = policy
        .criteria
        .iter()
        .map(|criterion| {
            let (status, detail) = match criterion {
                Criterion::ArtifactValid { artifact_id, .. } => {
                    let passed = valid_artifact(artifact_id, input, &file_by_path, native_results);
                    if passed {
                        ("passed", "artifact digest and native validation passed")
                    } else {
                        ("failed", "artifact digest or native validation failed")
                    }
                }
                Criterion::BindingMatches { path, .. } => {
                    if file_by_path
                        .get(path.as_str())
                        .is_some_and(|file| file.digest_match)
                    {
                        ("passed", "binding digest matched")
                    } else {
                        ("failed", "binding digest did not match")
                    }
                }
                Criterion::BindingFieldEquals {
                    path,
                    pointer,
                    expected,
                    ..
                } => {
                    let passed = binding_documents
                        .get(path.as_str())
                        .and_then(|document| document.as_ref())
                        .and_then(|document| resolve_pointer(document, pointer))
                        .is_some_and(|actual| actual == expected);
                    if passed {
                        ("passed", "binding declaration matched")
                    } else {
                        (
                            "failed",
                            "binding was unreadable or its declaration did not match",
                        )
                    }
                }
                Criterion::DeclaredFieldEquals {
                    artifact_id,
                    pointer,
                    expected,
                    ..
                } => {
                    let passed = declared_documents
                        .get(artifact_id.as_str())
                        .and_then(|document| document.as_ref())
                        .and_then(|document| resolve_pointer(document, pointer))
                        .is_some_and(|actual| actual == expected);
                    if passed {
                        ("passed", "declared field matched")
                    } else {
                        ("failed", "declared field was absent or did not match")
                    }
                }
                Criterion::Metric { expression, .. } => match expression.evaluate(metric_values) {
                    Ok(true) => ("passed", "metric expression passed"),
                    Ok(false) => ("failed", "metric expression did not match"),
                    Err(detail) => ("failed", detail),
                },
                Criterion::AssuranceCase {
                    artifact_id,
                    aspect,
                    ..
                } => case_result(
                    examinations
                        .get(artifact_id.as_str())
                        .and_then(Option::as_ref),
                    *aspect,
                ),
            };
            criterion.row(status, detail)
        })
        .collect();
    (rows, Some(coverage_complete))
}

impl Criterion {
    fn row(&self, status: &'static str, detail: &'static str) -> CriterionRow {
        CriterionRow {
            id: self.id().to_owned(),
            check: self.check(),
            status,
            detail,
            artifact_id: self.artifact_id().map(str::to_owned),
            path: self.path().map(str::to_owned),
            pointer: self.pointer().map(str::to_owned),
        }
    }
}

fn valid_artifact(
    id: &str,
    input: &PolicyContext<'_>,
    files: &BTreeMap<&str, &PolicyFile<'_>>,
    native: &BTreeMap<String, NativeOutcome>,
) -> bool {
    input
        .artifacts
        .get(id)
        .and_then(|artifact| files.get(artifact.path))
        .is_some_and(|file| {
            file.digest_match && native.get(id).is_some_and(NativeOutcome::is_valid)
        })
}
fn case_result(
    examination: Option<&assurance_case::Examination>,
    aspect: CaseAspect,
) -> (&'static str, &'static str) {
    match examination {
        None => (
            "failed",
            "the assurance case is not an intact selected artifact of kind assurance_case",
        ),
        Some(examination) => match aspect {
            CaseAspect::Structure if examination.structure_ok() => {
                ("passed", "no structural defect in the case")
            }
            CaseAspect::Structure => ("failed", "the case has structural defects"),
            CaseAspect::EvidenceBinding if examination.binding_ok() => (
                "passed",
                "every Solution's file is sealed with its stated SHA-256",
            ),
            CaseAspect::EvidenceBinding => (
                "failed",
                "a Solution's file is absent or has other bytes than its stated SHA-256, or the structure is defective",
            ),
            CaseAspect::Completeness if examination.complete() => (
                "passed",
                "every Goal is supported down to bound Solutions and no challenge is open",
            ),
            CaseAspect::Completeness if examination.binding_ok() => (
                "incomplete",
                "a Goal is undeveloped, defeated or not supported down to bound Solutions, or a challenge is open",
            ),
            CaseAspect::Completeness => (
                "failed",
                "completeness is not examined over a defective case",
            ),
        },
    }
}

type Documents<'a> = BTreeMap<&'a str, Option<Value>>;
fn criterion_documents<'a>(
    policy: &'a PolicyConfig,
    input: &PolicyContext<'_>,
    file_by_path: &BTreeMap<&str, &PolicyFile<'_>>,
    native_results: &BTreeMap<String, NativeOutcome>,
    metric_values: &mut BTreeMap<String, Option<Value>>,
) -> (Documents<'a>, Documents<'a>) {
    let artifact_by_id = &input.artifacts;
    // Parse each declared document at most once.  The owned Value remains in
    // this cache for the entire row pass, while pointers borrow it.
    let mut declared_documents: BTreeMap<&str, Option<Value>> = BTreeMap::new();
    for criterion in &policy.criteria {
        if let Criterion::DeclaredFieldEquals { artifact_id, .. } = criterion {
            declared_documents
                .entry(artifact_id.as_str())
                .or_insert_with(|| {
                    artifact_by_id
                        .get(artifact_id.as_str())
                        .and_then(|artifact| file_by_path.get(artifact.path))
                        .and_then(|file| {
                            if !file.digest_match
                                || !file.length_match
                                || !native_results
                                    .get(artifact_id)
                                    .is_some_and(NativeOutcome::is_valid)
                            {
                                return None;
                            }
                            declared_document(file)
                        })
                });
        }
    }
    let mut binding_documents: BTreeMap<&str, Option<Value>> = BTreeMap::new();
    for criterion in &policy.criteria {
        if let Criterion::BindingFieldEquals { path, .. } = criterion {
            binding_documents.entry(path.as_str()).or_insert_with(|| {
                file_by_path.get(path.as_str()).and_then(|file| {
                    if !file.digest_match || !file.length_match {
                        return None;
                    }
                    declared_document(file)
                })
            });
        }
    }
    for (id, source) in &policy.metrics {
        let value = match source {
            MetricSource::Binding { path, pointer } => binding_documents
                .entry(path.as_str())
                .or_insert_with(|| {
                    file_by_path
                        .get(path.as_str())
                        .filter(|file| file.digest_match && file.length_match)
                        .and_then(|file| declared_document(file))
                })
                .as_ref()
                .and_then(|document| resolve_pointer(document, pointer)),
            MetricSource::Artifact {
                artifact_id,
                pointer,
            } => declared_documents
                .entry(artifact_id.as_str())
                .or_insert_with(|| {
                    artifact_by_id
                        .get(artifact_id.as_str())
                        .and_then(|artifact| file_by_path.get(artifact.path))
                        .filter(|file| {
                            file.digest_match
                                && file.length_match
                                && native_results
                                    .get(artifact_id)
                                    .is_some_and(NativeOutcome::is_valid)
                        })
                        .and_then(|file| declared_document(file))
                })
                .as_ref()
                .and_then(|document| resolve_pointer(document, pointer)),
        };
        metric_values.insert(id.clone(), value.cloned());
    }

    (declared_documents, binding_documents)
}

/// The examination of every assurance case a policy criterion names, over the
/// staged closure; `None` for an artifact that is not an intact assurance case.
fn case_examinations<'a>(
    policy: &'a PolicyConfig,
    input: &PolicyContext<'_>,
    file_by_path: &BTreeMap<&str, &PolicyFile<'_>>,
    native_results: &BTreeMap<String, NativeOutcome>,
) -> BTreeMap<&'a str, Option<assurance_case::Examination>> {
    let mut examinations = BTreeMap::new();
    for criterion in &policy.criteria {
        let Criterion::AssuranceCase { artifact_id, .. } = criterion else {
            continue;
        };
        examinations.entry(artifact_id.as_str()).or_insert_with(|| {
            let artifact = input.artifacts.get(artifact_id.as_str())?;
            let file = file_by_path.get(artifact.path)?;
            // Do not reinterpret a rejected subject under the version it claims.
            if !file.digest_match
                || !file.length_match
                || !native_results
                    .get(artifact_id)
                    .is_some_and(NativeOutcome::is_valid)
            {
                return None;
            }
            let bytes_of = |key: &str| {
                file_by_path
                    .get(key)
                    .filter(|file| file.digest_match && file.length_match)
                    .and_then(|file| file.bytes)
            };
            Some(assurance_case::examine(
                artifact.path,
                file.bytes?,
                &bytes_of,
            ))
        });
    }
    examinations
}

fn declared_document(file: &PolicyFile<'_>) -> Option<Value> {
    let bytes = file.bytes?;
    if let Some(limits) = file.native_json {
        return critx_wire::parse_bounded_json(bytes, limits).ok();
    }
    if Path::new(file.path)
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
    {
        parse_strict_json_with_policy_limit(bytes, file.policy_criteria_limit).ok()
    } else {
        let limits = regen_core::contracts::Limits::bounded();
        let doc = regen_formats::yaml::Document::parse(bytes, &limits).ok()?;
        let json = doc
            .to_json_checked(&limits, &regen_core::NeverCancel)
            .ok()?;
        parse_strict_json_with_policy_limit(&json, file.policy_criteria_limit).ok()
    }
}
fn resolve_pointer<'a>(value: &'a Value, pointer: &str) -> Option<&'a Value> {
    if pointer.is_empty() {
        return Some(value);
    }
    let mut current = value;
    for token in pointer.strip_prefix('/')?.split('/') {
        let token = token.replace("~1", "/").replace("~0", "~");
        current = match current {
            Value::Object(object) => object.get(&token)?,
            Value::Array(array) => {
                if token.is_empty()
                    || !token.bytes().all(|byte| byte.is_ascii_digit())
                    || (token.len() > 1 && token.starts_with('0'))
                {
                    return None;
                }
                let index = token.parse::<usize>().ok()?;
                array.get(index)?
            }
            _ => return None,
        };
    }
    Some(current)
}
fn require_fields(object: &Map<String, Value>, fields: &[&str]) -> Result<(), CertError> {
    if object.keys().any(|key| !fields.contains(&key.as_str()))
        || fields.iter().any(|field| !object.contains_key(*field))
    {
        return Err(CertError::InvalidPolicy {
            detail: "criterion has unknown or missing fields",
        });
    }
    Ok(())
}

fn object_map(value: &Value) -> Result<&Map<String, Value>, ()> {
    value.as_object().ok_or(())
}

fn field<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    object.get(key)
}

fn field_string<'a>(object: &'a Map<String, Value>, key: &str) -> Result<&'a str, ()> {
    field(object, key).and_then(Value::as_str).ok_or(())
}

fn exact_string(object: &Map<String, Value>, key: &str, expected: &str) -> Result<(), ()> {
    (field_string(object, key)? == expected)
        .then_some(())
        .ok_or(())
}

fn bounded_token(value: &str) -> Result<&str, ()> {
    if value.is_empty() || value.len() > MAX_ID_LENGTH || !value.is_ascii() {
        return Err(());
    }
    let mut bytes = value.bytes();
    if !bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
    {
        return Err(());
    }
    if !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
    {
        return Err(());
    }
    Ok(value)
}
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
fn bounded_relative_path(s: &str) -> Result<&str, ()> {
    Key::parse(s).map(|_| s).map_err(|_| ())
}
fn bounded_pointer(value: &str) -> Result<&str, ()> {
    if value.len() > MAX_POINTER_LENGTH
        || (!value.is_empty() && !value.starts_with('/'))
        || value.chars().any(char::is_control)
    {
        return Err(());
    }
    let mut chars = value.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '~' && !matches!(chars.next(), Some('0' | '1')) {
            return Err(());
        }
    }
    Ok(value)
}

#[cfg(test)]
#[path = "policy_population_tests.rs"]
mod policy_population_tests;

fn record_metrics(
    policy: &PolicyConfig,
    values: &BTreeMap<String, Option<Value>>,
    denominator: usize,
    out: &mut Examination,
) -> BTreeMap<String, String> {
    let metrics:BTreeMap<_,_>=values.iter().map(|(id,v)|{
        let (source,n)=match policy.metrics.get(id){Some(MetricSource::Binding{path,pointer})=>(serde_json::json!({"binding":path,"pointer":pointer}),1),Some(MetricSource::Artifact{artifact_id,pointer})=>(serde_json::json!({"artifact":artifact_id,"pointer":pointer}),1),None=>(serde_json::json!("inventory"),denominator)};
        (id,serde_json::json!({"value":v,"available":v.is_some(),"source":source,"denominator":n}))
    }).collect();
    out.options
        .insert("metrics".into(), serde_json::json!(metrics));
    policy
        .criteria
        .iter()
        .filter_map(|c| {
            if let Criterion::Metric { id, expression } = c {
                let mut operands = BTreeMap::new();
                expression.operands(values, &mut operands);
                Some((id.clone(), serde_json::json!(operands).to_string()))
            } else {
                None
            }
        })
        .collect()
}
#[expect(
    clippy::too_many_lines,
    reason = "baseline site (ci/lint-sites.toml): builds the selected policy context and emits both criterion results and uncovered obligations."
)]
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
pub(crate) fn assess(
    set: &ArtifactSet<'_>,
    p: &RecordRef,
    rows: &[(Bytes, critx_wire::BodyStatus)],
    native: &BTreeMap<String, (bool, Option<critx_wire::JsonLimits>)>,
    guidelines_case: Option<&(Bytes, bool)>,
    params: &[String],
    out: &mut Examination,
) -> crate::ExamResult<()> {
    let bindings: Vec<_> = rows
        .iter()
        .map(|(b, _)| BindingSpec {
            path: b.key.to_string(),
        })
        .collect();
    let mut artifacts: BTreeMap<_, _> = out
        .subjects
        .iter()
        .map(|b| {
            (
                b.key.as_str(),
                PolicyArtifact {
                    path: b.key.as_str(),
                    required_validity: true,
                },
            )
        })
        .collect();
    // The guidelines schema fixes the semantic role of checks.assurance_case.
    if let Some((b, _)) = guidelines_case
        && artifacts
            .insert(
                "case",
                PolicyArtifact {
                    path: b.key.as_str(),
                    required_validity: true,
                },
            )
            .is_some()
    {
        return Err(crate::examine::invalid("/guidelines_case"));
    }
    let ctx = PolicyContext {
        artifacts,
        bindings: &bindings,
        criterion_limit: MAX_SELECTED_FILES,
    };
    let policy =
        parse_policy(set.bind(p)?, &ctx, &RuntimeOptions { parameters: params }).map_err(|_| {
            crate::Refusal::new(crate::Code::MalformedInput, Some(p.key.clone()), "/policy")
        })?;
    let files: Vec<_> = rows
        .iter()
        .map(|(b, s)| {
            let ok = *s == critx_wire::BodyStatus::Match;
            PolicyFile {
                path: b.key.as_str(),
                bytes: if ok { set.get(&b.key).ok() } else { None },
                digest_match: ok,
                length_match: ok,
                policy_criteria_limit: None,
                native_json: native.get(b.key.as_str()).and_then(|(_, json)| *json),
            }
        })
        .collect();
    let valid = native.values().filter(|(valid, _)| *valid).count();
    let counts = [
        files.len() as u64,
        files
            .iter()
            .filter_map(|f| f.bytes.map(|b| b.len() as u64))
            .sum(),
        files.iter().filter(|f| !f.digest_match).count() as u64,
        out.subjects.len() as u64,
        valid as u64,
        (native.len() - valid) as u64,
        (out.subjects.len() - native.len()) as u64,
    ];
    let mut metrics = BUILTIN_METRICS
        .into_iter()
        .zip(counts)
        .map(|(k, n)| (k.into(), Some(n.into())))
        .collect();
    let mut results: BTreeMap<_, _> = native
        .iter()
        .map(|(k, (valid, _))| (k.clone(), NativeOutcome(*valid)))
        .collect();
    if let Some((_, valid)) = guidelines_case {
        results.insert("case".into(), NativeOutcome(*valid));
    }
    let (criteria, coverage) = evaluate_criteria(&policy, &ctx, &files, &results, &mut metrics);
    out.options.insert(
        "parameters".into(),
        serde_json::json!(policy.runtime.parameters),
    );
    let compared = record_metrics(&policy, &metrics, rows.len(), out);
    out.reader("critx-cert");
    for r in criteria {
        let target = r
            .artifact_id
            .as_deref()
            .or(r.path.as_deref())
            .unwrap_or(p.key.as_str());
        let target = guidelines_case
            .filter(|_| r.artifact_id.as_deref() == Some("case"))
            .map_or(target, |(b, _)| b.key.as_str());
        let mut ev = vec![crate::raw(p)];
        if let Some((b, _)) = rows
            .iter()
            .find(|(b, s)| b.key.as_str() == target && *s == critx_wire::BodyStatus::Match)
        {
            ev.push(b.clone());
        }
        let absent = rows
            .iter()
            .find(|(b, _)| b.key.as_str() == target)
            .is_none_or(|(_, s)| *s == critx_wire::BodyStatus::MissingBody);
        let outcome = match r.status {
            _ if absent => Outcome::Unknown,
            "passed" => Outcome::Pass,
            "incomplete" => Outcome::Unknown,
            _ => Outcome::Fail,
        };
        out.row(
            &r.id,
            target,
            outcome,
            format!(
                "{} {}: {} {}",
                r.check,
                r.pointer.as_deref().unwrap_or(""),
                if absent {
                    "expected target not supplied"
                } else {
                    r.detail
                },
                compared.get(&r.id).map_or("", String::as_str)
            ),
            ev,
        );
    }
    if coverage == Some(false) {
        for b in &out.subjects.clone() {
            if !policy.criteria.iter().any(|r|matches!(r,Criterion::ArtifactValid{artifact_id,..} if artifact_id==b.key.as_str())){out.row("policy-coverage",b.key.as_str(),Outcome::Unknown,"no artifact_valid criterion",vec![crate::raw(p)]);}
        }
    }
    Ok(())
}

#[cfg(feature = "db-snapshots")]
pub(crate) fn assess_export(
    examination: &crate::database::Examination,
    reader: &dyn regen_core::ArtifactReader,
    policy_ref: &RecordRef,
    params: &[String],
    out: &mut Examination,
) -> Result<(), DatabaseError> {
    use regen_core::NeverCancel;
    use regen_db::Budget;
    let invalid = |detail| CertError::InvalidInput { detail };
    let policy_source = examination
        .resources
        .iter()
        .find(|m| {
            m.path == policy_ref.key.as_str()
                && m.artifact.len() == policy_ref.byte_len
                && m.artifact.digest() == policy_ref.sha256.as_str()
        })
        .ok_or_else(|| invalid("expected policy resource differs"))?;
    let budget = Budget::new(examination.limits, &NeverCancel)?
        .with_reserved(examination.manifest_bytes.saturating_mul(8))?;
    let policy_budget = budget.with_reserved(
        policy_source
            .artifact
            .len()
            .checked_mul(16)
            .ok_or_else(regen_db::limit)?,
    )?;
    let policy_bytes = read_export_document(
        policy_source,
        reader,
        &policy_budget,
        (MAX_CONFIG_BYTES as u64).min(examination.limits.control_bytes),
    )?;
    let bindings = export_mappings(examination)
        .map(|mapping| BindingSpec {
            path: mapping.path.clone(),
        })
        .collect::<Vec<_>>();
    let context = export_context(examination, &bindings);
    let policy = parse_policy(
        &policy_bytes,
        &context,
        &RuntimeOptions { parameters: params },
    )?;
    let native = |id: &str| {
        context
            .artifacts
            .get(id)
            .is_some_and(|a| a.required_validity)
            || id == examination.selection.policy
            || id == policy_source.artifact.id()
    };

    let paths = export_paths(&policy, &context, native)?;
    let documents = export_documents(
        examination,
        reader,
        &budget,
        policy_bytes.capacity() as u64 * 16,
        paths,
    )?;
    let files = export_mappings(examination)
        .map(|mapping| PolicyFile {
            path: &mapping.path,
            bytes: documents.get(mapping.path.as_str()).map(Vec::as_slice),
            digest_match: true,
            length_match: true,
            policy_criteria_limit: (mapping.artifact.id() == policy_source.artifact.id())
                .then_some(context.criterion_limit),
            native_json: (mapping.artifact.id() == examination.selection.snapshot
                || mapping.artifact.id() == examination.selection.schema
                || mapping.artifact.id() == examination.selection.policy
                || examination
                    .capture_receipt_artifact_ordinal
                    .and_then(|ordinal| examination.artifacts.get(ordinal))
                    .is_some_and(|receipt| receipt.artifact.id() == mapping.artifact.id()))
            .then(critx_wire::JsonLimits::default),
        })
        .collect::<Vec<_>>();
    let native_results = context
        .artifacts
        .keys()
        .filter(|id| native(id))
        .map(|id| ((*id).into(), NativeOutcome(true)))
        .collect();

    record_export(
        examination,
        &context,
        &policy,
        &files,
        &native_results,
        policy_ref,
        out,
    );
    budget.check()?;
    Ok(())
}

#[cfg(feature = "db-snapshots")]
use crate::database::{ArtifactMapping, DatabaseError};

#[cfg(feature = "db-snapshots")]
fn export_mappings(e: &crate::database::Examination) -> impl Iterator<Item = &ArtifactMapping> {
    e.artifacts.iter().chain(&e.resources)
}
#[cfg(feature = "db-snapshots")]
fn read_export_document(
    m: &ArtifactMapping,
    r: &dyn regen_core::ArtifactReader,
    b: &regen_db::Budget<'_>,
    max: u64,
) -> Result<Vec<u8>, DatabaseError> {
    Ok(m.artifact
        .with_view(|a| regen_db::codec::read_artifact(r, a, b, max))?)
}

#[cfg(feature = "db-snapshots")]
fn export_paths<'a>(
    policy: &'a PolicyConfig,
    context: &PolicyContext<'a>,
    native: impl Fn(&str) -> bool,
) -> Result<BTreeSet<&'a str>, DatabaseError> {
    let unsupported = |detail| CertError::CapabilityUnavailable { detail };
    let mut needed = BTreeSet::new();
    for criterion in &policy.criteria {
        if criterion
            .artifact_id()
            .is_some_and(|id| !context.artifacts.contains_key(id))
        {
            continue;
        }
        match criterion {
            Criterion::ArtifactValid {artifact_id,..} if !native(artifact_id) => return Err(unsupported("artifact_valid resource has no admitted owning semantic validator; use binding_matches for byte integrity").into()),
            Criterion::DeclaredFieldEquals {artifact_id,..} => {
                if !native(artifact_id) { return Err(unsupported("declared artifact selector requires an admitted native metadata grammar").into()); }
                if let Some(artifact) = context.artifacts.get(artifact_id.as_str()) {
                    needed.insert(artifact.path);
                }
            }
            Criterion::BindingFieldEquals {path,..} => { needed.insert(path.as_str()); }
            _ => {}
        }
    }
    for source in policy.metrics.values() {
        match source {
            MetricSource::Binding { path, .. } => {
                needed.insert(path.as_str());
            }
            MetricSource::Artifact { artifact_id, .. } => {
                if !native(artifact_id) {
                    return Err(unsupported(
                        "artifact metric requires an admitted native metadata grammar",
                    )
                    .into());
                }
                if let Some(artifact) = context.artifacts.get(artifact_id.as_str()) {
                    needed.insert(artifact.path);
                }
            }
        }
    }

    Ok(needed)
}

#[cfg(feature = "db-snapshots")]
fn export_documents<'a>(
    examination: &crate::database::Examination,
    reader: &dyn regen_core::ArtifactReader,
    budget: &regen_db::Budget<'_>,
    mut reserved: u64,
    needed: BTreeSet<&'a str>,
) -> Result<BTreeMap<&'a str, Vec<u8>>, DatabaseError> {
    let mut documents = BTreeMap::new();
    let unsupported = |detail| CertError::CapabilityUnavailable { detail };
    let invalid = |detail| CertError::InvalidInput { detail };
    for path in needed {
        let mapping = export_mappings(examination)
            .find(|mapping| mapping.path == path)
            .ok_or_else(|| invalid("policy source mapping unavailable"))?;
        if examination
            .selection
            .tables
            .iter()
            .any(|id| id == mapping.artifact.id())
        {
            return Err(unsupported("JSON pointer on a typed table stream is not a supported selector; no row JSON IR is inferred").into());
        }
        if !matches!(
            mapping.artifact.media_type(),
            "application/json" | "application/yaml" | "text/yaml"
        ) {
            return Err(unsupported("document selector requires explicit bounded JSON/YAML metadata, not binary/native row data").into());
        }
        reserved = reserved
            .checked_add(
                mapping
                    .artifact
                    .len()
                    .checked_mul(16)
                    .ok_or_else(regen_db::limit)?,
            )
            .ok_or_else(regen_db::limit)?;
        let document_budget = budget.with_reserved(reserved)?;
        let maximum = if mapping.artifact.id() == examination.selection.schema {
            examination.limits.schema_bytes
        } else {
            examination.limits.control_bytes
        };
        let bytes = read_export_document(mapping, reader, &document_budget, maximum.min(8 << 20))?;
        documents.insert(path, bytes);
    }

    Ok(documents)
}

#[cfg(feature = "db-snapshots")]
fn record_export(
    examination: &crate::database::Examination,
    context: &PolicyContext<'_>,
    policy: &PolicyConfig,
    files: &[PolicyFile<'_>],
    native_results: &BTreeMap<String, NativeOutcome>,
    policy_ref: &RecordRef,
    out: &mut Examination,
) {
    let n = examination.artifacts.len() as u64;
    let counts = [
        context.bindings.len() as u64,
        export_mappings(examination).map(|m| m.artifact.len()).sum(),
        0,
        n,
        n,
        0,
        0,
    ];
    let mut metrics = BUILTIN_METRICS
        .into_iter()
        .zip(counts)
        .map(|(k, n)| (k.into(), Some(n.into())))
        .collect();
    let (rows, _) = evaluate_criteria(policy, context, files, native_results, &mut metrics);
    let compared = record_metrics(policy, &metrics, context.bindings.len(), out);
    for row in rows {
        out.row(
            &row.id,
            row.artifact_id
                .as_deref()
                .or(row.path.as_deref())
                .unwrap_or(policy_ref.key.as_str()),
            match row.status {
                "passed" => Outcome::Pass,
                "incomplete" => Outcome::Unknown,
                _ => Outcome::Fail,
            },
            format!(
                "{} {}",
                row.detail,
                compared.get(&row.id).map_or("", String::as_str)
            ),
            vec![crate::raw(policy_ref)],
        );
    }
    for (id, _) in context
        .artifacts
        .iter()
        .filter(|(_, a)| a.required_validity)
    {
        if !policy
            .criteria
            .iter()
            .any(|c| matches!(c,Criterion::ArtifactValid{artifact_id,..} if artifact_id==id))
        {
            out.row(
                "policy-coverage",
                id,
                Outcome::Unknown,
                "missing artifact_valid criterion",
                vec![],
            );
        }
    }
    out.options.insert(
        "parameters".into(),
        serde_json::json!(policy.runtime.parameters),
    );
}

#[cfg(feature = "db-snapshots")]
fn export_context<'a>(
    examination: &'a crate::database::Examination,
    bindings: &'a [BindingSpec],
) -> PolicyContext<'a> {
    PolicyContext {
        artifacts: export_mappings(examination)
            .map(|m| {
                (
                    m.artifact.id(),
                    PolicyArtifact {
                        path: &m.path,
                        required_validity: examination
                            .artifacts
                            .iter()
                            .any(|a| a.artifact.id() == m.artifact.id()),
                    },
                )
            })
            .collect(),
        bindings,
        criterion_limit: 1024,
    }
}
