//! Supplied native transformation receipts, never a transformation runner.
//!
//! The CLI and embeddings keep the existing bounded sealed byte custody. This
//! module delegates native schema/config/package admission to the maintained
//! `ReGen` SDK and preserves its original assertions without establishing them.
use crate::CertError;
use critx_wire::ArtifactSet;
use regen_build::verification::{VerifiedAssurance, VerifiedTransformation};
use regen_core::ArtifactStorage;
use regen_core::{BorrowedReader, Cancellation, Error, contracts::Limits};
use regen_formats::json::Document;
use serde::{Deserialize, Serialize};

use std::{collections::BTreeSet, path::Path};

pub const INPUT_FORMAT: &str = "critx-cert-transformation-input/1";
pub const WORKFLOW_INPUT_FORMAT: &str = "critx-workflow-transformation-input/1";
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
pub const MAX_ARTIFACT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_ARTIFACTS: usize = 255; // The input manifest is the 256th source.

/// Full original native metadata paired with one explicitly confined source key.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactMapping {
    pub path: String,
    pub artifact: ArtifactStorage,
}

/// Receipt, original invocation and original build manifest select native IDs,
/// not inferred names or same-digest replacement occurrences. Every dependency,
/// implementation/package/runtime, resource, input, output and evidence artifact
/// required by the original receipt must be supplied in `artifacts`.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    format: String,
    report: String,
    #[serde(rename = "manifest")]
    plan: String,
    invocation: String,
    artifacts: Vec<ArtifactMapping>,
    #[serde(skip)]
    admitted: bool,
}
impl Manifest {
    #[must_use]
    pub fn artifacts(&self) -> &[ArtifactMapping] {
        &self.artifacts
    }
    /// Admission before CLI file acquisition. Limits are the existing CERT
    /// baseline: 1 MiB input, 8 MiB/file, 64 MiB total, 256 sources with the input.
    ///
    /// # Errors
    /// Returns an error if the manifest exceeds custody limits, is not valid bounded JSON,
    /// has an unsupported format, or contains invalid, duplicate, or conflicting mappings.
    pub fn parse(bytes: &[u8], entry: &Path) -> Result<Self, CertError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(CertError::BoundExceeded {
                detail: "transformation input exceeds 1 MiB custody",
            });
        }
        let value = critx_wire::parse_bounded_json(
            bytes,
            critx_wire::JsonLimits {
                max_bytes: MAX_MANIFEST_BYTES,
                ..Default::default()
            },
        )
        .map_err(|_json| CertError::InvalidInput {
            detail: "invalid closed transformation input",
        })?;
        Self::admit(value, bytes.len(), entry)
    }

    pub(crate) fn admit(
        value: serde_json::Value,
        size: usize,
        entry: &Path,
    ) -> Result<Self, CertError> {
        let mut manifest: Self =
            serde_json::from_value(value).map_err(|_shape| CertError::InvalidInput {
                detail: "invalid native transformation artifact mappings",
            })?;
        if manifest.format != INPUT_FORMAT && manifest.format != WORKFLOW_INPUT_FORMAT {
            return Err(CertError::InvalidInput {
                detail: "unsupported transformation input format",
            });
        }
        manifest.validate(entry, size)?;
        manifest.admitted = true;
        Ok(manifest)
    }
    fn validate(&self, entry: &Path, manifest_bytes: usize) -> Result<(), CertError> {
        if self.artifacts.len() > MAX_ARTIFACTS {
            return Err(CertError::BoundExceeded {
                detail: "transformation input population",
            });
        }
        critx_wire::Key::parse(entry.to_str().unwrap_or("")).map_err(|_key| {
            CertError::UnsafePath {
                detail: "transformation input requires a portable source key",
            }
        })?;
        let entry = entry.to_str().ok_or(CertError::UnsafePath {
            detail: "UTF-8 input key required",
        })?;
        let mut ids = BTreeSet::new();
        let mut paths = BTreeSet::from([entry]);
        let mut total = manifest_bytes as u64;
        for mapping in &self.artifacts {
            mapping
                .artifact
                .validate()
                .map_err(|_shape| CertError::InvalidInput {
                    detail: "invalid original native ArtifactRef",
                })?;
            critx_wire::Key::parse(&mapping.path).map_err(|_key| CertError::UnsafePath {
                detail: "transformation mapping must be a portable relative key",
            })?;
            if mapping.path.len() > 4096
                || !paths.insert(mapping.path.as_str())
                || !ids.insert(mapping.artifact.id())
            {
                return Err(CertError::InvalidInput {
                    detail: "duplicate native identity/source key or invalid mapping length",
                });
            }
            if mapping.artifact.len() > MAX_ARTIFACT_BYTES as u64 {
                return Err(CertError::BoundExceeded {
                    detail: "original transformation artifact exceeds 8 MiB custody",
                });
            }
            total = total
                .checked_add(mapping.artifact.len())
                .ok_or(CertError::BoundExceeded {
                    detail: "transformation source total overflow",
                })?;
        }
        if total > MAX_TOTAL_BYTES {
            return Err(CertError::BoundExceeded {
                detail: "transformation closure exceeds 64 MiB custody",
            });
        }
        crate::check_keys(&paths).map_err(|_conflict| CertError::UnsafePath {
            detail: "transformation mappings have a file-prefix conflict",
        })?;
        let selections = [&self.report, &self.plan, &self.invocation];
        if selections.iter().any(|id| !ids.contains(id.as_str()))
            || selections[0] == selections[1]
            || selections[0] == selections[2]
            || selections[1] == selections[2]
        {
            return Err(CertError::InvalidInput {
                detail: "receipt, manifest and invocation require distinct mapped native IDs",
            });
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TransformationError {
    #[error("{0}")]
    Cert(#[from] CertError),
    #[error("{0}")]
    Native(#[from] Error),
}
impl TransformationError {
    fn cert(&self) -> CertError {
        match self {
            Self::Cert(error) => match error {
                CertError::SourceRead { .. } => CertError::SourceRead {
                    detail: "original transformation source unavailable",
                },
                CertError::BoundExceeded { .. } => CertError::BoundExceeded {
                    detail: "transformation source custody exceeded",
                },
                _ => CertError::InvalidInput {
                    detail: "invalid supplied transformation input",
                },
            },
            Self::Native(error) => match error.disposition {
                regen_core::contracts::Disposition::Unsupported => {
                    CertError::CapabilityUnavailable {
                        detail: "native transformation receipt capability unavailable; see native diagnostic",
                    }
                }
                regen_core::contracts::Disposition::LimitExceeded => CertError::BoundExceeded {
                    detail: "native transformation receipt bound exceeded; see native diagnostic",
                },
                regen_core::contracts::Disposition::DependencyIncomplete => CertError::SourceRead {
                    detail: "original native transformation closure incomplete; see native diagnostic",
                },
                _ => CertError::InvalidInput {
                    detail: "native transformation receipt rejected; see native diagnostic",
                },
            },
        }
    }
}

/// Borrowed retention: every supplied payload remains its original exact bytes;
/// native reports and dimensions are not rebuilt from a CERT JSON interpretation.
pub struct Examination<'a> {
    pub input: &'a Manifest,
    pub artifacts: Vec<SuppliedArtifact<'a>>,
    pub native: VerifiedTransformation<'a>,
}
impl std::fmt::Debug for Examination<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Examination")
            .field("input", &self.input)
            .field("artifacts", &self.artifacts.len())
            .field("disposition", &self.assurance().disposition)
            .finish_non_exhaustive()
    }
}
impl Examination<'_> {
    #[must_use]
    pub fn assurance(&self) -> &VerifiedAssurance<'_> {
        match &self.native {
            VerifiedTransformation::Assurance(report) => report,
            VerifiedTransformation::Database(report) => &report.assurance,
        }
    }
}

/// Pure supplied-byte verification. `ReGen`'s bounded native SDK ceilings govern
/// native metadata processing; they do not relax CERT's separate source custody
/// limits or promise process allocator isolation. No provider is rerun.
///
/// # Errors
/// Returns an error if the manifest was not admitted via [`Manifest::parse`], a mapped
/// artifact is missing or exceeds custody bounds, or native receipt verification fails.
pub fn examine<'a>(
    sources: &ArtifactSet<'a>,
    manifest: &'a Manifest,
) -> Result<Examination<'a>, TransformationError> {
    examine_with(sources, manifest, || {})
}

fn examine_with<'a>(
    sources: &ArtifactSet<'a>,
    manifest: &'a Manifest,
    on_database: impl FnOnce(),
) -> Result<Examination<'a>, TransformationError> {
    if !manifest.admitted {
        return Err(CertError::InvalidInput {
            detail: "use Manifest::parse for bounded closed input admission",
        }
        .into());
    }
    let mut artifacts = Vec::new();
    if artifacts
        .try_reserve_exact(manifest.artifacts.len())
        .is_err()
    {
        return Err(CertError::BoundExceeded {
            detail: "transformation artifact bindings allocation",
        }
        .into());
    }
    let mut observed_total = 0u64;
    for mapping in &manifest.artifacts {
        let bytes = crate::supplied(sources, Path::new(&mapping.path), MAX_ARTIFACT_BYTES)?;
        observed_total =
            observed_total
                .checked_add(bytes.len() as u64)
                .ok_or(CertError::BoundExceeded {
                    detail: "transformation observed source total overflow",
                })?;
        if observed_total > MAX_TOTAL_BYTES {
            return Err(CertError::BoundExceeded {
                detail: "transformation observed custody exceeded",
            }
            .into());
        }
        artifacts.push(SuppliedArtifact {
            metadata: &mapping.artifact,
            bytes,
        });
    }
    let selected = |id: &str| {
        artifacts
            .iter()
            .find(|a| a.metadata.id() == id)
            .map(|a| a.bytes)
            .ok_or(CertError::InvalidInput {
                detail: "unmapped original transformation selection",
            })
    };
    let native = verify_with(
        selected(&manifest.report)?,
        selected(&manifest.plan)?,
        selected(&manifest.invocation)?,
        &artifacts,
        &Limits::bounded(),
        &regen_core::NeverCancel,
        on_database,
    )?;
    Ok(Examination {
        input: manifest,
        artifacts,
        native,
    })
}

// Project only after the native reader has admitted the receipt and its
// closure. A completed invocation can still report a failed comparison.
fn verdicts(
    assurance: &serde_json::Value,
    evidence: &[crate::Bytes],
    out: &mut crate::Examination,
) -> crate::ExamResult<()> {
    use crate::{Outcome, examine::invalid};
    for (pointer, criterion) in [
        ("/provider/dimensions", "dimension"),
        ("/host/byte_comparisons", "byte-comparison"),
    ] {
        let entries = assurance
            .pointer(pointer)
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| invalid(pointer))?;
        for (index, entry) in entries.iter().enumerate() {
            let at = format!("{pointer}/{index}");
            let target = entry
                .get("dimension")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(&at);
            let verdict = entry
                .get("verdict")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| invalid(&at))?;
            let status = match verdict {
                "pass" => Outcome::Pass,
                "fail" => Outcome::Fail,
                _ => Outcome::Unknown,
            };
            out.row(criterion, target, status, verdict, evidence.to_vec());
        }
    }
    Ok(())
}

pub(crate) fn compare(
    r: &crate::RecordRef,
    set: &ArtifactSet<'_>,
    m: &Manifest,
    json: critx_wire::JsonLimits,
    out: &mut crate::Examination,
) -> crate::ExamResult<()> {
    use crate::{Bytes, Code, Key, Outcome, Refusal};
    use regen_core::contracts::Disposition;
    let mapping = m
        .artifacts
        .iter()
        .find(|a| a.artifact.id() == m.report)
        .ok_or_else(|| Refusal::new(Code::MalformedInput, None, "/transformation"))?;
    let k = Key::parse(&mapping.path)?;
    let body = set.get(&k)?;
    let report_binding = Bytes::of(k.clone(), body);
    let evidence = vec![crate::raw(r), report_binding.clone()];
    out.reader("regen-build");
    match examine_with(set, m, || out.reader("regen-db")) {
        Ok(x) => {
            let report = x.assurance();
            let disposition = serde_json::json!(report.disposition);
            // Keep the database wrapper's cases and losses alongside the embedded assurance.
            let original = critx_wire::parse_bounded_json(body, json)?;
            let assurance = match &x.native {
                VerifiedTransformation::Database(_) => original
                    .get("assurance")
                    .ok_or_else(|| crate::examine::invalid("/assurance"))?,
                VerifiedTransformation::Assurance(_) => &original,
            };
            verdicts(assurance, &evidence, out)?;
            for missing in &report.missing_dimensions {
                let name = serde_json::json!(missing);
                out.row(
                    "dimension",
                    name.as_str()
                        .ok_or_else(|| crate::examine::invalid("/missing_dimensions"))?,
                    Outcome::Unknown,
                    "missing_dimension",
                    evidence.clone(),
                );
            }
            let verified = serde_json::Map::from_iter([
                ("binding".into(), serde_json::json!(report_binding)),
                ("disposition".into(), disposition.clone()),
                (
                    "missing_dimensions".into(),
                    serde_json::json!(report.missing_dimensions),
                ),
                ("report".into(), original),
            ]);
            out.options.insert(
                "verified_report".into(),
                serde_json::Value::Object(verified),
            );
            out.row(
                "receipt",
                r.key.as_str(),
                if report.disposition == Disposition::Completed {
                    Outcome::Pass
                } else {
                    Outcome::Fail
                },
                format!("verified receipt: {disposition}; producer not rerun"),
                evidence,
            );
        }
        Err(TransformationError::Native(e))
            if !matches!(
                e.disposition,
                Disposition::LimitExceeded
                    | Disposition::Unsupported
                    | Disposition::DependencyIncomplete
            ) =>
        {
            out.row("receipt", r.key.as_str(), Outcome::Fail, e.code, evidence);
        }
        Err(e) => {
            return Err(Refusal::new(
                match e.cert() {
                    CertError::BoundExceeded { .. } => Code::Limit,
                    CertError::CapabilityUnavailable { .. } => Code::UnsupportedFormat,
                    CertError::SourceRead { .. } => Code::MissingArtifact,
                    _ => Code::MalformedInput,
                },
                Some(k),
                "/transformation",
            ));
        }
    }
    Ok(())
}
/// A native metadata binding paired with original bytes, never a filesystem name.
/// This includes configuration, schema, descriptor, policy and resource artifacts,
/// not just the primary input/output. IDs and roles are not inferred from content.
#[derive(Clone, Copy, Debug)]
pub struct SuppliedArtifact<'a> {
    pub metadata: &'a ArtifactStorage,
    pub bytes: &'a [u8],
}

/// Construct the owning native reader. It verifies every original byte binding
/// and rejects duplicate identities before making any artifact available.
///
/// # Errors
/// Returns an error if limits are invalid, artifact counts or byte totals exceed bounds,
/// or any artifact has an invalid binding or duplicate identity.
pub fn supplied_reader<'a>(
    artifacts: &[SuppliedArtifact<'a>],
    limits: &Limits,
) -> regen_core::Result<BorrowedReader<'a>> {
    limits.validate()?;
    if artifacts.len() as u64 > limits.artifacts.saturating_add(limits.resources) {
        return Err(Error::limit("supplied artifact population"));
    }
    let mut total = 0u64;
    for artifact in artifacts {
        total = total
            .checked_add(artifact.bytes.len() as u64)
            .ok_or_else(|| Error::limit("supplied artifact bytes"))?;
        if artifact.bytes.len() as u64 > limits.stream_bytes || total > limits.input_resource_bytes
        {
            return Err(Error::limit("supplied artifact bytes"));
        }
    }
    let mut reader = BorrowedReader::default();
    for artifact in artifacts {
        // The outer receipt itself need not occur among the report's references.
        let profile = artifact.metadata.profile();
        if profile.id().starts_with("urn:regen:contract:common:") {
            profile.with_view(regen_core::CommonContract::from_binding)?;
        }
        reader.insert(artifact.metadata, artifact.bytes)?;
    }
    Ok(reader)
}

/// Verify a supplied native transformation receipt against its manifest, invocation,
/// and exact artifact bytes without rerunning any producer.
///
/// # Errors
/// Returns an error if supplied artifacts violate limits or bindings, native receipt
/// verification fails, or the bound database codec policy artifact is missing.
pub fn verify_receipt<'a>(
    report: &'a [u8],
    manifest: &'a [u8],
    invocation: &'a [u8],
    artifacts: &[SuppliedArtifact<'a>],
    limits: &Limits,
    cancellation: &dyn Cancellation,
) -> regen_core::Result<VerifiedTransformation<'a>> {
    verify_with(
        report,
        manifest,
        invocation,
        artifacts,
        limits,
        cancellation,
        || {},
    )
}

fn verify_with<'a>(
    report: &'a [u8],
    manifest: &'a [u8],
    invocation: &'a [u8],
    artifacts: &[SuppliedArtifact<'a>],
    limits: &Limits,
    cancellation: &dyn Cancellation,
    on_database: impl FnOnce(),
) -> regen_core::Result<VerifiedTransformation<'a>> {
    let reader = supplied_reader(artifacts, limits)?;
    let bindings: Vec<_> = artifacts.iter().map(|artifact| artifact.metadata).collect();
    let mut verified = regen_build::verification::verify_transformation_json(
        report,
        manifest,
        invocation,
        &bindings,
        &reader,
        limits,
        cancellation,
    )?;
    if let VerifiedTransformation::Database(receipt) = &mut verified {
        on_database();
        let selected = regen_db::Limits::effective(
            limits,
            regen_db::Limits::default(),
            regen_db::Limits::default(),
        )?;
        let budget = regen_db::Budget::new(selected, cancellation)?;
        let document = Document::parse_with_cancel(manifest, limits, cancellation)?;
        receipt.codec_policy_artifact = receipt.codec_policy.with_view(|policy| {
            regen_build::wire::with_plan(&document, |plan| {
                let selected =
                    regen_db::provider::validate_receipt_binding(plan, policy, &reader, &budget)?;
                artifacts
                    .iter()
                    .find(|artifact| artifact.metadata.matches(selected))
                    .map(|artifact| artifact.metadata)
                    .ok_or_else(|| {
                        Error::missing("original selected DB policy artifact unavailable")
                    })
            })
        })?;
    }
    Ok(verified)
}

#[cfg(test)]
#[path = "transformation_tests.rs"]
mod tests;
