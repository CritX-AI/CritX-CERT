//! Explicit supplied-stream examination. No SQL, connector, filesystem or host.
//! The CLI owns confined file handles; embeddings supply an `ArtifactReader`.
//! Reports are staged until policy/package validation and the complete typed
//! visitor finish. Original manifests, snapshots and receipts are never rewritten.
use crate::CertError;
#[path = "db_stream.rs"]
mod stream;
use regen_core::{
    ArtifactReader, ArtifactStorage, Cancellation,
    contracts::{DbCell, DbName, DbTableArtifact, TableId},
};
use regen_db::{Budget, Limits, codec, invalid, json::Json, limit};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use stream::{ReaderDatabaseStream, SuppliedArtifact};

pub const PROFILE: &str = "critx-cert.db-stream/1";
pub const INPUT_FORMAT: &str = "critx-cert-db-stream-input/1";

/// Operator-owned exact occurrence selection. Never derived from evidence names.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub snapshot: String,
    pub schema: String,
    pub policy: String,
    pub tables: Vec<String>,
}
impl Selection {
    /// Validate that table count stays within bounds and every selected occurrence ID is distinct.
    ///
    /// # Errors
    /// Returns an error if more than 256 tables are selected or any occurrence ID is invalid or duplicated.
    pub fn validate(&self) -> Result<(), DatabaseError> {
        let mut ids = BTreeSet::new();
        if self.tables.len() > 256 {
            return Err(limit().into());
        }
        for id in [&self.snapshot, &self.schema, &self.policy]
            .into_iter()
            .chain(self.tables.iter())
        {
            if !regen_core::valid_id(id) || !ids.insert(id) {
                return Err(invalid(
                    "duplicate_identity",
                    "DB selection requires distinct native occurrence IDs",
                )
                .into());
            }
        }
        Ok(())
    }
}

/// A mapping to the full native `ArtifactRef` storage, not a duplicate DB DTO.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactMapping {
    pub path: String,
    pub artifact: ArtifactStorage,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub artifacts: Vec<ArtifactMapping>,
    #[serde(default)]
    pub resources: Vec<ArtifactMapping>,
    /// Explicit native resource ID of a sealed critx-cert-check-input/1 manifest.
    #[serde(default)]
    pub recorded_checks: Option<String>,
}
impl Manifest {
    /// Parse and validate a closed database stream input manifest within `limits`.
    ///
    /// # Errors
    /// Returns an error if `limits` are invalid, the JSON exceeds control bounds or fails validation,
    /// mappings are unsafe or duplicated, or total declared bytes exceed `limits`.
    pub fn parse(bytes: &[u8], limits: Limits) -> Result<Self, DatabaseError> {
        limits.validate()?;
        critx_wire::parse_bounded_json(
            bytes,
            critx_wire::JsonLimits {
                max_bytes: usize::try_from(limits.control_bytes).unwrap_or(usize::MAX),
                ..Default::default()
            },
        )
        .map_err(|_| CertError::InvalidInput {
            detail: "invalid closed DB stream manifest",
        })?;
        let manifest: Self =
            serde_json::from_slice(bytes).map_err(|_| CertError::InvalidInput {
                detail: "invalid native artifact mapping",
            })?;
        if manifest.format != INPUT_FORMAT
            || (manifest.artifacts.len() as u64)
                .checked_add(manifest.resources.len() as u64)
                .and_then(|n| n.checked_add(1))
                .is_none_or(|n| n > limits.artifacts)
        {
            return Err(invalid(
                "canonicalization_mismatch",
                "DB stream manifest format/population",
            )
            .into());
        }
        let mut ids = BTreeSet::new();
        let mut paths = BTreeSet::new();
        let mut total = bytes.len() as u64;
        for mapping in manifest.artifacts.iter().chain(&manifest.resources) {
            mapping.artifact.validate()?;
            if mapping.path.len() > 1024 || critx_wire::Key::parse(&mapping.path).is_err() {
                return Err(CertError::UnsafePath {
                    detail: "DB source mapping must be a portable relative key",
                }
                .into());
            }
            if !ids.insert(mapping.artifact.id()) || !paths.insert(mapping.path.as_str()) {
                return Err(invalid(
                    "duplicate_identity",
                    "duplicate DB artifact or source mapping",
                )
                .into());
            }
            total = total
                .checked_add(mapping.artifact.len())
                .ok_or_else(limit)?;
        }
        crate::check_keys(&paths).map_err(|_| CertError::UnsafePath {
            detail: "DB source mappings have a file-prefix conflict",
        })?;
        if let Some(id) = &manifest.recorded_checks
            && !manifest.resources.iter().any(|mapping| {
                mapping.artifact.id() == id
                    && mapping.artifact.len() <= limits.control_bytes
                    && mapping.artifact.media_type() == "application/json"
            })
        {
            return Err(CertError::InvalidInput {
                detail: "recorded_checks must name an explicitly supplied bounded JSON resource",
            }
            .into());
        }
        if total > limits.input_resource_bytes {
            return Err(limit().into());
        }
        let resource_bytes = manifest.resources.iter().try_fold(0u64, |n, mapping| {
            n.checked_add(mapping.artifact.len()).ok_or_else(limit)
        })?;
        if resource_bytes > limits.evidence_bytes {
            return Err(limit().into());
        }
        Ok(manifest)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DatabaseError {
    #[error("{0}")]
    Cert(#[from] CertError),
    #[error("{0}")]
    Native(#[from] regen_core::Error),
}
impl DatabaseError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cert(error) => error.code(),
            Self::Native(error) => error.code,
        }
    }
    #[must_use]
    pub fn disposition(&self) -> &'static str {
        use regen_core::contracts::Disposition::{
            Cancelled, Completed, DependencyIncomplete, InvalidInput, LimitExceeded, ProtocolError,
            ProviderError, Timeout, Unsupported,
        };
        match self {
            Self::Cert(CertError::BoundExceeded { .. }) => "limit_exceeded",
            Self::Cert(CertError::CapabilityUnavailable { .. }) => "unsupported",
            Self::Cert(CertError::SourceRead { .. }) => "dependency_incomplete",
            Self::Cert(_) => "invalid_input",
            Self::Native(error) => match error.disposition {
                Unsupported => "unsupported",
                LimitExceeded => "limit_exceeded",
                Cancelled => "cancelled",
                Timeout => "timeout",
                DependencyIncomplete => "dependency_incomplete",
                ProviderError => "provider_error",
                Completed => "completed",
                InvalidInput => "invalid_input",
                ProtocolError => "protocol_error",
            },
        }
    }
}

/// All fourteen native cell variants have separate counters. Counts describe
/// occurrences, never replace exact source bytes or infer values/storage classes.
#[derive(Debug, Default, Serialize)]
pub struct CellPopulation {
    pub null: u64,
    pub boolean: u64,
    pub integer: u64,
    pub decimal: u64,
    pub float32: u64,
    pub float64: u64,
    pub text: u64,
    pub binary: u64,
    pub uuid: u64,
    pub date: u64,
    pub timestamp: u64,
    pub instant: u64,
    pub json: u64,
    pub jsonb: u64,
}
impl CellPopulation {
    fn observe(&mut self, cell: &DbCell<'_>) -> regen_db::Result<()> {
        let counter = match cell {
            DbCell::V0(_) => &mut self.null,
            DbCell::V1(_) => &mut self.boolean,
            DbCell::V2(_) => &mut self.integer,
            DbCell::V3(_) => &mut self.decimal,
            DbCell::V4(_) => &mut self.float32,
            DbCell::V5(_) => &mut self.float64,
            DbCell::V6(_) => &mut self.text,
            DbCell::V7(_) => &mut self.binary,
            DbCell::V8(_) => &mut self.uuid,
            DbCell::V9(_) => &mut self.date,
            DbCell::V10(_) => &mut self.timestamp,
            DbCell::V11(_) => &mut self.instant,
            DbCell::V12(_) => &mut self.json,
            DbCell::V13(_) => &mut self.jsonb,
        };
        *counter = counter.checked_add(1).ok_or_else(limit)?;
        Ok(())
    }
}
#[derive(Debug, Serialize)]
pub struct ColumnPopulation {
    pub ordinal: usize,
    pub name: String,
    pub cells: CellPopulation,
}
#[derive(Debug, Serialize)]
pub struct TableObservation {
    pub stream_ordinal: usize,
    pub table_id: String,
    pub artifact_id: String,
    pub schema_name: String,
    pub table_name: String,
    pub rows: u64,
    pub bytes: u64,
    pub sha256: String,
    pub nan_payload_loss: bool,
    pub columns: Vec<ColumnPopulation>,
}
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExaminationScope {
    Bytes,
    NativeCodec,
}
#[derive(Debug, Serialize)]
pub struct Examination {
    pub format: &'static str,
    pub scope: ExaminationScope,
    pub manifest_sha256: String,
    pub manifest_bytes: u64,
    pub selection: Selection,
    pub artifacts: Vec<ArtifactMapping>,
    pub resources: Vec<ArtifactMapping>,
    pub recorded_checks: Option<String>,
    /// Exact index in the original `artifacts` population, resolved from the
    /// owning admitted snapshot reference; absent for byte-only examination.
    pub capture_receipt_artifact_ordinal: Option<usize>,
    /// The owning codec's checked original inventory, not an inferred outcome.
    pub logical_inventory: Option<Value>,
    pub omissions: Option<Value>,
    pub tables: Vec<TableObservation>,
    pub limits: Limits,
    pub specification_sha256: String,
    pub profiles_sha256: String,
    pub common_schema_sha256: String,
    pub native_events: &'static str,
    pub coordinate_policy: &'static str,
}

/// Apply explicit native limits as minima, never silently raise a ceiling.
/// Partial overrides are closed against the owning native Limits fields.
///
/// # Errors
/// Returns an error if `patch` is not a JSON object, names an unknown limit, raises a limit
/// above the default ceiling, or produces invalid limits.
pub fn effective_limits(
    patch: Option<&Value>,
    wall_ms: Option<u64>,
) -> Result<Limits, DatabaseError> {
    let mut value = serde_json::to_value(Limits::default()).map_err(|_| limit())?;
    if let Some(patch) = patch {
        let object = patch
            .as_object()
            .ok_or_else(|| invalid("canonicalization_mismatch", "DB limits object required"))?;
        for (key, limit_value) in object {
            let ceiling = value
                .get(key)
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid("canonicalization_mismatch", "unknown DB limit"))?;
            let selected = limit_value
                .as_u64()
                .filter(|n| *n > 0 && *n <= ceiling)
                .ok_or_else(limit)?;
            if let Some(slot) = value.get_mut(key) {
                *slot = Value::from(selected);
            }
        }
    }
    let mut limits: Limits = serde_json::from_value(value).map_err(|_| limit())?;
    if let Some(wall) = wall_ms {
        limits.invocation_ms = limits.invocation_ms.min(wall);
    }
    limits.validate()?;
    Ok(limits)
}

/// Examine only explicit supplied capabilities, without materializing any table.
/// A reader error/tamper at any point returns no Examination. The entire native
/// package and policy are checked before typed statistics are accepted.
///
/// # Errors
/// Returns an error if selection or manifest admission fails, any artifact fails native
/// package or stream verification, cancellation occurs, or effective bounds are exceeded.
pub fn examine(
    manifest_bytes: &[u8],
    selection: &Selection,
    reader: &dyn ArtifactReader,
    limits: Limits,
    cancellation: &dyn Cancellation,
) -> Result<Examination, DatabaseError> {
    selection.validate()?;
    let manifest = Manifest::parse(manifest_bytes, limits)?;
    let selected = |id: &str| {
        manifest
            .artifacts
            .iter()
            .chain(&manifest.resources)
            .position(|m| m.artifact.id() == id)
            .ok_or_else(|| invalid("inconsistent_snapshot", "explicit DB selection is absent"))
    };
    let snapshot_index = selected(&selection.snapshot)?;
    let schema_index = selected(&selection.schema)?;
    let policy_index = selected(&selection.policy)?;
    let table_indices = selection
        .tables
        .iter()
        .map(|id| selected(id))
        .collect::<regen_db::Result<Vec<_>>>()?;
    if [snapshot_index, schema_index]
        .into_iter()
        .chain(table_indices.iter().copied())
        .any(|index| index >= manifest.artifacts.len())
    {
        return Err(invalid(
            "inconsistent_snapshot",
            "snapshot/schema/tables must be selected package artifacts",
        )
        .into());
    }
    let budget = Budget::new(limits, cancellation)?;
    let metadata = manifest
        .artifacts
        .iter()
        .chain(&manifest.resources)
        .map(|m| &m.artifact)
        .collect::<Vec<_>>();
    let (logical_inventory, omissions, observations, effective, capture_receipt_artifact_ordinal) =
        regen_core::with_artifact_views(&metadata, |views| -> Result<_, DatabaseError> {
            let missing_view =
                || invalid("inconsistent_snapshot", "explicit DB selection is absent");
            let snapshot_view = views.get(snapshot_index).ok_or_else(missing_view)?;
            let policy_view = views.get(policy_index).ok_or_else(missing_view)?;
            let schema_view = views.get(schema_index).ok_or_else(missing_view)?;
            let (package_views, resource_views) = views
                .split_at_checked(manifest.artifacts.len())
                .ok_or_else(missing_view)?;
            let snapshot_bytes =
                codec::read_artifact(reader, snapshot_view, &budget, limits.control_bytes)?;
            let snapshot = regen_db::json::parse(&snapshot_bytes, &budget, false)?;
            if snapshot_view.media_type != "application/json"
                || snapshot_view.profile.id.0 != snapshot.get("profile")?.as_str()?
                || snapshot_view.profile.version.0 != "1.0.0"
                || snapshot_view.profile.sha256.0
                    != regen_core::sha256(regen_db::provider::PROFILES_BYTES)
            {
                return Err(invalid(
                    "canonicalization_mismatch",
                    "exact native snapshot media/profile binding",
                )
                .into());
            }
            let policy_bytes =
                codec::read_artifact(reader, policy_view, &budget, limits.control_bytes)?;
            let policy_limits = regen_db::provider::validate_snapshot_policy(
                &snapshot,
                policy_view,
                &policy_bytes,
                &budget,
            )?;
            let budget = budget.narrowed(policy_limits)?;
            let total = views
                .iter()
                .try_fold(manifest_bytes.len() as u64, |n, reference| {
                    n.checked_add(reference.bytes).ok_or_else(limit)
                })?;
            let resource_bytes = resource_views.iter().try_fold(0u64, |n, reference| {
                n.checked_add(reference.bytes).ok_or_else(limit)
            })?;
            if total > budget.limits.input_resource_bytes
                || views.len() as u64 + 1 > budget.limits.artifacts
                || manifest_bytes.len() as u64 > budget.limits.control_bytes
                || resource_bytes > budget.limits.evidence_bytes
                || snapshot_bytes.len() as u64 > budget.limits.control_bytes
                || policy_bytes.len() as u64 > budget.limits.control_bytes
            {
                return Err(limit().into());
            }
            let budget = budget.with_reserved(
                (snapshot_bytes.capacity() as u64)
                    .checked_add(policy_bytes.capacity() as u64)
                    .and_then(|n| n.checked_add(manifest_bytes.len() as u64 * 4))
                    .ok_or_else(limit)?,
            )?;
            for reference in resource_views {
                if reference.id.0 == selection.policy {
                    continue;
                } // admitted original bytes are already held above
                codec::ArtifactStream::new(reader, reference, &budget)?.finish()?;
            }
            let schema_reference = codec::artifact(snapshot.get("schema")?)?;
            if !schema_reference.matches(schema_view) {
                return Err(invalid(
                    "inconsistent_snapshot",
                    "explicit schema differs from original snapshot",
                )
                .into());
            }
            let entries = snapshot.get("tables")?.as_array()?;
            let table_storage =
                regen_db::records::table_inventory(snapshot.get("tables")?, &budget)?;
            let table_views = table_indices
                .iter()
                .map(|index| views.get(*index).ok_or_else(missing_view))
                .collect::<regen_db::Result<Vec<_>>>()?;
            if table_views.len() != entries.len()
                || table_storage
                    .iter()
                    .zip(&table_views)
                    .any(|(original, view)| !original.matches(view))
            {
                return Err(invalid(
                    "inconsistent_snapshot",
                    "explicit complete ordered table selection differs from snapshot",
                )
                .into());
            }
            let package = package_views
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != snapshot_index && *i != policy_index)
                .map(|(_, reference)| reference)
                .collect::<Vec<_>>();
            let (schema, inventory, _) =
                codec::verify_package(&snapshot, &package, reader, &budget)?;
            let receipt_id = snapshot.get("capture_receipt")?.get("id")?.as_str()?;
            let receipt_ordinal = package_views
                .iter()
                .position(|reference| reference.id.0 == receipt_id)
                .ok_or_else(|| {
                    invalid(
                        "inconsistent_snapshot",
                        "original capture receipt absent from admitted native package",
                    )
                })?;
            let schema_bytes =
                codec::read_artifact(reader, schema_view, &budget, budget.limits.schema_bytes)?;
            let ids = entries
                .iter()
                .map(|entry| Ok(TableId(entry.get("id")?.as_str()?)))
                .collect::<regen_db::Result<Vec<_>>>()?;
            let schema_names = entries
                .iter()
                .map(|entry| Ok(DbName(entry.get("schema_name")?.as_str()?)))
                .collect::<regen_db::Result<Vec<_>>>()?;
            let table_names = entries
                .iter()
                .map(|entry| Ok(DbName(entry.get("table_name")?.as_str()?)))
                .collect::<regen_db::Result<Vec<_>>>()?;
            let native_tables = entries
                .iter()
                .zip(&ids)
                .zip(&schema_names)
                .zip(&table_names)
                .zip(&table_views)
                .map(|((((entry, id), schema_name), table_name), artifact)| {
                    Ok(DbTableArtifact {
                        id,
                        schema_name,
                        table_name,
                        rows: entry.get("rows")?.as_u64()?,
                        artifact,
                    })
                })
                .collect::<regen_db::Result<Vec<_>>>()?;
            let table_refs = native_tables.iter().collect::<Vec<_>>();
            let mut reserved = snapshot
                .memory_bytes()
                .checked_add(schema.value.memory_bytes())
                .and_then(|n| n.checked_add(schema_bytes.capacity() as u64))
                .ok_or_else(limit)?;
            for table in schema.tables()? {
                reserved = reserved.checked_add(1024).ok_or_else(limit)?;
                for column in table.get("columns")?.as_array()? {
                    reserved = reserved
                        .checked_add(size_of::<ColumnPopulation>() as u64)
                        .and_then(|n| {
                            n.checked_add(
                                column
                                    .get("name")
                                    .and_then(Json::as_str)
                                    .map_or(0, |name| name.len() as u64),
                            )
                        })
                        .ok_or_else(limit)?;
                }
            }
            let stream_budget = budget.with_reserved(reserved)?;
            let stream = ReaderDatabaseStream::acquire_with_budget(
                SuppliedArtifact {
                    reference: schema_view,
                    bytes: &schema_bytes,
                },
                &table_refs,
                reader,
                &stream_budget,
            )?;
            let mut observations = Vec::new();
            for (i, (((((table, digest), id), table_view), schema_name), table_name)) in schema
                .tables()?
                .iter()
                .zip(stream.table_digests())
                .zip(&ids)
                .zip(&table_views)
                .zip(&schema_names)
                .zip(&table_names)
                .enumerate()
            {
                let columns = table
                    .get("columns")?
                    .as_array()?
                    .iter()
                    .enumerate()
                    .map(|(ordinal, column)| {
                        Ok(ColumnPopulation {
                            ordinal,
                            name: column.get("name")?.as_str()?.to_owned(),
                            cells: CellPopulation::default(),
                        })
                    })
                    .collect::<regen_db::Result<Vec<_>>>()?;
                observations.push(TableObservation {
                    stream_ordinal: i,
                    table_id: id.0.into(),
                    artifact_id: table_view.id.0.into(),
                    schema_name: schema_name.0.into(),
                    table_name: table_name.0.into(),
                    rows: digest.rows,
                    bytes: digest.bytes,
                    sha256: digest.sha256.clone(),
                    nan_payload_loss: digest.losses.nan_payload,
                    columns,
                });
            }
            stream.visit(|row| {
                let observation = observations
                    .get_mut(row.stream_ordinal)
                    .ok_or_else(missing_view)?;
                for (column, cell) in observation.columns.iter_mut().zip(row.row.0) {
                    column.cells.observe(cell)?;
                }
                Ok(())
            })?;
            budget.check()?;
            // Native Json is serialized only as a report projection after admission;
            // it is never used as a replacement source or a generic cell-value IR.
            let inventory =
                serde_json::from_slice(&inventory.canonical(budget.limits.evidence_bytes)?)
                    .map_err(|_| {
                        invalid("canonicalization_mismatch", "native inventory projection")
                    })?;
            let omissions = serde_json::from_slice(
                &snapshot
                    .get("omissions")?
                    .canonical(budget.limits.evidence_bytes)?,
            )
            .map_err(|_| invalid("canonicalization_mismatch", "native omissions projection"))?;
            Ok((
                inventory,
                omissions,
                observations,
                budget.limits,
                receipt_ordinal,
            ))
        })?;
    let examination = Examination {
        format: "critx-cert-db-examination/1",
        manifest_sha256: crate::sha256_text(manifest_bytes),
        scope: ExaminationScope::NativeCodec,
        recorded_checks: manifest.recorded_checks,
        manifest_bytes: manifest_bytes.len() as u64,
        selection: selection.clone(),
        artifacts: manifest.artifacts,
        resources: manifest.resources,
        capture_receipt_artifact_ordinal: Some(capture_receipt_artifact_ordinal),
        logical_inventory: Some(logical_inventory),
        omissions: Some(omissions),
        tables: observations,
        limits: effective,
        specification_sha256: regen_core::sha256(regen_db::provider::SPECIFICATION_BYTES),
        profiles_sha256: regen_core::sha256(regen_db::provider::PROFILES_BYTES),
        common_schema_sha256: regen_core::CommonContract::V1.digest().to_owned(),
        native_events: "not_authenticated_or_reexecuted",
        coordinate_policy: "artifact-sha256/zero-based-stream-row-column/half-open-byte-range",
    };
    let mut output = ReportBound {
        bytes: 0,
        maximum: effective.evidence_bytes.min(effective.output_bytes),
    };
    serde_json::to_writer(&mut output, &examination).map_err(|_| limit())?;
    budget.narrowed(effective)?.check()?;
    Ok(examination)
}

/// Byte-only audit: no schema/codec/policy-body interpretation or inferred rows.
/// Every supplied reference is hashed through the native bounded stream reader.
///
/// # Errors
/// Returns an error if selection or manifest admission fails, any supplied stream fails
/// digest or byte verification, cancellation occurs, or effective bounds are exceeded.
pub fn examine_bytes(
    manifest_bytes: &[u8],
    selection: &Selection,
    reader: &dyn ArtifactReader,
    limits: Limits,
    cancellation: &dyn Cancellation,
) -> Result<Examination, DatabaseError> {
    selection.validate()?;
    let manifest = Manifest::parse(manifest_bytes, limits)?;
    for id in [&selection.snapshot, &selection.schema, &selection.policy]
        .into_iter()
        .chain(&selection.tables)
    {
        if !manifest
            .artifacts
            .iter()
            .chain(&manifest.resources)
            .any(|mapping| mapping.artifact.id() == id)
        {
            return Err(invalid(
                "inconsistent_snapshot",
                "explicit byte-audit selection is absent",
            )
            .into());
        }
    }
    let budget =
        Budget::new(limits, cancellation)?.with_reserved(manifest_bytes.len() as u64 * 4)?;
    let metadata = manifest
        .artifacts
        .iter()
        .chain(&manifest.resources)
        .map(|mapping| &mapping.artifact)
        .collect::<Vec<_>>();
    regen_core::with_artifact_views(&metadata, |views| -> regen_db::Result<()> {
        for reference in views {
            codec::ArtifactStream::new(reader, reference, &budget)?.finish()?;
        }
        Ok(())
    })?;
    let examination = Examination {
        format: "critx-cert-db-examination/1",
        scope: ExaminationScope::Bytes,
        manifest_sha256: crate::sha256_text(manifest_bytes),
        manifest_bytes: manifest_bytes.len() as u64,
        selection: selection.clone(),
        artifacts: manifest.artifacts,
        resources: manifest.resources,
        recorded_checks: manifest.recorded_checks,
        capture_receipt_artifact_ordinal: None,
        logical_inventory: None,
        omissions: None,
        tables: Vec::new(),
        limits,
        specification_sha256: regen_core::sha256(regen_db::provider::SPECIFICATION_BYTES),
        profiles_sha256: regen_core::sha256(regen_db::provider::PROFILES_BYTES),
        common_schema_sha256: regen_core::CommonContract::V1.digest().to_owned(),
        native_events: "not_authenticated_or_reexecuted",
        coordinate_policy: "artifact-sha256/zero-based-stream-row-column/half-open-byte-range",
    };
    let mut output = ReportBound {
        bytes: 0,
        maximum: limits.evidence_bytes.min(limits.output_bytes),
    };
    serde_json::to_writer(&mut output, &examination).map_err(|_| limit())?;
    budget.check()?;
    Ok(examination)
}

struct ReportBound {
    bytes: u64,
    maximum: u64,
}
impl std::io::Write for ReportBound {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let total = self
            .bytes
            .checked_add(bytes.len() as u64)
            .filter(|n| *n <= self.maximum)
            .ok_or_else(|| std::io::Error::other("DB report byte bound"))?;
        self.bytes = total;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn bound_report(value: &impl Serialize, limits: Limits) -> Result<(), DatabaseError> {
    let mut output = ReportBound {
        bytes: 0,
        maximum: limits.evidence_bytes.min(limits.output_bytes),
    };
    serde_json::to_writer(&mut output, value).map_err(|_| limit())?;
    Ok(())
}

/// Examine a selected native export. The only reader borrows supplied originals.
pub(crate) fn evaluate(
    r: &crate::RecordRef,
    set: &crate::ArtifactSet<'_>,
    selection: &Selection,
    policy: Option<&crate::RecordRef>,
    params: &[String],
    out: &mut crate::Examination,
) -> crate::ExamResult<()> {
    use crate::{Bytes, Code, Key, Outcome, Refusal, raw};
    let limits = Limits::default();
    let err = |e: DatabaseError| {
        Refusal::new(
            match e.disposition() {
                "unsupported" => Code::UnsupportedFormat,
                "limit_exceeded" => Code::Limit,
                _ => Code::MalformedInput,
            },
            Some(r.key.clone()),
            format!("/export/{}", e.code()),
        )
    };
    let bytes = set.bind(r)?;
    let m = Manifest::parse(bytes, limits).map_err(err)?;
    let mut reader = regen_core::BorrowedReader::default();
    for mapping in m.artifacts.iter().chain(&m.resources) {
        let b = Bytes {
            key: Key::parse(&mapping.path)?,
            sha256: critx_wire::Sha256Hex::parse(mapping.artifact.digest())?,
            byte_len: mapping.artifact.len(),
        };
        reader
            .insert(&mapping.artifact, set.bind_bytes(&b)?)
            .map_err(|e| err(e.into()))?;
    }
    let e = examine(bytes, selection, &reader, limits, &regen_core::NeverCancel).map_err(err)?;
    out.reader("regen-db");
    out.options
        .insert("database".into(), serde_json::json!(selection));
    for m in &e.artifacts {
        out.row(
            "export-member",
            m.artifact.id(),
            Outcome::Pass,
            "native export codec and package bindings",
            vec![Bytes {
                key: Key::parse(&m.path)?,
                sha256: critx_wire::Sha256Hex::parse(m.artifact.digest())?,
                byte_len: m.artifact.len(),
            }],
        );
    }
    for t in &e.tables {
        out.row(
            "table",
            &t.table_name,
            Outcome::Pass,
            format!("{} observed rows", t.rows),
            vec![raw(r)],
        );
    }
    if let Some(p) = policy {
        crate::policy::assess_export(&e, &reader, p, params, out).map_err(err)?;
    }
    bound_report(out, limits).map_err(err)?;
    Ok(())
}
