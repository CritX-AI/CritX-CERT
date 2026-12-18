//! Bounded inspection of borrowed `ReGen` export rows. No connector or database handle.
use regen_core::contracts::{ArtifactRef, DbRow, DbTableArtifact};
use regen_db::{
    Budget, Result,
    codec::{self, TableDigest},
    invalid, limit,
    schema::Schema,
};
use std::io::BufReader;

/// One exact caller-owned artifact occurrence, not a filesystem capability.
#[derive(Clone, Copy)]
pub struct SuppliedArtifact<'a> {
    pub reference: &'a ArtifactRef<'a>,
    pub bytes: &'a [u8],
}

fn exact_bytes(input: SuppliedArtifact<'_>, budget: &Budget<'_>) -> Result<()> {
    regen_core::validate_artifact(input.reference)?;
    if input.bytes.len() as u64 != input.reference.bytes {
        return Err(invalid(
            "inconsistent_snapshot",
            "supplied artifact length mismatch",
        ));
    }
    let mut hash = regen_core::StreamHasher::new();
    for chunk in input
        .bytes
        .chunks(budget.limits.frame_bytes.min(8192) as usize)
    {
        budget.check()?;
        hash.update(chunk);
    }
    if hash.finish() != input.reference.sha256.0 {
        return Err(invalid(
            "inconsistent_snapshot",
            "supplied artifact digest mismatch",
        ));
    }
    Ok(())
}

fn profile(reference: &ArtifactRef<'_>, id: &str, media_type: &str) -> Result<()> {
    if reference.media_type != media_type
        || reference.profile.id.0 != id
        || reference.profile.version.0 != "1.0.0"
        || reference.profile.sha256.0 != regen_core::sha256(regen_db::provider::PROFILES_BYTES)
    {
        return Err(invalid(
            "canonicalization_mismatch",
            "exact native DB media/profile binding required",
        ));
    }
    Ok(())
}

pub struct StreamRowOccurrence<'a> {
    pub stream_ordinal: usize,
    pub row: &'a DbRow<'a>,
}

/// Bounded reader counterpart to [`DatabaseStream`]. The reader is an explicit
/// supplied capability, never an ambient file/database resolver. Every pass
/// reads actual bytes through native `ArtifactStream`, including EOF/digest
/// checks. Reader-backed bytes may change between passes: visitor output MUST
/// stay staged until the entire visit succeeds.
pub struct ReaderDatabaseStream<'a> {
    tables: &'a [&'a DbTableArtifact<'a>],
    reader: &'a dyn regen_core::ArtifactReader,
    schema: Schema,
    digests: Vec<TableDigest>,
    budget: Budget<'a>,
}

impl<'a> ReaderDatabaseStream<'a> {
    /// Continue an existing native budget, including its original deadline and
    /// metadata reservations. This does not reset work limits between stages.
    pub fn acquire_with_budget(
        schema: SuppliedArtifact<'a>,
        tables: &'a [&'a DbTableArtifact<'a>],
        reader: &'a dyn regen_core::ArtifactReader,
        budget: &Budget<'a>,
    ) -> Result<Self> {
        let limits = budget.limits;
        budget.check()?;
        if tables.len() as u64 > limits.tables
            || (tables.len() as u64)
                .checked_add(1)
                .is_none_or(|n| n > limits.artifacts)
            || schema.bytes.len() as u64 > limits.schema_bytes
        {
            return Err(limit());
        }
        let mut bytes = schema.reference.bytes;
        let mut rows = 0u64;
        for table in tables {
            budget.check()?;
            regen_core::validate_artifact(table.artifact)?;
            bytes = bytes.checked_add(table.artifact.bytes).ok_or_else(limit)?;
            rows = rows.checked_add(table.rows).ok_or_else(limit)?;
        }
        if bytes > limits.input_resource_bytes || rows > limits.rows {
            return Err(limit());
        }
        exact_bytes(schema, budget)?;
        let decoded = Schema::decode(schema.bytes, budget, true)?;
        profile(schema.reference, decoded.profile()?, "application/json")?;
        if schema.reference.role.0 != "schema" || decoded.tables()?.len() != tables.len() {
            return Err(invalid(
                "inconsistent_snapshot",
                "complete schema/table population required",
            ));
        }
        let reserved = decoded
            .value
            .memory_bytes()
            .checked_add((tables.len() as u64).checked_mul(1024).ok_or_else(limit)?)
            .ok_or_else(limit)?;
        let budget = budget.with_reserved(reserved)?;
        let mut digests = Vec::new();
        if digests.try_reserve_exact(tables.len()).is_err() {
            return Err(limit());
        }
        for (ordinal, (binding, table)) in tables.iter().zip(decoded.tables()?).enumerate() {
            budget.check()?;
            if binding.id.0 != table.get("id")?.as_str()?
                || binding.schema_name.0 != table.get("schema_name")?.as_str()?
                || binding.table_name.0 != table.get("table_name")?.as_str()?
                || binding.artifact.role.0 != binding.id.0
            {
                return Err(invalid(
                    "inconsistent_snapshot",
                    "ordered native table/schema binding mismatch",
                ));
            }
            if binding.artifact.id.0 == schema.reference.id.0
                || tables
                    .iter()
                    .take(ordinal)
                    .any(|old| old.artifact.id.0 == binding.artifact.id.0)
            {
                return Err(invalid(
                    "duplicate_identity",
                    "duplicate supplied artifact occurrence",
                ));
            }
            profile(binding.artifact, regen_db::LAYOUT, "application/x-ndjson")?;
            let stream = codec::ArtifactStream::new(reader, binding.artifact, &budget)?;
            let mut buffered =
                BufReader::with_capacity(limits.frame_bytes.min(8192) as usize, stream);
            let digest = codec::decode_borrowed_table(
                &mut buffered,
                table,
                decoded.profile()?,
                &budget,
                |_| Ok(()),
            )?;
            buffered.get_mut().finish()?;
            if digest.rows != binding.rows
                || digest.bytes != binding.artifact.bytes
                || digest.sha256 != binding.artifact.sha256.0
            {
                return Err(invalid(
                    "inconsistent_snapshot",
                    "native stream/count/artifact binding mismatch",
                ));
            }
            digests.push(digest);
        }
        budget.check()?;
        Ok(Self {
            tables,
            reader,
            schema: decoded,
            digests,
            budget,
        })
    }

    pub fn table_digests(&self) -> &[TableDigest] {
        &self.digests
    }

    pub fn visit(
        &self,
        mut consume: impl FnMut(StreamRowOccurrence<'_>) -> Result<()>,
    ) -> Result<()> {
        self.budget.check()?;
        for (stream_ordinal, (binding, table)) in
            self.tables.iter().zip(self.schema.tables()?).enumerate()
        {
            let stream = codec::ArtifactStream::new(self.reader, binding.artifact, &self.budget)?;
            let mut buffered =
                BufReader::with_capacity(self.budget.limits.frame_bytes.min(8192) as usize, stream);
            let digest = codec::decode_borrowed_table(
                &mut buffered,
                table,
                self.schema.profile()?,
                &self.budget,
                |row| {
                    consume(StreamRowOccurrence {
                        stream_ordinal,
                        row,
                    })
                },
            )?;
            buffered.get_mut().finish()?;
            if self.digests.get(stream_ordinal) != Some(&digest) {
                return Err(invalid(
                    "inconsistent_snapshot",
                    "supplied reader changed after acquisition",
                ));
            }
        }
        self.budget.check()
    }
}
