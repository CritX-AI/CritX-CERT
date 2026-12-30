//! Reconstruct only cited logical originals from the selected delivery.
//! Implements: AC-13-2.
use super::{Impact, Members, Originals};
use crate::{
    ArtifactSet, Bytes, Code, ExamResult, Key, Limits, Refusal, SealedArtifact,
    kernels::{MAX_CHUNK_BYTES, chunk_matches, chunk_range, combine},
};
use critx_protocol::repo_graph::GraphOverlay;
use critx_wire::{BodyStatus, Sha256Hex, parse_record_json_with_budget, validate_identifier};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const MAX_MANIFEST_BYTES: usize = 128 * 1024;
pub(super) const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
pub(super) const MAX_CAPTURE_CHUNKS: usize = MAX_CAPTURE_BYTES.div_ceil(MAX_CHUNK_BYTES);
pub(super) const MAX_OBSERVATION_BYTES: usize = 64 * 1024 * 1024;
pub(super) const MAX_RECONSTRUCTED_BYTES: usize = 64 * 1024 * 1024;
pub(super) const MAX_MESSAGES: u64 = 10_000;

const CAPTURE: &str = "critx.context.capture/1";
const OBSERVATION: &str = "critx.context.observation-source/1";
const PI_JSONL: &str = "critx.context.pi-jsonl/1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    origin: Origin,
    raw_sha256: Sha256Hex,
    bytes: usize,
    messages: u64,
    chunks: Vec<Chunk>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Origin {
    installation: String,
    subject: Subject,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Subject {
    kind: String,
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Chunk {
    id: Sha256Hex,
    bytes: usize,
}

impl Manifest {
    fn decode(originals: &mut Originals<'_>, pin: &Bytes) -> ExamResult<Self> {
        let body = originals.body(pin)?;
        let error = |code, at| Refusal::new(code, Some(pin.key.clone()), at);
        let limit = |name, at| Refusal::limit(name, Some(pin.key.clone()), at);
        if body.len() > MAX_MANIFEST_BYTES {
            return Err(limit("add/max_manifest_bytes", "/manifest"));
        }
        originals.charge(pin, 1)?;
        let value =
            parse_record_json_with_budget(body, originals.limits.json, originals.nodes, |_, k| {
                matches!(
                    k,
                    "format"
                        | "origin"
                        | "installation"
                        | "subject"
                        | "kind"
                        | "id"
                        | "raw_sha256"
                        | "bytes"
                        | "messages"
                        | "chunks"
                )
            })
            .map_err(|e| {
                let mut r = Refusal::from(e);
                r.key = Some(pin.key.clone());
                r
            })?;
        // A later version may change the record shape, including required fields.
        match value.get("format").and_then(serde_json::Value::as_str) {
            Some(CAPTURE | OBSERVATION | PI_JSONL) => {}
            Some(_) => return Err(error(Code::UnsupportedFormat, "/format")),
            None => return Err(error(Code::MalformedInput, "/format")),
        }
        // Serde also accepts positional structs. Only named records are portable.
        if !value
            .get("origin")
            .is_some_and(serde_json::Value::is_object)
            || !value
                .pointer("/origin/subject")
                .is_some_and(serde_json::Value::is_object)
            || !value
                .get("chunks")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|chunks| chunks.iter().all(serde_json::Value::is_object))
        {
            return Err(error(Code::MalformedInput, "/manifest"));
        }
        let manifest: Self = serde_json::from_value(value)
            .map_err(|_shape| error(Code::MalformedInput, "/manifest"))?;
        let origin = &manifest.origin;
        if !matches!(origin.subject.kind.as_str(), "session" | "mission")
            || validate_identifier(&origin.installation, "installation").is_err()
            || validate_identifier(&origin.subject.id, "subject").is_err()
        {
            return Err(error(Code::MalformedInput, "/origin"));
        }
        if manifest.bytes == 0 || manifest.chunks.is_empty() {
            return Err(error(Code::MalformedInput, "/manifest"));
        }
        if manifest.format == CAPTURE {
            if manifest.messages == 0 {
                return Err(error(Code::MalformedInput, "/messages"));
            }
            if manifest.messages > MAX_MESSAGES {
                return Err(limit("add/max_messages", "/messages"));
            }
            if manifest.bytes > MAX_CAPTURE_BYTES {
                return Err(limit("add/max_capture_bytes", "/bytes"));
            }
            if manifest.chunks.len() > MAX_CAPTURE_CHUNKS {
                return Err(limit("add/max_capture_chunks", "/chunks"));
            }
        } else {
            if manifest.messages != 0 {
                return Err(error(Code::MalformedInput, "/messages"));
            }
            if manifest.bytes > MAX_OBSERVATION_BYTES {
                return Err(limit("add/max_observation_bytes", "/bytes"));
            }
            if manifest.chunks.len() != manifest.bytes.div_ceil(MAX_CHUNK_BYTES) {
                return Err(error(Code::InvalidRelationship, "/chunks"));
            }
        }
        Ok(manifest)
    }
}

/// Count the supplied matches once, before the delivery gains reconstructed bodies.
struct Reconstruction {
    matched_bytes: u64,
    reconstructed_total: usize,
}

impl Reconstruction {
    fn new(members: &Members<'_>) -> ExamResult<Self> {
        let matched_bytes = members
            .values()
            .filter(|(_, status)| *status == BodyStatus::Match)
            .try_fold(0_u64, |sum, (pin, _)| {
                sum.checked_add(pin.byte_len).ok_or_else(|| {
                    Refusal::limit(
                        "artifacts/max_total_bytes",
                        Some(pin.key.clone()),
                        "/byte_len",
                    )
                })
            })?;
        Ok(Self {
            matched_bytes,
            reconstructed_total: 0,
        })
    }

    fn charge(
        &mut self,
        originals: &mut Originals<'_>,
        raw: &Bytes,
        manifest_pin: &Bytes,
        bytes: usize,
    ) -> ExamResult<()> {
        self.reconstructed_total = self
            .reconstructed_total
            .checked_add(bytes)
            .filter(|&n| n <= MAX_RECONSTRUCTED_BYTES)
            .ok_or_else(|| {
                Refusal::limit(
                    "add/max_raw_bytes",
                    Some(manifest_pin.key.clone()),
                    "/bytes",
                )
            })?;
        if raw.byte_len > originals.limits.artifacts.max_file_bytes {
            return Err(Refusal::limit(
                "artifacts/max_file_bytes",
                Some(raw.key.clone()),
                "/byte_len",
            ));
        }
        // The raw pin length matches this manifest. After this debit the remaining
        // allowance excludes the entire reconstructed total and all parsed records.
        originals.charge(raw, 1)?;
        if self.matched_bytes > originals.limits.artifacts.max_total_bytes {
            return Err(Refusal::limit(
                "artifacts/max_total_bytes",
                Some(raw.key.clone()),
                "/byte_len",
            ));
        }
        Ok(())
    }
}

/// A missing chunk cannot hide a later mismatch or an invalid byte sum. Validate
/// the complete plan before reserving space, retaining repeated occurrences.
fn assemble(
    originals: &mut Originals<'_>,
    budget: &mut Reconstruction,
    impact: &Impact<'_>,
    raw: &Bytes,
    manifest_pin: &Bytes,
    prefix: &str,
) -> ExamResult<(BodyStatus, Option<Vec<u8>>)> {
    let manifest = Manifest::decode(originals, manifest_pin)?;
    let bad_sum = || {
        Refusal::new(
            Code::InvalidRelationship,
            Some(manifest_pin.key.clone()),
            "/chunks",
        )
    };
    let mut offset = 0;
    let mut pieces = Vec::new();
    let mut observed = BodyStatus::Match;
    if raw.byte_len != manifest.bytes as u64 || raw.sha256 != manifest.raw_sha256 {
        observed = BodyStatus::BindingMismatch;
    }
    for chunk in manifest.chunks {
        if chunk.bytes > MAX_CHUNK_BYTES {
            return Err(Refusal::limit(
                "add/max_chunk_bytes",
                Some(manifest_pin.key.clone()),
                "/chunks",
            ));
        }
        let range = chunk_range(offset, chunk.bytes, manifest.bytes).ok_or_else(bad_sum)?;
        offset = range.end;
        let key = Key::parse(&format!("{prefix}/chunks/{}", chunk.id))?;
        // required checks the gate pin against the inventoried whole body. The
        // manifest independently fixes both its digest and its length.
        let mut found = impact.required(&key, originals.members);
        if let Some(pin) = impact.evidence.get(&key)
            && !chunk_matches(
                chunk.bytes,
                usize::try_from(pin.byte_len).unwrap_or(usize::MAX),
                pin.sha256 == chunk.id,
            )
        {
            found = BodyStatus::BindingMismatch;
        }
        observed = combine(observed, found);
        if found == BodyStatus::Match {
            pieces.push((range, originals.set.get(&key)?));
        }
    }
    if offset != manifest.bytes {
        return Err(bad_sum());
    }
    if observed != BodyStatus::Match {
        return Ok((observed, None));
    }
    let limits = originals.limits.artifacts;
    budget.charge(originals, raw, manifest_pin, manifest.bytes)?;
    let mut bytes = vec![0; manifest.bytes];
    for (range, chunk) in pieces {
        let destination = bytes.get_mut(range).ok_or_else(bad_sum)?;
        destination.copy_from_slice(chunk);
    }
    let body = SealedArtifact {
        key: raw.key.as_str(),
        bytes: &bytes,
    };
    let stream = ArtifactSet::new(&[body], limits)?;
    if stream.bind_bytes(raw).is_err() {
        return Ok((BodyStatus::BindingMismatch, None));
    }
    Ok((BodyStatus::Match, Some(bytes)))
}

pub(super) fn prepare(
    originals: &mut Originals<'_>,
    overlay: Option<&GraphOverlay>,
    impact: &mut Impact<'_>,
    members: &mut Members<'_>,
) -> ExamResult<BTreeMap<Key, Vec<u8>>> {
    let mut bodies = BTreeMap::new();
    let mut budget = Reconstruction::new(originals.members)?;
    let keys: BTreeSet<_> = overlay
        .into_iter()
        .flat_map(|o| &o.annotations)
        .flat_map(|note| &note.citations)
        .map(|span| &span.source_key)
        .collect();
    for key in keys {
        let Some((raw, found)) = members.get_mut(key) else {
            continue;
        };
        let Some(prefix) = key.as_str().strip_suffix("/raw") else {
            continue;
        };
        let Some(id) = prefix
            .strip_prefix("captures/")
            .and_then(|id| Sha256Hex::parse(id).ok())
        else {
            continue;
        };
        let manifest = Key::parse(&format!("{prefix}/manifest"))?;
        if !originals.members.contains_key(&manifest) && !impact.evidence.contains_key(&manifest) {
            continue;
        }
        let Some((pin, _)) = originals.members.get(&manifest) else {
            impact.transport = combine(impact.transport, BodyStatus::MissingBody);
            continue;
        };
        let mut transport = impact.original(pin, originals.members);
        if pin.sha256 != id {
            transport = BodyStatus::BindingMismatch;
        }
        if transport == BodyStatus::Match {
            let (result, reconstructed) =
                assemble(originals, &mut budget, impact, raw, pin, prefix)?;
            transport = result;
            if *found == BodyStatus::MissingBody
                && let Some(bytes) = reconstructed
            {
                bodies.insert(key.clone(), bytes);
                *found = BodyStatus::Match;
            }
        }
        if transport == BodyStatus::BindingMismatch && *found == BodyStatus::MissingBody {
            *found = transport;
        }
        impact.transport = combine(impact.transport, transport);
    }
    Ok(bodies)
}

pub(super) fn delivery<'a>(
    set: &ArtifactSet<'a>,
    members: &Members<'a>,
    captures: &'a BTreeMap<Key, Vec<u8>>,
    limits: &Limits,
) -> ExamResult<ArtifactSet<'a>> {
    let mut bodies = Vec::new();
    for (pin, found) in members.values() {
        if *found == BodyStatus::Match {
            let bytes = match captures.get(&pin.key) {
                Some(bytes) => bytes.as_slice(),
                None => set.get(&pin.key)?,
            };
            bodies.push(SealedArtifact {
                key: pin.key.as_str(),
                bytes,
            });
        }
    }
    Ok(ArtifactSet::new(&bodies, limits.artifacts)?)
}
