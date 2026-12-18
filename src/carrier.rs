//! Pure carrier readers selected by key; the manifest cannot install a reader.
use critx_wire::{
    ContentReader, ContentStatement as Stated, Digest, Limits, Sha256Hex, W,
    packet::{GLOSSARY_READER, RelationName, Who},
};
use serde_json::Value;
use std::collections::BTreeSet;
const ASSURANCE_CASE_READER: &str = "critx.assurance-case/2";
const UNREADABLE: &str = "unreadable carrier";
const DUPLICATE_ENTRY: &str = "duplicate entry";
fn relation(relation: RelationName, target: Who, digest: Digest) -> Stated {
    Stated {
        relation: Some(relation),
        source: Who::Carrier,
        source_digest: None,
        target,
        target_digest: Some(digest),
        target_bytes: None,
    }
}
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
fn native_json(bytes: &[u8]) -> Result<Value, &'static str> {
    critx_wire::parse_bounded_json(bytes, critx_wire::JsonLimits::default()).map_err(|_| UNREADABLE)
}
/// `{path, sha256}` of an evidence binding or a citation.
fn case_binding(value: &Value) -> Result<Stated, &'static str> {
    let path = value
        .get("path")
        .and_then(Value::as_str)
        .ok_or(UNREADABLE)?;
    let digest = value
        .get("sha256")
        .and_then(Value::as_str)
        .and_then(|text| Digest::parse(text).ok())
        .ok_or(UNREADABLE)?;
    Ok(relation(
        RelationName::SupportedBy,
        Who::Native(path.to_owned()),
        digest,
    ))
}

fn read_assurance_case(bytes: &[u8]) -> Result<Vec<Stated>, &'static str> {
    let value = native_json(bytes)?;
    if value.get("format").and_then(Value::as_str) != Some(ASSURANCE_CASE_READER) {
        return Err(UNREADABLE);
    }
    let nodes = value
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or(UNREADABLE)?;
    let mut stated = Vec::new();
    for node in nodes {
        let node = node.as_object().ok_or(UNREADABLE)?;
        if let Some(evidence) = node.get("evidence") {
            stated.push(case_binding(evidence)?);
        }
        if let Some(cites) = node.get("cites") {
            for cite in cites.as_array().ok_or(UNREADABLE)? {
                stated.push(case_binding(cite)?);
            }
        }
    }
    Ok(stated)
}

/// One artifact a signed-release manifest lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SignedArtifact {
    pub name: String,
    pub bytes: u64,
    pub sha256: Digest,
}

/// The artifact list of a signed-release manifest, `/1` or `/2`, and the
/// manifest as parsed. The digests keep `ReGen`'s unprefixed spelling inside
/// the file and are converted with the crate's adapter.
pub(crate) fn signed_release(bytes: &[u8]) -> Result<(Value, Vec<SignedArtifact>), &'static str> {
    let value = native_json(bytes)?;
    if !matches!(
        value.get("format").and_then(Value::as_str),
        Some("critx-signed-release/1" | "critx-signed-release/2")
    ) {
        return Err(UNREADABLE);
    }
    let mut artifacts = Vec::new();
    for artifact in value
        .get("artifacts")
        .and_then(Value::as_array)
        .ok_or(UNREADABLE)?
    {
        let name = artifact
            .get("name")
            .and_then(Value::as_str)
            .ok_or(UNREADABLE)?;
        let length = artifact
            .get("bytes")
            .and_then(Value::as_u64)
            .filter(|v| *v <= critx_wire::packet::MAX_INTEGER)
            .ok_or(UNREADABLE)?;
        let digest = artifact
            .get("sha256")
            .and_then(Value::as_str)
            .and_then(|text| Sha256Hex::parse(text).ok())
            .ok_or(UNREADABLE)?;
        artifacts.push(SignedArtifact {
            name: name.to_owned(),
            bytes: length,
            sha256: digest.to_artifact_digest(),
        });
    }
    Ok((value, artifacts))
}

/// The one primary output a `regen.outputs/1` inventory lists: its artifact
/// identifier, length and digest.
pub(crate) fn regen_primary_output(bytes: &[u8]) -> Result<SignedArtifact, &'static str> {
    let value = native_json(bytes)?;
    if value.get("format").and_then(Value::as_str) != Some("regen.outputs/1") {
        return Err(UNREADABLE);
    }
    let entries = value
        .get("entries")
        .and_then(Value::as_array)
        .ok_or(UNREADABLE)?;
    let mut primary = entries.iter().filter(|entry| {
        entry
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(|kind| kind.starts_with("primary"))
    });
    let (Some(entry), None) = (primary.next(), primary.next()) else {
        return Err(UNREADABLE);
    };
    let artifact = entry.get("artifact").ok_or(UNREADABLE)?;
    Ok(SignedArtifact {
        name: artifact
            .get("id")
            .and_then(Value::as_str)
            .ok_or(UNREADABLE)?
            .to_owned(),
        bytes: artifact
            .get("bytes")
            .and_then(Value::as_u64)
            .filter(|v| *v <= critx_wire::packet::MAX_INTEGER)
            .ok_or(UNREADABLE)?,
        sha256: artifact
            .get("sha256")
            .and_then(Value::as_str)
            .and_then(|text| Sha256Hex::parse(text).ok())
            .ok_or(UNREADABLE)?
            .to_artifact_digest(),
    })
}

/// An entry identifier of a glossary: `[a-z0-9][a-z0-9-]*`.
pub(crate) fn entry_id(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// The entry identifiers of a `regen.glossary/1` document, or why the bytes
/// are not one whose entry identifiers are unique. Only `format` and the
/// `id` of each entry are read; every other member is `ReGen`'s.
pub(crate) fn glossary_entries(bytes: &[u8]) -> Result<BTreeSet<String>, &'static str> {
    let value = native_json(bytes)?;
    if value.get("format").and_then(Value::as_str) != Some(GLOSSARY_READER) {
        return Err(UNREADABLE);
    }
    let entries = value
        .get("entries")
        .and_then(Value::as_array)
        .ok_or(UNREADABLE)?;
    let mut ids = BTreeSet::new();
    for entry in entries {
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| entry_id(id))
            .ok_or(UNREADABLE)?;
        if !ids.insert(id.to_owned()) {
            return Err(DUPLICATE_ENTRY);
        }
    }
    Ok(ids)
}

fn read_signed_release(bytes: &[u8]) -> Result<Vec<Stated>, &'static str> {
    let (_, artifacts) = signed_release(bytes)?;
    Ok(artifacts
        .into_iter()
        .map(|artifact| Stated {
            target_bytes: Some(artifact.bytes),
            ..relation(
                RelationName::Signs,
                Who::Native(artifact.name),
                artifact.sha256,
            )
        })
        .collect())
}

#[derive(Debug)]
pub enum Carrier {
    Case,
    Signed,
    Outputs,
    Glossary,
}
impl ContentReader for Carrier {
    #[expect(
        clippy::map_err_ignore,
        reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
    )]
    fn statements(&self, bytes: &[u8], limits: &Limits) -> W<Vec<Stated>> {
        critx_wire::parse_bounded_json(bytes, limits.json)?;
        match self {
            Self::Case => read_assurance_case(bytes),
            Self::Signed => read_signed_release(bytes),
            Self::Glossary => glossary_entries(bytes).map(|_| vec![]),
            Self::Outputs => regen_primary_output(bytes).map(|a| {
                vec![Stated {
                    target_bytes: Some(a.bytes),
                    ..relation(RelationName::Verifies, Who::Native(a.name), a.sha256)
                }]
            }),
        }
        .map_err(|_| crate::examine::invalid("/content").into())
    }
}
