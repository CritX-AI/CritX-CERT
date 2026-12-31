//! The selected base policy stays independent of the proposed policy in the index.
use crate::{
    ArtifactSet, Bytes, Code, ExamResult, Examination, Key, Limits, Outcome, RecordRef, Refusal,
    assurance_case, examine, examine::invalid, raw, reference,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn text(v: Option<&Value>) -> ExamResult<&str> {
    v.and_then(Value::as_str)
        .ok_or_else(|| invalid("/guidelines"))
}
fn strings(v: Option<&Value>) -> ExamResult<Vec<&str>> {
    v.and_then(Value::as_array)
        .ok_or_else(|| invalid("/guidelines"))?
        .iter()
        .map(|v| text(Some(v)))
        .collect()
}
fn names(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .filter(|t| !t.is_empty())
}

struct GuidelinesContext<'a> {
    members: BTreeMap<&'a str, &'a Bytes>,
    set: &'a ArtifactSet<'a>,
    limits: &'a Limits,
    idx: &'a Value,
}

impl<'a> GuidelinesContext<'a> {
    fn get(&self, key: &str) -> ExamResult<&'a Bytes> {
        self.members
            .get(key)
            .copied()
            .ok_or_else(|| Refusal::new(Code::MissingArtifact, Key::parse(key).ok(), "/guidelines"))
    }

    fn doc(&self, b: &Bytes) -> ExamResult<Value> {
        Ok(critx_wire::parse_bounded_json(
            self.set.bind_bytes(b)?,
            self.limits.json,
        )?)
    }
}

struct Upstream<'a> {
    source: &'a Bytes,
    adoption: &'a Bytes,
    decisions: &'a Value,
    headings: BTreeSet<&'a str>,
    anchors: BTreeSet<&'a str>,
}

#[derive(Default)]
struct References<'a> {
    definitions: BTreeSet<String>,
    refs: Vec<(String, &'a Bytes)>,
}

#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
pub(super) fn assess(
    r: &RecordRef,
    body: &[u8],
    rows: &[(Bytes, critx_wire::BodyStatus)],
    set: &ArtifactSet<'_>,
    (base, baseline): (&RecordRef, &ArtifactSet<'_>),
    l: &Limits,
    out: &mut Examination,
) -> ExamResult<(bool, Bytes, bool)> {
    let members: BTreeMap<_, _> = rows
        .iter()
        .filter(|(_, s)| *s == critx_wire::BodyStatus::Match)
        .map(|(b, _)| (b.key.as_str(), b))
        .collect();
    let idx = critx_wire::parse_bounded_json(body, l.json)?;
    let ctx = GuidelinesContext {
        members,
        set,
        limits: l,
        idx: &idx,
    };
    let mut all = true;
    let mut row = |id: &str, target: &str, ok: bool, ev: Vec<Bytes>| {
        all &= ok;
        out.row(
            id,
            target,
            if ok { Outcome::Pass } else { Outcome::Fail },
            if ok {
                "matched"
            } else {
                "different_or_missing"
            },
            ev,
        );
    };
    let source = ctx.get(text(idx.pointer("/upstream/file"))?)?;
    let upstream =
        std::str::from_utf8(set.bind_bytes(source)?).map_err(|_| invalid("/upstream/file"))?;
    let anchors: BTreeSet<_> = upstream
        .lines()
        .filter(|s| s.starts_with('#'))
        .flat_map(names)
        .filter(|s| s.starts_with("M-"))
        .collect();
    let headings: BTreeSet<_> = upstream
        .lines()
        .filter_map(|s| s.strip_prefix("# "))
        .collect();
    let adoption = ctx.get(text(idx.pointer("/upstream/decisions"))?)?;
    let ad = ctx.doc(adoption)?;
    row(
        "upstream-pin",
        source.key.as_str(),
        idx.pointer("/upstream/sha256").and_then(Value::as_str) == Some(source.sha256.as_str())
            && idx.pointer("/upstream/commit").unwrap_or(&Value::Null)
                == ad.get("commit").unwrap_or(&Value::Null),
        vec![raw(r), source.clone(), adoption.clone()],
    );
    let upstream = Upstream {
        source,
        adoption,
        decisions: &ad,
        headings,
        anchors,
    };
    let References { definitions, refs } =
        assess_baseline_schemas(&ctx, r, baseline, &upstream, &mut row)?;
    assess_upstream_groups(&upstream, &mut row)?;
    for (id, b) in refs {
        row(
            "goal-reference",
            &id,
            definitions.contains(&id),
            vec![b.clone()],
        );
    }
    assess_chapters_and_policy(&ctx, base, &definitions, &mut row)?;
    let case = ctx.get(text(idx.pointer("/checks/assurance_case"))?)?;
    let case_ref = reference(case, assurance_case::FORMAT);
    let mut nodes = l.json.max_nodes;
    let valid =
        examine::decode_native(&case_ref, set.bind_bytes(case)?, set, l, &mut nodes).is_ok();
    out.options
        .insert("guidelines_case".into(), serde_json::json!(case_ref));
    Ok((all, case.clone(), valid))
}

type Row<'a> = dyn FnMut(&str, &str, bool, Vec<Bytes>) + 'a;

#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
fn assess_baseline_schemas<'a>(
    ctx: &GuidelinesContext<'a>,
    r: &RecordRef,
    baseline: &ArtifactSet<'_>,
    upstream: &Upstream<'_>,
    row: &mut Row<'_>,
) -> ExamResult<References<'a>> {
    let mut references = References::default();
    let idx = ctx.idx;
    let adoption = upstream.adoption;
    let ad = upstream.decisions;
    // Only the independently selected base may supply a schema to compile.
    let base_body = baseline.get(&r.key)?;
    let base_idx = critx_wire::parse_bounded_json(base_body, ctx.limits.json)?;
    if base_idx.get("format").and_then(Value::as_str) != Some("critx.guidelines/2") {
        return Err(invalid("/baseline/format"));
    }
    let schemas = base_idx
        .get("schemas")
        .and_then(Value::as_object)
        .filter(|m| !m.is_empty())
        .ok_or_else(|| invalid("/baseline/schemas"))?;
    for (role, path) in schemas {
        let key = Key::parse(text(Some(path))?)?;
        let original = baseline.get(&key)?;
        let trusted = Bytes::of(key, original);
        let proposed = idx
            .get("schemas")
            .and_then(|fields| fields.get(role))
            .and_then(Value::as_str)
            .and_then(|k| ctx.members.get(k).copied());
        row(
            "schema-pin",
            role,
            proposed == Some(&trusted),
            std::iter::once(trusted.clone())
                .chain(proposed.cloned())
                .collect(),
        );
        let schema = critx_wire::parse_bounded_json(original, ctx.limits.json)?;
        let validator =
            jsonschema::validator_for(&schema).map_err(|_| invalid("/baseline/schemas"))?;
        let role = role.as_str();
        let paths = match role {
            "index" => vec![r.key.as_str()],
            "rules" => strings(idx.get("records").and_then(|fields| fields.get(role)))?,
            "profiles" => strings(idx.get(role))?,
            "upstream_decisions" => vec![adoption.key.as_str()],
            _ => vec![text(
                idx.get("records").and_then(|fields| fields.get(role)),
            )?],
        };
        for path in paths {
            let bytes = ctx.get(path)?;
            let parsed;
            let value = if bytes == adoption {
                ad
            } else {
                parsed = ctx.doc(bytes)?;
                &parsed
            };
            row(
                "schema",
                path,
                validator.is_valid(value),
                vec![trusted.clone(), bytes.clone()],
            );
            references.record(value, bytes, upstream, row)?;
        }
    }
    Ok(references)
}

impl<'a> References<'a> {
    fn record(
        &mut self,
        value: &Value,
        bytes: &'a Bytes,
        upstream: &Upstream<'_>,
        row: &mut Row<'_>,
    ) -> ExamResult<()> {
        for key in [
            "goals",
            "assumptions_of_use",
            "rules",
            "levels",
            "classes",
            "activities_by_release_type",
            "release_types",
            "decisions",
        ] {
            for item in value
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let id = text(item.get("id"))?;
                row(
                    "unique-id",
                    id,
                    self.definitions.insert(id.to_owned()),
                    vec![bytes.clone()],
                );
                for target in item
                    .get("serves")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    self.refs.push((text(Some(target))?.to_owned(), bytes));
                }
                for target in item
                    .get("upstream")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let anchor = text(Some(target))?;
                    row(
                        "upstream-anchor",
                        anchor,
                        upstream.anchors.contains(anchor),
                        vec![bytes.clone(), upstream.source.clone()],
                    );
                }
            }
        }
        Ok(())
    }
}

fn assess_upstream_groups(upstream: &Upstream<'_>, row: &mut Row<'_>) -> ExamResult<()> {
    for g in upstream
        .decisions
        .get("groups")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("/groups"))?
    {
        for h in strings(g.get("upstream_headings"))? {
            row(
                "upstream-heading",
                h,
                upstream.headings.contains(h),
                vec![upstream.adoption.clone(), upstream.source.clone()],
            );
        }
        for id in strings(g.get("ids"))?.into_iter().chain(
            g.get("rules")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|r| r.get("id").and_then(Value::as_str)),
        ) {
            row(
                "upstream-anchor",
                id,
                upstream.anchors.contains(id),
                vec![upstream.adoption.clone(), upstream.source.clone()],
            );
        }
    }
    Ok(())
}

#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
fn assess_chapters_and_policy(
    ctx: &GuidelinesContext<'_>,
    base: &RecordRef,
    definitions: &BTreeSet<String>,
    row: &mut Row<'_>,
) -> ExamResult<()> {
    for path in strings(ctx.idx.get("chapters"))? {
        let b = ctx.get(path)?;
        let chapter =
            std::str::from_utf8(ctx.set.bind_bytes(b)?).map_err(|_| invalid("/chapters"))?;
        for id in names(chapter)
            .filter(|s| s.starts_with("CX-") && s.matches('-').count() >= 2 && !s.ends_with('-'))
            .collect::<BTreeSet<_>>()
        {
            row(
                "chapter-rule",
                id,
                definitions.contains(id),
                vec![b.clone()],
            );
        }
    }
    let proposed = ctx.get(text(ctx.idx.pointer("/checks/policy"))?)?;
    let proposal = ctx.doc(proposed)?;
    let ids = |v: &Value| -> ExamResult<BTreeSet<String>> {
        v.get("criteria")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("/policy/criteria"))?
            .iter()
            .map(|c| Ok(text(c.get("id"))?.to_owned()))
            .collect()
    };
    let offered = ids(&proposal)?;
    for id in ids(&ctx.doc(&raw(base))?)? {
        row(
            "base-policy-obligation",
            &id,
            offered.contains(&id),
            vec![raw(base), proposed.clone()],
        );
    }
    Ok(())
}
