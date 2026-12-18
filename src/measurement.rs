//! Structural admission of `ReGen` 2.1 measurement products, not their backing run records.
use crate::{Code, ExamResult, Limits, RecordRef, Refusal, examine::invalid};
use regen_formats::measure::{
    Evidence, Metric, Record, Set,
    record::{CATALOGUE, KindRow, RuleRow},
};
use serde_json::{Value, value::RawValue};
use std::{collections::BTreeSet, sync::LazyLock};

mod trace;

const METRICS: &str = "regen.transformation-metrics/2";
const SET: &str = "regen.transformation-metrics-set/2";
const TRACE: &str = "regen.element-trace/2";
pub(crate) const READERS: &[&str] = &[METRICS, SET, TRACE];

fn validator(bytes: &[u8]) -> Option<jsonschema::Validator> {
    jsonschema::validator_for(&serde_json::from_slice(bytes).ok()?).ok()
}

static MEASUREMENTS: LazyLock<Option<jsonschema::Validator>> =
    LazyLock::new(|| validator(regen_core::TRANSFORMATION_METRICS_SCHEMA_BYTES));
static TRACES: LazyLock<Option<jsonschema::Validator>> =
    LazyLock::new(|| validator(regen_core::ELEMENT_TRACE_SCHEMA_BYTES));

pub(crate) fn check(r: &RecordRef, body: &[u8], limits: &Limits) -> ExamResult<()> {
    let mut json = limits.json;
    let schema = if r.format == TRACE {
        json.max_bytes = json.max_bytes.min(4 << 20);
        &TRACES
    } else {
        &MEASUREMENTS
    };
    let value = critx_wire::parse_bounded_json(body, json)?;
    if value.get("format").and_then(Value::as_str) != Some(r.format.as_str()) {
        return Err(invalid("/format"));
    }
    let schema = schema
        .as_ref()
        .ok_or_else(|| Refusal::new(Code::UnsupportedFormat, Some(r.key.clone()), "/schema"))?;
    // The schemas cover both revisions. Check absence before decoding: an
    // Option in the native model does not distinguish absent from null.
    let product = |v: &Value| v.get("implementation").is_none() && v.get("timing").is_none();
    let valid = schema.is_valid(&value)
        && product(&value)
        && match r.format.as_str() {
            METRICS => serde_json::from_value(value).is_ok_and(|record| record_ok(&record)),
            SET => {
                value
                    .get("records")
                    .and_then(Value::as_array)
                    .is_none_or(|rows| rows.iter().all(product))
                    && serde_json::from_value(value).is_ok_and(|set| set_ok(&set, body))
            }
            TRACE => serde_json::from_value(value).is_ok_and(|trace| trace::valid(&trace)),
            _ => false,
        };
    if !valid {
        return Err(invalid("/measurement"));
    }
    Ok(())
}

fn unique<T: Ord>(mut ids: impl Iterator<Item = T>) -> bool {
    let mut seen = BTreeSet::new();
    ids.all(|id| seen.insert(id))
}

fn evidence_ok(entries: &[Evidence]) -> bool {
    unique(entries.iter().map(|e| &e.id))
        && entries
            .iter()
            .all(|e| !matches!(e.role.as_str(), "dispositions" | "provenance" | "inventory"))
}

fn table_ok(rules: &[RuleRow], kinds: &[KindRow]) -> bool {
    rules.iter().enumerate().all(|(i, r)| r.index == i as u64)
        && unique(kinds.iter().map(|k| &k.kind))
        && kinds.iter().all(|k| {
            // Six schema-bounded counts (each <= 2^30). Unassigned units
            // contribute only to the total, for example in a template.
            k.mapped + k.passthrough + k.consumed + k.excluded + k.failed + k.unknown <= k.total
        })
}

fn metric_ok(m: &Metric, rules: usize) -> bool {
    let state = m.state.as_deref();
    let in_table = |index: u64| index < rules as u64;
    let bounded =
        |value: Option<u64>, of: Option<u64>| of.is_none_or(|n| value.is_some_and(|v| v <= n));
    let form = match m.form.as_str() {
        "share" => {
            m.of.is_some()
                && m.unit.is_some()
                && (m.of != Some(0) || state == Some("not_applicable"))
        }
        "count" => {
            (m.value.is_some() && m.unit.is_some())
                || matches!(
                    state,
                    Some("unsupported" | "unknown" | "not_run" | "not_applicable")
                )
        }
        "grade" => {
            m.grade.is_some()
                || matches!(
                    state,
                    Some("unsupported" | "unknown" | "not_run" | "not_applicable")
                )
        }
        "verdict" => state.is_some(),
        _ => false,
    };
    form && m.id != "size.record_bytes"
        && CATALOGUE.contains(&(m.id.as_str(), m.question.as_str()))
        && bounded(m.value, m.of)
        && (state != Some("unsupported") || m.reason.is_some())
        && (m.checked_by != "host"
            || !m
                .from
                .iter()
                .any(|s| matches!(s.as_str(), "source_elements" | "output_elements")))
        && m.anchor.as_ref().and_then(|a| a.rule).is_none_or(in_table)
        && m.parts
            .iter()
            .all(|p| bounded(p.value, p.of) && p.rule.is_none_or(in_table))
}

fn record_ok(r: &Record) -> bool {
    r.format == METRICS
        && (r.disposition == "completed" || r.output.is_none())
        && unique(r.inputs.iter().chain(&r.output).map(|a| &a.id))
        && evidence_ok(&r.evidence)
        && table_ok(&r.rules, &r.kinds)
        && unique(r.metrics.iter().map(|m| &m.id))
        && r.metrics.iter().all(|m| {
            metric_ok(m, r.rules.len())
                && m.anchor
                    .as_ref()
                    .and_then(|a| a.step.as_ref())
                    .is_none_or(|s| s == &r.id)
        })
}

// A /2 member digest binds the compact record bytes, not a reconstruction
// from the /1 Rust type (which would reintroduce implementation: null).
#[derive(serde::Deserialize)]
struct Inline<'a> {
    #[serde(default, borrow)]
    records: Vec<&'a RawValue>,
}

fn population_ok(set: &Set) -> bool {
    let p = &set.population;
    let members = &set.members;
    if p.cases != members.len() as u64
        || p.cases != p.completed + p.refused + p.invalid + p.failed + p.held + p.missing
        || !unique(members.iter().map(|m| &m.id))
        || !unique(set.adapters.iter().map(|a| &a.id))
    {
        return false;
    }
    // A held member retains its actual disposition. The product reports
    // only the aggregate hold count, so test feasibility, not its identity.
    let (mut completed, mut refused, mut invalid, mut failed, mut missing) = (0, 0, 0, 0, 0);
    for member in members {
        match (member.record_sha256.as_ref(), member.disposition.as_str()) {
            (None, "dependency_incomplete") if member.headline.is_empty() => missing += 1,
            (None, _) => return false,
            (_, "completed") => completed += 1,
            (_, "unsupported") => refused += 1,
            (_, "invalid_input") => invalid += 1,
            _ => failed += 1,
        }
        let record = set.records.iter().find(|r| r.id == member.id);
        let rules = record.map_or_else(
            || {
                set.adapters
                    .iter()
                    .find(|a| Some(&a.id) == member.adapter.as_ref())
                    .map_or(0, |a| a.rules.len())
            },
            |r| r.rules.len(),
        );
        if !unique(member.headline.iter().map(|m| &m.id))
            || !member.headline.iter().all(|m| {
                metric_ok(m, rules)
                    && m.anchor
                        .as_ref()
                        .and_then(|a| a.step.as_ref())
                        .is_none_or(|s| s == &member.id)
                    && record.is_none_or(|r| r.metric(&m.id) == Some(m))
            })
        {
            return false;
        }
    }
    p.completed <= completed
        && p.refused <= refused
        && p.invalid <= invalid
        && p.failed <= failed
        && p.missing == missing
}

fn set_ok(set: &Set, body: &[u8]) -> bool {
    if !population_ok(set) {
        return false;
    }
    let members = &set.members;
    let p = &set.population;
    if !set.records.is_empty() {
        let Ok(inline) = serde_json::from_slice::<Inline<'_>>(body) else {
            return false;
        };
        let mut ordered = members.iter();
        for (r, bytes) in set.records.iter().zip(inline.records) {
            let Some(m) = ordered.find(|m| m.id == r.id) else {
                return false;
            };
            if !record_ok(r)
                || m.label != r.label
                || m.disposition != r.disposition
                || m.record_sha256.as_deref() != Some(&regen_core::sha256(bytes.get().as_bytes()))
            {
                return false;
            }
        }
    }
    let step_exists = |m: &Metric| {
        m.anchor
            .as_ref()
            .and_then(|a| a.step.as_ref())
            .is_none_or(|s| members.iter().any(|m| m.id == *s))
    };
    set.adapters.iter().all(|a| {
        a.table.rules == a.rules.len() as u64
            && table_ok(&a.rules, &a.kinds)
            && unique(a.metrics.iter().map(|m| &m.id))
            && a.metrics
                .iter()
                .all(|m| metric_ok(m, a.rules.len()) && step_exists(m))
    }) && unique(
        set.metrics
            .iter()
            .map(|m| (&m.id, m.anchor.as_ref().and_then(|a| a.adapter.as_ref()))),
    ) && set.metrics.iter().all(|m| {
        let rules = m
            .anchor
            .as_ref()
            .and_then(|a| a.adapter.as_ref())
            .and_then(|id| set.adapters.iter().find(|a| a.id == *id))
            .map_or(0, |a| a.rules.len());
        metric_ok(m, rules)
            && step_exists(m)
            && (m.id != "acceptance.inputs"
                || (m.value == Some(p.completed) && m.of == Some(p.cases)))
    })
}
