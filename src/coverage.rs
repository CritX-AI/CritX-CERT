//! Exact per-source comparisons against the selected coverage report.
use crate::{
    Bytes, Code, ExamResult, Examination, Key, Limits, Outcome, Purpose, RecordRef, Refusal,
    examine::invalid,
    raw,
    workload::{self, Members},
};
use critx_wire::Sha256Hex;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const FORMAT: &str = "critx.coverage-report/1";
const FULL: u64 = 10_000;
const PPM_FULL: u64 = 1_000_000;

// Optional numeric fields can be absent, never null.
fn optional<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    #[serde(rename = "format")]
    _format: String,
    tool: String,
    files: Vec<File>,
    #[serde(default, deserialize_with = "optional")]
    minimum_line_percent: Option<u64>,
    #[serde(default, deserialize_with = "optional")]
    minimum_branch_percent: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    source: Bytes,
    eligible_lines: u64,
    covered_lines: u64,
    #[serde(default, deserialize_with = "optional")]
    eligible_branches: Option<u64>,
    #[serde(default, deserialize_with = "optional")]
    covered_branches: Option<u64>,
    excluded_regions: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegenInput {
    #[serde(rename = "bytes")]
    _bytes: u64,
    #[serde(rename = "sha256")]
    _sha256: Sha256Hex,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegenSource {
    uri: Option<String>,
    path: Option<String>,
    bytes: Option<u64>,
    length: Option<u64>,
    sha256: Sha256Hex,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegenSummary {
    files: u64,
    lines_found: u64,
    lines_hit: u64,
    #[serde(default, deserialize_with = "optional")]
    line_rate_ppm: Option<u64>,
    branches_found: u64,
    branches_hit: u64,
    #[serde(default, deserialize_with = "optional")]
    branch_rate_ppm: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegenFile {
    path: String,
    source_sha256: Option<Sha256Hex>,
    lines_found: u64,
    lines_hit: u64,
    branches_found: u64,
    branches_hit: u64,
    #[serde(default)]
    uncovered_lines: Vec<u64>,
    #[serde(default, rename = "uncovered_branches")]
    _uncovered_branches: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegenReport {
    #[serde(rename = "format")]
    _format: String,
    producer_format: String,
    #[serde(rename = "input")]
    _input: RegenInput,
    sources: Vec<RegenSource>,
    summary: RegenSummary,
    files: Vec<RegenFile>,
    scope: String,
}

fn index_regen_sources(sources: Vec<RegenSource>) -> ExamResult<BTreeMap<Key, Bytes>> {
    let mut source_map = BTreeMap::new();
    for src in sources {
        if src.uri.as_deref().is_some_and(|s| s.trim().is_empty())
            || src.path.as_deref().is_some_and(|s| s.trim().is_empty())
        {
            return Err(invalid("/sources"));
        }
        let byte_len = match (src.bytes, src.length) {
            (Some(a), Some(b)) if a == b => a,
            (Some(a), None) | (None, Some(a)) => a,
            _ => return Err(invalid("/sources")),
        };
        let raw_key = src
            .path
            .as_deref()
            .or(src.uri.as_deref())
            .ok_or_else(|| invalid("/sources"))?;
        let key = Key::parse(raw_key)
            .ok()
            .ok_or_else(|| invalid("/sources"))?;
        let binding = Bytes {
            key: key.clone(),
            byte_len,
            sha256: src.sha256,
        };
        if source_map.insert(key, binding).is_some() {
            return Err(invalid("/sources"));
        }
    }
    Ok(source_map)
}

fn normalize_regen(report: RegenReport) -> ExamResult<Report> {
    if report.producer_format.trim().is_empty() {
        return Err(invalid("/producer_format"));
    }
    if report.scope.trim().is_empty() {
        return Err(invalid("/scope"));
    }
    if [report.summary.line_rate_ppm, report.summary.branch_rate_ppm]
        .into_iter()
        .flatten()
        .any(|rate| rate > PPM_FULL)
    {
        return Err(invalid("/summary"));
    }
    let source_map = index_regen_sources(report.sources)?;
    let mut files = Vec::with_capacity(report.files.len());
    let mut lines_found = 0_u64;
    let mut lines_hit = 0_u64;
    let mut branches_found = 0_u64;
    let mut branches_hit = 0_u64;
    for file in report.files {
        let key = Key::parse(&file.path)
            .ok()
            .ok_or_else(|| invalid("/files/path"))?;
        if file.uncovered_lines.contains(&0) {
            return Err(invalid("/files/uncovered_lines"));
        }
        let Some(expected_sha) = file.source_sha256 else {
            return Err(Refusal::new(
                Code::MissingArtifact,
                Some(key),
                "/files/source_sha256",
            ));
        };
        let Some(bound) = source_map.get(&key) else {
            return Err(Refusal::new(Code::MissingArtifact, Some(key), "/sources"));
        };
        if bound.sha256 != expected_sha {
            return Err(invalid("/files/source_sha256"));
        }
        lines_found = lines_found
            .checked_add(file.lines_found)
            .ok_or_else(|| invalid("/summary"))?;
        lines_hit = lines_hit
            .checked_add(file.lines_hit)
            .ok_or_else(|| invalid("/summary"))?;
        branches_found = branches_found
            .checked_add(file.branches_found)
            .ok_or_else(|| invalid("/summary"))?;
        branches_hit = branches_hit
            .checked_add(file.branches_hit)
            .ok_or_else(|| invalid("/summary"))?;
        let has_branches = file.branches_found > 0 || file.branches_hit > 0;
        files.push(File {
            source: bound.clone(),
            eligible_lines: file.lines_found,
            covered_lines: file.lines_hit,
            eligible_branches: has_branches.then_some(file.branches_found),
            covered_branches: has_branches.then_some(file.branches_hit),
            excluded_regions: 0,
        });
    }
    if u64::try_from(files.len()).ok() != Some(report.summary.files)
        || report.summary.lines_found != lines_found
        || report.summary.lines_hit != lines_hit
        || report.summary.branches_found != branches_found
        || report.summary.branches_hit != branches_hit
    {
        return Err(invalid("/summary"));
    }
    Ok(Report {
        _format: FORMAT.into(),
        tool: report.producer_format,
        files,
        minimum_line_percent: None,
        minimum_branch_percent: None,
    })
}

fn decode_report(body: &[u8], limits: &Limits) -> ExamResult<Report> {
    let value = critx_wire::parse_bounded_json(body, limits.json)?;
    if value.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err(invalid("/format"));
    }
    let has_tool = value.get("tool").is_some();
    let has_producer = value.get("producer_format").is_some();
    if has_tool && has_producer {
        return Err(invalid("/record"));
    }
    if has_producer {
        let regen: RegenReport =
            serde_json::from_value(value).map_err(|_shape| invalid("/record"))?;
        normalize_regen(regen)
    } else {
        serde_json::from_value(value).map_err(|_shape| invalid("/record"))
    }
}

fn meets(covered: u64, eligible: u64, minimum: u64) -> bool {
    u128::from(covered) * u128::from(FULL) >= u128::from(eligible) * u128::from(minimum)
}

pub(super) fn examine(
    r: &RecordRef,
    body: &[u8],
    members: &Members<'_>,
    limits: &Limits,
    out: &mut Examination,
) -> ExamResult<()> {
    let report = decode_report(body, limits)?;
    if report.tool.trim().is_empty()
        || report.files.is_empty()
        || [report.minimum_line_percent, report.minimum_branch_percent]
            .into_iter()
            .flatten()
            .any(|min| min > FULL)
    {
        return Err(invalid("/coverage"));
    }
    out.reader("critx-cert");
    let mut keys = BTreeSet::new();
    for file in report.files {
        let key = &file.source.key;
        if !keys.insert(key.clone())
            || file.covered_lines > file.eligible_lines
            || (file.eligible_lines == 0 && file.excluded_regions == 0)
        {
            return Err(invalid("/files"));
        }
        let branches = match (file.covered_branches, file.eligible_branches) {
            (Some(c), Some(e)) if c <= e => Some((c, e)),
            (None, None) => None,
            _ => return Err(invalid("/files/branches")),
        };
        if out.purpose == Purpose::Verify {
            workload::matched(&file.source, members, "/files/source")?;
        }
        let (status, why) = if report
            .minimum_line_percent
            .is_some_and(|min| !meets(file.covered_lines, file.eligible_lines, min))
        {
            (Outcome::Fail, "below_line_minimum")
        } else if let Some(min) = report.minimum_branch_percent
            && let Some((c, e)) = branches
            && !meets(c, e, min)
        {
            (Outcome::Fail, "below_branch_minimum")
        } else if report.minimum_branch_percent.is_some() && branches.is_none_or(|(_, e)| e == 0) {
            (Outcome::Unknown, "no_branch_denominator")
        } else if file.eligible_lines == 0 {
            (Outcome::Unknown, "excluded_file")
        } else {
            (Outcome::Pass, "bound_counts")
        };
        out.row(
            "coverage",
            key.as_str(),
            status,
            why,
            vec![raw(r), file.source.clone()],
        );
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn exact_basis_points() {
    assert!(!meets(2, 3, 6667));
    assert!(meets(2, 3, 6666));
    assert!(meets(u64::MAX, u64::MAX, FULL));
    assert!(!meets(u64::MAX - 1, u64::MAX, FULL));
}
