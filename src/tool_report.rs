//! Readers observe supplied originals. No URI resolution, normalized intermediate file or policy decision.
use crate::{ArtifactSet, Bytes, Code, ExamResult, Limits, Refusal, examine::invalid};
use regen_formats::report_map;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub const READERS: &[&str] = &["sarif@2.1.0", "junit", "nextest-junit"];
pub const PRESETS: &[&str] = &["no-error-findings", "lint-ratchet", "required-tests-passed"];

#[derive(Debug, Serialize)]
pub struct Observations {
    pub raw: Bytes,
    pub mapping: Option<Bytes>,
    pub reader: String,
    pub runs: Vec<ReportRun>,
}
#[derive(Default, Debug, Serialize)]
pub struct ReportRun {
    pub completion: Option<bool>,
    /// None means the tool did not report its completed scope.
    pub completed_subjects: Option<BTreeSet<String>>,
    pub omissions: BTreeSet<String>,
    pub rows: Vec<Row>,
    pub source: Value,
}
#[derive(Debug, Serialize)]
pub struct Row {
    /// Suite/class/case or driver/rule; never concatenate unescaped identities for a join.
    pub id: Vec<String>,
    pub outcomes: Vec<String>,
    pub locations: Value,
    pub source: Value,
}
/// `ReGen`'s located mapping diagnostic, with the original inputs it describes.
#[derive(Debug, Serialize)]
pub struct MappingFault {
    pub mapping: Bytes,
    pub raw: Bytes,
    pub code: &'static str,
    pub mapping_line: Option<usize>,
    pub byte_offset: Option<u64>,
    pub next: &'static str,
    pub limit: Option<&'static str>,
}
#[derive(Debug)]
pub enum ReadError {
    Refused(Refusal),
    Mapping(Box<MappingFault>),
}
impl From<Refusal> for ReadError {
    fn from(e: Refusal) -> Self {
        Self::Refused(e)
    }
}
impl From<critx_wire::WireError> for ReadError {
    fn from(e: critx_wire::WireError) -> Self {
        Self::Refused(e.into())
    }
}
impl From<ReadError> for Refusal {
    fn from(e: ReadError) -> Self {
        match e {
            ReadError::Refused(r) => r,
            ReadError::Mapping(f) => Self::new(
                if f.limit.is_some() {
                    Code::Limit
                } else {
                    Code::MalformedInput
                },
                Some(if f.next == "fix_mapping" {
                    f.mapping.key
                } else {
                    f.raw.key
                }),
                format!(
                    "/mapping/{}/line/{}/offset/{}/{}",
                    f.code,
                    f.mapping_line.unwrap_or(0),
                    f.byte_offset
                        .map_or_else(|| "absent".into(), |x| x.to_string()),
                    f.next
                ),
            ),
        }
    }
}
impl ReadError {
    #[expect(
        clippy::expect_used,
        reason = "J-FALSE-POSITIVE: this reader initializes mapping_faults only as a JSON array."
    )]
    pub(crate) fn record(self, out: &mut crate::Examination) -> Refusal {
        if let Self::Mapping(f) = &self {
            out.reader("regen-formats");
            out.options
                .entry("mapping_faults".into())
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .expect("mapping_faults is initialized only as an array")
                .push(json!(f));
        }
        self.into()
    }
}
// Count escaped strings and repeated identities without allocating a second report.
pub(crate) struct Remaining(pub(crate) usize);
impl std::io::Write for Remaining {
    fn write(&mut self, chunk: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(chunk.len())
            .ok_or(std::io::ErrorKind::FileTooLarge)?;
        Ok(chunk.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// # Errors
/// Refuses unreadable, unsupported or over-limit report data and returns mapping faults for invalid selections.
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
pub fn read(
    reader: &str,
    raw: &Bytes,
    mapping: Option<&Bytes>,
    set: &ArtifactSet<'_>,
    limits: &Limits,
) -> Result<Observations, ReadError> {
    let body = set.bind_bytes(raw)?;
    if body.len() > limits.json.max_bytes {
        return Err(Refusal::new(Code::Limit, Some(raw.key.clone()), "/report_bytes").into());
    }
    let runs = if let Some(m) = mapping {
        let budget = report_map::MapLimits {
            mapping_bytes: limits.json.max_bytes,
            report_bytes: limits.json.max_bytes,
            rows: limits.json.max_container_entries,
            output_bytes: limits.json.max_bytes,
            work: limits.json.max_nodes.saturating_mul(4),
            ..Default::default()
        };
        let r = report_map::apply(set.bind_bytes(m)?, body, &budget, &regen_core::NeverCancel)
            .map_err(|e| {
                ReadError::Mapping(Box::new(MappingFault {
                    mapping: m.clone(),
                    raw: raw.clone(),
                    code: e.code,
                    mapping_line: e.mapping_line,
                    byte_offset: e.offset,
                    next: e.mapping_next_action().unwrap_or("fix_report"),
                    limit: e.map_limit.map(regen_core::MapLimit::name),
                }))
            })?;
        if reader != r.dialect {
            return Err(invalid("/mapping/dialect").into());
        }
        let names = |values: &[report_map::Selected]| {
            values
                .iter()
                .map(|v| {
                    v.value
                        .as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| invalid("/scope"))
                })
                .collect::<ExamResult<_>>()
        };
        let mut run = ReportRun {
            completion: r
                .completion
                .as_ref()
                .map(|v| v.value.as_bool().ok_or_else(|| invalid("/completion")))
                .transpose()?,
            completed_subjects: r.completed_subjects.as_deref().map(names).transpose()?,
            omissions: names(r.omissions.as_deref().unwrap_or_default())?,
            source: json!({"completion":r.completion,"completed_subjects":r.completed_subjects,"omissions":r.omissions,"limits":r.limits}),
            rows: vec![],
        };
        for row in r.rows {
            let slot = |k: &str| row.fields.get(k).and_then(|s| s.value.as_str());
            let (id, status) = if reader == "junit" {
                (
                    vec![
                        slot("suite").ok_or_else(|| invalid("/suite"))?,
                        slot("class").unwrap_or(""),
                        slot("case").ok_or_else(|| invalid("/case"))?,
                    ],
                    slot("outcome").ok_or_else(|| invalid("/outcome"))?,
                )
            } else {
                (
                    vec![slot("driver").unwrap_or(""), slot("rule").unwrap_or("")],
                    slot("level").ok_or_else(|| invalid("/level"))?,
                )
            };
            run.rows.push(Row {
                id: id.into_iter().map(str::to_owned).collect(),
                outcomes: vec![status.into()],
                locations: json!(row.locations),
                source: json!({"bytes":row.bytes,"fields":row.fields}),
            });
        }
        vec![run]
    } else {
        match reader {
            "sarif@2.1.0" => sarif(body, limits)?,
            "junit" | "nextest-junit" => vec![crate::junit::read(body, limits)?],
            _ => {
                return Err(Refusal::new(
                    Code::UnsupportedFormat,
                    Some(raw.key.clone()),
                    "/reader",
                )
                .into());
            }
        }
    };
    let observations = Observations {
        raw: raw.clone(),
        mapping: mapping.cloned(),
        reader: reader.into(),
        runs,
    };
    serde_json::to_writer(Remaining(limits.json.max_bytes), &observations)
        .map_err(|_| Refusal::new(Code::Limit, Some(raw.key.clone()), "/output_bytes"))?;
    Ok(observations)
}
fn sarif(body: &[u8], limits: &Limits) -> ExamResult<Vec<ReportRun>> {
    let v = critx_wire::parse_bounded_json(body, limits.json)?;
    if v.get("version").and_then(Value::as_str) != Some("2.1.0") {
        return Err(invalid("/version"));
    }
    let mut runs = vec![];
    let mut text_left = limits.json.max_bytes;
    for (i, run) in v
        .get("runs")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("/runs"))?
        .iter()
        .enumerate()
    {
        let at = format!("/runs/{i}");
        let err = || invalid(&at);
        if run.get("externalPropertyFileReferences").is_some() {
            return Err(Refusal::new(
                Code::UnsupportedFormat,
                None,
                format!("{at}/externalPropertyFileReferences"),
            ));
        }
        let driver = run
            .pointer("/tool/driver/name")
            .and_then(Value::as_str)
            .ok_or_else(err)?;
        let mut complete = None;
        if let Some(invs) = run.get("invocations") {
            for inv in invs.as_array().ok_or_else(err)? {
                let ok = inv
                    .get("executionSuccessful")
                    .and_then(Value::as_bool)
                    .ok_or_else(err)?;
                complete = Some(complete.unwrap_or(true) && ok);
            }
        }
        // Artifacts describe inputs and outputs, not necessarily completed analysis targets.
        let mut scope = BTreeSet::new();
        if let Some(artifacts) = run.get("artifacts") {
            for a in artifacts.as_array().ok_or_else(err)? {
                if let Some(uri) = a.pointer("/location/uri") {
                    scope.insert(uri.as_str().ok_or_else(err)?);
                }
            }
        }
        let mut obs = ReportRun {
            completion: complete,
            source: json!({"pointer":at,"driver":driver,"reported_artifacts":scope}),
            ..Default::default()
        };
        for (j, r) in run
            .get("results")
            .and_then(Value::as_array)
            .ok_or_else(err)?
            .iter()
            .enumerate()
        {
            let rule = r
                .get("ruleId")
                .map(|x| x.as_str().ok_or_else(err))
                .transpose()?
                .unwrap_or("");
            if !r.is_object() || r.get("message").is_none_or(|m| !m.is_object()) {
                return Err(err());
            }
            // Do not guess a rule's configured default level or interpret a non-fail kind as an error.
            let level = r
                .get("level")
                .map(|v| v.as_str().ok_or_else(err))
                .transpose()?
                .unwrap_or("unspecified");
            if !matches!(level, "none" | "note" | "warning" | "error" | "unspecified")
                || r.get("kind").is_some_and(|v| v != "fail")
            {
                return Err(err());
            }
            let locations = r
                .get("locations")
                .map(|v| v.as_array().ok_or_else(err))
                .transpose()?;
            text_left = text_left
                .checked_sub(driver.len() + rule.len())
                .ok_or_else(|| Refusal::new(Code::Limit, None, "/output_bytes"))?;
            obs.rows.push(Row {
                id: vec![driver.into(), rule.into()],
                outcomes: vec![level.into()],
                locations: json!(locations.into_iter().flatten().collect::<Vec<_>>()),
                source: json!({"pointer":format!("{at}/results/{j}")}),
            });
        }
        runs.push(obs);
    }
    Ok(runs)
}
