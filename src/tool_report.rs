//! Readers observe supplied originals. No URI resolution, normalized intermediate file or policy decision.
//! Implements: AC-14-2
use crate::{ArtifactSet, Bytes, Code, ExamResult, Limits, Refusal, examine::invalid};
use regen_formats::report_map::{self, BuiltinFormat};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const READERS: &[&str] = &[
    "sarif@2.1.0",
    "junit",
    "nextest-junit",
    BuiltinFormat::CTestXml.as_str(),
    BuiltinFormat::CppcheckXml.as_str(),
    BuiltinFormat::ClangTidy.as_str(),
    BuiltinFormat::CbmcJson.as_str(),
    BuiltinFormat::KaniJson.as_str(),
];

pub(crate) fn builtin(reader: &str) -> Option<BuiltinFormat> {
    BuiltinFormat::named(reader).filter(|format| READERS.contains(&format.as_str()))
}

pub(crate) fn test_reader(reader: &str) -> bool {
    matches!(reader, "junit" | "nextest-junit" | "ctest-xml")
}

impl Observations {
    pub(crate) fn mapped(&self) -> bool {
        self.mapping.is_some() || builtin(&self.reader).is_some()
    }
}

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
    pub mapping: Option<Bytes>,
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
                    f.mapping.unwrap_or(f.raw).key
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
pub fn read(
    reader: &str,
    raw: &Bytes,
    mapping: Option<&Bytes>,
    set: &ArtifactSet<'_>,
    limits: &Limits,
) -> Result<Observations, ReadError> {
    read_scoped(reader, raw, mapping, set, limits, &[])
}

#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
pub(crate) fn read_scoped(
    reader: &str,
    raw: &Bytes,
    mapping: Option<&Bytes>,
    set: &ArtifactSet<'_>,
    limits: &Limits,
    sources: &[Bytes],
) -> Result<Observations, ReadError> {
    let body = set.bind_bytes(raw)?;
    if body.len() > limits.json.max_bytes {
        return Err(Refusal::new(Code::Limit, Some(raw.key.clone()), "/report_bytes").into());
    }
    let runs = if mapping.is_some() || builtin(reader).is_some() {
        let budget = report_map::MapLimits {
            mapping_bytes: limits.json.max_bytes,
            report_bytes: limits.json.max_bytes,
            rows: limits.json.max_container_entries,
            output_bytes: limits.json.max_bytes,
            work: limits.json.max_nodes.saturating_mul(4),
            ..Default::default()
        };
        let mapped = match (mapping, builtin(reader)) {
            (None, Some(format)) => report_map::map_builtin(
                format,
                body,
                &bound_sources(sources, set, budget.report_bytes)?,
                &budget,
                &regen_core::NeverCancel,
            ),
            (Some(m), None) => {
                report_map::apply(set.bind_bytes(m)?, body, &budget, &regen_core::NeverCancel)
            }
            _ => return Err(invalid("/mapping/dialect").into()),
        }
        .map_err(|e| {
            ReadError::Mapping(Box::new(MappingFault {
                mapping: mapping.cloned(),
                raw: raw.clone(),
                code: e.code,
                mapping_line: e.mapping_line,
                byte_offset: e.offset,
                next: e.mapping_next_action().unwrap_or("fix_report"),
                limit: e.map_limit.map(regen_core::MapLimit::name),
            }))
        })?;
        if mapping.is_some() && mapped.dialect != reader {
            return Err(invalid("/mapping/dialect").into());
        }
        if mapped.junit_implicit_pass.is_some() {
            // The mapping selects fields. Suite counters still constrain implicit passes.
            crate::junit::read(body, limits)?;
        }
        let mut run = mapped_run(reader, mapped)?;
        if reader == "sarif@2.1.0" && mapped_sarif_invocation_failed(body, limits)? {
            run.completion = Some(false);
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
// The event readers preserve raw member spelling and report-specific offsets.
// Check the complete XML grammar before returning any observations, including
// markup, ignored attributes and text outside the selected fields.
pub(crate) fn check_xml(body: &[u8], limits: &Limits) -> ExamResult<()> {
    let mut budget = regen_core::contracts::Limits::bounded();
    budget.depth = limits.json.max_depth as u64;
    budget.input_resource_bytes = limits.json.max_bytes as u64;
    regen_formats::check(
        regen_formats::Profile::Xml,
        body,
        &regen_formats::Context::default(),
        &budget,
        &regen_core::NeverCancel,
    )
    .map_err(|error| {
        let pointer = format!("/xml/{}", error.offset.unwrap_or_default());
        if error.disposition == regen_core::contracts::Disposition::LimitExceeded {
            Refusal::new(Code::Limit, None, pointer)
        } else {
            invalid(&pointer)
        }
    })
}

// ReGen resolves coordinates only against explicitly selected originals.
fn bound_sources(
    sources: &[Bytes],
    set: &ArtifactSet<'_>,
    mut left: usize,
) -> ExamResult<BTreeMap<String, Vec<u8>>> {
    let mut bound = BTreeMap::new();
    for b in sources {
        let body = set.bind_bytes(b)?;
        left = left
            .checked_sub(body.len())
            .ok_or_else(|| Refusal::new(Code::Limit, Some(b.key.clone()), "/report_bytes"))?;
        bound.insert(b.key.to_string(), body.to_vec());
    }
    Ok(bound)
}

fn mapped_run(reader: &str, r: report_map::Report) -> ExamResult<ReportRun> {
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
        let mut source = json!({"bytes":row.bytes,"fields":row.fields});
        let (id, status) = mapped_fields(
            reader,
            |k| row.fields.get(k).map(|field| &field.value),
            &mut source,
        )?;
        if matches!(reader, "cbmc-json" | "kani-json")
            && source.get("kind").and_then(Value::as_str) == Some("review")
            && let Some(rule) = id.last()
        {
            run.omissions.insert((*rule).to_owned());
        }
        run.rows.push(Row {
            id: id.into_iter().map(str::to_owned).collect(),
            outcomes: vec![status.into()],
            locations: json!(row.locations),
            source,
        });
    }

    Ok(run)
}

fn mapped_fields<'a>(
    reader: &str,
    get: impl Fn(&str) -> Option<&'a Value>,
    source: &mut Value,
) -> ExamResult<(Vec<&'a str>, &'a str)> {
    let slot = |key: &str| get(key).and_then(Value::as_str);
    if reader == "ctest-xml" {
        return Ok((
            vec![
                "ctest",
                "",
                slot("full_name")
                    .or_else(|| slot("case"))
                    .ok_or_else(|| invalid("/case"))?,
            ],
            slot("outcome").ok_or_else(|| invalid("/outcome"))?,
        ));
    }
    if reader == "junit" {
        let mut status = slot("outcome").ok_or_else(|| invalid("/outcome"))?;
        if status == "passed"
            && [
                "status", "result", "disabled", "skipped", "executed", "enabled",
            ]
            .iter()
            .any(|key| {
                get(key).is_some_and(|value| {
                    let check = |text: &str| crate::junit::withheld(key.as_bytes(), text);
                    value
                        .as_str()
                        .map_or_else(|| check(&value.to_string()), check)
                })
            })
        {
            status = "not_executed";
        }
        Ok((
            vec![
                slot("suite").ok_or_else(|| invalid("/suite"))?,
                slot("class").unwrap_or(""),
                slot("case").ok_or_else(|| invalid("/case"))?,
            ],
            status,
        ))
    } else {
        result_metadata(source, &get)?;
        Ok((
            vec![
                slot("driver").or_else(|| slot("harness")).unwrap_or(""),
                slot("rule").unwrap_or(""),
            ],
            slot("level").ok_or_else(|| invalid("/level"))?,
        ))
    }
}

fn result_metadata<'a>(
    source: &mut Value,
    get: impl Fn(&str) -> Option<&'a Value>,
) -> ExamResult<()> {
    let kind = get("kind")
        .map(|k| k.as_str().ok_or_else(|| invalid("/kind")))
        .transpose()?
        .unwrap_or("fail");
    if !matches!(
        kind,
        "fail" | "review" | "open" | "informational" | "pass" | "notApplicable"
    ) {
        return Err(invalid("/kind"));
    }
    source["kind"] = json!(kind);
    if let Some(state) = get("baselineState") {
        if !matches!(
            state.as_str(),
            Some("new" | "unchanged" | "updated" | "absent")
        ) {
            return Err(invalid("/baselineState"));
        }
        source["baselineState"] = state.clone();
    }
    if let Some(suppressions) = get("suppressions") {
        let bad = || invalid("/suppressions");
        for suppression in suppressions.as_array().ok_or_else(bad)? {
            if !matches!(
                suppression.get("kind").and_then(Value::as_str),
                Some("inSource" | "external")
            ) || suppression.get("status").is_some_and(|s| {
                !matches!(s.as_str(), Some("accepted" | "underReview" | "rejected"))
            }) || suppression
                .get("justification")
                .is_some_and(|j| !j.is_string())
            {
                return Err(bad());
            }
        }
        source["suppressions"] = suppressions.clone();
    }
    Ok(())
}

fn invocation_ok(inv: &Value) -> ExamResult<bool> {
    let bad = || invalid("/invocations");
    let obj = inv.as_object().ok_or_else(bad)?;
    let mut ok = obj
        .get("executionSuccessful")
        .and_then(Value::as_bool)
        .ok_or_else(bad)?;
    for field in [
        "toolExecutionNotifications",
        "toolConfigurationNotifications",
    ] {
        if let Some(notifications) = obj.get(field) {
            for notification in notifications.as_array().ok_or_else(bad)? {
                if !notification.is_object() {
                    return Err(bad());
                }
                if let Some(level) = notification.get("level") {
                    match level.as_str() {
                        Some("error") => ok = false,
                        Some("warning" | "note" | "none") => (),
                        _ => return Err(bad()),
                    }
                }
            }
        }
    }
    Ok(ok)
}

fn mapped_sarif_invocation_failed(body: &[u8], limits: &Limits) -> ExamResult<bool> {
    if body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Ok(false);
    }
    let value = match critx_wire::parse_bounded_json(body, limits.json) {
        Ok(value) => value,
        Err(err) => {
            let refusal = Refusal::from(err);
            if refusal.code == Code::Limit {
                return Err(refusal);
            }
            return Ok(false);
        }
    };
    if value.get("version").and_then(Value::as_str) != Some("2.1.0") {
        return Ok(false);
    }
    let Some(runs) = value.get("runs").and_then(Value::as_array) else {
        return Ok(false);
    };
    let mut failed = false;
    for run in runs {
        if let Some(invs) = run.get("invocations") {
            for inv in invs.as_array().ok_or_else(|| invalid("/invocations"))? {
                if !invocation_ok(inv)? {
                    failed = true;
                }
            }
        }
    }
    Ok(failed)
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
                let ok = invocation_ok(inv)?;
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
        let results: &[Value] = match run.get("results") {
            Some(value) => value.as_array().ok_or_else(err)?.as_slice(),
            None if complete == Some(false) => &[],
            None => return Err(err()),
        };
        for (j, r) in results.iter().enumerate() {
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
            if !matches!(level, "none" | "note" | "warning" | "error" | "unspecified") {
                return Err(err());
            }
            let locations = r
                .get("locations")
                .map(|v| v.as_array().ok_or_else(err))
                .transpose()?;
            text_left = text_left
                .checked_sub(driver.len() + rule.len())
                .ok_or_else(|| Refusal::new(Code::Limit, None, "/output_bytes"))?;
            let mut source = json!({"pointer":format!("{at}/results/{j}")});
            result_metadata(&mut source, |k| r.get(k))?;
            obs.rows.push(Row {
                id: vec![driver.into(), rule.into()],
                outcomes: vec![level.into()],
                locations: json!(locations.into_iter().flatten().collect::<Vec<_>>()),
                source,
            });
        }
        runs.push(obs);
    }
    Ok(runs)
}
