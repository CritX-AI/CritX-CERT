use crate::{
    ArtifactSet, Bytes, Code, ExamResult, Examination, Expected, Limits, Outcome, Refusal,
    examine::invalid, tool_report, tool_report::Observations,
};
#[cfg(test)]
use crate::{Key, Purpose, SealedArtifact};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

/// A test binary the list did not enumerate, with the status it reported.
type Unlisted<'a> = (String, String, &'a Bytes);
#[derive(Clone, Copy, PartialEq, Eq)]
enum SelectionState {
    Required,
    Ignored,
    Filtered,
}
type Population<'a> = BTreeMap<Vec<String>, (&'a Bytes, SelectionState)>;

pub(crate) const DISCOVERY: &str = "critx.test-discovery/1";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    producer: String,
    suites: Vec<DiscoveredSuite>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DiscoveredSuite {
    suite: String,
    status: String,
    cases: Vec<Case>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    classname: String,
    name: String,
    ignored: bool,
}

fn manifest<'a>(
    value: serde_json::Value,
    list: &'a Bytes,
    suites: &mut BTreeSet<String>,
    expected: &mut Population<'a>,
    unlisted: &mut Vec<Unlisted<'a>>,
    remaining: &mut usize,
) -> ExamResult<()> {
    let bad = || Refusal::new(Code::MalformedInput, Some(list.key.clone()), "/discovery");
    let m: Manifest = serde_json::from_value(value).map_err(|_shape| bad())?;
    if m.format != DISCOVERY
        || m.producer.trim().is_empty()
        || m.producer.chars().count() > 256
        || m.suites.is_empty()
    {
        return Err(bad());
    }
    for DiscoveredSuite {
        suite,
        status,
        cases,
    } in m.suites
    {
        if suite.trim().is_empty()
            || !suites.insert(suite.clone())
            || !matches!(status.as_str(), "listed" | "skipped" | "unavailable")
        {
            return Err(bad());
        }
        let mut seen = BTreeMap::new();
        for case in cases {
            if case.name.trim().is_empty()
                || seen
                    .insert((case.classname, case.name), case.ignored)
                    .is_some()
            {
                return Err(bad());
            }
        }
        if status != "listed" {
            unlisted.push((suite, status, list));
            continue;
        }
        for ((class, name), ignored) in seen {
            *remaining = remaining
                .checked_sub(suite.len())
                .ok_or_else(|| Refusal::new(Code::Limit, Some(list.key.clone()), "/suites"))?;
            expected.insert(
                vec![suite.clone(), class, name],
                (
                    list,
                    if ignored {
                        SelectionState::Ignored
                    } else {
                        SelectionState::Required
                    },
                ),
            );
        }
    }
    Ok(())
}

fn discovery<'a>(
    discovery: &'a [Bytes],
    set: &ArtifactSet<'_>,
    limits: &Limits,
) -> ExamResult<(Population<'a>, Vec<Unlisted<'a>>)> {
    let mut expected = BTreeMap::new();
    let mut unlisted = Vec::new();
    let mut suites = BTreeSet::new();
    let mut remaining = limits.json.max_bytes;
    for d in discovery {
        let v = critx_wire::parse_bounded_json(set.bind_bytes(d)?, limits.json)?;
        if v.get("format").is_some() {
            manifest(
                v,
                d,
                &mut suites,
                &mut expected,
                &mut unlisted,
                &mut remaining,
            )?;
            continue;
        }
        let err = || Refusal::new(Code::MalformedInput, Some(d.key.clone()), "/rust-suites");
        for (suite, s) in v
            .get("rust-suites")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(err)?
        {
            if !suites.insert(suite.clone()) || s.get("binary-id").is_some_and(|b| b != suite) {
                return Err(err());
            }
            match s.get("status") {
                Some(status) if status == "listed" => {}
                Some(status) => {
                    let status = status
                        .as_str()
                        .map_or_else(|| status.to_string(), str::to_owned);
                    unlisted.push((suite.clone(), status, d));
                    continue;
                }
                None => {
                    unlisted.push((suite.clone(), "none".to_owned(), d));
                    continue;
                }
            }
            for (name, case) in s
                .get("testcases")
                .and_then(serde_json::Value::as_object)
                .ok_or_else(err)?
            {
                remaining = remaining.checked_sub(suite.len()).ok_or_else(|| {
                    Refusal::new(Code::Limit, Some(d.key.clone()), "/rust-suites")
                })?;
                let ignored = case
                    .get("ignored")
                    .map(|v| v.as_bool().ok_or_else(err))
                    .transpose()?
                    .unwrap_or(false);
                let mut state = if ignored {
                    SelectionState::Ignored
                } else {
                    SelectionState::Required
                };
                if let Some(m) = case.get("filter-match") {
                    match m.get("status").and_then(serde_json::Value::as_str) {
                        Some("matches") => (),
                        Some("mismatch") if m.get("reason").is_some_and(|r| r == "ignored") => {
                            state = SelectionState::Ignored;
                        }
                        Some("mismatch") => state = SelectionState::Filtered,
                        _ => return Err(err()),
                    }
                }
                if expected
                    .insert(vec![suite.clone(), name.clone()], (d, state))
                    .is_some()
                {
                    return Err(err());
                }
            }
        }
    }
    Ok((expected, unlisted))
}

#[derive(Clone, Copy)]
pub(crate) struct Scope<'a> {
    pub subjects: &'a [Bytes],
    pub discovery: &'a [Bytes],
    pub whole_input: bool,
}
pub(crate) fn apply(
    preset: &str,
    obs: &Observations,
    population: Scope<'_>,
    set: &ArtifactSet<'_>,
    limits: &Limits,
    out: &mut Examination,
) -> ExamResult<()> {
    let Scope {
        subjects: scope,
        discovery: discovered,
        whole_input,
    } = population;
    let tests = preset == "required-tests-passed";
    if !tool_report::PRESETS.contains(&preset)
        || tests != tool_report::test_reader(&obs.reader)
        || (tests && !scope.is_empty())
        || (!tests && !discovered.is_empty())
    {
        return Err(invalid("/preset"));
    }
    out.reader("critx-cert");
    if obs.mapped() {
        out.reader("regen-formats");
    }
    for b in scope {
        set.bind_bytes(b)?;
    }
    let info = json!({"preset":preset,"whole_input":whole_input,"scan_subjects":scope,"discovery":discovered,"observations":obs});
    out.options
        .entry("reports".into())
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| invalid("/options/reports"))?
        .push(info);
    if tests {
        test_population(obs, discovered, set, limits, out)?;
        report_completion(obs, out);
        Ok(())
    } else {
        scan_population(preset, obs, scope, whole_input, out)
    }
}
fn evidence(obs: &Observations) -> Vec<Bytes> {
    std::iter::once(obs.raw.clone())
        .chain(obs.mapping.clone())
        .collect()
}
pub(super) fn member_outcome(rows: &[&tool_report::Row]) -> (Outcome, &'static str) {
    let mut outcomes = rows.iter().flat_map(|r| &r.outcomes);
    let failed = outcomes.clone().any(|s| s == "failed" || s == "error");
    if failed && outcomes.clone().any(|s| s == "passed") {
        (Outcome::Fail, "divergent")
    } else if failed {
        (Outcome::Fail, "failed")
    } else if rows.len() != 1 {
        (Outcome::Unknown, "ambiguous_member")
    } else if outcomes.clone().any(|s| s == "not_executed") {
        (Outcome::Unknown, "not_executed")
    } else if outcomes.clone().next().is_some() && outcomes.all(|s| s == "passed") {
        (Outcome::Pass, "observed_pass")
    } else {
        (Outcome::Unknown, "skipped")
    }
}

fn observed_cases<'a>(
    obs: &'a Observations,
    expected: &Population<'_>,
    standalone: bool,
) -> ExamResult<BTreeMap<Vec<String>, Vec<&'a tool_report::Row>>> {
    let mut observed = BTreeMap::<Vec<String>, Vec<&tool_report::Row>>::new();
    // A nextest list names the binary and test only. The portable manifest
    // names the full JUnit triple, even when two classes share a case name.
    let binaries: BTreeSet<_> = expected
        .keys()
        .filter_map(|id| match id.as_slice() {
            [binary, _] => Some(binary),
            _ => None,
        })
        .collect();
    for row in obs.runs.iter().flat_map(|r| &r.rows) {
        let id = if (obs.reader == "nextest-junit" && standalone)
            || row.id.first().is_some_and(|suite| binaries.contains(suite))
        {
            let [suite, _, test] = row.id.as_slice() else {
                return Err(invalid("/testcase"));
            };
            vec![suite.clone(), test.clone()]
        } else {
            row.id.clone()
        };
        observed.entry(id).or_default().push(row);
    }
    Ok(observed)
}

fn test_population(
    obs: &Observations,
    discovered: &[Bytes],
    set: &ArtifactSet<'_>,
    limits: &Limits,
    out: &mut Examination,
) -> ExamResult<()> {
    let ev = || evidence(obs);
    let (expected, unlisted) = discovery(discovered, set, limits)?;
    let start = out.obligations.len();
    for (suite, status, list) in unlisted {
        out.row(
            "population",
            &suite,
            Outcome::Unknown,
            format!("suite_not_listed:{status}"),
            vec![list.clone()],
        );
    }
    let observed = observed_cases(obs, &expected, discovered.is_empty())?;
    for id in expected.keys() {
        out.expected.push(Expected {
            id: json!(id).to_string(),
            binding: None,
        });
    }
    if !discovered.is_empty() && expected.is_empty() {
        out.row(
            "population",
            obs.raw.key.as_str(),
            Outcome::Unknown,
            "empty_selected_population",
            discovered.to_vec(),
        );
    }
    for id in expected
        .keys()
        .chain(observed.keys().filter(|id| !expected.contains_key(*id)))
    {
        let target = json!(id).to_string();
        let declared = expected.get(id).copied();
        let rows = observed.get(id);
        if let Some((list, SelectionState::Filtered)) = declared {
            out.row(
                "test-coverage",
                &target,
                Outcome::Unknown,
                "filtered_out",
                vec![list.clone()],
            );
            if rows.is_none() {
                continue;
            }
        }
        if !discovered.is_empty()
            && (declared.is_none()
                || (matches!(declared, Some((_, SelectionState::Required))) && rows.is_none()))
        {
            let mut bindings = ev();
            if let Some((list, _)) = declared {
                bindings.push(list.clone());
            }
            out.row(
                "test-coverage",
                &target,
                Outcome::Fail,
                if declared.is_none() {
                    "undiscovered_result"
                } else {
                    "missing_result"
                },
                bindings,
            );
        }
        let (status, why) = match rows {
            Some(rows) => member_outcome(rows),
            None if matches!(declared, Some((_, SelectionState::Ignored))) => {
                (Outcome::Unknown, "ignored")
            }
            None => (Outcome::Unknown, "missing_member"),
        };
        out.row("test-member", &target, status, why, ev());
    }
    if discovered.is_empty() {
        out.row(
            "population",
            obs.raw.key.as_str(),
            Outcome::Unknown,
            "undeclared",
            vec![],
        );
    }
    report_members(
        out,
        start,
        (!discovered.is_empty()).then_some(expected.len()),
        observed.len(),
    )
}

fn report_completion(obs: &Observations, out: &mut Examination) {
    for run in &obs.runs {
        if run.completion == Some(false) {
            out.row(
                "completion",
                obs.raw.key.as_str(),
                Outcome::Unknown,
                "reported_incomplete",
                evidence(obs),
            );
        }
    }
    for run in &obs.runs {
        for omitted in &run.omissions {
            out.row(
                "omission",
                omitted,
                Outcome::Unknown,
                "reported_omission",
                evidence(obs),
            );
        }
    }
}

fn report_members(
    out: &mut Examination,
    start: usize,
    discovered: Option<usize>,
    observed: usize,
) -> ExamResult<()> {
    let rows = out
        .obligations
        .get(start..)
        .ok_or_else(|| invalid("/obligations"))?;
    let outcome = if rows.iter().any(|r| r.outcome == Outcome::Fail) {
        Outcome::Fail
    } else if rows.iter().any(|r| r.outcome != Outcome::Pass) {
        Outcome::Unknown
    } else {
        Outcome::Pass
    };
    let report = out
        .options
        .get_mut("reports")
        .and_then(|v| v.as_array_mut())
        .and_then(|reports| reports.last_mut())
        .ok_or_else(|| invalid("/options/reports"))?;
    report["report_members"] =
        json!({"discovered":discovered, "observed":observed, "outcome":outcome});
    Ok(())
}
pub(crate) fn finding(row: &tool_report::Row) -> ExamResult<(Outcome, &str)> {
    let level = row
        .outcomes
        .first()
        .ok_or_else(|| invalid("/outcomes"))?
        .as_str();
    // A suppression is the producer's assertion. This preset selects no
    // independent exemption, including for a producer-marked "accepted".
    Ok(
        if matches!(
            row.source.get("kind").and_then(serde_json::Value::as_str),
            Some("review" | "open")
        ) {
            (Outcome::Unknown, "review_required")
        } else if level == "error" {
            if row
                .source
                .get("suppressions")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|v| !v.is_empty())
            {
                (Outcome::Unknown, "suppressed_error_unreviewed")
            } else {
                (Outcome::Fail, level)
            }
        } else if matches!(level, "note" | "warning" | "none") {
            (Outcome::NotChecked, level)
        } else {
            (Outcome::Unknown, "unspecified")
        },
    )
}

fn locate_error<'a>(
    row: &'a tool_report::Row,
    mapped: bool,
    keys: &BTreeSet<&str>,
    errors: &mut BTreeSet<&'a str>,
) -> bool {
    let mut located = false;
    let mut unresolved = false;
    for site in row.locations.as_array().into_iter().flatten() {
        let file = if mapped {
            site.pointer("/file/value")
        } else if site
            .pointer("/physicalLocation/artifactLocation/uriBaseId")
            .is_none()
        {
            site.pointer("/physicalLocation/artifactLocation/uri")
        } else {
            None
        };
        if let Some(file) = file
            .and_then(serde_json::Value::as_str)
            .filter(|file| keys.contains(file))
        {
            errors.insert(file);
            located = true;
        } else {
            unresolved = true;
        }
    }
    located && !unresolved
}

fn scan_population(
    preset: &str,
    obs: &Observations,
    scope: &[Bytes],
    whole_input: bool,
    out: &mut Examination,
) -> ExamResult<()> {
    let ev = || evidence(obs);
    let keys: BTreeSet<_> = scope.iter().map(|b| b.key.as_str()).collect();
    let mut errors = BTreeSet::new();
    let mut unresolved = false;
    let mut completed = BTreeSet::new();
    let mut omissions = BTreeSet::new();
    let whole_completed = whole_input
        && matches!(obs.runs.as_slice(), [run] if run.completion == Some(true) && run.completed_subjects.is_none());
    let lint = preset == "lint-ratchet";
    let mut complete = !obs.runs.is_empty();
    for run in &obs.runs {
        if run.completion == Some(true) {
            completed.extend(run.completed_subjects.iter().flatten());
        } else {
            complete = false;
        }
        omissions.extend(&run.omissions);
        for row in &run.rows {
            let (status, reason) = finding(row)?;
            if status == Outcome::Fail {
                unresolved |= !locate_error(row, obs.mapped(), &keys, &mut errors);
            }
            unresolved |= status == Outcome::Unknown;
            out.row("finding", &json!(row.id).to_string(), status, reason, ev());
            out.obligations
                .last_mut()
                .ok_or_else(|| invalid("/obligations"))?
                .required = status != Outcome::NotChecked;
        }
    }
    report_completion(obs, out);
    if lint {
        let observed = !obs.runs.is_empty() && obs.runs.iter().all(|run| !run.rows.is_empty());
        let ok = observed && complete && omissions.is_empty() && !unresolved && errors.is_empty();
        out.row(
            preset,
            obs.raw.key.as_str(),
            if ok { Outcome::Pass } else { Outcome::Unknown },
            if ok {
                "completed_run"
            } else if !observed {
                "empty_run"
            } else {
                "incomplete_run"
            },
            ev(),
        );
        return Ok(());
    }
    for b in scope {
        out.expected.push(Expected {
            id: b.key.to_string(),
            binding: Some(b.clone()),
        });
        let covered = complete
            && (whole_completed || completed.contains(&b.key.to_string()))
            && !omissions.contains(&b.key.to_string());
        let error = errors.contains(b.key.as_str());
        out.row(
            preset,
            b.key.as_str(),
            if error {
                Outcome::Fail
            } else if covered && !unresolved {
                Outcome::Pass
            } else {
                Outcome::Unknown
            },
            if error {
                "observed_violation"
            } else if covered && !unresolved {
                "completed_subject"
            } else {
                "completion_not_established"
            },
            ev(),
        );
    }
    if scope.is_empty() {
        out.row(
            "population",
            obs.raw.key.as_str(),
            Outcome::Unknown,
            "undeclared",
            vec![],
        );
    }
    Ok(())
}

#[cfg(test)]
#[test]
#[expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
fn sarif_error_must_locate_a_selected_subject_without_resolving_uris() {
    let limits = Limits::default();
    for (artifact, expected) in [
        (json!({"uri":"A"}), [Outcome::Fail, Outcome::Pass]),
        (json!({"uri":"A","uriBaseId":"SRC"}), [Outcome::Unknown; 2]),
        (json!({"uri":"file:///A"}), [Outcome::Unknown; 2]),
        (serde_json::Value::Null, [Outcome::Unknown; 2]),
    ] {
        let mut error = json!({"ruleId":"R","level":"error","message":{"text":"error"}});
        if !artifact.is_null() {
            error["locations"] = json!([{"physicalLocation":{"artifactLocation":artifact}}]);
        }
        let report = serde_json::to_vec(&json!({"version":"2.1.0","runs":[{
            "tool":{"driver":{"name":"scan"}},"invocations":[{"executionSuccessful":true}],
            "originalUriBaseIds":{"SRC":{"uri":"file:///src/"}},"results":[error]}]}))
        .unwrap();
        let files = [("A", &b"A"[..]), ("B", &b"B"[..]), ("scan", &report[..])]
            .map(|(key, bytes)| SealedArtifact { key, bytes });
        let set = ArtifactSet::new(&files, limits.artifacts).unwrap();
        let [a, b, raw] = files.map(|f| Bytes::of(Key::parse(f.key).unwrap(), f.bytes));
        let obs = tool_report::read("sarif@2.1.0", &raw, None, &set, &limits).unwrap();
        let mut out = Examination::new(Purpose::Assess);
        apply(
            "no-error-findings",
            &obs,
            Scope {
                subjects: &[a, b],
                discovery: &[],
                whole_input: true,
            },
            &set,
            &limits,
            &mut out,
        )
        .unwrap();
        for (criterion, target, outcome) in [
            ("finding", r#"["scan","R"]"#, Outcome::Fail),
            ("no-error-findings", "A", expected[0]),
            ("no-error-findings", "B", expected[1]),
        ] {
            assert!(
                out.obligations.iter().any(|r| r.criterion == criterion
                    && r.target == target
                    && r.outcome == outcome)
            );
        }
    }
}

#[cfg(test)]
#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
fn a_suite_that_was_not_listed_leaves_the_population_incomplete() {
    let limits = Limits::default();
    let junit = br#"<testsuites tests="1" failures="0"><testsuite name="A" tests="1" failures="0"><testcase classname="A" name="t"></testcase></testsuite></testsuites>"#;
    let listed = json!({"filter-match":{"status":"matches"},"ignored":false,"kind":"test"});
    for (status, complete) in [
        (Some(json!("listed")), true),
        (Some(json!("skipped")), false),
        (Some(json!("unsupported")), false),
        (Some(json!(7)), false),
        (None, false),
    ] {
        // The second suite has no cases, so a test count of one matches by coincidence.
        let mut second = json!({"binary-id":"B","testcases":{}});
        if let (Some(status), Some(fields)) = (&status, second.as_object_mut()) {
            fields.insert("status".into(), status.clone());
        }
        let list = serde_json::to_vec(&json!({"rust-suites":{
            "A":{"binary-id":"A","status":"listed","testcases":{"t":listed}},
            "B":second},"test-count":1}))
        .unwrap();
        let files = [("list.json", &list[..]), ("junit.xml", &junit[..])]
            .map(|(key, bytes)| SealedArtifact { key, bytes });
        let set = ArtifactSet::new(&files, limits.artifacts).unwrap();
        let [list, report] = files.map(|f| Bytes::of(Key::parse(f.key).unwrap(), f.bytes));
        let obs = tool_report::read("nextest-junit", &report, None, &set, &limits).unwrap();
        let mut out = Examination::new(Purpose::Test);
        apply(
            "required-tests-passed",
            &obs,
            Scope {
                subjects: &[],
                discovery: std::slice::from_ref(&list),
                whole_input: false,
            },
            &set,
            &limits,
            &mut out,
        )
        .unwrap();
        let members = out
            .options
            .get("reports")
            .and_then(|r| r.get(0))
            .and_then(|r| r.get("report_members"))
            .cloned()
            .unwrap_or_default();
        let gap = out
            .obligations
            .iter()
            .find(|r| r.criterion == "population" && r.target == "B");
        if complete {
            assert_eq!(
                members,
                json!({"discovered":1,"observed":1,"outcome":"pass"})
            );
            assert!(gap.is_none());
        } else {
            assert_eq!(
                members.get("outcome"),
                Some(&json!("unknown")),
                "{status:?}"
            );
            let gap = gap.unwrap();
            assert!(gap.required && gap.outcome == Outcome::Unknown);
            assert!(
                gap.reason.starts_with("suite_not_listed:"),
                "{}",
                gap.reason
            );
            assert_eq!(gap.evidence, std::slice::from_ref(&list));
        }
    }
}

#[cfg(test)]
#[test]
fn lint_run_completion_requires_a_nonempty_unomitted_run() -> ExamResult<()> {
    for (completion, omitted, expected) in [
        (Some(true), false, Outcome::Pass),
        (Some(false), false, Outcome::Unknown),
        (None, false, Outcome::Unknown),
        (Some(true), true, Outcome::Unknown),
    ] {
        let run = tool_report::ReportRun {
            completion,
            omissions: omitted.then(|| "a.rs".to_owned()).into_iter().collect(),
            rows: vec![tool_report::Row {
                id: vec!["clippy".into(), "check".into()],
                outcomes: vec!["warning".into()],
                source: json!({"kind":"fail"}),
                locations: json!([]),
            }],
            ..Default::default()
        };
        let report = Observations {
            reader: "sarif@2.1.0".into(),
            raw: Bytes::of(Key::parse("report")?, b"report"),
            mapping: None,
            runs: vec![run],
        };
        let mut out = Examination::new(Purpose::Assess);
        scan_population("lint-ratchet", &report, &[], false, &mut out)?;
        assert!(
            out.obligations
                .iter()
                .any(|r| r.required && r.criterion == "lint-ratchet" && r.outcome == expected)
        );
    }
    Ok(())
}
