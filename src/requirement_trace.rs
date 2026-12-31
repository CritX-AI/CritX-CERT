//! Reconcile directed links within a selected trace plan. A test name
//! identifies a case only within its bound report and only if unique.
use crate::{
    ArtifactSet, Bytes, ExamResult, Examination, Key, Limits, Outcome, Purpose, RecordRef,
    examine::invalid,
    raw, reference, report_policy, tool_report,
    workload::{self, Members},
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const FORMAT: &str = "critx.trace-plan/1";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    #[serde(rename = "format")]
    _format: String,
    scope: String,
    requirements: Requirements,
    links: Vec<Link>,
    reports: Vec<Bytes>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Requirements {
    Bound(Bytes),
    Inline(Vec<String>),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Link {
    serial: u64,
    requirement_id: String,
    test_key: Key,
    test_case: String,
    origin: Origin,
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Origin {
    Recorded,
    Inferred,
}

type Cases = BTreeMap<String, Outcome>;

fn insert(cases: &mut Cases, name: String, status: Outcome) {
    cases
        .entry(name)
        .and_modify(|previous| {
            *previous = if status == Outcome::Fail || *previous == Outcome::Fail {
                Outcome::Fail
            } else {
                Outcome::Unknown
            };
        })
        .or_insert(status);
}

fn results(report: &Bytes, set: &ArtifactSet<'_>, limits: &Limits) -> ExamResult<Cases> {
    let bytes = set.bind_bytes(report)?;
    let mut cases = Cases::new();
    if bytes.iter().find(|c| !c.is_ascii_whitespace()) == Some(&b'{') {
        let saved = Examination::read_bound(&reference(report, crate::FORMAT), set, limits)?;
        if saved.purpose != Purpose::Test {
            return Err(invalid("/reports/purpose"));
        }
        for row in saved.obligations {
            if row.criterion != "test-member" || !row.required {
                continue;
            }
            let status = if row.outcome == Outcome::Pass
                && (row.reason != "observed_pass" || row.evidence.is_empty())
            {
                Outcome::Unknown
            } else {
                row.outcome
            };
            if row.target.starts_with('[') {
                let parts = critx_wire::parse_bounded_json(row.target.as_bytes(), limits.json)?;
                let tuple = parts
                    .as_array()
                    .filter(|v| {
                        matches!(v.len(), 2 | 3) && v.iter().all(serde_json::Value::is_string)
                    })
                    .ok_or_else(|| invalid("/reports/test-member"))?;
                if let Some(name) = tuple.last().and_then(serde_json::Value::as_str) {
                    insert(&mut cases, name.to_owned(), status);
                }
            }
            insert(&mut cases, row.target, status);
        }
    } else {
        let observed = tool_report::read("junit", report, None, set, limits)?;
        for row in observed.runs.iter().flat_map(|run| &run.rows) {
            let name = row.id.last().ok_or_else(|| invalid("/reports/testcase"))?;
            let (status, _) = report_policy::member_outcome(&[row]);
            insert(&mut cases, name.clone(), status);
            insert(&mut cases, serde_json::json!(row.id).to_string(), status);
        }
    }
    Ok(cases)
}

fn approved(
    requirements: Requirements,
    members: &Members<'_>,
    set: &ArtifactSet<'_>,
    limits: &Limits,
) -> ExamResult<BTreeSet<String>> {
    match requirements {
        Requirements::Bound(pin) => {
            workload::matched(&pin, members, "/requirements")?;
            workload::requirements(set.bind_bytes(&pin)?, limits, Some(members))
        }
        Requirements::Inline(ids) => {
            let mut unique = BTreeSet::new();
            for id in ids {
                if id.trim().is_empty() || !unique.insert(id) {
                    return Err(invalid("/requirements"));
                }
            }
            Ok(unique)
        }
    }
}

pub(super) fn examine(
    r: &RecordRef,
    body: &[u8],
    members: &Members<'_>,
    set: &ArtifactSet<'_>,
    limits: &Limits,
    out: &mut Examination,
) -> ExamResult<()> {
    let plan: Plan = workload::decode(body, limits, FORMAT)?;
    let ids = approved(plan.requirements, members, set, limits)?;
    if plan.scope.trim().is_empty() || ids.is_empty() || plan.reports.is_empty() {
        return Err(invalid("/trace"));
    }
    out.reader("critx-cert");
    let mut reports = BTreeMap::new();
    for report in &plan.reports {
        if reports.contains_key(&report.key) {
            return Err(invalid("/reports"));
        }
        workload::matched(report, members, "/reports")?;
        reports.insert(&report.key, (report, results(report, set, limits)?));
    }
    let mut serials = BTreeSet::new();
    let mut edges = BTreeSet::new();
    let mut inferred = BTreeSet::new();
    let mut recorded = BTreeMap::new();
    for link in &plan.links {
        let id = &link.requirement_id;
        if !serials.insert(link.serial)
            || !edges.insert((id, &link.test_key, &link.test_case))
            || link.test_case.trim().is_empty()
            || !ids.contains(id)
        {
            return Err(invalid("/links"));
        }
        let (report, cases) = reports
            .get(&link.test_key)
            .ok_or_else(|| invalid("/links/test_key"))?;
        if link.origin == Origin::Inferred {
            inferred.insert(id);
            continue;
        }
        let result = cases.get(&link.test_case).copied();
        let (status, why) = match result {
            Some(Outcome::Pass) => (Outcome::Pass, "observed_pass"),
            Some(Outcome::Fail) => (Outcome::Fail, "test_failed"),
            None => (Outcome::Unknown, "missing_test_case"),
            _ => (Outcome::Unknown, "test_not_verified"),
        };
        recorded
            .entry(id)
            .and_modify(|previous| {
                if status == Outcome::Pass || *previous == Outcome::Unknown {
                    *previous = status;
                }
            })
            .or_insert(status);
        out.row(
            "trace-link",
            &link.serial.to_string(),
            status,
            why,
            vec![raw(r), (*report).clone()],
        );
    }
    for id in &ids {
        let (status, why) = match recorded.get(id) {
            Some(Outcome::Pass) => (Outcome::Pass, "recorded_test_passed"),
            Some(status) => (*status, "recorded_test_unverified"),
            None if inferred.contains(id) => (Outcome::Unknown, "inferred_link_unverified"),
            None => (Outcome::Unknown, "missing_recorded_link"),
        };
        out.row("requirement", id, status, why, vec![raw(r)]);
    }
    Ok(())
}
