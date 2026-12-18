//! Compare the selected baseline to original primary sites and a same-source item inventory.
use crate::{
    ArtifactSet, Bytes, Code, ExamResult, Examination, Key, Limits, Outcome, Refusal,
    examine::invalid, tool_report::Observations,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    report: Bytes,
    target: String,
    features: BTreeSet<String>,
    items: Vec<Item>,
    baseline: Vec<Site>,
    suppressions: Vec<Suppression>,
    classes: Bytes,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::struct_field_names,
    reason = "J-INTERFACE: item is the field name in the lint context record."
)]
struct Item {
    package: String,
    source: Bytes,
    item: String,
    start: usize,
    end: usize,
    targets: BTreeSet<String>,
    features: BTreeSet<String>,
}
#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq, Debug, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Site {
    lint: String,
    package: String,
    file: Key,
    item: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Suppression {
    source: Bytes,
    start: usize,
    end: usize,
    class: Option<String>,
}
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
pub(super) fn compare(
    context: &Bytes,
    obs: &Observations,
    invocation: Option<(&critx_protocol::Run, &critx_protocol::Selection, bool)>,
    set: &ArtifactSet<'_>,
    l: &Limits,
    out: &mut Examination,
) -> ExamResult<()> {
    let mut c: Context = serde_json::from_value(critx_wire::parse_bounded_json(
        set.bind_bytes(context)?,
        l.json,
    )?)
    .map_err(|_| invalid("/lint_context"))?;
    if c.report != obs.raw {
        return Err(Refusal::new(
            Code::BindingMismatch,
            Some(context.key.clone()),
            "/report",
        ));
    }
    let scope = if let Some((run, sel, whole)) = invocation {
        if run.target != c.target
            || sel.features.iter().collect::<BTreeSet<_>>() != c.features.iter().collect()
        {
            return Err(invalid("/lint_context/selection"));
        }
        sel.scan_subjects
            .as_ref()
            .filter(|_| whole && obs.runs.len() == 1 && sel.features.is_empty())
    } else {
        None
    };
    let (ranges, items) = index_items(&c.items, set)?;
    let evidence = || vec![context.clone(), obs.raw.clone()];
    let baseline: BTreeSet<_> = std::mem::take(&mut c.baseline).into_iter().collect();
    let (observed, covered, omitted) = observations(obs, scope, &ranges, context, out)?;
    for site in observed.union(&baseline) {
        let item = items.get(&(&site.package, &site.file, &site.item));
        let seen = observed.contains(site);
        let listed = baseline.contains(site);
        let completed = item.is_some_and(|i| {
            covered.contains(i.source.key.as_str())
                && !omitted.contains(i.source.key.as_str())
                && i.targets.contains(&c.target)
                && i.features == c.features
        });
        let (status, reason) = match (seen, listed, completed) {
            (true, true, _) => (Outcome::Pass, "listed"),
            (true, false, _) => (Outcome::Fail, "new"),
            (false, true, true) => (Outcome::Fail, "fixed_but_listed"),
            _ => (Outcome::Unknown, "unexamined"),
        };
        out.row(
            "lint-site",
            &serde_json::json!(site).to_string(),
            status,
            reason,
            evidence(),
        );
    }
    suppressions(&c, set, l, context, out)?;
    out.options
        .insert("lint_context".into(), serde_json::json!(context));
    Ok(())
}

fn suppressions(
    c: &Context,
    set: &ArtifactSet<'_>,
    l: &Limits,
    context: &Bytes,
    out: &mut Examination,
) -> ExamResult<()> {
    let classes = critx_wire::parse_bounded_json(set.bind_bytes(&c.classes)?, l.json)?;
    let classes: BTreeSet<_> = classes
        .get("classes")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| invalid("/classes"))?
        .iter()
        .map(|v| {
            v.get("id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| invalid("/classes/id"))
        })
        .collect::<ExamResult<_>>()?;
    for s in &c.suppressions {
        let slice = set
            .bind_bytes(&s.source)?
            .get(s.start..s.end)
            .and_then(|s| std::str::from_utf8(s).ok())
            .ok_or_else(|| invalid("/suppressions/range"))?;
        if !slice.starts_with("#[expect(") || !slice.ends_with(")]") {
            return Err(invalid("/suppressions/range"));
        }
        let classified = s.class.as_deref().is_some_and(|id| {
            classes.contains(id)
                && slice
                    .split(',')
                    .skip(1)
                    .find_map(|arg| {
                        arg.trim_start()
                            .strip_prefix("reason")?
                            .trim_start()
                            .strip_prefix('=')
                    })
                    .and_then(|v| v.trim_start().strip_prefix('"'))
                    .is_some_and(|reason| {
                        reason
                            .strip_prefix(id)
                            .is_some_and(|suffix| suffix.starts_with([':', ' ']))
                    })
        });
        out.row(
            "suppression-class",
            &format!("{}:{}", s.source.key, s.start),
            if classified {
                Outcome::Pass
            } else {
                Outcome::Fail
            },
            if classified {
                "declared_class"
            } else {
                "unclassified"
            },
            vec![s.source.clone(), c.classes.clone(), context.clone()],
        );
    }
    Ok(())
}

type Ranges<'a> = BTreeMap<(&'a str, &'a str), BTreeMap<usize, &'a Item>>;
type Items<'a> = BTreeMap<(&'a String, &'a Key, &'a String), &'a Item>;
fn index_items<'a>(
    listed: &'a [Item],
    set: &ArtifactSet<'_>,
) -> ExamResult<(Ranges<'a>, Items<'a>)> {
    let mut ranges = BTreeMap::<(&str, &str), BTreeMap<usize, &Item>>::new();
    let mut items = BTreeMap::new();
    for i in listed {
        let body = set.bind_bytes(&i.source)?;
        if i.start >= i.end
            || i.end > body.len()
            || items
                .insert((&i.package, &i.source.key, &i.item), i)
                .is_some()
        {
            return Err(invalid("/items"));
        }
        let by_start = ranges
            .entry((&i.package, i.source.key.as_str()))
            .or_default();
        if by_start
            .range(..i.end)
            .next_back()
            .is_some_and(|(_, other)| other.end > i.start)
        {
            return Err(invalid("/items/range"));
        }
        by_start.insert(i.start, i);
    }
    Ok((ranges, items))
}

type Observed<'a> = (BTreeSet<Site>, BTreeSet<&'a str>, BTreeSet<&'a str>);
fn observations<'a>(
    obs: &'a Observations,
    scope: Option<&'a Vec<Key>>,
    ranges: &Ranges<'_>,
    context: &Bytes,
    out: &mut Examination,
) -> ExamResult<Observed<'a>> {
    let mut observed = BTreeSet::new();
    let mut covered = BTreeSet::new();
    let mut omitted = BTreeSet::new();
    let evidence = || vec![context.clone(), obs.raw.clone()];
    for run in &obs.runs {
        if run.completion == Some(true) {
            if let Some(done) = &run.completed_subjects {
                covered.extend(done.iter().map(String::as_str));
            } else if let Some(keys) = scope {
                covered.extend(keys.iter().map(Key::as_str));
            }
        }
        omitted.extend(run.omissions.iter().map(String::as_str));
        for row in &run.rows {
            let pkg = row
                .source
                .pointer("/fields/target/value")
                .and_then(|v| v.as_str());
            let lint = row.id.last().ok_or_else(|| invalid("/fields/rule"))?;
            let sites = row
                .locations
                .as_array()
                .ok_or_else(|| invalid("/locations"))?;
            if sites.is_empty() {
                out.row(
                    "lint-site",
                    lint,
                    Outcome::Unknown,
                    "no_primary_location",
                    evidence(),
                );
            }
            for site in sites {
                let item = (|| {
                    let file = site.pointer("/file/value")?.as_str()?;
                    let start =
                        usize::try_from(site.pointer("/byte_start/value")?.as_u64()?).ok()?;
                    let end = usize::try_from(site.pointer("/byte_end/value")?.as_u64()?).ok()?;
                    let i = ranges.get(&(pkg?, file))?.range(..=start).next_back()?.1;
                    (end <= i.end).then_some(*i)
                })();
                if let Some(i) = item {
                    observed.insert(Site {
                        lint: lint.clone(),
                        package: i.package.clone(),
                        file: i.source.key.clone(),
                        item: i.item.clone(),
                    });
                } else {
                    out.row(
                        "lint-site",
                        lint,
                        Outcome::Unknown,
                        "unresolved_primary_span",
                        evidence(),
                    );
                }
            }
        }
    }
    Ok((observed, covered, omitted))
}
