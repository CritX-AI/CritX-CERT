//! Cross-references and exact totals over `ReGen`'s schema-bounded trace model.
use super::{evidence_ok, unique};
use regen_formats::measure::trace::{Layer, Step, Terminal, Trace};
use std::collections::{BTreeMap, BTreeSet};

fn at<T>(items: &[T], index: u64) -> Option<&T> {
    items.get(usize::try_from(index).ok()?)
}

fn layer_ok(layer: &Layer) -> bool {
    let groups = &layer.groups;
    if layer.totals.listed != layer.elements.len() as u64
        || layer.totals.listed > layer.totals.elements
        || !unique(layer.elements.iter().map(|e| (&e.address, &e.role)))
        || !layer.elements.iter().all(|e| {
            e.group.is_none_or(|i| at(groups, i).is_some())
                && e.span
                    .is_none_or(|s| s.start <= s.end && s.end <= layer.artifact.bytes)
        })
    {
        return false;
    }
    // Parents need not be listed first. Mark each chain once; never recurse
    // to an input-selected depth or follow a cycle.
    let mut visited = vec![None; groups.len()];
    for (i, group) in groups.iter().enumerate() {
        if group.listed > group.elements
            || group.elements > layer.totals.elements
            || group
                .element
                .is_some_and(|e| at(&layer.elements, e).is_none())
        {
            return false;
        }
        let mut next = Some(i as u64);
        while let Some(index) = next {
            let Ok(index) = usize::try_from(index) else {
                return false;
            };
            let Some(mark) = visited.get_mut(index) else {
                return false;
            };
            if let Some(first) = mark {
                if *first == i {
                    return false;
                }
                break;
            }
            *mark = Some(i);
            next = groups.get(index).and_then(|g| g.parent);
        }
    }
    true
}

fn terminal_ok(t: &Terminal, layer: Option<&Layer>, ends: bool) -> Option<()> {
    if ends == matches!(t.state.as_str(), "generated" | "template" | "normalized") {
        return None;
    }
    match (t.element, t.group, &t.units) {
        (Some(i), None, None) => at(&layer?.elements, i).map(|_| ()),
        (None, Some(i), None) => at(&layer?.groups, i).map(|_| ()),
        (None, None, Some(_)) => Some(()),
        _ => None,
    }
}

// Schema bounds precede these sums: at most 8192 entries of at most
// 2^30 units per list, and at most 16 steps or layers per trace.
fn step_ok(step: &Step, layers: &BTreeMap<&str, &Layer>) -> Option<()> {
    let source = |index: Option<u64>| {
        layers
            .get(at(&step.sources, index.unwrap_or(0))?.as_str())
            .copied()
    };
    let primary = source(None)?;
    let target = match step.target.as_deref() {
        Some(id) if step.disposition == "completed" => Some(*layers.get(id)?),
        Some(_) => return None,
        None => None,
    };
    if !evidence_ok(&step.evidence) || !unique(step.sources.iter()) {
        return None;
    }
    for id in &step.sources {
        let layer = layers.get(id.as_str())?;
        if layer.role != "side_input" && target.is_some_and(|t| t.rank <= layer.rank) {
            return None;
        }
    }
    let mut counts = vec![0_u64; step.rules.len()];
    let mut follow = |rule: u64, mapped: bool, units: u64| {
        let index = usize::try_from(rule).ok()?;
        match (mapped, step.rules.get(index)?.effect.as_str()) {
            (true, "mapped") | (false, "excluded" | "refused") => (),
            _ => return None,
        }
        *counts.get_mut(index)? += units;
        Some(())
    };
    let mut carried = BTreeSet::new();
    for link in &step.links {
        at(&source(link.source)?.elements, link.from)?;
        at(&target?.elements, link.to)?;
        follow(link.rule, true, 1)?;
        if link.source.unwrap_or(0) == 0 {
            carried.insert(link.from);
        }
    }
    let mut links = step.links.len() as u64;
    let mut bundled = 0;
    for bundle in step.bundles.iter().flatten() {
        at(&source(bundle.source)?.groups, bundle.from_group)?;
        at(&target?.groups, bundle.to_group)?;
        follow(bundle.rule, true, bundle.count)?;
        links += bundle.count;
        if bundle.source.unwrap_or(0) == 0 {
            bundled += bundle.count;
        }
    }
    let (mut ended, mut started, mut ended_elements) = (0, 0, 0);
    for (ends, terminals) in [(true, &step.ends), (false, &step.starts)] {
        for t in terminals {
            let layer = if ends {
                Some(source(t.source)?)
            } else {
                target
            };
            terminal_ok(t, layer, ends)?;
            if let Some(rule) = t.rule {
                follow(rule, false, t.count)?;
            }
            if ends {
                ended += t.count;
                if t.source.unwrap_or(0) == 0 && t.units.is_none() {
                    ended_elements += t.count;
                }
            } else {
                started += t.count;
            }
        }
    }
    for (rule, count) in step.rules.iter().zip(counts) {
        if rule.effect != "silent" && rule.count != count {
            return None;
        }
        if let Some(site) = &rule.site {
            at(&layers.get(site.layer.as_str())?.elements, site.element)?;
        }
    }
    let t = step.totals;
    let listed = carried.len() as u64;
    (t.links == links
        && (listed..=listed + bundled).contains(&t.carried)
        && t.ended == ended
        && t.started == started
        && step.scope.measured + step.scope.outside == primary.totals.elements
        && step.scope.measured == t.carried + ended_elements)
        .then_some(())
}

pub(super) fn valid(trace: &Trace) -> bool {
    let layers: BTreeMap<_, _> = trace.layers.iter().map(|l| (l.id.as_str(), l)).collect();
    let listing = &trace.listing;
    layers.len() == trace.layers.len()
        && unique(trace.steps.iter().map(|s| &s.id))
        && trace.layers.iter().all(layer_ok)
        && trace.steps.iter().all(|s| step_ok(s, &layers).is_some())
        && listing.elements_listed == trace.layers.iter().map(|l| l.totals.listed).sum::<u64>()
        && listing.elements_total == trace.layers.iter().map(|l| l.totals.elements).sum::<u64>()
        && listing.links_listed
            == trace
                .steps
                .iter()
                .map(|s| s.links.len() as u64)
                .sum::<u64>()
        && listing.links_total == trace.steps.iter().map(|s| s.totals.links).sum::<u64>()
        && (listing.mode != "sampled" || listing.per_stratum.is_some())
        && (listing.mode != "complete"
            || (listing.elements_listed == listing.elements_total
                && listing.links_listed == listing.links_total))
}
