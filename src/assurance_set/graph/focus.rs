//! A slice of the examined graph, never a new interpretation of supplied originals.
use super::{
    BTreeMap, BTreeSet, ExamResult, Examination, Focus, Graph, ResultSet, Value, field, invalid,
    items, name,
};
use crate::assurance_case::Binding;
use serde_json::{Map, json};
use std::collections::VecDeque;

type Id<'a> = (&'a str, &'a str);
type Paths<'a> = BTreeMap<Id<'a>, BTreeSet<Id<'a>>>;

// Relationships are vertices too. A challenge is reached from its target, then
// leads to its source; this also handles objections to other objections.
#[derive(Default)]
struct Index<'a> {
    records: BTreeMap<Id<'a>, &'a Value>,
    needs: Paths<'a>,
    users: Paths<'a>,
    bindings: BTreeMap<Id<'a>, Vec<&'a Binding>>,
    challenges: BTreeMap<Id<'a>, &'static str>,
    defeated: BTreeSet<Id<'a>>,
}

impl<'a> Index<'a> {
    fn edge(&mut self, parent: Id<'a>, dependency: Id<'a>) {
        self.needs.entry(parent).or_default().insert(dependency);
        self.users.entry(dependency).or_default().insert(parent);
    }

    fn build(graphs: &BTreeMap<&'a str, Graph<'a>>) -> Self {
        let mut index = Self::default();
        for (&case, graph) in graphs {
            let local = &graph.case.local;
            for node in graph
                .nodes
                .values()
                .copied()
                .chain(items(&graph.case.document, "/links"))
            {
                let here = (case, field(node, "/id"));
                index.records.insert(here, node);
                if node.get("from").is_some() {
                    let from = (case, field(node, "/from"));
                    let to = (case, field(node, "/to"));
                    if field(node, "/kind") == "challenges" {
                        index.edge(to, here);
                        index.edge(here, from);
                    } else {
                        index.edge(from, here);
                        index.edge(here, to);
                    }
                }
            }
            for point in &local.claim_points {
                for target in &point.targets {
                    index.edge((case, target), (case, &point.confidence));
                }
            }
            for (&node, &(owner, goal)) in &graph.external {
                if let Some(other) = graphs.get(owner) {
                    index.edge((case, node), (owner, goal));
                    // Even an import of a non-root goal requires a complete member.
                    let root = field(&other.case.document, "/case/root_goal");
                    index
                        .users
                        .entry((owner, root))
                        .or_default()
                        .insert((case, node));
                }
            }
            for b in local.bindings.iter().chain(&local.citations) {
                index
                    .bindings
                    .entry((case, &b.solution))
                    .or_default()
                    .push(b);
            }
            for c in &local.challenges {
                index.challenges.insert((case, &c.id), c.status);
            }
            for id in local.defeated.elements.iter().chain(&local.defeated.links) {
                index.defeated.insert((case, id));
            }
        }
        index
    }

    // Include inherited context, confidence and objections along the path to
    // the root. Do not descend into every sibling argument of every ancestor.
    fn scope(&self, affected: &[Id<'a>], dependencies: &[Id<'a>]) -> Vec<Id<'a>> {
        let mut seeds = Vec::new();
        let mut path: BTreeSet<_> = affected.iter().copied().collect();
        for parent in affected {
            let below = self.needs.get(parent).into_iter().flatten();
            // Selecting a counterargument also exposes the disputed premises.
            let disputed = below
                .clone()
                .any(|id| path.contains(id) && self.challenges.contains_key(id));
            for child in below {
                let Some(&record) = self.records.get(child) else {
                    continue;
                };
                if disputed || field(record, "/kind") != "supported_by" {
                    seeds.push(*child);
                } else if let Some(point) = record.get("claim_point") {
                    // A span also applies when we reached the Goal via context.
                    // Follow its confidence argument, not the sibling premise.
                    seeds.push((child.0, field(point, "/confidence")));
                }
            }
        }
        path.extend(dependencies);
        walk(&self.needs, seeds, path)
    }

    fn describe(
        &mut self,
        key: Id<'a>,
        graph: &Graph<'_>,
        result: &ResultSet<'_>,
    ) -> ExamResult<Value> {
        let (case, id) = key;
        let original = self.records.get(&key).ok_or_else(|| invalid("/gsn"))?;
        let mut row: Map<_, _> = original
            .as_object()
            .ok_or_else(|| invalid("/gsn"))?
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "id" | "cites"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for attr in ["from", "to"] {
            if let Some(value) = row.get_mut(attr).filter(|_| !case.is_empty()) {
                *value = name(case, value.as_str().unwrap_or_default()).into();
            }
        }
        if let Some(point) = row.get_mut("claim_point").filter(|_| !case.is_empty()) {
            for attr in ["id", "confidence"] {
                if let Some(value) = point.get_mut(attr) {
                    *value = name(case, value.as_str().unwrap_or_default()).into();
                }
            }
        }
        if let Some(&(owner, goal)) = graph.external.get(id).filter(|_| !case.is_empty()) {
            row.insert("reference".into(), name(owner, goal).into());
            row.insert("requires_complete_case".into(), owner.into());
        }
        if let Some(status) = self.challenges.get(&key) {
            row.insert("challenge_status".into(), (*status).into());
        } else {
            let state = if case.is_empty() && graph.external.contains_key(id) {
                row.insert("gap".into(), "external argument not examined".into());
                "unexamined"
            } else if let Some(stands) = standing(original, result) {
                if let Some(gap) = result.gaps.get(id) {
                    row.insert("gap".into(), (*gap).into());
                }
                if stands { "available" } else { "unavailable" }
            } else {
                row.insert("gap".into(), "in or dependent on a confidence cycle".into());
                "unexamined"
            };
            row.insert("structural_support".into(), state.into());
        }
        if original.get("defeated").is_some() {
            row.insert(
                "effective_defeat".into(),
                self.defeated.contains(&key).into(),
            );
        }
        if let Some(mut bindings) = self.bindings.remove(&key) {
            bindings.sort_unstable_by_key(|b| (&b.path, &b.declared_sha256));
            row.insert("bindings".into(), bindings.into_iter().map(|b| json!({
                "path": b.path, "key": b.key, "status": b.status,
                "declared_sha256": b.declared_sha256, "observed_sha256": b.observed_sha256
            })).collect());
        }
        Ok(Value::Object(row))
    }
}

// A support/context relationship contributes its target and any confidence
// prerequisite. It does not assert that the other premises of its parent stand.
fn standing(item: &Value, result: &ResultSet<'_>) -> Option<bool> {
    let id = field(item, "/id");
    if let Some(to) = item.get("to").and_then(Value::as_str) {
        let mut stands = result.support.get(to)?.stands && !result.blocked.contains(id);
        if let Some(point) = item.get("claim_point") {
            stands &= result.support.get(field(point, "/confidence"))?.stands;
        }
        Some(stands)
    } else {
        Some(result.support.get(id)?.stands)
    }
}

// Each walk visits a vertex once and enqueues each edge at most once. Sorted
// adjacency gives deterministic breadth-first paths without enumerating paths.
fn walk<'a>(edges: &Paths<'a>, seeds: Vec<Id<'a>>, mut seen: BTreeSet<Id<'a>>) -> Vec<Id<'a>> {
    let mut queue = VecDeque::from(seeds);
    let mut order = Vec::new();
    while let Some(key) = queue.pop_front() {
        if seen.insert(key) {
            order.push(key);
            queue.extend(edges.get(&key).into_iter().flatten());
        }
    }
    order
}

pub(super) fn record(
    focus: &Focus,
    root: &str,
    graphs: &BTreeMap<&str, Graph<'_>>,
    results: &BTreeMap<&str, ResultSet<'_>>,
    out: &mut Examination,
) -> ExamResult<()> {
    let mut index = Index::build(graphs);
    let selected = (focus.owner(), focus.id.as_str());
    if !index.records.contains_key(&selected) {
        return Err(invalid("/gsn"));
    }
    let dependencies = walk(&index.needs, vec![selected], BTreeSet::new());
    let affected = walk(&index.users, vec![selected], BTreeSet::new());
    let related = index.scope(&affected, &dependencies);
    let mut records = Map::new();
    let included: BTreeSet<_> = dependencies
        .iter()
        .chain(&affected)
        .chain(&related)
        .copied()
        .collect();
    for key @ (case, id) in included {
        let graph = graphs.get(case).ok_or_else(|| invalid("/gsn"))?;
        let result = results.get(case).ok_or_else(|| invalid("/gsn"))?;
        records.insert(name(case, id), index.describe(key, graph, result)?);
    }
    let case = |id: &str| {
        graphs
            .get(id)
            .map(|g| &g.case.document)
            .ok_or_else(|| invalid("/gsn"))
    };
    let names = |path: &[Id<'_>]| {
        path.iter()
            .skip(1)
            .map(|&(c, id)| name(c, id))
            .collect::<Vec<_>>()
    };
    let mut report = json!({
        "status":"examined", "selector":name(selected.0, selected.1), "reader":focus.reader(),
        "case":field(case(selected.0)?, "/case/id"),
        "root":name(root, field(case(root)?, "/case/root_goal")),
        "dependencies":names(&dependencies), "affected":names(&affected),
    });
    if let Some(object) = report.as_object_mut() {
        object.insert("items".into(), Value::Object(records));
    }
    out.options.insert("gsn".into(), report);
    Ok(())
}
