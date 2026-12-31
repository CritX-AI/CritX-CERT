//! Compose locally examined cases without identifying equal node IDs across cases.
use super::{BTreeMap, BTreeSet, Bytes, Case, Examination, Outcome, Value};
use crate::{ExamResult, examine::invalid, gsn::Focus};

mod focus;

// The empty namespace is reserved for a standalone case, never a descriptor ID.
pub(super) fn name(case: &str, id: &str) -> String {
    if case.is_empty() {
        id.to_owned()
    } else {
        format!("{case}:{id}")
    }
}

// Only structurally admitted /2 documents reach this projection.
fn field<'a>(value: &'a Value, path: &str) -> &'a str {
    value
        .pointer(path)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn items<'a>(doc: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    doc.pointer(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

type Edges<'a> = BTreeMap<&'a str, Vec<&'a str>>;

// Kahn's algorithm, leaves first. Shared children are evaluated once. A cycle
// and its dependents stay out of the order and can never acquire support.
fn order<'a>(edges: &Edges<'a>) -> Vec<&'a str> {
    let mut parents = Edges::new();
    let mut remaining = BTreeMap::new();
    let mut ready = Vec::new();
    for (&id, children) in edges {
        remaining.insert(id, children.len());
        if children.is_empty() {
            ready.push(id);
        }
        for child in children {
            parents.entry(child).or_default().push(id);
        }
    }
    let mut result = Vec::with_capacity(edges.len());
    while let Some(id) = ready.pop() {
        result.push(id);
        for parent in parents.get(id).into_iter().flatten() {
            if let Some(count) = remaining.get_mut(parent) {
                *count -= 1;
                if *count == 0 {
                    ready.push(parent);
                }
            }
        }
    }
    result
}

struct Graph<'a> {
    id: &'a str,
    case: &'a Case,
    nodes: BTreeMap<&'a str, &'a Value>,
    external: BTreeMap<&'a str, (&'a str, &'a str)>,
    unresolved: BTreeSet<&'a str>,
}

fn references<'a>(
    graphs: &mut BTreeMap<&'a str, Graph<'a>>,
    cases: &BTreeMap<String, Case>,
    selected: &BTreeSet<String>,
    out: &mut Examination,
) -> (Edges<'a>, bool) {
    let mut edges = Edges::new();
    let goals: BTreeMap<_, BTreeSet<_>> = graphs
        .iter()
        .map(|(&id, graph)| {
            (
                id,
                graph
                    .nodes
                    .iter()
                    .filter(|(_, n)| field(n, "/kind") == "goal")
                    .map(|(&k, _)| k)
                    .collect(),
            )
        })
        .collect();
    let mut valid = true;
    for (&id, graph) in graphs {
        let declared: BTreeSet<_> = items(&graph.case.document, "/case/modules")
            .map(|m| field(m, "/id"))
            .collect();
        let children = edges.entry(id).or_default();
        for (&node, &(target, goal)) in &graph.external {
            let mut cited = vec![graph.case.binding.clone()];
            let destination = goals.get(target);
            if let Some(other) = cases.get(target) {
                children.push(target);
                cited.push(other.binding.clone());
            }
            let module = graph.nodes.get(node).and_then(|n| n.get("module"));
            let (outcome, reason) =
                if !declared.contains(target) || module.is_some_and(|m| m != target) {
                    (Outcome::Fail, "undeclared or inconsistent module")
                } else if !selected.contains(target) {
                    (Outcome::Fail, "case not selected")
                } else if let Some(other) = destination {
                    if other.contains(goal) {
                        (Outcome::Pass, "resolved")
                    } else {
                        (Outcome::Fail, "target is not a goal")
                    }
                } else {
                    (Outcome::Unknown, "case unavailable")
                };
            if outcome != Outcome::Pass {
                graph.unresolved.insert(node);
                valid = false;
            }
            out.row(
                "case-reference",
                &format!("{id}:{node}"),
                outcome,
                format!("{reason}: {target}:{goal}"),
                cited,
            );
        }
    }
    (edges, valid)
}

fn project(cases: &BTreeMap<String, Case>) -> BTreeMap<&str, Graph<'_>> {
    let mut graphs = BTreeMap::new();
    for (id, case) in cases {
        let mut nodes = BTreeMap::new();
        let mut external = BTreeMap::new();
        for node in items(&case.document, "/nodes") {
            let name = field(node, "/id");
            nodes.insert(name, node);
            if let Some(away) = node.get("away") {
                let target = field(away, "/module");
                let goal = away
                    .get("goal")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        cases
                            .get(target)
                            .map(|other| field(&other.document, "/case/root_goal"))
                    })
                    .unwrap_or_default();
                external.insert(name, (target, goal));
            }
        }
        graphs.insert(
            id.as_str(),
            Graph {
                id,
                case,
                nodes,
                external,
                unresolved: BTreeSet::new(),
            },
        );
    }
    graphs
}

pub(super) fn single(case: Case, focus: Option<&Focus>, out: &mut Examination) -> ExamResult<bool> {
    let cases = BTreeMap::from([(String::new(), case)]);
    let graphs = project(&cases);
    let graph = graphs.get("").ok_or_else(|| invalid("/gsn"))?;
    let result = graph.evaluate(&BTreeMap::new(), out);
    let supported = graph.root_supported(&result);
    if let Some(focus) = focus {
        focus::record(focus, "", &graphs, &BTreeMap::from([("", result)]), out)?;
    }
    Ok(supported)
}

pub(super) fn evaluate(
    root: &str,
    descriptor: &Bytes,
    selected: &BTreeSet<String>,
    cases: &BTreeMap<String, Case>,
    focus: Option<&Focus>,
    out: &mut Examination,
) -> ExamResult<bool> {
    let mut graphs = project(cases);
    let (edges, mut valid) = references(&mut graphs, cases, selected, out);
    let sequence = order(&edges);
    if sequence.len() != graphs.len() {
        valid = false;
        for (id, graph) in &graphs {
            if !sequence.contains(id) {
                out.row(
                    "case-cycle",
                    id,
                    Outcome::Fail,
                    "in or dependent on a reference cycle",
                    vec![graph.case.binding.clone()],
                );
            }
        }
    }
    if selected.len() == cases.len() {
        let mut reached = BTreeSet::new();
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            if reached.insert(id) {
                stack.extend(edges.get(id).into_iter().flatten());
            }
        }
        for (id, case) in cases {
            if !reached.contains(id.as_str()) {
                valid = false;
                out.row(
                    "case-orphan",
                    id,
                    Outcome::Fail,
                    "not reachable from the selected root",
                    vec![descriptor.clone(), case.binding.clone()],
                );
            }
        }
    } else {
        valid = false;
    }
    out.row(
        "case-graph",
        root,
        if valid {
            Outcome::Pass
        } else if selected.len() == cases.len() {
            Outcome::Fail
        } else {
            Outcome::Unknown
        },
        if valid {
            "closed reachable DAG"
        } else {
            "closure not established"
        },
        vec![descriptor.clone()],
    );
    let mut results = BTreeMap::new();
    for id in sequence {
        if let Some(graph) = graphs.get(id) {
            let result = graph.evaluate(&results, out);
            results.insert(id, result);
        }
    }
    let complete = valid && out.complete();
    out.row(
        "completeness",
        root,
        verdict(complete),
        if complete {
            "all selected arguments supported"
        } else {
            "unmet set obligations"
        },
        vec![descriptor.clone()],
    );
    if let Some(focus) = focus {
        if !selected.contains(focus.owner()) {
            return Err(invalid("/gsn"));
        }
        if valid {
            focus::record(focus, root, &graphs, &results, out)?;
        } else {
            focus.unexamined(out, "case graph not established");
        }
    }
    Ok(valid
        && graphs
            .get(root)
            .zip(results.get(root))
            .is_some_and(|(graph, result)| graph.root_supported(result)))
}

fn verdict(ok: bool) -> Outcome {
    if ok { Outcome::Pass } else { Outcome::Unknown }
}

#[derive(Default, Clone, Copy)]
struct Support {
    stands: bool,
    observed: bool,
    formal: bool,
}

#[derive(Default)]
struct ResultSet<'a> {
    complete: bool,
    support: BTreeMap<&'a str, Support>,
    blocked: BTreeSet<&'a str>,
    gaps: BTreeMap<&'a str, &'static str>,
}

impl<'a> Graph<'a> {
    fn root_supported(&self, result: &ResultSet<'_>) -> bool {
        let root = field(&self.case.document, "/case/root_goal");
        result
            .support
            .get(root)
            .is_some_and(|support| support.stands)
    }

    fn row(&self, out: &mut Examination, criterion: &str, node: &str, ok: bool, why: &str) {
        out.row(
            criterion,
            &name(self.id, node),
            verdict(ok),
            why,
            vec![self.case.binding.clone()],
        );
    }

    fn dependencies(
        &self,
        defeated: &BTreeSet<&str>,
        out: &mut Examination,
    ) -> (Edges<'a>, Edges<'a>, BTreeSet<&'a str>) {
        let local = &self.case.local;
        let mut blocked = BTreeSet::new();
        for challenge in &local.challenges {
            let open = challenge.status == "open";
            if open {
                blocked.insert(challenge.to.as_str());
            }
            self.row(
                out,
                "challenge",
                &challenge.id,
                !open,
                &format!(
                    "{}: {} challenges {}",
                    challenge.status, challenge.from, challenge.to
                ),
            );
        }
        for target in local.defeated.elements.iter().chain(&local.defeated.links) {
            blocked.insert(target.as_str());
        }
        for binding in local.bindings.iter().chain(&local.citations) {
            if binding.status != "matched" {
                blocked.insert(binding.solution.as_str());
            }
        }
        let mut deps: Edges<'_> = self.nodes.keys().map(|&name| (name, Vec::new())).collect();
        let mut support = Edges::new();
        for link in items(&self.case.document, "/links") {
            let kind = field(link, "/kind");
            if kind == "challenges" {
                continue;
            }
            let (from, to, name) = (field(link, "/from"), field(link, "/to"), field(link, "/id"));
            deps.entry(from).or_default().push(to);
            if kind == "supported_by" {
                support.entry(from).or_default().push(to);
            }
            if blocked.contains(name) {
                blocked.insert(from);
                self.row(
                    out,
                    "dependency",
                    name,
                    false,
                    &format!("{from} depends on challenged or defeated link to {to}"),
                );
            } else if defeated.contains(to) {
                self.row(
                    out,
                    "dependency",
                    name,
                    false,
                    &format!("{from} depends on defeated element {to}"),
                );
            }
        }
        for point in &local.claim_points {
            deps.entry(&point.subject)
                .or_default()
                .push(&point.confidence);
        }
        (deps, support, blocked)
    }

    fn evaluate(
        &self,
        results: &BTreeMap<&str, ResultSet<'_>>,
        out: &mut Examination,
    ) -> ResultSet<'a> {
        let id = self.id;
        let local = &self.case.local;
        let start = out.obligations.len();
        let defeated: BTreeSet<_> = local.defeated.elements.iter().map(String::as_str).collect();
        let (deps, support, blocked) = self.dependencies(&defeated, out);
        let mut result = ResultSet {
            blocked,
            gaps: local
                .unsupported_goals
                .iter()
                .map(|g| (g.goal.as_str(), g.reason))
                .collect(),
            ..ResultSet::default()
        };
        let sequence = order(&deps);
        if sequence.len() != deps.len() {
            out.row(
                "confidence-cycle",
                local.case_id.as_deref().unwrap_or(id),
                Outcome::Fail,
                "circular confidence dependency",
                vec![self.case.binding.clone()],
            );
        }
        for name in sequence {
            let Some(node) = self.nodes.get(name) else {
                continue;
            };
            let mut value = self.source(name, node, results, defeated.contains(name), out);
            value.stands &= !result.blocked.contains(name)
                && deps
                    .get(name)
                    .into_iter()
                    .flatten()
                    .all(|child| result.support.get(child).is_some_and(|s| s.stands));
            for child in support.get(name).into_iter().flatten() {
                if let Some(s) = result.support.get(child) {
                    value.observed |= s.observed;
                    value.formal |= s.formal;
                }
            }
            if field(node, "/kind") == "goal" {
                let compatible = match field(node, "/claim_kind") {
                    "observed" => value.observed,
                    "formal" => value.formal,
                    _ => true,
                };
                let missing_kind = value.stands && !compatible;
                value.stands &= compatible && support.contains_key(name);
                if let Some(&reason) = result.gaps.get(name) {
                    value.stands = false;
                    // The standalone reader has already reported its local gaps.
                    if !id.is_empty() {
                        self.row(out, "unsupported-goal", name, false, reason);
                    }
                } else if !value.stands && !defeated.contains(name) {
                    let reason = if missing_kind {
                        "missing evidence of the claimed kind"
                    } else {
                        "dependency incomplete"
                    };
                    result.gaps.insert(name, reason);
                    self.row(out, "unsupported-goal", name, false, reason);
                }
            }
            result.support.insert(name, value);
        }
        self.claim_points(&result, out);
        if id.is_empty() {
            return result;
        }
        result.complete = local.complete()
            && out
                .obligations
                .iter()
                .skip(start)
                .all(|row| row.outcome == Outcome::Pass);
        out.row(
            "case-support",
            id,
            verdict(result.complete),
            if result.complete {
                "supported"
            } else {
                "incomplete"
            },
            vec![self.case.binding.clone()],
        );
        result
    }

    fn claim_points(&self, result: &ResultSet<'_>, out: &mut Examination) {
        for point in &self.case.local.claim_points {
            let ok = result
                .support
                .get(point.confidence.as_str())
                .is_some_and(|s| s.stands);
            self.row(
                out,
                "claim-point",
                &point.id,
                ok,
                &format!("{} requires {}", point.subject, point.confidence),
            );
        }
    }

    fn source(
        &self,
        name: &str,
        node: &Value,
        results: &BTreeMap<&str, ResultSet<'_>>,
        defeated: bool,
        out: &mut Examination,
    ) -> Support {
        let mut value = if self.id.is_empty() && self.external.contains_key(name) {
            self.row(
                out,
                "external-support",
                name,
                false,
                "not examined outside the single case",
            );
            Support::default()
        } else if let Some(&(target, goal)) = self.external.get(name) {
            let member = results.get(target);
            let mut support = member
                .and_then(|r| r.support.get(goal))
                .copied()
                .unwrap_or_default();
            support.stands &= member.is_some_and(|r| r.complete) && !self.unresolved.contains(name);
            self.row(
                out,
                "external-support",
                name,
                support.stands,
                &format!("requires {target}:{goal}"),
            );
            support
        } else {
            let kind = field(node, "/evidence/kind");
            Support {
                stands: true,
                observed: kind == "observed",
                formal: kind == "formal",
            }
        };
        let status = field(node, "/status");
        if status != "supported" || node.get("uninstantiated") == Some(&Value::Bool(true)) {
            value.stands = false;
            if !defeated {
                self.row(
                    out,
                    "open-element",
                    name,
                    false,
                    if status == "supported" {
                        "uninstantiated"
                    } else {
                        status
                    },
                );
            }
        }
        value
    }
}
