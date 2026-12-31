//! Bounded, fail-closed reader for Open Test Reporting event-based XML (`otr@1`).
//! Enforces closed-history tree invariants before evaluating test outcomes.
use crate::{
    Code, ExamResult, Examination, Limits, Outcome, RecordRef, Refusal, examine::invalid, raw,
};
use quick_xml::{
    Reader,
    events::{BytesStart, Event},
};
use serde_json::json;
use std::collections::BTreeMap;

pub(crate) const FORMAT: &str = "otr@1";
const OTR_EVENTS_NS_PREFIX: &str = "https://schemas.opentest4j.org/reporting/events/";

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResultStatus {
    Successful,
    Failed,
    Aborted,
    Skipped,
}

impl ResultStatus {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "SUCCESSFUL" => Some(Self::Successful),
            "FAILED" => Some(Self::Failed),
            "ABORTED" => Some(Self::Aborted),
            "SKIPPED" => Some(Self::Skipped),
            _ => None,
        }
    }

    const fn outcome(self) -> (Outcome, &'static str) {
        match self {
            Self::Successful => (Outcome::Pass, "successful"),
            Self::Failed => (Outcome::Fail, "failed"),
            Self::Aborted => (Outcome::Unknown, "aborted"),
            Self::Skipped => (Outcome::Unknown, "skipped"),
        }
    }
}

struct Node {
    name: String,
    parent_id: Option<String>,
    depth: usize,
    has_children: bool,
    status: Option<ResultStatus>,
}

struct ActiveFinish {
    id: String,
    status: Option<ResultStatus>,
}

struct Frame {
    local: String,
}

struct StartAttrs {
    id: Option<String>,
    parent_id: Option<String>,
    name: Option<String>,
    time: Option<String>,
    status: Option<String>,
    xmlns_default: Option<String>,
    xmlns_prefix: Option<String>,
}

fn split_qname(tag: &str) -> Option<(Option<&str>, &str)> {
    match tag.split_once(':') {
        None if !tag.is_empty() => Some((None, tag)),
        Some((prefix, local))
            if !prefix.is_empty() && !local.is_empty() && !local.contains(':') =>
        {
            Some((Some(prefix), local))
        }
        _ => None,
    }
}

#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: malformed attributes share the start element's XML offset."
)]
fn read_attrs(
    start: &BytesStart<'_>,
    root_prefix: Option<&str>,
    nodes_budget: &mut usize,
    limits: &Limits,
    at: usize,
) -> ExamResult<StartAttrs> {
    let err = || invalid(&format!("/xml/{at}"));
    let limit = || Refusal::new(Code::Limit, None, format!("/xml/{at}"));
    let mut seen = [b"".as_slice(); 64];
    let mut out = StartAttrs {
        id: None,
        parent_id: None,
        name: None,
        time: None,
        status: None,
        xmlns_default: None,
        xmlns_prefix: None,
    };
    let expected_xmlns = root_prefix.map(|p| format!("xmlns:{p}"));
    for (i, attr) in start.attributes().with_checks(false).enumerate() {
        *nodes_budget = nodes_budget.checked_sub(1).ok_or_else(limit)?;
        let attr = attr.map_err(|_| err())?;
        if i >= seen.len() || attr.value.len() > limits.json.max_string_bytes {
            return Err(limit());
        }
        let raw_val = std::str::from_utf8(&attr.value).map_err(|_| err())?;
        let value = quick_xml::escape::unescape(raw_val).map_err(|_| err())?;
        let key = attr.key.0;
        let (previous, remaining) = seen.split_at_mut(i);
        if previous.contains(&key) {
            return Err(err());
        }
        *remaining.first_mut().ok_or_else(limit)? = key;
        match key {
            b"id" => out.id = Some(value.into_owned()),
            b"parentId" => out.parent_id = Some(value.into_owned()),
            b"name" => out.name = Some(value.into_owned()),
            b"time" => out.time = Some(value.into_owned()),
            b"status" => out.status = Some(value.into_owned()),
            b"xmlns" => out.xmlns_default = Some(value.into_owned()),
            _ if expected_xmlns.as_deref().map(str::as_bytes) == Some(key) => {
                out.xmlns_prefix = Some(value.into_owned());
            }
            _ => (),
        }
    }
    Ok(out)
}

fn require_non_blank(value: Option<String>, pointer: &str) -> ExamResult<String> {
    value
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| invalid(pointer))
}

struct ParserState {
    root_seen: bool,
    root_prefix: Option<String>,
    stack: Vec<Frame>,
    nodes: BTreeMap<String, Node>,
    order: Vec<String>,
    active_finish: Option<ActiveFinish>,
}

impl ParserState {
    fn new() -> Self {
        Self {
            root_seen: false,
            root_prefix: None,
            stack: Vec::new(),
            nodes: BTreeMap::new(),
            order: Vec::new(),
            active_finish: None,
        }
    }

    fn handle_start(
        &mut self,
        start: &BytesStart<'_>,
        at: usize,
        nodes_budget: &mut usize,
        limits: &Limits,
    ) -> ExamResult<()> {
        let err = || invalid(&format!("/xml/{at}"));
        let limit = || Refusal::new(Code::Limit, None, format!("/xml/{at}"));
        if self.stack.len() >= limits.json.max_depth {
            return Err(limit());
        }
        let qname = start.name();
        let tag = std::str::from_utf8(qname.as_ref()).map_err(|_utf8| err())?;
        let (prefix, local) = split_qname(tag).ok_or_else(err)?;
        let depth = self.stack.len();
        if depth == 0 {
            if self.root_seen || local != "events" {
                return Err(err());
            }
            let attrs = read_attrs(start, prefix, nodes_budget, limits, at)?;
            if let Some(p) = prefix {
                if !attrs
                    .xmlns_prefix
                    .as_deref()
                    .is_some_and(|ns| ns.starts_with(OTR_EVENTS_NS_PREFIX))
                {
                    return Err(err());
                }
                self.root_prefix = Some(p.to_owned());
            } else if let Some(ns) = attrs.xmlns_default.as_deref()
                && !ns.starts_with(OTR_EVENTS_NS_PREFIX)
            {
                return Err(err());
            }
            self.root_seen = true;
            self.stack.push(Frame {
                local: local.to_owned(),
            });
            return Ok(());
        }
        let attrs = read_attrs(start, None, nodes_budget, limits, at)?;
        if depth == 1 {
            let prefix_matches = prefix == self.root_prefix.as_deref() || prefix.is_none();
            match local {
                "started" if prefix_matches => {
                    self.record_started(attrs, at, limits)?;
                }
                "finished" if prefix_matches => {
                    self.record_finished_start(attrs, at)?;
                }
                "infrastructure" | "reported" => (),
                _ => return Err(err()),
            }
        } else {
            if matches!(local, "started" | "finished") {
                return Err(err());
            }
            if depth == 2
                && self
                    .stack
                    .last()
                    .is_some_and(|frame| frame.local == "finished")
                && local == "result"
            {
                let active = self.active_finish.as_mut().ok_or_else(err)?;
                if active.status.is_some() {
                    return Err(invalid(&format!("/xml/{at}/result")));
                }
                let raw_status = attrs
                    .status
                    .as_deref()
                    .ok_or_else(|| invalid(&format!("/xml/{at}/result/status")))?;
                let parsed = ResultStatus::parse(raw_status)
                    .ok_or_else(|| invalid(&format!("/xml/{at}/result/status")))?;
                active.status = Some(parsed);
            }
        }
        self.stack.push(Frame {
            local: local.to_owned(),
        });
        Ok(())
    }

    fn record_started(&mut self, attrs: StartAttrs, at: usize, limits: &Limits) -> ExamResult<()> {
        if self.nodes.len() >= limits.json.max_container_entries {
            return Err(Refusal::new(Code::Limit, None, format!("/xml/{at}")));
        }
        let id = require_non_blank(attrs.id, &format!("/xml/{at}/started/id"))?;
        let name = require_non_blank(attrs.name, &format!("/xml/{at}/started/name"))?;
        if attrs.time.as_deref().is_some_and(|t| t.trim().is_empty()) {
            return Err(invalid(&format!("/xml/{at}/started/time")));
        }
        if self.nodes.contains_key(&id) {
            return Err(invalid(&format!("/xml/{at}/started/id")));
        }
        let (parent_id, depth) = if let Some(raw_parent) = attrs.parent_id {
            if raw_parent.trim().is_empty() || raw_parent == id {
                return Err(invalid(&format!("/xml/{at}/started/parentId")));
            }
            let parent = self
                .nodes
                .get_mut(&raw_parent)
                .ok_or_else(|| invalid(&format!("/xml/{at}/started/parentId")))?;
            let next_depth = parent.depth + 1;
            if next_depth >= limits.json.max_depth {
                return Err(Refusal::new(Code::Limit, None, format!("/xml/{at}")));
            }
            parent.has_children = true;
            (Some(raw_parent), next_depth)
        } else {
            (None, 0)
        };
        self.order.push(id.clone());
        self.nodes.insert(
            id,
            Node {
                name,
                parent_id,
                depth,
                has_children: false,
                status: None,
            },
        );
        Ok(())
    }

    fn record_finished_start(&mut self, attrs: StartAttrs, at: usize) -> ExamResult<()> {
        let id = require_non_blank(attrs.id, &format!("/xml/{at}/finished/id"))?;
        if attrs.time.as_deref().is_some_and(|t| t.trim().is_empty()) {
            return Err(invalid(&format!("/xml/{at}/finished/time")));
        }
        let node = self
            .nodes
            .get(&id)
            .ok_or_else(|| invalid(&format!("/xml/{at}/finished/id")))?;
        if node.status.is_some() {
            return Err(invalid(&format!("/xml/{at}/finished/duplicate")));
        }
        self.active_finish = Some(ActiveFinish { id, status: None });
        Ok(())
    }

    fn handle_end(&mut self, at: usize) -> ExamResult<()> {
        let err = || invalid(&format!("/xml/{at}"));
        let frame = self.stack.pop().ok_or_else(err)?;
        if self.stack.len() == 1 && frame.local == "finished" {
            let active = self.active_finish.take().ok_or_else(err)?;
            let status = active
                .status
                .ok_or_else(|| invalid(&format!("/xml/{at}/finished/result")))?;
            let node = self.nodes.get_mut(&active.id).ok_or_else(err)?;
            node.status = Some(status);
        }
        Ok(())
    }
}

#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
fn parse(body: &[u8], limits: &Limits) -> ExamResult<ParserState> {
    if body.len() > limits.json.max_bytes {
        return Err(Refusal::new(Code::Limit, None, "/xml/bytes"));
    }
    std::str::from_utf8(body).map_err(|_| invalid("/xml/encoding"))?;
    let mut xml = Reader::from_reader(body);
    xml.config_mut().expand_empty_elements = true;
    let mut state = ParserState::new();
    let mut declared = false;
    let mut nodes_budget = limits.json.max_nodes;
    loop {
        let at = usize::try_from(xml.buffer_position()).map_err(|_| invalid("/xml/offset"))?;
        let err = || invalid(&format!("/xml/{at}"));
        let limit = || Refusal::new(Code::Limit, None, format!("/xml/{at}"));
        nodes_budget = nodes_budget.checked_sub(1).ok_or_else(limit)?;
        match xml.read_event().map_err(|_| err())? {
            Event::Eof if state.root_seen && state.stack.is_empty() => break,
            Event::Eof | Event::DocType(_) | Event::PI(_) => return Err(err()),
            Event::Decl(d) => {
                if state.root_seen
                    || declared
                    || d.encoding()
                        .is_some_and(|e| !e.is_ok_and(|v| v.eq_ignore_ascii_case(b"utf-8")))
                {
                    return Err(err());
                }
                declared = true;
            }
            Event::CData(_) if state.stack.is_empty() => return Err(err()),
            Event::Text(t) if state.stack.is_empty() && !t.iter().all(u8::is_ascii_whitespace) => {
                return Err(err());
            }
            Event::GeneralRef(r) => {
                if state.stack.is_empty()
                    || !(r.resolve_char_ref().map_err(|_| err())?.is_some()
                        || matches!(&*r, b"amp" | b"lt" | b"gt" | b"apos" | b"quot"))
                {
                    return Err(err());
                }
            }
            Event::Start(s) => state.handle_start(&s, at, &mut nodes_budget, limits)?,
            Event::End(_) => state.handle_end(at)?,
            _ => (),
        }
    }
    crate::tool_report::check_xml(body, limits)?;
    Ok(state)
}

fn node_path(
    nodes: &BTreeMap<String, Node>,
    id: &str,
    max_depth: usize,
) -> ExamResult<Vec<String>> {
    let mut parts = Vec::new();
    let mut cursor = Some(id);
    while let Some(current_id) = cursor {
        if parts.len() > max_depth {
            return Err(invalid("/otr/cycle"));
        }
        let node = nodes
            .get(current_id)
            .ok_or_else(|| invalid("/otr/parent"))?;
        parts.push(node.name.clone());
        cursor = node.parent_id.as_deref();
    }
    parts.reverse();
    Ok(parts)
}

pub(super) fn examine(
    r: &RecordRef,
    body: &[u8],
    limits: &Limits,
    out: &mut Examination,
) -> ExamResult<()> {
    let state = parse(body, limits)?;
    for id in &state.order {
        if state.nodes.get(id).and_then(|n| n.status).is_none() {
            return Err(invalid("/otr/unclosed_started"));
        }
    }
    out.reader("critx-cert");
    let subject = raw(r);
    let mut leaf_count = 0usize;
    let mut successful = 0usize;
    let mut failed = 0usize;
    let mut aborted = 0usize;
    let mut skipped = 0usize;
    let mut any_failed = false;
    let mut any_incomplete = false;
    let mut text_left = limits.json.max_bytes;
    for id in &state.order {
        let node = state.nodes.get(id).ok_or_else(|| invalid("/otr/node"))?;
        let status = node
            .status
            .ok_or_else(|| invalid("/otr/unclosed_started"))?;
        let (outcome, reason) = status.outcome();
        let path = node_path(&state.nodes, id, limits.json.max_depth)?;
        let target = json!(path).to_string();
        text_left = text_left
            .checked_sub(target.len())
            .ok_or_else(|| Refusal::new(Code::Limit, None, "/otr/output_bytes"))?;
        match status {
            ResultStatus::Failed => any_failed = true,
            ResultStatus::Aborted | ResultStatus::Skipped => any_incomplete = true,
            ResultStatus::Successful => (),
        }
        if !node.has_children {
            leaf_count += 1;
            match status {
                ResultStatus::Successful => successful += 1,
                ResultStatus::Failed => failed += 1,
                ResultStatus::Aborted => aborted += 1,
                ResultStatus::Skipped => skipped += 1,
            }
            out.row("otr-test", &target, outcome, reason, vec![subject.clone()]);
        } else if status != ResultStatus::Successful {
            out.row(
                "otr-container",
                &target,
                outcome,
                reason,
                vec![subject.clone()],
            );
        }
    }
    let (overall, reason) = if any_failed {
        (Outcome::Fail, "failed")
    } else if leaf_count == 0 {
        (Outcome::Unknown, "no_leaf_tests")
    } else if any_incomplete {
        (Outcome::Unknown, "incomplete_outcomes")
    } else {
        (Outcome::Pass, "all_successful")
    };
    out.options.insert(
        "otr".into(),
        json!({
            "closed": true,
            "total_nodes": state.order.len(),
            "leaf_tests": leaf_count,
            "successful": successful,
            "failed": failed,
            "aborted": aborted,
            "skipped": skipped,
        }),
    );
    out.row(FORMAT, r.key.as_str(), overall, reason, vec![subject]);
    Ok(())
}
