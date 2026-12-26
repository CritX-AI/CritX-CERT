use crate::{
    Code, ExamResult, Limits, Refusal,
    examine::invalid,
    tool_report::{ReportRun, Row},
};
use quick_xml::events::BytesStart;
use quick_xml::{Reader, events::Event};
use serde_json::json;

#[derive(Default)]
struct Counts {
    expected: [Option<u64>; 4],
    actual: [u64; 4],
}
struct Frame {
    tag: String,
    name: Option<String>,
    counts: Option<Counts>,
    at: usize,
}
struct Case {
    id: Vec<String>,
    at: usize,
    final_status: &'static str,
    attempts: Vec<String>,
    markers: Vec<usize>,
}

impl Case {
    fn start(
        stack: &[Frame],
        attrs: &mut Attributes,
        at: usize,
        text_left: &mut usize,
    ) -> ExamResult<Self> {
        let err = || invalid(&format!("/xml/{at}"));
        let suite = stack
            .last()
            .and_then(|f| f.name.as_deref())
            .ok_or_else(err)?;
        *text_left = text_left
            .checked_sub(suite.len())
            .ok_or_else(|| Refusal::new(Code::Limit, None, format!("/xml/{at}")))?;
        Ok(Self {
            id: vec![
                suite.into(),
                attrs.classname.take().unwrap_or_default(),
                attrs.name.take().ok_or_else(err)?,
            ],
            at,
            final_status: if attrs.not_executed {
                "not_executed"
            } else {
                "passed"
            },
            attempts: vec![],
            markers: vec![],
        })
    }

    fn finish(mut self, stack: &mut [Frame], end: u64) -> Row {
        for counts in stack.iter_mut().filter_map(|f| f.counts.as_mut()) {
            counts.actual[0] += 1;
            match self.final_status {
                "failed" => counts.actual[1] += 1,
                "error" => counts.actual[2] += 1,
                "skipped" => counts.actual[3] += 1,
                _ => (),
            }
        }
        self.attempts.push(self.final_status.into());
        Row {
            id: self.id,
            outcomes: self.attempts,
            locations: json!([]),
            source: json!({
                "bytes": {"start": self.at, "end": end},
                "suite_offset": stack.last().map(|f| f.at),
                "markers": self.markers,
            }),
        }
    }

    fn marker(&mut self, tag: &str, at: usize) -> ExamResult<()> {
        match tag {
            "failure" | "error" | "skipped" => {
                if !matches!(self.final_status, "passed" | "not_executed") {
                    return Err(invalid(&format!("/xml/{at}")));
                }
                self.final_status = match tag {
                    "failure" => "failed",
                    "error" => "error",
                    _ => "skipped",
                };
                self.markers.push(at);
            }
            "flakyFailure" | "rerunFailure" | "flakyError" | "rerunError" => {
                self.attempts.push(
                    if tag.ends_with("Error") {
                        "error"
                    } else {
                        "failed"
                    }
                    .into(),
                );
                self.markers.push(at);
            }
            _ => (),
        }
        Ok(())
    }
}

// Only affirmative execution markers can preserve the implicit pass.
pub(super) fn withheld(key: &[u8], value: &str) -> bool {
    let v = value.trim();
    match key {
        b"status" => !v.eq_ignore_ascii_case("run"),
        b"result" => !v.eq_ignore_ascii_case("completed"),
        b"disabled" | b"skipped" => !(v == "0" || v.eq_ignore_ascii_case("false")),
        b"executed" | b"enabled" => !(v == "1" || v.eq_ignore_ascii_case("true")),
        _ => false,
    }
}

fn allowed_element(tag: &str, parent: Option<&str>, root: bool) -> bool {
    match (tag, parent) {
        ("testsuite" | "testsuites", None) => !root,
        ("testsuite", Some("testsuite" | "testsuites"))
        | ("testcase", Some("testsuite"))
        | (
            "failure" | "error" | "skipped" | "flakyFailure" | "flakyError" | "rerunFailure"
            | "rerunError",
            Some("testcase"),
        )
        | (
            "system-out" | "system-err" | "properties",
            Some(
                "testsuite" | "testcase" | "flakyFailure" | "flakyError" | "rerunFailure"
                | "rerunError" | "failure" | "error",
            ),
        )
        | ("property", Some("properties"))
        | (
            "stackTrace",
            Some(
                "failure" | "error" | "flakyFailure" | "flakyError" | "rerunFailure" | "rerunError",
            ),
        ) => true,
        _ => false,
    }
}

#[derive(Default)]
struct Attributes {
    name: Option<String>,
    classname: Option<String>,
    not_executed: bool,
    counts: Option<Counts>,
}

#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: malformed attributes share the start element's XML offset."
)]
fn read_start_attributes(
    s: &BytesStart<'_>,
    tag: &str,
    nodes: &mut usize,
    limits: &Limits,
    at: usize,
) -> ExamResult<Attributes> {
    let err = || invalid(&format!("/xml/{at}"));
    let limit = || Refusal::new(Code::Limit, None, format!("/xml/{at}"));
    let suite = matches!(tag, "testsuite" | "testsuites");
    let mut attrs = Attributes::default();
    let mut seen = [b"".as_slice(); 64];
    let mut counts = [const { None }; 4];
    for (i, attr) in s.attributes().with_checks(false).enumerate() {
        *nodes = nodes.checked_sub(1).ok_or_else(limit)?;
        let attr = attr.map_err(|_| err())?;
        if i >= seen.len() || attr.value.len() > limits.json.max_string_bytes {
            return Err(limit());
        }
        // Validate even unused values. Member IDs retain literal whitespace.
        let raw = std::str::from_utf8(&attr.value).map_err(|_| err())?;
        let value = quick_xml::escape::unescape(raw).map_err(|_| err())?;
        let key = attr.key.0;
        let (previous, remaining) = seen.split_at_mut(i);
        if previous.contains(&key) {
            return Err(err());
        }
        *remaining.first_mut().ok_or_else(limit)? = key;
        match key {
            b"name" if matches!(tag, "testsuite" | "testcase") => {
                attrs.name = Some(value.into_owned());
            }
            b"classname" if tag == "testcase" => attrs.classname = Some(value.into_owned()),
            _ if tag == "testcase" => {
                attrs.not_executed |= withheld(key, &value);
            }
            _ if suite => {
                for (slot, name) in counts
                    .iter_mut()
                    .zip(["tests", "failures", "errors", "skipped"])
                {
                    if key == name.as_bytes() {
                        *slot = Some(value.parse::<u64>());
                        break;
                    }
                }
            }
            _ => (),
        }
    }
    // Attribute syntax and limits take precedence over malformed suite counts.
    if suite {
        let mut c = Counts::default();
        for (slot, parsed) in c.expected.iter_mut().zip(counts) {
            *slot = parsed.transpose().map_err(|_| err())?;
        }
        attrs.counts = Some(c);
    }
    Ok(attrs)
}

#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
pub(super) fn read(body: &[u8], limits: &Limits) -> ExamResult<ReportRun> {
    std::str::from_utf8(body).map_err(|_| invalid("/xml/encoding"))?;
    let mut xml = Reader::from_reader(body);
    xml.config_mut().expand_empty_elements = true;
    let mut stack: Vec<Frame> = Vec::new();
    let mut case: Option<Case> = None;
    let mut report = ReportRun::default();
    let mut root = false;
    let mut declared = false;
    let mut nodes = limits.json.max_nodes;
    let mut text_left = limits.json.max_bytes;
    loop {
        let at = usize::try_from(xml.buffer_position()).map_err(|_| invalid("/xml/offset"))?;
        let err = || invalid(&format!("/xml/{at}"));
        let limit = || Refusal::new(Code::Limit, None, format!("/xml/{at}"));
        nodes = nodes.checked_sub(1).ok_or_else(limit)?;
        match xml.read_event().map_err(|_| err())? {
            Event::Eof if root && stack.is_empty() => break,
            Event::Eof | Event::DocType(_) | Event::PI(_) => return Err(err()),
            Event::Decl(d) => {
                if root
                    || declared
                    || d.encoding()
                        .is_some_and(|e| !e.is_ok_and(|v| v.eq_ignore_ascii_case(b"utf-8")))
                {
                    return Err(err());
                }
                declared = true;
            }
            Event::CData(_) if stack.is_empty() => return Err(err()),
            Event::Text(t) if stack.is_empty() && !t.iter().all(u8::is_ascii_whitespace) => {
                return Err(err());
            }
            Event::GeneralRef(r) => {
                if stack.is_empty()
                    || !(r.resolve_char_ref().map_err(|_| err())?.is_some()
                        || matches!(&*r, b"amp" | b"lt" | b"gt" | b"apos" | b"quot"))
                {
                    return Err(err());
                }
            }
            Event::Start(s) => {
                if stack.len() >= limits.json.max_depth {
                    return Err(limit());
                }
                let q = s.name();
                let tag = std::str::from_utf8(q.as_ref()).map_err(|_| err())?;
                let parent = stack.last().map(|f| f.tag.as_str());
                if !allowed_element(tag, parent, root) {
                    return Err(err());
                }
                root = true;
                let mut attrs = read_start_attributes(&s, tag, &mut nodes, limits, at)?;
                if tag == "testcase" {
                    case = Some(Case::start(&stack, &mut attrs, at, &mut text_left)?);
                } else if let Some(c) = case.as_mut() {
                    c.marker(tag, at)?;
                }
                stack.push(Frame {
                    tag: tag.into(),
                    name: attrs.name,
                    counts: attrs.counts,
                    at,
                });
            }
            Event::End(_) => {
                let frame = stack.pop().ok_or_else(err)?;
                if frame.tag == "testcase" {
                    let c = case.take().ok_or_else(err)?;
                    if report.rows.len() >= limits.json.max_container_entries {
                        return Err(limit());
                    }
                    report
                        .rows
                        .push(c.finish(&mut stack, xml.buffer_position()));
                }
                if let Some(c) = frame.counts
                    && c.expected
                        .iter()
                        .zip(c.actual)
                        .any(|(e, n)| e.is_some_and(|e| e != n))
                {
                    return Err(invalid(&format!("/xml/{}/counts", frame.at)));
                }
            }
            _ => (),
        }
    }
    // Balanced suites and declared counts establish report closure only.
    report.completion = Some(!report.rows.is_empty());
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::{self, Write};

    #[test]
    fn execution_attributes_and_explicit_children() -> ExamResult<()> {
        for (attr, expected) in [
            ("status='notrun' result='suppressed'", "not_executed"),
            ("disabled='true'", "not_executed"),
            ("skipped='1'", "not_executed"),
            ("executed='false'", "not_executed"),
            ("enabled='0'", "not_executed"),
            ("result='unknown'", "not_executed"),
            ("status=''", "not_executed"),
            ("time='0.01'", "passed"),
            (
                "status=' Run ' result='Completed' disabled='0' skipped='FALSE' executed='true' enabled='1'",
                "passed",
            ),
        ] {
            for (child, status) in [
                ("", expected),
                ("<error/>", "error"),
                ("<failure/>", "failed"),
                ("<skipped/>", "skipped"),
            ] {
                let body = format!(
                    "<testsuite name='s'><testcase name='n' {attr}>{child}</testcase></testsuite>"
                );
                let report = read(body.as_bytes(), &Limits::default())?;
                assert!(matches!(report.rows.as_slice(), [r] if r.outcomes == [status]));
            }
        }
        Ok(())
    }

    fn attributes(count: usize) -> Result<String, fmt::Error> {
        let mut attrs = String::new();
        for i in 0..count {
            write!(attrs, " a{i}=\"x\"")?;
        }
        Ok(attrs)
    }

    fn suite(attrs: &str) -> Result<(), (Code, String)> {
        let xml = format!("<testsuites><testsuite{attrs}/></testsuites>");
        read(xml.as_bytes(), &Limits::default())
            .map(|_| ())
            .map_err(|err| (err.code, err.pointer))
    }

    #[test]
    fn attribute_limit_includes_unused_keys() -> fmt::Result {
        for count in [63, 64] {
            assert_eq!(suite(&attributes(count)?), Ok(()));
        }
        let limit = Err((Code::Limit, "/xml/12".into()));
        assert_eq!(suite(&attributes(65)?), limit);
        assert_eq!(suite(&format!(" tests=\"bad\"{}", attributes(64)?)), limit);
        Ok(())
    }

    #[test]
    fn unused_attributes_require_unique_keys_and_valid_entities() -> fmt::Result {
        let malformed = Err((Code::MalformedInput, "/xml/12".into()));
        for count in [1, 63] {
            assert_eq!(
                suite(&format!("{} a0=\"y\"", attributes(count)?)),
                malformed
            );
        }
        assert_eq!(suite(" foo=\"&bogus;\""), malformed);
        Ok(())
    }
}
