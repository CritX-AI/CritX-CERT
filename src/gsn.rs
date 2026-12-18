//! Selection and presentation for the assurance readers' optional GSN slice.
use crate::{
    Code, ExamResult, Examination, Limits, Purpose, Refusal, assurance_case, assurance_set,
    examine::invalid, views::Line,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fmt::{self, Write as _},
    str::FromStr,
};

pub(crate) const MAX_BINDINGS: usize = 16_384;
pub(crate) const MAX_OUTPUT: usize = 64 << 20;

pub(crate) fn limits() -> Value {
    json!({
        "max_id_bytes":64, "max_case_id_bytes":64,
        "max_single_container_entries":crate::policy::MAX_SELECTED_FILES,
        "max_case_bytes":assurance_set::MAX_BYTES,
        "max_bindings":MAX_BINDINGS, "max_output_bytes":MAX_OUTPUT,
    })
}

/// Graph analysis for [`crate::Selection::gsn`]. Parse `ID` or `CASE:ID` to
/// trace an element or relationship, or use [`Self::case_check`] for CI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GsnSelection {
    pub(crate) focus: Option<Focus>,
    pub(crate) case_check: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Focus {
    case: Option<String>,
    pub(crate) id: String,
}

impl FromStr for Focus {
    type Err = Refusal;

    fn from_str(value: &str) -> ExamResult<Self> {
        let (case, id) = match value.split_once(':') {
            Some((case, id)) if assurance_set::case_id(case) => (Some(case), id),
            Some(_) => return Err(invalid("/gsn")),
            None => (None, value),
        };
        assurance_case::element_id(Some(id)).ok_or_else(|| invalid("/gsn"))?;
        Ok(Self {
            case: case.map(str::to_owned),
            id: id.to_owned(),
        })
    }
}

impl FromStr for GsnSelection {
    type Err = Refusal;

    fn from_str(value: &str) -> ExamResult<Self> {
        Ok(Self {
            focus: Some(value.parse()?),
            case_check: false,
        })
    }
}

impl GsnSelection {
    /// Check one inventoried `critx.assurance-case/2` with [`Purpose::Analyze`].
    /// An optional element or link ID adds a trace without narrowing the check.
    /// # Errors
    /// Refuses malformed or case-qualified IDs.
    pub fn case_check(id: Option<&str>) -> ExamResult<Self> {
        let focus = id.map(str::parse::<Focus>).transpose()?;
        if focus.as_ref().is_some_and(|f| f.case.is_some()) {
            return Err(Refusal::new(Code::InvalidRelationship, None, "/gsn"));
        }
        Ok(Self {
            focus,
            case_check: true,
        })
    }

    pub(crate) fn incompatible(&self, field: &str) -> Refusal {
        invalid(if self.case_check { field } else { "/gsn" })
    }

    pub(crate) fn check(
        &self,
        purpose: Purpose,
        reader: Option<&str>,
        inventory: bool,
    ) -> ExamResult<()> {
        let required = self
            .focus
            .as_ref()
            .map_or(assurance_case::FORMAT, Focus::reader);
        if purpose != Purpose::Analyze || reader != Some(required) {
            let at = if self.case_check {
                "/assurance_case_check"
            } else {
                "/gsn"
            };
            return Err(Refusal::new(Code::InvalidRelationship, None, at));
        }
        if !inventory {
            return Err(invalid("/inventory"));
        }
        Ok(())
    }
}

impl Focus {
    pub(crate) fn owner(&self) -> &str {
        self.case.as_deref().unwrap_or_default()
    }

    pub(crate) fn reader(&self) -> &'static str {
        if self.case.is_some() {
            assurance_set::FORMAT
        } else {
            assurance_case::FORMAT
        }
    }

    pub(crate) fn unexamined(&self, out: &mut Examination, reason: &str) {
        let selector = self
            .case
            .as_ref()
            .map_or_else(|| self.id.clone(), |c| format!("{c}:{}", self.id));
        out.options.insert("gsn".into(), json!({"selector":selector,"reader":self.reader(),"status":"unexamined","reason":reason}));
    }
}

pub(crate) fn check_size(out: &Examination, limits: &Limits) -> ExamResult<()> {
    let remaining = crate::tool_report::Remaining(limits.json.max_bytes.min(MAX_OUTPUT));
    if serde_json::to_writer(remaining, out).is_err() {
        let at = if out.options.contains_key("gsn") {
            "/options/gsn"
        } else {
            "/options/assurance_case_check"
        };
        return Err(Refusal::limit("gsn/max_output_bytes", None, at));
    }
    Ok(())
}

fn string<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn describe(out: &mut fmt::Formatter<'_>, id: &str, item: &Value) -> fmt::Result {
    let mut out = Line(out);
    write!(out, "  {id} {}", string(item, "kind"))?;
    if let Some(statement) = item.get("statement") {
        write!(
            out,
            " [{}/{}] {statement}",
            string(item, "status"),
            string(item, "structural_support")
        )?;
    } else {
        write!(out, " {} -> {}", string(item, "from"), string(item, "to"))?;
        for field in ["challenge_status", "structural_support"] {
            if let Some(status) = item.get(field).and_then(Value::as_str) {
                write!(out, " [{status}]")?;
            }
        }
    }
    for key in ["claim_kind", "gap", "reference"] {
        if let Some(value) = item.get(key) {
            write!(out, "; {key}={value}")?;
        }
    }
    if let Some(away) = item.get("away").filter(|_| item.get("reference").is_none()) {
        write!(out, "; away={away}")?;
    }
    for flag in ["undeveloped", "uninstantiated", "effective_defeat"] {
        if item.get(flag) == Some(&Value::Bool(true)) {
            write!(out, "; {flag}")?;
        }
    }
    if let Some(point) = item.get("claim_point") {
        write!(
            out,
            "; {} requires {}",
            string(point, "id"),
            string(point, "confidence")
        )?;
    }
    writeln!(out.0)?;
    if let Some(e) = item.get("evidence") {
        write!(
            out,
            "    {} / {} / {}",
            string(e, "class"),
            string(e, "kind"),
            string(e, "dimension")
        )?;
        if let Some(property) = e.get("property") {
            write!(out, ": {property}")?;
        }
        writeln!(out.0)?;
    }
    for binding in item
        .get("bindings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let key = binding
            .get("key")
            .and_then(Value::as_str)
            .unwrap_or_else(|| string(binding, "path"));
        write!(
            out,
            "    {} {key} {}",
            string(binding, "status"),
            string(binding, "declared_sha256")
        )?;
        if let Some(observed) = binding.get("observed_sha256").and_then(Value::as_str)
            && observed != string(binding, "declared_sha256")
        {
            write!(out, "; observed {observed}")?;
        }
        writeln!(out.0)?;
    }
    Ok(())
}

pub(crate) struct Text<'a>(pub(crate) &'a Value);

impl fmt::Display for Text<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let focus = self.0;
        let selector = string(focus, "selector");

        let Some(items) = focus.get("items").and_then(Value::as_object) else {
            write!(
                Line(out),
                "GSN {selector} unexamined: {}",
                string(focus, "reason")
            )?;
            return writeln!(out);
        };
        write!(
            Line(out),
            "GSN {selector} in {} (root {}). Nodes: [declared status/structural support].",
            string(focus, "case"),
            string(focus, "root")
        )?;
        writeln!(out)?;
        let mut seen = BTreeSet::new();
        if let Some(item) = items.get(selector) {
            describe(out, selector, item)?;
            seen.insert(selector);
        }
        for (field, heading) in [
            ("dependencies", "Dependencies and challenges"),
            ("affected", "Affected parents and targets"),
        ] {
            let mut first = true;
            for id in focus
                .get(field)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if let Some(item) = items.get(id)
                    && seen.insert(id)
                {
                    if first {
                        writeln!(out, "{heading}:")?;
                        first = false;
                    }
                    describe(out, id, item)?;
                }
            }
        }

        if seen.len() < items.len() {
            writeln!(out, "Related context and objections:")?;
            for (id, item) in items {
                if !seen.contains(id.as_str()) {
                    describe(out, id, item)?;
                }
            }
        }
        writeln!(
            out,
            "Whole examination (truth and sufficiency not assessed):"
        )
    }
}
