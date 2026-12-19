//! Human and `JUnit` views of the same canonical record. Missing obligations remain visible.
use crate::{ExamResult, Examination, Outcome};
use std::fmt::{self, Write as _};

/// Escape data within a text line, leaving line breaks to the renderer.
pub(crate) struct Line<'a, W>(pub(crate) &'a mut W);

impl<W: fmt::Write> fmt::Write for Line<'_, W> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        let mut start = 0;
        for (i, c) in value.char_indices() {
            if c.is_control()
                || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                self.0.write_str(&value[start..i])?;
                write!(self.0, "{}", c.escape_debug())?;
                start = i + c.len_utf8();
            }
        }
        self.0.write_str(&value[start..])
    }
}
impl Examination {
    /// # Errors
    /// Refuses an examination that cannot be encoded as the canonical record.
    #[expect(
        clippy::expect_used,
        reason = "J-FALSE-POSITIVE: formatting a String through fmt::Write cannot fail."
    )]
    pub fn to_text(&self) -> ExamResult<String> {
        let digest = critx_wire::sha256_digest(&self.canonical_bytes()?);
        let mut s = format!("{:?} — {} ({digest})\n", self.purpose, self.format);
        if let Some(focus) = self.options.get("gsn") {
            write!(s, "{}", crate::gsn::Text(focus)).expect("String");
        }
        for r in &self.obligations {
            write!(
                Line(&mut s),
                "{} [{}] {:?}: {}",
                r.criterion,
                r.target,
                r.outcome,
                r.reason
            )
            .expect("String");
            if let Some(detail) = row_detail(r) {
                write!(Line(&mut s), "; {detail}").expect("String");
            }
            if !r.required {
                s.push_str(" (optional)");
            }
            s.push('\n');
        }
        Ok(s)
    }
    /// # Errors
    /// Refuses an examination that cannot be encoded as the canonical record.
    #[expect(
        clippy::expect_used,
        reason = "J-FALSE-POSITIVE: formatting a String through fmt::Write cannot fail."
    )]
    pub fn to_junit(&self) -> ExamResult<String> {
        let digest = critx_wire::sha256_digest(&self.canonical_bytes()?);
        let failures = self
            .obligations
            .iter()
            .filter(|r| r.required && r.outcome != Outcome::Pass)
            .count();
        let mut s = format!(
            "<testsuite name=\"critx-cert\" tests=\"{}\" failures=\"{failures}\"><properties><property name=\"examination\" value=\"{digest}\"/></properties>",
            self.obligations.len()
        );
        for r in &self.obligations {
            write!(
                s,
                "\n<testcase classname=\"{}\" name=\"{}\">",
                xml_escape(&r.criterion),
                xml_escape(&r.target)
            )
            .expect("String");
            if r.outcome != Outcome::Pass {
                let tag = if r.required { "failure" } else { "skipped" };
                write!(
                    s,
                    "<{tag} type=\"{:?}\" message=\"{}\"/>",
                    r.outcome,
                    xml_escape(&r.reason)
                )
                .expect("String");
            }
            if let Some(detail) = row_detail(r) {
                write!(s, "<system-out>{}</system-out>", xml_escape(&detail)).expect("String");
            }
            s.push_str("</testcase>");
        }
        s.push_str("\n</testsuite>");
        Ok(s)
    }
}
fn row_detail(row: &crate::Obligation) -> Option<String> {
    if let Some(f) = &row.finding {
        return Some(format!(
            "{:?} by {:?}: {:?}; unit={:?}; cites={:?}; disposition={}; closed={}; orphaned={}{}",
            f.severity,
            f.origin,
            f.text,
            f.unit.as_deref().unwrap_or("(unspecified)"),
            f.cites,
            f.disposition,
            f.closed,
            f.orphaned,
            f.rejecting_actor
                .as_ref()
                .map_or_else(String::new, |actor| format!(
                    "; rejecting_actor={actor:?}; entitled={}",
                    f.entitled
                ))
        ));
    }
    let judged = row.judged.as_ref()?;
    let [review, revision] = row.evidence.as_slice() else {
        return None;
    };
    Some(format!(
        "review={} unit={:?} user={:?} revision={}@{}",
        review.key.as_str(),
        judged.unit,
        judged.user,
        revision.key.as_str(),
        revision.sha256
    ))
}
fn xml_escape(value: &str) -> impl fmt::Display + '_ {
    struct Escaped<'a>(&'a str);
    impl fmt::Display for Escaped<'_> {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            let mut cursor = 0;
            for (index, character) in self.0.char_indices() {
                let escaped = match character {
                    '&' => "&amp;",
                    '<' => "&lt;",
                    '>' => "&gt;",
                    '"' => "&quot;",
                    '\'' => "&apos;",
                    '\t' => "&#9;",
                    '\n' => "&#10;",
                    '\r' => "&#13;",
                    '\u{0}'..='\u{1f}' | '\u{fffe}' | '\u{ffff}' => "\u{fffd}",
                    _ => continue,
                };
                formatter.write_str(&self.0[cursor..index])?;
                formatter.write_str(escaped)?;
                cursor = index + character.len_utf8();
            }
            formatter.write_str(&self.0[cursor..])
        }
    }
    Escaped(value)
}
