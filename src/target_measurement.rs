//! Check recorded samples exactly, without invoking the measured artifact.
//! Implements: AC-14-5
use crate::{ExamResult, Examination, Limits, Outcome, Refusal, declaration::Originals};
use critx_protocol::measurement::{
    ChannelBudget, SampleStreamFormat, TargetMeasurement, parse_scaled_i64,
};
use regen_core::{NeverCancel, contracts::Disposition};
use regen_formats::{
    json::Kind,
    jsonl,
    report_map::{self, BuiltinFormat, MapLimits},
};
use serde_json::json;
use std::collections::BTreeMap;

#[derive(Default)]
struct Channel {
    range: Option<(i64, i64)>,
    unparseable: bool,
}

impl Channel {
    fn observe(&mut self, value: Option<i64>) {
        if let Some(value) = value {
            let (min, max) = self.range.get_or_insert((value, value));
            *min = (*min).min(value);
            *max = (*max).max(value);
        } else {
            self.unparseable = true;
        }
    }

    fn result(&self, budget: &ChannelBudget, count: u64) -> (Outcome, String) {
        if self.unparseable {
            return (Outcome::Fail, "unparseable_sample_value".into());
        }
        if count < budget.min_samples.get() {
            return (
                Outcome::Fail,
                format!("insufficient_samples:{count}/{}", budget.min_samples),
            );
        }
        let Some((min, max)) = self.range else {
            return (Outcome::Unknown, "no_samples".into());
        };
        if budget.min_value.is_some_and(|lower| min < lower)
            || budget.max_value.is_some_and(|upper| max > upper)
        {
            return (Outcome::Fail, format!("budget_exceeded:{min}..{max}"));
        }
        (
            Outcome::Pass,
            format!(
                "count:{count},min:{min},max:{max},unit:{},scale:{},requirement_ids:{}",
                budget.unit,
                budget.scale,
                json!(budget.requirement_ids)
            ),
        )
    }
}

enum StreamError {
    Malformed,
    Limit(&'static str),
}

impl From<regen_core::Error> for StreamError {
    fn from(error: regen_core::Error) -> Self {
        if error.map_limit == Some(regen_core::MapLimit::Rows) {
            Self::Limit("json/max_container_entries")
        } else if error.disposition == Disposition::LimitExceeded || error.map_limit.is_some() {
            Self::Limit("target_measurement/stream")
        } else {
            Self::Malformed
        }
    }
}

struct Samples<'a> {
    record: &'a TargetMeasurement,
    channels: Vec<Channel>,
    count: u64,
    last: Option<(i128, i128)>,
    ordering: Option<&'static str>,
}

// Preserve signed clock offsets and the full unsigned counter range.
fn integer(raw: &str) -> Option<i128> {
    let n = raw.parse().ok()?;
    (i128::from(i64::MIN)..=i128::from(u64::MAX))
        .contains(&n)
        .then_some(n)
}

impl Samples<'_> {
    fn observe<'a>(&mut self, field: impl Fn(&str) -> Option<&'a str>) -> Result<(), StreamError> {
        let stream = &self.record.samples;
        let number = |name| field(name).and_then(integer).ok_or(StreamError::Malformed);
        let seq = number(&stream.sequence_column)?;
        let time = number(&stream.timestamp_column)?;
        if let Some((prev_seq, prev_time)) = self.last {
            if seq <= prev_seq {
                self.ordering.get_or_insert("non_monotonic_sequence");
            } else if time < prev_time {
                self.ordering.get_or_insert("non_monotonic_timestamp");
            }
        }
        self.last = Some((seq, time));
        for (budget, channel) in self.record.channels.iter().zip(&mut self.channels) {
            let raw = field(&budget.column).ok_or(StreamError::Malformed)?;
            channel.observe(parse_scaled_i64(raw, budget.scale));
        }
        self.count += 1;
        Ok(())
    }

    fn read(&mut self, bytes: &[u8], limits: &Limits) -> Result<(), StreamError> {
        match self.record.samples.stream_format {
            SampleStreamFormat::TelemetryCsv => {
                let budget = MapLimits {
                    report_bytes: bytes.len(),
                    output_bytes: limits.json.max_bytes,
                    rows: limits.json.max_container_entries,
                    work: limits.json.max_nodes.saturating_mul(4),
                    ..MapLimits::default()
                };
                let report = report_map::map_builtin(
                    BuiltinFormat::TelemetryCsv,
                    bytes,
                    &BTreeMap::new(),
                    &budget,
                    &NeverCancel,
                )?;
                for row in &report.rows {
                    let cells = &row.fields.get("data").ok_or(StreamError::Malformed)?.value;
                    self.observe(|name| cells.get(name)?.as_str())?;
                }
            }
            SampleStreamFormat::Jsonl => {
                let mut bounds = regen_core::contracts::Limits::bounded();
                bounds.depth = bounds.depth.min(limits.json.max_depth as u64);
                bounds.units = bounds.units.min(limits.json.max_nodes as u64);
                let mut lines = jsonl::Lines::new(bytes, &bounds, &NeverCancel)?;
                while let Some(line) = lines.next_record()? {
                    if self.count >= limits.json.max_container_entries as u64 {
                        return Err(StreamError::Limit("json/max_container_entries"));
                    }
                    // A non-number is present but unparseable. Never round a JSON
                    // lexeme through f64 or accept an exponent at a decimal scale.
                    self.observe(|name| match &line.document.root().get(name)?.kind {
                        Kind::Number(raw) => Some(*raw),
                        _ => Some(""),
                    })?;
                }
            }
        }
        if self.count == 0 {
            return Err(StreamError::Malformed);
        }
        Ok(())
    }

    fn report(&self, out: &mut Examination, verified: bool, complete: bool) {
        let source = &self.record.samples.source;
        let evidence = || {
            if verified {
                vec![source.clone()]
            } else {
                vec![]
            }
        };
        let (status, reason) = if !verified {
            (Outcome::Unknown, "unverified_source".into())
        } else if !complete {
            (Outcome::Fail, "malformed_sample_row".into())
        } else if let Some(reason) = self.ordering {
            (Outcome::Fail, reason.into())
        } else {
            (Outcome::Pass, format!("sample_count:{}", self.count))
        };
        out.row(
            "measurement-stream",
            &self.record.id,
            status,
            reason,
            evidence(),
        );
        let mut details = BTreeMap::new();
        for (budget, channel) in self.record.channels.iter().zip(&self.channels) {
            let (status, reason) = if complete {
                channel.result(budget, self.count)
            } else {
                (Outcome::Unknown, "incomplete_stream".into())
            };
            out.row(
                "measurement-channel",
                &budget.id,
                status,
                reason,
                evidence(),
            );
            if complete && !channel.unparseable {
                details.insert(&budget.id, json!({
                    "count":self.count, "min":channel.range.map(|r| r.0), "max":channel.range.map(|r| r.1),
                    "unit":budget.unit, "scale":budget.scale, "requirement_ids":budget.requirement_ids,
                }));
            }
        }
        out.options.insert("target_measurement".into(), json!({
            "id":self.record.id, "revision":self.record.revision, "inventory":self.record.inventory,
            "environment":self.record.environment, "required_environment":self.record.required_environment,
            "sample_count":complete.then_some(self.count), "channels":details
        }));
    }
}

pub(super) fn examine(
    body: &[u8],
    originals: &Originals<'_>,
    out: &mut Examination,
) -> ExamResult<()> {
    let record = TargetMeasurement::decode_with_limits(body, originals.limits)?;
    originals.provenance(
        "measurement-provenance",
        &record.id,
        &record.inventory,
        &record.all_bindings()?,
        out,
    )?;
    let source = &record.samples.source;
    let verified = originals.verified.get(&source.key).copied() == Some(source);
    let mut samples = Samples {
        record: &record,
        channels: record.channels.iter().map(|_| Channel::default()).collect(),
        count: 0,
        last: None,
        ordering: None,
    };
    let complete = if verified {
        out.reader("regen-formats");
        match samples.read(originals.set.bind_bytes(source)?, originals.limits) {
            Ok(()) => true,
            Err(StreamError::Malformed) => false,
            Err(StreamError::Limit(parameter)) => {
                return Err(Refusal::limit(
                    parameter,
                    Some(source.key.clone()),
                    "/samples/source",
                ));
            }
        }
    } else {
        false
    };
    samples.report(out, verified, complete);
    originals.environment(
        "measurement-environment",
        &record.id,
        record.environment,
        record.required_environment,
        record.environment_satisfied(),
        out,
    );
    Ok(())
}
