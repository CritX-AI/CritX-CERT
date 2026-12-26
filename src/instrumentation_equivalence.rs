//! Compare two recorded executions over the declared, ordered stimulus corpus.
//! Implements: AC-14-6
use crate::{Bytes, ExamResult, Examination, Outcome, declaration::Originals};
use critx_protocol::equivalence::{
    EquivalenceTraceRow as Row, InstrumentationEquivalence, TimingEquivalenceBudget,
    decode_stimulus_jsonl, decode_trace_jsonl,
};
use serde_json::json;

fn read<T>(
    originals: &Originals<'_>,
    pin: &Bytes,
    decode: fn(&[u8]) -> ExamResult<T>,
) -> ExamResult<T> {
    decode(originals.set.bind_bytes(pin)?).map_err(|mut refusal| {
        refusal.key = Some(pin.key.clone());
        refusal
    })
}

#[derive(Default, serde::Serialize)]
struct PeaksUs {
    #[serde(rename = "max_uninstrumented_us")]
    uninstrumented: u64,
    #[serde(rename = "max_instrumented_us")]
    instrumented: u64,
    #[serde(rename = "max_overhead_us")]
    overhead: u64,
}

fn timing(
    budget: &TimingEquivalenceBudget,
    baseline: &[Row],
    instrumented: &[Row],
) -> Result<PeaksUs, String> {
    let mut peaks = PeaksUs::default();
    for (before, after) in baseline.iter().zip(instrumented) {
        let id = &before.stimulus_id;
        let (Some(u), Some(i)) = (before.elapsed_us, after.elapsed_us) else {
            return Err(format!("missing_elapsed_us:{id}"));
        };
        let overhead = i.saturating_sub(u);
        if u > budget.deadline_us.get() {
            return Err(format!("uninstrumented_deadline_exceeded:{id}"));
        }
        if budget.require_instrumented_within_deadline && i > budget.deadline_us.get() {
            return Err(format!("probe_induced_deadline_miss:{id}"));
        }
        if overhead > budget.max_overhead_us {
            return Err(format!("probe_overhead_exceeded:{id}"));
        }
        peaks.uninstrumented = peaks.uninstrumented.max(u);
        peaks.instrumented = peaks.instrumented.max(i);
        peaks.overhead = peaks.overhead.max(overhead);
    }
    Ok(peaks)
}

fn unpaired(record: &InstrumentationEquivalence, reason: &str, out: &mut Examination) {
    out.row(
        "equivalence-behavior",
        &record.id,
        Outcome::Unknown,
        reason,
        vec![],
    );
    if record.timing_budget.is_some() {
        out.row(
            "equivalence-timing",
            &record.id,
            Outcome::Unknown,
            reason,
            vec![],
        );
    }
}

#[derive(Default, serde::Serialize)]
struct Comparison {
    stimulus_count: usize,
    uninstrumented_rows: usize,
    instrumented_rows: usize,
    diverging_stimuli: Option<usize>,
    timing: Option<PeaksUs>,
}

fn compare(
    record: &InstrumentationEquivalence,
    originals: &Originals<'_>,
    out: &mut Examination,
) -> ExamResult<Comparison> {
    let ids = read(originals, &record.stimulus_corpus, decode_stimulus_jsonl)?;
    let baseline = read(originals, &record.uninstrumented_trace, decode_trace_jsonl)?;
    let instrumented = read(originals, &record.instrumented_trace, decode_trace_jsonl)?;
    let traces = || {
        vec![
            record.uninstrumented_trace.clone(),
            record.instrumented_trace.clone(),
        ]
    };
    let mut evidence = traces();
    evidence.push(record.stimulus_corpus.clone());
    let mut result = Comparison {
        stimulus_count: ids.len(),
        uninstrumented_rows: baseline.len(),
        instrumented_rows: instrumented.len(),
        ..Comparison::default()
    };
    let covers = |rows: &[Row]| rows.iter().map(|r| &r.stimulus_id).eq(&ids);
    if !covers(&baseline) || !covers(&instrumented) {
        out.row(
            "equivalence-coverage",
            &record.id,
            Outcome::Fail,
            "stimulus_mismatch",
            evidence,
        );
        unpaired(record, "stimulus_mismatch", out);
        return Ok(result);
    }
    out.row(
        "equivalence-coverage",
        &record.id,
        Outcome::Pass,
        format!("stimulus_count:{}", ids.len()),
        evidence,
    );
    let mut differences = baseline
        .iter()
        .zip(&instrumented)
        .filter(|(u, i)| !u.functionally_equivalent(i));
    let (status, reason, count) = match differences.next() {
        Some((first, _)) => (
            Outcome::Fail,
            format!("behavioral_divergence:{}", first.stimulus_id),
            1 + differences.count(),
        ),
        None => (Outcome::Pass, "functionally_equivalent".into(), 0),
    };
    result.diverging_stimuli = Some(count);
    out.row("equivalence-behavior", &record.id, status, reason, traces());
    if let Some(budget) = &record.timing_budget {
        let (status, reason) = match timing(budget, &baseline, &instrumented) {
            Ok(peaks) => {
                let reason = format!(
                    "max_uninstrumented_us:{},max_instrumented_us:{},max_overhead_us:{}",
                    peaks.uninstrumented, peaks.instrumented, peaks.overhead
                );
                result.timing = Some(peaks);
                (Outcome::Pass, reason)
            }
            Err(reason) => (Outcome::Fail, reason),
        };
        out.row("equivalence-timing", &record.id, status, reason, traces());
    }
    Ok(result)
}

pub(super) fn examine(
    body: &[u8],
    originals: &Originals<'_>,
    out: &mut Examination,
) -> ExamResult<()> {
    let record = InstrumentationEquivalence::decode_with_limits(body, originals.limits)?;
    let verified = originals.provenance(
        "equivalence-provenance",
        &record.id,
        &record.inventory,
        &record.all_bindings()?,
        out,
    )?;
    let comparison = if verified {
        Some(compare(&record, originals, out)?)
    } else {
        out.row(
            "equivalence-coverage",
            &record.id,
            Outcome::Unknown,
            "unverified_originals",
            vec![],
        );
        unpaired(&record, "unverified_originals", out);
        None
    };
    out.options.insert(
        "instrumentation_equivalence".into(),
        json!({
            "id":record.id, "revision":record.revision, "inventory":record.inventory,
            "instrumentation_kind":record.instrumentation_kind, "isolation":record.isolation,
            "environment":record.environment, "required_environment":record.required_environment,
            "requirement_ids":record.requirement_ids, "timing_budget":record.timing_budget,
            "comparison":comparison
        }),
    );
    originals.environment(
        "equivalence-environment",
        &record.id,
        record.environment,
        record.required_environment,
        record.environment_satisfied(),
        out,
    );
    Ok(())
}
