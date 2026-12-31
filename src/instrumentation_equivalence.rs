//! Compare two recorded executions over the declared, ordered stimulus corpus.
//! Implements: AC-14-6
use crate::{Bytes, ExamResult, Examination, Outcome, declaration::Originals};
use critx_protocol::equivalence::{
    EquivalenceTraceRow as Row, InstrumentationEquivalence, TimingEquivalenceBudget,
    decode_stimulus_jsonl, decode_trace_jsonl,
};
use serde_json::{Value, json};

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

#[derive(Default)]
struct PeaksUs {
    uninstrumented: Option<u64>,
    instrumented: Option<u64>,
    overhead: Option<u64>,
}

impl PeaksUs {
    fn describe(&self, budget: Option<&TimingEquivalenceBudget>) -> Value {
        let within = |peak: Option<u64>| {
            peak.zip(budget)
                .is_some_and(|(us, b)| us <= b.deadline_us.get())
        };
        let baseline = within(self.uninstrumented);
        let probe = within(self.instrumented);
        let overhead = self
            .overhead
            .zip(budget)
            .is_some_and(|(us, b)| us <= b.max_overhead_us);
        let require = budget.is_some_and(|b| b.require_instrumented_within_deadline);
        let policy_basis = match budget {
            None => "no_timing_budget",
            Some(_) if require => "both_runs_within_deadline",
            Some(_) => "uninstrumented_only_weaker_than_cx_verify_equiv",
        };
        json!({
            "max_uninstrumented_us":self.uninstrumented,
            "max_instrumented_us":self.instrumented,
            "max_overhead_us":self.overhead,
            "uninstrumented_within_deadline":baseline,
            "instrumented_within_deadline":probe,
            "overhead_within_budget":overhead,
            "require_instrumented_within_deadline":require,
            "cx_verify_equiv_timing_satisfied":require && baseline && probe && overhead,
            "policy_basis":policy_basis
        })
    }
}

fn timing(
    budget: &TimingEquivalenceBudget,
    baseline: &[Row],
    instrumented: &[Row],
) -> (PeaksUs, Outcome, String) {
    // FND-09-04: any observed breach outranks a missing time, even on the
    // same stimulus. Retain the first breach and evaluate all peaks.
    let mut peaks = PeaksUs {
        uninstrumented: Some(0),
        instrumented: Some(0),
        overhead: Some(0),
    };
    let mut failure = None;
    let mut missing = None;
    for (before, after) in baseline.iter().zip(instrumented) {
        let id = &before.stimulus_id;
        peaks.uninstrumented = peaks
            .uninstrumented
            .zip(before.elapsed_us)
            .map(|(x, y)| x.max(y));
        peaks.instrumented = peaks
            .instrumented
            .zip(after.elapsed_us)
            .map(|(x, y)| x.max(y));
        let overhead = after
            .elapsed_us
            .zip(before.elapsed_us)
            .map(|(i, u)| i.saturating_sub(u));
        peaks.overhead = peaks.overhead.zip(overhead).map(|(x, y)| x.max(y));
        let deadline = budget.deadline_us.get();
        if before.elapsed_us.is_some_and(|us| us > deadline) {
            failure.get_or_insert_with(|| format!("uninstrumented_deadline_exceeded:{id}"));
        } else if budget.require_instrumented_within_deadline
            && after.elapsed_us.is_some_and(|us| us > deadline)
        {
            failure.get_or_insert_with(|| format!("probe_induced_deadline_miss:{id}"));
        } else if overhead.is_some_and(|us| us > budget.max_overhead_us) {
            failure.get_or_insert_with(|| format!("probe_overhead_exceeded:{id}"));
        } else if overhead.is_none() {
            missing.get_or_insert(id);
        }
    }
    if let Some(reason) = failure {
        return (peaks, Outcome::Fail, reason);
    }
    if let Some(id) = missing {
        return (peaks, Outcome::Unknown, format!("missing_elapsed_us:{id}"));
    }
    let reason = format!(
        "max_uninstrumented_us:{},max_instrumented_us:{},max_overhead_us:{}",
        peaks.uninstrumented.unwrap_or_default(),
        peaks.instrumented.unwrap_or_default(),
        peaks.overhead.unwrap_or_default()
    );
    (peaks, Outcome::Pass, reason)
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
    timing: Value,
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
        timing: PeaksUs::default().describe(record.timing_budget.as_ref()),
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
        let (peaks, status, reason) = timing(budget, &baseline, &instrumented);
        result.timing = peaks.describe(Some(budget));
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
        json!(compare(&record, originals, out)?)
    } else {
        out.row(
            "equivalence-coverage",
            &record.id,
            Outcome::Unknown,
            "unverified_originals",
            vec![],
        );
        unpaired(&record, "unverified_originals", out);
        json!({"timing":PeaksUs::default().describe(record.timing_budget.as_ref())})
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
