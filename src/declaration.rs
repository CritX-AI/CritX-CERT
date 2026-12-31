//! A detached declaration must pin the selected inventory directly.
//! Implements: AC-14-3, AC-14-5, AC-14-6
use crate::{
    ArtifactSet, Bytes, Code, ExamResult, Examination, Key, Limits, Outcome, Purpose, RecordRef,
    Refusal, raw,
};
use critx_protocol::{
    equivalence,
    measurement::{self, MeasurementEnvironment},
    verification,
};
use serde_json::json;
use std::collections::BTreeMap;

/// Only these explicit selections may load a subject beside its inventory.
pub(crate) fn limit(purpose: Purpose, format: &str) -> Option<usize> {
    if !matches!(
        purpose,
        Purpose::Analyze | Purpose::Verify | Purpose::Validate
    ) {
        return None;
    }
    match format {
        verification::VERIFICATION_RECIPE_FORMAT => {
            Some(verification::MAX_VERIFICATION_RECIPE_BYTES)
        }
        measurement::TARGET_MEASUREMENT_FORMAT => Some(measurement::MAX_TARGET_MEASUREMENT_BYTES),
        equivalence::INSTRUMENTATION_EQUIVALENCE_FORMAT => {
            Some(equivalence::MAX_INSTRUMENTATION_EQUIVALENCE_BYTES)
        }
        _ => None,
    }
}

pub(crate) type Verified<'a> = BTreeMap<&'a Key, &'a Bytes>;

pub(crate) struct Originals<'a> {
    pub subject: &'a RecordRef,
    pub inventory: &'a RecordRef,
    pub verified: &'a Verified<'a>,
    pub set: &'a ArtifactSet<'a>,
    pub limits: &'a Limits,
}

impl Originals<'_> {
    /// An outer inventory must bind the declaration and its input inventory.
    /// The latter must contain every declared original, even when the outer
    /// inventory has an exact copy of the corresponding bytes.
    pub fn check_pin<'b>(
        &self,
        pin: &RecordRef,
        mut bindings: impl Iterator<Item = &'b Bytes>,
    ) -> ExamResult<()> {
        if pin == self.inventory {
            return Ok(());
        }
        if self.verified.get(&self.subject.key).copied() != Some(&raw(self.subject)) {
            return Err(Refusal::new(
                Code::BindingMismatch,
                Some(self.subject.key.clone()),
                "/subjects",
            ));
        }
        let mismatch = || Refusal::new(Code::BindingMismatch, Some(pin.key.clone()), "/inventory");
        if self.verified.get(&pin.key).copied() != Some(&raw(pin)) {
            return Err(mismatch());
        }
        let inner = critx_wire::read_inventory(self.set.bind(pin)?, self.limits)?;
        let entries: Verified<'_> = inner.iter().map(|b| (&b.key, b)).collect();
        if bindings.any(|b| entries.get(&b.key).copied() != Some(b)) {
            return Err(mismatch());
        }
        Ok(())
    }

    pub fn provenance(
        &self,
        criterion: &str,
        id: &str,
        pin: &RecordRef,
        bindings: &BTreeMap<String, Bytes>,
        out: &mut Examination,
    ) -> ExamResult<bool> {
        self.check_pin(pin, bindings.values())?;
        out.reader("critx-protocol");
        out.reader("critx-cert");
        out.options
            .insert("grants_release_authority".into(), json!(false));
        for binding in bindings.values() {
            if self
                .verified
                .get(&binding.key)
                .is_some_and(|b| b.byte_len > self.limits.artifacts.max_file_bytes)
            {
                return Err(Refusal::limit(
                    "artifacts/max_file_bytes",
                    Some(binding.key.clone()),
                    "/",
                ));
            }
        }
        for binding in bindings.values() {
            if self.verified.get(&binding.key).copied() != Some(binding) {
                out.row(
                    criterion,
                    id,
                    Outcome::Fail,
                    format!("missing_or_mismatched_binding:{}", binding.key),
                    vec![],
                );
                return Ok(false);
            }
        }
        out.row(
            criterion,
            id,
            Outcome::Pass,
            "matched",
            bindings.values().cloned().collect(),
        );
        Ok(true)
    }

    pub fn environment(
        &self,
        criterion: &str,
        id: &str,
        observed: MeasurementEnvironment,
        required: Option<MeasurementEnvironment>,
        satisfied: bool,
        out: &mut Examination,
    ) {
        let name = |env| match env {
            MeasurementEnvironment::SilSimulation => "sil_simulation",
            MeasurementEnvironment::HilBench => "hil_bench",
            MeasurementEnvironment::EmbeddedTarget => "embedded_target",
        };
        let observed = name(observed);
        let (outcome, reason) = if let Some(required) = required
            && !satisfied
        {
            (
                Outcome::Unknown,
                format!(
                    "target_environment_unobserved:observed={observed},required={}",
                    name(required)
                ),
            )
        } else {
            (Outcome::Pass, format!("observed:{observed}"))
        };
        out.row(criterion, id, outcome, reason, vec![raw(self.subject)]);
    }
}
