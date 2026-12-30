//! Metric expressions use `LogicalAccumulator` and `logical_not` on decoded
//! operands. The separate admission predicate compiles only for tests and Kani;
//! no CERT purpose calls it. Neither boundary models decoding or validation.

use critx_wire::BodyStatus;
use std::ops::Range;

/// Implements: AC-13-1. Retain contradictions even when other originals are missing.
pub(crate) const fn combine(left: BodyStatus, right: BodyStatus) -> BodyStatus {
    use BodyStatus::{BindingMismatch, Match, MissingBody};
    match (left, right) {
        (BindingMismatch, _) | (_, BindingMismatch) => BindingMismatch,
        (MissingBody, _) | (_, MissingBody) => MissingBody,
        (Match, Match) => Match,
    }
}

/// A positive declared count establishes staleness even without the overlay.
pub(crate) fn reconcile(
    originals: BodyStatus,
    stale: Option<u64>,
    declared: u64,
    contradicted: bool,
) -> BodyStatus {
    if contradicted || declared != 0 || stale.is_some_and(|n| n != 0) {
        BodyStatus::BindingMismatch
    } else if stale.is_none() {
        combine(originals, BodyStatus::MissingBody)
    } else {
        originals
    }
}

pub(crate) const MAX_CHUNK_BYTES: usize = 256 * 1024;

/// Implements: AC-13-2. One manifest occurrence occupies this interval in the raw stream.
pub(crate) fn chunk_range(offset: usize, len: usize, total: usize) -> Option<Range<usize>> {
    let end = offset.checked_add(len)?;
    (len != 0 && len <= MAX_CHUNK_BYTES && end <= total).then_some(offset..end)
}

pub(crate) const fn chunk_matches(declared: usize, actual: usize, digest_matches: bool) -> bool {
    declared == actual && digest_matches
}

/// The operation requested by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(any(test, kani))]
pub enum Mode {
    /// Check digests and native structure, but do not apply a policy.
    Report,
    /// Check exact-byte digests only; semantic validation is explicitly skipped.
    Audit,
    /// Check digests, native structure, and a required caller policy.
    Assess,
}

/// Model admission for tests and proofs; no examination calls this predicate.
///
/// `integrity_ok` is exact selected-file digest coverage. `native_ok` is the
/// conjunction of all selected artifact native outcomes. `policy_coverage_ok`
/// and `criteria_ok` are assessment-only gates; callers pass `true` for them
/// in report and audit modes. Audit deliberately admits on integrity alone,
/// while report retains the native-structure gate and assess retains every
/// gate.
#[cfg(any(test, kani))]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "J-TEST: the admission harnesses check each of the four independent admission gates."
)]
#[inline]
pub(crate) const fn admit(
    mode: Mode,
    integrity_ok: bool,
    native_ok: bool,
    policy_coverage_ok: bool,
    criteria_ok: bool,
) -> bool {
    match mode {
        Mode::Report => integrity_ok && native_ok,
        Mode::Audit => integrity_ok,
        Mode::Assess => integrity_ok && native_ok && policy_coverage_ok && criteria_ok,
    }
}

/// Accumulate logical children without allowing a later error to be hidden by
/// boolean short-circuiting. The first error is retained for stable reporting,
/// while every child remains observable to the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LogicalAccumulator {
    all: bool,
    value: bool,
    first_error: Option<&'static str>,
}

impl LogicalAccumulator {
    pub(crate) const fn new(all: bool) -> Self {
        Self {
            all,
            value: all,
            first_error: None,
        }
    }

    pub(crate) fn observe(&mut self, child: Result<bool, &'static str>) {
        match child {
            Ok(value) => {
                if self.all {
                    self.value &= value;
                } else {
                    self.value |= value;
                }
            }
            Err(detail) => {
                if self.first_error.is_none() {
                    self.first_error = Some(detail);
                }
            }
        }
    }

    pub(crate) const fn finish(self) -> Result<bool, &'static str> {
        match self.first_error {
            Some(detail) => Err(detail),
            None => Ok(self.value),
        }
    }
}

/// Propagate a logical negation without changing an error into a value.
#[inline]
pub(crate) fn logical_not(value: Result<bool, &'static str>) -> Result<bool, &'static str> {
    match value {
        Ok(value) => Ok(!value),
        Err(detail) => Err(detail),
    }
}

#[cfg(kani)]
mod kani_harnesses {
    use super::{LogicalAccumulator, Mode, admit, logical_not};

    use super::{MAX_CHUNK_BYTES, chunk_matches, chunk_range, combine, reconcile};
    use critx_wire::BodyStatus::{BindingMismatch, Match, MissingBody};

    #[kani::proof]
    #[kani::unwind(1)]
    fn add_contradictions_dominate_absence() {
        let changed: bool = kani::any();
        let missing: bool = kani::any();
        let overlay_missing: bool = kani::any();
        let incomplete: bool = kani::any();
        let counts_differ: bool = kani::any();
        let stale: u64 = kani::any();
        let declared: u64 = kani::any();
        let pins = combine(
            if changed { BindingMismatch } else { Match },
            if missing { MissingBody } else { Match },
        );
        let result = reconcile(
            pins,
            (!overlay_missing).then_some(stale),
            declared,
            incomplete || counts_differ,
        );
        let fails = changed
            || incomplete
            || counts_differ
            || declared > 0
            || (!overlay_missing && stale > 0);
        assert_eq!(result == BindingMismatch, fails);
        assert_eq!(
            result == MissingBody,
            !fails && (missing || overlay_missing)
        );
        assert_eq!(result == Match, !fails && !missing && !overlay_missing);
        kani::cover!(result == Match);
        kani::cover!(result == MissingBody);
        kani::cover!(result == BindingMismatch && missing);
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn capture_offsets_and_chunk_pins() {
        let start: usize = kani::any();
        let len: usize = kani::any();
        let total: usize = kani::any();
        let actual: usize = kani::any();
        let intact: bool = kani::any();
        let range = chunk_range(start, len, total);
        assert_eq!(
            range.is_some(),
            start <= total && len > 0 && len <= MAX_CHUNK_BYTES && len <= total - start
        );
        if let Some(r) = range {
            assert_eq!(r.start, start);
            assert_eq!(r.end - start, len);
            assert_eq!(r.end == total, len == total - start);
        }
        let accepted = chunk_matches(len, actual, intact);
        assert_eq!(accepted, intact && actual == len);
        kani::cover!(accepted && len == MAX_CHUNK_BYTES);
        kani::cover!(!accepted && actual == len);
        kani::cover!(start.checked_add(len).is_none());
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn crossing_span_preserves_each_byte() {
        // Two nonempty chunks split at any interior boundary of a four-byte stream.
        // A symbolic index quantifies over every byte of every crossing span.
        let original: [u8; 4] = kani::any();
        let split: usize = kani::any();
        let start: usize = kani::any();
        let end: usize = kani::any();
        let at: usize = kani::any();
        kani::assume(start < split && split < end && end <= 4 && start <= at && at < end);
        let first = chunk_range(0, split, 4).unwrap();
        let second = chunk_range(first.end, 4 - split, 4).unwrap();
        assert_eq!(second.end, 4);
        let mut raw = [0; 4];
        raw[first].copy_from_slice(&original[..split]);
        raw[second].copy_from_slice(&original[split..]);
        assert_eq!(raw[start..end][at - start], original[at]);
        kani::cover!(at < split);
        kani::cover!(at >= split && end == 4);
    }

    #[kani::proof]
    fn report_admission_retains_integrity_and_native_gates() {
        let integrity_ok: bool = kani::any();
        let native_ok: bool = kani::any();
        let policy_coverage_ok: bool = kani::any();
        let criteria_ok: bool = kani::any();
        assert_eq!(
            admit(
                Mode::Report,
                integrity_ok,
                native_ok,
                policy_coverage_ok,
                criteria_ok
            ),
            integrity_ok && native_ok
        );
        kani::cover!(integrity_ok && native_ok && !policy_coverage_ok && !criteria_ok);
    }

    #[kani::proof]
    fn audit_admission_retains_integrity_only() {
        let integrity_ok: bool = kani::any();
        let native_ok: bool = kani::any();
        let policy_coverage_ok: bool = kani::any();
        let criteria_ok: bool = kani::any();
        assert_eq!(
            admit(
                Mode::Audit,
                integrity_ok,
                native_ok,
                policy_coverage_ok,
                criteria_ok
            ),
            integrity_ok
        );
        kani::cover!(integrity_ok && !native_ok && !policy_coverage_ok && !criteria_ok);
    }

    #[kani::proof]
    fn assess_admission_retains_all_failure_gates() {
        let integrity_ok: bool = kani::any();
        let native_ok: bool = kani::any();
        let policy_coverage_ok: bool = kani::any();
        let criteria_ok: bool = kani::any();
        assert_eq!(
            admit(
                Mode::Assess,
                integrity_ok,
                native_ok,
                policy_coverage_ok,
                criteria_ok
            ),
            integrity_ok && native_ok && policy_coverage_ok && criteria_ok
        );
        kani::cover!(integrity_ok && native_ok && policy_coverage_ok && criteria_ok);
    }

    #[kani::proof]
    fn all_and_any_errors_cannot_be_masked() {
        let all: bool = kani::any();
        let child: bool = kani::any();
        let mut after = LogicalAccumulator::new(all);
        after.observe(Ok(child));
        after.observe(Err("hidden logical error"));
        assert!(after.finish().is_err());
        let mut before = LogicalAccumulator::new(all);
        before.observe(Err("hidden logical error"));
        before.observe(Ok(child));
        assert!(before.finish().is_err());
        kani::cover!(all && !child);
        kani::cover!(!all && child);
    }

    #[kani::proof]
    // Includes byte-wise equality of the 20-byte error label; checks stay enabled.
    #[kani::unwind(22)]
    fn not_preserves_errors() {
        let result = logical_not(Err("hidden logical error"));
        kani::cover!(result.is_err());
        assert_eq!(result, Err("hidden logical error"));
    }
}

#[cfg(test)]
mod tests {
    use super::{LogicalAccumulator, Mode, admit, logical_not};

    #[test]
    fn admission_has_distinct_mode_boundaries() {
        assert!(admit(Mode::Audit, true, false, false, false));
        assert!(!admit(Mode::Report, true, false, true, true));
        assert!(admit(Mode::Report, true, true, false, false));
        assert!(!admit(Mode::Assess, true, true, false, true));
        assert!(!admit(Mode::Assess, true, true, true, false));
        assert!(admit(Mode::Assess, true, true, true, true));
    }

    #[test]
    fn logical_error_dominates_true_and_false_results() {
        for all in [true, false] {
            let mut state = LogicalAccumulator::new(all);
            state.observe(Ok(!all));
            state.observe(Err("error"));
            assert_eq!(state.finish(), Err("error"));
        }
        assert_eq!(logical_not(Ok(true)), Ok(false));
        assert_eq!(logical_not(Err("error")), Err("error"));
    }
}
