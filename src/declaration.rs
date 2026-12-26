//! A detached declaration must pin the selected inventory directly.
//! Implements: AC-14-3
use crate::{ArtifactSet, Bytes, Code, ExamResult, Key, Limits, RecordRef, Refusal, raw};
use std::collections::BTreeMap;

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
}
