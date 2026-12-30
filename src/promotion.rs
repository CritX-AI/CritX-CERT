//! Import recorded evidence without promoting it to terminal closure.

use critx_wire::kernel::Sha256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Basis {
    RecordedEvidence,
    TerminalClosure,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Item {
    pub id: u32,
    pub goal: u32,
    pub digest: Sha256,
    pub basis: Basis,
}

impl Item {
    const EMPTY: Self = Self {
        id: 0,
        goal: 0,
        digest: Sha256::ZERO,
        basis: Basis::RecordedEvidence,
    };
}

/// One newly executed terminal-closure check and the item it supports.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Assessment {
    pub item: u32,
    pub closure: Sha256,
    pub passed: bool,
}

/// A case with room for `N` evidence items.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Case<const N: usize> {
    pub revision: u32,
    pub length: usize,
    pub items: [Item; N],
}

impl<const N: usize> Case<N> {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            revision: 0,
            length: 0,
            items: [Item::EMPTY; N],
        }
    }

    #[must_use]
    #[expect(
        clippy::indexing_slicing,
        reason = "J-FALSE-POSITIVE: index is below both length and array capacity N."
    )]
    pub fn uses(&self, id: u32) -> bool {
        let mut index = 0;
        while index < self.length && index < N {
            if self.items[index].id == id {
                return true;
            }
            index += 1;
        }
        false
    }
}

/// Append recorded-evidence items with new, pairwise distinct identities.
/// Anything else is refused and the case is left as it was.
#[must_use]
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the source index is below additions.len() and next.length < N precedes the write."
)]
pub fn fold<const N: usize>(case: &Case<N>, additions: &[Item]) -> Option<Case<N>> {
    if case.length > N {
        return None;
    }
    let mut next = *case;
    let mut index = 0;
    while index < additions.len() {
        let addition = additions[index];
        if addition.basis != Basis::RecordedEvidence || next.uses(addition.id) {
            return None;
        }
        if next.length >= N {
            return None;
        }
        next.items[next.length] = addition;
        next.length += 1;
        index += 1;
    }
    next.revision = case.revision.checked_add(1)?;
    Some(next)
}

/// Add one item on the terminal-closure basis, only when its own check ran
/// and passed and its identity is new.
#[must_use]
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: case.length >= N returns before copying and indexing the case."
)]
pub fn strict_import<const N: usize>(
    case: &Case<N>,
    assessment: &Assessment,
    item: Item,
) -> Option<Case<N>> {
    if case.length >= N {
        return None;
    }
    if !assessment.passed
        || assessment.item != item.id
        || item.basis != Basis::TerminalClosure
        || case.uses(item.id)
    {
        return None;
    }
    let mut next = *case;
    next.items[next.length] = item;
    next.length += 1;
    next.revision = case.revision.checked_add(1)?;
    Some(next)
}

/// The sidecar that carries the admission basis of one existing item.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Sidecar {
    pub item: u32,
    pub closure: Sha256,
}

/// For evidence the case already holds: a check that ran and passed yields a
/// sidecar for that item. The case is read and never written, so the item
/// and its basis stay exactly as they were.
#[must_use]
pub fn assess_existing<const N: usize>(case: &Case<N>, assessment: &Assessment) -> Option<Sidecar> {
    if assessment.passed && case.uses(assessment.item) {
        Some(Sidecar {
            item: assessment.item,
            closure: assessment.closure,
        })
    } else {
        None
    }
}

/// The composite identity of one imported claim.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct MappingKey {
    pub work: u32,
    pub contract_revision: u32,
    pub contract_reference: u32,
    pub contract_sha: Sha256,
    pub claim: u32,
    pub goal: u32,
}

/// An import request is admitted only when it is non-empty, its keys are
/// distinct, and one work identity and contract revision name one contract.
#[must_use]
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the loop guards keep left and right below keys.len()."
)]
pub fn admit_mappings(keys: &[MappingKey]) -> bool {
    if keys.is_empty() {
        return false;
    }
    let mut left = 0;
    while left < keys.len() {
        let mut right = left + 1;
        while right < keys.len() {
            let (a, b) = (&keys[left], &keys[right]);
            if a == b {
                return false;
            }
            if a.work == b.work
                && a.contract_revision == b.contract_revision
                && (a.contract_sha != b.contract_sha
                    || a.contract_reference != b.contract_reference)
            {
                return false;
            }
            right += 1;
        }
        left += 1;
    }
    true
}

#[cfg(kani)]
mod proofs {
    use super::*;

    const N: usize = 4;
    const A: usize = 2;

    /// A sidecar exists only for a passing check of an item the case holds,
    /// and it names that item and that check's closure.
    #[kani::proof]
    #[kani::unwind(6)]
    fn a_sidecar_needs_a_passing_check_of_a_held_item() {
        let case = any_case();
        let assessment: Assessment = kani::any();
        match assess_existing(&case, &assessment) {
            Some(sidecar) => {
                kani::cover!(case.length > 0);
                assert!(assessment.passed);
                assert!(case.uses(assessment.item));
                assert!(sidecar.item == assessment.item);
                assert!(sidecar.closure == assessment.closure);
            }
            None => assert!(!assessment.passed || !case.uses(assessment.item)),
        }
    }

    /// At the revision bound and at the item capacity no operation advances
    /// the case; below both, a well-formed fold does.
    #[kani::proof]
    #[kani::unwind(6)]
    fn the_revision_bound_and_the_capacity_refuse() {
        let case = any_case();
        let additions: [Item; A] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= A);
        let assessment: Assessment = kani::any();
        let item: Item = kani::any();
        kani::cover!(case.revision == u32::MAX && case.length < N && count == 1);
        kani::cover!(case.revision < u32::MAX && case.length == N && count > 0);
        if case.revision == u32::MAX {
            assert!(fold(&case, &additions[..count]).is_none());
            assert!(strict_import(&case, &assessment, item).is_none());
        }
        if case.length + count > N {
            assert!(fold(&case, &additions[..count]).is_none());
        }
        if case.length == N {
            assert!(strict_import(&case, &assessment, item).is_none());
        }
    }

    /// Admitted mappings are distinct, and one revision of one work names
    /// one contract digest and reference, including when the packet-local
    /// claim identities are equal.
    #[kani::proof]
    #[kani::unwind(6)]
    fn admitted_mappings_name_one_contract_per_revision() {
        let keys: [MappingKey; 3] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= 3);
        let result = admit_mappings(&keys[..length]);
        if length == 0 {
            kani::cover!(!result);
            assert!(!result);
        }
        let left: usize = kani::any();
        let right: usize = kani::any();
        kani::assume(left < length && right < length && left != right);
        if result {
            assert!(keys[left] != keys[right]);
            if keys[left].work == keys[right].work
                && keys[left].contract_revision == keys[right].contract_revision
            {
                kani::cover!(keys[left] != keys[right]);
                assert!(keys[left].contract_sha == keys[right].contract_sha);
                assert!(keys[left].contract_reference == keys[right].contract_reference);
            }
        }
        if keys[left].work == keys[right].work
            && keys[left].contract_revision == keys[right].contract_revision
            && keys[left].contract_sha != keys[right].contract_sha
        {
            kani::cover!(!result);
            assert!(!result);
        }
    }

    fn any_case() -> Case<N> {
        let case = Case::<N> {
            revision: kani::any(),
            length: kani::any(),
            items: kani::any(),
        };
        kani::assume(case.length <= N);
        case
    }

    /// `fold` keeps every earlier item bit for bit, appends only recorded
    /// evidence under new identities, also into an empty case, and advances
    /// the revision by one. Neither check assumes what the other needs.
    #[kani::proof]
    #[kani::unwind(6)]
    fn fold_keeps_items_and_adds_only_recorded_evidence() {
        let case = any_case();
        let additions: [Item; A] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= A);
        if let Some(next) = fold(&case, &additions[..count]) {
            kani::cover!(case.length > 0 && count == A);
            assert_eq!(next.length, case.length + count);
            assert_eq!(next.revision, case.revision + 1);
            let old: usize = kani::any();
            if old < case.length {
                assert!(next.items[old] == case.items[old]);
            }
            let added: usize = kani::any();
            if added < count {
                let position = case.length + added;
                assert!(next.items[position] == additions[added]);
                assert!(next.items[position].basis == Basis::RecordedEvidence);
                let mut index = 0;
                while index < case.length {
                    assert!(next.items[position].id != case.items[index].id);
                    index += 1;
                }
            }
        }
    }

    /// `fold` never adds an item on the terminal-closure basis.
    #[kani::proof]
    #[kani::unwind(6)]
    fn fold_refuses_the_stronger_basis() {
        let case = any_case();
        let additions: [Item; A] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= A);
        let probe: usize = kani::any();
        kani::assume(probe < count);
        kani::assume(additions[probe].basis == Basis::TerminalClosure);
        kani::cover!(case.length == 0 && count == 1 && case.revision < u32::MAX);
        assert!(fold(&case, &additions[..count]).is_none());
    }

    /// `strict_import` adds the stronger basis only for its own passing
    /// check, keeps every earlier item, and a failed check imports nothing.
    #[kani::proof]
    #[kani::unwind(6)]
    fn strict_import_needs_its_own_passing_check() {
        let case = any_case();
        let assessment: Assessment = kani::any();
        let item: Item = kani::any();
        match strict_import(&case, &assessment, item) {
            Some(next) => {
                assert!(assessment.passed);
                assert!(assessment.item == item.id);
                assert!(item.basis == Basis::TerminalClosure);
                assert_eq!(next.length, case.length + 1);
                assert!(next.items[case.length] == item);
                let old: usize = kani::any();
                kani::assume(old < case.length);
                kani::cover!(old == 0);
                assert!(next.items[old] == case.items[old]);
                assert!(case.items[old].id != item.id);
            }
            None => {}
        }
        if !assessment.passed {
            kani::cover!(case.length < N && assessment.item == item.id);
            assert!(strict_import(&case, &assessment, item).is_none());
        }
    }

    /// Two operations in sequence: the basis of every original item is the
    /// same afterwards, whatever is folded or imported.
    #[kani::proof]
    #[kani::unwind(6)]
    fn a_sequence_of_operations_never_changes_an_earlier_basis() {
        let case = any_case();
        let additions: [Item; 1] = kani::any();
        let assessment: Assessment = kani::any();
        let item: Item = kani::any();
        let first_is_fold: bool = kani::any();
        let middle = if first_is_fold {
            fold(&case, &additions)
        } else {
            strict_import(&case, &assessment, item)
        };
        if let Some(middle) = middle {
            let last = if first_is_fold {
                strict_import(&middle, &assessment, item)
            } else {
                fold(&middle, &additions)
            };
            if let Some(last) = last {
                let old: usize = kani::any();
                if old < case.length {
                    kani::cover!(first_is_fold);
                    kani::cover!(!first_is_fold);
                    assert!(last.items[old] == case.items[old]);
                    assert!(last.items[old].basis == case.items[old].basis);
                }
                // The only terminal-closure item added is the imported one,
                // also when the case was empty.
                let position: usize = kani::any();
                if position >= case.length
                    && position < last.length
                    && last.items[position].basis == Basis::TerminalClosure
                {
                    kani::cover!(case.length == 0);
                    assert!(last.items[position] == item);
                    assert!(assessment.passed);
                }
            }
        }
    }
}
