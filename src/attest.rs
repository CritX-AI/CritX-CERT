//! Attestations, decisions and the rules that count them.
//!
//! What it takes for a rule of the assurance plan to be met: which
//! attestations count toward it and how many distinct signers they have.
//! Nothing here verifies a signature. `verified` is the result of a
//! verification the operator ran with their own trust material, and the pins
//! are the operator's; who holds a key is outside this kernel.

use critx_wire::kernel::Sha256;

/// What an attestation names: an occurrence and its exact digest.
/// Lean: `Subject`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Subject {
    pub id: u32,
    pub digest: Sha256,
}

/// Lean: `Attestation`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Attestation<'a> {
    pub id: u32,
    /// The kind of statement: a signature, a review, a verdict, an
    /// acceptance, an authorization.
    pub statement: u32,
    /// What the statement concludes, where it concludes something: a
    /// verdict's `approve` or `revise`, a review's `accepted`.
    pub result: Option<u32>,
    pub signer: u32,
    pub subjects: &'a [Subject],
    /// The action an authorization names.
    pub action: Option<u32>,
    pub not_before: u64,
    pub expires: Option<u64>,
    /// A bound verification receipt reports the signature as verified.
    pub verified: bool,
}

/// One trust pin of the operator. Lean: `Pin`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Pin {
    pub signer: u32,
    pub role: u32,
    pub person: bool,
}

/// Lean: `Rule`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rule<'a> {
    pub statement: u32,
    /// The result an attestation must conclude to count; `None` asks for
    /// none in particular.
    pub result: Option<u32>,
    pub subject: Subject,
    pub action: Option<u32>,
    pub role: u32,
    pub min_signers: usize,
    pub verified: bool,
    pub person: bool,
    /// Roles a counted signer may not also hold.
    pub apart: &'a [u32],
}

/// The attestation names that identifier with that digest. Lean: `covers`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: index is below subjects.len() in the loop guard."
)]
pub fn covers(attestation: &Attestation<'_>, subject: &Subject) -> bool {
    let mut index = 0;
    while index < attestation.subjects.len() {
        let named = attestation.subjects[index];
        if named.id == subject.id && named.digest == subject.digest {
            return true;
        }
        index += 1;
    }
    false
}

/// Lean: `inForce`.
pub fn in_force(attestation: &Attestation<'_>, as_of: u64) -> bool {
    attestation.not_before <= as_of
        && match attestation.expires {
            None => true,
            Some(end) => as_of < end,
        }
}

/// A pin gives the signer the role; with `person`, a pin of a person does.
/// Lean: `holds`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: index is below pins.len() in the loop guard."
)]
pub fn holds(pins: &[Pin], signer: u32, role: u32, person: bool) -> bool {
    let mut index = 0;
    while index < pins.len() {
        let pin = pins[index];
        if pin.signer == signer && pin.role == role && (!person || pin.person) {
            return true;
        }
        index += 1;
    }
    false
}

fn same_action(left: Option<u32>, right: Option<u32>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// The rule names no result, or the attestation's result is the rule's.
fn result_as_asked(asked: Option<u32>, concluded: Option<u32>) -> bool {
    match (asked, concluded) {
        (None, _) => true,
        (Some(asked), Some(concluded)) => asked == concluded,
        (Some(_), None) => false,
    }
}

/// The attestation counts toward the rule. Its statement is the rule's, and
/// its result is the rule's when the rule names one. Lean: `counts`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: index is below apart.len() in the loop guard."
)]
pub fn counts(pins: &[Pin], rule: &Rule<'_>, as_of: u64, attestation: &Attestation<'_>) -> bool {
    if attestation.statement != rule.statement
        || !result_as_asked(rule.result, attestation.result)
        || !covers(attestation, &rule.subject)
        || !same_action(attestation.action, rule.action)
        || !in_force(attestation, as_of)
        || (rule.verified && !attestation.verified)
        || !holds(pins, attestation.signer, rule.role, rule.person)
    {
        return false;
    }
    let mut index = 0;
    while index < rule.apart.len() {
        if holds(pins, attestation.signer, rule.apart[index], false) {
            return false;
        }
        index += 1;
    }
    true
}

/// The number of distinct signers whose attestations count toward the rule.
/// Lean: the length of `signers`.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: earlier < index < attestations.len() in the nested loops."
)]
pub fn signers(
    pins: &[Pin],
    rule: &Rule<'_>,
    as_of: u64,
    attestations: &[Attestation<'_>],
) -> usize {
    let mut count = 0_usize;
    let mut index = 0;
    while index < attestations.len() {
        if counts(pins, rule, as_of, &attestations[index]) {
            let mut fresh = true;
            let mut earlier = 0;
            while earlier < index {
                if attestations[earlier].signer == attestations[index].signer
                    && counts(pins, rule, as_of, &attestations[earlier])
                {
                    fresh = false;
                }
                earlier += 1;
            }
            if fresh {
                count += 1;
            }
        }
        index += 1;
    }
    count
}

/// The rule is met: it asks for at least one signer and that many distinct
/// signers have an attestation that counts. Lean: `met`.
pub fn met(pins: &[Pin], rule: &Rule<'_>, as_of: u64, attestations: &[Attestation<'_>]) -> bool {
    0 < rule.min_signers && rule.min_signers <= signers(pins, rule, as_of, attestations)
}

/// Every rule of the plan is met. Lean: `allMet`.
#[cfg(kani)]
pub fn all_met(
    pins: &[Pin],
    rules: &[Rule<'_>],
    as_of: u64,
    attestations: &[Attestation<'_>],
) -> bool {
    let mut index = 0;
    while index < rules.len() {
        if !met(pins, &rules[index], as_of, attestations) {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // The harnesses about one attestation give it up to two subjects, with
    // up to three pins and a rule that keeps up to two roles apart and asks
    // for 0 to 255 signers. Identifiers, roles, statements, actions, digests
    // and times are any values.
    const A: usize = 3;
    const S: usize = 2;
    const PINS: usize = 3;
    const Q: usize = 2;

    #[derive(Clone, Copy, kani::Arbitrary)]
    struct Signed {
        id: u32,
        statement: u32,
        result: Option<u32>,
        signer: u32,
        subjects: [Subject; S],
        subject_length: usize,
        action: Option<u32>,
        not_before: u64,
        expires: Option<u64>,
        verified: bool,
    }

    impl Signed {
        fn view(&self) -> Attestation<'_> {
            Attestation {
                id: self.id,
                statement: self.statement,
                result: self.result,
                signer: self.signer,
                subjects: &self.subjects[..self.subject_length],
                action: self.action,
                not_before: self.not_before,
                expires: self.expires,
                verified: self.verified,
            }
        }
    }

    fn any_signed() -> Signed {
        let signed: Signed = kani::any();
        kani::assume(signed.subject_length <= S);
        signed
    }

    #[derive(Clone, Copy, kani::Arbitrary)]
    struct Asked {
        statement: u32,
        result: Option<u32>,
        subject: Subject,
        action: Option<u32>,
        role: u32,
        min_signers: u8,
        verified: bool,
        person: bool,
        apart: [u32; Q],
        apart_length: usize,
    }

    impl Asked {
        fn view(&self) -> Rule<'_> {
            Rule {
                statement: self.statement,
                result: self.result,
                subject: self.subject,
                action: self.action,
                role: self.role,
                min_signers: self.min_signers as usize,
                verified: self.verified,
                person: self.person,
                apart: &self.apart[..self.apart_length],
            }
        }
    }

    fn any_asked() -> Asked {
        let asked: Asked = kani::any();
        kani::assume(asked.apart_length <= Q);
        asked
    }

    fn any_pins() -> ([Pin; PINS], usize) {
        let pins: [Pin; PINS] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= PINS);
        (pins, length)
    }

    /// Some pin gives the signer the role, by an independent scan.
    fn pinned(pins: &[Pin], signer: u32, role: u32, person_only: bool) -> bool {
        let mut found = false;
        let mut index = 0;
        while index < pins.len() {
            if pins[index].signer == signer
                && pins[index].role == role
                && (pins[index].person || !person_only)
            {
                found = true;
            }
            index += 1;
        }
        found
    }

    /// Lean: `counts_parts` (and the definition of `counts`, both ways). An
    /// attestation counts exactly when the statement and the action are the
    /// rule's, its result is the rule's where the rule names one, it names
    /// the rule's subject with its digest, it is in force,
    /// it is verified where the rule asks for that, a pin gives its signer
    /// the role (of a person where the rule asks for one), and no pin gives
    /// the signer a role the rule keeps apart.
    /// Bound: 2 subjects, 3 pins, 2 roles apart.
    #[kani::proof]
    #[kani::unwind(4)]
    fn a_counting_attestation_satisfies_every_part() {
        let signed = any_signed();
        let asked = any_asked();
        let (pins, pin_length) = any_pins();
        let pins = &pins[..pin_length];
        let as_of: u64 = kani::any();
        let (attestation, rule) = (signed.view(), asked.view());
        let mut names = false;
        let mut index = 0;
        while index < signed.subject_length {
            if signed.subjects[index] == asked.subject {
                names = true;
            }
            index += 1;
        }
        let in_time = signed.not_before <= as_of
            && match signed.expires {
                None => true,
                Some(end) => as_of < end,
            };
        let mut separated = false;
        let mut index = 0;
        while index < asked.apart_length {
            if pinned(pins, signed.signer, asked.apart[index], false) {
                separated = true;
            }
            index += 1;
        }
        let as_asked = match asked.result {
            None => true,
            Some(named) => signed.result == Some(named),
        };
        let every_part = signed.statement == asked.statement
            && as_asked
            && names
            && signed.action == asked.action
            && in_time
            && (!asked.verified || signed.verified)
            && pinned(pins, signed.signer, asked.role, asked.person)
            && !separated;
        kani::cover!(every_part);
        assert!(counts(pins, &rule, as_of, &attestation) == every_part);
        assert!(covers(&attestation, &asked.subject) == names);
        assert!(in_force(&attestation, as_of) == in_time);
        assert!(
            holds(pins, signed.signer, asked.role, asked.person)
                == pinned(pins, signed.signer, asked.role, asked.person)
        );
    }

    /// Lean: `no_transfer`, `other_digest_not_covered`, `covers_iff`,
    /// `uncovered_never_counts`. An attestation of an original does not
    /// cover a derivative: the same identifier with another digest, or the
    /// same digest under another identifier, is another subject; and an
    /// attestation that does not cover the rule's subject never counts.
    /// Bound: 2 subjects, 3 pins.
    #[kani::proof]
    #[kani::unwind(4)]
    fn another_digest_under_the_same_identifier_is_not_covered() {
        let signed = any_signed();
        let attestation = signed.view();
        let original: Subject = kani::any();
        let derivative: Subject = kani::any();
        let mut only_original = true;
        let mut index = 0;
        while index < signed.subject_length {
            if signed.subjects[index] != original {
                only_original = false;
            }
            index += 1;
        }
        if only_original && (derivative.digest != original.digest || derivative.id != original.id) {
            kani::cover!(signed.subject_length > 0 && derivative.id == original.id);
            assert!(!covers(&attestation, &derivative));
        }
        let asked = any_asked();
        let (pins, pin_length) = any_pins();
        let as_of: u64 = kani::any();
        if !covers(&attestation, &asked.subject) {
            kani::cover!(signed.subject_length > 0);
            assert!(!counts(
                &pins[..pin_length],
                &asked.view(),
                as_of,
                &attestation
            ));
        }
    }

    /// Lean: `unpinned_never_counts`. A signer the operator did not pin
    /// never counts. Bound: 2 subjects, 3 pins, 2 roles apart.
    #[kani::proof]
    #[kani::unwind(4)]
    fn an_unpinned_signer_never_counts() {
        let signed = any_signed();
        let asked = any_asked();
        let (pins, pin_length) = any_pins();
        let as_of: u64 = kani::any();
        let mut index = 0;
        while index < pin_length {
            kani::assume(pins[index].signer != signed.signer);
            index += 1;
        }
        kani::cover!(pin_length == PINS && signed.subject_length > 0);
        assert!(!counts(
            &pins[..pin_length],
            &asked.view(),
            as_of,
            &signed.view()
        ));
    }

    /// Lean: `expired_never_counts`, `early_never_counts`. An attestation at
    /// or past its expiry, or before it is valid, never counts.
    /// Bound: 2 subjects, 3 pins, 2 roles apart.
    #[kani::proof]
    #[kani::unwind(4)]
    fn an_expired_or_early_attestation_never_counts() {
        let signed = any_signed();
        let asked = any_asked();
        let (pins, pin_length) = any_pins();
        let as_of: u64 = kani::any();
        let expired = match signed.expires {
            Some(end) => end <= as_of,
            None => false,
        };
        if expired || as_of < signed.not_before {
            kani::cover!(expired && as_of >= signed.not_before);
            kani::cover!(!expired && as_of < signed.not_before);
            assert!(!counts(
                &pins[..pin_length],
                &asked.view(),
                as_of,
                &signed.view()
            ));
        }
    }

    /// Lean: `declared_never_counts`. Where the rule asks for a verified
    /// signature, a declared one never counts.
    /// Bound: 2 subjects, 3 pins, 2 roles apart.
    #[kani::proof]
    #[kani::unwind(4)]
    fn a_declared_signature_never_counts_where_a_verified_one_is_required() {
        let signed = any_signed();
        let asked = any_asked();
        let (pins, pin_length) = any_pins();
        let as_of: u64 = kani::any();
        kani::assume(asked.verified && !signed.verified);
        kani::cover!(signed.subject_length > 0 && pin_length > 0);
        assert!(!counts(
            &pins[..pin_length],
            &asked.view(),
            as_of,
            &signed.view()
        ));
    }

    /// Lean: `tool_never_counts`. Where the rule asks for a person, a signer
    /// whose pins are all for a tool never counts.
    /// Bound: 2 subjects, 3 pins, 2 roles apart.
    #[kani::proof]
    #[kani::unwind(4)]
    fn a_tool_never_counts_where_a_person_is_required() {
        let signed = any_signed();
        let asked = any_asked();
        let (pins, pin_length) = any_pins();
        let as_of: u64 = kani::any();
        kani::assume(asked.person);
        let mut index = 0;
        while index < pin_length {
            kani::assume(pins[index].signer != signed.signer || !pins[index].person);
            index += 1;
        }
        kani::cover!(
            pin_length > 0 && pins[0].signer == signed.signer && pins[0].role == asked.role
        );
        assert!(!counts(
            &pins[..pin_length],
            &asked.view(),
            as_of,
            &signed.view()
        ));
    }

    /// Lean: `other_action_never_counts`. An authorization of one action
    /// never counts for another, and one without an action never for a rule
    /// that names one. Bound: 2 subjects, 3 pins, 2 roles apart.
    #[kani::proof]
    #[kani::unwind(4)]
    fn an_authorization_of_another_action_never_counts() {
        let signed = any_signed();
        let asked = any_asked();
        let (pins, pin_length) = any_pins();
        let as_of: u64 = kani::any();
        kani::assume(signed.action != asked.action);
        kani::cover!(signed.action.is_some() && asked.action.is_some());
        assert!(!counts(
            &pins[..pin_length],
            &asked.view(),
            as_of,
            &signed.view()
        ));
    }

    /// Lean: `other_result_never_counts`. Where the rule names a result, an
    /// attestation with another result or with none never counts: a verdict
    /// `revise` does not count toward a rule that asks for `approve`.
    /// Bound: 2 subjects, 3 pins, 2 roles apart.
    #[kani::proof]
    #[kani::unwind(4)]
    fn another_result_never_counts_where_the_rule_names_one() {
        let signed = any_signed();
        let asked = any_asked();
        let (pins, pin_length) = any_pins();
        let as_of: u64 = kani::any();
        let named: u32 = kani::any();
        kani::assume(asked.result == Some(named));
        kani::assume(signed.result != Some(named));
        kani::cover!(signed.result.is_some());
        assert!(!counts(
            &pins[..pin_length],
            &asked.view(),
            as_of,
            &signed.view()
        ));
    }

    /// Lean: `separated_never_counts`. A signer who also holds a role the
    /// rule keeps apart never counts.
    /// Bound: 2 subjects, 3 pins, 2 roles apart.
    #[kani::proof]
    #[kani::unwind(4)]
    fn a_signer_in_a_separated_role_never_counts() {
        let signed = any_signed();
        let asked = any_asked();
        let (pins, pin_length) = any_pins();
        let as_of: u64 = kani::any();
        let apart: usize = kani::any();
        let pin: usize = kani::any();
        kani::assume(apart < asked.apart_length && pin < pin_length);
        kani::assume(pins[pin].signer == signed.signer && pins[pin].role == asked.apart[apart]);
        kani::cover!(
            pins[pin].role != asked.role
                && pinned(&pins[..pin_length], signed.signer, asked.role, asked.person)
        );
        assert!(!counts(
            &pins[..pin_length],
            &asked.view(),
            as_of,
            &signed.view()
        ));
    }

    // The harnesses about rules treat `counts` as given. Their lists hold up
    // to three attestations that each name one subject, with three pins and a
    // rule that keeps one role apart. An attestation that does not count, a
    // pin of a signer nobody is, and a separated role nobody holds are among
    // them, so every combination of counting and not counting attestations
    // is covered.
    #[derive(Clone, Copy, kani::Arbitrary)]
    struct Single {
        id: u32,
        statement: u32,
        result: Option<u32>,
        signer: u32,
        subject: [Subject; 1],
        action: Option<u32>,
        not_before: u64,
        expires: Option<u64>,
        verified: bool,
    }

    impl Single {
        fn view(&self) -> Attestation<'_> {
            Attestation {
                id: self.id,
                statement: self.statement,
                result: self.result,
                signer: self.signer,
                subjects: &self.subject,
                action: self.action,
                not_before: self.not_before,
                expires: self.expires,
                verified: self.verified,
            }
        }
    }

    #[derive(Clone, Copy, kani::Arbitrary)]
    struct Quorum {
        statement: u32,
        result: Option<u32>,
        subject: Subject,
        action: Option<u32>,
        role: u32,
        min_signers: u8,
        verified: bool,
        person: bool,
        apart: [u32; 1],
    }

    impl Quorum {
        fn view(&self) -> Rule<'_> {
            Rule {
                statement: self.statement,
                result: self.result,
                subject: self.subject,
                action: self.action,
                role: self.role,
                min_signers: self.min_signers as usize,
                verified: self.verified,
                person: self.person,
                apart: &self.apart,
            }
        }
    }

    struct World {
        signed: [Single; A],
        length: usize,
        asked: Quorum,
        pins: [Pin; PINS],
        as_of: u64,
    }

    fn any_world() -> World {
        let world = World {
            signed: kani::any(),
            length: kani::any(),
            asked: kani::any(),
            pins: kani::any(),
            as_of: kani::any(),
        };
        kani::assume(world.length <= A);
        world
    }

    fn views(world: &World) -> [Attestation<'_>; A] {
        [
            world.signed[0].view(),
            world.signed[1].view(),
            world.signed[2].view(),
        ]
    }

    /// Lean: `zero_signers_never_met`, `nothing_meets_nothing`. A rule that
    /// asks for no signer is never met, and no rule is met by no attestation.
    /// Bound: 3 attestations.
    #[kani::proof]
    #[kani::unwind(4)]
    fn a_rule_for_no_signer_is_never_met() {
        let world = any_world();
        let all = views(&world);
        let rule = world.asked.view();
        if world.asked.min_signers == 0 || world.length == 0 {
            kani::cover!(world.asked.min_signers == 0 && world.length > 0);
            kani::cover!(world.asked.min_signers > 0 && world.length == 0);
            assert!(!met(&world.pins, &rule, world.as_of, &all[..world.length]));
        }
    }

    /// Lean: `met_sound` (with `distinct_nodup`, `mem_distinct`). A met rule
    /// has at least `min_signers` distinct signers, each with an attestation
    /// that counts. The number is compared with an independent count that
    /// keeps the last attestation of each signer where the kernel keeps the
    /// first. Bound: 3 attestations.
    #[kani::proof]
    #[kani::unwind(4)]
    fn a_met_rule_has_its_number_of_distinct_signers() {
        let world = any_world();
        let all = views(&world);
        let rule = world.asked.view();
        let pins = &world.pins;
        let listed = &all[..world.length];
        let counting = [
            counts(pins, &rule, world.as_of, &all[0]),
            counts(pins, &rule, world.as_of, &all[1]),
            counts(pins, &rule, world.as_of, &all[2]),
        ];
        let mut distinct = 0_usize;
        let mut index = 0;
        while index < world.length {
            if counting[index] {
                let mut last = true;
                let mut later = index + 1;
                while later < world.length {
                    if all[later].signer == all[index].signer && counting[later] {
                        last = false;
                    }
                    later += 1;
                }
                if last {
                    distinct += 1;
                }
            }
            index += 1;
        }
        let number = signers(pins, &rule, world.as_of, listed);
        assert!(number == distinct);
        assert!(number <= world.length);
        let is_met = met(pins, &rule, world.as_of, listed);
        assert!(
            is_met == (world.asked.min_signers > 0 && world.asked.min_signers as usize <= distinct)
        );
        kani::cover!(is_met && distinct >= 2);
        if is_met {
            assert!(distinct >= 1);
        }
    }

    /// Lean: `one_signer_counts_once`, `quorum_needs_distinct_signers`. The
    /// attestations of one signer count once, so they never meet a rule for
    /// two signers, however many they are. Bound: 3 attestations.
    #[kani::proof]
    #[kani::unwind(4)]
    fn attestations_of_one_signer_never_meet_a_rule_for_two() {
        let world = any_world();
        kani::assume(world.signed[1].signer == world.signed[0].signer);
        kani::assume(world.signed[2].signer == world.signed[0].signer);
        let all = views(&world);
        let rule = world.asked.view();
        let listed = &all[..world.length];
        assert!(signers(&world.pins, &rule, world.as_of, listed) <= 1);
        if world.asked.min_signers >= 2 {
            kani::cover!(world.length == A);
            assert!(!met(&world.pins, &rule, world.as_of, listed));
        }
    }

    /// Lean: `met_monotone` (with `nodup_subset_length`), for lists that
    /// differ by one attestation. A list of three or of two attestations has
    /// at least the distinct signers of the same list without any one of
    /// them, and meets every rule that the shorter list meets.
    /// Bound: 3 attestations.
    #[kani::proof]
    #[kani::unwind(4)]
    fn a_further_attestation_never_unmeets_a_rule() {
        let world = any_world();
        let all = views(&world);
        let rule = world.asked.view();
        let pins = &world.pins;
        let as_of = world.as_of;
        let whole = signers(pins, &rule, as_of, &all);
        let whole_met = met(pins, &rule, as_of, &all);
        let without = [[all[1], all[2]], [all[0], all[2]], [all[0], all[1]]];
        assert!(signers(pins, &rule, as_of, &without[0]) <= whole);
        assert!(signers(pins, &rule, as_of, &without[1]) <= whole);
        assert!(signers(pins, &rule, as_of, &without[2]) <= whole);
        if met(pins, &rule, as_of, &without[0])
            || met(pins, &rule, as_of, &without[1])
            || met(pins, &rule, as_of, &without[2])
        {
            kani::cover!(whole_met);
            assert!(whole_met);
        }
        // From one attestation to two, at either end.
        let pair = signers(pins, &rule, as_of, &all[..2]);
        assert!(signers(pins, &rule, as_of, &all[..1]) <= pair);
        assert!(signers(pins, &rule, as_of, &all[1..2]) <= pair);
        if met(pins, &rule, as_of, &all[..1]) || met(pins, &rule, as_of, &all[1..2]) {
            kani::cover!(pair > 0);
            assert!(met(pins, &rule, as_of, &all[..2]));
        }
    }

    /// Lean: `unmet_rule_blocks`. One unmet rule leaves the plan's rules
    /// unmet, and a plan is met exactly when each of its rules is; a plan
    /// without a rule is met. Bound: 2 rules, 2 attestations.
    #[kani::proof]
    #[kani::unwind(4)]
    fn one_unmet_rule_leaves_the_plan_unmet() {
        let signed: [Single; 2] = kani::any();
        let listed = [signed[0].view(), signed[1].view()];
        let asked: [Quorum; 2] = kani::any();
        let rules = [asked[0].view(), asked[1].view()];
        let pins: [Pin; PINS] = kani::any();
        let as_of: u64 = kani::any();
        let first_met = met(&pins, &rules[0], as_of, &listed);
        let second_met = met(&pins, &rules[1], as_of, &listed);
        kani::cover!(first_met && !second_met);
        assert!(all_met(&pins, &rules, as_of, &listed) == (first_met && second_met));
        assert!(all_met(&pins, &rules[..1], as_of, &listed) == first_met);
        assert!(all_met(&pins, &rules[..0], as_of, &listed));
    }
}
