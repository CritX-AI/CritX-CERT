//! Count distinct pinned signers for selected subjects. Never verifies a signature.
use crate::{attest, carrier};
use critx_wire::{
    Digest,
    kernel::Sha256,
    packet::{
        Attestation, AttestationResult, AttestationSources, OccurrenceRef, PrincipalClass, Rule,
        Statement, Table, TrustPins, UtcTime,
    },
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
fn number<T: PartialEq>(all: &[T], v: &T) -> u32 {
    all.iter()
        .position(|x| x == v)
        .and_then(|i| u32::try_from(i).ok())
        .unwrap_or(u32::MAX)
}
#[expect(
    clippy::expect_used,
    reason = "J-FALSE-POSITIVE: the typed digest guarantees two 32-digit hex halves."
)]
fn kernel_digest(d: &Digest) -> Sha256 {
    let hex = &d.as_str()[7..];
    Sha256 {
        high: u128::from_str_radix(&hex[..32], 16).expect("typed digest"),
        low: u128::from_str_radix(&hex[32..], 16).expect("typed digest"),
    }
}
/// What the rule evaluation needs of one attestation of the packet.
pub(crate) struct Signed<'a> {
    pub attestation: &'a Attestation,
    pub verified: bool,
}

/// Why a rule is not evaluated, or whether it is met for one subject.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RuleOutcome {
    Met,
    Unmet,
    NoPins,
    NoTime,
}

/// Texts as numbers: equal text, equal number.
#[derive(Default)]
struct Numbers(BTreeMap<String, u32>);

impl Numbers {
    fn of(&mut self, text: &str) -> u32 {
        let next = u32::try_from(self.0.len()).unwrap_or(u32::MAX);
        *self.0.entry(text.to_owned()).or_insert(next)
    }
}

/// Whole milliseconds since the epoch; a time before it counts as the epoch.
fn millis(time: &UtcTime) -> u64 {
    u64::try_from(time.millis()).unwrap_or(0)
}

/// The rule is met for the subject when at least `min_signers` distinct
/// signers have an attestation that counts, by the attestation kernel. The
/// subject is an item's kernel number and its declared digest.
pub(crate) fn rule_outcome(
    rule: &Rule,
    subject: (u32, &Digest),
    signed: &[Signed<'_>],
    table: &Table<'_>,
    pins: Option<&TrustPins>,
    as_of: Option<u64>,
) -> RuleOutcome {
    let Some(pins) = pins else {
        return RuleOutcome::NoPins;
    };
    let Some(as_of) = as_of else {
        return RuleOutcome::NoTime;
    };
    let (mut signers, mut roles, mut actions) =
        (Numbers::default(), Numbers::default(), Numbers::default());
    let kernel_pins: Vec<attest::Pin> = pins
        .pins
        .iter()
        .map(|pin| attest::Pin {
            signer: signers.of(&pin.signer),
            role: roles.of(&pin.role),
            person: pin.class == PrincipalClass::Person,
        })
        .collect();
    let apart: Vec<u32> = rule.apart.iter().map(|role| roles.of(role)).collect();
    let kernel_rule = attest::Rule {
        statement: number(Statement::ALL, &rule.statement),
        result: rule
            .result
            .map(|result| number(AttestationResult::ALL, &result)),
        subject: attest::Subject {
            id: subject.0,
            digest: kernel_digest(subject.1),
        },
        action: rule.action.as_deref().map(|action| actions.of(action)),
        role: roles.of(&rule.role),
        min_signers: usize::try_from(rule.min_signers).unwrap_or(usize::MAX),
        verified: rule.verified,
        person: rule.person,
        apart: &apart,
    };
    let counted: Vec<&Signed<'_>> = signed
        .iter()
        // A statement of a profile counts toward a rule exactly where the
        // rule names it or its base: a rule that names the base is met in
        // the image, and a rule that names the new statement counts no other.
        .filter(|signed| {
            rule.statement_name
                .as_ref()
                .is_none_or(|name| signed.attestation.statement_name.as_ref() == Some(name))
        })
        .collect();
    let subjects: Vec<Vec<attest::Subject>> = counted
        .iter()
        .map(|signed| {
            signed
                .attestation
                .subjects
                .iter()
                .map(|named| attest::Subject {
                    id: table.id(&named.occurrence).unwrap_or(0),
                    digest: kernel_digest(&named.sha256),
                })
                .collect()
        })
        .collect();
    let attestations: Vec<attest::Attestation<'_>> = counted
        .iter()
        .zip(&subjects)
        .enumerate()
        .map(|(index, (signed, subjects))| attest::Attestation {
            id: u32::try_from(index).unwrap_or(u32::MAX),
            statement: number(Statement::ALL, &signed.attestation.statement),
            result: signed
                .attestation
                .result
                .map(|result| number(AttestationResult::ALL, &result)),
            signer: signers.of(&signed.attestation.signer.id),
            subjects,
            action: signed
                .attestation
                .action
                .as_deref()
                .map(|action| actions.of(action)),
            not_before: millis(&signed.attestation.not_before),
            expires: signed.attestation.expires.as_ref().map(millis),
            verified: signed.verified,
        })
        .collect();
    if quorum(&kernel_pins, &kernel_rule, as_of, &attestations) {
        RuleOutcome::Met
    } else {
        RuleOutcome::Unmet
    }
}
// Group by signer before calling the recorded kernel. A pin cannot
// affect another signer. Keep all roles for separation checks, and
// count only the first qualifying attestation of each signer.
fn quorum(
    pins: &[attest::Pin],
    rule: &attest::Rule<'_>,
    as_of: u64,
    signed: &[attest::Attestation<'_>],
) -> bool {
    let apart: BTreeSet<_> = rule.apart.iter().copied().collect();
    let mut blocked = BTreeSet::new();
    let mut eligible = BTreeMap::new();
    for pin in pins {
        if apart.contains(&pin.role) {
            blocked.insert(pin.signer);
        }
        if pin.role == rule.role && (!rule.person || pin.person) {
            eligible.insert(pin.signer, pin);
        }
    }
    // Separation was checked over all pins, even those for other roles.
    let one = attest::Rule {
        min_signers: 1,
        apart: &[],
        ..*rule
    };
    let mut counted = 0;
    for statement in signed {
        if !blocked.contains(&statement.signer)
            && let Some(&pin) = eligible.get(&statement.signer)
            && attest::met(
                std::slice::from_ref(pin),
                &one,
                as_of,
                std::slice::from_ref(statement),
            )
        {
            eligible.remove(&statement.signer);
            counted += 1;
        }
    }
    rule.min_signers > 0 && counted >= rule.min_signers
}

#[derive(Debug, PartialEq)]
pub(crate) enum Verdict {
    NotChecked(&'static str),
    Fail(&'static str),
    Pass,
}
pub(crate) fn attestation_verified(
    sources: &AttestationSources<'_>,
    attestation: &Attestation,
    pins: Option<&TrustPins>,
    json: critx_wire::JsonLimits,
) -> Verdict {
    let (Some(_), Some(_)) = (&attestation.bundle, &attestation.receipt) else {
        return Verdict::NotChecked("no_receipt");
    };
    // 1. The bundle is a signed-release manifest that lists every subject's digest.
    let Some(bundle_bytes) = sources.bundle else {
        return Verdict::Fail("bundle_unavailable");
    };
    let Ok(manifest) = critx_wire::parse_bounded_json(bundle_bytes, json) else {
        return Verdict::Fail("bundle_not_a_signed_release");
    };
    let Ok(artifacts) = carrier::signed_release(&manifest) else {
        return Verdict::Fail("bundle_not_a_signed_release");
    };
    let digests: BTreeSet<_> = artifacts.iter().map(|a| a.sha256.as_str()).collect();
    let listed = |subject: &OccurrenceRef| digests.contains(subject.sha256.as_str());
    if !attestation.subjects.iter().all(listed) {
        return Verdict::Fail("subject_not_in_bundle");
    }
    // 2. The receipt reports success for that manifest and names the signer.
    let Some(receipt_bytes) = sources.receipt else {
        return Verdict::Fail("receipt_unavailable");
    };
    let Ok(receipt) = critx_wire::parse_bounded_json(receipt_bytes, json) else {
        return Verdict::Fail("receipt_not_a_verification");
    };
    let result = receipt.get("result");
    let status = result
        .and_then(|result| result.get("signature_status"))
        .and_then(Value::as_str);
    if receipt.get("ok") != Some(&Value::Bool(true))
        || receipt.get("command").and_then(Value::as_str) != Some("artifact-verify")
        || !matches!(
            status,
            Some("verified_code_signing" | "verified_openpgp_signature" | "verified_test_only")
        )
    {
        return Verdict::Fail("receipt_not_a_verification");
    }
    if result.and_then(|result| result.get("manifest")) != Some(&manifest) {
        return Verdict::Fail("receipt_for_another_bundle");
    }
    let named = |path: &[&str]| {
        path.iter()
            .try_fold(result?, |value, member| value.get(member))
            .and_then(Value::as_str)
    };
    let signers = [
        named(&["manifest", "signer_sha256"]),
        named(&["openpgp", "fingerprint"]),
        named(&["openpgp", "primary_fingerprint"]),
    ];
    if !signers.contains(&Some(attestation.signer.id.as_str())) {
        return Verdict::Fail("receipt_names_another_signer");
    }
    // 3. The operator's pins hold that signer.
    let test_only = status == Some("verified_test_only")
        || manifest.get("test_only") == Some(&Value::Bool(true));
    match pins {
        None => Verdict::Fail("no_pins"),
        // A verification made in test-only mode says so, and does not make
        // the attestation verified.
        Some(pins) if pins.names(&attestation.signer.id) && test_only => {
            Verdict::NotChecked("test_only")
        }
        Some(pins) if pins.names(&attestation.signer.id) => Verdict::Pass,
        Some(_) => Verdict::Fail("signer_not_pinned"),
    }
}

#[cfg(test)]
#[test]
fn duplicate_signatures_and_separated_roles_preserve_the_kernel_quorum() {
    let subject = attest::Subject {
        id: 1,
        digest: Sha256 { high: 1, low: 2 },
    };
    let pin = |signer, role, person| attest::Pin {
        signer,
        role,
        person,
    };
    let pins = [
        pin(1, 1, true),
        pin(2, 1, true),
        pin(2, 2, true),
        pin(3, 1, false),
        pin(4, 1, true),
    ];
    let signed = [1, 1, 2, 3, 4].map(|signer| attest::Attestation {
        id: signer,
        signer,
        statement: 1,
        result: None,
        subjects: std::slice::from_ref(&subject),
        action: None,
        not_before: 1,
        expires: None,
        verified: true,
    });
    for min_signers in 0..=4 {
        let rule = attest::Rule {
            statement: 1,
            result: None,
            subject,
            action: None,
            role: 1,
            min_signers,
            verified: true,
            person: true,
            apart: &[2],
        };
        assert_eq!(
            quorum(&pins, &rule, 1, &signed),
            matches!(min_signers, 1 | 2)
        );
        assert_eq!(
            quorum(&pins, &rule, 1, &signed),
            attest::met(&pins, &rule, 1, &signed)
        );
    }
}
