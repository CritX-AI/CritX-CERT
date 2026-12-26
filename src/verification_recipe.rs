//! Check a caller-selected declaration against supplied originals. No process or path access.
//! Implements: AC-14-3
use crate::{
    ArtifactSet, Bytes, Code, ExamResult, Examination, Key, Limits, Outcome, Purpose, RecordRef,
    Refusal, Selection,
    examine::{invalid, reason},
    lints, otr, raw, reference, report_policy, tool_report,
};
use critx_protocol::{
    checks::{ProofDisposition, ProofReceipt},
    verification::{
        ExpectedVerificationOutput, FormalObligations, VerificationPillar as Pillar,
        VerificationRecipe, VerificationStep, VerificationStrength as Strength,
    },
};
use critx_wire::{PROOF_RECEIPT_FORMAT, Sha256Hex, sha256_hex};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) type Verified<'a> = BTreeMap<&'a Key, &'a Bytes>;

pub(crate) fn decode(
    subject: &RecordRef,
    body: &[u8],
    inventory: &RecordRef,
    verified: &Verified<'_>,
    set: &ArtifactSet<'_>,
    limits: &Limits,
) -> ExamResult<VerificationRecipe> {
    let recipe = VerificationRecipe::decode(body, limits)?;
    // Only a recipe pinning the caller's inventory directly can be detached.
    if recipe.inventory != *inventory {
        if verified.get(&subject.key).copied() != Some(&raw(subject)) {
            return Err(Refusal::new(
                Code::BindingMismatch,
                Some(subject.key.clone()),
                "/subjects",
            ));
        }
        let pin = &recipe.inventory;
        let mismatch = || Refusal::new(Code::BindingMismatch, Some(pin.key.clone()), "/inventory");
        if verified.get(&pin.key).copied() != Some(&raw(pin)) {
            return Err(mismatch());
        }
        let inner = critx_wire::read_inventory(set.bind(pin)?, limits)?;
        let entries: BTreeMap<_, _> = inner.iter().map(|b| (&b.key, b)).collect();
        if recipe
            .steps
            .iter()
            .flat_map(bindings)
            .any(|b| entries.get(&b.key).copied() != Some(b))
        {
            return Err(mismatch());
        }
    }
    Ok(recipe)
}

pub(crate) fn bindings(step: &VerificationStep) -> impl Iterator<Item = &Bytes> {
    step.inputs
        .iter()
        .chain(step.outputs.iter().filter_map(|o| o.recorded.as_ref()))
}

pub(crate) fn describe(recipe: &VerificationRecipe, out: &mut Examination) {
    out.reader("critx-wire");
    out.reader("critx-protocol");
    out.reader("critx-cert");
    out.options
        .insert("grants_release_authority".into(), json!(false));
    out.options.insert(
        "recipe".into(),
        json!({
            "id":recipe.id,"revision":recipe.revision,"onboarding_mode":recipe.onboarding_mode,
            "inventory":recipe.inventory,"guidelines_policy_sha256":recipe.guidelines_policy_sha256,
        }),
    );
}

pub(super) fn examine(
    subject: &RecordRef,
    body: &[u8],
    selection: &Selection,
    verified: &Verified<'_>,
    set: &ArtifactSet<'_>,
    limits: &Limits,
    out: &mut Examination,
) -> ExamResult<()> {
    let inventory = selection
        .inventory
        .as_ref()
        .ok_or_else(|| invalid("/input"))?;
    let recipe = decode(subject, body, inventory, verified, set, limits)?;
    describe(&recipe, out);
    for (pillar, chosen) in [
        (Pillar::Test, selection.discovery.as_slice()),
        (Pillar::StaticAnalysis, selection.lint_context.as_slice()),
    ] {
        for pin in chosen {
            if !recipe
                .steps
                .iter()
                .any(|s| s.pillar == pillar && s.inputs.contains(pin))
            {
                return Err(invalid("/steps/inputs"));
            }
        }
    }
    let mut budget = limits.artifacts.max_total_bytes;
    let mut steps = Vec::new();
    for step in &recipe.steps {
        let mut detail = json!({"id":step.id, "language":step.language, "driver":step.tool.driver,
            "pillar":step.pillar,"strength":step.strength,"requirements":step.requirements});
        if let Some(b) = bindings(step).find(|b| verified.get(&b.key).copied() != Some(*b)) {
            out.row(
                "verification-step",
                &step.id,
                Outcome::Fail,
                format!("missing_or_mismatched_binding:{}", b.key),
                vec![],
            );
        } else {
            let inspection = Inspection {
                set,
                limits,
                selection,
            };
            let recorded = step
                .outputs
                .iter()
                .map(|o| o.recorded.clone())
                .collect::<Vec<_>>();
            let result = inspection.check(step, &recorded, &mut budget, out)?;
            for output in &result.outputs {
                out.row(
                    "verification-output",
                    &format!("{}/{}", step.id, output.role),
                    if output.semantic_sha256.is_some() {
                        Outcome::Pass
                    } else {
                        Outcome::Fail
                    },
                    &output.reason,
                    output.binding.iter().cloned().collect(),
                );
            }
            detail
                .as_object_mut()
                .ok_or_else(|| invalid("/steps"))?
                .insert("outputs".into(), json!(result.outputs));
            out.row(
                "verification-step",
                &step.id,
                result.outcome(),
                result.reason,
                bindings(step).cloned().collect(),
            );
        }
        steps.push(detail);
    }
    out.options.insert("steps".into(), Value::Array(steps));
    Ok(())
}

#[derive(Default)]
struct Coverage {
    members: BTreeSet<String>,
    properties: BTreeSet<String>,
    obligations: BTreeSet<String>,
    proofs: BTreeSet<Sha256Hex>,
    agreements: BTreeSet<Sha256Hex>,
}

impl Coverage {
    fn check(&self, step: &VerificationStep) -> Option<&'static str> {
        for requirement in &step.requirements {
            if let Some(id) = requirement.strip_prefix("property:")
                && !self.properties.contains(id)
            {
                return Some("missing_property");
            }
            if let Some(id) = requirement.strip_prefix("test:")
                && !self.members.contains(id)
            {
                return Some("missing_test");
            }
        }
        if let Some(formal) = &step.formal {
            return self.formal(step, formal);
        }
        (step.strength > Strength::V3).then_some("strength_requires_formal_evidence")
    }

    fn formal(&self, step: &VerificationStep, f: &FormalObligations) -> Option<&'static str> {
        if self.properties.is_empty() {
            return Some("no_verified_property");
        }
        if f.require_unwinding_assertions && !self.obligations.contains("unwinding-assertion") {
            return Some("missing_unwinding_assertion");
        }
        if f.require_reachability_cover && !self.obligations.contains("cover") {
            return Some("missing_reachability_cover");
        }
        if let Some(bound) = f.unwind_bound {
            let bounds = step.tool.args.windows(2).filter_map(|pair| match pair {
                [flag, n] if matches!(flag.as_str(), "--unwind" | "--default-unwind") => Some(n),
                _ => None,
            });
            if !bounds.eq([&bound.to_string()]) {
                return Some("unwind_bound_not_matched");
            }
        }
        if step.strength == Strength::V5 && !f.forbid_sorry_axioms {
            return Some("unproven_axioms_not_forbidden");
        }
        if (step.strength == Strength::V5 || f.require_mechanical_tie)
            && (!f.require_mechanical_tie
                || self.proofs.is_empty()
                || self.proofs != self.agreements)
        {
            return Some("missing_exhaustive_mechanical_agreement");
        }
        None
    }
}

#[derive(serde::Serialize)]
pub(crate) struct CheckedOutput {
    role: String,
    reader: String,
    pub(crate) binding: Option<Bytes>,
    pub(crate) semantic_sha256: Option<Sha256Hex>,
    reason: String,
}

pub(crate) struct StepResult {
    pub(crate) outputs: Vec<CheckedOutput>,
    pub(crate) reason: &'static str,
}

impl StepResult {
    pub(crate) fn outcome(&self) -> Outcome {
        if self.reason == "obligations_met" {
            Outcome::Pass
        } else {
            Outcome::Fail
        }
    }
}

pub(crate) struct Inspection<'a> {
    pub(crate) set: &'a ArtifactSet<'a>,
    pub(crate) limits: &'a Limits,
    pub(crate) selection: &'a Selection,
}

impl Inspection<'_> {
    pub(crate) fn check(
        &self,
        step: &VerificationStep,
        files: &[Option<Bytes>],
        budget: &mut u64,
        out: &mut Examination,
    ) -> ExamResult<StepResult> {
        if step.outputs.len() != files.len() {
            return Err(invalid("/steps/outputs"));
        }
        let mut coverage = Coverage::default();
        let mut outputs = Vec::new();
        let mut success = true;
        for (spec, binding) in step.outputs.iter().zip(files) {
            if tool_report::builtin(&spec.reader).is_some() {
                out.reader("regen-formats");
            }
            let observation = if let Some(b) = binding {
                *budget = budget.checked_sub(b.byte_len).ok_or_else(|| {
                    Refusal::new(
                        Code::Limit,
                        Some(b.key.clone()),
                        "/limits/artifacts/max_total_bytes",
                    )
                })?;
                if b.byte_len > self.limits.json.max_bytes as u64 {
                    return Err(Refusal::new(
                        Code::Limit,
                        Some(b.key.clone()),
                        "/report_bytes",
                    ));
                }
                self.observe(step, spec, b, &mut coverage)
            } else {
                Err(invalid("/missing_output"))
            };
            let (meaning, why) = match observation {
                Ok(hash) => (Some(hash), "obligations_met".into()),
                Err(e) if e.code == Code::Limit => return Err(e),
                Err(e) => {
                    success = false;
                    (None, reason(e, self.limits))
                }
            };
            outputs.push(CheckedOutput {
                role: spec.role.clone(),
                reader: spec.reader.clone(),
                binding: binding.clone(),
                semantic_sha256: meaning,
                reason: why,
            });
        }
        let reason = if success {
            coverage.check(step).unwrap_or("obligations_met")
        } else {
            "output_obligation_unmet"
        };
        Ok(StepResult { outputs, reason })
    }

    fn observe(
        &self,
        step: &VerificationStep,
        spec: &ExpectedVerificationOutput,
        b: &Bytes,
        coverage: &mut Coverage,
    ) -> ExamResult<Sha256Hex> {
        let reader = spec.reader.as_str();
        match (step.pillar, reader) {
            (Pillar::Test, otr::FORMAT) => return self.otr(step, b, coverage),
            (Pillar::Test, "junit" | "nextest-junit" | "ctest-xml")
            | (Pillar::StaticAnalysis, "sarif@2.1.0" | "clang-tidy" | "cppcheck-xml")
            | (Pillar::ModelCheck | Pillar::Prover, "cbmc-json" | "kani-json") => (),
            (Pillar::ModelCheck | Pillar::Prover, PROOF_RECEIPT_FORMAT) => {
                return self.proof(step, spec, b, coverage);
            }
            _ => return Err(invalid("/pillar/reader")),
        }
        let mut obs = tool_report::read(reader, b, None, self.set, self.limits)?;
        // For recipe outputs, a nonempty JUnit document with balanced suites
        // and matching declared counts establishes closure of the report.
        // Discovery still determines which tests were required.
        if matches!(reader, "junit" | "nextest-junit") {
            for run in &mut obs.runs {
                run.completion = Some(!run.rows.is_empty());
            }
        }
        if obs.runs.is_empty()
            || obs
                .runs
                .iter()
                .any(|run| run.completion != Some(true) || !run.omissions.is_empty())
        {
            return Err(invalid("/report/completion"));
        }
        match step.pillar {
            Pillar::Test => self.tests(step, &obs, coverage)?,
            Pillar::StaticAnalysis => self.diagnostics(step, &obs)?,
            Pillar::ModelCheck | Pillar::Prover => properties(&obs, coverage)?,
        }
        semantics(&obs)
    }

    fn tests(
        &self,
        step: &VerificationStep,
        obs: &tool_report::Observations,
        coverage: &mut Coverage,
    ) -> ExamResult<()> {
        let mut ids = BTreeSet::new();
        for row in obs.runs.iter().flat_map(|run| &run.rows) {
            if report_policy::member_outcome(&[row]).0 != Outcome::Pass || !ids.insert(&row.id) {
                return Err(invalid("/report/test_outcome"));
            }
            if let Some(name) = row.id.last() {
                coverage.members.insert(name.clone());
            }
        }
        if ids.is_empty() {
            return Err(invalid("/report/empty"));
        }
        let discovery: Vec<_> = self
            .selection
            .discovery
            .iter()
            .filter(|b| step.inputs.contains(b))
            .cloned()
            .collect();
        if !discovery.is_empty() {
            let mut check = Examination::new(Purpose::Test);
            report_policy::apply(
                "required-tests-passed",
                obs,
                report_policy::Scope {
                    subjects: &[],
                    discovery: &discovery,
                    whole_input: false,
                },
                self.set,
                self.limits,
                &mut check,
            )?;
            if !check.complete() {
                return Err(invalid("/report/discovery"));
            }
        }
        Ok(())
    }

    fn diagnostics(
        &self,
        step: &VerificationStep,
        obs: &tool_report::Observations,
    ) -> ExamResult<()> {
        if let Some(pin) = self
            .selection
            .lint_context
            .as_ref()
            .filter(|b| step.inputs.contains(b))
        {
            for row in obs.runs.iter().flat_map(|r| &r.rows) {
                if report_policy::finding(row)?.0 == Outcome::Unknown {
                    return Err(invalid("/report/finding"));
                }
            }
            let inputs = step
                .inputs
                .iter()
                .map(|b| {
                    Ok(crate::SealedArtifact {
                        key: b.key.as_str(),
                        bytes: self.set.get(&b.key)?,
                    })
                })
                .collect::<ExamResult<Vec<_>>>()?;
            let bound = ArtifactSet::new(&inputs, self.limits.artifacts)?;
            let mut check = Examination::new(Purpose::Assess);
            lints::compare(pin, obs, None, &bound, self.limits, &mut check)?;
            if !check.complete() {
                return Err(invalid("/report/ratchet"));
            }
        } else {
            for row in obs.runs.iter().flat_map(|r| &r.rows) {
                if matches!(
                    report_policy::finding(row)?.0,
                    Outcome::Fail | Outcome::Unknown
                ) {
                    return Err(invalid("/report/finding"));
                }
            }
        }
        Ok(())
    }

    fn otr(
        &self,
        step: &VerificationStep,
        b: &Bytes,
        coverage: &mut Coverage,
    ) -> ExamResult<Sha256Hex> {
        let mut check = Examination::new(Purpose::Test);
        otr::examine(
            &reference(b, otr::FORMAT),
            self.set.bind_bytes(b)?,
            self.limits,
            &mut check,
        )?;
        if !check.complete()
            || self
                .selection
                .discovery
                .iter()
                .any(|d| step.inputs.contains(d))
        {
            return Err(invalid("/otr/outcomes_or_discovery"));
        }
        let mut ids = BTreeSet::new();
        for row in check
            .obligations
            .iter()
            .filter(|o| o.criterion == "otr-test")
        {
            if !ids.insert(&row.target) {
                return Err(invalid("/otr/duplicate"));
            }
            let path: Vec<String> =
                serde_json::from_str(&row.target).map_err(|_shape| invalid("/otr/path"))?;
            if let Some(name) = path.last() {
                coverage.members.insert(name.clone());
            }
        }
        Ok(sha256_hex(&critx_wire::canonical_json_bytes(&ids)?))
    }

    fn proof(
        &self,
        step: &VerificationStep,
        spec: &ExpectedVerificationOutput,
        b: &Bytes,
        coverage: &mut Coverage,
    ) -> ExamResult<Sha256Hex> {
        let p = ProofReceipt::decode(self.set.bind_bytes(b)?, self.limits)?;
        let originals: BTreeSet<_> = step
            .inputs
            .iter()
            .map(|b| (b.byte_len, b.sha256.as_str()))
            .collect();
        if p.disposition != ProofDisposition::Proved
            || !p.exclusions.is_empty()
            || !p.execution.limitations.is_empty()
            || p.execution.assumptions_checked != p.assumptions
            || p.execution.observation.is_none()
            || p.execution.started_at_ms.is_none()
            || p.execution.completed_at_ms.is_none()
            || !p
                .inputs
                .iter()
                .any(|a| a.digest == p.effective_configuration)
            || crate::analysis::proof_bindings(&p).any(|a| {
                !originals.contains(&(a.bytes, a.digest.as_str().trim_start_matches("sha256:")))
            })
        {
            return Err(invalid("/proof/incomplete"));
        }
        if step.formal.as_ref().is_some_and(|f| f.forbid_sorry_axioms) && !p.assumptions.is_empty()
        {
            return Err(invalid("/proof/theorem_or_axioms"));
        }
        if step.strength == Strength::V5
            || step
                .formal
                .as_ref()
                .is_some_and(|f| f.require_mechanical_tie)
        {
            let model = p.model.as_ref().ok_or_else(|| invalid("/proof/model"))?;
            if p.inputs
                .iter()
                .all(|i| i.digest == model.digest || i.digest == p.effective_configuration)
            {
                return Err(invalid("/proof/implementation"));
            }
            let subject = sha256_hex(&critx_wire::canonical_json_bytes(&(model, &p.inputs))?);
            if spec.role == "agreement" {
                if !p.theorems.iter().any(|name| name == "exhaustive-agreement")
                    || !p.assumptions.is_empty()
                {
                    return Err(invalid("/proof/agreement"));
                }
                coverage.agreements.insert(subject);
            } else {
                if p.theorems.iter().any(|name| name == "exhaustive-agreement")
                    || !p.assumptions.is_empty()
                {
                    return Err(invalid("/proof/theorem_or_axioms"));
                }
                coverage.proofs.insert(subject);
            }
        }
        coverage.properties.extend(p.theorems.iter().cloned());
        Ok(sha256_hex(&critx_wire::canonical_json_bytes(&(
            &p.statement,
            &p.model,
            &p.inputs,
            &p.theorems,
            &p.assumptions,
            &p.tool,
            &p.effective_configuration,
        ))?))
    }
}

fn properties(obs: &tool_report::Observations, coverage: &mut Coverage) -> ExamResult<()> {
    let mut seen = BTreeSet::new();
    for row in obs.runs.iter().flat_map(|r| &r.rows) {
        if row.source.get("kind").and_then(Value::as_str) != Some("pass") {
            return Err(invalid("/report/property_status"));
        }
        let kind = row
            .source
            .pointer("/fields/obligation/value")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("/report/obligation"))?;
        coverage.obligations.insert(kind.into());
        if kind == "property" {
            if !seen.insert(&row.id) {
                return Err(invalid("/report/duplicate_property"));
            }
            let id = row.id.last().ok_or_else(|| invalid("/report/property"))?;
            coverage.properties.insert(id.clone());
        }
    }
    Ok(())
}

// Report byte ranges, whitespace, timestamps and row order may change. The
// multiset retains multiplicity, subject identities, outcomes and reported sites.
fn semantics(obs: &tool_report::Observations) -> ExamResult<Sha256Hex> {
    let mut runs = Vec::new();
    for run in &obs.runs {
        let mut rows = Vec::new();
        for row in &run.rows {
            let sites: Vec<_> = row
                .locations
                .as_array()
                .into_iter()
                .flatten()
                .map(|l| {
                    if obs.mapped() {
                        json!([
                            l.pointer("/file/value"),
                            l.pointer("/reported_region/value")
                        ])
                    } else {
                        l.clone()
                    }
                })
                .collect();
            let identity = (
                &row.id,
                &row.outcomes,
                sites,
                row.source.get("kind"),
                row.source.pointer("/fields/obligation/value"),
            );
            rows.push(sha256_hex(&critx_wire::canonical_json_bytes(&identity)?));
        }
        rows.sort_unstable();
        runs.push(sha256_hex(&critx_wire::canonical_json_bytes(&(
            rows,
            &run.completed_subjects,
            run.source.get("driver"),
        ))?));
    }
    runs.sort_unstable();
    Ok(sha256_hex(&critx_wire::canonical_json_bytes(&runs)?))
}
