//! Check a caller-selected declaration against supplied originals. No process or path access.
//! Implements: AC-14-3
use crate::{
    ArtifactSet, Bytes, Code, ExamResult, Examination, Limits, Outcome, Purpose, Refusal,
    Selection,
    declaration::Originals,
    examine::{invalid, reason},
    lints, otr, reference, report_policy, tool_report,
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

pub(crate) fn decode(body: &[u8], originals: &Originals<'_>) -> ExamResult<VerificationRecipe> {
    let recipe = VerificationRecipe::decode(body, originals.limits)?;
    originals.check_pin(&recipe.inventory, recipe.steps.iter().flat_map(bindings))?;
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

// Ordered by the scope a set of test steps can claim in common.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum PopulationBasis {
    ObservedSubsetOnly,
    ExplicitRequirements,
    DiscoveryReconciled,
}

fn discovery(step: &VerificationStep, selection: &Selection) -> Vec<Bytes> {
    selection
        .discovery
        .iter()
        .filter(|b| step.inputs.contains(b))
        .cloned()
        .collect()
}

fn population_basis(step: &VerificationStep, selection: &Selection) -> PopulationBasis {
    if selection.discovery.iter().any(|b| step.inputs.contains(b)) {
        PopulationBasis::DiscoveryReconciled
    } else if step.requirements.iter().any(|r| r.starts_with("test:")) {
        PopulationBasis::ExplicitRequirements
    } else {
        PopulationBasis::ObservedSubsetOnly
    }
}

// A selection must bind to a step that actually participates in this examination.
pub(crate) fn scope<'a>(
    steps: impl Iterator<Item = &'a VerificationStep> + Clone,
    selection: &Selection,
    out: &mut Examination,
) -> ExamResult<()> {
    for (pillar, chosen) in [
        (Pillar::Test, selection.discovery.as_slice()),
        (Pillar::StaticAnalysis, selection.scan_subjects.as_slice()),
        (Pillar::StaticAnalysis, selection.lint_context.as_slice()),
    ] {
        let mut keys = BTreeSet::new();
        for pin in chosen {
            if !keys.insert(&pin.key)
                || !steps
                    .clone()
                    .any(|s| s.pillar == pillar && s.inputs.contains(pin))
            {
                return Err(invalid("/steps/inputs"));
            }
        }
    }
    // A mix of scopes earns only the weakest common population claim.
    let basis = steps
        .filter(|s| s.pillar == Pillar::Test)
        .map(|s| population_basis(s, selection))
        .min()
        .unwrap_or(PopulationBasis::ObservedSubsetOnly);
    out.options
        .insert("discovery_bindings".into(), json!(selection.discovery));
    out.options.insert("population_basis".into(), json!(basis));
    out.options.insert(
        "population_checked".into(),
        json!(basis != PopulationBasis::ObservedSubsetOnly),
    );
    if !selection.scan_subjects.is_empty() {
        out.options
            .insert("scan_subjects".into(), json!(selection.scan_subjects));
    }
    Ok(())
}

pub(super) fn examine(
    body: &[u8],
    selection: &Selection,
    originals: &Originals<'_>,
    out: &mut Examination,
) -> ExamResult<()> {
    let recipe = decode(body, originals)?;
    let limits = originals.limits;
    let set = originals.set;
    let verified = originals.verified;
    describe(&recipe, out);
    scope(recipe.steps.iter(), selection, out)?;
    let mut budget = limits.artifacts.max_total_bytes;
    let mut steps = Vec::new();
    for step in &recipe.steps {
        let mut detail = json!({"id":step.id, "language":step.language, "driver":step.tool.driver,
            "pillar":step.pillar,"strength":step.strength,"requirements":step.requirements});
        if let Some(b) = bindings(step).find(|b| verified.get(&b.key).copied() != Some(*b)) {
            Coverage::default().describe(step, selection, false, &mut detail);
            if step.pillar == Pillar::Test {
                out.options
                    .insert("population_checked".into(), json!(false));
            }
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
            result.coverage.describe(
                step,
                selection,
                result.outcome() == Outcome::Pass,
                &mut detail,
            );
            if let Some(object) = detail.as_object_mut() {
                object.insert("outputs".into(), json!(result.outputs));
            }
            if step.pillar == Pillar::Test && !result.coverage.population_checked {
                out.options
                    .insert("population_checked".into(), json!(false));
            }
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

#[derive(Default, serde::Serialize)]
struct Witnesses {
    cover_ids: BTreeSet<String>,
    unwinding_assertion_ids: BTreeSet<String>,
}

#[derive(Default)]
struct Scan {
    completed: BTreeSet<String>,
    artifacts: BTreeSet<String>,
    invocation_only: bool,
    disjoint: bool,
    missing_subject: bool,
}

impl Scan {
    fn observe(
        &mut self,
        step: &VerificationStep,
        selection: &Selection,
        obs: &tool_report::Observations,
    ) -> ExamResult<()> {
        let selected: BTreeSet<_> = selection
            .scan_subjects
            .iter()
            .filter(|b| step.inputs.contains(b))
            .map(|b| b.key.as_str())
            .collect();
        // Recipe inputs have no source role. Prefer explicit keys, otherwise
        // compare exact input keys without guessing file types or resolving URIs.
        let sources: BTreeSet<_> = if selected.is_empty() {
            step.inputs
                .iter()
                .filter(|b| Some(*b) != selection.lint_context.as_ref())
                .map(|b| b.key.as_str())
                .collect()
        } else {
            selected.clone()
        };
        let mut completed = BTreeSet::new();
        let mut disjoint = false;
        for run in &obs.runs {
            let artifacts: BTreeSet<_> = run
                .source
                .get("reported_artifacts")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            disjoint |= !artifacts.is_empty() && artifacts.is_disjoint(&sources);
            self.artifacts
                .extend(artifacts.into_iter().map(str::to_owned));
            if let Some(subjects) = &run.completed_subjects {
                disjoint |=
                    !subjects.is_empty() && subjects.iter().all(|s| !sources.contains(s.as_str()));
                if run.completion == Some(true) {
                    completed.extend(subjects.iter().map(String::as_str));
                }
            } else {
                self.invocation_only = true;
            }
        }
        // Each output must establish the requested scope independently.
        let missing_subject = !selected.is_subset(&completed);
        self.missing_subject |= missing_subject;
        self.disjoint |= disjoint;
        self.completed
            .extend(completed.into_iter().map(str::to_owned));
        if missing_subject {
            return Err(invalid("/report/completion_not_established"));
        }
        if disjoint {
            return Err(invalid("/report/reported_artifacts_exclude_step_sources"));
        }
        Ok(())
    }

    fn describe(&self, detail: &mut Value) {
        let per_subject = !self.invocation_only && !self.completed.is_empty();
        detail["completion_scope"] = json!(if per_subject {
            "per_subject"
        } else {
            "invocation_only"
        });
        detail["completed_subjects"] = json!(self.completed);
        detail["reported_artifacts"] = json!(self.artifacts);
        detail["reported_artifacts_exclude_step_sources"] = json!(self.disjoint);
    }
}

#[derive(Default)]
struct Coverage {
    members: BTreeSet<String>,
    properties: BTreeSet<String>,
    proved_theorems: BTreeSet<String>,
    population_checked: bool,
    discovery_checks: usize,
    remaining_scope_bytes: usize,
    witnesses: BTreeMap<String, Witnesses>,
    harnesses: BTreeMap<String, String>,
    scan: Scan,
    proof_subject: Option<Sha256Hex>,
    agreement_subject: Option<Sha256Hex>,
}

impl Coverage {
    fn describe(
        &self,
        step: &VerificationStep,
        selection: &Selection,
        passed: bool,
        detail: &mut Value,
    ) {
        match step.pillar {
            Pillar::Test => {
                detail["discovery_bindings"] = json!(discovery(step, selection));
                detail["population_checked"] = json!(self.population_checked);
                detail["population_basis"] = json!(population_basis(step, selection));
            }
            Pillar::StaticAnalysis => self.scan.describe(detail),
            Pillar::ModelCheck | Pillar::Prover => {
                detail["requested_strength"] = json!(step.strength);
                detail["substantiated_strength"] = if passed {
                    json!(step.strength)
                } else {
                    json!("unsubstantiated")
                };
                // Store shared IDs once, even for many properties in one harness.
                detail["witnesses_by_harness"] = json!(self.witnesses);
                let mut properties = BTreeMap::new();
                for id in self.claims(step) {
                    let harness = self.harnesses.get(id);
                    let witnesses = harness.and_then(|h| self.witnesses.get(h));
                    properties.insert(id, json!({
                        "harness":harness,
                        "cover_count":witnesses.map_or(0, |w| w.cover_ids.len()),
                        "unwinding_assertion_count":witnesses.map_or(0, |w| w.unwinding_assertion_ids.len()),
                    }));
                }
                detail["property_witnesses"] = json!(properties);
            }
        }
    }

    fn established(&self, step: &VerificationStep) -> &BTreeSet<String> {
        if step.strength == Strength::V5 {
            &self.proved_theorems
        } else {
            &self.properties
        }
    }

    fn claims<'a>(&'a self, step: &'a VerificationStep) -> BTreeSet<&'a str> {
        let mut claims: BTreeSet<_> = step
            .requirements
            .iter()
            .filter_map(|r| r.strip_prefix("property:"))
            .collect();
        if claims.is_empty() {
            claims.extend(self.established(step).iter().map(String::as_str));
        }
        claims
    }

    fn check(&self, step: &VerificationStep) -> Option<&'static str> {
        for requirement in &step.requirements {
            if let Some(id) = requirement.strip_prefix("property:")
                && !self.established(step).contains(id)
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
        if step.strength == Strength::V4
            && !(f.require_reachability_cover && f.require_unwinding_assertions)
        {
            return Some("v4_requires_reachability_and_unwind_checks");
        }
        if self.established(step).is_empty() {
            return Some("no_verified_property");
        }
        if f.require_unwinding_assertions || f.require_reachability_cover {
            for id in self.claims(step) {
                let witnesses = self.harnesses.get(id).and_then(|h| self.witnesses.get(h));
                if f.require_unwinding_assertions
                    && witnesses.is_none_or(|w| w.unwinding_assertion_ids.is_empty())
                {
                    return Some("missing_unwinding_assertion");
                }
                if f.require_reachability_cover && witnesses.is_none_or(|w| w.cover_ids.is_empty())
                {
                    return Some("missing_reachability_cover");
                }
            }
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
                || self.proof_subject.is_none()
                || self.proof_subject != self.agreement_subject)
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
    coverage: Coverage,
}

impl StepResult {
    #[cfg(feature = "cli")]
    pub(crate) fn describe_repeat(
        &self,
        fresh: &Self,
        step: &VerificationStep,
        selection: &Selection,
        detail: &mut Value,
        out: &mut Examination,
    ) {
        if step.pillar == Pillar::Test {
            self.coverage
                .describe(step, selection, self.outcome() == Outcome::Pass, detail);
            let checked = self.coverage.population_checked && fresh.coverage.population_checked;
            detail["population_checked"] = json!(checked);
            if !checked {
                out.options
                    .insert("population_checked".into(), json!(false));
            }
        } else {
            for (field, result) in [("recorded_detail", self), ("fresh_detail", fresh)] {
                let mut observation = json!({});
                result.coverage.describe(
                    step,
                    selection,
                    result.outcome() == Outcome::Pass,
                    &mut observation,
                );
                detail[field] = observation;
            }
        }
    }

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
        let mut coverage = Coverage {
            remaining_scope_bytes: self.limits.json.max_bytes,
            ..Coverage::default()
        };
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
        if step.pillar == Pillar::Test {
            coverage.population_checked = match population_basis(step, self.selection) {
                PopulationBasis::DiscoveryReconciled => {
                    coverage.discovery_checks == step.outputs.len()
                }
                PopulationBasis::ExplicitRequirements => success,
                PopulationBasis::ObservedSubsetOnly => false,
            };
        }
        let reason = if success {
            coverage.check(step).unwrap_or("obligations_met")
        } else if coverage.scan.missing_subject {
            "completion_not_established"
        } else if coverage.scan.disjoint {
            "reported_artifacts_exclude_step_sources"
        } else {
            "output_obligation_unmet"
        };
        Ok(StepResult {
            outputs,
            reason,
            coverage,
        })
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
        if step.pillar == Pillar::StaticAnalysis {
            coverage.scan.observe(step, self.selection, &obs)?;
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
            Pillar::ModelCheck | Pillar::Prover => properties(step, &obs, coverage)?,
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
        let discovery = discovery(step, self.selection);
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
            // A completed comparison counts even when it identifies missing tests.
            coverage.discovery_checks += 1;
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
        let mut p = ProofReceipt::decode(self.set.bind_bytes(b)?, self.limits)?;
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
            let subject = transfer_subject(step, &p)?;
            let agreement = p.theorems.iter().any(|name| name == "exhaustive-agreement");
            if !p.assumptions.is_empty() {
                return Err(invalid("/proof/theorem_or_axioms"));
            }
            // Foundation requires unique output roles. A secondary checker can
            // witness a claim, but only the proof receipt establishes it.
            match spec.role.as_str() {
                "agreement" if agreement => coverage.agreement_subject = Some(subject),
                "proof" if !agreement => {
                    coverage.proof_subject = Some(subject);
                    coverage.proved_theorems.extend(p.theorems.iter().cloned());
                }
                _ => return Err(invalid("/proof/role")),
            }
        }
        if step.strength != Strength::V5 && spec.role != "agreement" {
            coverage.properties.extend(p.theorems.iter().cloned());
        }
        // Keep the entire receipt, including domain bounds and configuration.
        // A replay necessarily runs at a different time.
        p.execution.started_at_ms = None;
        p.execution.completed_at_ms = None;
        Ok(sha256_hex(&critx_wire::canonical_json_bytes(&p)?))
    }
}

fn transfer_subject(step: &VerificationStep, p: &ProofReceipt) -> ExamResult<Sha256Hex> {
    let model = p.model.as_ref().ok_or_else(|| invalid("/proof/model"))?;
    // Receipt inputs have no role tag. Require an identified step original
    // distinct from every auxiliary binding, even under a different ID.
    let auxiliary: BTreeSet<_> = [
        model,
        &p.statement,
        &p.tool.executable,
        &p.execution.environment,
    ]
    .into_iter()
    .chain(&p.execution.observation)
    .chain(&p.execution.receipt)
    .chain(&p.execution.bounds)
    .chain(&p.outputs)
    .chain(&p.logs)
    .map(|a| a.digest.as_str())
    .chain([p.effective_configuration.as_str()])
    .collect();
    let originals: BTreeSet<_> = step
        .inputs
        .iter()
        .map(|b| (b.key.as_str(), b.byte_len, b.sha256.as_str()))
        .collect();
    let implementation: Vec<_> = p
        .inputs
        .iter()
        .filter(|input| {
            !auxiliary.contains(input.digest.as_str())
                && originals.contains(&(
                    input.id.as_str(),
                    input.bytes,
                    input.digest.as_str().trim_start_matches("sha256:"),
                ))
        })
        .collect();
    if implementation.is_empty() {
        return Err(invalid("/proof/implementation"));
    }
    Ok(sha256_hex(&critx_wire::canonical_json_bytes(&(
        model,
        implementation,
        &p.inputs,
        &p.effective_configuration,
        &p.execution.bounds,
    ))?))
}

// A single CLI selection can supply missing scope for unqualified IDs.
fn shared_harness(step: &VerificationStep) -> Option<&str> {
    let mut names = step.tool.args.windows(2).filter_map(|args| match args {
        [flag, name] if matches!(flag.as_str(), "--harness" | "--function") => Some(name.as_str()),
        _ => None,
    });
    match (names.next(), names.next()) {
        (Some(name), None) => Some(name),
        _ => None,
    }
}

fn property_scope<'a>(id: &'a str, shared: Option<&'a str>) -> &'a str {
    // Preserve a qualified function in e.g. module::sensor.assertion.1.
    id.split_once('.')
        .or_else(|| id.rsplit_once("::"))
        .map_or_else(|| shared.unwrap_or(id), |(prefix, _)| prefix)
}

fn witness_scope<'a>(id: &'a str, shared: Option<&'a str>) -> Option<&'a str> {
    // Strip the obligation and its optional numeric index, never an arbitrary
    // string prefix (sensor2.cover must not witness sensor).
    let stem = id
        .rsplit_once('.')
        .filter(|(_, suffix)| suffix.parse::<u64>().is_ok())
        .map_or(id, |(prefix, _)| prefix);
    stem.rsplit_once("::")
        .filter(|(_, suffix)| !suffix.contains('.'))
        .or_else(|| stem.rsplit_once('.'))
        .map(|(prefix, _)| prefix)
        .or(shared)
        .filter(|s| !s.is_empty())
}

fn properties(
    step: &VerificationStep,
    obs: &tool_report::Observations,
    coverage: &mut Coverage,
) -> ExamResult<()> {
    let mut seen = BTreeSet::new();
    let shared = shared_harness(step);
    for row in obs.runs.iter().flat_map(|r| &r.rows) {
        if row.source.get("kind").and_then(Value::as_str) != Some("pass") {
            return Err(invalid("/report/property_status"));
        }
        let kind = row
            .source
            .pointer("/fields/obligation/value")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("/report/obligation"))?;
        let id = row
            .id
            .last()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| invalid("/report/property"))?;
        // A mapped harness owns even checks inside a shared helper. The first
        // ID slot can be a driver, so only use the explicit field for ownership.
        let owner = row
            .source
            .pointer("/fields/harness/value")
            .map(|value| {
                value
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| invalid("/report/witness_scope"))
            })
            .transpose()?;
        match kind {
            "property" => {
                let scope = owner.unwrap_or_else(|| property_scope(id, shared));
                // One long harness argument can apply to many short rule IDs.
                coverage.remaining_scope_bytes = coverage
                    .remaining_scope_bytes
                    .checked_sub(scope.len())
                    .ok_or_else(|| {
                        Refusal::new(
                            Code::Limit,
                            Some(obs.raw.key.clone()),
                            "/report/witness_scope",
                        )
                    })?;
                if scope.is_empty()
                    || !seen.insert(&row.id)
                    || coverage
                        .harnesses
                        .insert(id.clone(), scope.to_owned())
                        .is_some_and(|prior| prior != scope)
                {
                    return Err(invalid("/report/duplicate_property"));
                }
                coverage.properties.insert(id.clone());
            }
            "cover" | "unwinding-assertion" => {
                // Only an unowned witness may infer scope from its ID or the CLI.
                // A contradictory class cannot promote an ordinary assertion.
                if row
                    .source
                    .pointer("/fields/class/value")
                    .and_then(Value::as_str)
                    .is_some_and(|class| class.eq_ignore_ascii_case("assertion"))
                {
                    return Err(invalid("/report/obligation"));
                }
                let scope = match owner {
                    Some(harness) => harness,
                    None => {
                        witness_scope(id, shared).ok_or_else(|| invalid("/report/witness_scope"))?
                    }
                };
                let group = coverage.witnesses.entry(scope.to_owned()).or_default();
                if kind == "cover" {
                    group.cover_ids.insert(id.clone());
                } else {
                    group.unwinding_assertion_ids.insert(id.clone());
                }
            }
            _ => (),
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
                row.source.pointer("/fields/harness/value"),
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
