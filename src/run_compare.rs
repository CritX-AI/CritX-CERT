//! Comparisons on original stage bytes. A role alone is not a key or a validator.
use crate::{
    ArtifactSet, BindingViews, Bytes, Code, ExamResult, Examination, Key, Limits, Outcome, Purpose,
    RecordRef, Refusal, SealedArtifact, Selection, ViewId, analysis, examine, examine::invalid,
    lints, raw, reference, report_policy, tool_report,
};
use critx_protocol as p;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

struct Attempt<'v, 'a> {
    r: &'v RecordRef,
    run: &'v p::Run,
    inputs: &'v ArtifactSet<'a>,
    outputs: &'v ArtifactSet<'a>,
    entries: std::rc::Rc<BTreeMap<Key, Bytes>>,
    catalog_bound: bool,
}
impl<'v, 'a> Attempt<'v, 'a> {
    fn new(
        r: &'v RecordRef,
        run: &'v p::Run,
        views: &'v BindingViews<'a>,
        limits: &Limits,
        cache: &mut analysis::SupportCache,
    ) -> ExamResult<Self> {
        let outputs = views
            .sets
            .get(&ViewId::Attempt(r.key.clone()))
            .ok_or_else(|| invalid("/views"))?;
        let output_view = ViewId::Attempt(r.key.clone());
        let (id, inputs) = analysis::input_set(views, &r.key)?;
        let entries = cache.inventory(&run.inputs, Some(id), inputs, limits)?;
        let plan = run
            .plan
            .as_ref()
            .map(|rr| cache.record(rr, &output_view, outputs, limits))
            .transpose()?;
        let context = match plan.as_deref() {
            Some(p::Record::Plan(p)) => &p.context,
            None => run.context.as_ref().ok_or_else(|| invalid("/context"))?,
            _ => return Err(invalid("/plan")),
        };
        let catalog_bound = run
            .selection
            .as_ref()
            .and_then(|s| entries.get(&s.catalog_entry))
            .is_some_and(|entry| context.catalog.contains(entry));
        Ok(Self {
            r,
            run,
            inputs,
            outputs,
            entries,
            catalog_bound,
        })
    }
    fn input(&self, key: &Key) -> ExamResult<&Bytes> {
        self.entries
            .get(key)
            .ok_or_else(|| Refusal::new(Code::MissingArtifact, Some(key.clone()), "/inputs"))
    }
    fn output(&self, role: &str, key: &Key) -> Option<&Bytes> {
        self.run
            .tool_receipt
            .as_ref()?
            .outputs
            .get(role)?
            .contains(key)
            .then(|| self.run.outputs.iter().find(|b| &b.key == key))
            .flatten()
    }
    fn observe(
        &self,
        b: &Bytes,
        id: &str,
        l: &Limits,
    ) -> Result<tool_report::Observations, tool_report::ReadError> {
        let sel = self
            .run
            .selection
            .as_ref()
            .ok_or_else(|| invalid("/selection"))?;
        if !self.catalog_bound {
            return Err(Refusal::new(
                Code::UnsupportedFormat,
                Some(sel.catalog_entry.clone()),
                "/selection/catalog_entry",
            )
            .into());
        }
        if sel.reader.id != id
            || !crate::capabilities::is_compatible_reader(&sel.reader.version, &sel.reader.build)
        {
            return Err(invalid("/selection/reader").into());
        }
        let mapping = sel.mapping.as_ref().map(|k| self.input(k)).transpose()?;
        let mut originals = vec![SealedArtifact {
            key: b.key.as_str(),
            bytes: self.outputs.bind_bytes(b)?,
        }];
        if let Some(m) = mapping {
            originals.push(SealedArtifact {
                key: m.key.as_str(),
                bytes: self.inputs.bind_bytes(m)?,
            });
        }
        tool_report::read(
            id,
            b,
            mapping,
            &ArtifactSet::new(&originals, l.artifacts)?,
            l,
        )
    }
    #[expect(
        clippy::map_err_ignore,
        reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
    )]
    fn bound_components(&self, value: &Value) -> ExamResult<bool> {
        match value {
            Value::Object(o) if o.contains_key("sha256") || o.contains_key("byte_len") => {
                let b: Bytes = serde_json::from_value(value.clone())
                    .map_err(|_| invalid("/environment/binding"))?;
                Ok(
                    self.entries.get(&b.key) == Some(&b) && self.inputs.bind_bytes(&b).is_ok()
                        || self.run.outputs.contains(&b) && self.outputs.bind_bytes(&b).is_ok(),
                )
            }
            Value::Object(o) => {
                for child in o.values() {
                    if !self.bound_components(child)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            Value::Array(a) => {
                for child in a {
                    if !self.bound_components(child)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            Value::Null => Ok(false),
            _ => Ok(true),
        }
    }
    fn environment(&self, l: &Limits, out: &mut Examination) -> ExamResult<Option<Value>> {
        let requested = self
            .run
            .selection
            .as_ref()
            .and_then(|s| s.inputs.get("environment"));
        let observed = self
            .run
            .tool_receipt
            .as_ref()
            .and_then(|t| t.outputs.get("environment-observation"));
        let (Some([req]), Some([obs])) =
            (requested.map(Vec::as_slice), observed.map(Vec::as_slice))
        else {
            out.row(
                "environment",
                self.r.key.as_str(),
                Outcome::Unknown,
                "missing_requested_or_observed_environment",
                vec![raw(self.r)],
            );
            return Ok(None);
        };
        let req = self.input(req)?;
        let obs = self
            .output("environment-observation", obs)
            .ok_or_else(|| invalid("/outputs"))?;
        if req.key == obs.key || req.sha256 == obs.sha256 {
            out.row(
                "environment",
                self.r.key.as_str(),
                Outcome::Unknown,
                "self_citation",
                vec![req.clone(), obs.clone()],
            );
            return Ok(None);
        }
        let a = critx_wire::parse_bounded_json(self.inputs.bind_bytes(req)?, l.json)?;
        let b = critx_wire::parse_bounded_json(self.outputs.bind_bytes(obs)?, l.json)?;
        let constraints = a
            .get("requested")
            .and_then(Value::as_object)
            .ok_or_else(|| invalid("/requested"))?;
        let facts = b
            .get("observed")
            .and_then(Value::as_object)
            .ok_or_else(|| invalid("/observed"))?;
        let mut matched = !constraints.is_empty();
        if constraints.is_empty() {
            out.row(
                "environment",
                self.r.key.as_str(),
                Outcome::Unknown,
                "no_constraints",
                vec![req.clone()],
            );
        }
        for (key, want) in constraints {
            let got = facts.get(key).filter(|v| !v.is_null());
            let status = match got {
                Some(v) if self.bound_components(want)? && self.bound_components(v)? => {
                    if v == want {
                        Outcome::Pass
                    } else {
                        Outcome::Fail
                    }
                }
                _ => Outcome::Unknown,
            };
            matched &= status == Outcome::Pass;
            out.row(
                "environment",
                key,
                status,
                match status {
                    Outcome::Pass => "observed_constraint",
                    Outcome::Fail => "different_constraint",
                    _ => "missing_constraint",
                },
                vec![req.clone(), obs.clone()],
            );
        }
        Ok(matched.then_some(b))
    }
}

pub(super) fn examine_run(
    record: &RecordRef,
    run: &p::Run,
    s: &Selection,
    views: &BindingViews<'_>,
    limits: &Limits,
    cache: &mut analysis::SupportCache,
    out: &mut Examination,
) -> ExamResult<()> {
    let a = Attempt::new(record, run, views, limits, cache)?;
    out.reader("critx-protocol");
    out.options
        .insert("output_validators".into(), json!(s.outputs));
    let (Some(sel), Some(receipt)) = (&run.selection, &run.tool_receipt) else {
        out.row(
            "run-receipt",
            record.key.as_str(),
            Outcome::Unknown,
            "missing_selection_or_receipt",
            vec![raw(record)],
        );
        return Ok(());
    };
    let check = RunCheck {
        a,
        sel,
        receipt,
        s,
        limits,
    };
    let Some(whole_input) = check.report_selection(cache, out)? else {
        return Ok(());
    };
    check.outputs(whole_input, cache, out)?;
    check.compare_receipt(views, cache, out)
}
struct RunCheck<'v, 'a> {
    a: Attempt<'v, 'a>,
    sel: &'v p::Selection,
    receipt: &'v p::ToolReceipt,
    s: &'v Selection,
    limits: &'v Limits,
}
impl RunCheck<'_, '_> {
    // The catalog's `members` names a producer stage and output role, not a path
    // from which the reader can infer custody. Bind the producer's original run.
    fn discovery_attempt(
        &self,
        members: &str,
        cache: &mut analysis::SupportCache,
        out: &mut Examination,
    ) -> ExamResult<()> {
        let a = &self.a;
        let run = a.run;
        let view = ViewId::Attempt(a.r.key.clone());
        let mismatch = || {
            Refusal::new(
                Code::InvalidRelationship,
                Some(a.r.key.clone()),
                "/selection/expected_members",
            )
        };
        let (stage, role) = members.split_once('/').ok_or_else(mismatch)?;
        let Some([list]) = self.sel.expected_members.as_deref() else {
            return Err(mismatch());
        };
        let list = a.input(list)?;
        let attempt = stage_attempt(run).ok_or_else(mismatch)?;
        let mut found = false;
        for rr in run
            .native
            .iter()
            .flatten()
            .filter(|rr| rr.format == p::Run::FORMAT)
        {
            let record = cache.record(rr, &view, a.outputs, self.limits)?;
            let p::Record::Run(source) = record.as_ref() else {
                return Err(mismatch());
            };
            if source.stage_id.as_deref() != Some(stage) {
                continue;
            }
            let source_sel = source.selection.as_ref().ok_or_else(mismatch)?;
            let receipt = source.tool_receipt.as_ref().ok_or_else(mismatch)?;
            if found
                || stage_attempt(source) != Some(attempt)
                || source.work_id != run.work_id
                || source.target != run.target
                || source.cell_id.is_none()
                || source.cell_id != run.cell_id
                || source.plan != run.plan
                || source.observed_commits != run.observed_commits
                || receipt.tool.sha256 != self.receipt.tool.sha256
                || receipt.tool.version != self.receipt.tool.version
                || source_sel.features != self.sel.features
                || source_sel.parameters != self.sel.parameters
                || source_sel.reader.id != "nextest-population"
                || !source.outputs.contains(list)
                || !matches!(receipt.outputs.get(role).map(Vec::as_slice), Some([k]) if k == &list.key)
            {
                return Err(mismatch());
            }
            let entries = cache.inventory(&source.inputs, Some(&view), a.outputs, self.limits)?;
            let selected: BTreeSet<_> = self.sel.inputs.values().flatten().collect();
            for key in source_sel
                .inputs
                .values()
                .flatten()
                .filter(|k| selected.contains(k))
            {
                if entries.get(key) != Some(a.input(key)?) {
                    return Err(mismatch());
                }
            }
            found = true;
            let complete = source.outcome == p::Outcome::Completed
                && receipt.termination == p::Termination::Code(0)
                && receipt.omissions.is_empty()
                && receipt.inputs == source_sel.inputs;
            out.row(
                "discovery-attempt",
                rr.key.as_str(),
                if complete {
                    Outcome::Pass
                } else {
                    Outcome::Unknown
                },
                if complete {
                    "bound_population"
                } else {
                    "incomplete_discovery"
                },
                vec![raw(rr), list.clone()],
            );
        }
        if !found {
            return Err(Refusal::new(
                Code::MissingArtifact,
                Some(a.r.key.clone()),
                "/native",
            ));
        }
        Ok(())
    }
    fn test_discovery(
        &self,
        entry: &toml::Table,
        definition: &Bytes,
        cache: &mut analysis::SupportCache,
        out: &mut Examination,
    ) -> ExamResult<()> {
        if self.receipt.inputs != self.sel.inputs {
            out.row(
                "run-receipt",
                self.a.r.key.as_str(),
                Outcome::Unknown,
                "different_selected_inputs",
                vec![raw(self.a.r)],
            );
        }
        if let Some(members) = entry.get("members") {
            self.discovery_attempt(
                members
                    .as_str()
                    .ok_or_else(|| invalid("/catalog_entry/members"))?,
                cache,
                out,
            )?;
        } else if self.sel.expected_members.is_some() {
            out.row(
                "discovery-attempt",
                self.a.r.key.as_str(),
                Outcome::Unknown,
                "producer_not_declared",
                vec![definition.clone()],
            );
            out.obligations
                .last_mut()
                .ok_or_else(|| invalid("/obligations"))?
                .required = false;
        }
        Ok(())
    }
    #[expect(
        clippy::map_err_ignore,
        reason = "J-INTERFACE: malformed catalog entries have a stable refusal pointer."
    )]
    fn report_selection(
        &self,
        cache: &mut analysis::SupportCache,
        out: &mut Examination,
    ) -> ExamResult<Option<bool>> {
        let Self {
            a,
            sel,
            receipt,
            s,
            limits,
        } = self;
        let (record, run) = (a.r, a.run);
        let mut whole_input = false;
        if let Some(preset) = &s.preset {
            let definition = a.input(&sel.catalog_entry)?;
            if !a.catalog_bound {
                out.row(
                    "report-predicate",
                    record.key.as_str(),
                    Outcome::NotChecked,
                    "catalog_entry_not_in_basis",
                    vec![definition.clone()],
                );
                return Ok(None);
            }
            let entry: toml::Table = toml::from_slice(a.inputs.bind_bytes(definition)?)
                .map_err(|_| invalid("/catalog_entry"))?;
            let mapping = entry
                .get("mapping")
                .map(|v| v.as_str().ok_or_else(|| invalid("/catalog_entry/mapping")))
                .transpose()?;
            let expected_mapping = mapping.map(|name| {
                sel.catalog_entry
                    .as_str()
                    .rsplit_once('/')
                    .map_or_else(|| name.to_owned(), |(dir, _)| format!("{dir}/{name}"))
            });
            let policy = a.input(&sel.policy)?;
            if entry.get("policy").and_then(toml::Value::as_str) != Some(preset)
                || entry.get("reader").and_then(toml::Value::as_str) != Some(&sel.reader.id)
                || expected_mapping.as_deref() != sel.mapping.as_ref().map(Key::as_str)
                || critx_wire::parse_bounded_json(a.inputs.bind_bytes(policy)?, limits.json)?
                    .get("format")
                    .and_then(Value::as_str)
                    != Some("critx-cert-policy/1")
            {
                return Err(invalid("/selection/catalog_entry"));
            }
            if let Some(expected) = &s.policy
                && raw(expected) != *policy
            {
                return Err(invalid("/selection/policy"));
            }
            let argv_matches = entry
                .get("argv")
                .and_then(toml::Value::as_array)
                .is_some_and(|argv| matches_catalog_argv(argv, &receipt.argv, run, sel));
            if preset == "required-tests-passed" {
                if entry.get("argv").is_some() && !argv_matches {
                    return Err(Refusal::new(
                        Code::InvalidRelationship,
                        Some(record.key.clone()),
                        "/tool_receipt/argv",
                    ));
                }
                self.test_discovery(&entry, definition, cache, out)?;
            }
            whole_input = entry.get("completion").and_then(toml::Value::as_str)
                == Some("whole-input")
                && argv_matches
                && run.outcome == p::Outcome::Completed
                && receipt.inputs == sel.inputs
                && receipt.omissions.is_empty()
                && receipt.termination == p::Termination::Code(0)
                && sel.scan_subjects.as_ref().is_some_and(|keys| {
                    keys.iter()
                        .all(|k| receipt.inputs.values().flatten().any(|input| input == k))
                });
            out.options
            .entry("report_selections".into())
            .or_insert_with(|| json!({})).as_object_mut().ok_or_else(|| invalid("/options/report_selections"))?.insert(record.key.to_string(), json!({"definition":definition,"policy":reference(policy,"critx-cert-policy/1"),"reader":sel.reader,"parameters":sel.parameters}));
        }
        Ok(Some(whole_input))
    }
    fn read_output(
        &self,
        b: &Bytes,
        id: &str,
        cache: &mut analysis::SupportCache,
        out: &mut Examination,
    ) -> ExamResult<Option<tool_report::Observations>> {
        let Self { a, limits, .. } = self;
        if tool_report::READERS.contains(&id) {
            if tool_report::builtin(id).is_some() {
                out.reader("regen-formats");
            }
            a.observe(b, id, limits)
                .map(Some)
                .map_err(|e| e.record(out))
        } else {
            if crate::measurement::READERS.contains(&id) {
                out.reader("regen-core");
            }
            cache
                .native(
                    &reference(b, id),
                    &ViewId::Attempt(a.r.key.clone()),
                    a.outputs,
                    limits,
                )
                .map(|()| None)
        }
    }
    fn outputs(
        &self,
        whole_input: bool,
        cache: &mut analysis::SupportCache,
        out: &mut Examination,
    ) -> ExamResult<()> {
        let (a, sel, s, receipt, limits) = (&self.a, self.sel, self.s, self.receipt, self.limits);
        let record = a.r;
        let mut report_count = 0;
        let mut required: BTreeSet<_> = sel.required_outputs.iter().collect();
        required.extend(s.outputs.keys());
        for role in required {
            let Some(expected) = s.outputs.get(role) else {
                out.row(
                    "required-output",
                    role,
                    Outcome::Unknown,
                    "no_independently_selected_key_and_validator",
                    vec![raw(record)],
                );
                continue;
            };
            if expected.is_empty()
                || receipt
                    .outputs
                    .get(role)
                    .is_some_and(|keys| keys.iter().any(|key| !expected.contains_key(key)))
            {
                out.row(
                    "required-output",
                    role,
                    Outcome::Unknown,
                    "unselected_output_key",
                    vec![raw(record)],
                );
            }
            for (key, id) in expected {
                let Some(b) = a.output(role, key) else {
                    out.row(
                        "required-output",
                        key.as_str(),
                        Outcome::Unknown,
                        format!("missing_role_key:{role}"),
                        vec![raw(record)],
                    );
                    continue;
                };
                let result = self.read_output(b, id, cache, out);
                let obs = match result {
                    Ok(obs) => obs,
                    Err(e) if e.code != Code::Limit => {
                        out.row(
                            "required-output",
                            key.as_str(),
                            if e.code == Code::UnsupportedFormat {
                                Outcome::NotChecked
                            } else {
                                Outcome::Fail
                            },
                            examine::reason(e, limits),
                            vec![b.clone()],
                        );
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                out.row(
                    "required-output",
                    key.as_str(),
                    Outcome::Pass,
                    format!("validated:{role}:{id}"),
                    vec![b.clone()],
                );
                if let (Some(obs), Some(preset)) = (obs, &s.preset) {
                    report_count += 1;
                    self.apply_report(preset, &obs, whole_input, out)?;
                }
            }
        }
        if s.preset.is_some() && report_count == 0 {
            out.row(
                "report-predicate",
                record.key.as_str(),
                Outcome::Unknown,
                "missing_validated_report",
                vec![raw(record)],
            );
        }
        Ok(())
    }
    fn apply_report(
        &self,
        preset: &str,
        obs: &tool_report::Observations,
        whole_input: bool,
        out: &mut Examination,
    ) -> ExamResult<()> {
        let Self { a, sel, limits, .. } = self;
        let (record, run) = (a.r, a.run);
        let bound = |keys: Option<&Vec<Key>>| {
            keys.into_iter()
                .flatten()
                .map(|k| a.input(k).cloned())
                .collect::<ExamResult<Vec<_>>>()
        };
        if preset == "lint-ratchet" {
            if let Some([k]) = sel.inputs.get("lint-context").map(Vec::as_slice) {
                lints::compare(
                    a.input(k)?,
                    obs,
                    Some((run, sel, whole_input)),
                    a.inputs,
                    limits,
                    out,
                )?;
            } else {
                out.row(
                    "lint-baseline",
                    record.key.as_str(),
                    Outcome::Unknown,
                    "no_selected_baseline",
                    vec![],
                );
            }
        }
        report_policy::apply(
            preset,
            obs,
            report_policy::Scope {
                subjects: &bound(sel.scan_subjects.as_ref())?,
                discovery: &bound(sel.expected_members.as_ref())?,
                whole_input,
            },
            a.inputs,
            limits,
            out,
        )?;
        Ok(())
    }
    fn compare_receipt(
        &self,
        views: &BindingViews<'_>,
        cache: &mut analysis::SupportCache,
        out: &mut Examination,
    ) -> ExamResult<()> {
        let Self {
            a, sel, s, limits, ..
        } = self;
        let record = a.r;
        let env = if out.purpose == Purpose::Verify || sel.inputs.contains_key("environment") {
            a.environment(limits, out)?
        } else {
            None
        };
        let Some(original) = &s.original else {
            return Ok(());
        };
        let relation = s.relation.as_deref().ok_or_else(|| invalid("/relation"))?;
        if !matches!(relation, "exact-bytes" | "member-outcomes") {
            return Err(invalid("/relation"));
        }
        out.options.insert(
            "comparison".into(),
            json!({"original":original,"current":record,"relation":relation}),
        );
        let ev = vec![raw(record), raw(original)];
        if original.key == record.key || original.sha256 == record.sha256 {
            out.row(
                "receipt-comparison",
                record.key.as_str(),
                Outcome::Unknown,
                "self_citation",
                ev,
            );
            return Ok(());
        }
        if original.format != p::Run::FORMAT {
            return Err(invalid("/original"));
        }
        let p::Record::Run(old) = cache.validate(original, views, limits)?.record else {
            return Err(invalid("/original"));
        };
        let old_a = Attempt::new(original, &old, views, limits, cache)?;
        let old_env = old_a.environment(limits, out)?;
        let Some(prior) = &old.tool_receipt else {
            out.row(
                "receipt-comparison",
                record.key.as_str(),
                Outcome::Unknown,
                "missing_original_receipt",
                ev,
            );
            return Ok(());
        };
        let mut status = Outcome::Pass;
        let mut compare =
            |target: &str, ok: Option<bool>| receipt_field(target, ok, &mut status, &ev, out);
        let same = self.compare_fields(&old_a, env, old_env, prior, &mut compare);
        let differences = self.compare_outputs(&old_a, relation, same, &mut compare)?;
        let divergent = same
            && (matches!(
                (&old.outcome, &a.run.outcome),
                (p::Outcome::Failed, p::Outcome::Completed)
                    | (p::Outcome::Completed, p::Outcome::Failed)
            ) || !differences.divergent_members.is_empty());
        if divergent {
            let detail = out
                .options
                .get_mut("comparison")
                .ok_or_else(|| invalid("/comparison"))?;
            detail["divergent_members"] = json!(differences.divergent_members);
            detail["next"] = json!("inspect_conflicting_attempts");
        }
        for (target, entry) in differences.skipped {
            let key = Some(entry.clone());
            let refusal = Refusal::new(Code::UnsupportedFormat, key, "/selection/catalog_entry");
            out.row(
                "receipt-field",
                &target,
                Outcome::NotChecked,
                examine::reason(refusal, limits),
                ev.clone(),
            );
            if status == Outcome::Pass {
                status = Outcome::Unknown;
            }
        }
        if out
            .obligations
            .iter()
            .any(|o| o.criterion == "required-output" && o.outcome != Outcome::Pass)
            && status == Outcome::Pass
        {
            status = Outcome::Unknown;
        }
        out.row(
            "receipt-comparison",
            record.key.as_str(),
            status,
            if divergent { "divergent" } else { relation },
            ev,
        );
        Ok(())
    }
    fn compare_fields(
        &self,
        old_a: &Attempt<'_, '_>,
        env: Option<Value>,
        old_env: Option<Value>,
        prior: &p::ToolReceipt,
        compare: &mut impl FnMut(&str, Option<bool>),
    ) -> bool {
        let Self { a, receipt, .. } = self;
        let (old, run) = (old_a.run, a.run);
        let distinct = analysis::attempt_id(old) != analysis::attempt_id(run);
        compare("distinct-attempt", Some(distinct));
        let inputs = old_a.entries == a.entries
            && compatible_selections(old.selection.as_ref(), run.selection.as_ref())
            && old.target == run.target
            && old.activity == run.activity
            && old.role == run.role
            && old.cell_id == run.cell_id
            && old.stage_id == run.stage_id
            && old.plan == run.plan
            && old.context == run.context
            && old.observed_commits == run.observed_commits;
        compare("verifier-inputs", Some(inputs));
        let environment = old_env
            .zip(env)
            .map(|(x, y)| x.get("observed") == y.get("observed"));
        compare("environment", environment);
        for (field, ok) in [
            ("producer-outcome", old.outcome == run.outcome),
            ("termination", prior.termination == receipt.termination),
            ("tool", prior.tool == receipt.tool),
            ("argv", prior.argv == receipt.argv),
            (
                "configuration",
                prior.configuration == receipt.configuration,
            ),
            ("input-roles", prior.inputs == receipt.inputs),
            ("output-roles", prior.outputs == receipt.outputs),
            ("coverage", prior.coverage == receipt.coverage),
            ("omissions", prior.omissions == receipt.omissions),
        ] {
            compare(field, Some(ok));
        }
        distinct
            && inputs
            && environment == Some(true)
            && prior.argv == receipt.argv
            && prior.tool == receipt.tool
            && prior.configuration == receipt.configuration
            && prior.inputs == receipt.inputs
            && receipt.inputs == self.sel.inputs
            && prior.omissions.is_empty()
            && receipt.omissions.is_empty()
    }
    fn compare_outputs<'v>(
        &'v self,
        old_a: &'v Attempt<'_, '_>,
        relation: &str,
        same_inputs: bool,
        compare: &mut impl FnMut(&str, Option<bool>),
    ) -> ExamResult<OutputDifferences<'v>> {
        let Self {
            a,
            sel,
            s,
            receipt,
            limits,
        } = self;
        let (old, run) = (old_a.run, a.run);
        let mut checked = 0;
        let mut differences = OutputDifferences::default();
        for (role, keys) in &s.outputs {
            for (key, id) in keys {
                let both = old_a.output(role, key).zip(a.output(role, key));
                let ok = if let Some((x, y)) = both {
                    if relation == "member-outcomes" && tool_report::test_reader(id) {
                        if let Some(entry) = [old_a, a]
                            .iter()
                            .find(|attempt| !attempt.catalog_bound)
                            .and_then(|attempt| attempt.run.selection.as_ref())
                        {
                            differences
                                .skipped
                                .push((format!("{role}:{key}"), &entry.catalog_entry));
                            checked += 1;
                            continue;
                        }
                        checked += 1;
                        members(old_a, x, id, limits)?
                            .zip(members(a, y, id, limits)?)
                            .map(|(x, y)| {
                                if same_inputs {
                                    differences.divergent_members.extend(
                                        x.iter()
                                            .filter(|(k, left)| {
                                                y.get(*k).is_some_and(|right| opposite(left, right))
                                            })
                                            .map(|(k, _)| k.clone()),
                                    );
                                }
                                x == y
                            })
                    } else {
                        old_a.outputs.bind_bytes(x)?;
                        a.outputs.bind_bytes(y)?;
                        Some(x == y)
                    }
                } else {
                    None
                };
                compare(&format!("{role}:{key}"), ok);
            }
        }
        if relation == "exact-bytes" {
            compare(
                "all-output-bytes",
                (!old.outputs.is_empty() && !run.outputs.is_empty())
                    .then_some(old.outputs == run.outputs),
            );
        } else if checked == 0 {
            compare("member-outcomes", None);
        }
        if sel.required_outputs.is_empty()
            || !sel.required_outputs.iter().all(|role| {
                s.outputs.get(role).is_some_and(|pins| {
                    receipt.outputs.get(role).is_some_and(|keys| {
                        !keys.is_empty() && keys.iter().all(|k| pins.contains_key(k))
                    })
                })
            })
        {
            compare("required-validators", None);
        }
        Ok(differences)
    }
}

#[derive(Default)]
struct OutputDifferences<'a> {
    skipped: Vec<(String, &'a Key)>,
    divergent_members: BTreeSet<Vec<String>>,
}

fn opposite(left: &[String], right: &[String]) -> bool {
    let pass = |v: &[String]| !v.is_empty() && v.iter().all(|s| s == "passed");
    let fail = |v: &[String]| v.iter().any(|s| s == "failed" || s == "error");
    pass(left) && fail(right) || fail(left) && pass(right)
}

fn stage_attempt(run: &p::Run) -> Option<&str> {
    run.id
        .strip_suffix(run.stage_id.as_deref()?)?
        .strip_suffix('-')
        .filter(|s| !s.is_empty())
}

fn compatible_selections(old: Option<&p::Selection>, current: Option<&p::Selection>) -> bool {
    let (Some(left), Some(right)) = (old, current) else {
        return old == current;
    };
    if left.reader.id != right.reader.id
        || !crate::capabilities::is_compatible_reader(&left.reader.version, &left.reader.build)
        || !crate::capabilities::is_compatible_reader(&right.reader.version, &right.reader.build)
    {
        return false;
    }
    let mut aligned = left.clone();
    aligned.reader.clone_from(&right.reader);
    aligned == *right
}

fn matches_catalog_argv(
    pattern: &[toml::Value],
    actual: &[String],
    run: &p::Run,
    sel: &p::Selection,
) -> bool {
    let mut rest = actual;
    for item in pattern {
        let Some(tok) = item.as_str() else {
            return false;
        };
        if matches!(tok, "{common}" | "{cli-common}") {
            let Some(after) = consume_common_argv(rest, tok == "{common}", run, sel) else {
                return false;
            };
            rest = after;
        } else {
            let Some((head, tail)) = rest.split_first() else {
                return false;
            };
            if head != tok {
                return false;
            }
            rest = tail;
        }
    }
    rest.is_empty()
}

fn consume_common_argv<'a>(
    mut rest: &'a [String],
    allow_packages: bool,
    run: &p::Run,
    sel: &p::Selection,
) -> Option<&'a [String]> {
    if let Some((first, tail)) = rest.split_first()
        && first == "--config"
    {
        let (overlay, after_overlay) = tail.split_first()?;
        if overlay != "<host-overlay>" {
            return None;
        }
        rest = after_overlay;
    }
    for expected in ["--locked", "--offline", "--target", run.target.as_str()] {
        let (head, tail) = rest.split_first()?;
        if head != expected {
            return None;
        }
        rest = tail;
    }
    if allow_packages {
        while let Some((flag, tail)) = rest.split_first()
            && flag == "-p"
        {
            let (pkg, after_pkg) = tail.split_first()?;
            if pkg.is_empty() || pkg.starts_with('-') {
                return None;
            }
            rest = after_pkg;
        }
    }
    if let Some((flag, tail)) = rest.split_first()
        && flag == "--no-default-features"
    {
        rest = tail;
    }
    if !sel.features.is_empty() {
        let joined = sel.features.join(",");
        let (flag, tail) = rest.split_first()?;
        if flag != "--features" {
            return None;
        }
        let (feats, after_feats) = tail.split_first()?;
        if feats != &joined {
            return None;
        }
        rest = after_feats;
    }
    Some(rest)
}

fn members(
    a: &Attempt<'_, '_>,
    b: &Bytes,
    id: &str,
    limits: &Limits,
) -> ExamResult<Option<BTreeMap<Vec<String>, Vec<String>>>> {
    let obs = match a.observe(b, id, limits).map_err(Refusal::from) {
        Ok(obs) => obs,
        Err(e) if e.code == Code::Limit => return Err(e),
        Err(_) => return Ok(None),
    };
    let mut m = BTreeMap::new();
    for run in obs.runs {
        if !run.omissions.is_empty() || run.completion == Some(false) {
            return Ok(None);
        }
        for row in run.rows {
            let key = if id == "nextest-junit" {
                let [suite, _, test] = row.id.as_slice() else {
                    return Err(invalid("/testcase"));
                };
                vec![suite.clone(), test.clone()]
            } else {
                row.id
            };
            if m.insert(key, row.outcomes).is_some() {
                return Ok(None);
            }
        }
    }
    Ok((!m.is_empty()).then_some(m))
}

fn receipt_field(
    target: &str,
    ok: Option<bool>,
    status: &mut Outcome,
    ev: &[Bytes],
    out: &mut Examination,
) {
    let o = match ok {
        Some(true) => Outcome::Pass,
        Some(false) => Outcome::Fail,
        None => Outcome::Unknown,
    };
    if o == Outcome::Fail || *status == Outcome::Pass {
        *status = o;
    }
    out.row(
        "receipt-field",
        target,
        o,
        match o {
            Outcome::Pass => "equal",
            Outcome::Fail => "different",
            _ => "unsupported",
        },
        ev.to_vec(),
    );
}
