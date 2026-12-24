//! Synthetic original bytes for the two native readers. No producer runs.
use super::{Fixture, Source, bind, pg, support};
use critx_cert::{Outcome, Purpose, Selection, transformation::INPUT_FORMAT};
use regen_core::{ArtifactStorage, CommonContract, contracts::Limits};
use regen_db::provider::{CONFIG_SCHEMA_BYTES, SPECIFICATION_BYTES};
use serde_json::{Value, json};

type Result<T, E = Box<dyn std::error::Error>> = std::result::Result<T, E>;

fn add(sources: &mut Vec<Source>, id: &str, role: &str, bytes: Vec<u8>) -> Result<ArtifactStorage> {
    let reference = ArtifactStorage::capture(
        id,
        role,
        "application/json",
        CommonContract::V1.binding()?,
        &bytes,
    )?;
    sources.push(Source {
        path: format!("control/{id}"),
        reference: reference.clone(),
        bytes,
    });
    Ok(reference)
}

fn config(inputs: &[ArtifactStorage]) -> Value {
    let mut outputs: Vec<_> = inputs.iter().enumerate().map(|(i, a)| json!({
        "id":format!("codec-{i}"),"role":a.role(),"media_type":a.media_type(),"profile":a.profile(),
        "kind":"primary_required","maximum_bytes":65536
    })).collect();
    for role in ["logical-inventory", "output-metadata"] {
        outputs.push(json!({"id":role,"role":role,"media_type":"application/json",
            "profile":bind("regen.db.result/1",regen_db::provider::RESULT_SCHEMA_BYTES),"kind":"report","maximum_bytes":65536}));
    }
    json!({"format":"regen.db.config/1","action":"encode","snapshots":["snapshot"],
        "codec_policy":"policy","common_projection":false,"output_layout":"codec-ordinals/1",
        "limits":regen_db::Limits::default(),"outputs":outputs})
}

fn record_contracts(sources: &mut Vec<Source>) -> Result<()> {
    add(
        sources,
        "common",
        "schema",
        regen_core::COMMON_SCHEMA_BYTES.to_vec(),
    )?;
    add(
        sources,
        "spec",
        "specification",
        SPECIFICATION_BYTES.to_vec(),
    )?;
    add(
        sources,
        "config-schema",
        "schema",
        CONFIG_SCHEMA_BYTES.to_vec(),
    )?;
    Ok(())
}

fn bind_resource_closure(plan: &mut Value, limits: &Limits) -> Result<()> {
    let provisional = serde_json::to_vec(plan)?;
    let document = regen_formats::json::Document::parse(&provisional, limits)?;
    let closure = regen_build::wire::with_plan(&document, |plan| {
        let node = plan
            .nodes
            .first()
            .ok_or_else(|| regen_core::Error::missing("forward"))?;
        regen_build::resource_closure_sha256(node.resources)
    })?;
    *plan
        .pointer_mut("/nodes/0/resources/closure_sha256")
        .ok_or("closure")? = json!(closure);
    Ok(())
}

fn assurance(sources: &mut Vec<Source>, policy: &ArtifactStorage) -> Result<Value> {
    let inputs: Vec<_> = sources
        .iter()
        .filter(|s| s.reference.id() != policy.id())
        .map(|s| s.reference.clone())
        .collect();
    let limits = Limits::bounded();
    let common = CommonContract::V1.binding()?;
    let schema = bind("regen.db.config/1", CONFIG_SCHEMA_BYTES);
    record_contracts(sources)?;
    let config = add(
        sources,
        "config",
        "config",
        serde_json::to_vec(&config(&inputs))?,
    )?;
    let package = add(
        sources,
        "package",
        "package",
        b"synthetic codec identity".to_vec(),
    )?;
    let media = json!({"media_type":"application/json","profile":common});
    let descriptor = json!({"format":"regen.adapter/1","id":"synthetic","version":"1.0.0",
        "package_sha256":package.digest(),"contract_major":1,"minor_min":0,"minor_max":0,
        "operations":[{"operation":"serialize","inputs":[media],"outputs":[media],"config_schema":schema,
            "result_schema":common,"determinism":"not_claimed","inverse_relations":[],"limits":limits,
            "required_capabilities":[],"streaming":false}],"license_expression":"MIT","notices":[],"dependencies":[],"targets":["test"]});
    let descriptor = add(
        sources,
        "descriptor",
        "descriptor",
        serde_json::to_vec(&descriptor)?,
    )?;
    let runtime = json!({"bytes":package.len(),"sha256":package.digest()});
    let operation = json!({"operation":"serialize","implementation":{"adapter_id":"synthetic","version":"1.0.0",
        "package_sha256":package.digest(),"descriptor_sha256":descriptor.digest(),"runtime_closure":runtime},
        "profile":common,"config":{"artifact":config,"schema":schema}});
    let platform = json!({"os":"test","architecture":"test","target":"test","toolchain":common,
        "runtime_closure":runtime,"environment_sha256":package.digest(),"isolation":{"requested":"trusted_in_process",
        "actual":"unknown","ambient_capabilities":[],"controls":[],"limitations":[]}});
    let evaluation = json!({"dimensions":["input_isolation","structural_preservation"],
        "equivalence":{"id":common,"object_order":"significant","number":"exact_spelling","negative_zero":"distinct",
        "nan":"kind_equal","unicode":"scalar_exact","absence":"distinct_from_null","record_order":"significant",
        "multiplicity":"preserved","trivia":"significant","datetime":"typed_components","allowed_losses":[]},
        "inverse_mode":"primary_output_only","inverse":null,"comparator":null,"extractor":operation,
        "expected_relation":null,"isolation":"trusted_in_process","payload_disclosure_required":false});
    let host = add(
        sources,
        "platform",
        "platform",
        serde_json::to_vec(&platform)?,
    )?;
    let eval = add(
        sources,
        "evaluation",
        "evaluation-policy",
        serde_json::to_vec(&evaluation)?,
    )?;
    let resources = [&host, &eval, policy]
        .map(|a| json!({"logical_id":a.id(),"artifact":a,"kind":"data","base":null}));
    let ports: Vec<_> = inputs
        .iter()
        .map(|a| json!({"role":a.role(),"artifact_id":a.id()}))
        .collect();
    let outputs = json!([{"role":"result","kind":"primary_optional","minimum":0,"maximum":1,"media_profiles":[media]}]);
    let mut plan = json!({"format":"regen.build-plan/1","inputs":inputs,"destinations":[],"limits":limits,
        "nodes":[{"id":"forward","kind":"adapter","operation":operation,"inputs":ports,"outputs":outputs,"depends_on":[],
        "resources":{"format":"regen.resources/1","resolution":"portable-relative-exact/1","resources":resources,"closure_sha256":"0".repeat(64)}}]});
    bind_resource_closure(&mut plan, &limits)?;
    let resources = plan.pointer("/nodes/0/resources").ok_or("resources")?;
    let manifest = add(sources, "plan", "manifest", serde_json::to_vec(&plan)?)?;
    let invocation = json!({"format":"regen.invocation/1","request_id":"test","contract_major":1,"contract_minor":0,
        "operation":operation,"inputs":inputs,"resources":resources,"expected_outputs":outputs,"evaluation":evaluation,"limits":limits});
    let invocation = add(
        sources,
        "invocation",
        "invocation",
        serde_json::to_vec(&invocation)?,
    )?;
    let inventory = json!({"format":"regen.outputs/1","request_id":"test","entries":[],"inverse_mode":"primary_output_only",
        "disclosure_state":"unknown","disclosures":[],"source_carrying_codec":false});
    let provenance = add(sources, "provenance", "provenance", b"[]".to_vec())?;
    Ok(
        json!({"format":"regen.assurance/1","invocation":invocation,"scope":{"kind":"per_input","manifest":manifest},
        "forward":operation,"inverse":null,"comparator":null,"extractor":operation,"expected_relation":null,
        "source_inventory":inputs,"resources":resources,"output_inventory":inventory,"reconstruction":[],"config_schemas":[schema],
        "disposition":"completed","host":{"inputs":inputs,"outputs":inventory,"limits":limits,"platform":platform,
        "provider_exit":null,"stdout_closed":false,"cancel_requested":false,"termination":"not_needed","byte_comparisons":[]},
        "provider":{"measurements":[],"dimensions":[{"dimension":"structural_preservation","verdict":"fail",
        "reason":"synthetic counterexample","evidence":[],"comparison_artifacts":[],"expected_relation":null}],
        "assumptions":[],"diagnostics":[],"losses":[],"provenance":provenance},"independent_selection":false,
        "separately_maintained_comparator":false,"independent_execution":false,"independent_review":null}),
    )
}

#[test]
fn database_wrapper_retains_verdicts_and_attributes_native_policy_rejection() -> Result<()> {
    for mismatch in [false, true] {
        let mut sources = Fixture::new(&[pg("text")], vec![], false).sources;
        let selected = sources.last().ok_or("policy")?.reference.clone();
        let report = assurance(&mut sources, &selected)?;
        let mut policy = sources
            .iter()
            .find(|s| s.reference.id() == "policy")
            .ok_or("policy")?
            .bytes
            .clone();
        if mismatch {
            // Valid policy, different bytes. Both originals are supplied;
            // only regen-db knows which one the forward config selected.
            policy.push(b' ');
            add(&mut sources, "other", "codec-policy", policy.clone())?;
        }
        let wrapper = json!({"format":"regen.db.verification/1","profile":regen_db::PG,
            "codec_policy":bind("regen.db.codec-policy/1",&policy),"assurance":report,
            "cases":[sources.first().ok_or("snapshot")?.reference],"losses":[]});
        add(
            &mut sources,
            "wrapper",
            "transformation-receipt",
            serde_json::to_vec(&wrapper)?,
        )?;
        let mappings: Vec<_> = sources
            .iter()
            .map(|s| json!({"path":s.path,"artifact":s.reference}))
            .collect();
        let input = serde_json::to_vec(
            &json!({"format":INPUT_FORMAT,"report":"wrapper","manifest":"plan",
            "invocation":"invocation","artifacts":mappings}),
        )?;
        let mut files: support::Files = sources.into_iter().map(|s| (s.path, s.bytes)).collect();
        let subject = support::binding("input.json", &input, INPUT_FORMAT);
        files.insert("input.json".into(), input);
        let selection = Selection {
            inventory: Some(support::seal(&mut files)),
            subjects: vec![subject],
            ..Default::default()
        };
        let exam = support::evaluate(Purpose::Verify, &selection, &files)?;
        let row = exam
            .obligations
            .iter()
            .find(|o| o.criterion == "receipt")
            .ok_or("receipt")?;
        assert!(
            exam.readers.iter().any(|r| r.build == "regen-db@2.1.1"),
            "{row:?}"
        );
        if mismatch {
            assert_eq!(row.outcome, Outcome::Fail);
            assert_eq!(row.reason, "canonicalization_mismatch");
            assert!(!exam.options.contains_key("verified_report"));
        } else {
            assert_eq!(row.outcome, Outcome::Pass, "{row:?}");
            assert!(!exam.complete());
            for (dimension, outcome, reason) in [
                ("structural_preservation", Outcome::Fail, "fail"),
                ("input_isolation", Outcome::Unknown, "missing_dimension"),
            ] {
                assert!(exam.obligations.iter().any(|o| o.required
                    && o.criterion == "dimension"
                    && o.target == dimension
                    && o.outcome == outcome
                    && o.reason == reason));
            }
            let verified = exam.options.get("verified_report").ok_or("report")?;
            assert_eq!(verified.get("report"), Some(&wrapper));
            assert_eq!(
                verified.get("missing_dimensions"),
                Some(&json!(["input_isolation"]))
            );
        }
    }
    Ok(())
}
