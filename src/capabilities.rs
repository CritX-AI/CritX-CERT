//! This build's read-only purposes and explicitly selected readers.
pub(crate) const LIFECYCLE: &[&str] = &[
    critx_protocol::Plan::FORMAT,
    critx_protocol::Profile::FORMAT,
    critx_protocol::Run::FORMAT,
    critx_protocol::CriticVerdict::FORMAT,
    critx_protocol::Decision::FORMAT,
    critx_protocol::ReleaseAuthorization::FORMAT,
];
pub(crate) fn limits(l: &crate::Limits) -> serde_json::Value {
    let a = l.artifacts;
    let j = l.json;
    serde_json::json!({"max_files":a.max_files,"max_file_bytes":a.max_file_bytes,"max_total_bytes":a.max_total_bytes,"max_key_bytes":a.max_key_bytes,"max_component_bytes":a.max_component_bytes,"json":{"max_bytes":j.max_bytes,"max_depth":j.max_depth,"max_nodes":j.max_nodes,"max_string_bytes":j.max_string_bytes,"max_container_entries":j.max_container_entries}})
}
#[must_use]
pub fn record() -> serde_json::Value {
    use crate::tool_report::{PRESETS, READERS};
    let mut verify = vec![
        "bytes",
        critx_wire::PROOF_RECEIPT_FORMAT,
        critx_protocol::Run::FORMAT,
        crate::assurance_set::FORMAT,
        crate::add_bundle::FORMAT,
        crate::durable::READER,
        crate::coverage::FORMAT,
        crate::requirement_trace::FORMAT,
        crate::sbom::FORMAT,
        crate::otr::FORMAT,
    ];
    verify.extend_from_slice(crate::workload::READERS);
    if cfg!(feature = "archive") {
        verify.push("archive");
    }
    if cfg!(feature = "transformation-receipts") {
        verify.push("critx-cert-transformation-input/1");
    }
    let mut analyze = vec![
        critx_protocol::review::FORMAT,
        critx_wire::packet::PACKET_FORMAT,
        crate::assurance_case::FORMAT,
        crate::assurance_case::FORMAT_V1,
        crate::assurance_set::FORMAT,
        crate::add_bundle::FORMAT,
        critx_protocol::Run::FORMAT,
    ];
    if cfg!(feature = "review-graph") {
        analyze.push("critx-cert.review-inspect/1");
    }
    if cfg!(feature = "db-snapshots") {
        analyze.push("critx-cert-db-stream-input/1");
    }
    let mut validate = LIFECYCLE.to_vec();
    let mut native = validate.clone();
    native.extend_from_slice(crate::measurement::READERS);
    validate.extend([crate::assurance_set::FORMAT, crate::add_bundle::FORMAT]);
    native.extend([
        crate::add_bundle::FORMAT,
        "critx-native/2",
        critx_wire::PROOF_RECEIPT_FORMAT,
        critx_protocol::review::FORMAT,
        crate::FORMAT,
        crate::assurance_case::FORMAT,
        crate::assurance_case::FORMAT_V1,
    ]);
    if cfg!(feature = "db-snapshots") {
        validate.push("critx-cert-db-stream-input/1");
        native.push("critx-cert-db-stream-input/1");
    }
    let mut common = limits(&critx_wire::Limits::default());
    if let Some(fields) = common.as_object_mut() {
        fields.insert(
            "add".into(),
            serde_json::json!({
                "max_bundle_bytes": critx_protocol::add::MAX_ADD_BUNDLE_BYTES
            }),
        );
        fields.insert("assurance_set".into(), crate::assurance_set::limits());
        fields.insert("gsn".into(), crate::gsn::limits());
    }
    let mut report = native.clone();
    report.extend_from_slice(crate::workload::READERS);
    report.push(crate::sbom::FORMAT);
    report.push(crate::otr::FORMAT);
    let mut assess = native.clone();
    assess.push("critx.guidelines/2");
    assess.extend(READERS);
    let selection = serde_json::json!({"independent":true,"independent_requires":"requirements","route_requires":["examined_review","requirements_binding"],"snapshot_binding":"optional JSON binding from result.snapshot","route_admission":"ordered JSON binding strings","route_receipt":"ordered JSON binding strings","pairing":"same index","unique_by":"admission and receipt sha256"});
    let gsn = serde_json::json!({
        "purpose":"analyze", "input_required":true, "option":"gsn",
        "readers":{(crate::assurance_case::FORMAT):"ID",(crate::assurance_set::FORMAT):"CASE:ID"},
        "result":"/options/gsn", "subjects":["element","relationship"]
    });
    let check = serde_json::json!({
        "command":"assurance-case-check", "purpose":"analyze", "input_required":true,
        "reader":crate::assurance_case::FORMAT, "gsn":"ID", "focus_required":false,
        "mcp":{"operation":"analyze","options":{"assurance_case_check":true}},
        "result":"/options/assurance_case_check", "limits":"/limits/examination/gsn"
    });
    serde_json::json!({"format":"critx-cert-capabilities/1","result":crate::FORMAT,"presentations":["json","text","junit"],"purposes":{"audit":[critx_wire::INVENTORY_FORMAT],"report":report,"assess":assess,"analyze":analyze,"validate":validate,"verify":verify,"test":[critx_protocol::Run::FORMAT,"junit","nextest-junit",crate::otr::FORMAT]},"review_selection":selection,"gsn_selection":gsn,"assurance_case_check":check,"validate_native":native,"output_validators":READERS.iter().chain(&native).copied().collect::<Vec<_>>(),"mapping":{"sources":["json","jsonl","yaml","toml"],"dialects":["sarif@2.1.0","junit"]},"tool_readers":READERS,"discovery":["nextest-population",crate::report_policy::DISCOVERY],"policy_presets":PRESETS,"relations":["exact-bytes","member-outcomes"],"carriers":["critx-wire.digest-mention/1","critx.assurance-case/2","critx-signed-release","regen.outputs","regen.glossary/1",critx_wire::packet::ATTESTATION_FORMAT,critx_wire::packet::DERIVATION_FORMAT,critx_wire::packet::DISCLOSURE_FORMAT],"limits":{"examination":common,"cli":"examination","mcp_root":{"input":"examination","max_output_bytes":67_108_864},"mcp_inline":{"max_files":65536,"max_file_bytes":4_194_304,"max_total_bytes":67_108_864,"max_output_bytes":67_108_864}},"authority":"not_established"})
}
