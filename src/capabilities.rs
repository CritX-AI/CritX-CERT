//! This build's read-only purposes and explicitly selected readers.
use critx_protocol::{equivalence, measurement};
use std::collections::BTreeSet;

const OBSERVATIONS: &[&str] = &[
    measurement::TARGET_MEASUREMENT_FORMAT,
    equivalence::INSTRUMENTATION_EQUIVALENCE_FORMAT,
];

/// Contract version governing `critx.examination/1` and run-reader compatibility.
pub const CONTRACT_VERSION: &str = "1";

/// Compatible `major.minor` reader series accepted in recorded `critx.run/1` selections.
pub const COMPATIBLE_READER_SERIES: &[&str] = &["0.2", "0.3"];

/// Returns `true` when `version` is a strict `major.minor.patch` `SemVer` in
/// [`COMPATIBLE_READER_SERIES`] and `build` matches `critx-cert@{version}`
/// (with an optional `+<comma-separated-features>` suffix).
#[must_use]
pub fn is_compatible_reader(version: &str, build: &str) -> bool {
    let Some((major, minor, _patch)) = parse_strict_semver(version) else {
        return false;
    };
    let series = format!("{major}.{minor}");
    if !COMPATIBLE_READER_SERIES.contains(&series.as_str()) {
        return false;
    }
    let Some(rest) = build
        .strip_prefix("critx-cert@")
        .and_then(|s| s.strip_prefix(version))
    else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let Some(features) = rest.strip_prefix('+') else {
        return false;
    };
    !features.is_empty()
        && features.split(',').all(|token| {
            !token.is_empty()
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

fn parse_strict_semver(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('.');
    let major = parse_semver_num(parts.next()?)?;
    let minor = parse_semver_num(parts.next()?)?;
    let patch = parse_semver_num(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn parse_semver_num(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse::<u64>().ok()
}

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
fn verify_readers() -> Vec<&'static str> {
    use critx_protocol::verification::VERIFICATION_RECIPE_FORMAT;
    let mut verify = vec![
        VERIFICATION_RECIPE_FORMAT,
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
    verify.extend_from_slice(OBSERVATIONS);
    verify.extend_from_slice(crate::workload::READERS);
    if cfg!(feature = "archive") {
        verify.push("archive");
    }
    if cfg!(feature = "transformation-receipts") {
        verify.push("critx-cert-transformation-input/1");
    }
    verify
}

fn examination_limits() -> serde_json::Value {
    use critx_protocol::verification;
    let mut common = limits(&critx_wire::Limits::default());
    if let Some(fields) = common.as_object_mut() {
        fields.insert(
            "add".into(),
            serde_json::json!({
                "max_bundle_bytes": critx_protocol::add::MAX_ADD_BUNDLE_BYTES
            }),
        );
        fields.insert("verification".into(), serde_json::json!({
            "max_recipe_bytes":verification::MAX_VERIFICATION_RECIPE_BYTES,
            "max_steps":verification::MAX_STEPS,"max_argv":verification::MAX_ARGV,
            "max_env":verification::MAX_ENV,"max_bindings_per_step":verification::MAX_BINDINGS_PER_STEP
        }));
        fields.insert(
            "target_measurement".into(),
            serde_json::json!({
                "max_bytes":measurement::MAX_TARGET_MEASUREMENT_BYTES,
                "max_channels":measurement::MAX_CHANNELS
            }),
        );
        fields.insert(
            "instrumentation_equivalence".into(),
            serde_json::json!({
                "max_bytes":equivalence::MAX_INSTRUMENTATION_EQUIVALENCE_BYTES,
                "max_stimuli":equivalence::MAX_STIMULI
            }),
        );
        fields.insert("assurance_set".into(), crate::assurance_set::limits());
        fields.insert("gsn".into(), crate::gsn::limits());
    }
    common
}

fn cli_only_exclusions() -> serde_json::Value {
    serde_json::json!([{
        "command":"repeat", "rule":"CX-PLAT-NOSHELL",
        "reason":"opt-in producer execution requires CLI --allow-exec and --tool selections; MCP remains strictly producer-free"
    }])
}

#[must_use]
pub fn record() -> serde_json::Value {
    use crate::tool_report::{PRESETS, READERS};
    use critx_protocol::verification::VERIFICATION_RECIPE_FORMAT;
    let verify = verify_readers();
    let common = examination_limits();
    let mut analyze = vec![
        VERIFICATION_RECIPE_FORMAT,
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
    for readers in [&mut analyze, &mut validate, &mut native] {
        readers.extend_from_slice(OBSERVATIONS);
    }
    native.extend_from_slice(crate::measurement::READERS);
    validate.extend([
        crate::assurance_set::FORMAT,
        crate::add_bundle::FORMAT,
        VERIFICATION_RECIPE_FORMAT,
    ]);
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
    let mut report = native.clone();
    report.extend_from_slice(crate::workload::READERS);
    report.extend_from_slice(READERS);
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
    let test_formats = [
        critx_protocol::Run::FORMAT,
        "junit",
        "nextest-junit",
        "ctest-xml",
        crate::otr::FORMAT,
    ];
    let discovery = ["nextest-population", crate::report_policy::DISCOVERY];
    let carriers = [
        "critx-wire.digest-mention/1",
        "critx.assurance-case/2",
        "critx-signed-release",
        "regen.outputs",
        "regen.glossary/1",
        critx_wire::packet::ATTESTATION_FORMAT,
        critx_wire::packet::DERIVATION_FORMAT,
        critx_wire::packet::DISCLOSURE_FORMAT,
    ];
    let supported_formats: Vec<&str> = [critx_wire::INVENTORY_FORMAT, "critx-cert-policy/1"]
        .into_iter()
        .chain(report.iter().copied())
        .chain(assess.iter().copied())
        .chain(analyze.iter().copied())
        .chain(validate.iter().copied())
        .chain(verify.iter().copied())
        .chain(test_formats)
        .chain(discovery)
        .chain(carriers)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    serde_json::json!({"format":"critx-cert-capabilities/1","name":"critx-cert","cli_only_exclusions":cli_only_exclusions(),"version":env!("CARGO_PKG_VERSION"),"contract_version":CONTRACT_VERSION,"compatible_reader_series":COMPATIBLE_READER_SERIES,"supported_formats":supported_formats,"result":crate::FORMAT,"presentations":["json","text","junit"],"purposes":{"audit":[critx_wire::INVENTORY_FORMAT],"report":report,"assess":assess,"analyze":analyze,"validate":validate,"verify":verify,"test":test_formats},"review_selection":selection,"gsn_selection":gsn,"assurance_case_check":check,"validate_native":native,"output_validators":READERS.iter().chain(&native).copied().collect::<Vec<_>>(),"mapping":{"sources":["json","jsonl","yaml","toml"],"dialects":["sarif@2.1.0","junit"]},"tool_readers":READERS,"discovery":discovery,"policy_presets":PRESETS,"relations":["exact-bytes","member-outcomes"],"carriers":carriers,"limits":{"examination":common,"cli":"examination","max_stdio_frame_bytes":8_388_608,"mcp_root":{"input":"examination","max_output_bytes":67_108_864},"mcp_inline":{"max_files":65536,"max_file_bytes":4_194_304,"max_total_bytes":67_108_864,"max_output_bytes":67_108_864}},"authority":"not_established"})
}
