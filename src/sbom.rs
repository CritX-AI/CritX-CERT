//! Bounded, fail-closed reader for `CycloneDX` 1.5 and 1.6 JSON SBOMs.
use crate::{ExamResult, Examination, Limits, Outcome, RecordRef, examine::invalid, raw};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub(crate) const FORMAT: &str = "cyclonedx@1.6";

#[derive(Default)]
struct Inventory {
    refs: BTreeSet<String>,
    components: usize,
    dependencies: usize,
    compositions: usize,
}

fn expected_hex_len(alg: &str) -> Option<usize> {
    match alg {
        "MD5" => Some(32),
        "SHA-1" => Some(40),
        "SHA-256" | "SHA3-256" | "BLAKE2b-256" | "BLAKE3" => Some(64),
        "SHA-384" | "SHA3-384" | "BLAKE2b-384" => Some(96),
        "SHA-512" | "SHA3-512" | "BLAKE2b-512" => Some(128),
        _ => None,
    }
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn check_hashes(value: &Value, pointer: &str) -> ExamResult<()> {
    let Some(hashes) = value.get("hashes") else {
        return Ok(());
    };
    let entries = hashes.as_array().ok_or_else(|| invalid(pointer))?;
    for (i, entry) in entries.iter().enumerate() {
        let at = format!("{pointer}/{i}");
        let obj = entry.as_object().ok_or_else(|| invalid(&at))?;
        let alg = obj
            .get("alg")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid(&at))?;
        let content = obj
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid(&at))?;
        let Some(len) = expected_hex_len(alg) else {
            return Err(invalid(&at));
        };
        if !is_lower_hex(content, len) {
            return Err(invalid(&at));
        }
    }
    Ok(())
}

fn check_external_references(value: &Value, pointer: &str) -> ExamResult<()> {
    let Some(refs) = value.get("externalReferences") else {
        return Ok(());
    };
    let list = refs.as_array().ok_or_else(|| invalid(pointer))?;
    for (i, entry) in list.iter().enumerate() {
        let at = format!("{pointer}/{i}");
        if !entry.is_object() {
            return Err(invalid(&at));
        }
        check_hashes(entry, &format!("{at}/hashes"))?;
    }
    Ok(())
}

fn register_bom_ref(
    value: &Value,
    pointer: &str,
    inv: &mut Inventory,
) -> ExamResult<Option<String>> {
    let Some(raw_ref) = value.get("bom-ref") else {
        return Ok(None);
    };
    let text = raw_ref
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| invalid(pointer))?;
    if !inv.refs.insert(text.to_owned()) {
        return Err(invalid(pointer));
    }
    Ok(Some(text.to_owned()))
}

fn walk_component(
    value: &Value,
    pointer: &str,
    depth: usize,
    max_depth: usize,
    inv: &mut Inventory,
) -> ExamResult<()> {
    if depth >= max_depth {
        return Err(crate::Refusal::limit("json/max_depth", None, pointer));
    }
    let obj = value.as_object().ok_or_else(|| invalid(pointer))?;
    if obj
        .get("name")
        .and_then(Value::as_str)
        .is_none_or(|s| s.trim().is_empty())
    {
        return Err(invalid(&format!("{pointer}/name")));
    }
    if obj
        .get("type")
        .and_then(Value::as_str)
        .is_none_or(|s| s.trim().is_empty())
    {
        return Err(invalid(&format!("{pointer}/type")));
    }
    register_bom_ref(value, &format!("{pointer}/bom-ref"), inv)?;
    check_hashes(value, &format!("{pointer}/hashes"))?;
    check_external_references(value, &format!("{pointer}/externalReferences"))?;
    inv.components += 1;
    if let Some(nested) = obj.get("components") {
        let items = nested
            .as_array()
            .ok_or_else(|| invalid(&format!("{pointer}/components")))?;
        for (i, child) in items.iter().enumerate() {
            walk_component(
                child,
                &format!("{pointer}/components/{i}"),
                depth + 1,
                max_depth,
                inv,
            )?;
        }
    }
    Ok(())
}

fn walk_services(
    value: &Value,
    pointer: &str,
    depth: usize,
    max_depth: usize,
    inv: &mut Inventory,
) -> ExamResult<()> {
    if depth >= max_depth {
        return Err(crate::Refusal::limit("json/max_depth", None, pointer));
    }
    let Some(services) = value.get("services") else {
        return Ok(());
    };
    let list = services.as_array().ok_or_else(|| invalid(pointer))?;
    for (i, service) in list.iter().enumerate() {
        let at = format!("{pointer}/{i}");
        let obj = service.as_object().ok_or_else(|| invalid(&at))?;
        if obj
            .get("name")
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
        {
            return Err(invalid(&format!("{at}/name")));
        }
        register_bom_ref(service, &format!("{at}/bom-ref"), inv)?;
        check_external_references(service, &format!("{at}/externalReferences"))?;
        walk_services(
            service,
            &format!("{at}/services"),
            depth + 1,
            max_depth,
            inv,
        )?;
    }
    Ok(())
}

fn check_dependencies(root: &Value, inv: &mut Inventory) -> ExamResult<()> {
    let Some(deps) = root.get("dependencies") else {
        return Ok(());
    };
    let list = deps.as_array().ok_or_else(|| invalid("/dependencies"))?;
    let mut seen_entries = BTreeSet::new();
    for (i, entry) in list.iter().enumerate() {
        let at = format!("/dependencies/{i}");
        let obj = entry.as_object().ok_or_else(|| invalid(&at))?;
        let source = obj
            .get("ref")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| invalid(&format!("{at}/ref")))?;
        if !inv.refs.contains(source) || !seen_entries.insert(source) {
            return Err(invalid(&format!("{at}/ref")));
        }
        for field in ["dependsOn", "provides"] {
            if let Some(targets) = obj.get(field) {
                let items = targets
                    .as_array()
                    .ok_or_else(|| invalid(&format!("{at}/{field}")))?;
                for (j, item) in items.iter().enumerate() {
                    let target = item
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| invalid(&format!("{at}/{field}/{j}")))?;
                    if target == source || !inv.refs.contains(target) {
                        return Err(invalid(&format!("{at}/{field}/{j}")));
                    }
                }
            }
        }
        inv.dependencies += 1;
    }
    Ok(())
}

fn valid_aggregate(value: &str) -> bool {
    matches!(
        value,
        "complete"
            | "incomplete"
            | "incomplete_first_party_only"
            | "incomplete_first_party_proprietary_only"
            | "incomplete_first_party_opensource_only"
            | "incomplete_third_party_only"
            | "incomplete_third_party_proprietary_only"
            | "incomplete_third_party_opensource_only"
            | "unknown"
            | "not_specified"
    )
}

fn composition_scope(
    obj: &serde_json::Map<String, Value>,
    bom_ref: Option<&str>,
    index: usize,
) -> ExamResult<String> {
    let mut first_assembly: Option<&str> = None;
    for field in ["assemblies", "dependencies", "vulnerabilities"] {
        if let Some(items) = obj.get(field) {
            let list = items
                .as_array()
                .ok_or_else(|| invalid(&format!("/compositions/{index}/{field}")))?;
            for (j, item) in list.iter().enumerate() {
                let text = item
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| invalid(&format!("/compositions/{index}/{field}/{j}")))?;
                if field == "assemblies" && first_assembly.is_none() {
                    first_assembly = Some(text);
                }
            }
        }
    }
    let chosen = bom_ref
        .or(first_assembly)
        .filter(|s| s.len() <= 128 && !s.chars().any(char::is_control));
    Ok(chosen.map_or_else(|| format!("composition/{index}"), str::to_owned))
}

fn check_compositions(
    root: &Value,
    subject: &crate::Bytes,
    inv: &mut Inventory,
    out: &mut Examination,
) -> ExamResult<usize> {
    let Some(comps) = root.get("compositions") else {
        return Ok(0);
    };
    let list = comps.as_array().ok_or_else(|| invalid("/compositions"))?;
    let mut incomplete = 0usize;
    for (i, entry) in list.iter().enumerate() {
        let at = format!("/compositions/{i}");
        let obj = entry.as_object().ok_or_else(|| invalid(&at))?;
        let bom_ref = register_bom_ref(entry, &format!("{at}/bom-ref"), inv)?;
        let aggregate = obj
            .get("aggregate")
            .and_then(Value::as_str)
            .filter(|s| valid_aggregate(s))
            .ok_or_else(|| invalid(&format!("{at}/aggregate")))?;
        let scope = composition_scope(obj, bom_ref.as_deref(), i)?;
        inv.compositions += 1;
        if aggregate != "complete" {
            incomplete += 1;
            out.row(
                "sbom-composition",
                &scope,
                Outcome::Unknown,
                format!("incomplete_composition:{aggregate}"),
                vec![subject.clone()],
            );
        }
    }
    Ok(incomplete)
}

pub(super) fn examine(
    r: &RecordRef,
    body: &[u8],
    limits: &Limits,
    out: &mut Examination,
) -> ExamResult<()> {
    let root = critx_wire::parse_bounded_json(body, limits.json)?;
    let obj = root.as_object().ok_or_else(|| invalid("/sbom"))?;
    if obj.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
        return Err(invalid("/bomFormat"));
    }
    let spec_version = obj
        .get("specVersion")
        .and_then(Value::as_str)
        .filter(|v| matches!(*v, "1.5" | "1.6"))
        .ok_or_else(|| invalid("/specVersion"))?;
    if let Some(serial) = obj.get("serialNumber")
        && serial.as_str().is_none_or(|s| s.trim().is_empty())
    {
        return Err(invalid("/serialNumber"));
    }
    if let Some(version) = obj.get("version")
        && version.as_u64().is_none_or(|n| n == 0)
    {
        return Err(invalid("/version"));
    }
    let mut inv = Inventory::default();
    if let Some(metadata) = obj.get("metadata") {
        let meta = metadata.as_object().ok_or_else(|| invalid("/metadata"))?;
        if let Some(component) = meta.get("component") {
            walk_component(
                component,
                "/metadata/component",
                0,
                limits.json.max_depth,
                &mut inv,
            )?;
        }
    }
    if let Some(components) = obj.get("components") {
        let list = components
            .as_array()
            .ok_or_else(|| invalid("/components"))?;
        for (i, comp) in list.iter().enumerate() {
            walk_component(
                comp,
                &format!("/components/{i}"),
                0,
                limits.json.max_depth,
                &mut inv,
            )?;
        }
    }
    walk_services(&root, "/services", 0, limits.json.max_depth, &mut inv)?;
    check_external_references(&root, "/externalReferences")?;
    check_dependencies(&root, &mut inv)?;
    let subject = raw(r);
    out.reader("critx-cert");
    let incomplete = check_compositions(&root, &subject, &mut inv, out)?;
    out.options.insert(
        "sbom".into(),
        json!({
            "spec_version": spec_version,
            "components": inv.components,
            "bom_refs": inv.refs.len(),
            "dependencies": inv.dependencies,
            "compositions": inv.compositions,
            "incomplete_compositions": incomplete,
        }),
    );
    let (status, reason) = if incomplete > 0 {
        (Outcome::Unknown, "incomplete_composition")
    } else {
        (Outcome::Pass, "complete_sbom")
    };
    out.row(FORMAT, r.key.as_str(), status, reason, vec![subject]);
    Ok(())
}
