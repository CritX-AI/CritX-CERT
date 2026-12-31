//! Grammar/population regressions only: no native-validation outcome, provider
//! execution, capture truth or qualification is manufactured here.
#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
use super::*;
use serde_json::json;

fn context<'a>(
    ids: &'a [String],
    paths: &'a [String],
    criterion_limit: usize,
) -> PolicyContext<'a> {
    PolicyContext {
        artifacts: ids
            .iter()
            .zip(paths)
            .map(|(id, path)| {
                (
                    id.as_str(),
                    PolicyArtifact {
                        path,
                        required_validity: true,
                    },
                )
            })
            .collect(),
        bindings: &[],
        criterion_limit,
    }
}
fn policy(ids: &[String]) -> Value {
    json!({"format":POLICY_FORMAT,"release":WORKFLOW_RELEASE,"criteria":ids.iter().enumerate().map(|(index,id)|
        json!({"id":format!("valid-{index}"),"check":"artifact_valid","artifact_id":id})).collect::<Vec<_>>()})
}
fn parse(value: &Value, context: &PolicyContext<'_>) -> Result<PolicyConfig, CertError> {
    parse_policy(
        &serde_json::to_vec(value).unwrap(),
        context,
        &RuntimeOptions::default(),
    )
}

#[test]
fn ordinary_policy_still_refuses_257_and_accepts_256_criteria() {
    let ids = vec!["plan".to_owned(); 257];
    let paths = vec!["plan.json".to_owned(); 257];
    let ordinary = context(&ids[..1], &paths[..1], MAX_SELECTED_FILES);
    assert!(parse(&policy(&ids[..256]), &ordinary).is_ok());
    assert!(parse(&policy(&ids), &ordinary).is_err());
    // The wider profile is never auto-detected from the policy population.
    assert!(parse_strict_json(&serde_json::to_vec(&policy(&ids)).unwrap()).is_err());
}

#[test]
fn explicit_native_context_preserves_all_1024_occurrences_and_rejects_1025() {
    let ids = (0..1025)
        .map(|index| format!("native/occurrence-{index:04}"))
        .collect::<Vec<_>>();
    let paths = (0..1025)
        .map(|index| format!("occurrence-{index:04}.json"))
        .collect::<Vec<_>>();
    let native = context(&ids[..1024], &paths[..1024], 1024);
    let parsed = parse(&policy(&ids[..1024]), &native).unwrap();
    assert_eq!(parsed.criteria.len(), 1024);
    let referenced = parsed
        .criteria
        .iter()
        .filter_map(|criterion| match criterion {
            Criterion::ArtifactValid { artifact_id, .. } => Some(artifact_id.as_str()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(referenced, ids[..1024].iter().map(String::as_str).collect());
    assert!(parse(&policy(&ids), &native).is_err());
    let raw = serde_json::to_vec(&policy(&ids[..1024])).unwrap();
    let mut file = PolicyFile {
        path: "assessment.json",
        bytes: Some(&raw),
        digest_match: true,
        length_match: true,
        policy_criteria_limit: Some(1024),
        native_json: None,
    };
    assert!(declared_document(&file).is_some());
    file.policy_criteria_limit = None;
    assert!(declared_document(&file).is_none());
}

#[test]
fn native_population_extension_does_not_widen_nested_values_expressions_or_raw_bytes() {
    let ids = vec!["native/one".to_owned()];
    let paths = vec!["one.json".to_owned()];
    let native = context(&ids, &paths, 1024);
    let mut defaults = policy(&ids);
    defaults["parameters"] = json!({"too_many":vec![Value::Null;257]});
    assert!(parse(&defaults, &native).is_err());
    let mut expected = policy(&ids);
    expected["criteria"][0] = json!({"id":"field","check":"declared_field_equals","artifact_id":ids[0],"pointer":"","expected":vec![Value::Null;257]});
    assert!(parse(&expected, &native).is_err());
    let mut expression = policy(&ids);
    expression["criteria"][0] = json!({"id":"metric","check":"metric","expression":{"all":vec![json!({"metric":"cert.files.count","op":"eq","value":{"literal":1}});257]}});
    assert!(parse(&expression, &native).is_err());
    let mut large = serde_json::to_vec(&policy(&ids)).unwrap();
    large.resize(MAX_CONFIG_BYTES + 1, b' ');
    assert!(parse_policy(&large, &native, &RuntimeOptions::default()).is_err());
    let schema = critx_wire::parse_unique_json(POLICY_SCHEMA).unwrap();
    assert_eq!(schema["properties"]["criteria"]["maxItems"], 1024);
    assert_eq!(schema["$defs"]["jsonValue"]["oneOf"][2]["maxItems"], 256);
}

#[test]
fn owning_metadata_uses_native_population_bounds_not_policy_value_bounds() {
    // Parser-switch grammar only; the integration fixture separately requires
    // owning native codec admission before exposing this metadata view.
    let raw =
        serde_json::to_vec(&json!({"entries":vec![Value::Null;257],"reason":"界".repeat(6000)}))
            .unwrap();
    let mut file = PolicyFile {
        path: "metadata.bin",
        bytes: Some(&raw),
        digest_match: true,
        length_match: true,
        policy_criteria_limit: None,
        native_json: None,
    };
    assert!(
        declared_document(&file).is_none(),
        "ordinary/opaque metadata keeps its original bounds"
    );
    file.native_json = Some(critx_wire::JsonLimits::default());
    assert_eq!(
        declared_document(&file).unwrap()["entries"]
            .as_array()
            .unwrap()
            .len(),
        257
    );
    let duplicate = br#"{"entries":[],"entries":[]}"#;
    file.bytes = Some(duplicate);
    assert!(
        declared_document(&file).is_none(),
        "owning metadata is still duplicate-key-free"
    );
}

#[test]
fn policy_release_accepts_bounded_product_names_and_rejects_malformed_tokens() {
    let ids = vec!["plan".to_owned()];
    let paths = vec!["plan.json".to_owned()];
    let ordinary = context(&ids, &paths, MAX_SELECTED_FILES);
    for allowed in [
        "Hephaestus",
        "CritX Foundation",
        "White Rabbit 2027.01",
        "v0.3.0",
    ] {
        let mut doc = policy(&ids);
        doc["release"] = json!(allowed);
        assert!(
            parse(&doc, &ordinary).is_ok(),
            "expected {allowed:?} to pass"
        );
    }
    for rejected in [
        "",
        " Hephaestus",
        "CritX Foundation ",
        "bad\nline",
        &"x".repeat(129),
    ] {
        let mut doc = policy(&ids);
        doc["release"] = json!(rejected);
        assert!(
            parse(&doc, &ordinary).is_err(),
            "expected {rejected:?} to fail"
        );
    }
}
