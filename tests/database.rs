#![cfg(feature = "db-snapshots")]
//! Authored pure fixtures, never observed native captures or qualification.
use critx_cert::database::{self, Selection};
use regen_core::{ArtifactReader, ArtifactStorage, BindingStorage, NeverCancel, ReadError};
use regen_db::{Budget, Limits};
use serde_json::{Value, json};
use std::cell::Cell;

#[cfg(feature = "transformation-receipts")]
#[path = "support/db_receipt.rs"]
mod db_receipt;

fn canonical(value: &Value) -> Vec<u8> {
    regen_db::json::parse(
        &serde_json::to_vec(value).unwrap(),
        &Budget::new(Limits::default(), &NeverCancel).unwrap(),
        false,
    )
    .unwrap()
    .canonical(8 << 20)
    .unwrap()
}
fn bind(id: &str, bytes: &[u8]) -> BindingStorage {
    BindingStorage::new(id, "1.0.0", regen_core::sha256(bytes)).unwrap()
}
fn pg(name: &str) -> Value {
    let mut value = json!({"engine":"postgresql","namespace":"pg_catalog","name":name});
    match name {
        "numeric" => {
            value["precision"] = Value::Null;
            value["scale"] = Value::Null;
        }
        "timestamp" | "timestamptz" => value["precision"] = json!(6),
        _ => {}
    }
    value
}
struct Source {
    path: String,
    reference: ArtifactStorage,
    bytes: Vec<u8>,
}
struct Fixture {
    sources: Vec<Source>,
    manifest: Vec<u8>,
    selection: Selection,
    maximum_request: Cell<usize>,
}
impl Fixture {
    fn new(types: &[Value], rows: Vec<Vec<Value>>, nan_loss: bool) -> Self {
        Self::native(regen_db::PG, types, rows, nan_loss)
    }
    fn native(profile: &str, types: &[Value], rows: Vec<Vec<Value>>, nan_loss: bool) -> Self {
        let sqlite = profile == regen_db::SQLITE;
        let flags = if sqlite {
            json!({"engine":"sqlite","strict":false,"without_rowid":false,"rowid_behavior":"outside_reconstruction_scope"})
        } else {
            json!({"engine":"postgresql","relation_kind":"ordinary","persistence":"permanent"})
        };
        let id = regen_db::table_id("public", "items").unwrap();
        let schema = canonical(
            &json!({"format":"regen.db.schema/1","profile":profile,"tables":[{
            "id":id,"schema_name":"public","table_name":"items","columns":types.iter().enumerate().map(|(ordinal, ty)|
                json!({"name":format!("column-{ordinal}"),"ordinal":ordinal,"nullable":true,"native_type":ty})).collect::<Vec<_>>(),
            "constraints":[],"flags":flags}]}),
        );
        let mut encoded = rows
            .iter()
            .map(|row| canonical(&json!(row)))
            .collect::<Vec<_>>();
        encoded.sort();
        let stream = encoded.into_iter().flatten().collect::<Vec<_>>();
        let make = |artifact_id: &str, role: &str, media: &str, profile: &str, bytes: &[u8]| {
            ArtifactStorage::capture(
                artifact_id,
                role,
                media,
                bind(profile, regen_db::provider::PROFILES_BYTES),
                bytes,
            )
            .unwrap()
        };
        let schema_ref = make("schema", "schema", "application/json", profile, &schema);
        let table_ref = make(
            "rows",
            &id,
            "application/x-ndjson",
            regen_db::LAYOUT,
            &stream,
        );
        let tables = json!([{"id":id,"schema_name":"public","table_name":"items","rows":rows.len(),"artifact":table_ref}]);
        let inventory = json!({"format":"regen.db.logical-inventory/1","profile":profile,
            "schema":{"bytes":schema.len(),"sha256":regen_core::sha256(&schema)},
            "tables":[{"id":id,"rows":rows.len(),"bytes":stream.len(),"sha256":regen_core::sha256(&stream)}]});
        let scope = b"{\"fixture\":\"synthetic pure data; not a native observation\"}\n".to_vec();
        let scope_ref = make(
            "scope",
            "capture-evidence",
            "application/json",
            "fixture.scope/1",
            &scope,
        );
        let native = bind("fixture-native-only", b"synthetic unit data");
        let omissions = if nan_loss {
            json!([{"object":"public.items","kind":"nan_payload","reason":"canonical native NaN payload loss"}])
        } else {
            json!([])
        };
        let receipt = canonical(
            &json!({"format":"regen.db.capture-receipt/1","request_id":"synthetic-request",
            "request_sha256":regen_core::sha256(b"synthetic-request"),"profile":profile,
            "selection_sha256":regen_core::sha256(b"synthetic selection"),"schema_sha256":regen_core::sha256(&schema),
            "source_binding_id":"pure-synthetic-only","native":{"engine":if sqlite {"sqlite"} else {"postgresql"},
                "version":if sqlite {"3.51.3"} else {"17.0.0"},"library":native,"driver":native,"locale":native},
            "consistency_method":if sqlite {"sqlite_read_transaction"} else {"pg_readonly_repeatable_read"},"consistency_scope":scope_ref,
            "started_at":"2026-01-01T00:00:00Z","completed_at":"2026-01-01T00:00:00Z","native_evidence":[scope_ref],
            "captured_inventory":{"schema":schema_ref,"tables":tables},"relation_counts":inventory["tables"],
            "omissions":omissions,"losses":if nan_loss {json!(["nan_payload"])} else {json!([])},"diagnostics":[]}),
        );
        let receipt_ref = make(
            "receipt",
            "capture-receipt",
            "application/json",
            "regen.db.capture-receipt/1",
            &receipt,
        );
        let policy = canonical(
            &json!({"format":"regen.db.codec-policy/1","canonicalization":regen_db::CANONICAL,
            "specification":{"sha256":regen_core::sha256(regen_db::provider::SPECIFICATION_BYTES),"bytes":regen_db::provider::SPECIFICATION_BYTES.len()},
            "type_profile":profile,"schemas":[bind("urn:regen:contract:common:1",regen_core::COMMON_SCHEMA_BYTES)],
            "ordering":"utf8_keys_tables_tuple_complete_row_bytes_duplicates_retained","escaping":"quote_backslash_controls_u00xx_other_scalars_literal",
            "numeric":"tagged_exact_decimal_ieee_bits_canonical_nan","unicode":"scalar_exact_no_normalization","permitted_losses":["nan_payload"],
            "reconstruction_support":"primary_output_only","limits":Limits::default()}),
        );
        let policy_ref = ArtifactStorage::capture(
            "policy",
            "codec-policy",
            "application/json",
            bind("regen.db.codec-policy/1", &policy),
            &policy,
        )
        .unwrap();
        let logical = regen_db::logical_digest(
            &regen_db::json::parse(
                &canonical(&inventory),
                &Budget::new(Limits::default(), &NeverCancel).unwrap(),
                true,
            )
            .unwrap(),
            1 << 20,
        )
        .unwrap();
        let snapshot = canonical(
            &json!({"format":"regen.db.snapshot/1","profile":profile,"layout":regen_db::LAYOUT,
            "codec_policy":bind("regen.db.codec-policy/1", &policy),"schema":schema_ref,"tables":tables,
            "logical_digest":logical,"omissions":omissions,"capture_receipt":receipt_ref}),
        );
        let snapshot_ref = make(
            "snapshot",
            "snapshot",
            "application/json",
            profile,
            &snapshot,
        );
        let sources = vec![
            Source {
                path: "snapshot.json".into(),
                reference: snapshot_ref,
                bytes: snapshot,
            },
            Source {
                path: "schema.json".into(),
                reference: schema_ref,
                bytes: schema,
            },
            Source {
                path: format!("{id}.jsonl"),
                reference: table_ref,
                bytes: stream,
            },
            Source {
                path: "scope.json".into(),
                reference: scope_ref,
                bytes: scope,
            },
            Source {
                path: "receipt.json".into(),
                reference: receipt_ref,
                bytes: receipt,
            },
            Source {
                path: "policy.json".into(),
                reference: policy_ref,
                bytes: policy,
            },
        ];
        let mapping = |source: &Source| json!({"path":source.path,"artifact":source.reference});
        let manifest = serde_json::to_vec(&json!({"format":database::INPUT_FORMAT,
            "artifacts":sources[..5].iter().map(mapping).collect::<Vec<_>>(),
            "resources":[mapping(&sources[5])]}))
        .unwrap();
        Self {
            sources,
            manifest,
            selection: Selection {
                snapshot: "snapshot".into(),
                schema: "schema".into(),
                policy: "policy".into(),
                tables: vec!["rows".into()],
            },
            maximum_request: Cell::new(0),
        }
    }
    fn examine(&self) -> Result<database::Examination, database::DatabaseError> {
        database::examine(
            &self.manifest,
            &self.selection,
            self,
            Limits::default(),
            &NeverCancel,
        )
    }
}
impl ArtifactReader for Fixture {
    fn read_at(
        &self,
        artifact: &regen_core::contracts::ArtifactRef<'_>,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize, ReadError> {
        self.maximum_request
            .set(self.maximum_request.get().max(buffer.len()));
        let source = self
            .sources
            .iter()
            .find(|source| source.reference.id() == artifact.id.0)
            .ok_or(ReadError::UnknownHandle)?;
        if !source.reference.matches(artifact) {
            return Err(ReadError::ChangedBytes);
        }
        let offset = usize::try_from(offset).map_err(|_| ReadError::OutOfBounds)?;
        let bytes = source.bytes.get(offset..).ok_or(ReadError::OutOfBounds)?;
        let count = bytes.len().min(buffer.len()).min(17); // split every kind of record/UTF-8 boundary
        buffer[..count].copy_from_slice(&bytes[..count]);
        Ok(count)
    }
}
#[test]
fn full_native_cell_population_preserves_exact_sources_duplicates_and_empty_tables() {
    let types = [
        pg("text"),
        pg("bool"),
        pg("int8"),
        pg("numeric"),
        pg("float4"),
        pg("float8"),
        pg("text"),
        pg("bytea"),
        pg("uuid"),
        pg("date"),
        pg("timestamp"),
        pg("timestamptz"),
        pg("json"),
        pg("jsonb"),
    ];
    let row = vec![
        json!({"t":"null"}),
        json!({"t":"bool","v":false}),
        json!({"t":"int","v":"9007199254740993"}),
        json!({"c":"12300","e":-4,"t":"decimal"}),
        json!({"bits":"7fc00000","t":"float","width":32}),
        json!({"bits":"8000000000000000","t":"float","width":64}),
        json!({"t":"text","v":"DROP TABLE x; -- e\u{301}\r\n𝄞"}),
        json!({"t":"bytes","v":"AP8="}),
        json!({"t":"uuid","v":"00112233-4455-6677-8899-aabbccddeeff"}),
        json!({"days":"0","t":"date"}),
        json!({"t":"timestamp","us":"-1"}),
        json!({"t":"instant","us":"0"}),
        json!({"t":"json","v":" {\"n\":1,\"n\":9007199254740993} "}),
        json!({"t":"jsonb","v":{"kind":"decimal","value":{"c":"9007199254740993","e":0}}}),
    ];
    let fixture = Fixture::new(&types, vec![row.clone(), row], true);
    let result = fixture.examine().unwrap();
    assert_eq!(result.tables[0].rows, 2);
    assert!(result.tables[0].nan_payload_loss);
    let counts = serde_json::to_value(&result.tables[0].columns).unwrap();
    for (ordinal, tag) in [
        "null",
        "boolean",
        "integer",
        "decimal",
        "float32",
        "float64",
        "text",
        "binary",
        "uuid",
        "date",
        "timestamp",
        "instant",
        "json",
        "jsonb",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(counts[ordinal]["ordinal"], ordinal);
        assert_eq!(counts[ordinal]["cells"][tag], 2);
    }
    assert_eq!(
        result.tables[0].sha256,
        fixture.sources[2].reference.digest()
    );
    assert_eq!(
        result.manifest_sha256,
        format!("sha256:{}", regen_core::sha256(&fixture.manifest))
    );
    assert_eq!(
        result.artifacts[0].artifact.digest(),
        fixture.sources[0].reference.digest()
    );
    assert_eq!(
        result.artifacts[4].artifact.digest(),
        fixture.sources[4].reference.digest()
    );
    assert_eq!(
        result.common_schema_sha256,
        regen_core::sha256(regen_core::COMMON_SCHEMA_BYTES)
    );
    assert_eq!(result.native_events, "not_authenticated_or_reexecuted");
    assert!(fixture.maximum_request.get() <= Limits::default().frame_bytes as usize);
    let empty = Fixture::new(&[pg("text")], vec![], false)
        .examine()
        .unwrap();
    assert_eq!(empty.tables.len(), 1);
    assert_eq!(empty.tables[0].rows, 0);
    assert_eq!(empty.tables[0].bytes, 0);
    assert_eq!(empty.tables[0].columns[0].cells.text, 0);
}
#[test]
fn missing_mixed_truncated_tampered_and_reordered_populations_cannot_return_examination() {
    for kind in [
        "missing",
        "truncated",
        "changed",
        "receipt",
        "policy",
        "selection",
        "duplicate",
    ] {
        let mut fixture =
            Fixture::new(&[pg("int8")], vec![vec![json!({"t":"int","v":"1"})]], false);
        match kind {
            "missing" => {
                fixture.sources.remove(2);
            }
            "truncated" => {
                fixture.sources[2].bytes.pop();
            }
            "changed" => {
                let last = fixture.sources[2].bytes.len() - 5;
                fixture.sources[2].bytes[last] = b'2';
            }
            "receipt" => fixture.sources[4].bytes.push(b' '),
            "policy" => fixture.sources[5].bytes.push(b' '),
            "selection" => fixture.selection.tables.clear(),
            "duplicate" => fixture.selection.tables.push("rows".into()),
            _ => unreachable!(),
        }
        assert!(fixture.examine().is_err(), "{kind}");
    }
    let mixed = Fixture::new(
        &[pg("int8")],
        vec![vec![json!({"t":"text","v":"1"})]],
        false,
    );
    assert!(mixed.examine().is_err());
    let missing_cell = Fixture::new(&[pg("int8")], vec![vec![]], false);
    assert!(missing_cell.examine().is_err());
}
#[test]
fn closed_selection_manifest_limits_and_native_error_identity_are_preserved() {
    assert!(
        serde_json::from_value::<Selection>(
            json!({"snapshot":"s","schema":"x","policy":"p","tables":[],"sql":"SELECT 1"})
        )
        .is_err()
    );
    assert!(
        database::effective_limits(
            Some(&json!({"rss_bytes":Limits::default().rss_bytes + 1})),
            None
        )
        .is_err()
    );
    assert!(database::effective_limits(Some(&json!({"inferred_schema":true})), None).is_err());
    let fixture = Fixture::new(
        &[pg("int8")],
        vec![vec![json!({"t":"int","v":"1"})]; 2],
        false,
    );
    let error = database::examine(
        &fixture.manifest,
        &fixture.selection,
        &fixture,
        Limits {
            rows: 1,
            ..Limits::default()
        },
        &NeverCancel,
    )
    .unwrap_err();
    assert_eq!(error.code(), "limit_exceeded");
    assert_eq!(error.disposition(), "limit_exceeded");
    let mut manifest: Value = serde_json::from_slice(&fixture.manifest).unwrap();
    manifest["artifacts"][0]["path"] = json!("../escape");
    assert!(
        database::Manifest::parse(&serde_json::to_vec(&manifest).unwrap(), Limits::default())
            .is_err()
    );
    manifest["artifacts"][0]["path"] = json!("schema.json");
    assert_eq!(
        database::Manifest::parse(&serde_json::to_vec(&manifest).unwrap(), Limits::default())
            .unwrap_err()
            .code(),
        "duplicate_identity"
    );
}
#[test]
fn database_refuses_a_parent_beside_its_child_with_a_key_between() {
    // `.` sorts below `/`, so `report.json` lies between the file key `report`
    // and its child `report/units.json` in byte order.
    let keys = ["report", "report.json", "report/units.json"];
    let mut fixture = Fixture::new(&[pg("int8")], vec![vec![json!({"t":"int","v":"1"})]], false);
    let mut manifest: Value = serde_json::from_slice(&fixture.manifest).unwrap();
    for (index, key) in keys.into_iter().enumerate() {
        manifest["artifacts"][index]["path"] = json!(key);
    }
    fixture.manifest = serde_json::to_vec(&manifest).unwrap();
    let error = database::Manifest::parse(&fixture.manifest, Limits::default())
        .map(drop)
        .expect_err("a file key beside its own child was admitted");
    assert_eq!(error.code(), "unsafe_path");
    assert_eq!(
        error.to_string(),
        "unsafe CERT path: DB source mappings have a file-prefix conflict"
    );
    let examined = fixture.examine().map(drop);
    let error = examined.expect_err("examined a file key beside its own child");
    assert_eq!(error.code(), "unsafe_path");
}
#[test]
fn database_accepts_sibling_keys_that_share_a_name_prefix() {
    // No key followed by `/` is a prefix of another: `reports/` is not `report/`.
    let keys = ["report.json", "report2.json", "reports/a.json"];
    let mut fixture = Fixture::new(&[pg("int8")], vec![vec![json!({"t":"int","v":"1"})]], false);
    let mut manifest: Value = serde_json::from_slice(&fixture.manifest).unwrap();
    for (index, key) in keys.into_iter().enumerate() {
        manifest["artifacts"][index]["path"] = json!(key);
    }
    fixture.manifest = serde_json::to_vec(&manifest).unwrap();
    let result = fixture
        .examine()
        .expect("sibling keys without a parent were refused");
    let admitted = result.artifacts.iter().map(|mapping| mapping.path.as_str());
    assert_eq!(admitted.take(3).collect::<Vec<_>>(), keys);
    assert_eq!(result.tables[0].rows, 1);
}

#[test]
fn sqlite_storage_classes_and_empty_values_are_never_affinity_coerced() {
    let ty = json!({"engine":"sqlite","declared_type":"","affinity":"BLOB","strict_type":null});
    let fixture = Fixture::native(
        regen_db::SQLITE,
        &[ty],
        vec![
            vec![json!({"t":"null"})],
            vec![json!({"t":"int","v":"0"})],
            vec![json!({"bits":"8000000000000000","t":"float","width":64})],
            vec![json!({"t":"text","v":""})],
            vec![json!({"t":"text","v":"false"})],
            vec![json!({"t":"bytes","v":""})],
        ],
        false,
    );
    let result = fixture.examine().unwrap();
    assert_eq!(result.tables[0].rows, 6);
    let cells = &result.tables[0].columns[0].cells;
    assert_eq!(
        (
            cells.null,
            cells.integer,
            cells.float64,
            cells.text,
            cells.binary
        ),
        (1, 1, 1, 2, 1)
    );
    assert_eq!(cells.boolean, 0);
    assert_eq!(cells.timestamp, 0);
    assert_eq!(
        result.logical_inventory.as_ref().unwrap()["profile"],
        regen_db::SQLITE
    );
}

#[test]
fn cancelled_reader_admission_never_produces_a_partial_examination() {
    struct Cancelled;
    impl regen_core::Cancellation for Cancelled {
        fn is_cancelled(&self) -> bool {
            true
        }
    }
    let fixture = Fixture::new(&[pg("text")], vec![], false);
    let error = database::examine(
        &fixture.manifest,
        &fixture.selection,
        &fixture,
        Limits::default(),
        &Cancelled,
    )
    .unwrap_err();
    assert_eq!(error.code(), "cancelled");
    assert_eq!(error.disposition(), "cancelled");
    assert_eq!(fixture.maximum_request.get(), 0);
}

impl Fixture {
    fn resource(&mut self, id: &str, path: &str, bytes: Vec<u8>, media: &str) {
        let reference = ArtifactStorage::capture(
            id,
            "resource",
            media,
            bind("fixture.resource/1", &bytes),
            &bytes,
        )
        .unwrap();
        let mut manifest: Value = serde_json::from_slice(&self.manifest).unwrap();
        manifest["resources"]
            .as_array_mut()
            .unwrap()
            .push(json!({"path":path,"artifact":reference}));
        self.sources.push(Source {
            path: path.into(),
            reference,
            bytes,
        });
        self.manifest = serde_json::to_vec(&manifest).unwrap();
    }
    fn policy(&mut self, complete: bool, table_pointer: bool) {
        let manifest = database::Manifest::parse(&self.manifest, Limits::default()).unwrap();
        let count = manifest.artifacts.len();
        let mut criteria = manifest.artifacts.iter().take(if complete {count} else {count-1}).enumerate().map(|(index,source)|
            json!({"id":format!("valid-{index}"),"check":"artifact_valid","artifact_id":source.artifact.id()})).collect::<Vec<_>>();
        criteria.extend([
            json!({"id":"bytes-schema","check":"binding_matches","path":"schema.json"}),
            json!({"id":"snapshot-format","check":"declared_field_equals","artifact_id":"snapshot","pointer":"/format","expected":"regen.db.snapshot/1"}),
            json!({"id":"codec-policy","check":"artifact_valid","artifact_id":"policy"}),
            json!({"id":"codec-profile","check":"declared_field_equals","artifact_id":"policy","pointer":"/type_profile","expected":regen_db::PG}),
            json!({"id":"score","check":"metric","expression":{"metric":"score","op":"gte","value":{"parameter":"threshold"}}}),
            json!({"id":"empty-rows","check":"metric","expression":{"metric":"rows","op":"eq","value":{"literal":0}}}),
        ]);
        if table_pointer {
            criteria.push(json!({"id":"not-a-row-ir","check":"binding_field_equals","path":self.sources[2].path,"pointer":"/0","expected":null}));
        }
        self.resource(
            "measurements",
            "measurements.json",
            br#"{"score":92}"#.to_vec(),
            "application/json",
        );
        self.resource("assessment","assessment.json",serde_json::to_vec(&json!({
            "format":"critx-cert-policy/1","release":"Hephaestus","parameters":{"threshold":80},
            "metrics":{"score":{"source":"binding","path":"measurements.json","pointer":"/score"},
                "rows":{"source":"artifact","artifact_id":"snapshot","pointer":"/tables/0/rows"}},"criteria":criteria,
        })).unwrap(),"application/json");
    }
    fn assess(&self, parameters: Vec<String>) -> critx_cert::ExamResult<critx_cert::Examination> {
        use critx_cert::{Bytes, Key, Purpose, Selection as S, reference};
        let mut files: support::Files = self
            .sources
            .iter()
            .map(|s| (s.path.clone(), s.bytes.clone()))
            .collect();
        files.insert("input.json".into(), self.manifest.clone());
        let inv = support::seal(&mut files);
        let bind = |k: &str, f: &str| reference(&Bytes::of(Key::parse(k).unwrap(), &files[k]), f);
        let sel = S {
            inventory: Some(inv),
            policy: Some(bind("assessment.json", "critx-cert-policy/1")),
            subjects: vec![bind("input.json", database::INPUT_FORMAT)],
            parameters,
            database: Some(self.selection.clone()),
            ..Default::default()
        };
        support::evaluate(Purpose::Assess, &sel, &files)
    }
}
#[cfg(all(feature = "cli", feature = "mcp"))]
mod frontends;
mod support;

#[cfg(feature = "cli")]
#[test]
fn database_option_preserves_only_admitted_locations() -> Result<(), Box<dyn std::error::Error>> {
    let f = Fixture::new(&[pg("text")], vec![], false);
    let dir = support::Scratch::new("database-option");
    let mut files: support::Files = f.sources.into_iter().map(|s| (s.path, s.bytes)).collect();
    files.insert("input.json".into(), f.manifest);
    support::seal(&mut files);
    for (name, body) in files {
        let path = support::member_path(&dir.0, &name);
        std::fs::create_dir_all(path.parent().ok_or("missing fixture parent")?)?;
        std::fs::write(path, body)?;
    }
    let run = |arg: &str, status| -> Result<Value, Box<dyn std::error::Error>> {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_critx-cert"))
            .current_dir(&dir.0)
            .args([
                "report",
                "input.json",
                "--input",
                "inventory.json",
                "--reader",
                database::INPUT_FORMAT,
                "--database",
                arg,
            ])
            .output()?;
        assert_eq!(output.status.code(), Some(status));
        assert_eq!(output.stderr.as_slice(), b"");
        #[cfg(feature = "mcp")]
        {
            let args = json!({"operation":"report","entry":"input.json","options":{
                "input":"inventory.json","reader":database::INPUT_FORMAT,"database":arg}});
            let answer = frontends::server(
                &["--root", dir.0.to_str().ok_or("fixture path")?],
                &[("critx_cert_evaluate", args)],
            )
            .remove(0);
            assert_eq!(answer.is_error, status == 2);
            assert_eq!(answer.record, output.stdout);
            assert_eq!(answer.text.as_bytes(), output.stdout);
        }
        Ok(serde_json::from_slice(&output.stdout)?)
    };
    let valid = run(&serde_json::to_string(&f.selection)?, 0)?;
    assert_eq!(
        valid.pointer("/options/database"),
        Some(&json!(f.selection))
    );
    let syntax = run("{\n!", 2)?;
    assert_eq!(
        syntax,
        json!({"code":"malformed_input","pointer":"/database","position":{"line":2,"column":1},"next":"fix_input"})
    );
    for (input, pointer) in [
        (r#"{"PRIVATE":1,"PRIVATE":2}"#, "/database"),
        (
            r#"{"snapshot":"PRIVATE","snapshot":2}"#,
            "/database/snapshot",
        ),
        (
            r#"{"tables":[{"PRIVATE":1,"PRIVATE":2}]}"#,
            "/database/tables/0",
        ),
        (
            r#"{"snapshot":"s","schema":"d","policy":"p","tables":[],"PRIVATE":1}"#,
            "/database",
        ),
    ] {
        assert_eq!(
            run(input, 2)?,
            json!({"code":"malformed_input","pointer":pointer,"next":"fix_input"})
        );
    }
    let deep = format!(r#"{{"PRIVATE":{}0{}}}"#, "[".repeat(65), "]".repeat(65));
    assert_eq!(
        run(&deep, 2)?,
        json!({"code":"limit","pointer":"/limits/json/max_depth","node_pointer":"/database","next":"select_less"})
    );
    Ok(())
}

#[test]
fn policy_over_original_metadata_and_explicit_parameters() {
    let mut f = Fixture::new(&[pg("text")], vec![], false);
    f.policy(true, false);
    for n in [80, 90, 95] {
        let result = f.assess(vec![format!("threshold={n}")]).unwrap();
        assert_eq!(result.complete(), n <= 92);
        assert_eq!(result.options["parameters"]["threshold"], n);
    }
    let mut f = Fixture::new(&[pg("text")], vec![], false);
    f.policy(true, true);
    assert!(f.assess(vec![]).is_err());
}
impl Fixture {
    fn many_empty_tables(count: usize) -> Self {
        let base = Self::new(&[pg("text")], vec![], false);
        let mut schema: Value = serde_json::from_slice(&base.sources[1].bytes).unwrap();
        let template = schema["tables"][0].clone();
        let mut definitions = Vec::new();
        let mut records = Vec::new();
        let mut inventories = Vec::new();
        let mut streams = Vec::new();
        let mut selected = Vec::new();
        for index in 0..count {
            let name = format!("table-{index:03}");
            let id = regen_db::table_id("public", &name).unwrap();
            let mut definition = template.clone();
            definition["id"] = json!(id);
            definition["table_name"] = json!(name);
            definitions.push(definition);
            let occurrence = format!("rows-{index:03}");
            let reference = ArtifactStorage::capture(
                &occurrence,
                &id,
                "application/x-ndjson",
                bind(regen_db::LAYOUT, regen_db::provider::PROFILES_BYTES),
                b"",
            )
            .unwrap();
            records.push(json!({"id":id,"schema_name":"public","table_name":name,"rows":0,"artifact":reference}));
            inventories.push(json!({"id":id,"rows":0,"bytes":0,"sha256":regen_core::sha256(b"")}));
            streams.push(Source {
                path: format!("{id}.jsonl"),
                reference,
                bytes: vec![],
            });
            selected.push(occurrence);
        }
        schema["tables"] = json!(definitions);
        let schema_bytes = canonical(&schema);
        let schema_ref = ArtifactStorage::capture(
            "schema",
            "schema",
            "application/json",
            base.sources[1].reference.profile().clone(),
            &schema_bytes,
        )
        .unwrap();
        let inventory = json!({"format":"regen.db.logical-inventory/1","profile":regen_db::PG,
            "schema":{"bytes":schema_bytes.len(),"sha256":regen_core::sha256(&schema_bytes)},"tables":inventories});
        let logical = regen_db::logical_digest(
            &regen_db::json::parse(
                &canonical(&inventory),
                &Budget::new(Limits::default(), &NeverCancel).unwrap(),
                true,
            )
            .unwrap(),
            1 << 20,
        )
        .unwrap();
        let mut receipt: Value = serde_json::from_slice(&base.sources[4].bytes).unwrap();
        receipt["schema_sha256"] = json!(regen_core::sha256(&schema_bytes));
        receipt["captured_inventory"] = json!({"schema":schema_ref,"tables":records});
        receipt["relation_counts"] = inventory["tables"].clone();
        let receipt_bytes = canonical(&receipt);
        let receipt_ref = ArtifactStorage::capture(
            "receipt",
            "capture-receipt",
            "application/json",
            base.sources[4].reference.profile().clone(),
            &receipt_bytes,
        )
        .unwrap();
        let mut snapshot: Value = serde_json::from_slice(&base.sources[0].bytes).unwrap();
        snapshot["schema"] = json!(schema_ref);
        snapshot["tables"] = json!(records);
        snapshot["logical_digest"] = json!(logical);
        snapshot["capture_receipt"] = json!(receipt_ref);
        let snapshot_bytes = canonical(&snapshot);
        let snapshot_ref = ArtifactStorage::capture(
            "snapshot",
            "snapshot",
            "application/json",
            base.sources[0].reference.profile().clone(),
            &snapshot_bytes,
        )
        .unwrap();
        let mut sources = vec![
            Source {
                path: "snapshot.json".into(),
                reference: snapshot_ref,
                bytes: snapshot_bytes,
            },
            Source {
                path: "schema.json".into(),
                reference: schema_ref,
                bytes: schema_bytes,
            },
        ];
        sources.extend(streams);
        let original = &base.sources[3];
        sources.push(Source {
            path: original.path.clone(),
            reference: original.reference.clone(),
            bytes: original.bytes.clone(),
        });
        sources.push(Source {
            path: "receipt.json".into(),
            reference: receipt_ref,
            bytes: receipt_bytes,
        });
        let original = &base.sources[5];
        sources.push(Source {
            path: original.path.clone(),
            reference: original.reference.clone(),
            bytes: original.bytes.clone(),
        });
        let mapping = |source: &Source| json!({"path":source.path,"artifact":source.reference});
        let manifest = serde_json::to_vec(&json!({"format":database::INPUT_FORMAT,
            "artifacts":sources[..sources.len()-1].iter().map(mapping).collect::<Vec<_>>(),
            "resources":[mapping(sources.last().unwrap())]}))
        .unwrap();
        Self {
            sources,
            manifest,
            selection: Selection {
                snapshot: "snapshot".into(),
                schema: "schema".into(),
                policy: "policy".into(),
                tables: selected,
            },
            maximum_request: Cell::new(0),
        }
    }
}

#[test]
fn maximum_256_table_package_keeps_all_260_native_roots_in_assessment_denominator() {
    let mut fixture = Fixture::many_empty_tables(256);
    fixture.policy(true, false);
    let out = fixture.assess(vec![]).unwrap();
    assert!(out.complete());
    assert_eq!(
        out.obligations
            .iter()
            .filter(|r| r.criterion == "export-member")
            .count(),
        260
    );
    let source = fixture
        .sources
        .iter_mut()
        .find(|source| source.reference.id() == "assessment")
        .unwrap();
    let mut policy: Value = serde_json::from_slice(&source.bytes).unwrap();
    policy["criteria"]
        .as_array_mut()
        .unwrap()
        .retain(|criterion| criterion["artifact_id"] != "rows-255");
    source.bytes = serde_json::to_vec(&policy).unwrap();
    source.reference = ArtifactStorage::capture(
        "assessment",
        "resource",
        "application/json",
        source.reference.profile().clone(),
        &source.bytes,
    )
    .unwrap();
    let mut manifest: Value = serde_json::from_slice(&fixture.manifest).unwrap();
    for mapping in manifest["resources"].as_array_mut().unwrap() {
        if mapping["artifact"]["id"] == "assessment" {
            mapping["artifact"] = json!(source.reference);
        }
    }
    fixture.manifest = serde_json::to_vec(&manifest).unwrap();
    let incomplete = fixture.assess(vec![]).unwrap();
    assert!(
        incomplete
            .obligations
            .iter()
            .any(|r| r.criterion == "policy-coverage" && r.target == "rows-255")
    );
}
#[test]
fn admitted_native_metadata_keeps_large_omissions_and_utf8_without_a_row_ir() {
    fn reseal(fixture: &mut Fixture, index: usize, bytes: Vec<u8>) {
        let source = &mut fixture.sources[index];
        let original = &source.reference;
        source.reference = ArtifactStorage::capture(
            original.id(),
            original.role(),
            original.media_type(),
            original.profile().clone(),
            &bytes,
        )
        .unwrap();
        source.bytes = bytes;
    }
    let mut fixture = Fixture::new(&[pg("text")], vec![], false);
    let omissions = (0..257).map(|index|json!({"object":format!("authored-fixture-{index}"),"kind":"capture_metadata",
        "reason":if index == 0 {"界".repeat(6000)} else {"synthetic declaration, not a native observation".into()}})).collect::<Vec<_>>();
    let mut receipt: Value = serde_json::from_slice(&fixture.sources[4].bytes).unwrap();
    receipt["omissions"] = json!(omissions);
    reseal(&mut fixture, 4, canonical(&receipt));
    let mut snapshot: Value = serde_json::from_slice(&fixture.sources[0].bytes).unwrap();
    snapshot["omissions"] = receipt["omissions"].clone();
    snapshot["capture_receipt"] = serde_json::to_value(&fixture.sources[4].reference).unwrap();
    reseal(&mut fixture, 0, canonical(&snapshot));
    let mut manifest: Value = serde_json::from_slice(&fixture.manifest).unwrap();
    for index in [0, 4] {
        manifest["artifacts"][index]["artifact"] =
            serde_json::to_value(&fixture.sources[index].reference).unwrap();
    }
    fixture.manifest = serde_json::to_vec(&manifest).unwrap();
    fixture.policy(true, false);
    let index = fixture
        .sources
        .iter()
        .position(|source| source.reference.id() == "assessment")
        .unwrap();
    let mut policy: Value = serde_json::from_slice(&fixture.sources[index].bytes).unwrap();
    policy["criteria"].as_array_mut().unwrap().extend([
        json!({"id":"receipt-format","check":"declared_field_equals","artifact_id":"receipt","pointer":"/format","expected":"regen.db.capture-receipt/1"}),
        json!({"id":"last-omission","check":"declared_field_equals","artifact_id":"snapshot","pointer":"/omissions/256/kind","expected":"capture_metadata"}),
    ]);
    reseal(&mut fixture, index, serde_json::to_vec(&policy).unwrap());
    let mut manifest: Value = serde_json::from_slice(&fixture.manifest).unwrap();
    let resource = manifest["resources"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|mapping| mapping["artifact"]["id"] == "assessment")
        .unwrap();
    resource["artifact"] = serde_json::to_value(&fixture.sources[index].reference).unwrap();
    fixture.manifest = serde_json::to_vec(&manifest).unwrap();
    let r = fixture.assess(vec![]).unwrap();
    for id in ["receipt-format", "last-omission"] {
        assert!(
            r.obligations
                .iter()
                .any(|r| r.criterion == id && r.outcome == critx_cert::Outcome::Pass)
        );
    }
}
