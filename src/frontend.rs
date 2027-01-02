//! Shared selection, acquisition and canonical response. Host locators never enter result records.
use crate::{
    ArtifactSet, BindingViews, Bytes, Code, ExamResult, Examination, Key, Limits, Purpose,
    RecordRef, Refusal, SealedArtifact, Selection, ViewId, analysis, assurance_case, examine, raw,
    reference,
};
#[cfg(feature = "mcp")]
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
#[cfg_attr(feature = "mcp", derive(schemars::JsonSchema))]
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    pub format: Option<String>,
    pub offered: Vec<String>,
    pub packet_plan_sha256: Option<String>,
    pub packet_profile_sha256: Option<String>,
    pub packet_level: Option<String>,
    pub packet_base: Option<String>,
    pub packet_openings: Option<String>,
    pub packet_withheld: Vec<String>,
    pub input: Option<String>,
    /// Use critx.add-bundle/2 with an input inventory for offline ADD verification.
    pub reader: Option<String>,
    /// With analyze and input, check one complete /2 case. Optional gsn adds a trace.
    pub assurance_case_check: bool,
    /// Analyze one /2 node or link (ID), or one /1 set member's node or link (CASE:ID).
    #[serde(
        deserialize_with = "gsn_selector",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "mcp",
        schemars(
            with = "String",
            regex(pattern = r"^([A-Za-z][A-Za-z0-9_-]{0,63}:)?[A-Za-z0-9_-]{1,64}$")
        )
    )]
    pub gsn: Option<String>,
    pub policy: Option<String>,
    pub preset: Option<String>,
    pub lint_context: Option<String>,
    pub mapping: Option<String>,
    pub discovery: Vec<String>,
    pub scan_subjects: Vec<String>,
    pub original: Option<String>,
    pub relation: Option<String>,
    pub outputs: Vec<String>,
    pub plan: Option<String>,
    pub requirements: Option<String>,
    /// JSON bindings from the separate `decide` result.
    pub examined_review: Option<String>,
    pub requirements_binding: Option<String>,
    pub snapshot_binding: Option<String>,
    /// Examine delegated judgements against the selected requirements.
    pub independent: bool,
    /// Ordered JSON bindings, paired by position with `route_receipt`. Admission digests must be distinct.
    #[serde(deserialize_with = "route_pins")]
    #[cfg_attr(feature = "mcp", schemars(with = "PinInput"))]
    pub route_admission: Vec<String>,
    /// Ordered JSON bindings from the dispatch host. Receipt digests must be distinct.
    #[serde(deserialize_with = "route_pins")]
    #[cfg_attr(feature = "mcp", schemars(with = "PinInput"))]
    pub route_receipt: Vec<String>,
    pub runs: Vec<String>,
    pub views: Vec<String>,
    pub native: Vec<String>,
    pub parameters: Vec<String>,
    pub carriers: Vec<String>,
    pub packet_reviews: Vec<String>,
    pub pins: Option<String>,
    pub as_of: Option<u64>,
    pub database: Option<String>,
}
// Omission is the only way to request an unfocused examination; null is not an ID.
fn gsn_selector<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
// Local staging metadata stays with the bytes read from the same file handle.
// Only the bytes enter the wire artifact set and inventory bindings.
#[derive(Debug)]
pub struct InputFile {
    pub(crate) bytes: Vec<u8>,
    #[cfg(all(unix, feature = "cli"))]
    pub(crate) owner_executable: bool,
}
impl From<Vec<u8>> for InputFile {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            #[cfg(all(unix, feature = "cli"))]
            owner_executable: false,
        }
    }
}
pub trait Source {
    fn read_file(&self, path: &str, max: u64) -> ExamResult<Option<InputFile>>;
    fn read(&self, path: &str, max: u64) -> ExamResult<Option<Vec<u8>>> {
        Ok(self.read_file(path, max)?.map(|file| file.bytes))
    }
}
#[path = "root.rs"]
mod root;
pub(crate) use root::Root;

#[derive(Default)]
pub(crate) struct Held {
    bodies: BTreeMap<Key, InputFile>,
    pub(crate) entries: std::rc::Rc<BTreeMap<Key, Bytes>>,
    pub(crate) inventory: Option<RecordRef>,
}
impl Held {
    pub(crate) fn set(&self, l: &Limits, profiles: bool) -> ExamResult<ArtifactSet<'_>> {
        let mut v: Vec<_> = self
            .bodies
            .iter()
            .map(|(k, b)| SealedArtifact {
                key: k.as_str(),
                bytes: &b.bytes,
            })
            .collect();
        if profiles {
            for &(k, b) in critx_protocol::BUILTIN_PROFILES {
                if !self.bodies.keys().any(|e| e.as_str() == k) {
                    v.push(SealedArtifact { key: k, bytes: b });
                }
            }
        }
        Ok(ArtifactSet::new(&v, l.artifacts)?)
    }
    pub(crate) fn binding(&self, k: &str, id: &str) -> ExamResult<RecordRef> {
        let k = Key::parse(k)?;
        if let Some(b) = self.entries.get(&k) {
            return Ok(reference(b, id));
        }
        let file = self.input(&k)?;
        Ok(reference(&Bytes::of(k, &file.bytes), id))
    }
    pub(crate) fn input(&self, key: &Key) -> ExamResult<&InputFile> {
        self.bodies
            .get(key)
            .ok_or_else(|| Refusal::new(Code::MissingArtifact, Some(key.clone()), "/file"))
    }
}
#[derive(Deserialize)]
#[cfg_attr(feature = "mcp", derive(schemars::JsonSchema))]
#[serde(untagged)]
enum PinInput {
    One(String),
    Many(Vec<String>),
}
fn route_pins<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(match PinInput::deserialize(d)? {
        PinInput::One(pin) => vec![pin],
        PinInput::Many(pins) => pins,
    })
}
fn option_record(
    text: &str,
    limits: &Limits,
    pointer: &str,
    field: fn(&str, &str) -> bool,
) -> ExamResult<serde_json::Value> {
    critx_wire::parse_record_json(text.as_bytes(), limits.json, field).map_err(|e| {
        let mut e = Refusal::from(e);
        let site = if e.code == Code::Limit {
            e.node_pointer.get_or_insert_default()
        } else {
            &mut e.pointer
        };
        site.insert_str(0, pointer);
        e
    })
}

fn route_pin(text: &str, limits: &Limits, pointer: &str) -> ExamResult<RecordRef> {
    let v = option_record(text, limits, pointer, |parent, field| {
        parent.is_empty() && matches!(field, "key" | "format" | "byte_len" | "sha256")
    })?;
    let pin: RecordRef =
        Deserialize::deserialize(&v).map_err(|_invalid_binding: serde_json::Error| {
            let Some(fields) = v.as_object() else {
                return examine::invalid(pointer);
            };
            let names = ["key", "format", "byte_len", "sha256"];
            let member = fields
                .keys()
                .map(String::as_str)
                .find(|k| !names.contains(k))
                .or_else(|| names.into_iter().find(|k| !fields.contains_key(*k)))
                .unwrap_or_else(|| {
                    if fields
                        .get("key")
                        .is_none_or(|v| Key::deserialize(v).is_err())
                    {
                        "key"
                    } else if !fields
                        .get("byte_len")
                        .is_some_and(serde_json::Value::is_u64)
                    {
                        "byte_len"
                    } else if fields
                        .get("sha256")
                        .is_none_or(|v| critx_wire::Sha256Hex::deserialize(v).is_err())
                    {
                        "sha256"
                    } else {
                        "format"
                    }
                });
            if member.len() <= 64
                && member
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_')
            {
                examine::invalid(&format!("{pointer}/{member}"))
            } else {
                examine::invalid(pointer)
            }
        })?;
    if pin.key.as_str().len() > limits.artifacts.max_key_bytes {
        return Err(Refusal::limit(
            "artifacts/max_key_bytes",
            None,
            format!("{pointer}/key"),
        ));
    }
    Ok(pin)
}
fn check_review_inputs(
    options: &Options,
    entry: &str,
    input: &Held,
    limits: &Limits,
    purpose: Purpose,
) -> ExamResult<()> {
    let dispatched = options.independent && !options.route_admission.is_empty();
    for (text, key, format, pointer, missing) in [
        (
            &options.examined_review,
            Some(entry),
            critx_protocol::review::FORMAT,
            "/examined_review",
            "/--examined-review/decide/result/examined_review",
        ),
        (
            &options.requirements_binding,
            options.requirements.as_deref(),
            critx_protocol::review::REQUIREMENTS_FORMAT,
            "/requirements_binding",
            "/--requirements-binding/decide/result/requirements",
        ),
    ] {
        if let Some(text) = text {
            if purpose != Purpose::Analyze {
                return Err(examine::invalid(pointer));
            }
            let pin = route_pin(text, limits, pointer)?;
            if Some(pin.key.as_str()) != key
                || pin.format != format
                || !input
                    .entries
                    .get(&pin.key)
                    .is_some_and(|b| b.byte_len == pin.byte_len && b.sha256 == pin.sha256)
            {
                return Err(Refusal::new(Code::BindingMismatch, Some(pin.key), pointer));
            }
        } else if dispatched && purpose == Purpose::Analyze {
            return Err(Refusal::new(Code::InvalidRelationship, None, missing));
        }
    }
    Ok(())
}
fn split(p: &str) -> (&str, &str) {
    p.rsplit_once('/')
        .map_or(("", p), |(d, n)| (&p[..=d.len()], n))
}
// None selects a command-line locator. Artifact keys are only passed to Source.
fn load(
    src: Option<&dyn Source>,
    locator: &str,
    inventory: bool,
    snapshot: Option<&str>,
    l: &Limits,
    left: &mut u64,
    cache: &mut analysis::SupportCache,
) -> ExamResult<Held> {
    #[cfg(feature = "cli")]
    let host;
    let (src, prefix, name) = if let Some(source) = src {
        let (prefix, name) = split(locator);
        (source, prefix, name)
    } else {
        #[cfg(feature = "cli")]
        {
            let path = Path::new(locator);
            if path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
            {
                return Err(examine::invalid("/path"));
            }
            let dir = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| examine::invalid("/path"))?;
            host = Root::open(dir).map_err(|e| {
                Refusal::new(
                    if e.kind() == std::io::ErrorKind::NotFound {
                        Code::MissingArtifact
                    } else {
                        Code::MalformedInput
                    },
                    None,
                    "/path",
                )
            })?;
            (&host as &dyn Source, "", name)
        }
        #[cfg(not(feature = "cli"))]
        {
            return Err(examine::invalid("/path"));
        }
    };
    let key = Key::parse(name)?;
    let mut h = Held::default();
    let mut read = |p: &str| -> ExamResult<Option<InputFile>> {
        let b = src.read_file(p, l.artifacts.max_file_bytes.min(*left))?;
        *left -= b.as_ref().map_or(0, |b| b.bytes.len() as u64);
        Ok(b)
    };
    let file = read(&format!("{prefix}{name}"))?
        .ok_or_else(|| Refusal::new(Code::MissingArtifact, Some(key.clone()), "/file"))?;
    let rr = reference(
        &Bytes::of(key.clone(), &file.bytes),
        critx_wire::INVENTORY_FORMAT,
    );
    if let Some(text) = snapshot {
        let pin = route_pin(text, l, "/snapshot_binding")?;
        // Bind the exported inventory before following its rows. Its package key is its basename.
        if !inventory
            || name != split(pin.key.as_str()).1
            || rr.format != pin.format
            || rr.byte_len != pin.byte_len
            || rr.sha256 != pin.sha256
        {
            return Err(Refusal::new(Code::BindingMismatch, Some(pin.key), "/input"));
        }
    }
    h.bodies.insert(key, file);
    if inventory {
        h.entries = cache.inventory(&rr, None, &h.set(l, true)?, l)?;
        for b in h.entries.values() {
            if let Some(file) = read(&format!("{prefix}{}", b.key))? {
                h.bodies.insert(b.key.clone(), file);
            }
        }
        h.inventory = Some(rr);
    }
    Ok(h)
}
// Load only the caller's explicit key outside the inventory. The shared
// decoder checks whether the declaration pins this inventory and can be detached.
pub(crate) fn declaration_files(
    src: Option<&dyn Source>,
    locator: &str,
    entry: &str,
    max_bytes: usize,
    limits: &Limits,
    left: &mut u64,
    cache: &mut analysis::SupportCache,
) -> ExamResult<Held> {
    let mut files = load(src, locator, true, None, limits, left, cache)?;
    let key = Key::parse(entry)?;
    key.check_destination()?;
    if !files.entries.contains_key(&key) {
        let max = limits
            .artifacts
            .max_file_bytes
            .min(*left)
            .min(max_bytes as u64);
        let body = if let Some(source) = src {
            source.read(&format!("{}{entry}", split(locator).0), max)?
        } else {
            #[cfg(feature = "cli")]
            {
                let dir = Path::new(locator)
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                Root::open(dir)
                    .map_err(|_io| examine::invalid("/path"))?
                    .read(entry, max)?
            }
            #[cfg(not(feature = "cli"))]
            {
                return Err(examine::invalid("/path"));
            }
        }
        .ok_or_else(|| Refusal::new(Code::MissingArtifact, Some(key.clone()), "/entry"))?;
        *left = left
            .checked_sub(body.len() as u64)
            .ok_or_else(|| Refusal::new(Code::Limit, None, "/limits/artifacts/max_total_bytes"))?;
        if files.bodies.insert(key, body.into()).is_some() {
            return Err(examine::invalid("/entry"));
        }
    }
    Ok(files)
}

#[expect(
    clippy::too_many_lines,
    reason = "baseline site (ci/lint-sites.toml): resolves the transport options to a closed set of bytes and views before examination."
)]
pub fn evaluate(
    src: Option<&dyn Source>,
    purpose: Purpose,
    entry: &str,
    options: &Options,
) -> ExamResult<Examination> {
    if !matches!(
        options.format.as_deref(),
        None | Some("json" | "text" | "junit")
    ) {
        return Err(examine::invalid("/format"));
    }
    let mut reader = options.reader.as_deref();
    let gsn = if options.assurance_case_check {
        reader.get_or_insert(assurance_case::FORMAT);
        Some(crate::GsnSelection::case_check(options.gsn.as_deref())?)
    } else {
        options.gsn.as_deref().map(str::parse).transpose()?
    };
    if let Some(selection) = &gsn {
        selection.check(purpose, reader, options.input.is_some())?;
        if entry.is_empty() {
            return Err(selection.incompatible("/entry"));
        }
        if !options.views.is_empty() {
            return Err(selection.incompatible("/views"));
        }
        if options.plan.is_some() {
            return Err(selection.incompatible("/plan"));
        }
    }
    if reader.is_some_and(|id| crate::add_bundle::selected(purpose, id)) && options.input.is_none()
    {
        return Err(examine::invalid("/inventory"));
    }
    let limits = Limits::default();
    let mut left = limits.artifacts.max_total_bytes;
    let inv = purpose == Purpose::Audit || options.input.is_some();
    let mut cache = analysis::SupportCache::new(&limits);
    let declaration = reader.and_then(|id| crate::declaration::limit(purpose, id));
    if reader == Some(critx_protocol::verification::VERIFICATION_RECIPE_FORMAT)
        && declaration.is_none()
    {
        return Err(examine::invalid("/reader"));
    }
    let mut input_files = if let Some(max_bytes) = declaration {
        if options.snapshot_binding.is_some() {
            return Err(examine::invalid("/reader"));
        }
        declaration_files(
            src,
            options
                .input
                .as_deref()
                .ok_or_else(|| examine::invalid("/input"))?,
            entry,
            max_bytes,
            &limits,
            &mut left,
            &mut cache,
        )?
    } else {
        load(
            src,
            options.input.as_deref().unwrap_or(entry),
            inv,
            options.snapshot_binding.as_deref(),
            &limits,
            &mut left,
            &mut cache,
        )?
    };
    // Without an inventory only explicitly named discovery originals may
    // accompany a standalone test report. Keep each locator's portable key.
    if !inv && purpose == Purpose::Test {
        for locator in &options.discovery {
            let key = Key::parse(locator)?;
            if input_files.bodies.len() >= limits.artifacts.max_files {
                return Err(Refusal::new(Code::Limit, Some(key), "/files"));
            }
            let extra = load(src, locator, false, None, &limits, &mut left, &mut cache)?;
            let body = extra
                .bodies
                .into_values()
                .next()
                .ok_or_else(|| examine::invalid("/discovery"))?;
            if input_files.bodies.insert(key, body).is_some() {
                return Err(examine::invalid("/discovery"));
            }
        }
    }
    let mut held = BTreeMap::new();
    if !options.views.is_empty()
        && !matches!(
            purpose,
            Purpose::Validate
                | Purpose::Test
                | Purpose::Analyze
                | Purpose::Report
                | Purpose::Assess
                | Purpose::Verify
        )
    {
        return Err(examine::invalid("/views"));
    }
    let mut files_left = limits
        .artifacts
        .max_files
        .checked_sub(input_files.bodies.len())
        .ok_or_else(|| Refusal::new(Code::Limit, None, "/files"))?;
    for arg in &options.views {
        let (name, file) = arg
            .split_once('=')
            .ok_or_else(|| examine::invalid("/views"))?;
        let (kind, k) = name
            .split_once(':')
            .ok_or_else(|| examine::invalid("/views"))?;
        let k = Key::parse(k)?;
        let v = match kind {
            "baseline" => ViewId::Baseline(k),
            "attempt" => ViewId::Attempt(k),
            "inputs" => ViewId::AttemptInputs(k),
            _ => return Err(examine::invalid("/views")),
        };
        examine::check_view(&v, &limits)?;
        if held.contains_key(&v) {
            return Err(examine::invalid("/views"));
        }
        let mut remaining = limits;
        remaining.artifacts.max_files = files_left;
        let view = load(src, file, true, None, &remaining, &mut left, &mut cache)?;
        files_left = files_left
            .checked_sub(view.bodies.len())
            .ok_or_else(|| Refusal::new(Code::Limit, None, "/files"))?;
        held.insert(v, view);
    }
    // An installed profile is not a supplied GSN original or citation.
    let profiles = declaration.is_none()
        && gsn.is_none()
        && !matches!(
            reader,
            Some(crate::assurance_set::FORMAT | crate::add_bundle::FORMAT)
        );
    let views = BindingViews {
        sets: std::iter::once(Ok((ViewId::Delivery, input_files.set(&limits, profiles)?)))
            .chain(
                held.iter()
                    .map(|(v, b)| Ok((v.clone(), b.set(&limits, true)?))),
            )
            .collect::<ExamResult<_>>()?,
        ..Default::default()
    };
    let bytes = |key: &String| input_files.binding(key, "bytes").map(|r| raw(&r));
    let mut s = Selection {
        inventory: input_files.inventory.clone(),
        gsn,
        preset: options.preset.clone().or_else(|| {
            (purpose == Purpose::Test && reader.is_some_and(crate::tool_report::test_reader))
                .then(|| "required-tests-passed".to_owned())
        }),
        lint_context: options.lint_context.as_ref().map(bytes).transpose()?,
        mapping: options.mapping.as_ref().map(bytes).transpose()?,
        discovery: options
            .discovery
            .iter()
            .map(bytes)
            .collect::<ExamResult<_>>()?,
        scan_subjects: options
            .scan_subjects
            .iter()
            .map(bytes)
            .collect::<ExamResult<_>>()?,
        original: options
            .original
            .as_ref()
            .map(|k| input_files.binding(k, critx_protocol::Run::FORMAT))
            .transpose()?,
        relation: options.relation.clone(),
        views: held
            .iter()
            .map(|(id, v)| {
                Ok((
                    id.clone(),
                    v.inventory
                        .clone()
                        .ok_or_else(|| examine::invalid("/views"))?,
                ))
            })
            .collect::<ExamResult<_>>()?,
        offered: options
            .offered
            .iter()
            .map(|k| Key::parse(k))
            .collect::<Result<_, _>>()?,
        packet_plan: options
            .packet_plan_sha256
            .as_deref()
            .map(|s| critx_wire::Sha256Hex::parse(s.trim_start_matches("sha256:")))
            .transpose()?,
        packet_profile: options
            .packet_profile_sha256
            .as_deref()
            .map(|s| critx_wire::Sha256Hex::parse(s.trim_start_matches("sha256:")))
            .transpose()?,
        packet_level: options
            .packet_level
            .as_deref()
            .map(|s| {
                critx_wire::packet::Level::parse(s).ok_or_else(|| examine::invalid("/packet_level"))
            })
            .transpose()?,
        packet_base: options
            .packet_base
            .as_deref()
            .map(|k| {
                held.get(&ViewId::Baseline(Key::parse(k)?))
                    .unwrap_or(&input_files)
                    .binding(k, critx_wire::packet::PACKET_FORMAT)
            })
            .transpose()?,
        openings: options
            .packet_openings
            .as_deref()
            .map(|k| input_files.binding(k, critx_wire::packet::OPENINGS_FORMAT))
            .transpose()?,
        independent: options.independent,
        review_route: {
            use std::cmp::Ordering;
            match options
                .route_admission
                .len()
                .cmp(&options.route_receipt.len())
            {
                Ordering::Less => {
                    return Err(Refusal::new(
                        Code::InvalidRelationship,
                        None,
                        "/route_admission",
                    ));
                }
                Ordering::Greater => {
                    return Err(Refusal::new(
                        Code::InvalidRelationship,
                        None,
                        "/route_receipt",
                    ));
                }
                Ordering::Equal => options
                    .route_admission
                    .iter()
                    .zip(&options.route_receipt)
                    .map(|(a, r)| {
                        Ok((
                            route_pin(a, &limits, "/route_admission")?,
                            route_pin(r, &limits, "/route_receipt")?,
                        ))
                    })
                    .collect::<ExamResult<_>>()?,
            }
        },
        packet_reviews: options.packet_reviews.clone(),
        plan: options
            .plan
            .as_deref()
            .map(|k| input_files.binding(k, critx_protocol::Plan::FORMAT))
            .transpose()?,
        parameters: options.parameters.clone(),
        ..Default::default()
    };
    check_review_inputs(options, entry, &input_files, &limits, purpose)?;
    for arg in &options.outputs {
        let (role, tail) = arg
            .split_once('=')
            .ok_or_else(|| examine::invalid("/outputs"))?;
        let (key, id) = tail
            .rsplit_once('=')
            .ok_or_else(|| examine::invalid("/outputs"))?;
        if role.is_empty()
            || id.is_empty()
            || s.outputs
                .entry(role.into())
                .or_default()
                .insert(Key::parse(key)?, id.into())
                .is_some()
        {
            return Err(examine::invalid("/outputs"));
        }
    }
    if let Some(d) = &options.database {
        #[cfg(feature = "db-snapshots")]
        {
            let value = option_record(d, &limits, "/database", |parent, field| {
                parent.is_empty() && matches!(field, "snapshot" | "schema" | "policy" | "tables")
            })?;
            s.database = Some(
                serde_json::from_value(value)
                    .map_err(|_selection| examine::invalid("/database"))?,
            );
        }
        #[cfg(not(feature = "db-snapshots"))]
        {
            let _ = d;
            return Err(Refusal::new(Code::UnsupportedFormat, None, "/database"));
        }
    }
    if purpose != Purpose::Audit
        && !(purpose == Purpose::Assess
            && entry.is_empty()
            && options.input.is_some()
            && options.reader.is_none())
    {
        let id = reader.unwrap_or(match purpose {
            Purpose::Analyze => critx_protocol::review::FORMAT,
            Purpose::Validate => critx_protocol::Decision::FORMAT,
            Purpose::Test => critx_protocol::Run::FORMAT,
            Purpose::Verify => "bytes",
            _ => assurance_case::FORMAT,
        });
        s.subjects.push(input_files.binding(
            if options.input.is_some() {
                entry
            } else if src.is_none() {
                Path::new(entry)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| examine::invalid("/path"))?
            } else {
                split(entry).1
            },
            id,
        )?);
    } else if purpose == Purpose::Audit && (options.input.is_some() || options.reader.is_some()) {
        return Err(examine::invalid("/input"));
    }
    if !options.runs.is_empty() && purpose != Purpose::Test {
        return Err(examine::invalid("/runs"));
    }
    for k in &options.runs {
        s.subjects
            .push(input_files.binding(k, critx_protocol::Run::FORMAT)?);
    }
    for arg in &options.packet_withheld {
        let (path, key) = arg
            .split_once('=')
            .ok_or_else(|| examine::invalid("/packet_withheld"))?;
        if s.withheld
            .insert(Key::parse(path)?, raw(&input_files.binding(key, "bytes")?))
            .is_some()
        {
            return Err(examine::invalid("/packet_withheld"));
        }
    }
    for v in &options.native {
        let (k, id) = v
            .split_once('=')
            .ok_or_else(|| examine::invalid("/native"))?;
        if s.native.insert(Key::parse(k)?, id.into()).is_some() {
            return Err(examine::invalid("/native"));
        }
    }
    for v in &options.carriers {
        let (k, id) = v
            .split_once('=')
            .ok_or_else(|| examine::invalid("/carriers"))?;
        if s.carriers.insert(Key::parse(k)?, id.into()).is_some() {
            return Err(examine::invalid("/carriers"));
        }
    }
    s.pins = options
        .pins
        .as_deref()
        .map(|k| input_files.binding(k, critx_wire::packet::PINS_FORMAT))
        .transpose()?;
    s.as_of = options.as_of;
    s.policy = options
        .policy
        .as_deref()
        .map(|k| input_files.binding(k, "critx-cert-policy/1"))
        .transpose()?;
    if purpose == Purpose::Assess
        && entry.is_empty()
        && s.subjects.is_empty()
        && let Some(policy) = &s.policy
    {
        // Only the independently selected policy can supply the index key and format.
        let document =
            critx_wire::parse_bounded_json(examine::delivery(&views)?.bind(policy)?, limits.json)?;
        let indices: std::collections::BTreeSet<_> = document
            .get("criteria")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter(|c| {
                c.get("check").and_then(serde_json::Value::as_str) == Some("binding_field_equals")
                    && c.get("pointer").and_then(serde_json::Value::as_str) == Some("/format")
                    && c.get("expected").and_then(serde_json::Value::as_str)
                        == Some("critx.guidelines/2")
            })
            .filter_map(|c| c.get("path").and_then(serde_json::Value::as_str))
            .collect();
        for key in indices {
            s.subjects
                .push(input_files.binding(key, "critx.guidelines/2")?);
        }
    }
    s.requirements = options
        .requirements
        .as_deref()
        .map(|k| input_files.binding(k, critx_protocol::review::REQUIREMENTS_FORMAT))
        .transpose()?;
    examine::examine_cached(purpose, &s, views, &limits, &mut cache)
}
pub fn response(value: ExamResult<Examination>) -> (u8, Vec<u8>) {
    present(value, None)
}

#[cfg(test)]
#[test]
fn refusal_retains_complete_pointer_segments() -> Result<(), Box<dyn std::error::Error>> {
    for length in [4095, 4096, 4097] {
        let site = format!("/items/{}é", "x".repeat(length - 9));
        let (status, bytes) = response(Err(Refusal::limit("json/max_nodes", None, &site)));
        let refusal: Refusal = serde_json::from_slice(&bytes)?;
        assert_eq!(status, 2);
        assert_eq!(refusal.pointer, "/limits/json/max_nodes");
        assert_eq!(
            refusal.node_pointer.as_deref(),
            Some(if length > 4096 {
                "/items"
            } else {
                site.as_str()
            })
        );
        assert_eq!(refusal.next, critx_wire::Action::SelectLess);
    }
    Ok(())
}

#[expect(
    clippy::expect_used,
    reason = "J-FALSE-POSITIVE: the refusal type is always representable as canonical JSON."
)]
pub fn present(value: ExamResult<Examination>, format: Option<&str>) -> (u8, Vec<u8>) {
    match value.and_then(|e| {
        Ok((
            u8::from(!e.complete()),
            match format {
                None | Some("json") => e.canonical_bytes()?,
                Some("text") => e.to_text()?.into_bytes(),
                Some("junit") => e.to_junit()?.into_bytes(),
                _ => return Err(examine::invalid("/format")),
            },
        ))
    }) {
        Ok(pair) => pair,
        Err(r) => {
            let r = examine::bound_location(r, Limits::default().artifacts.max_key_bytes);
            (
                2,
                critx_wire::canonical_json_bytes(&r).expect("serializable refusal"),
            )
        }
    }
}
