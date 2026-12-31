//! CLI-only, explicit producer execution on verified copies. Implements: AC-14-4
use crate::{
    ArtifactSet, Bytes, Code, ExamResult, Examination, Key, Limits, Outcome, Purpose, Refusal,
    SealedArtifact, Selection, analysis, capabilities,
    declaration::{Originals, Verified},
    examine::invalid,
    frontend::{self, Held, Root, Source},
    raw,
    verification_recipe::{self, Inspection, StepResult},
};
use clap::ArgMatches;
use critx_protocol::verification::{
    ReplayVerdict, VERIFICATION_RECIPE_FORMAT, VerificationStep, VerifierDriver, admit_replay_step,
};
use critx_wire::{Digest, Sha256Hex};
use serde_json::{Value, json};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const STREAM_LIMIT: u64 = 16 * 1024 * 1024;
const WORK: &str = "/repeat/work-dir";
const TOOL: &str = "/repeat/tool/DRIVER=ABS_EXECUTABLE_PATH";

fn work_error(_: io::Error) -> Refusal {
    invalid(WORK)
}
fn tool_error(_: io::Error) -> Refusal {
    invalid(TOOL)
}

fn stage_input(path: &Path, input: &frontend::InputFile) -> io::Result<()> {
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path)?;
    file.write_all(&input.bytes)?;
    #[cfg(unix)]
    {
        let mode = if input.owner_executable { 0o700 } else { 0o600 };
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

struct Workspace {
    path: PathBuf,
    temporary: bool,
}

impl Drop for Workspace {
    fn drop(&mut self) {
        if self.temporary {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

impl Workspace {
    fn new(source: &Path, destination: Option<&String>) -> ExamResult<Self> {
        let source = source.canonicalize().map_err(work_error)?;
        let path = destination.map_or_else(
            || std::env::temp_dir().join(format!("critx-cert-repeat-{}", std::process::id())),
            PathBuf::from,
        );
        let full = std::path::absolute(path).map_err(work_error)?;
        let parent = full
            .parent()
            .ok_or_else(|| invalid(WORK))?
            .canonicalize()
            .map_err(work_error)?;
        // Check before creating anything. Existing directories are never cleaned.
        if parent.starts_with(&source) {
            return Err(invalid(WORK));
        }
        let path = parent.join(full.file_name().ok_or_else(|| invalid(WORK))?);
        match fs::create_dir(&path) {
            Ok(()) => (),
            Err(e) if destination.is_some() && e.kind() == io::ErrorKind::AlreadyExists => {
                if !path.symlink_metadata().map_err(work_error)?.is_dir()
                    || path.read_dir().map_err(work_error)?.next().is_some()
                {
                    return Err(invalid(WORK));
                }
            }
            Err(e) => return Err(work_error(e)),
        }
        Ok(Self {
            path,
            temporary: destination.is_none(),
        })
    }

    fn stage(
        &self,
        step: &VerificationStep,
        number: Option<usize>,
        originals: &Verified<'_>,
        files: &Held,
    ) -> ExamResult<PathBuf> {
        let dir = if let Some(n) = number {
            let path = self.path.join(format!("step-{n}"));
            fs::create_dir(&path).map_err(work_error)?;
            path
        } else {
            self.path.clone()
        };
        let outputs: BTreeSet<_> = step.outputs.iter().map(|o| &o.output_relpath).collect();
        for b in originals.values() {
            if outputs.contains(&b.key) {
                continue;
            }
            let path = dir.join(b.key.as_str());
            fs::create_dir_all(path.parent().ok_or_else(|| invalid(WORK))?).map_err(work_error)?;
            stage_input(&path, files.input(&b.key)?).map_err(work_error)?;
        }
        for destination in outputs {
            let path = dir.join(destination.as_str());
            fs::create_dir_all(path.parent().ok_or_else(|| invalid(WORK))?).map_err(work_error)?;
            if path.try_exists().map_err(work_error)? {
                return Err(invalid("/repeat/output_relpath"));
            }
        }
        for child in ["home", "tmp"] {
            fs::create_dir(dir.join(format!(".cert-{child}"))).map_err(work_error)?;
        }
        Ok(dir)
    }
}

fn tools(args: &ArgMatches) -> ExamResult<BTreeMap<&str, &Path>> {
    let mut tools = BTreeMap::new();
    for spec in args.get_many::<String>("tool").into_iter().flatten() {
        let (driver, locator) = spec.split_once('=').ok_or_else(|| invalid(TOOL))?;
        serde_json::from_value::<VerifierDriver>(json!(driver)).map_err(|_shape| invalid(TOOL))?;
        let path = Path::new(locator);
        if !path.is_absolute() || tools.insert(driver, path).is_some() {
            return Err(invalid(TOOL));
        }
        let meta = path.symlink_metadata().map_err(tool_error)?;
        if !meta.file_type().is_file() {
            return Err(invalid(TOOL));
        }
        #[cfg(unix)]
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(invalid(TOOL));
        }
        #[cfg(windows)]
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        {
            return Err(invalid(TOOL));
        }
    }
    Ok(tools)
}

struct Plan<'a> {
    step: &'a VerificationStep,
    tool: &'a Path,
    observed: Sha256Hex,
    timeout: u64,
}

fn pin_mismatch() -> Refusal {
    Refusal::new(
        Code::BindingMismatch,
        None,
        "/repeat/tool/executable_sha256",
    )
}

fn tool_digest(tool: &Path) -> ExamResult<Sha256Hex> {
    if !tool.symlink_metadata().map_err(tool_error)?.is_file() {
        return Err(pin_mismatch());
    }
    let digest = Digest::from_reader(File::open(tool).map_err(tool_error)?).map_err(tool_error)?;
    Ok(Sha256Hex::parse(
        digest.as_str().trim_start_matches("sha256:"),
    )?)
}

impl Plan<'_> {
    fn check_tool(&self) -> ExamResult<()> {
        if tool_digest(self.tool)? != self.observed {
            return Err(pin_mismatch());
        }
        Ok(())
    }
}

fn plan<'a>(
    args: &'a ArgMatches,
    steps: &'a [VerificationStep],
    verified: &Verified<'_>,
) -> ExamResult<Vec<Plan<'a>>> {
    let tools = tools(args)?;
    let mut ids = BTreeSet::new();
    for id in args.get_many::<String>("step").into_iter().flatten() {
        if !ids.insert(id.as_str()) {
            return Err(invalid("/repeat/step"));
        }
    }
    let all = ids.is_empty();
    let timeout = args
        .get_one::<u64>("timeout-secs")
        .copied()
        .ok_or_else(|| invalid("/repeat/timeout-secs"))?;
    let mut selected = Vec::new();
    for step in steps {
        if !all && !ids.remove(step.id.as_str()) {
            continue;
        }
        let name = json!(step.tool.driver);
        let driver = name.as_str().ok_or_else(|| invalid(TOOL))?;
        let tool = *tools
            .get(driver)
            .ok_or_else(|| invalid(&format!("{TOOL}/{driver}")))?;
        let observed = tool_digest(tool)?;
        if step
            .tool
            .executable_sha256
            .as_ref()
            .is_some_and(|pin| pin != &observed)
        {
            return Err(pin_mismatch());
        }
        for b in verification_recipe::bindings(step) {
            if verified.get(&b.key).copied() != Some(b) {
                return Err(Refusal::new(
                    Code::BindingMismatch,
                    Some(b.key.clone()),
                    "/steps/bindings",
                ));
            }
        }
        if step
            .outputs
            .iter()
            .any(|o| step.inputs.iter().any(|i| i.key == o.output_relpath))
        {
            return Err(invalid("/repeat/output_relpath"));
        }
        // Literal arguments may name files in the copy, never the source tree.
        for arg in &step.tool.args {
            if arg.split('=').any(|s| {
                s.starts_with(['/', '\\'])
                    || matches!(s.as_bytes(), [_, b':', b'/' | b'\\', ..])
                    || s.split(['/', '\\']).any(|p| p == "..")
            }) {
                return Err(invalid("/repeat/tool/args/relative_paths"));
            }
        }
        selected.push(Plan {
            step,
            tool,
            observed,
            timeout: timeout.min(step.tool.timeout_seconds.get()),
        });
    }
    if !ids.is_empty() || selected.is_empty() {
        return Err(invalid("/repeat/step"));
    }
    Ok(selected)
}

fn drain(stream: impl Read + Send + 'static, done: mpsc::Sender<bool>) -> io::Result<()> {
    thread::Builder::new().spawn(move || {
        let bounded = io::copy(&mut stream.take(STREAM_LIMIT + 1), &mut io::sink())
            .is_ok_and(|n| n <= STREAM_LIMIT);
        let _ = done.send(bounded);
    })?;
    Ok(())
}

fn execute(plan: &Plan<'_>, dir: &Path) -> io::Result<&'static str> {
    let deadline = Instant::now() + Duration::from_secs(plan.timeout);
    let mut command = Command::new(plan.tool);
    command
        .args(&plan.step.tool.args)
        .current_dir(dir)
        .env_clear()
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .env("TMPDIR", dir.join(".cert-tmp"))
        .env("HOME", dir.join(".cert-home"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn()?;
    // Drain both streams concurrently without retaining producer-controlled bytes.
    // A descendant holding a pipe open cannot extend the wall-clock deadline.
    let result = (|| {
        let (tx, rx) = mpsc::channel();
        drain(
            child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?,
            tx.clone(),
        )?;
        drain(child.stderr.take().ok_or(io::ErrorKind::BrokenPipe)?, tx)?;
        let mut closed = 0;
        loop {
            if Instant::now() >= deadline {
                return Ok("timeout");
            }
            while closed < 2 {
                match rx.try_recv() {
                    Ok(true) => closed += 1,
                    Ok(false) => return Ok("stream_limit_or_read_failure"),
                    Err(mpsc::TryRecvError::Disconnected) => return Ok("stream_failure"),
                    Err(mpsc::TryRecvError::Empty) => break,
                }
            }
            if let Some(status) = child.try_wait()?
                && closed == 2
            {
                return Ok(if status.success() {
                    "clean"
                } else {
                    "nonzero_exit"
                });
            }
            thread::sleep(Duration::from_millis(5));
        }
    })();
    if !matches!(result, Ok("clean" | "nonzero_exit")) {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn input_match(root: &Root, b: &Bytes) -> bool {
    root.read(b.key.as_str(), b.byte_len)
        .is_ok_and(|v| v.is_some_and(|body| Bytes::of(b.key.clone(), &body) == *b))
}

fn fresh(
    step: &VerificationStep,
    root: &Root,
    original: &Inspection<'_>,
    out: &mut Examination,
) -> ExamResult<StepResult> {
    let limits = original.limits;
    let mut remaining = limits.artifacts.max_total_bytes;
    let mut bodies = Vec::new();
    let mut files = Vec::new();
    for output in &step.outputs {
        let key = &output.output_relpath;
        let max = remaining
            .min(limits.artifacts.max_file_bytes)
            .min(limits.json.max_bytes as u64);
        // Missing, oversized, linked or non-regular products are failed observations.
        if let Ok(Some(body)) = root.read(key.as_str(), max) {
            remaining = remaining
                .checked_sub(body.len() as u64)
                .ok_or_else(|| invalid("/repeat/outputs"))?;
            files.push(Some(Bytes::of(key.clone(), &body)));
            bodies.push((key, body));
        } else {
            files.push(None);
        }
    }
    let mut artifacts: Vec<_> = bodies
        .iter()
        .map(|(key, body)| SealedArtifact {
            key: key.as_str(),
            bytes: body,
        })
        .collect();
    // Reconcile against the original manifest, never a producer-written copy.
    for pin in &original.selection.discovery {
        if step.inputs.contains(pin) {
            artifacts.push(SealedArtifact {
                key: pin.key.as_str(),
                bytes: original.set.bind_bytes(pin)?,
            });
        }
    }
    let set = ArtifactSet::new(&artifacts, limits.artifacts)?;
    let mut budget = limits.artifacts.max_total_bytes;
    Inspection {
        set: &set,
        limits,
        selection: original.selection,
    }
    .check(step, &files, &mut budget, out)
}

fn compare(recorded: &StepResult, fresh: &StepResult) -> (bool, Vec<Value>) {
    let mut same = recorded.outputs.len() == fresh.outputs.len();
    let mut outputs = Vec::new();
    for (old, new) in recorded.outputs.iter().zip(&fresh.outputs) {
        let matched = old.semantic_sha256.is_some() && old.semantic_sha256 == new.semantic_sha256;
        same &= matched;
        let exact = old
            .binding
            .as_ref()
            .zip(new.binding.as_ref())
            .is_some_and(|(x, y)| x.sha256 == y.sha256 && x.byte_len == y.byte_len);
        let comparison = match (matched, exact) {
            (false, _) => "unmet_or_different",
            (true, true) => "byte_identical",
            (true, false) => "byte_different_semantically_equivalent",
        };
        outputs.push(json!({"recorded":old,"fresh":new,"comparison":comparison}));
    }
    (same, outputs)
}

fn repeat_step(
    plan: &Plan<'_>,
    dir: &Path,
    recorded: &StepResult,
    inspection: &Inspection<'_>,
    out: &mut Examination,
) -> ExamResult<Value> {
    let step = plan.step;
    let root = Root::open(dir).map_err(work_error)?;
    let before = step.inputs.iter().all(|b| input_match(&root, b));
    let execution = if before {
        plan.check_tool()?;
        let status = execute(plan, dir).unwrap_or("spawn_or_wait_error");
        plan.check_tool()?;
        status
    } else {
        "input_changed"
    };
    let inputs = before && step.inputs.iter().all(|b| input_match(&root, b));
    let declared = &step.tool.executable_sha256;
    let pin_status = if declared.is_some() {
        "matched"
    } else {
        "absent_declaration_only"
    };
    let fresh = fresh(step, &root, inspection, out)?;
    let (matches, outputs) = compare(recorded, &fresh);
    let clean = execution == "clean";
    let complete = fresh.outcome() == Outcome::Pass;
    let parity = matches && complete && recorded.outcome() == Outcome::Pass;
    let invoked = clean
        && fresh.outputs.iter().all(|o| o.binding.is_some())
        && (step.formal.is_some() || complete);
    // Admission requires a stable selected tool and satisfaction of any declared pin.
    // A missing declaration supplies no binary identity claim.
    let tool_admitted = declared.as_ref().is_none_or(|pin| pin == &plan.observed);
    let verdict = admit_replay_step(inputs, tool_admitted, invoked, complete, parity);
    let ok = verdict == ReplayVerdict::Pass;
    let label = if ok {
        "IndependentParity".to_owned()
    } else {
        format!("{verdict:?}")
    };
    let mut detail = json!({"id":step.id,"driver":step.tool.driver,"timeout_seconds":plan.timeout,
        "execution":execution,"inputs_verified":inputs,"exit_clean":clean,
        "tool_pin_status":pin_status,"tool_pin_matched":declared.is_some(),
        "declared_executable_sha256":declared,"observed_executable_sha256":plan.observed,
        "outputs_complete":complete,"verdict_matches_recorded":parity,"verdict":label,"replay_verdict":format!("{verdict:?}"),
        "recorded_obligations":recorded.reason,"fresh_obligations":fresh.reason,"outputs":outputs});
    recorded.describe_repeat(&fresh, step, inspection.selection, &mut detail, out);
    let reason = if let Some(basis) = detail.get("population_basis").and_then(Value::as_str) {
        format!("{label} ({execution}, {pin_status}, {basis})")
    } else {
        format!("{label} ({execution}, {pin_status})")
    };
    out.row(
        "independent-repeat",
        &step.id,
        if ok { Outcome::Pass } else { Outcome::Fail },
        reason,
        verification_recipe::bindings(step).cloned().collect(),
    );
    Ok(detail)
}

fn recipe_location<'a>(input: &'a str, entry: &'a str) -> (&'a Path, &'a str) {
    let parent = Path::new(input)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let key = Path::new(entry)
        .strip_prefix(parent)
        .ok()
        .and_then(Path::to_str)
        .unwrap_or(entry);
    (parent, key)
}

fn repeat_selection(args: &ArgMatches, verified: &Verified<'_>) -> ExamResult<Selection> {
    let mut selection = Selection::default();
    for key in args.get_many::<String>("discovery").into_iter().flatten() {
        let key = Key::parse(key)?;
        let pin = verified
            .get(&key)
            .copied()
            .ok_or_else(|| Refusal::new(Code::MissingArtifact, Some(key), "/discovery"))?;
        selection.discovery.push(pin.clone());
    }
    Ok(selection)
}

pub(crate) fn run(args: &ArgMatches) -> ExamResult<Examination> {
    if !args.get_flag("allow-exec") {
        return Err(Refusal::new(
            Code::InvalidRelationship,
            None,
            "/repeat/independent_producer_execution_is_opt_in/use_--allow-exec",
        ));
    }
    let input = args
        .get_one::<String>("input")
        .ok_or_else(|| invalid("/input"))?;
    let entry = args
        .get_one::<String>("entry")
        .ok_or_else(|| invalid("/entry"))?;
    let (parent, entry) = recipe_location(input, entry);
    let limits = Limits::default();
    let mut budget = limits.artifacts.max_total_bytes;
    let files = frontend::declaration_files(
        None,
        input,
        entry,
        critx_protocol::verification::MAX_VERIFICATION_RECIPE_BYTES,
        &limits,
        &mut budget,
        &mut analysis::SupportCache::new(&limits),
    )?;
    let set = files.set(&limits, false)?;
    let inventory = files.inventory.as_ref().ok_or_else(|| invalid("/input"))?;
    let mut verified = Verified::new();
    for b in files.entries.values() {
        b.key.check_destination()?;
        set.bind_bytes(b)?;
        verified.insert(&b.key, b);
    }
    let subject = files.binding(entry, VERIFICATION_RECIPE_FORMAT)?;
    let originals = Originals {
        subject: &subject,
        inventory,
        verified: &verified,
        set: &set,
        limits: &limits,
    };
    let recipe = verification_recipe::decode(set.bind(&subject)?, &originals)?;
    let plans = plan(args, &recipe.steps, &verified)?;
    let mut out = Examination::new(Purpose::Verify);
    out.inventory = Some(inventory.clone());
    out.subjects.push(raw(&subject));
    verification_recipe::describe(&recipe, &mut out);
    out.options
        .insert("limits".into(), capabilities::limits(&limits));
    out.options
        .insert("mode".into(), json!("independent_repeat"));
    out.options
        .insert("max_stream_bytes".into(), json!(STREAM_LIMIT));
    let selection = repeat_selection(args, &verified)?;
    verification_recipe::scope(plans.iter().map(|plan| plan.step), &selection, &mut out)?;
    let inspection = Inspection {
        set: &set,
        limits: &limits,
        selection: &selection,
    };
    let mut remaining = limits.artifacts.max_total_bytes;
    let mut steps = Vec::new();
    let staged = verified
        .values()
        .try_fold(0_u64, |sum, b| sum.checked_add(b.byte_len));
    if staged
        .and_then(|total| total.checked_mul(plans.len() as u64))
        .is_none_or(|total| total > limits.artifacts.max_total_bytes)
    {
        return Err(Refusal::new(
            Code::Limit,
            None,
            "/repeat/work-dir/max_total_bytes",
        ));
    }
    let workspace = Workspace::new(parent, args.get_one("work-dir"))?;
    for (n, plan) in plans.iter().enumerate() {
        let recorded = plan
            .step
            .outputs
            .iter()
            .map(|o| o.recorded.clone())
            .collect::<Vec<_>>();
        let original = inspection.check(plan.step, &recorded, &mut remaining, &mut out)?;
        let dir = workspace.stage(
            plan.step,
            (plans.len() > 1).then_some(n + 1),
            &verified,
            &files,
        )?;
        steps.push(repeat_step(plan, &dir, &original, &inspection, &mut out)?);
    }
    out.options.insert("steps".into(), Value::Array(steps));
    Ok(out)
}
