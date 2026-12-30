//! Filesystem frontend: selected regular files in, canonical bytes on stdout.
use crate::{
    Code, Purpose, Refusal, capabilities, examine,
    frontend::{Options, evaluate, present, response},
    on_examination_stack, output,
};
use clap::{Arg, ArgAction, Command};
use std::ffi::OsString;
fn usage_site<'a>(command: &'a Command, error: &clap::Error) -> &'a str {
    use clap::error::{ContextKind::InvalidArg, ErrorKind};
    if error.kind() == ErrorKind::UnknownArgument {
        return "unexpected";
    }
    let Some(context) = error.get(InvalidArg) else {
        return match error.kind() {
            ErrorKind::InvalidSubcommand | ErrorKind::MissingSubcommand => "subcommand",
            _ => "unexpected",
        };
    };
    let rendered = context.to_string();
    let name = rendered
        .split_ascii_whitespace()
        .next()
        .unwrap_or_default()
        .trim_start_matches("--")
        .trim_matches(['<', '>', '[', ']']);
    command
        .get_subcommands()
        .flat_map(Command::get_arguments)
        .find(|arg| {
            arg.get_long() == Some(name)
                || arg.get_id().as_str() == name
                || (arg.is_positional()
                    && arg
                        .get_value_names()
                        .is_some_and(|names| names.iter().any(|v| v.as_str() == name)))
        })
        .map_or("unexpected", |arg| {
            arg.get_long().unwrap_or(arg.get_id().as_str())
        })
}

fn case_check() -> Command {
    Command::new("assurance-case-check")
        .about("Check a complete critx.assurance-case/2 argument against frozen originals")
        .arg(
            Arg::new("entry")
                .value_name("CASE")
                .required(true)
                .help("Case key relative to the inventory directory"),
        )
        .arg(
            Arg::new("input")
                .long("input")
                .value_name("INVENTORY")
                .required(true),
        )
        .arg(
            Arg::new("gsn")
                .long("gsn")
                .value_name("ID")
                .help("Trace one element or link without narrowing the check"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .value_name("text|json|junit")
                .help("Presentation (default: json)"),
        )
}

fn repeat_command() -> Command {
    Command::new("repeat")
        .about("Independently repeat verification steps with explicitly selected local tools")
        .arg(Arg::new("entry").value_name("RECIPE").required(true))
        .arg(
            Arg::new("input")
                .long("input")
                .value_name("INVENTORY")
                .required(true),
        )
        .arg(
            Arg::new("allow-exec")
                .long("allow-exec")
                .action(ArgAction::SetTrue)
                .help(
                    "Opt in to independent producer execution with the selected recipe arguments",
                ),
        )
        .arg(
            Arg::new("step")
                .long("step")
                .value_name("STEP_ID")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("discovery")
                .long("discovery")
                .value_name("KEY")
                .action(ArgAction::Append)
                .help(
                    "Check both reports against a discovery manifest bound by a selected test step",
                ),
        )
        .arg(
            Arg::new("tool")
                .long("tool")
                .value_name("DRIVER=ABS_PATH")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("work-dir")
                .long("work-dir")
                .value_name("NEW_DIR")
                .help("Keep isolated copies outside the inventory directory"),
        )
        .arg(
            Arg::new("timeout-secs")
                .long("timeout-secs")
                .value_name("SECS")
                .value_parser(clap::value_parser!(u64).range(1..=3600))
                .default_value("300"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .value_parser(["text", "json", "junit"]),
        )
}

fn build_command() -> Command {
    let mut cmd = Command::new("critx-cert")
        .bin_name("critx-cert")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Examine supplied originals offline or explicitly repeat selected verification steps")
        .after_help("Examinations: 0 all required rows passed, 1 unmet or unknown. Exit 2: JSON refusal or output failure. Use capabilities for readers and limits.")
        .subcommand_required(true)
        .subcommand(case_check())
        .subcommand(repeat_command())
        .subcommand(Command::new("capabilities"));
    for p in [
        "audit", "report", "assess", "analyze", "validate", "verify", "test",
    ] {
        let mut sub = Command::new(p)
            .arg(Arg::new("entry").required_unless_present("input"))
            .arg(
                Arg::new("gsn")
                    .long("gsn")
                    .hide(p != "analyze")
                    .value_name("ID|CASE:ID")
                    .help("Trace a node or link in an inventoried assurance case (/2) or set (/1)"),
            )
            .arg(
                Arg::new("independent")
                    .long("independent")
                    .help("Examine delegated judgements against --requirements KEY")
                    .action(ArgAction::SetTrue),
            );
        for k in [
            "input",
            "reader",
            "policy",
            "mapping",
            "preset",
            "original",
            "relation",
            "lint-context",
            "plan",
            "requirements",
            "examined-review",
            "requirements-binding",
            "snapshot-binding",
            "pins",
            "database",
            "format",
            "packet-plan-sha256",
            "packet-profile-sha256",
            "packet-level",
            "packet-base",
            "packet-openings",
        ] {
            let mut arg = Arg::new(k).long(k);
            if k == "reader" && matches!(p, "verify" | "validate" | "analyze") {
                arg = arg.help("Select a reader from capabilities. Use critx.add-bundle/2 with --input INVENTORY for ADD");
            }
            sub = sub.arg(arg);
        }
        sub = sub.arg(
            Arg::new("as-of")
                .long("as-of")
                .value_parser(clap::value_parser!(u64)),
        );
        for k in [
            "route-admission",
            "route-receipt",
            "run",
            "discovery",
            "scan-subject",
            "output",
            "view",
            "native",
            "parameter",
            "carrier",
            "packet-review",
            "packet-withheld",
            "offered",
        ] {
            sub = sub.arg(Arg::new(k).long(k).action(ArgAction::Append));
        }
        cmd = cmd.subcommand(sub);
    }
    cmd
}

fn options_from_matches(p: &str, m: &clap::ArgMatches) -> Options {
    let one = |k: &str| m.get_one::<String>(k).cloned();
    let many = |k: &str| {
        m.get_many::<String>(k)
            .into_iter()
            .flatten()
            .cloned()
            .collect()
    };
    let check = p == "assurance-case-check";
    let general = || Options {
        offered: many("offered"),
        packet_plan_sha256: one("packet-plan-sha256"),
        packet_profile_sha256: one("packet-profile-sha256"),
        packet_level: one("packet-level"),
        packet_base: one("packet-base"),
        packet_openings: one("packet-openings"),
        packet_withheld: many("packet-withheld"),
        reader: one("reader"),
        policy: one("policy"),
        preset: one("preset"),
        mapping: one("mapping"),
        discovery: many("discovery"),
        scan_subjects: many("scan-subject"),
        lint_context: one("lint-context"),
        original: one("original"),
        relation: one("relation"),
        outputs: many("output"),
        plan: one("plan"),
        requirements: one("requirements"),
        examined_review: one("examined-review"),
        requirements_binding: one("requirements-binding"),
        snapshot_binding: one("snapshot-binding"),
        independent: m.get_flag("independent"),
        route_admission: many("route-admission"),
        route_receipt: many("route-receipt"),
        runs: many("run"),
        views: many("view"),
        native: many("native"),
        parameters: many("parameter"),
        carriers: many("carrier"),
        packet_reviews: many("packet-review"),
        pins: one("pins"),
        database: one("database"),
        as_of: m.get_one::<u64>("as-of").copied(),
        ..Options::default()
    };
    Options {
        assurance_case_check: check,
        input: one("input"),
        gsn: one("gsn"),
        format: one("format"),
        ..if check { Options::default() } else { general() }
    }
}

/// # Panics
/// Only if the built-in capability record cannot be serialized.
#[expect(
    clippy::expect_used,
    reason = "J-FALSE-POSITIVE: the built-in JSON capability values are fixed by the command."
)]
pub fn run(args: impl IntoIterator<Item = OsString>) -> u8 {
    let mut cmd = build_command();
    let m = match cmd.try_get_matches_from_mut(args) {
        Ok(m) => m,
        Err(e) if e.exit_code() == 0 => {
            return output::deliver("critx-cert", 0, e.to_string().as_bytes());
        }
        Err(e) => {
            let pointer = format!("/arguments/{}", usage_site(&cmd, &e));
            let (code, b) = response(Err(examine::invalid(&pointer)));
            return output::deliver("critx-cert", code, &b);
        }
    };
    let Some((p, m)) = m.subcommand() else {
        return 2;
    };
    let (code, b) = if p == "capabilities" {
        (
            0,
            critx_wire::canonical_json_bytes(&capabilities::record()).expect("capabilities"),
        )
    } else if p == "repeat" {
        present(
            on_examination_stack(|| crate::repeat::run(m))
                .unwrap_or_else(|_| Err(Refusal::new(Code::Limit, None, "/stack"))),
            m.get_one::<String>("format").map(String::as_str),
        )
    } else {
        let purpose = match p {
            "audit" => Purpose::Audit,
            "report" => Purpose::Report,
            "assess" => Purpose::Assess,
            "analyze" | "assurance-case-check" => Purpose::Analyze,
            "validate" => Purpose::Validate,
            "verify" => Purpose::Verify,
            "test" => Purpose::Test,
            _ => return 2,
        };
        let o = options_from_matches(p, m);
        let entry = m.get_one::<String>("entry").map_or("", String::as_str);
        present(
            on_examination_stack(|| evaluate(None, purpose, entry, &o))
                .unwrap_or_else(|_| Err(Refusal::new(Code::Limit, None, "/stack"))),
            o.format.as_deref(),
        )
    };
    output::deliver("critx-cert", code, &b)
}
