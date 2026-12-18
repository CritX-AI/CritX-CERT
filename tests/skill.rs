#![cfg(all(feature = "cli", feature = "mcp"))]
#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
mod frontends;
use frontends::*;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;
#[test]
fn shipped_command_and_tool_examples_agree() {
    let cmds: Value =
        serde_json::from_str(include_str!("../skills/critx-cert/examples/commands.json")).unwrap();
    let calls: Value =
        serde_json::from_str(include_str!("../skills/critx-cert/examples/calls.json")).unwrap();
    for call in calls["calls"].as_array().unwrap() {
        let cmd = cmds["commands"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == call["equals"])
            .unwrap();
        let args: Vec<_> = cmd["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let (c, b) = command(Path::new(ROOT), &args);
        assert_eq!(cmd["exit"], c);
        let r = server(
            &["--root", ROOT],
            &[("critx_cert_evaluate", call["arguments"].clone())],
        );
        assert_eq!(b, r[0].record);
    }
}

#[test]
fn skill_review_options_match_capabilities() {
    let row = include_str!("../skills/critx-cert/references/choices.md")
        .lines()
        .find(|line| line.starts_with("| `analyze "))
        .unwrap();
    let documented: BTreeSet<_> = row
        .split('`')
        .skip(1)
        .step_by(2)
        .flat_map(str::split_whitespace)
        .filter_map(|word| word.strip_prefix("--"))
        .filter(|name| *name != "input")
        .collect();

    let selection = &critx_cert::capabilities::record()["review_selection"];
    let advertised: BTreeSet<_> = selection
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .filter(|key| {
            ![
                "independent_requires",
                "route_requires",
                "pairing",
                "unique_by",
            ]
            .contains(key)
        })
        .chain(selection["independent_requires"].as_str())
        .chain(
            selection["route_requires"]
                .as_array()
                .unwrap()
                .iter()
                .map(|option| option.as_str().unwrap()),
        )
        .collect();
    for option in &advertised {
        assert!(
            documented
                .iter()
                .any(|flag| flag.split('-').eq(option.split('_'))),
            "review option {option} missing from choices.md"
        );
    }
    assert_eq!(
        documented.len(),
        advertised.len(),
        "{documented:?} != {advertised:?}"
    );
}
