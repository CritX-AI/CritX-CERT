#![cfg(feature = "mcp")]
#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
mod support;
use critx_cert::mcp;
use serde_json::json;
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};

const SERVER: &str = env!("CARGO_BIN_EXE_critx-cert-mcp");
const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#;
#[test]
fn supplied_binary_binding_and_incomplete_are_not_transport_errors() {
    let r = json!({"operation":"audit","entry":"inventory.json","artifacts":[{"path":"inventory.json","content_base64":"eyJlbnRyaWVzIjpbXSwiZm9ybWF0IjoiY3JpdHguaW52ZW50b3J5LzEifQ=="}]});
    let run = |r| mcp::evaluate(serde_json::from_value(r).unwrap(), None);
    assert_eq!(run(r.clone()).1, support::empty_golden());
    let mut bad = r.clone();
    bad["artifacts"][0]["sha256"] = json!("wrong");
    assert_eq!(run(bad).0, 2);
    let mut dup = r;
    let a = dup["artifacts"][0].clone();
    dup["artifacts"].as_array_mut().unwrap().push(a);
    assert_eq!(run(dup).0, 2);
}

#[test]
fn binding_refusal_does_not_substitute_a_truncated_key() {
    let max = critx_wire::Limits::default().artifacts.max_key_bytes;
    for size in [max - 1, max, max + 1] {
        let path = "x".repeat(size);
        let r = json!({"operation":"audit","entry":"inventory.json","artifacts":[
            {"path":path,"content":"PRIVATE","sha256":"wrong"}
        ]});
        let (code, bytes) = mcp::evaluate(serde_json::from_value(r).unwrap(), None);
        assert_eq!(code, 2);
        let error: critx_cert::Refusal = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(error.code, critx_cert::Code::BindingMismatch);
        assert_eq!(error.next, critx_wire::Action::SupplyArtifact);
        assert_eq!(error.pointer, "/sha256");
        assert_eq!(
            error.key.as_ref().map(critx_cert::Key::as_str),
            (size <= max).then_some(path.as_str())
        );
        assert!(!String::from_utf8(bytes).unwrap().contains("PRIVATE"));
    }
}

#[test]
fn unselected_supplied_member_is_listed_not_followed() {
    let r = json!({"operation":"audit","entry":"inventory.json","options":{"offered":["extra.json"]},"artifacts":[{"path":"inventory.json","content":include_str!("fixtures/empty/inventory.json")},{"path":"extra.json","content":"not JSON"}]});
    let (code, b) = mcp::evaluate(serde_json::from_value(r).unwrap(), None);
    assert_eq!(code, 0);
    let r = critx_cert::Examination::decode(&b, &critx_wire::Limits::default()).unwrap();
    assert!(r.obligations.iter().any(|o| o.target == "extra.json"
        && !o.required
        && o.outcome == critx_cert::Outcome::NotChecked));
}

#[test]
fn startup_refusals_do_not_echo_arguments_or_host_paths() {
    let secret = format!("PRIVATE\n\u{1b}[2J{}", "x".repeat(4096));
    let absent = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("PRIVATE-absent");
    for (args, remedy) in [
        (vec!["--unknown", &secret], "--help"),
        (vec!["--root", &secret], "absolute"),
        (vec!["--root"], "--root"),
        (vec!["--root", absent.to_str().unwrap()], "permissions"),
    ] {
        let output = Command::new(SERVER).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stdout.as_slice(), b"");
        let error = String::from_utf8(output.stderr).unwrap();
        assert_eq!(error.lines().count(), 1);
        assert!(error.len() < 256 && error.contains(remedy));
        assert!(!error.contains("PRIVATE") && !error.contains(env!("CARGO_MANIFEST_DIR")));
    }
}

#[test]
fn startup_information_and_orderly_eof_are_not_protocol_errors() {
    for (flag, expected) in [
        ("--help", "--root"),
        ("--version", env!("CARGO_PKG_VERSION")),
    ] {
        let o = Command::new(SERVER).arg(flag).output().unwrap();
        assert!(o.status.success());
        assert_eq!(o.stderr.as_slice(), b"");
        assert!(String::from_utf8(o.stdout).unwrap().contains(expected));
    }
    let eof = Command::new(SERVER)
        .args(["--root", env!("CARGO_MANIFEST_DIR")])
        .output()
        .unwrap();
    assert!(eof.status.success());
    assert!(eof.stdout.is_empty() && eof.stderr.is_empty());
}

#[test]
fn protocol_errors_keep_the_request_id_without_echoing_bad_fields() {
    let mut child = Command::new(SERVER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    writeln!(input, "{INIT}").unwrap();
    let secret = format!("PRIVATE\n{}", "x".repeat(4096));
    for message in [
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"critx_cert_evaluate","arguments":{"entry":"file","operation":"audit","options":{"as_of":secret}}}}),
        json!({"jsonrpc":"2.0","id":3,"method":secret,"params":{}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":secret,"arguments":{}}}),
    ] {
        writeln!(input, "{message}").unwrap();
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success() && output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("PRIVATE"));
    let replies: Vec<serde_json::Value> = text
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(replies.len(), 4);
    let invalid = &replies.iter().find(|r| r["id"] == 2).unwrap()["result"];
    assert_eq!(invalid["isError"], true);
    assert!(invalid.get("structuredContent").is_none());
    assert!(
        invalid["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("inputSchema")
    );
    for (id, code) in [(4, -32602), (3, -32601)] {
        let reply = replies.iter().find(|r| r["id"] == id).unwrap();
        assert_eq!(reply["error"]["code"], code);
        assert!(
            reply["error"]["message"]
                .as_str()
                .unwrap()
                .contains("tools/list")
        );
    }
}

#[test]
fn closed_peer_output_is_not_a_successful_session() {
    let mut child = Command::new(SERVER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    writeln!(input, "{INIT}").unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&line).unwrap()["id"],
        1
    );
    writeln!(
        input,
        "{}",
        json!({"jsonrpc":"2.0","method":"notifications/initialized"})
    )
    .unwrap();
    writeln!(
        input,
        "{}",
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
    )
    .unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("stdout") && error.contains("discard"));
    assert_eq!(error.lines().count(), 1);
}

#[test]
fn inline_size_refusal_and_requested_presentation() {
    let mut r = json!({"operation":"audit","entry":"inventory.json","artifacts":[
        {"path":"inventory.json","content":include_str!("fixtures/empty/inventory.json")}
    ]});
    for format in ["text", "junit"] {
        r["options"] = json!({"format":format});
        let (code, b) = mcp::evaluate(serde_json::from_value(r.clone()).unwrap(), None);
        assert_eq!(code, 0);
        let text = String::from_utf8(b).unwrap();
        assert!(!text.starts_with('{'));
        assert_eq!(text.contains("<testsuite"), format == "junit");
    }
    r["artifacts"][0] =
        json!({"path":"inventory.json","content_base64":"A".repeat(6 * 1024 * 1024 + 1)});
    let (code, b) = mcp::evaluate(serde_json::from_value(r).unwrap(), None);
    assert_eq!(code, 2);
    let error: critx_cert::Refusal = serde_json::from_slice(&b).unwrap();
    assert_eq!(error.code, critx_cert::Code::Limit);
    assert_eq!(error.pointer, "/artifacts");
}

/// Verifies: AC-14-1
#[test]
fn oversized_unterminated_request_fails_closed() {
    let mut child = Command::new(SERVER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&vec![b' '; 8 * 1024 * 1024 + 1])
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert_eq!(result.stdout.as_slice(), b"");
    assert!(
        String::from_utf8(result.stderr)
            .unwrap()
            .contains("8388608")
    );
}
