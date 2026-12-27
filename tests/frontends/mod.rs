//! Drive the built command and the built server and return their bytes.
#![expect(
    clippy::panic,
    clippy::unwrap_used,
    dead_code,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

pub const ROOT: &str = env!("CARGO_MANIFEST_DIR");

fn clean_command(program: &str) -> Command {
    let mut command = Command::new(program);
    command.env_clear();
    for key in ["LLVM_PROFILE_FILE", "LLVM_PROFILE_VERBOSE"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command
}

/// The command's exit and exact stdout.
pub fn command(directory: &Path, arguments: &[&str]) -> (i32, Vec<u8>) {
    let output = clean_command(env!("CARGO_BIN_EXE_critx-cert"))
        .current_dir(directory)
        .args(arguments)
        .output()
        .unwrap();
    exit_and_stdout(output, arguments)
}

/// [`command`] in a process whose main thread has 1 MiB of stack, as on
/// Windows: the examination does not run on the main thread.
#[cfg(unix)]
pub fn command_on_a_small_main_stack(directory: &Path, arguments: &[&str]) -> (i32, Vec<u8>) {
    let output = clean_command("/bin/sh")
        .args([
            "-c",
            "ulimit -s 1024 && exec \"$0\" \"$@\"",
            env!("CARGO_BIN_EXE_critx-cert"),
        ])
        .args(arguments)
        .current_dir(directory)
        .output()
        .unwrap();
    exit_and_stdout(output, arguments)
}

fn exit_and_stdout(output: std::process::Output, arguments: &[&str]) -> (i32, Vec<u8>) {
    assert!(output.status.code().is_some(), "{arguments:?}");
    assert!(output.stderr.is_empty(), "unexpected CLI diagnostic");
    (output.status.code().unwrap(), output.stdout)
}

pub struct Answer {
    pub is_error: bool,
    /// The bytes of `structuredContent` as the server wrote them.
    pub record: Vec<u8>,
    pub text: String,
}
#[derive(Deserialize)]
struct Response<'a> {
    #[serde(borrow)]
    result: Body<'a>,
}
#[derive(Deserialize)]
struct Body<'a> {
    #[serde(borrow, rename = "structuredContent")]
    structured: &'a RawValue,
    content: Vec<Block>,
    #[serde(default, rename = "isError")]
    is_error: bool,
}
#[derive(Deserialize)]
struct Block {
    text: String,
}
/// One server process, newline-delimited JSON-RPC over stdio.
pub fn server(start: &[&str], calls: &[(&str, Value)]) -> Vec<Answer> {
    exchange(start, calls).0
}
pub fn tools_list(start: &[&str]) -> String {
    exchange(start, &[]).1
}
pub fn server_info() -> Value {
    exchange(&[], &[]).2
}
fn exchange(start: &[&str], calls: &[(&str, Value)]) -> (Vec<Answer>, String, Value) {
    let mut child = clean_command(env!("CARGO_BIN_EXE_critx-cert-mcp"))
        .args(start)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut send = |message: Value| {
        input.write_all(message.to_string().as_bytes()).unwrap();
        input.write_all(b"\n").unwrap();
        input.flush().unwrap();
    };
    let mut line = String::new();
    send(
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"parity","version":"1"}}}),
    );
    output.read_line(&mut line).unwrap();
    let mut initialize: Value = serde_json::from_str(&line).unwrap();
    let info = initialize.pointer_mut("/result/serverInfo").unwrap().take();
    send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
    send(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}));
    let mut tools = String::new();
    output.read_line(&mut tools).unwrap();
    let mut answers = Vec::new();
    for (index, (tool, arguments)) in calls.iter().enumerate() {
        send(
            json!({"jsonrpc":"2.0","id":10 + index,"method":"tools/call","params":{"name":tool,"arguments":arguments}}),
        );
        line.clear();
        output.read_line(&mut line).unwrap();
        let response: Response<'_> =
            serde_json::from_str(&line).unwrap_or_else(|error| panic!("{tool}: {error}: {line}"));
        answers.push(Answer {
            is_error: response.result.is_error,
            record: response.result.structured.get().as_bytes().to_vec(),
            text: response.result.content.into_iter().next().unwrap().text,
        });
    }
    drop(send);
    drop(input);
    let exit = child.wait_with_output().unwrap();
    assert!(exit.status.success());
    assert!(exit.stderr.is_empty(), "unexpected MCP diagnostic");
    (answers, tools, info)
}
/// The files of a directory as exact text under their names, with a key prefix.
pub fn artifacts(directory: &Path, files: &[&str], prefix: &str) -> Value {
    files.iter().filter(|file| directory.join(file).is_file())
        .map(|file| json!({"path":format!("{prefix}{file}"),"content":fs::read_to_string(directory.join(file)).unwrap()}))
        .collect()
}
