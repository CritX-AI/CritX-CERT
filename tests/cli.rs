#![cfg(feature = "cli")]
#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
mod support;
#[cfg(unix)]
use std::path::Path;
use std::process::Command;
#[test]
fn audit_and_refusals_write_only_stdout() {
    let exe = env!("CARGO_BIN_EXE_critx-cert");
    let run = |args: &[&str]| Command::new(exe).args(args).output().unwrap();
    let o = run(&["audit", "tests/fixtures/empty/inventory.json"]);
    assert!(o.status.success());
    assert_eq!(o.stderr.as_slice(), b"");
    assert_eq!(o.stdout, support::empty_golden());
    let refusal = |o: std::process::Output, pointer: &str| {
        assert_eq!(o.status.code(), Some(2));
        assert_eq!(o.stderr.as_slice(), b"");
        assert!(o.stdout.len() < 256);
        assert!(!String::from_utf8_lossy(&o.stdout).contains("PRIVATE"));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap()["pointer"],
            pointer
        );
        assert!(
            serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap()["next"].is_string()
        );
    };
    for (args, pointer) in [
        (&[][..], "/arguments/subcommand"),
        (&["job", "control"][..], "/arguments/subcommand"),
        (&["audit", "--execute=/local/path"], "/arguments/unexpected"),
        (
            &["audit", "--token=PRIVATE\n\u{1b}[2J"],
            "/arguments/unexpected",
        ),
        (&["audit", "input", "/local/path"], "/arguments/unexpected"),
        (&["audit"], "/arguments/entry"),
        (&["audit", "--as-of", "/local/path"], "/arguments/as-of"),
        (&["audit", "../unknown"], "/path"),
    ] {
        refusal(run(args), pointer);
    }
    #[cfg(unix)]
    {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        let o = Command::new(exe)
            .arg("audit")
            .arg(OsStr::from_bytes(b"\xff"))
            .output()
            .unwrap();
        refusal(o, "/arguments/unexpected");
    }
}
#[test]
fn information_and_records_require_a_writable_stdout() {
    let exe = env!("CARGO_BIN_EXE_critx-cert");
    for (flag, expected) in [
        ("--help", "audit"),
        ("--version", env!("CARGO_PKG_VERSION")),
    ] {
        let o = Command::new(exe).arg(flag).output().unwrap();
        assert!(o.status.success());
        assert_eq!(o.stderr.as_slice(), b"");
        assert!(String::from_utf8(o.stdout).unwrap().contains(expected));
    }
    for args in [
        &["--help"][..],
        &["--version"],
        &["capabilities"],
        &["audit", "tests/fixtures/empty/inventory.json"],
        &[
            "assurance-case-check",
            "case.json",
            "--input",
            "examples/assurance-case/inventory.json",
        ],
        &["audit", "--token=PRIVATE"],
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let o = Command::new(exe)
            .args(args)
            .stdout(writer)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(2));
        let error = String::from_utf8(o.stderr).unwrap();
        assert!(error.contains("stdout") && error.contains("discard"));
        assert_eq!(error.lines().count(), 1);
        assert!(!error.contains("PRIVATE"));
    }
}

#[cfg(unix)]
#[test]
fn operator_directory_can_be_a_link() {
    use std::os::unix::fs::symlink;
    let d = std::env::temp_dir().join(format!("cert-link-{}", std::process::id()));
    std::fs::create_dir(&d).unwrap();
    symlink(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/empty"),
        d.join("data"),
    )
    .unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_critx-cert"))
        .current_dir(&d)
        .args(["audit", "data/inventory.json"])
        .output()
        .unwrap();
    std::fs::remove_dir_all(d).unwrap();
    assert!(o.status.success());
    assert_eq!(o.stdout, support::empty_golden());
}

#[test]
fn presentations_cite_the_same_record_and_keep_refusals_json() {
    let run = |file: &str, format: &str| {
        Command::new(env!("CARGO_BIN_EXE_critx-cert"))
            .args(["audit", file, "--format", format])
            .output()
            .unwrap()
    };
    let file = "tests/fixtures/empty/inventory.json";
    let digest = critx_wire::sha256_digest(&run(file, "json").stdout).to_string();
    for format in ["text", "junit"] {
        assert!(
            String::from_utf8(run(file, format).stdout)
                .unwrap()
                .contains(&digest)
        );
        let err = run("absent", format);
        assert_eq!(err.status.code(), Some(2));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&err.stdout).unwrap()["code"],
            "missing_artifact"
        );
    }
}

#[test]
fn direct_discovery_and_google_test_exit_codes() {
    let dir = support::Scratch::new("junit");
    std::fs::write(dir.0.join("list.json"),br#"{"format":"critx.test-discovery/1","producer":"ctest","suites":[{"suite":"s","status":"listed","cases":[{"classname":"c","name":"n","ignored":false}]}]}"#).unwrap();
    for (attr, expected) in [
        ("time='0.01'", 0),
        ("status='notrun' result='suppressed'", 1),
        ("status='run' result='completed'", 0),
    ] {
        std::fs::write(
            dir.0.join("report.xml"),
            format!("<testsuite name='s'><testcase classname='c' name='n' {attr}/></testsuite>"),
        )
        .unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_critx-cert"))
            .current_dir(&dir.0)
            .args([
                "test",
                "report.xml",
                "--reader",
                "junit",
                "--discovery",
                "list.json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            o.status.code(),
            Some(expected),
            "{}",
            String::from_utf8_lossy(&o.stdout)
        );
    }
}
