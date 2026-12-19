//! Materialize synthetic demonstration inputs in a new directory. Not a product command.
#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
#[path = "../tests/support/scenarios.rs"]
#[expect(
    dead_code,
    reason = "J-TEST: this target uses only part of the shared scenario builder."
)]
mod scenarios;
#[path = "../tests/support/mod.rs"]
mod support;
use std::path::Path;
fn save(root: &Path, f: support::Files) -> std::io::Result<()> {
    for (k, b) in f {
        let p = root.join(k);
        std::fs::create_dir_all(p.parent().unwrap())?;
        std::fs::write(p, b)?;
    }
    Ok(())
}
fn main() -> std::io::Result<()> {
    let root = std::path::PathBuf::from(std::env::args_os().nth(1).expect("new fixture directory"));
    std::fs::create_dir(&root)?;
    save(&root.join("audit"), scenarios::audit())?;
    save(&root.join("packet"), scenarios::review_packet(true).0)?;
    for (n, f, w, c, s, r) in [
        ("fix", true, false, false, false, false),
        ("substitution", true, true, false, false, false),
        ("current", false, false, true, false, false),
        ("reversed", false, false, true, false, true),
        ("stale", false, false, true, true, false),
    ] {
        save(&root.join(n), scenarios::reviews(f, w, c, s, r))?;
    }
    for (n, old, omit, fix) in [
        ("good", false, false, false),
        ("missing", false, true, false),
        ("historical", true, false, false),
        ("changed", false, false, true),
    ] {
        let life = scenarios::Life::new(old, omit, fix);
        let dir = root.join(n);
        save(&dir.join("delivery"), life.delivery)?;
        save(&dir.join("baseline"), life.baseline)?;
        save(&dir.join("inputs"), life.initial)?;
        for (k, f) in life.attempts {
            save(&dir.join(k), f)?;
        }
    }
    Ok(())
}
