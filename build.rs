use std::{env, fs};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=Cargo.lock");
    let lock = fs::read_to_string("Cargo.lock")?;
    for id in [
        "critx-wire",
        "critx-protocol",
        "regen-core",
        "regen-formats",
        "regen-build",
        "regen-db",
    ] {
        let name = format!("name = \"{id}\"");
        let mut packages = lock
            .split("[[package]]")
            .map(|entry| entry.trim_start().lines())
            .filter(|lines| lines.clone().next() == Some(name.as_str()));
        let version = packages
            .next()
            .and_then(|mut lines| lines.nth(1))
            .and_then(|line| line.strip_prefix("version = \"")?.strip_suffix('"'))
            .ok_or_else(|| format!("missing reader {id} in Cargo.lock"))?;
        if packages.next().is_some() {
            return Err(format!("duplicate reader {id} in Cargo.lock").into());
        }
        println!("cargo:rustc-env={id}-version={version}");
    }
    let features: Vec<_> = [
        "archive",
        "db-snapshots",
        "review-graph",
        "transformation-receipts",
    ]
    .into_iter()
    .filter(|f| {
        env::var_os(format!(
            "CARGO_FEATURE_{}",
            f.to_ascii_uppercase().replace('-', "_")
        ))
        .is_some()
    })
    .collect();
    let suffix = if features.is_empty() {
        String::new()
    } else {
        format!("+{}", features.join(","))
    };
    println!("cargo:rustc-env=CERT_READER_FEATURES={suffix}");
    Ok(())
}
