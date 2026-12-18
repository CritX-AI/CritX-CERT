#[test]
fn recorded_proof_sources_match_this_checkout() {
    let record = include_str!("../proofs/results.md");
    macro_rules! input {
        ($path:literal) => {
            (
                concat!("- `", $path, "`:"),
                include_bytes!(concat!("../", $path)).as_slice(),
                1,
            )
        };
    }
    for (prefix, bytes, count) in [
        (
            "| `attest::",
            include_bytes!("../src/attest.rs").as_slice(),
            14,
        ),
        (
            "| `kernels::",
            include_bytes!("../src/kernels.rs").as_slice(),
            5,
        ),
        (
            "| `promotion::",
            include_bytes!("../src/promotion.rs").as_slice(),
            7,
        ),
        input!("proofs/kani/lib.rs"),
        input!("proofs/kani/Cargo.toml"),
        input!("proofs/kani/Cargo.lock"),
        input!("proofs/proof-tools.toml"),
        input!("proofs/lean/CertKernels.lean"),
        input!("proofs/lean/lean-toolchain"),
    ] {
        let digest = critx_wire::sha256_digest(bytes);
        let hex = digest.as_str().trim_start_matches("sha256:");
        let mut matched = 0;
        for row in record.lines().filter(|r| r.starts_with(prefix)) {
            assert_eq!(row.split('`').rev().nth(1), Some(hex), "{row}");
            matched += 1;
        }
        assert_eq!(matched, count, "missing or extra proof rows for {prefix}");
    }
}
