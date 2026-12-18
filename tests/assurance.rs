#![expect(
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
use critx_cert::*;
#[test]
fn portable_keys_and_prefixes() {
    for p in ["/abs", "dir/../abs", "./key", "a\u{7f}b"] {
        assert!(Key::parse(p).is_err());
    }
    for p in ["NUL.txt", "named.", "LONGFI~1.json"] {
        assert!(Key::parse(p).unwrap().check_destination().is_err());
    }
    for keys in [["a", "a/b"], ["A", "a"]] {
        let f = keys.map(|key| SealedArtifact { key, bytes: b"" });
        assert!(ArtifactSet::new(&f, critx_wire::ArtifactLimits::default()).is_err());
    }
}
