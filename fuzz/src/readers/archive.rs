pub fn exercise(b: &[u8]) {
    if let Ok(inv) = critx_cert::archive::inspect_archive(b) {
        assert_eq!(inv.raw_archive_bytes, b.len());
        assert!(inv.members.windows(2).all(|p| p[0].path < p[1].path));
    }
}
