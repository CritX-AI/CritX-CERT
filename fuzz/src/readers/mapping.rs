pub fn exercise(b: &[u8]) {
    cert_fuzz::report(
        "sarif@2.1.0",
        include_bytes!("../../corpus/mapped_json/seed"),
        Some(b),
    )
}
