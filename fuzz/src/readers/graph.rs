pub fn exercise(b: &[u8]) {
    cert_fuzz::graph(b);
    super::add_bundle::graph(b);
}
