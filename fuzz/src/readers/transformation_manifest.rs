pub fn exercise(b: &[u8]) {
    let read = || {
        critx_cert::transformation::Manifest::parse(b, "input.json".as_ref())
            .map(|m| serde_json::to_vec(&m).unwrap())
            .map_err(|e| e.code())
    };
    assert_eq!(read(), read());
}
