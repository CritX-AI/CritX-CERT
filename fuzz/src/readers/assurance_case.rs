pub fn exercise(b: &[u8]) {
    let read = || {
        serde_json::to_vec(&critx_cert::assurance_case::examine(
            "case.json",
            b,
            &|_| None,
        ))
        .unwrap()
    };
    assert_eq!(read(), read());
}
