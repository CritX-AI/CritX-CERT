pub fn exercise(b: &[u8]) {
    let read = || {
        critx_cert::database::Manifest::parse(b, Default::default())
            .map(|m| format!("{m:?}"))
            .map_err(|e| e.code())
    };
    assert_eq!(read(), read());
}
