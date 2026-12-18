pub fn exercise(b: &[u8]) {
    if let Ok(e) = critx_cert::Examination::decode(b, &Default::default()) {
        let canonical = e.canonical_bytes().unwrap();
        assert_eq!(
            critx_cert::Examination::decode(&canonical, &Default::default())
                .unwrap()
                .canonical_bytes()
                .unwrap(),
            canonical
        );
    }
}
