pub fn exercise(b: &[u8]) {
    if let Ok(rows) = critx_wire::read_inventory(b, &Default::default()) {
        let canonical = critx_wire::inventory_bytes(&rows, &Default::default()).unwrap();
        assert_eq!(
            critx_wire::read_inventory(&canonical, &Default::default()).unwrap(),
            rows
        );
    }
}
