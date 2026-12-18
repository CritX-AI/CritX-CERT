use critx_cert::{
    ArtifactSet, BindingViews, Bytes, Key, Limits, Purpose, SealedArtifact, Selection, ViewId,
    examine, reference,
};

pub fn exercise(body: &[u8]) {
    let limits = Limits::default();
    let bytes = Bytes::of(Key::parse("product").unwrap(), body);
    for reader in [
        "regen.transformation-metrics/2",
        "regen.transformation-metrics-set/2",
        "regen.element-trace/2",
    ] {
        let selection = Selection {
            subjects: vec![reference(&bytes, reader)],
            ..Default::default()
        };
        let read = || {
            let set = ArtifactSet::new(
                &[SealedArtifact {
                    key: "product",
                    bytes: body,
                }],
                limits.artifacts,
            )?;
            let mut views = BindingViews::default();
            views.sets.insert(ViewId::Delivery, set);
            examine(Purpose::Report, &selection, views, &limits).and_then(|e| e.canonical_bytes())
        };
        assert_eq!(read(), read());
    }
}
