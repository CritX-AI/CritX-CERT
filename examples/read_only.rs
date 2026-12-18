//! Empty but explicitly selected inventory: audit bytes, not content validity.
use critx_cert::{
    ArtifactSet, BindingViews, Bytes, ExamResult, Key, Limits, Purpose, SealedArtifact, Selection,
    ViewId, examine, on_examination_stack, reference,
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    on_examination_stack(audit)??;
    Ok(())
}

fn audit() -> ExamResult<()> {
    let bytes = critx_wire::inventory_bytes(&[], &Limits::default())?;
    let key = Key::parse("inventory.json")?;
    let selection = Selection {
        inventory: Some(reference(
            &Bytes::of(key.clone(), &bytes),
            critx_wire::INVENTORY_FORMAT,
        )),
        ..Default::default()
    };
    let set = ArtifactSet::new(
        &[SealedArtifact {
            key: key.as_str(),
            bytes: &bytes,
        }],
        critx_wire::ArtifactLimits::default(),
    )?;
    let mut views = BindingViews::default();
    views.sets.insert(ViewId::Delivery, set);
    let result = examine(Purpose::Audit, &selection, views, &Limits::default())?;
    assert!(result.complete());
    Ok(())
}
