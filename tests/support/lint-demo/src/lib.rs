pub fn observed(b: bool) -> bool {
    if b { true } else { false }
}

pub fn fixed(b: bool) -> bool { b }

#[expect(clippy::needless_bool)]
pub fn suppressed(b: bool) -> bool {
    if b { true } else { false }
}
