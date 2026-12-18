/// Admit a packet whose every file verified.
pub fn admit(verified: &[bool]) -> bool {
    verified.iter().all(|file| *file)
}
