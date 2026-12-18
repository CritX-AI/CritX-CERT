//! Process output only. Never append a diagnostic to a partial record.
use std::io::{self, Write};

pub(crate) fn error(program: &str, message: impl std::fmt::Display) -> u8 {
    // Reporting a failure must not panic if the diagnostic channel is closed too.
    let _ = writeln!(io::stderr().lock(), "{program}: error: {message}");
    2
}

pub(crate) fn deliver(program: &str, status: u8, bytes: &[u8]) -> u8 {
    let mut out = io::stdout().lock();
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Ok(()) => status,
        Err(e) => error(
            program,
            format_args!(
                "cannot write stdout ({}); discard partial output and check the destination or pipe reader",
                e.kind()
            ),
        ),
    }
}
