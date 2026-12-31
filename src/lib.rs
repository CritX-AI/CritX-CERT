//! Read-only examination of independently selected original bytes. No result grants authority.
#![cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        reason = "J-TEST: the unit-test executable is not a consumer of every public library entry point."
    )
)]
pub use critx_protocol::{BindingViews, ViewId};
pub use critx_wire::{ArtifactSet, Bytes, Code, Key, Limits, RecordRef, Refusal, SealedArtifact};
pub type ExamResult<T> = Result<T, Refusal>;
mod examination;
mod views;
pub use examination::*;
mod examine;
pub use examine::{Selection, examine};
mod gsn;
pub use gsn::GsnSelection;
pub mod add_bundle;
mod analysis;
pub mod assurance_case;
pub mod assurance_set;
mod attest;
pub mod carrier;
mod coverage;
mod declaration;
mod durable;
mod guidelines;
mod instrumentation_equivalence;
mod junit;
mod kernels;
mod lints;
mod measurement;
mod otr;
pub mod packet;
mod policy;
pub mod promotion;
mod report_policy;
mod requirement_trace;
mod run_compare;
mod sbom;
mod signers;
mod target_measurement;
pub mod tool_report;
mod verification_recipe;
mod workload;
use policy::parse_strict_json;
pub use policy::{CertError, POLICY_SCHEMA};
#[cfg(feature = "archive")]
pub mod archive;
pub mod capabilities;
#[cfg(feature = "cli")]
pub mod cli;
#[cfg(any(feature = "cli", feature = "mcp"))]
mod frontend;
#[cfg(feature = "mcp")]
pub mod mcp;
#[cfg(any(feature = "cli", feature = "mcp"))]
mod output;
#[cfg(feature = "cli")]
mod repeat;
#[cfg(feature = "review-graph")]
pub mod review;
fn sha256_text(bytes: &[u8]) -> String {
    critx_wire::sha256_digest(bytes).to_string()
}
#[must_use]
pub fn raw(r: &RecordRef) -> Bytes {
    Bytes {
        key: r.key.clone(),
        byte_len: r.byte_len,
        sha256: r.sha256.clone(),
    }
}
#[must_use]
pub fn reference(b: &Bytes, format: &str) -> RecordRef {
    RecordRef {
        key: b.key.clone(),
        byte_len: b.byte_len,
        sha256: b.sha256.clone(),
        format: format.into(),
    }
}
#[cfg(test)]
#[test]
fn unpacked_library_binds_original_spellings() -> Result<(), Box<dyn std::error::Error>> {
    let literal = include_bytes!("../tests/fixtures/golden/literal.json");
    let escaped = include_bytes!("../tests/fixtures/golden/escaped.json");
    assert_eq!(literal.len(), escaped.len());
    let bodies = [
        SealedArtifact {
            key: "literal.json",
            bytes: literal,
        },
        SealedArtifact {
            key: "escaped.json",
            bytes: escaped,
        },
    ];
    let set = ArtifactSet::new(&bodies, Limits::default().artifacts)?;
    for (body, other, golden) in [
        (
            &bodies[0],
            escaped,
            include_bytes!("../tests/fixtures/golden/literal.bytes.json"),
        ),
        (
            &bodies[1],
            literal,
            include_bytes!("../tests/fixtures/golden/escaped.bytes.json"),
        ),
    ] {
        let key = Key::parse(body.key)?;
        let binding = Bytes::of(key.clone(), body.bytes);
        assert_eq!(critx_wire::canonical_json_bytes(&binding)?, golden);
        assert_eq!(set.bind_bytes(&binding)?, body.bytes);
        let mismatch = set
            .bind_bytes(&Bytes::of(key, other))
            .err()
            .map(Refusal::from);
        assert_eq!(mismatch.map(|e| e.code), Some(Code::BindingMismatch));
    }
    Ok(())
}

/// Stack of the thread a frontend examines on, in bytes: 8 MiB.
///
/// The fixed-capacity kernels of `critx_wire` keep their tables on the stack
/// (an influence table of 16,384 pairs is 128 KiB, a public edge table about
/// 200 KiB), and an unoptimized build copies them between frames: a packet
/// review needs about 1.5 MiB there. The need is fixed by those capacities,
/// not by the input. A process's main thread has 8 MiB on Linux but 1 MiB on
/// Windows, so the command and the MCP server do not examine on a thread whose
/// size the platform chooses: they use [`on_examination_stack`].
pub const EXAMINATION_STACK_BYTES: usize = 8 * 1024 * 1024;

/// Run `work` on a thread with [`EXAMINATION_STACK_BYTES`] of stack and
/// return its value. A panic of `work` continues in the caller; `Err` means
/// the thread could not be started.
/// # Errors
/// Returns the thread creation error if the examination thread cannot start.
pub fn on_examination_stack<R: Send>(work: impl FnOnce() -> R + Send) -> std::io::Result<R> {
    std::thread::scope(|scope| {
        let worker = std::thread::Builder::new()
            .name("critx-cert-examination".into())
            .stack_size(EXAMINATION_STACK_BYTES)
            .spawn_scoped(scope, work)?;
        match worker.join() {
            Ok(value) => Ok(value),
            Err(panic) => std::panic::resume_unwind(panic),
        }
    })
}

#[cfg(any(feature = "review-graph", feature = "transformation-receipts"))]
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
fn supplied<'a>(
    set: &ArtifactSet<'a>,
    path: &std::path::Path,
    max: usize,
) -> Result<&'a [u8], CertError> {
    let invalid = || CertError::InvalidInput {
        detail: "invalid selected key",
    };
    let key = Key::parse(path.to_str().ok_or_else(invalid)?).map_err(|_| invalid())?;
    let b = set.get(&key).map_err(|_| CertError::SourceRead {
        detail: "missing selected body",
    })?;
    if b.len() > max {
        return Err(CertError::BoundExceeded {
            detail: "selected body",
        });
    }
    Ok(b)
}
#[cfg(test)]
mod examination_stack_tests {
    /// The work gets its own stack, beyond the 2 MiB of a spawned thread's
    /// default and the 1 MiB of a Windows main thread; its panic continues.
    #[test]
    #[expect(
        clippy::large_stack_arrays,
        clippy::indexing_slicing,
        clippy::panic,
        reason = "J-TEST: the fixed nonempty array exercises the allocated stack, and the panic tests unwind propagation."
    )]
    fn work_runs_on_the_examination_stack_and_its_panic_continues() {
        let last = super::on_examination_stack(|| {
            let table = [7_u8; 3 * 1024 * 1024];
            std::hint::black_box(&table)[table.len() - 1]
        });
        assert_eq!(last.ok(), Some(7));
        let panicked = std::panic::catch_unwind(|| {
            super::on_examination_stack(|| -> u8 { panic!("examined") })
        });
        assert!(panicked.is_err());
    }
}

#[cfg(feature = "db-snapshots")]
pub mod database;
#[cfg(feature = "transformation-receipts")]
pub mod transformation;
#[cfg(any(feature = "db-snapshots", feature = "transformation-receipts"))]
fn check_keys<K: AsRef<str>>(keys: &std::collections::BTreeSet<K>) -> ExamResult<()> {
    let v: Vec<_> = keys
        .iter()
        .map(|k| SealedArtifact {
            key: k.as_ref(),
            bytes: &[],
        })
        .collect();
    ArtifactSet::new(&v, Limits::default().artifacts)?;
    Ok(())
}
