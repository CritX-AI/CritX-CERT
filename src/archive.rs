//! Bounded tar/zstd inventory. No member is restored or executed.
use crate::CertError;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Cursor, Read},
};
#[derive(Debug, Serialize)]
pub struct Member {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}
#[derive(Debug, Serialize)]
pub struct Inventory {
    pub format: &'static str,
    pub raw_archive_sha256: String,
    pub raw_archive_bytes: usize,
    pub members: Vec<Member>,
    pub uncompressed_bytes: usize,
    pub authority: &'static str,
}
fn invalid(reason: &str) -> CertError {
    CertError::Archive {
        pointer: format!("/archive/{reason}"),
    }
}
fn member(name: &[u8], reason: &str) -> CertError {
    CertError::Archive {
        pointer: member_pointer(name, reason),
    }
}
fn member_pointer(name: &[u8], reason: &str) -> String {
    use std::fmt::Write;
    let mut pointer = String::from("/archive/members/");
    for &byte in name {
        match byte {
            b'~' => pointer.push_str("~0"),
            b'/' => pointer.push_str("~1"),
            b' '..=b'~' if byte != b'%' => pointer.push(char::from(byte)),
            _ => {
                let _ = write!(pointer, "%{byte:02X}");
            }
        }
    }
    pointer.push('/');
    pointer.push_str(reason);
    pointer
}
fn conflicts<T>(members: &BTreeMap<String, T>, name: &str) -> bool {
    // Siblings such as a-b can sort between a and a/c. Search for the
    // first possible descendant and probe each complete ancestor.
    let prefix = format!("{name}/");
    members.contains_key(name)
        || name
            .match_indices('/')
            .any(|(i, _)| members.contains_key(name.split_at(i).0))
        || members
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(key, _)| key.starts_with(&prefix))
}

/// # Errors
/// Returns an error for malformed archives, invalid member keys and exceeded size or member limits.
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
pub fn inspect_archive(bytes: &[u8]) -> Result<Inventory, CertError> {
    if bytes.len() > 64 * 1024 * 1024 {
        return Err(CertError::ArchiveLimit {
            pointer: "/archive/raw_bytes_limit_67108864".into(),
        });
    }
    let decoded = decoded_tar(bytes)?;
    let tar_bytes = decoded.as_deref().unwrap_or(bytes);
    let mut archive = tar::Archive::new(Cursor::new(tar_bytes));
    let entries = archive
        .entries()
        .map_err(|_| invalid("tar_header"))?
        .raw(true);
    let mut members: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut aggregate = 0u64;
    let mut buffer = [0u8; 8192];
    for entry in entries {
        let mut entry = entry.map_err(|_| invalid("tar_header"))?;
        let raw_name = entry.path_bytes();
        let limit = |reason| CertError::ArchiveLimit {
            pointer: member_pointer(&raw_name, reason),
        };
        if members.len() >= 256 {
            return Err(limit("member_limit_256"));
        }
        if !entry.header().entry_type().is_file() {
            return Err(member(
                &raw_name,
                &format!("entry_type_0x{:02x}", entry.header().entry_type().as_byte()),
            ));
        }
        let name = std::str::from_utf8(&raw_name)
            .map_err(|_| member(&raw_name, "utf8"))?
            .to_owned();
        critx_wire::Key::parse(&name)
            .and_then(|key| key.check_destination())
            .map_err(|_| member(&raw_name, "destination_key"))?;
        if conflicts(&members, &name) {
            return Err(member(&raw_name, "duplicate_or_conflicting_key"));
        }
        let size = entry.size();
        let at = |reason: &str| member(name.as_bytes(), reason);
        if size > 8 * 1024 * 1024 {
            return Err(limit("member_bytes_limit_8388608"));
        }
        aggregate += size;
        if aggregate > 64 * 1024 * 1024 {
            return Err(limit("total_bytes_limit_67108864"));
        }
        let mut hasher = Sha256::new();
        let mut observed = 0u64;
        loop {
            let amount = entry.read(&mut buffer).map_err(|_| at("body"))?;
            if amount == 0 {
                break;
            }
            observed += amount as u64;
            if observed > size {
                return Err(at("declared_size"));
            }
            hasher.update(buffer.get(..amount).ok_or_else(|| at("body"))?);
        }
        if observed != size {
            return Err(at("declared_size"));
        }
        members.insert(name, (size, format!("sha256:{:x}", hasher.finalize())));
    }
    let consumed =
        usize::try_from(archive.into_inner().position()).map_err(|_| invalid("end_markers"))?;
    if tar_bytes.len() % 512 != 0
        || consumed.saturating_add(512) > tar_bytes.len()
        || tar_bytes
            .get(consumed..)
            .ok_or_else(|| invalid("end_markers"))?
            .iter()
            .any(|byte| *byte != 0)
    {
        return Err(invalid("end_markers"));
    }
    let members = members
        .into_iter()
        .map(|(path, (bytes, sha256))| Member {
            path,
            bytes,
            sha256,
        })
        .collect();
    Ok(Inventory {
        format: "critx-cert-archive-inventory/1",
        raw_archive_sha256: crate::sha256_text(bytes),
        raw_archive_bytes: bytes.len(),
        members,
        uncompressed_bytes: tar_bytes.len(),
        authority: "not_established",
    })
}

#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: report the failed archive encoding rather than provider messages."
)]
fn decoded_tar(bytes: &[u8]) -> Result<Option<Vec<u8>>, CertError> {
    let mut decoded = Vec::new();
    if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        zstd::stream::read::Decoder::new(Cursor::new(bytes))
            .map_err(|_| invalid("zstd"))?
            .take(64 * 1024 * 1024 + 1)
            .read_to_end(&mut decoded)
            .map_err(|_| invalid("zstd"))?;
        if decoded.len() > 64 * 1024 * 1024 {
            return Err(CertError::ArchiveLimit {
                pointer: "/archive/decoded_bytes_limit_67108864".into(),
            });
        }
        Ok(Some(decoded))
    } else {
        Ok(None)
    }
}
