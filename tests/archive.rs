#![cfg(feature = "archive")]
#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: synthetic fixtures use fixed keys and expected shapes; unexpected setup or assertion failures must fail the test."
)]
fn tar_file(path: &str, content: &[u8]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(content.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    builder.append_data(&mut header, path, content).unwrap();
    builder.into_inner().unwrap()
}
#[test]
fn inventory_hashes_original_members_without_restoration() {
    let bytes = tar_file("data.txt", b"hello");
    let result = critx_cert::archive::inspect_archive(&bytes).unwrap();
    assert_eq!(
        result.members[0].sha256,
        critx_wire::sha256_digest(b"hello").to_string()
    );
    assert_eq!(result.members[0].bytes, 5);
    let compressed = zstd::encode_all(bytes.as_slice(), 1).unwrap();
    let result2 = critx_cert::archive::inspect_archive(&compressed).unwrap();
    assert_eq!(result2.members[0].sha256, result.members[0].sha256);
    assert_ne!(result2.raw_archive_sha256, result.raw_archive_sha256);
}
#[test]
fn links_never_become_source_reads() {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_size(0);
    header.set_mode(0o777);
    header.set_link_name("/private/evidence").unwrap();
    header.set_cksum();
    builder.append_data(&mut header, "link", &[][..]).unwrap();
    assert_eq!(
        critx_cert::archive::inspect_archive(&builder.into_inner().unwrap())
            .unwrap_err()
            .to_string(),
        "invalid CERT archive at /archive/members/link/entry_type_0x32"
    );
}

#[test]
fn refused_member_names_preserve_bytes_without_terminal_controls() {
    let mut header = tar::Header::new_gnu();
    let name = b"a/~%\x1b\x7f\xff";
    header.as_mut_bytes()[..name.len()].copy_from_slice(name);
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_size(0);
    header.set_cksum();
    let mut builder = tar::Builder::new(Vec::new());
    builder.append(&header, &[][..]).unwrap();
    let error = critx_cert::archive::inspect_archive(&builder.into_inner().unwrap()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid CERT archive at /archive/members/a~1~0%25%1B%7F%FF/entry_type_0x32"
    );
}

#[test]
fn archive_end_markers_cover_the_entire_supplied_container() {
    let empty = vec![0u8; 1024];
    let result = critx_cert::archive::inspect_archive(&empty).unwrap();
    assert!(result.members.is_empty());
    assert_eq!(result.raw_archive_bytes, 1024);
    let mut trailing = tar_file("data.txt", b"hello");
    trailing.extend_from_slice(&[1u8; 512]);
    assert!(critx_cert::archive::inspect_archive(&trailing).is_err());
    let truncated = vec![0u8; 512];
    assert!(critx_cert::archive::inspect_archive(&truncated).is_err());
}

#[test]
fn member_prefix_conflicts_are_not_two_independent_files() {
    for (paths, refused) in [
        (["a", "a-b", "a/c"], "a~1c"),
        (["a/c", "a-b", "a"], "a"),
        (["item", "item.more", "item/nested"], "item~1nested"),
    ] {
        let error = critx_cert::archive::inspect_archive(&tar_paths(paths)).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "invalid CERT archive at /archive/members/{refused}/duplicate_or_conflicting_key"
            )
        );
    }
    assert!(critx_cert::archive::inspect_archive(&tar_paths(["a", "a-b", "a.c"])).is_ok());
}

fn tar_paths(paths: impl IntoIterator<Item = impl AsRef<str>>) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for path in paths {
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o600);
        header.set_cksum();
        builder
            .append_data(&mut header, path.as_ref(), &b"x"[..])
            .unwrap();
    }
    builder.into_inner().unwrap()
}

mod support;
#[test]
fn archive_member_needs_an_expected_binding() {
    use critx_cert::*;
    use support::*;
    for (expected, result) in [
        (None, Outcome::NotChecked),
        (Some(b"hello".as_slice()), Outcome::Pass),
        (Some(b"different".as_slice()), Outcome::Fail),
    ] {
        let mut f = Files::from([("a.tar".into(), tar_file("data.txt", b"hello"))]);
        if let Some(b) = expected {
            f.insert("data.txt".into(), b.to_vec());
        }
        let s = Selection {
            subjects: vec![binding("a.tar", &f["a.tar"], "archive")],
            inventory: Some(seal(&mut f)),
            ..Default::default()
        };
        let e = evaluate(Purpose::Verify, &s, &f).unwrap();
        let row = e
            .obligations
            .iter()
            .find(|o| o.criterion == "member")
            .unwrap();
        assert_eq!((row.outcome, row.required), (result, expected.is_some()));
    }
}

fn verify_archive(bytes: Vec<u8>) -> critx_cert::ExamResult<critx_cert::Examination> {
    use support::*;
    let mut files = Files::from([
        ("a.tar".into(), bytes),
        ("A".into(), b"x".to_vec()),
        ("B".into(), b"x".to_vec()),
    ]);
    let selection = critx_cert::Selection {
        subjects: vec![binding("a.tar", &files["a.tar"], "archive")],
        inventory: Some(seal(&mut files)),
        ..Default::default()
    };
    evaluate(critx_cert::Purpose::Verify, &selection, &files)
}

#[test]
fn every_expected_member_must_be_present_even_in_an_empty_archive() {
    assert!(verify_archive(tar_paths(["B", "A"])).unwrap().complete());
    for (tar, absent) in [
        (tar_paths(["A"]), vec!["B"]),
        (vec![0; 1024], vec!["A", "B"]),
    ] {
        let exam = verify_archive(tar).unwrap();
        assert!(!exam.complete());
        let missing: Vec<_> = exam
            .obligations
            .iter()
            .filter(|row| {
                row.criterion == "member"
                    && row.required
                    && row.outcome == critx_cert::Outcome::Fail
                    && row.reason == "missing_member"
            })
            .map(|row| row.target.as_str())
            .collect();
        assert_eq!(missing, absent);
    }
}

#[test]
fn member_ceiling_is_distinct_from_a_malformed_header() {
    let tar = tar_paths((0..257).map(|i| format!("entry{i}")));
    let refusal = verify_archive(tar).unwrap_err();
    assert_eq!(refusal.code, critx_cert::Code::Limit);
    assert_eq!(
        refusal.pointer,
        "/archive/members/entry256/member_limit_256"
    );
    assert_eq!(
        verify_archive(vec![1; 1024]).unwrap_err().code,
        critx_cert::Code::MalformedInput
    );
}
