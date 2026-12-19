//! By-path lookup with a post-open identity check (stable Windows std has no openat).
use std::{io, path::Path};

#[derive(Clone, Copy)]
struct Component {
    volume: u64,
    index: u64,
    directory: bool,
    surrogate: bool,
}

impl Component {
    fn check(self, opened: Self) -> io::Result<()> {
        if self.surrogate
            || opened.surrogate
            || self.directory != opened.directory
            || (self.volume, self.index) != (opened.volume, opened.index)
        {
            Err(io::ErrorKind::InvalidInput.into())
        } else {
            Ok(())
        }
    }
}

fn walk<H>(
    root_path: &Path,
    root: &H,
    key: &str,
    mut open: impl FnMut(&Path, bool) -> io::Result<H>,
    mut recheck: impl FnMut(&H, &Path) -> io::Result<()>,
) -> io::Result<H> {
    let mut path = root_path.to_owned();
    let mut parents = Vec::new();
    let mut parts = key.split('/').peekable();
    while let Some(part) = parts.next() {
        path.push(part);
        let directory = parts.peek().is_some();
        let file = open(&path, directory)?;
        if directory {
            parents.push(file);
        } else {
            // Recheck every held name once, after the last open and before the read.
            // A persistent replacement is detected, not a hostile swap and swap-back
            // between observations. A rename cannot redirect the selected handle.
            let held = std::iter::once(root)
                .chain(&parents)
                .chain(std::iter::once(&file));
            for (handle, name) in held.rev().zip(path.ancestors()) {
                recheck(handle, name)?;
            }
            return Ok(file);
        }
    }
    Err(io::ErrorKind::InvalidInput.into())
}

#[cfg(windows)]
mod native {
    use super::Component;
    use std::{fs::File, io, os::windows::fs::OpenOptionsExt, path::Path};

    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const READ_ATTRIBUTES: u32 = 0x80;
    // FILE_EXECUTE bit: makes the root's share mode prevent rename and deletion.
    const TRAVERSE: u32 = 0x20;
    const SHARE_READ_WRITE: u32 = 3;
    const SHARE_DELETE: u32 = 4;

    fn component(file: &File) -> io::Result<Component> {
        let info = winapi_util::file::information(file)?;
        let kind = file.metadata()?.file_type();
        Ok(Component {
            volume: info.volume_serial_number(),
            index: info.file_index(),
            directory: kind.is_dir(),
            surrogate: kind.is_symlink(),
        })
    }

    fn inspect(path: &Path) -> io::Result<File> {
        File::options()
            .access_mode(READ_ATTRIBUTES)
            .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
            .open(path)
    }

    fn open(path: &Path, directory: bool, share: u32) -> io::Result<File> {
        let probe = inspect(path)?;
        let expected = component(&probe)?;
        if expected.surrogate || expected.directory != directory {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // Omit OPEN_REPARSE_POINT here: a non-surrogate file or directory needs its filter.
        let mut options = File::options();
        if directory {
            options.access_mode(TRAVERSE | READ_ATTRIBUTES);
        } else {
            options.read(true);
        }
        let file = options
            .share_mode(share)
            .custom_flags(BACKUP_SEMANTICS)
            .open(path)?;
        expected.check(component(&file)?)?;
        Ok(file)
    }

    pub(crate) fn open_root(path: &Path) -> io::Result<File> {
        open(path, true, SHARE_READ_WRITE)
    }

    pub(crate) fn open_file(root_path: &Path, root: &File, key: &str) -> io::Result<File> {
        super::walk(
            root_path,
            root,
            key,
            |path, directory| open(path, directory, SHARE_READ_WRITE | SHARE_DELETE),
            |handle, name| component(handle)?.check(component(&inspect(name)?)?),
        )
    }
}

#[cfg(windows)]
pub(super) use native::{open_file, open_root};

#[cfg(test)]
mod tests {
    use super::Component;

    #[test]
    fn traversal_rechecks_each_name_once_after_the_leaf_open() -> std::io::Result<()> {
        use std::path::Path;
        let root = Path::new("root");
        for depth in [1, 2, 8, 64] {
            let key = vec!["x"; depth].join("/");
            let mut opens = 0;
            let mut checks = 0;
            let leaf_open = std::cell::Cell::new(false);
            super::walk(
                root,
                &root.to_owned(),
                &key,
                |path, directory| {
                    opens += 1;
                    leaf_open.set(!directory);
                    Ok(path.to_owned())
                },
                |handle, name| {
                    assert!(leaf_open.get());
                    assert_eq!(handle, name);
                    checks += 1;
                    Ok(())
                },
            )?;
            // Each forward step opens a probe and a handle; each recheck opens one probe.
            assert_eq!((opens, checks), (depth, depth + 1));
        }
        Ok(())
    }

    #[test]
    fn recheck_requires_same_non_surrogate_object() {
        let held = Component {
            volume: 1,
            index: 2,
            directory: true,
            surrogate: false,
        };
        assert!(held.check(held).is_ok());
        for other in [
            Component { volume: 2, ..held },
            Component { index: 1, ..held },
            Component {
                surrogate: true,
                ..held
            },
            Component {
                directory: false,
                ..held
            },
        ] {
            assert!(held.check(other).is_err());
            assert!(other.check(held).is_err());
        }
    }
}
