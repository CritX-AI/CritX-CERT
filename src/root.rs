//! A directory selected by the operator, not by an artifact key.
use crate::{Code, ExamResult, Key, Refusal};
use std::{fs::File, io, path::Path};

#[cfg(any(windows, test))]
#[path = "root_windows.rs"]
mod windows;

#[derive(Debug)]
pub(crate) struct Root {
    #[cfg(any(windows, test))]
    pub(crate) path: std::path::PathBuf,
    dir: File,
}

#[cfg(unix)]
fn directory_flags() -> rustix::fs::OFlags {
    use rustix::fs::OFlags;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let access = OFlags::PATH;
    #[cfg(any(target_vendor = "apple", target_os = "freebsd", target_os = "netbsd"))]
    let access = OFlags::from_bits_retain(libc::O_SEARCH.cast_unsigned());
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd"
    )))]
    let access = OFlags::RDONLY;
    access | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW
}
impl Root {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let path = path.canonicalize()?;
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, open, openat};
            let flags = directory_flags();
            let mut dir = open("/", flags, Mode::empty())?;
            for part in path.components() {
                if let std::path::Component::Normal(p) = part {
                    dir = openat(&dir, p, flags, Mode::empty())?;
                }
            }
            Ok(Self {
                #[cfg(test)]
                path,
                dir: dir.into(),
            })
        }
        #[cfg(windows)]
        {
            let dir = windows::open_root(&path)?;
            Ok(Self { path, dir })
        }
    }
    #[cfg(unix)]
    fn file(&self, key: &str) -> io::Result<File> {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};
        let mut dir = None;
        let mut parts = key.split('/').peekable();
        while let Some(part) = parts.next() {
            let parent = dir.as_ref().unwrap_or(&self.dir);
            if parts.peek().is_none() {
                let stat = statat(parent, part, AtFlags::SYMLINK_NOFOLLOW)?;
                if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                let flags = OFlags::RDONLY
                    | OFlags::NOFOLLOW
                    | OFlags::CLOEXEC
                    | OFlags::NOCTTY
                    | OFlags::NONBLOCK;
                return Ok(openat(parent, part, flags, Mode::empty())?.into());
            }
            dir = Some(openat(parent, part, directory_flags(), Mode::empty())?.into());
        }
        Err(io::ErrorKind::InvalidInput.into())
    }
    #[cfg(windows)]
    fn file(&self, key: &str) -> io::Result<File> {
        windows::open_file(&self.path, &self.dir, key)
    }
}
impl super::Source for Root {
    fn read_file(&self, path: &str, max: u64) -> ExamResult<Option<super::InputFile>> {
        use io::Read;
        let key = Key::parse(path)?;
        key.check_destination()?;
        let file = match self.file(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Refusal::new(Code::MalformedInput, Some(key), "/path")),
        };
        let missing =
            |_: io::Error| Refusal::new(Code::MissingArtifact, Some(key.clone()), "/file");
        let meta = file.metadata().map_err(missing)?;
        if !meta.is_file() {
            return Err(Refusal::new(Code::MalformedInput, Some(key), "/path"));
        }
        if meta.len() > max {
            return Err(Refusal::new(Code::Limit, Some(key), "/file"));
        }
        let mut buf = Vec::new();
        file.take(max.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(missing)?;
        if buf.len() as u64 > max {
            return Err(Refusal::new(Code::Limit, Some(key), "/file"));
        }
        Ok(Some(super::InputFile {
            bytes: buf,
            #[cfg(all(unix, feature = "cli"))]
            owner_executable: {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o100 != 0
            },
        }))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::{super::Source, Root};
    use std::{fs, os::unix::fs::symlink, path::Path};
    #[test]
    fn reads_stay_at_open_directory() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("cert-open-root-{}", std::process::id()));
        fs::create_dir(&tmp)?;
        let named = tmp.join("named");
        let real = tmp.join("real");
        let moved = tmp.join("moved");
        fs::create_dir(&real)?;
        fs::write(real.join("body"), b"original")?;
        symlink(&real, &named)?;
        let root = Root::open(&named)?;
        assert_eq!(root.path, real.canonicalize()?);
        symlink("body", real.join("link"))?;
        assert!(root.read("link", 64).is_err());
        fs::rename(&real, &moved)?;
        symlink(&tmp, &real)?;
        fs::write(tmp.join("body"), b"replacement")?;
        assert_eq!(root.read("body", 64)?.as_deref(), Some(&b"original"[..]));
        fs::remove_dir_all(tmp)?;
        Ok(())
    }

    #[test]
    fn search_only_directories_and_non_regular_leaves() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::env::temp_dir().join(format!("cert-search-{}", std::process::id()));
        let inner = tmp.join("inner");
        fs::create_dir_all(&inner)?;
        fs::write(inner.join("body"), b"body")?;
        assert!(
            std::process::Command::new("mkfifo")
                .arg(tmp.join("pipe"))
                .status()?
                .success()
        );
        for dir in [&tmp, &inner] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o111))?;
        }
        let root = Root::open(&tmp)?;
        let body = root.read("inner/body", 4);
        for dir in [&tmp, &inner] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        assert_eq!(body?.as_deref(), Some(b"body".as_slice()));
        let devices = Root::open(Path::new("/dev"))?;
        for (root, key) in [(&root, "pipe"), (&root, "inner"), (&devices, "null")] {
            let err = root.read(key, 0).err().ok_or("non-regular leaf accepted")?;
            assert_eq!(err.code, crate::Code::MalformedInput);
            assert_eq!(err.pointer, "/path");
        }
        fs::remove_dir_all(tmp)?;
        Ok(())
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::{super::Source, Root};
    use std::{
        fs,
        os::windows::fs::MetadataExt,
        path::{Path, PathBuf},
        process::{Command, Output},
    };

    fn system_directory() -> Result<PathBuf, String> {
        // The safe Windows bindings don't expose GetSystemDirectoryW.
        let root = PathBuf::from(std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?);
        if !root.is_absolute() {
            return Err(format!("SystemRoot is not absolute: {}", root.display()));
        }
        Ok(root.join("System32"))
    }

    fn powershell(system: &Path) -> PathBuf {
        system.join(r"WindowsPowerShell\v1.0\powershell.exe")
    }

    #[test]
    fn junctions_are_operator_locators_not_artifact_keys() -> Result<(), Box<dyn std::error::Error>>
    {
        let cmd = system_directory()
            .map_err(|error| format!("Junction precondition: {error}"))?
            .join("cmd.exe");
        let tmp = std::env::temp_dir().join(format!("cert-root-junction-{}", std::process::id()));
        fs::create_dir(&tmp)?;
        fs::create_dir(tmp.join("real"))?;
        fs::create_dir(tmp.join("other"))?;
        fs::write(tmp.join("real/body"), b"original")?;
        for (link, target) in [("named", "real"), (r"real\link", "other")] {
            let output = Command::new(&cmd)
                .args(["/d", "/c", "mklink", "/J", link, target])
                .current_dir(&tmp)
                .output();
            assert!(
                output.as_ref().is_ok_and(|output| output.status.success()),
                "Junction precondition: mklink /J {link} {target} in {}\n{}",
                tmp.display(),
                command_report(&cmd, &output)
            );
        }
        let root = Root::open(&tmp.join("named"))?;
        assert_eq!(root.path, tmp.join("real").canonicalize()?);
        assert_eq!(
            root.read("body", 64)?.as_deref(),
            Some(b"original".as_slice())
        );
        assert!(root.read("link/body", 64).is_err());
        assert!(fs::rename(tmp.join("real"), tmp.join("moved")).is_err());
        let moved_parent = tmp.with_extension("moved");
        assert!(fs::rename(&tmp, &moved_parent).is_err());
        // Neither the selected directory nor its parent loses ordinary write/rename access.
        for dir in [tmp.clone(), tmp.join("real")] {
            use std::os::windows::fs::OpenOptionsExt;
            let _writer = fs::File::options()
                .access_mode(0x2) // FILE_ADD_FILE on a directory
                .custom_flags(0x0200_0000)
                .open(&dir)?;
            fs::write(dir.join("new"), b"written")?;
            fs::write(dir.join("saved"), b"old")?;
            fs::rename(dir.join("new"), dir.join("saved"))?;
        }
        drop(root);
        fs::rename(&tmp, &moved_parent)?;
        fs::rename(&moved_parent, &tmp)?;
        fs::remove_dir(tmp.join("named"))?;
        fs::remove_dir(tmp.join("real/link"))?;
        fs::remove_dir_all(tmp)?;
        Ok(())
    }

    #[test]
    fn wof_compressed_file_reads_through_filter() -> Result<(), Box<dyn std::error::Error>> {
        let system =
            system_directory().map_err(|error| format!("WOF LZX precondition: {error}"))?;
        let compact_exe = system.join("compact.exe");
        // LZX uses 32 KiB chunks. A MiB of repeated data saves many clusters even after overhead.
        let tmp = std::env::temp_dir().join(format!("cert-wof-{}", std::process::id()));
        fs::create_dir(&tmp)?;
        let body = b"compressed bytes".repeat(65_536);
        let path = tmp.join("body");
        fs::write(&path, &body)?;
        let compact = Command::new(&compact_exe)
            .args(["/c", "/exe:lzx", "/f", "body"])
            .current_dir(&tmp)
            .output();
        let meta = fs::symlink_metadata(&path);
        let diagnostics = || {
            format!(
                "/c /exe:lzx /f body\n{}\n{}",
                command_report(&compact_exe, &compact),
                file_report(&meta, body.len())
            )
        };
        assert!(
            compact.as_ref().is_ok_and(|output| output.status.success()),
            "WOF LZX precondition: compression command failed\n{}",
            diagnostics()
        );
        // WOF can hide its reparse attribute from ordinary metadata; query the backing itself.
        let host = powershell(&system);
        let probe = fixture_api(
            &host,
            &tmp,
            "[Fixture]::CheckLzx((Join-Path $PWD.Path 'body'))",
        );
        assert!(
            probe.as_ref().is_ok_and(|output| output.status.success()),
            "WOF LZX precondition: no LZX file-provider backing\n{}\n{}",
            diagnostics(),
            command_report(&host, &probe)
        );
        assert!(
            meta.as_ref()
                .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink()),
            "WOF LZX precondition: expected non-surrogate file metadata\n{}\n{}",
            diagnostics(),
            command_report(&host, &probe)
        );
        assert_eq!(
            Root::open(&tmp)?.read("body", body.len() as u64)?,
            Some(body)
        );
        fs::remove_dir_all(tmp)?;
        Ok(())
    }

    #[test]
    fn cloud_placeholder_reads_through_filter() -> Result<(), Box<dyn std::error::Error>> {
        let system =
            system_directory().map_err(|error| format!("Cloud Files precondition: {error}"))?;
        let host = powershell(&system);
        let tmp = std::env::temp_dir().join(format!("cert-cloud-{}", std::process::id()));
        fs::create_dir(&tmp)?;
        let body = b"locally available placeholder content";
        let path = tmp.join("body");
        let read = (|| -> Result<_, Box<dyn std::error::Error>> {
            fs::write(&path, body)?;
            let setup = fixture_api(&host, &tmp, "[Fixture]::MakePlaceholder($PWD.Path)");
            let meta = fs::symlink_metadata(&path);
            eprintln!(
                "{}\nordinary metadata: {}",
                command_report(&host, &setup),
                file_report(&meta, body.len())
            );
            let Some(output) = setup.as_ref().ok().filter(|output| output.status.success()) else {
                return Err("Cloud Files precondition: placeholder setup failed".into());
            };

            let read = (|| -> Result<_, Box<dyn std::error::Error>> {
                if !fully_local_cloud_probe(&output.stdout) {
                    return Err(
                        "Cloud Files precondition: expected a fully local cloud placeholder".into(),
                    );
                }
                // The product reads with ordinary Windows visibility, not the helper's exposed view.
                Ok(Root::open(&tmp)?.read("body", body.len() as u64)?)
            })();
            let unregister = fixture_api(&host, &tmp, "[Fixture]::Unregister($PWD.Path)");
            if !unregister
                .as_ref()
                .is_ok_and(|output| output.status.success())
            {
                eprintln!(
                    "Cloud Files fixture cleanup: {}",
                    command_report(&host, &unregister)
                );
                read?;
                return Err("Cloud Files fixture cleanup: unregister failed".into());
            }
            read
        })();
        let remove = fs::remove_dir_all(tmp);
        if let Err(error) = &remove {
            eprintln!("Cloud Files fixture cleanup: remove directory: {error}");
        }
        let read = read?;
        remove?;
        assert_eq!(read.as_deref(), Some(body.as_slice()));
        Ok(())
    }

    fn fully_local_cloud_probe(stdout: &[u8]) -> bool {
        let Ok(line) = std::str::from_utf8(stdout) else {
            return false;
        };
        let mut fields = line.split_ascii_whitespace();
        if fields.next() != Some("CloudFiles") {
            return false;
        }
        let mut hex = |prefix| u32::from_str_radix(fields.next()?.strip_prefix(prefix)?, 16).ok();
        let [Some(state), Some(attributes), Some(tag)] =
            [hex("state=0x"), hex("attributes=0x"), hex("tag=0x")]
        else {
            return false;
        };
        let in_sync = if state & 0x8 != 0 {
            "in_sync=true"
        } else {
            "in_sync=false"
        };
        // Accept the Cloud Files tag family, not just any non-surrogate reparse point.
        state != u32::MAX
            && state & 0x21 == 1 // PLACEHOLDER set, PARTIALLY_ON_DISK clear.
            && attributes & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT.
            && tag & !0x0000_f000 == 0x9000_001a // IO_REPARSE_TAG_CLOUD, ignoring variants.
            && fields.next() == Some(in_sync)
            && fields.next() == Some("hydration=full")
            && fields.next().is_none()
    }

    fn command_report(program: &Path, result: &std::io::Result<Output>) -> String {
        let program = program.display();
        match result {
            Ok(output) => format!(
                "{program}: {}\nstdout:\n{}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
            Err(error) => format!("{program}: could not execute: {error}"),
        }
    }

    fn file_report(meta: &std::io::Result<fs::Metadata>, expected: usize) -> String {
        match meta {
            Ok(meta) => format!(
                "file size={} bytes (wrote {expected}), attributes={:#010x}",
                meta.len(),
                meta.file_attributes()
            ),
            Err(error) => format!("wrote {expected} bytes; file metadata unavailable: {error}"),
        }
    }

    // The crate forbids unsafe Rust and its Windows bindings expose neither fixture API.
    fn fixture_api(host: &Path, dir: &Path, call: &str) -> std::io::Result<Output> {
        Command::new(host)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
            ])
            .env("CERT_FIXTURE_SOURCE", FIXTURE_API)
            .arg(format!(
                "$ErrorActionPreference = 'Stop'; Add-Type -TypeDefinition $env:CERT_FIXTURE_SOURCE; {call}"
            ))
            .current_dir(dir)
            .output()
    }

    const FIXTURE_API: &str = r#"
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class Fixture {
    [StructLayout(LayoutKind.Sequential)]
    struct CompressionInfo {
        public uint Algorithm, Flags;
    }

    [DllImport("WofUtil.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int WofIsExternalFile(string path, out bool external, out uint provider,
                                        out CompressionInfo info, ref uint size);

    public static void CheckLzx(string path) {
        uint provider, size = (uint)Marshal.SizeOf(typeof(CompressionInfo));
        bool external;
        CompressionInfo info;
        Check(WofIsExternalFile(path, out external, out provider, out info, ref size),
              "WofIsExternalFile");
        // WOF_PROVIDER_FILE = 2; FILE_PROVIDER_COMPRESSION_LZX = 1.
        var backing = String.Format("WofIsExternalFile: external={0}, provider={1}, algorithm={2}, size={3}",
                                    external, provider, info.Algorithm, size);
        if (!external || provider != 2 || size < sizeof(uint) || info.Algorithm != 1)
            throw new InvalidOperationException(backing);
        Console.WriteLine(backing);
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Registration {
        public uint Size;
        public string Name, Version;
        public IntPtr RootIdentity;
        public uint RootIdentityLength;
        public IntPtr FileIdentity;
        public uint FileIdentityLength;
        public Guid ProviderId;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Policies {
        public uint Size;
        public ushort Hydration, HydrationModifier, Population, PopulationModifier;
        public uint InSync, HardLink, PlaceholderManagement;
    }

    [DllImport("CldApi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int CfRegisterSyncRoot(string path, ref Registration registration,
                                         ref Policies policies, uint flags);
    [DllImport("CldApi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int CfUnregisterSyncRoot(string path);
    [DllImport("CldApi.dll", ExactSpelling = true)]
    static extern int CfConvertToPlaceholder(SafeFileHandle file, byte[] identity,
                                               uint size, uint flags, IntPtr usn, IntPtr overlapped);
    [DllImport("ntdll.dll", ExactSpelling = true)]
    static extern sbyte RtlSetProcessPlaceholderCompatibilityMode(sbyte mode);
    [DllImport("ntdll.dll", ExactSpelling = true)]
    static extern sbyte RtlQueryProcessPlaceholderCompatibilityMode();

    [StructLayout(LayoutKind.Sequential)]
    struct AttributeTagInfo {
        public uint Attributes, Tag;
    }

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass,
                                                     out AttributeTagInfo info, uint size);
    [DllImport("CldApi.dll", ExactSpelling = true)]
    static extern uint CfGetPlaceholderStateFromAttributeTag(uint attributes, uint tag);

    public static void MakePlaceholder(string root) {
        const sbyte expose = 2; // PHCM_EXPOSE_PLACEHOLDERS.
        sbyte previous = RtlSetProcessPlaceholderCompatibilityMode(expose);
        if (previous < 0)
            throw new InvalidOperationException("RtlSetProcessPlaceholderCompatibilityMode: " + previous);
        sbyte mode = RtlQueryProcessPlaceholderCompatibilityMode();
        if (mode != expose)
            throw new InvalidOperationException("RtlQueryProcessPlaceholderCompatibilityMode: " + mode);

        var registration = new Registration {
            Size = (uint)Marshal.SizeOf(typeof(Registration)),
            Name = "Local root test", Version = "1",
        };
        var policies = new Policies {
            Size = (uint)Marshal.SizeOf(typeof(Policies)),
            // ALWAYS_FULL: keep bytes local; CONVERT_TO_UNRESTRICTED: no provider connection.
            Hydration = 3, Population = 3, PlaceholderManagement = 2,
        };
        Check(CfRegisterSyncRoot(root, ref registration, ref policies, 0), "CfRegisterSyncRoot");
        try {
            using (var file = File.Open(Path.Combine(root, "body"), FileMode.Open, FileAccess.ReadWrite)) {
                Check(CfConvertToPlaceholder(file.SafeFileHandle, new byte[] { 1 }, 1, 0,
                                             IntPtr.Zero, IntPtr.Zero), "CfConvertToPlaceholder");
                CheckPlaceholder(file.SafeFileHandle);
            }
        } catch {
            int cleanup = CfUnregisterSyncRoot(root);
            if (cleanup < 0)
                Console.Error.WriteLine("Cloud Files fixture cleanup: CfUnregisterSyncRoot: HRESULT 0x{0:X8}",
                                        cleanup);
            throw;
        }
    }

    static void CheckPlaceholder(SafeFileHandle file) {
        const int fileAttributeTagInfo = 9;
        const uint invalid = 0xffffffff, placeholder = 1, inSync = 8, partiallyOnDisk = 0x20;
        AttributeTagInfo info;
        if (!GetFileInformationByHandleEx(file, fileAttributeTagInfo, out info,
                                         (uint)Marshal.SizeOf(typeof(AttributeTagInfo))))
            throw new InvalidOperationException(String.Format(
                "GetFileInformationByHandleEx(FileAttributeTagInfo): Win32 0x{0:X8}",
                Marshal.GetLastWin32Error()));
        uint state = CfGetPlaceholderStateFromAttributeTag(info.Attributes, info.Tag);
        bool cloud = state != invalid && (state & placeholder) != 0
                     && (info.Attributes & 0x400) != 0 && (info.Tag & ~0x0000f000u) == 0x9000001a;
        bool full = cloud && (state & partiallyOnDisk) == 0;
        Console.WriteLine("CloudFiles state=0x{0:X8} attributes=0x{1:X8} tag=0x{2:X8} in_sync={3} hydration={4}",
                          state, info.Attributes, info.Tag,
                          !cloud ? "unknown" : (state & inSync) != 0 ? "true" : "false",
                          !cloud ? "unknown" : full ? "full" : "partial");
        if (!full)
            throw new InvalidOperationException(String.Format(
                "CfGetPlaceholderStateFromAttributeTag: state 0x{0:X8}; expected a fully local cloud placeholder",
                state));
    }

    public static void Unregister(string root) {
        Check(CfUnregisterSyncRoot(root), "CfUnregisterSyncRoot");
    }

    static void Check(int result, string operation) {
        if (result < 0)
            throw new InvalidOperationException(String.Format("{0}: HRESULT 0x{1:X8}", operation, result));
    }
}
"#;
}
