# SPDX-License-Identifier: SUL-1.0
"""Check the exact Cargo distribution and test its unpacked sources offline."""

import argparse
from pathlib import Path
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TREES = ("src", "schemas", "tests/fixtures/golden", "tests/fixtures/lifecycle")
FILES = {
    ".cargo_vcs_info.json", "Cargo.toml", "Cargo.toml.orig", "Cargo.lock", "build.rs",
    "rust-toolchain.toml", "README.crates.md", "NOTICE.crates.md", "LICENSE", "SECURITY.md",
    "policies/assurance-case-assessment.json",
}


def unpack(archive, directory, *, vcs=True):
    tracked = subprocess.check_output(["git", "ls-files", "-z", "--", *TREES], cwd=ROOT)
    expected = FILES | set(tracked.decode("utf-8").split("\0")[:-1])
    if not vcs:
        # A git archive has no .git directory for Cargo to identify a checkout.
        expected.remove(".cargo_vcs_info.json")
    with tarfile.open(archive, "r:gz") as package:
        members = package.getmembers()
        paths = {m.name.removeprefix(archive.stem + "/") for m in members}
        if (paths != expected or len(members) != len(paths)
                or any(not m.isfile() or not m.name.startswith(archive.stem + "/") for m in members)):
            raise ValueError(f"unexpected package layout: {len(members)} entries, "
                             f"missing {sorted(expected - paths)}, extra {sorted(paths - expected)}")
        print(f"Verified {len(paths)} files in {archive.name}", flush=True)
        package.extractall(directory, filter="data")
    return directory / archive.stem


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    with tempfile.TemporaryDirectory(prefix="cert-package-") as tmp:
        directory = Path(tmp)
        subprocess.run(["cargo", "package", "--no-verify", "--locked", "--offline",
                        "--target-dir", directory], cwd=ROOT, check=True)
        archive, = (directory / "package").glob("*.crate")
        source = unpack(archive, directory)
        for flags in (["--no-default-features"], ["--features", "cli"], ["--all-features"]):
            subprocess.run(["cargo", "test", "--locked", "--offline", *flags], cwd=source, check=True)


if __name__ == "__main__":
    main()
