# SPDX-License-Identifier: SUL-1.0
"""Check the exact Cargo distribution and test its unpacked sources offline."""

import argparse
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
CONFIG = Path("ci/cargo-siblings.toml")
TREES = ("src", "schemas", "tests/fixtures/golden", "tests/fixtures/lifecycle")
FILES = {
    ".cargo_vcs_info.json", "Cargo.toml", "Cargo.toml.orig", "Cargo.lock", "build.rs",
    "rust-toolchain.toml", "README.crates.md", "NOTICE.crates.md", "LICENSE", "SECURITY.md",
    "policies/assurance-case-assessment.json",
}


def sibling_config(siblings_dir):
    patches = tomllib.loads((ROOT / CONFIG).read_text(encoding="utf-8"))["patch"]["crates-io"]
    lines = ["[patch.crates-io]"]
    for name, patch in patches.items():
        path = siblings_dir / Path(patch["path"]).relative_to("..")
        lines.append(f"{name} = {{ path = {json.dumps(path.as_posix())} }}")
    return "\n".join(lines) + "\n"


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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--siblings-dir", type=Path, default=ROOT.parent,
                        help="directory containing critx-foundation and ReGen (default: repository parent)")
    siblings_dir = parser.parse_args().siblings_dir.resolve()
    for sibling in ("critx-foundation", "ReGen"):
        manifest = siblings_dir / sibling / "Cargo.toml"
        if not manifest.is_file():
            parser.error(f"missing {manifest}; pass --siblings-dir with both critx-foundation and ReGen")

    with tempfile.TemporaryDirectory(prefix="cert-package-") as tmp:
        directory = Path(tmp)
        config = directory / "siblings.toml"
        config.write_text(sibling_config(siblings_dir), encoding="utf-8")
        subprocess.run(["cargo", "--config", config, "package", "--no-verify",
                        "--locked", "--offline", "--target-dir", directory], cwd=ROOT, check=True)
        archive, = (directory / "package").glob("*.crate")
        source = unpack(archive, directory)
        (source / ".cargo").mkdir()
        config.rename(source / ".cargo/config.toml")
        for flags in (["--no-default-features"], ["--features", "cli"], ["--all-features"]):
            subprocess.run(["cargo", "test", "--locked", "--offline", *flags,
                            "--target-dir", directory / "target"], cwd=source, check=True)


if __name__ == "__main__":
    main()
