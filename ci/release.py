# SPDX-License-Identifier: SUL-1.0
"""Rehearse and publish the single sealed critx-cert crate."""

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import gzip
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
CHECKOUT_LOCK = ROOT / "Cargo.lock"
NAME = "critx-cert"
WORKFLOW = ".github/workflows/release.yml"
GITHUB = "https://api.github.com"
MIB = 1024 * 1024
MAX_CRATE = 10 * MIB
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?"
SHA = r"[0-9a-f]{40}"
DIGEST = r"[0-9a-f]{64}"
ID = r"[1-9][0-9]{0,19}"
JOBS = {"library-msrv", "guidelines", "x86_64-unknown-linux-gnu",
        "aarch64-apple-darwin", "x86_64-pc-windows-msvc"}
ERRORS = (ValueError, KeyError, TypeError, AttributeError, OSError, http.client.HTTPException,
          subprocess.CalledProcessError, RecursionError, EOFError)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_limited(stream, limit):
    data = stream.read(limit + 1)
    require(len(data) <= limit, f"input exceeds {limit} bytes")
    return data


def decode(data):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate JSON key")
        return result

    def invalid(_):
        raise ValueError("invalid JSON number")

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)
    except (RecursionError, UnicodeError, json.JSONDecodeError):
        raise ValueError("expected bounded UTF-8 JSON") from None


def request(url, headers, limit, *, body=None, before_send=None):
    """One bounded exchange. Never forward a credential or replay a PUT on redirect."""
    parts = urlsplit(url)
    connection = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    conn = connection(parts.hostname, parts.port, timeout=30)
    try:
        conn.connect()
        if before_send:
            before_send()
        path = parts.path + ("?" + parts.query if parts.query else "")
        conn.request("GET" if body is None else "PUT", path, body=body,
                     headers={"User-Agent": "critx-cert release (https://github.com/CritX-AI/CritX-CERT)", **headers})
        with conn.getresponse() as response:
            length = response.length
            data = read_limited(response, limit)
            require(length in (None, len(data)), "truncated HTTP response")
            return response.status, response.headers, data
    finally:
        conn.close()


def get(url, *, limit=4 * MIB, optional=False, github=False, asset=False):
    headers = {}
    if github:
        headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
        headers["Accept"] = "application/octet-stream" if asset else "application/vnd.github+json"
    status, reply, data = request(url, headers, limit)
    if asset and status == 302:
        location = reply.get("Location", "")
        require(urlsplit(location).scheme == "https", "invalid asset redirect")
        status, _, data = request(location, {}, limit)
    if optional and status == 404:
        return None
    require(status == 200, f"GET {urlsplit(url).path} returned HTTP {status}")
    return data


def repository():
    repo = os.environ["GITHUB_REPOSITORY"]
    require(re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+", repo), "invalid repository")
    return repo


def github(path, *, asset_limit=None):
    data = get(f"{GITHUB}/repos/{repository()}/{path}", github=True,
               asset=asset_limit is not None, limit=asset_limit or 4 * MIB)
    return data if asset_limit is not None else decode(data)


@dataclass(frozen=True)
class Dispatch:
    version: str
    mode: str
    correlation: str
    commit: str
    workflow_sha256: str
    inventory_sha256: str = ""
    expires: datetime | None = None
    children: str = ""
    bundle: str = ""
    draft: str = ""
    rebuild: str = ""

    def check_time(self):
        require(self.expires is None or datetime.now(timezone.utc) < self.expires, "dispatch expired")


def parse_dispatch(inputs):
    required = {"version", "mode", "correlation", "commit", "workflow_sha256"}
    optional = {"inventory_sha256", "expires", "children", "bundle", "draft", "rebuild"}
    require(isinstance(inputs, dict) and required <= inputs.keys() <= required | optional,
            "missing or unknown dispatch input")
    fields = {k: "" if k in optional and v is None else v for k, v in inputs.items()}
    require(all(isinstance(v, str) for v in fields.values()), "expected dispatch strings")
    patterns = {"version": VERSION, "correlation": f"{DIGEST}-{ID}", "commit": SHA, "workflow_sha256": DIGEST}
    for key, pattern in patterns.items():
        require(re.fullmatch(pattern, fields[key]), f"invalid dispatch {key}")
    if fields["mode"] == "rehearse":
        require(not any(fields.get(k) for k in optional), "rehearsal takes no publication inputs")
        return Dispatch(**{k: fields[k] for k in required})
    expiry = fields.pop("expires", "")
    require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", expiry),
            "give expires in UTC to the second")
    d = Dispatch(**fields, expires=datetime.fromisoformat(expiry))
    require(d.mode == "publish", "expected rehearse or publish")
    require(re.fullmatch(DIGEST, d.inventory_sha256), "invalid inventory_sha256")
    require(re.fullmatch(f"{ID}/{ID}", d.bundle), "invalid transfer bundle")
    require(not d.draft or (re.fullmatch(ID, d.draft) and d.draft != d.bundle.split("/")[0]),
            "invalid destination draft")
    require(d.children == f"crate:{NAME}@{d.version}", "select exactly the CERT crate child")
    require(d.rebuild in ("", f"{NAME}-{d.version}.crate"), "invalid rebuild selection")
    return d


def check_run_context(d, env):
    require(env.get("GITHUB_EVENT_NAME") == "workflow_dispatch", "dispatch the release workflow")
    ref = env.get("GITHUB_REF", "")
    if d.mode == "rehearse":
        require(ref == "refs/heads/main" or re.fullmatch("refs/heads/ci/all/.+", ref),
                "rehearse on main or a ci/all/ branch")
    else:
        require(ref == f"refs/tags/v{d.version}", "publish at the version tag")
        require(env.get("GITHUB_RUN_ATTEMPT") == "1", "settle the release instead of rerunning publication")
    require(env.get("GITHUB_SHA") == d.commit == env.get("GITHUB_WORKFLOW_SHA"), "wrong run or workflow commit")
    require(env.get("GITHUB_WORKFLOW_REF") == f"{env['GITHUB_REPOSITORY']}/{WORKFLOW}@{ref}",
            "unexpected release workflow ref")
    require(re.fullmatch(ID, env.get("GITHUB_RUN_ID", "")), "invalid run ID")
    d.check_time()


def check_tag(d):
    target = github(f"git/ref/tags/v{d.version}")["object"]
    for _ in range(5):
        if target["type"] != "tag":
            break
        require(re.fullmatch(SHA, target["sha"]), "invalid annotated tag")
        target = github(f"git/tags/{target['sha']}")["object"]
    require(target["type"] == "commit" and target["sha"] == d.commit, "remote tag differs from dispatch")
    d.check_time()


def check_checkout(d):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT)

    require(git("rev-parse", "HEAD").decode().strip() == d.commit, "wrong checkout commit")
    require(sha256(git("cat-file", "blob", f"{d.commit}:{WORKFLOW}")) == d.workflow_sha256,
            "workflow digest differs from dispatch")
    package = tomllib.loads((ROOT / "Cargo.toml").read_text("utf-8"))["package"]
    require((package["name"], package["version"]) == (NAME, d.version), "wrong Cargo.toml package or version")


def full_matrix(commit):
    """Look for one complete run. A pair of partial runs cannot cover the matrix."""
    def passed(row):
        return row.get("status") == "completed" and row.get("conclusion") == "success"

    # Leave time in the gate for rehearsal to continue even when Actions is slow.
    deadline = time.monotonic() + 240
    for page in range(1, 11):
        require(time.monotonic() < deadline, "CI lookup timed out")
        runs = github(f"actions/workflows/ci.yml/runs?head_sha={commit}&status=completed"
                      f"&per_page=100&page={page}")["workflow_runs"]
        require(isinstance(runs, list) and len(runs) <= 100, "invalid CI run listing")
        for run in runs:
            event = run.get("event")
            if (not passed(run) or run.get("head_sha") != commit
                    or not isinstance(event, str) or event in ("", "pull_request")):
                continue
            require(type(run["id"]) is int and run["id"] > 0, "invalid CI run ID")
            require(time.monotonic() < deadline, "CI lookup timed out")
            jobs = github(f"actions/runs/{run['id']}/jobs?per_page=100")["jobs"]
            require(isinstance(jobs, list) and len(jobs) <= 100, "invalid CI job listing")
            if JOBS <= {job["name"] for job in jobs if passed(job)}:
                return run["id"]
        if len(runs) < 100:
            break
    return None


def gate(d):
    if d.mode == "publish":
        check_tag(d)
    try:
        run = full_matrix(d.commit)
    except ERRORS as error:
        if d.mode == "publish":
            raise
        print(f"ci.yml status unavailable ({type(error).__name__}). Continuing rehearsal.")
    else:
        if run:
            print(f"ci.yml run {run} passed all required jobs at {d.commit}.")
        else:
            require(d.mode == "rehearse", "no successful standalone full-matrix ci.yml run for this commit")
            print("No successful full-matrix ci.yml run observed. Continuing rehearsal.")
    d.check_time()
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print(f"crates={str(bool(d.children)).lower()}", file=output)
        print(f"rebuild_crates={str(bool(d.rebuild)).lower()}", file=output)


INVENTORY = "inventory.json"
FORMAT = "regen.release-inventory/1"
DEFAULT_REPO = "CritX-AI/CritX-CERT"


def read_file(path, limit):
    with path.open("rb") as stream:
        return read_limited(stream, limit)


def document(repo, version, commit, length, digest):
    require(re.fullmatch(VERSION, version) and re.fullmatch(SHA, commit), "invalid inventory version or commit")
    require(re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+", repo), "invalid inventory repository")
    require(type(length) is int and 0 < length <= MAX_CRATE, "invalid crate length")
    require(re.fullmatch(DIGEST, digest), "invalid crate checksum")
    key = f"{NAME}-{version}.crate"
    return dict(format=FORMAT, repository=repo, version=version, commit=commit,
                files=[dict(key=key, length=length, sha256=digest)],
                children=[dict(id=f"crate:{NAME}@{version}", kind="crate", file=key,
                               name=NAME, version=version, cksum=digest)])


def make_inventory(directory, version, commit, repo):
    require(re.fullmatch(VERSION, version), "invalid crate version")
    key = f"{NAME}-{version}.crate"
    require({p.name for p in directory.iterdir()} - {INVENTORY} == {key}, "expected only the CERT archive")
    crate = read_file(directory / key, MAX_CRATE)
    value = document(repo, version, commit, len(crate), sha256(crate))
    value["files"][0]["reproducible"] = True
    data = (json.dumps(value, indent=2) + "\n").encode()
    (directory / INVENTORY).write_bytes(data)
    print(sha256(data))


def load_inventory(data, d=None):
    """Match the entire single-crate schema, including the child's redundant identities."""
    require(len(data) <= MIB, "inventory exceeds 1 MiB")
    if d:
        require(sha256(data) == d.inventory_sha256, "inventory digest differs from dispatch")
    value = decode(data)
    try:
        entry, = value["files"]
        expected = document(value["repository"], value["version"], value["commit"], entry["length"], entry["sha256"])
        if "reproducible" in entry:
            require(type(entry["reproducible"]) is bool, "expected boolean reproducible")
            expected["files"][0]["reproducible"] = entry["reproducible"]
        require(value == expected, "expected a single bound CERT crate child and file")
    except (KeyError, TypeError):
        raise ValueError("malformed release inventory") from None
    if d or "GITHUB_REPOSITORY" in os.environ:
        require(value["repository"].lower() == repository().lower(), "inventory names another repository")
    if d:
        require((value["version"], value["commit"]) == (d.version, d.commit), "wrong inventory version or commit")
        require(not entry.get("reproducible") or d.rebuild == entry["key"], "missing required rebuild")
    return value


def check_bytes(entry, data):
    require(len(data) == entry["length"] and sha256(data) == entry["sha256"],
            f"{entry['key']} differs from sealed length or digest")
    return data


def load_sealed(directory, d):
    entry = load_inventory(read_file(directory / INVENTORY, MIB), d)["files"][0]
    require({p.name for p in directory.iterdir()} == {INVENTORY, entry["key"]}, "unexpected sealed files")
    return check_bytes(entry, read_file(directory / entry["key"], MAX_CRATE))


def fetch_bundle(d, directory):
    release_id, asset_id = map(int, d.bundle.split("/"))
    release = github(f"releases/{release_id}")
    require(type(release["id"]) is int and release["id"] == release_id and release["draft"] is True
            and isinstance(release["tag_name"], str) and release["tag_name"] not in ("", f"v{d.version}"),
            "transfer must be a separate unpublished draft")
    assets = github(f"releases/{release_id}/assets?per_page=100")
    require(isinstance(assets, list) and len(assets) == 2 and assets[0]["id"] != assets[1]["id"],
            "expected one inventory and one crate asset")
    by_name = {asset["name"]: asset for asset in assets}
    require(by_name.get(INVENTORY, {}).get("id") == asset_id, "inventory asset does not belong to this draft")

    def download(name, limit, digest):
        asset = by_name.get(name)
        require(asset and type(asset["id"]) is int and asset["id"] > 0 and asset["state"] == "uploaded"
                and type(asset["size"]) is int and 0 < asset["size"] <= limit
                and asset.get("digest") in (None, "sha256:" + digest), f"invalid {name} transfer metadata")
        data = github(f"releases/assets/{asset['id']}", asset_limit=limit)
        return check_bytes(dict(key=name, length=asset["size"], sha256=digest), data)

    data = download(INVENTORY, MIB, d.inventory_sha256)
    entry = load_inventory(data, d)["files"][0]
    crate = download(entry["key"], entry["length"], entry["sha256"])
    check_bytes(entry, crate)
    directory.mkdir(parents=True)
    (directory / entry["key"]).write_bytes(crate)
    (directory / INVENTORY).write_bytes(data)
    print(f"Verified {entry['key']} and inventory {d.inventory_sha256}")


def compare_rebuild(d, sealed, rebuilt):
    require(d.rebuild and read_file(rebuilt / d.rebuild, MAX_CRATE) == load_sealed(sealed, d),
            "requested rebuild differs from sealed crate")
    print(f"{d.rebuild} matches the sealed archive byte for byte.")


# Cargo's normalized package manifest supplies both the local index and the PUT metadata.
SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
FEATURES = "cli,mcp,archive,review-graph,db-snapshots,transformation-receipts"


def metadata(data, version, *, original=None):
    """Read the sealed manifest and README without extracting transfer members."""
    require(len(data) <= MAX_CRATE, "crate exceeds 10 MiB")
    prefix = f"{NAME}-{version}/"
    files = {}
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as compressed:
            raw = read_limited(compressed, 40 * MIB)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for member in archive:
                path = member.name.removeprefix(prefix)
                require(len(files) < 4096 and member.name.startswith(prefix)
                        and member.isreg() and not member.issparse() and 0 <= member.size <= MAX_CRATE
                        and not {"", ".", ".."}.intersection(path.split("/")) and "\\" not in path
                        and path not in files, "invalid, duplicate or oversized crate member")
                files[path] = archive.extractfile(member).read()
        manifest = tomllib.loads(files["Cargo.toml"].decode())
        package = manifest["package"]
        require((package["name"], package["version"]) == (NAME, version), "wrong crate name or version")
        readme = package["readme"]
        description = files[readme].decode()
        if original is not None:
            # A transfer may omit a rebuild. The published CLI still needs the checked dependency set.
            check_resolution(original, snapshot(files["Cargo.lock"]), version)
    except (OSError, EOFError, tarfile.TarError, UnicodeError, KeyError, TypeError, tomllib.TOMLDecodeError):
        raise ValueError("unreadable CERT archive, manifest, lockfile or README") from None

    deps = []
    for target, table in [(None, manifest), *manifest.get("target", {}).items()]:
        for section, kind in (("dependencies", "normal"), ("build-dependencies", "build"), ("dev-dependencies", "dev")):
            for alias, spec in table.get(section, {}).items():
                if isinstance(spec, str):
                    spec = {"version": spec}
                require(spec.keys() <= {"version", "features", "default-features", "optional", "package"}
                        and "version" in spec, "expected a crates.io dependency in the normalized manifest")
                req = spec["version"]
                # CERT uses exact or caret requirements. Cargo omits the caret in Cargo.toml.
                require(re.fullmatch(r"[=^]?[0-9]+(?:\.[0-9]+){0,2}(?:-[A-Za-z0-9.-]+)?", req),
                        "unsupported CERT dependency requirement")
                deps.append(dict(name=spec.get("package", alias), version_req="^" + req if req[0].isdigit() else req,
                                 features=spec.get("features", []), optional=spec.get("optional", False),
                                 default_features=spec.get("default-features", True), target=target, kind=kind,
                                 registry=None, explicit_name_in_toml=alias if "package" in spec else None))
    return dict(name=NAME, vers=version, deps=deps, features=manifest.get("features", {}),
                authors=package.get("authors", []), description=package.get("description"),
                documentation=package.get("documentation"), homepage=package.get("homepage"),
                readme=description, readme_file=readme, keywords=package.get("keywords", []),
                categories=package.get("categories", []), license=package.get("license"),
                license_file=package.get("license-file"), repository=package.get("repository"),
                badges={}, links=package.get("links"), rust_version=package.get("rust-version"))


def index_row(meta, checksum):
    deps = []
    for dep in meta["deps"]:
        row = {k: dep[k] for k in ("name", "features", "optional", "default_features", "target", "kind")}
        row["req"] = dep["version_req"]
        if dep["explicit_name_in_toml"]:
            row["package"], row["name"] = row["name"], dep["explicit_name_in_toml"]
        deps.append(row)
    return dict(name=NAME, vers=meta["vers"], deps=deps, cksum=checksum, features=meta["features"],
                yanked=False, links=meta["links"], rust_version=meta["rust_version"], v=2)


def index_path(name):
    name = name.lower()
    if len(name) <= 2:
        return f"{len(name)}/{name}"
    if len(name) == 3:
        return f"3/{name[0]}/{name}"
    return f"{name[:2]}/{name[2:4]}/{name}"


def snapshot(data):
    entries = tomllib.loads(data.decode("utf-8"))["package"]
    result = {(p["name"], p["version"]): (p.get("source"), p.get("checksum")) for p in entries}
    require(len(entries) == len(result), "ambiguous package identity in Cargo.lock")
    return result


def check_resolution(before, after, version):
    siblings = tomllib.loads((ROOT / "ci/cargo-siblings.toml").read_text("utf-8"))["patch"]["crates-io"]
    require(before.keys() == after.keys() and (NAME, version) in before, "locked package or version changed")
    for key, original in before.items():
        if original == (None, None) and key[0] in siblings:
            source, checksum = after[key]
            require(source == SOURCE and re.fullmatch(DIGEST, checksum or ""), f"missing registry binding for {key}")
        else:
            require(after[key] == original, f"locked source or checksum changed for {key}")


def populate(home, overlay, locked):
    """Copy only locked archives and their matching sparse index records into a fresh local registry."""
    index, = (home / "registry/index").glob("index.crates.io-*")
    for (name, version), (source, checksum) in sorted(locked.items()):
        if name == NAME:
            continue
        require(source == SOURCE, f"unexpected source for {name}")
        archive = home / "registry/cache" / index.name / f"{name}-{version}.crate"
        with archive.open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == checksum, f"cache mismatch for {name}")
        path = index_path(name)
        cache = read_file(index / ".cache" / path, 16 * MIB)
        require(cache[:1] == b"\x03", "unsupported Cargo sparse cache")
        # A five-byte header precedes the validator and NUL-separated version/JSON pairs.
        parts = cache[5:].split(b"\0")
        line, = (row for ver, row in zip(parts[1::2], parts[2::2]) if ver == version.encode())
        entry = decode(line)
        require((entry["name"], entry["vers"], entry["cksum"]) == (name, version, checksum),
                f"index mismatch for {name}")
        dest = overlay / "index" / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("ab") as stream:
            stream.write(line + b"\n")
        shutil.copyfile(archive, overlay / archive.name)


def seal_crates(version, directory, install):
    """Resolve registry bindings outside the checkout, then package and install offline."""
    require(re.fullmatch(VERSION, version), "invalid crate version")
    if __package__:
        from .check_package import unpack
    else:
        from check_package import unpack

    with tempfile.TemporaryDirectory(prefix="cert-seal-", dir=os.environ.get("RUNNER_TEMP")) as tmp:
        work = Path(tmp).resolve()
        stage, home, overlay = work / "stage", work / "cargo", work / "registry"
        stage.mkdir()
        subprocess.run(["git", "archive", "--format=tar", "--output", work / "source.tar", "HEAD"], cwd=ROOT, check=True)
        subprocess.run(["tar", "-xf", work / "source.tar"], cwd=stage, check=True)
        env = dict(os.environ, CARGO_HOME=str(home), CARGO_REGISTRIES_CRATES_IO_PROTOCOL="sparse")

        def cargo(*args):
            subprocess.run(["cargo", *args], cwd=stage, env=env, check=True)

        lock = stage / "Cargo.lock"
        original = snapshot(lock.read_bytes())
        cargo("update", "--workspace")
        resolved = snapshot(lock.read_bytes())
        check_resolution(original, resolved, version)
        cargo("fetch", "--locked")
        populate(home, overlay, resolved)
        config = work / "offline.toml"
        config.write_text('[source.crates-io]\nreplace-with = "sealed"\n[source.sealed]\n'
                          f'local-registry = {json.dumps(str(overlay))}\n[net]\noffline = true\n', encoding="utf-8")
        cargo("--config", config, "package", "--locked", "--offline", "--no-verify", "--registry", "crates-io",
              "-p", NAME, "--target-dir", work / "target")
        archive = work / "target/package" / f"{NAME}-{version}.crate"
        source = unpack(archive, work / "checked", vcs=False)
        require(sum(p.is_file() for p in source.rglob("*")) >= 89, "unexpectedly small CERT archive")
        require(snapshot((source / "Cargo.lock").read_bytes()) == resolved, "packaged Cargo.lock drift")
        data = read_file(archive, MAX_CRATE)
        row = index_row(metadata(data, version), sha256(data))
        index = overlay / "index" / index_path(NAME)
        index.parent.mkdir(parents=True, exist_ok=True)
        index.write_text(json.dumps(row) + "\n", encoding="utf-8")
        shutil.copyfile(archive, overlay / archive.name)
        if install:
            root = work / "installed"
            cargo("--config", config, "install", NAME, "--version", f"={version}", "--locked", "--offline",
                  "--features", FEATURES, "--root", root)
            binary = root / "bin/critx-cert"
            require(subprocess.check_output([binary, "--version"], text=True).strip() == f"{NAME} {version}",
                    "unexpected installed CERT version")
            subprocess.run([sys.executable, "-B", "ci/cert_gate.py", "case", "--cert", binary, "--repo", "."],
                           cwd=ROOT, check=True)
        directory.mkdir(parents=True)
        shutil.copyfile(archive, directory / archive.name)
        print(f"Sealed {archive.name} sha256:{row['cksum']}")


def redact(text):
    for key in ("CRATES_IO_TOKEN", "CARGO_REGISTRY_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"):
        secret = os.environ.get(key)
        if secret:
            text = text.replace(secret, "***")
    return text


API = "https://crates.io/api/v1/crates"
INDEX = "https://index.crates.io"
STATIC = "https://static.crates.io/crates"


def indexed_checksum(version):
    data = get(f"{INDEX}/{index_path(NAME)}", optional=True)
    if data is None:
        return None
    require(data, "empty sparse index")
    checksums = {}
    for line in data.splitlines():
        row = decode(line)
        number = row["vers"]
        require(row["name"] == NAME and isinstance(number, str) and number and number not in checksums
                and re.fullmatch(DIGEST, row["cksum"]), "invalid or duplicate sparse index entry")
        checksums[number] = row["cksum"]
    return checksums.get(version, "")


def confirmed(version, data, checksum):
    require(checksum == sha256(data), "index checksum differs from sealed archive")
    served = get(f"{STATIC}/{NAME}/{NAME}-{version}.crate", limit=MAX_CRATE, optional=True)
    if served is None:
        return False
    require(served == data, "download differs from sealed archive")
    return True


def crate_present(version, data, owner):
    checksum = indexed_checksum(version)
    api = get(f"{API}/{NAME}", optional=True)
    require((api is None) == (checksum is None), "registry and sparse index disagree on crate")
    if api is None:
        return False
    value = decode(api)
    require(value["crate"]["id"] == NAME, "wrong crate returned by registry")
    if owner:
        users = decode(get(f"{API}/{NAME}/owners"))["users"]
        require(owner in {user["login"] for user in users}, "CRATES_IO_OWNER is not a registry owner")
    versions = value["versions"]
    require(isinstance(versions, list) and versions and all(isinstance(v["num"], str) and v["num"] for v in versions),
            "invalid registry versions")
    matches = [v for v in versions if v["num"] == version]
    require(len(matches) == int(bool(checksum)), "registry and sparse index disagree on version")
    if not matches:
        return False
    require(matches[0].get("checksum", checksum) == checksum, "registry and sparse index disagree on checksum")
    require(confirmed(version, data, checksum), "indexed crate unavailable for download")
    return True


def settle(path):
    value = load_inventory(read_file(path, MIB))
    entry = value["files"][0]
    child = value["children"][0]["id"]
    print("child\tverdict\treason")
    try:
        data = check_bytes(entry, read_file(path.parent / entry["key"], MAX_CRATE))
        present = crate_present(value["version"], data, os.environ.get("CRATES_IO_OWNER"))
    except ERRORS as error:
        print(redact(f"{child}\theld\t{error}"))
        raise
    print(child, "applied" if present else "open", "identical archive" if present else "version absent", sep="\t")


def retry_delay(headers):
    raw = headers.get("Retry-After", "").strip()
    if re.fullmatch(r"[0-9]{1,9}", raw):
        return int(raw) + 1
    if raw:
        require(len(raw) <= 64, "invalid Retry-After")
        try:
            return max(1, int(parsedate_to_datetime(raw).timestamp() - time.time()) + 1)
        except (ValueError, OverflowError, TypeError, OSError):
            raise ValueError("invalid Retry-After") from None
    return 65


def write_crate(d, meta, data, owner, mark):
    token = os.environ.get("CRATES_IO_TOKEN", "")
    require(re.fullmatch(r"[A-Za-z0-9_.~+/=-]{16,512}", token), "missing or malformed CRATES_IO_TOKEN")
    headers = {"Authorization": token, "Accept": "application/json", "Content-Type": "application/octet-stream"}
    encoded = json.dumps(meta, separators=(",", ":")).encode()
    body = struct.pack("<I", len(encoded)) + encoded + struct.pack("<I", len(data)) + data
    for attempt in range(1, 7):
        def before_send():
            mark("SEND", d.children, str(attempt))
            d.check_time()

        check_tag(d)
        try:
            status, response, reply = request(f"{API}/new", headers, MIB, body=body, before_send=before_send)
        except (OSError, http.client.HTTPException):
            # An ambiguous write is settled by reading. Never resend it on a lost response.
            break
        if status != 429:
            if status < 500:
                if status != 200:
                    return "refused", f"HTTP {status}"
                result = decode(reply)
                require(isinstance(result, dict), "malformed registry response")
                if result.get("errors"):
                    return "refused", "registry reported upload errors"
            break
        delay = retry_delay(response)
        if attempt == 6 or delay > 900 or time.time() + delay >= d.expires.timestamp():
            return "refused", "HTTP 429 exceeds retry budget or dispatch expiry"
        print(f"HTTP 429. Waiting {delay} seconds before checking the registry again.", flush=True)
        time.sleep(delay)
        d.check_time()
        if crate_present(d.version, data, owner):
            return "applied", "read back after HTTP 429"

    for poll in range(60):
        if poll:
            time.sleep(5)
        checksum = indexed_checksum(d.version)
        if checksum and confirmed(d.version, data, checksum):
            return "applied", ""
    raise ValueError("upload unconfirmed after index wait. Read the destination with settle")


def publish_crates(d, meta, data, owner):
    run = "run=" + os.environ["GITHUB_RUN_ID"]

    def mark(event, *words):
        line = redact(" ".join((event, d.correlation, *words)).strip())
        print(line, flush=True)
        if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(summary, "a", encoding="utf-8") as out:
                print(f"- `{line}`", file=out)

    status = "stopped"
    mark("BEGIN", "crates", run, "attempt=1", f"inventory={d.inventory_sha256}", f"children={d.children}")
    try:
        mark("START", d.children)
        try:
            if crate_present(d.version, data, owner):
                outcome, detail = "already-present-identical", ""
            else:
                outcome, detail = write_crate(d, meta, data, owner, mark)
        except ERRORS as error:
            mark("END", d.children, "failed", type(error).__name__)
            raise
        mark("END", d.children, outcome, detail)
        require(outcome in ("applied", "already-present-identical"), detail)
        status = "completed"
    finally:
        mark("FINISH", "crates", status, run)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("gate")
    seal = commands.add_parser("seal-crates")
    seal.add_argument("version")
    seal.add_argument("directory", type=Path)
    seal.add_argument("--no-install", action="store_true")
    inventory = commands.add_parser("inventory")
    inventory.add_argument("directory", type=Path)
    inventory.add_argument("--version", required=True)
    inventory.add_argument("--commit", required=True)
    inventory.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY", DEFAULT_REPO))
    commands.add_parser("fetch-bundle").add_argument("directory", type=Path)
    compare = commands.add_parser("compare-rebuild")
    compare.add_argument("directory", type=Path)
    compare.add_argument("rebuilt", type=Path)
    commands.add_parser("settle").add_argument("inventory", type=Path)
    for name in ("preflight", "publish-crates"):
        commands.add_parser(name).add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    if args.action == "settle":
        return settle(args.inventory)
    if args.action == "seal-crates":
        return seal_crates(args.version, args.directory, not args.no_install)
    if args.action == "inventory":
        return make_inventory(args.directory, args.version, args.commit, args.repository)
    d = parse_dispatch(decode(os.environ["DISPATCH_INPUTS"].encode()))
    check_run_context(d, os.environ)
    check_checkout(d)
    if args.action == "gate":
        return gate(d)
    require(d.mode == "publish", "expected publication dispatch")
    if args.action == "fetch-bundle":
        check_tag(d)
        return fetch_bundle(d, args.directory)
    if args.action == "compare-rebuild":
        return compare_rebuild(d, args.directory, args.rebuilt)
    owner = os.environ.get("CRATES_IO_OWNER", "")
    require(owner.strip() and owner == owner.strip(), "set CRATES_IO_OWNER in the release environment")
    data = load_sealed(args.directory, d)
    meta = metadata(data, d.version, original=snapshot(CHECKOUT_LOCK.read_bytes()))
    if args.action == "preflight":
        present = crate_present(d.version, data, owner)
        print(f"Preflight {d.children}: {'already written' if present else 'not written yet'}")
    elif args.action == "publish-crates":
        publish_crates(d, meta, data, owner)


if __name__ == "__main__":
    try:
        main()
    except ERRORS as error:
        sys.exit(redact(f"Release stopped: {error}"))
