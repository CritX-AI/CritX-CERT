# SPDX-License-Identifier: SUL-1.0
"""Rehearse and publish the single sealed critx-cert crate."""

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import tomllib
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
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
            if (not passed(run) or run.get("head_sha") != commit or not isinstance(run.get("event"), str)
                    or not run["event"]
                    or run["event"] == "pull_request"):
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
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError) as error:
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


def redact(text):
    for key in ("CRATES_IO_TOKEN", "CARGO_REGISTRY_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"):
        secret = os.environ.get(key)
        if secret:
            text = text.replace(secret, "***")
    return text


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("gate")
    args = parser.parse_args(argv)
    d = parse_dispatch(decode(os.environ["DISPATCH_INPUTS"].encode()))
    check_run_context(d, os.environ)
    check_checkout(d)
    if args.action == "gate":
        return gate(d)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, AttributeError, OSError, http.client.HTTPException,
            subprocess.CalledProcessError) as error:
        sys.exit(redact(f"Release stopped: {error}"))
