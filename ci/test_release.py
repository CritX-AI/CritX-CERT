# SPDX-License-Identifier: SUL-1.0
"""Release protocol tests use synthetic dispatches and local destinations only."""

from contextlib import redirect_stdout
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
import struct
import tarfile
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

from ci import release as r

REPO = "CritX-AI/CritX-CERT"
COMMIT = "a" * 40
VERSION = "0.3.1"
KEY = f"critx-cert-{VERSION}.crate"
CHILD = f"crate:critx-cert@{VERSION}"
REHEARSE = dict(mode="rehearse", version=VERSION, correlation="c" * 64 + "-9", commit=COMMIT,
                 workflow_sha256="b" * 64)
PUBLISH = dict(REHEARSE, mode="publish", children=CHILD, bundle="123/456", inventory_sha256="d" * 64,
               expires="2099-01-02T03:04:05Z", draft="", rebuild=KEY)


def context(ref=f"refs/tags/v{VERSION}"):
    return dict(GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF=ref, GITHUB_SHA=COMMIT,
                GITHUB_WORKFLOW_REF=f"{REPO}/{r.WORKFLOW}@{ref}", GITHUB_WORKFLOW_SHA=COMMIT,
                GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1", GITHUB_REPOSITORY=REPO)


class DispatchTests(unittest.TestCase):
    def test_controller_inputs(self):
        self.assertEqual(r.parse_dispatch(dict(REHEARSE, rebuild=None)).mode, "rehearse")
        self.assertEqual(r.parse_dispatch(dict(PUBLISH, draft="88")).rebuild, KEY)
        for changes in ({"mode": "other"}, {"children": ""}, {"children": CHILD + "," + CHILD},
                        {"children": "release-draft"}, {"rebuild": "other.crate"}, {"commit": "a" * 39},
                        {"correlation": "a" * 64 + "-0"}, {"bundle": "0/123"}, {"draft": "123"},
                        {"expires": "2099-02-31T12:00:00Z"}, {"expires": "2099-01-01"},
                        {"version": "../1.0.0"}, {"inventory_sha256": 0}, {"unknown": "input"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                r.parse_dispatch(PUBLISH | changes)
        with self.assertRaisesRegex(ValueError, "publication inputs"):
            r.parse_dispatch(dict(REHEARSE, bundle="1/2"))

    def test_ref_attempt_commit_and_expiry(self):
        rehearsal = r.parse_dispatch(REHEARSE)
        publish = r.parse_dispatch(PUBLISH)
        for ref in ("refs/heads/main", "refs/heads/ci/all/candidate"):
            r.check_run_context(rehearsal, context(ref))
            with self.assertRaises(ValueError):
                r.check_run_context(publish, context(ref))
        r.check_run_context(publish, context())
        for ref in ("refs/heads/ci/all/", "refs/heads/ci/linux/x", f"refs/tags/v{VERSION}"):
            with self.assertRaises(ValueError):
                r.check_run_context(rehearsal, context(ref))
        for key in ("GITHUB_RUN_ATTEMPT", "GITHUB_EVENT_NAME", "GITHUB_SHA", "GITHUB_WORKFLOW_SHA",
                    "GITHUB_WORKFLOW_REF", "GITHUB_RUN_ID"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                r.check_run_context(publish, context() | {key: "wrong"})
        with self.assertRaisesRegex(ValueError, "expired"):
            r.check_run_context(r.parse_dispatch(dict(PUBLISH, expires="2001-01-01T00:00:00Z")), context())

    def test_workflow_blob_head_and_package_version(self):
        manifest = r.tomllib.loads((r.ROOT / "Cargo.toml").read_text())["package"]
        inputs = dict(REHEARSE, version=manifest["version"], workflow_sha256=r.sha256(b"blob"))
        with patch.object(r.subprocess, "check_output", side_effect=[COMMIT.encode(), b"blob"] * 3) as git:
            r.check_checkout(r.parse_dispatch(inputs))
            self.assertEqual(git.call_args.args[0], ["git", "cat-file", "blob", f"{COMMIT}:{r.WORKFLOW}"])
            for change in (dict(version="0.0.0"), dict(workflow_sha256="0" * 64)):
                with self.assertRaises(ValueError):
                    r.check_checkout(r.parse_dispatch(inputs | change))
        with patch.object(r.subprocess, "check_output", return_value=b"other"), self.assertRaises(ValueError):
            r.check_checkout(r.parse_dispatch(inputs))

    def test_peel_and_refuse_moved_tag(self):
        tag = {"object": dict(type="tag", sha="e" * 40)}
        target = {"object": dict(type="commit", sha=COMMIT)}
        moved = {"object": dict(type="commit", sha="f" * 40)}
        with patch.object(r, "github", side_effect=[tag, target, target, tag, moved]):
            r.check_tag(r.parse_dispatch(PUBLISH))
            r.check_tag(r.parse_dispatch(PUBLISH))
            with self.assertRaisesRegex(ValueError, "remote tag"):
                r.check_tag(r.parse_dispatch(PUBLISH))


class MatrixTests(unittest.TestCase):
    run_row = dict(id=45, head_sha=COMMIT, event="push", status="completed", conclusion="success")
    jobs = [dict(name=name, status="completed", conclusion="success") for name in sorted(r.JOBS)]

    def test_single_successful_non_pr_run(self):
        runs = [dict(self.run_row, **change) for change in (dict(event="pull_request"), dict(head_sha="0" * 40),
                dict(status="in_progress"), dict(conclusion="failure"), dict(id=46), dict(id=47))]
        with patch.object(r, "github", side_effect=[{"workflow_runs": runs}, {"jobs": self.jobs[:-1]},
                                                   {"jobs": self.jobs[1:]}]) as gh:
            self.assertIsNone(r.full_matrix(COMMIT))
            self.assertEqual(gh.call_count, 3)
        for change in (dict(status="queued"), dict(conclusion="skipped"), dict(conclusion="failure")):
            jobs = [self.jobs[0] | change, *self.jobs[1:]]
            with patch.object(r, "github", side_effect=[{"workflow_runs": [self.run_row]}, {"jobs": jobs}]):
                self.assertIsNone(r.full_matrix(COMMIT))

    def test_search_pages_and_bound(self):
        skipped = {"workflow_runs": [dict(self.run_row, event="pull_request")] * 100}
        with patch.object(r, "github", side_effect=[skipped, {"workflow_runs": [self.run_row]},
                                                   {"jobs": self.jobs}]) as gh:
            self.assertEqual(r.full_matrix(COMMIT), 45)
            self.assertIn(f"ci.yml/runs?head_sha={COMMIT}&status=completed", gh.call_args_list[0].args[0])
            self.assertIn("page=2", gh.call_args_list[1].args[0])
        with patch.object(r, "github", return_value=skipped) as gh:
            self.assertIsNone(r.full_matrix(COMMIT))
            self.assertEqual(gh.call_count, 10)

    def test_only_publication_requires_ci_and_selects_writes(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as log:
            output = Path(tmp) / "output"
            with patch.dict(os.environ, GITHUB_OUTPUT=str(output)), patch.object(r, "check_tag"), \
                    patch.object(r, "full_matrix", side_effect=[OSError(), None, None, 45]):
                r.gate(r.parse_dispatch(REHEARSE))
                r.gate(r.parse_dispatch(REHEARSE))
                with self.assertRaisesRegex(ValueError, "full-matrix"):
                    r.gate(r.parse_dispatch(PUBLISH))
                r.gate(r.parse_dispatch(PUBLISH))
            self.assertIn("unavailable", log.getvalue())
            self.assertEqual(output.read_text(), "crates=false\nrebuild_crates=false\n" * 2 +
                             "crates=true\nrebuild_crates=true\n")


class InventoryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.enterContext(patch.dict(os.environ, GITHUB_REPOSITORY=REPO.lower()))
        self.crate = b"sealed bytes"
        (self.directory / KEY).write_bytes(self.crate)
        with redirect_stdout(io.StringIO()) as digest:
            r.main(["inventory", str(self.directory), "--commit", COMMIT, "--version", VERSION, "--repository", REPO])
        self.data = (self.directory / "inventory.json").read_bytes()
        self.dispatch = r.parse_dispatch(dict(PUBLISH, inventory_sha256=digest.getvalue().strip()))

    def test_inventory_binding_and_rebuild(self):
        d = self.dispatch
        self.assertEqual(r.load_sealed(self.directory, d), self.crate)
        with self.assertRaisesRegex(ValueError, "digest"):
            r.load_inventory(self.data.rstrip(), d)
        for changes in (dict(version="1.0.0"), dict(commit="0" * 40), dict(rebuild="")):
            with self.assertRaises(ValueError):
                r.load_inventory(self.data, replace(d, **changes))
        with patch.dict(os.environ, GITHUB_REPOSITORY="other/project"), self.assertRaises(ValueError):
            r.load_inventory(self.data, d)
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            rebuilt = Path(tmp)
            (rebuilt / KEY).write_bytes(self.crate)
            r.compare_rebuild(d, self.directory, rebuilt)
            (rebuilt / KEY).write_bytes(b"other")
            with self.assertRaisesRegex(ValueError, "rebuild"):
                r.compare_rebuild(d, self.directory, rebuilt)
        (self.directory / KEY).write_bytes(b"sealed byteS")
        with self.assertRaisesRegex(ValueError, "digest"):
            r.load_sealed(self.directory, d)

    def test_refuse_ambiguous_inventory(self):
        original = json.loads(self.data)
        self.assertEqual(original["format"], "regen.release-inventory/1")
        self.assertEqual(original["children"][0]["id"], CHILD)
        entry, child = original["files"][0], original["children"][0]
        for change in (dict(files=[]), dict(files=[entry, entry]), dict(children=[child, child]),
                       dict(files=[dict(entry, length=True)]), dict(files=[dict(entry, reproducible=1)]),
                       dict(files=[dict(entry, key="../outside")]), dict(format="other"), dict(extra=True),
                       dict(children=[dict(child, cksum="e" * 64)]), dict(children=[dict(child, id="other")])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                r.load_inventory(json.dumps(original | change).encode())
        for data in (b'{"format":"other",' + self.data[1:], b'{"a":NaN}', b" " * (r.MIB + 1)):
            with self.assertRaises(ValueError):
                r.load_inventory(data)

    def test_unpublished_draft_and_both_asset_bindings(self):
        draft = dict(id=123, draft=True, tag_name="transfer")
        inventory = dict(id=456, name="inventory.json", state="uploaded", size=len(self.data))
        crate = dict(id=457, name=KEY, state="uploaded", size=len(self.crate))
        destination = self.directory / "transfer"
        for release, assets, data in [(dict(draft, draft=False), [inventory, crate], self.crate),
                                      (draft, [inventory, crate, crate], self.crate),
                                      (draft, [dict(inventory, id=1), crate], self.crate),
                                      (draft, [inventory, dict(crate, digest="wrong")], self.crate),
                                      (draft, [inventory, crate], self.crate[:-1]),
                                      (draft, [inventory, crate], b"sealed byteS")]:
            with patch.object(r, "github", side_effect=[release, assets, self.data, data]), self.assertRaises(ValueError):
                r.fetch_bundle(self.dispatch, destination)
            self.assertFalse(destination.exists())
        with patch.object(r, "github", side_effect=[draft, [crate, inventory], self.data, self.crate]), \
                redirect_stdout(io.StringIO()):
            r.fetch_bundle(self.dispatch, destination)
        self.assertEqual(r.load_sealed(destination, self.dispatch), self.crate)


def archive(manifest=None, extra=()):
    if manifest is None:
        manifest = f'[package]\nname="critx-cert"\nversion="{VERSION}"\nreadme="README.crates.md"\n'
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as crate:
        for name, value in [("Cargo.toml", manifest), ("README.crates.md", "Example"), *extra]:
            entry = tarfile.TarInfo(f"{KEY[:-6]}/{name}")
            entry.size = len(value.encode())
            crate.addfile(entry, io.BytesIO(value.encode()))
    return data.getvalue()


class SealTests(unittest.TestCase):
    def test_metadata_and_index_cover_cert_dependencies(self):
        manifest = (r.ROOT / "Cargo.toml").read_text()
        version = r.tomllib.loads(manifest)["package"]["version"]
        manifest = manifest.replace(f'version = "{version}"', f'version = "{VERSION}"', 1)
        manifest += '\n[build-dependencies]\nalias = {package="real", version="1.2.3"}\n'
        data = archive(manifest)
        meta = r.metadata(data, VERSION)
        self.assertEqual(meta["readme"], "Example")
        deps = {d["name"]: d for d in meta["deps"]}
        self.assertEqual(deps["critx-wire"]["version_req"], "=0.4.0")
        self.assertEqual(deps["regen-build"]["version_req"], "=2.2.0")
        self.assertEqual(deps["libc"]["version_req"], "^0.2")
        self.assertTrue(deps["regen-db"]["optional"])
        self.assertFalse(deps["critx-protocol"]["default_features"])
        self.assertEqual(deps["winapi-util"]["target"], "cfg(windows)")
        self.assertEqual(deps["syn"]["kind"], "dev")
        self.assertEqual(deps["real"]["explicit_name_in_toml"], "alias")
        index = r.index_row(meta, r.sha256(data))
        self.assertEqual(index["cksum"], r.sha256(data))
        alias, = (d for d in index["deps"] if d["name"] == "alias")
        self.assertEqual((alias["package"], alias["req"], alias["kind"]), ("real", "^1.2.3", "build"))
        self.assertEqual(r.index_path("critx-cert"), "cr/it/critx-cert")
        with self.assertRaisesRegex(ValueError, "crates.io dependency"):
            r.metadata(archive(manifest.replace('package="real"', 'path="local"')), VERSION)

    def test_refuse_wrong_and_ambiguous_packages(self):
        for data in (b"not gzip", archive("bad"), archive(extra=[("Cargo.toml", "again")]),
                     archive(extra=[("../other", "x")]), archive('''[package]
name = "other"
version = "1.0.0"''')):
            with self.assertRaises(ValueError):
                r.metadata(data, VERSION)

    def test_require_committed_registry_bindings_and_exact_packaged_lock(self):
        root = (r.NAME, VERSION)
        wire = ("critx-wire", "0.4.0")
        other = ("other", "1.0.0")
        before = {root: (None, None), wire: (r.SOURCE, "b" * 64), other: (r.SOURCE, "a" * 64)}
        r.check_resolution(before, VERSION)
        r.check_resolution(before, VERSION, original=before)
        for key in (wire, other):
            for binding in ((None, None), ("git", "a" * 64), (r.SOURCE, None), (r.SOURCE, "a" * 63),
                            (r.SOURCE, "g" * 64), (r.SOURCE, 1)):
                with self.subTest(key=key, binding=binding), self.assertRaisesRegex(ValueError, "registry binding"):
                    r.check_resolution(before | {key: binding}, VERSION)
        for changed in (before | {other: (r.SOURCE, "c" * 64)}, before | {wire: (None, None)},
                        before | {("other", "2.0.0"): (r.SOURCE, "d" * 64)}, before | {root: (r.SOURCE, "a" * 64)}):
            with self.assertRaises(ValueError):
                r.check_resolution(changed, VERSION, original=before)
        with self.assertRaisesRegex(ValueError, "lockfile"):
            r.metadata(archive(), VERSION, original=before)
        with self.assertRaisesRegex(ValueError, "package or version"):
            r.metadata(archive(extra=[("Cargo.lock", "package = []")]), VERSION, original=before)

    def test_cache_index_and_lock_must_all_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            overlay = home / "overlay"
            path = home / "registry/index/index.crates.io-test/.cache/3/s/syn"
            path.parent.mkdir(parents=True)
            row = json.dumps(dict(name="syn", vers="3.0.9", cksum=r.sha256(b"cache"))).encode()
            path.write_bytes(b"\x03\x02\0\0\0etag\0003.0.9\0" + row + b"\0")
            crate = home / "registry/cache/index.crates.io-test/syn-3.0.9.crate"
            crate.parent.mkdir(parents=True)
            crate.write_bytes(b"cache")
            lock = {("syn", "3.0.9"): (r.SOURCE, r.sha256(b"cache"))}
            r.populate(home, overlay, lock)
            self.assertEqual((overlay / "index/3/s/syn").read_bytes(), row + b"\n")
            self.assertEqual((overlay / crate.name).read_bytes(), b"cache")
            crate.write_bytes(b"other")
            with self.assertRaisesRegex(ValueError, "cache mismatch"):
                r.populate(home, overlay, lock)
            with self.assertRaisesRegex(ValueError, "index mismatch"):
                r.populate(home, overlay, {("syn", "3.0.9"): (r.SOURCE, r.sha256(b"other"))})


class RegistryTests(unittest.TestCase):
    def setUp(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory = work / "sealed"
        self.directory.mkdir()
        lock = work / "Cargo.lock"
        lock.write_text(f'[[package]]\nname = "critx-cert"\nversion = "{VERSION}"\n')
        self.enterContext(patch.object(r, "CHECKOUT_LOCK", lock))
        self.crate = archive(extra=[("Cargo.lock", lock.read_text())])
        (self.directory / KEY).write_bytes(self.crate)
        self.token = "synthetic-token-for-loopback"
        self.summary = work / "summary"
        self.enterContext(patch.dict(os.environ, context() | dict(CRATES_IO_TOKEN=self.token,
            CRATES_IO_OWNER="fixture", GH_TOKEN="synthetic-github", GITHUB_STEP_SUMMARY=str(self.summary)), clear=True))
        with redirect_stdout(io.StringIO()) as digest:
            r.main(["inventory", str(self.directory), "--commit", COMMIT, "--version", VERSION])
        self.inputs = dict(PUBLISH, inventory_sha256=digest.getvalue().strip())
        os.environ["DISPATCH_INPUTS"] = json.dumps(self.inputs)
        self.enterContext(patch.object(r, "check_checkout"))
        self.tag = self.enterContext(patch.object(r, "check_tag"))
        self.log = self.enterContext(redirect_stdout(io.StringIO()))
        self.sleep = self.enterContext(patch.object(r.time, "sleep"))
        self.puts = []
        self.replies = []
        self.api = self.checksum = self.static = None
        self.owner = "fixture"
        case = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def answer(self, status, data, **headers):
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(data if isinstance(data, bytes) else json.dumps(data).encode())

            def do_GET(self):
                if "Authorization" in self.headers:
                    return self.answer(403, {})
                if self.path == "/api/v1/crates/critx-cert":
                    versions = [dict(num="0.2.0")]
                    if case.api:
                        versions.append(dict(num=VERSION, checksum=case.api))
                    return self.answer(200, dict(crate=dict(id="critx-cert"), versions=versions))
                if self.path == "/api/v1/crates/critx-cert/owners":
                    return self.answer(200, dict(users=[dict(login=case.owner)]))
                if self.path == "/index/cr/it/critx-cert":
                    rows = [dict(name="critx-cert", vers="0.2.0", cksum="e" * 64)]
                    if case.checksum:
                        rows.append(dict(name="critx-cert", vers=VERSION, cksum=case.checksum))
                    return self.answer(200, "\n".join(map(json.dumps, rows)).encode())
                if self.path == f"/crates/critx-cert/{KEY}" and case.static:
                    return self.answer(200, case.static)
                return self.answer(404, {})

            def do_PUT(self):
                if self.path != "/api/v1/crates/new" or self.headers.get("Authorization") != case.token:
                    return self.answer(403, {})
                body = self.rfile.read(int(self.headers["Content-Length"]))
                size, = struct.unpack_from("<I", body)
                length, = struct.unpack_from("<I", body, 4 + size)
                data = body[8 + size:]
                case.puts.append((json.loads(body[4:4 + size]), length, data))
                if case.replies:
                    status, headers = case.replies.pop(0)
                    return self.answer(status, {"errors": [{"detail": case.token}]}, **headers)
                case.checksum = case.api = r.sha256(data)
                case.static = data
                return self.answer(200, {"ok": True})

        server = HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        thread = Thread(target=server.serve_forever, kwargs=dict(poll_interval=0.01))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_port}"
        self.enterContext(patch.multiple(r, API=base + "/api/v1/crates", INDEX=base + "/index", STATIC=base + "/crates"))

    def invoke(self, command):
        path = self.directory / "inventory.json" if command == "settle" else self.directory
        r.main([command, str(path)])

    def test_preflight_publish_readback_and_idempotence(self):
        self.invoke("settle")
        self.invoke("preflight")
        self.assertIn(f"{CHILD}\topen", self.log.getvalue())
        self.assertIn("not written yet", self.log.getvalue())
        self.assertFalse(self.puts)
        self.invoke("publish-crates")
        self.invoke("settle")
        self.invoke("preflight")
        self.invoke("publish-crates")
        self.assertEqual(self.puts, [(r.metadata(self.crate, VERSION), len(self.crate), self.crate)])
        self.assertIn(f"{CHILD}\tapplied", self.log.getvalue())
        self.assertIn("already written", self.log.getvalue())
        self.assertIn("already-present-identical", self.log.getvalue())
        lines = self.summary.read_text().splitlines()
        self.assertEqual([line.split()[1][1:] for line in lines],
                         "BEGIN START SEND END FINISH BEGIN START END FINISH".split())
        self.assertIn("inventory=" + self.inputs["inventory_sha256"], lines[0])
        self.assertIn(f"SEND {PUBLISH['correlation']} {CHILD} 1", lines[2])
        self.assertIn("crates completed run=42", lines[4])

    def test_owner_divergence_and_conflicting_destination_are_held(self):
        correct, wrong = r.sha256(self.crate), "b" * 64
        for self.owner, self.api, self.checksum, self.static in [
                ("other", None, None, None), ("fixture", correct, None, None), ("fixture", None, correct, self.crate),
                ("fixture", wrong, correct, self.crate), ("fixture", wrong, wrong, self.crate),
                ("fixture", correct, correct, b"other"), ("fixture", correct, correct, None)]:
            for cmd in ("preflight", "publish-crates", "settle"):
                with self.subTest(cmd=cmd, owner=self.owner, checksum=self.checksum), self.assertRaises(ValueError):
                    self.invoke(cmd)
        self.assertIn(f"{CHILD}\theld", self.log.getvalue())
        self.assertFalse(self.puts)

    def test_rate_limit_rechecks_tag_and_preserves_bytes(self):
        self.replies.append((429, {"retry-after": "4"}))
        self.invoke("publish-crates")
        self.sleep.assert_called_once_with(5)
        self.assertEqual(len(self.puts), 2)
        self.assertEqual(self.puts[0], self.puts[1])
        self.assertEqual(self.tag.call_count, 2)
        self.assertIn(f"SEND {PUBLISH['correlation']} {CHILD} 2", self.log.getvalue())
        with patch.object(r.time, "time", return_value=0):
            self.assertEqual(r.retry_delay({"Retry-After": "Thu, 01 Jan 1970 00:01:00 GMT"}), 61)

    def test_refusal_and_secret_redaction(self):
        self.assertEqual(r.redact(self.token + " synthetic-github"), "*** ***")
        self.replies.extend([(429, {"Retry-After": "9000"}), (403, {})])
        for _ in range(2):
            with self.assertRaises(ValueError):
                self.invoke("publish-crates")
        self.sleep.assert_not_called()
        self.assertEqual(len(self.puts), 2)
        self.assertIn("refused", self.log.getvalue())
        self.assertIn("crates stopped", self.log.getvalue())
        self.assertNotIn(self.token, self.log.getvalue() + self.summary.read_text())

    def test_expiry_at_send_prevents_upload(self):
        with patch.object(r.Dispatch, "check_time", side_effect=[None, ValueError("expired")]), \
                self.assertRaisesRegex(ValueError, "expired"):
            self.invoke("publish-crates")
        self.assertFalse(self.puts)
        self.assertIn(f"{CHILD} failed", self.log.getvalue())
