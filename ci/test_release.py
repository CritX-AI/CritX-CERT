# SPDX-License-Identifier: SUL-1.0
"""Release protocol tests use synthetic dispatches and local destinations only."""

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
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
        with patch.object(r, "github", side_effect=[tag, target, target, tag, {"object": dict(type="commit", sha="f"*40)}]):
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
