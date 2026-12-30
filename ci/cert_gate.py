#!/usr/bin/env python3
"""Run fail-closed CritX CERT checks for CI, local development, and release gates."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import NoReturn

SAFE_KEY = re.compile(r"^[A-Za-z0-9_./-]+$")
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
MAX_CASE_BYTES = 1_048_576
MAX_EXAM_BYTES = 67_108_864
MAX_DIAG_BYTES = 4096
MAX_FILES = 16_384
MAX_FILE_BYTES = 268_435_456
MAX_TOTAL_BYTES = 4_294_967_296
REFUSAL_FIELDS = (
    "code",
    "key",
    "pointer",
    "node_pointer",
    "inventory_key",
    "position",
    "next",
    "budget",
    "observed",
    "ceiling",
    "message",
)


def sanitize_log(value: object, limit: int = 256) -> str:
    """Escape control and bidi format characters and bound a diagnostic value to a single line."""
    if limit < 0:
        limit = 0
    raw = str(value)
    parts: list[str] = []
    length = 0
    truncated = False
    for ch in raw:
        code = ord(ch)
        if (
            code < 32
            or 127 <= code <= 159
            or 0xD800 <= code <= 0xDFFF
            or code in (0x061C, 0x200E, 0x200F)
            or 0x2028 <= code <= 0x202E
            or 0x2066 <= code <= 0x2069
        ):
            piece = ch.encode("unicode_escape").decode("ascii")
        else:
            piece = ch
        if length + len(piece) > limit:
            truncated = True
            break
        parts.append(piece)
        length += len(piece)
    text = "".join(parts)
    return f"{text}..." if truncated else text


def fail(message: str) -> NoReturn:
    print(f"cert_gate: error: {sanitize_log(message, limit=4096)}", file=sys.stderr, flush=True)
    raise SystemExit(1)


def resolve_cert(explicit: Path | None) -> str:
    if explicit is not None:
        if not explicit.is_file():
            fail(f"missing critx-cert executable: {sanitize_log(explicit)}")
        return str(explicit.resolve())
    found = shutil.which("critx-cert")
    if not found:
        fail("critx-cert not found on PATH; pass --cert or install critx-cert")
    return found


def validate_rel_key(raw: str) -> str:
    if not raw or len(raw.encode("utf-8")) > 1024 or not SAFE_KEY.fullmatch(raw):
        fail(f"invalid artifact key: {sanitize_log(raw)}")
    parts = raw.split("/")
    if any(part in ("", ".", "..") or len(part.encode("utf-8")) > 128 for part in parts):
        fail(f"unsafe relative artifact key: {sanitize_log(raw)}")
    return raw


def parse_required_sha(raw_sha: object, case_key: str, key: str) -> str:
    if not isinstance(raw_sha, str):
        fail(f"{case_key}: missing sha256 digest for {key}")
    digest = raw_sha.removeprefix("sha256:")
    if not SHA256_HEX.fullmatch(digest):
        fail(f"{case_key}: invalid sha256 digest for {key}: {sanitize_log(raw_sha)}")
    return digest


def hash_bounded_file(path: Path, max_bytes: int, label: str) -> tuple[int, str]:
    if path.is_symlink() or not path.is_file():
        fail(f"missing or non-regular file: {sanitize_log(label)}")
    size = path.stat().st_size
    if size > max_bytes:
        fail(f"{sanitize_log(label)} exceeds {max_bytes}-byte limit ({size} bytes)")
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    return size, digest


def collect_case_bindings(case_doc: dict[str, object], case_key: str) -> dict[str, str | None]:
    expected: dict[str, str | None] = {validate_rel_key(case_key): None}
    nodes = case_doc.get("nodes")
    if not isinstance(nodes, list):
        fail(f"{case_key}: expected nodes array")
    for node in nodes:
        if not isinstance(node, dict):
            continue
        evidence = node.get("evidence")
        if isinstance(evidence, dict) and isinstance(evidence.get("path"), str):
            key = validate_rel_key(evidence["path"])
            digest = parse_required_sha(evidence.get("sha256"), case_key, key)
            if key in expected and expected[key] not in (None, digest):
                fail(f"{case_key}: conflicting expected digests for {key}")
            expected[key] = digest
        cites = node.get("cites")
        if isinstance(cites, list):
            for cite in cites:
                if isinstance(cite, dict) and isinstance(cite.get("path"), str):
                    key = validate_rel_key(cite["path"])
                    digest = parse_required_sha(cite.get("sha256"), case_key, key)
                    if key in expected and expected[key] not in (None, digest):
                        fail(f"{case_key}: conflicting expected digests for {key}")
                    expected[key] = digest
    if len(expected) > MAX_FILES:
        fail(f"{case_key}: cited file count {len(expected)} exceeds {MAX_FILES}")
    return expected


def check_case(args: argparse.Namespace) -> None:
    repo = args.repo.resolve()
    case_key = validate_rel_key(args.case)
    case_path = repo / case_key
    if case_path.is_symlink():
        fail(f"{case_key}: refusing symlinked case file")
    resolved_case = case_path.resolve()
    if not resolved_case.is_relative_to(repo) or not resolved_case.is_file():
        fail(f"missing case file {case_key} under {sanitize_log(repo)}")
    case_size = resolved_case.stat().st_size
    if case_size > MAX_CASE_BYTES:
        fail(f"{case_key}: exceeds {MAX_CASE_BYTES}-byte case limit ({case_size} bytes)")
    try:
        case_doc = json.loads(resolved_case.read_bytes().decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        fail(f"{case_key}: invalid UTF-8 JSON: {sanitize_log(exc)}")
    if not isinstance(case_doc, dict):
        fail(f"{case_key}: expected JSON object")

    expected = collect_case_bindings(case_doc, case_key)
    verified: dict[str, tuple[Path, int, str]] = {}
    total_bytes = 0
    for key, pinned_sha in sorted(expected.items()):
        candidate = repo / key
        if candidate.is_symlink():
            fail(f"{case_key}: refusing symlinked original {key}")
        src = candidate.resolve()
        if not src.is_relative_to(repo) or not src.is_file():
            fail(f"{case_key}: missing bound original {key}")
        byte_len, actual_sha = hash_bounded_file(src, MAX_FILE_BYTES, f"{case_key}:{key}")
        total_bytes += byte_len
        if total_bytes > MAX_TOTAL_BYTES:
            fail(f"{case_key}: aggregate bound bytes exceed {MAX_TOTAL_BYTES}")
        if pinned_sha is not None and actual_sha != pinned_sha:
            fail(f"{case_key}: digest mismatch at {key}: expected {pinned_sha}, got {actual_sha}")
        verified[key] = (src, byte_len, actual_sha)

    if args.bindings_only:
        print(
            f"cert_gate: verified {len(verified)} bound originals for {sanitize_log(repo.name)}/{case_key}",
            flush=True,
        )
        return

    cert = resolve_cert(args.cert)
    if args.input is not None:
        inv_key = validate_rel_key(args.input)
        subprocess.run(
            [cert, "assurance-case-check", case_key, "--input", inv_key, "--format", args.format],
            cwd=repo,
            check=True,
        )
        return

    with tempfile.TemporaryDirectory(prefix="critx-cert-case-") as tmp:
        stage = Path(tmp).resolve()
        entries = []
        for key in sorted(verified):
            src, byte_len, actual_sha = verified[key]
            dst = stage / key
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            entries.append({"key": key, "byte_len": byte_len, "sha256": actual_sha})
        (stage / "inventory.json").write_text(
            json.dumps({"format": "critx.inventory/1", "entries": entries}, indent=2) + "\n",
            encoding="utf-8",
        )
        subprocess.run(
            [cert, "assurance-case-check", case_key, "--input", "inventory.json", "--format", args.format],
            cwd=stage,
            check=True,
        )


def unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON object key")
    return obj


def read_bounded_bytes(path: Path, max_bytes: int = MAX_DIAG_BYTES) -> tuple[bytes, int]:
    """Read at most max_bytes from a regular non-symlink file; return (bytes, total_size)."""
    if path.is_symlink() or not path.is_file():
        return b"", 0
    size = path.stat().st_size
    if size <= 0:
        return b"", 0
    with path.open("rb") as handle:
        return handle.read(max_bytes), size


def read_bounded_excerpt(path: Path, max_bytes: int = MAX_DIAG_BYTES, limit: int = 512) -> str:
    raw, size = read_bounded_bytes(path, max_bytes)
    if not raw:
        return ""
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return ""
    excerpt = sanitize_log(text, limit=limit)
    if size > max_bytes and not excerpt.endswith("..."):
        excerpt = f"{excerpt}..."
    return excerpt


def format_refusal_diagnostics(exam_path: Path, stderr_path: Path) -> str:
    parts: list[str] = []
    raw, size = read_bounded_bytes(exam_path, MAX_DIAG_BYTES)
    if raw:
        parsed: dict[str, object] | None = None
        if size <= MAX_DIAG_BYTES:
            try:
                candidate = json.loads(
                    raw.decode("utf-8"),
                    object_pairs_hook=unique_json_object,
                )
            except (UnicodeDecodeError, ValueError, RecursionError):
                candidate = None
            if isinstance(candidate, dict):
                parsed = candidate
        if parsed is not None:
            fields = [
                f"{field}={sanitize_log(parsed[field])}"
                for field in REFUSAL_FIELDS
                if field in parsed and parsed[field] is not None
            ]
            if fields:
                parts.append("refusal: " + " ".join(fields))
            else:
                excerpt = sanitize_log(raw.decode("utf-8", errors="replace").strip(), limit=512)
                if excerpt:
                    parts.append(f"output={excerpt}")
        else:
            text = raw.decode("utf-8", errors="replace").strip()
            if text:
                excerpt = sanitize_log(text, limit=512)
                if size > MAX_DIAG_BYTES and not excerpt.endswith("..."):
                    excerpt = f"{excerpt}..."
                parts.append(f"output={excerpt}")
    stderr_excerpt = read_bounded_excerpt(stderr_path, MAX_DIAG_BYTES, limit=512)
    if stderr_excerpt:
        parts.append(f"stderr={stderr_excerpt}")
    return "; ".join(parts)


def verify_ignored_only_examination(exam: object) -> tuple[int, int]:
    """Accept an exit-1 examination only when required non-passes are all ignored test members."""
    if not isinstance(exam, dict) or exam.get("format") != "critx.examination/1":
        fail("invalid test examination")
    obligations = exam.get("obligations")
    if not isinstance(obligations, list) or not obligations:
        fail("missing test obligations")
    passed = 0
    ignored = 0
    for ob in obligations:
        if not isinstance(ob, dict) or "required" not in ob or type(ob["required"]) is not bool:
            fail("invalid test obligation")
        if not ob["required"]:
            continue
        if ob.get("outcome") == "pass":
            if ob.get("criterion") == "test-member" and ob.get("reason") == "observed_pass":
                passed += 1
            continue
        if (
            ob.get("criterion") == "test-member"
            and ob.get("outcome") == "unknown"
            and ob.get("reason") == "ignored"
        ):
            ignored += 1
            continue
        criterion = sanitize_log(ob.get("criterion"))
        outcome = sanitize_log(ob.get("outcome"))
        reason = sanitize_log(ob.get("reason"))
        target = ob.get("target")
        if target is not None:
            fail(
                f"unaccepted test obligation {criterion}:{outcome}:{reason} "
                f"(target={sanitize_log(target)})"
            )
        fail(f"unaccepted test obligation {criterion}:{outcome}:{reason}")
    if passed < 1 or ignored < 1:
        fail("expected both observed passes and ignored tests")
    return passed, ignored


def check_junit(args: argparse.Namespace) -> None:
    cert = resolve_cert(args.cert)
    if args.discovery.is_symlink():
        fail(f"refusing symlinked test discovery manifest: {sanitize_log(args.discovery)}")
    if args.report.is_symlink():
        fail(f"refusing symlinked JUnit report: {sanitize_log(args.report)}")
    discovery = args.discovery.resolve()
    report = args.report.resolve()
    hash_bounded_file(discovery, MAX_FILE_BYTES, f"discovery:{discovery}")
    hash_bounded_file(report, MAX_FILE_BYTES, f"junit:{report}")
    with tempfile.TemporaryDirectory(prefix="critx-cert-junit-") as tmp:
        stage = Path(tmp).resolve()
        shutil.copyfile(discovery, stage / "discovery.json")
        shutil.copyfile(report, stage / "junit.xml")
        exam_path = stage / "examination.json"
        stderr_path = stage / "stderr.txt"
        with exam_path.open("wb") as exam_out, stderr_path.open("wb") as stderr_out:
            result = subprocess.run(
                [
                    cert,
                    "test",
                    "junit.xml",
                    "--reader",
                    "junit",
                    "--discovery",
                    "discovery.json",
                    "--format",
                    "json",
                ],
                cwd=stage,
                stdin=subprocess.DEVNULL,
                stdout=exam_out,
                stderr=stderr_out,
            )
        if result.returncode == 0:
            print("cert_gate: junit examination passed", flush=True)
            return
        if result.returncode != 1:
            details = format_refusal_diagnostics(exam_path, stderr_path)
            if details:
                fail(f"CERT examination failed with exit status {result.returncode} ({details})")
            fail(f"CERT examination failed with exit status {result.returncode}")
        stderr_excerpt = read_bounded_excerpt(stderr_path, MAX_DIAG_BYTES, limit=512)
        stderr_suffix = f" (stderr={stderr_excerpt})" if stderr_excerpt else ""
        if exam_path.is_symlink() or not exam_path.is_file():
            fail(f"missing or non-regular test examination output{stderr_suffix}")
        exam_size = exam_path.stat().st_size
        if exam_size > MAX_EXAM_BYTES:
            fail(
                f"test examination exceeds {MAX_EXAM_BYTES}-byte limit "
                f"({exam_size} bytes){stderr_suffix}"
            )
        try:
            exam = json.loads(
                exam_path.read_bytes().decode("utf-8"),
                object_pairs_hook=unique_json_object,
            )
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            fail(f"invalid test examination JSON: {sanitize_log(exc)}{stderr_suffix}")
        try:
            passed, ignored = verify_ignored_only_examination(exam)
        except SystemExit:
            if stderr_excerpt:
                print(f"cert_gate: stderr: {stderr_excerpt}", file=sys.stderr, flush=True)
            raise
        print(
            f"cert_gate: junit examination passed ({passed} observed_pass, {ignored} ignored)",
            flush=True,
        )


def check_add_bundle(args: argparse.Namespace) -> None:
    cert = resolve_cert(args.cert)
    bundle_dir = args.dir.resolve()
    bundle_key = validate_rel_key(args.bundle)
    inv_key = validate_rel_key(args.input)
    subprocess.run(
        [cert, "verify", bundle_key, "--reader", "critx.add-bundle/2", "--input", inv_key, "--format", "text"],
        cwd=bundle_dir,
        check=True,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cert_gate.py", description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_case = sub.add_parser("case", help="Check a Dialectical GSN /2 assurance case offline")
    p_case.add_argument("--cert", type=Path, help="critx-cert executable path")
    p_case.add_argument("--repo", type=Path, default=Path("."), help="repository root")
    p_case.add_argument("--case", default="assurance-case.json", help="relative case path")
    p_case.add_argument("--input", help="existing relative critx.inventory/1 path")
    p_case.add_argument("--format", choices=("text", "json", "junit"), default="text", help="CERT examination output format")
    p_case.add_argument("--bindings-only", action="store_true", help="check bound file digests without critx-cert")
    p_case.set_defaults(func=check_case)

    p_junit = sub.add_parser("junit", help="Check JUnit execution report against test discovery")
    p_junit.add_argument("--cert", type=Path, help="critx-cert executable path")
    p_junit.add_argument("--discovery", type=Path, required=True, help="nextest JSON or critx.test-discovery/1 file")
    p_junit.add_argument("--report", type=Path, required=True, help="JUnit XML report")
    p_junit.set_defaults(func=check_junit)

    p_bundle = sub.add_parser("add-bundle", help="Check a sealed critx.add-bundle/2 handoff offline")
    p_bundle.add_argument("--cert", type=Path, help="critx-cert executable path")
    p_bundle.add_argument("--dir", type=Path, default=Path("."), help="bundle directory")
    p_bundle.add_argument("--bundle", default="add-bundle.json", help="relative bundle key")
    p_bundle.add_argument("--input", default="inventory.json", help="relative inventory key")
    p_bundle.set_defaults(func=check_add_bundle)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.func(args)
    except subprocess.CalledProcessError as exc:
        fail(f"CERT examination failed with exit status {exc.returncode}")


if __name__ == "__main__":
    main()
