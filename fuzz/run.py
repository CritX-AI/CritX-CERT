#!/usr/bin/env python3
"""Build with nightly and run the LLVM libFuzzer runtime on Linux x86_64."""
# Adapted from ReGen's Apache-2.0 fuzz runner.
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

FUZZ = Path(__file__).resolve().parent
TARGET = "x86_64-unknown-linux-gnu"
NIGHTLY = "+nightly-2026-11-15"
RSS_MIB = 1536


def digests(directory):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(directory.iterdir()) if p.is_file()}


def batch_worker(manifest):
    jobs = json.loads(manifest.read_text())
    processes = []
    for log, command in jobs:
        with open(log, "w") as output:
            try:
                processes.append(subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT))
            except OSError as error:
                print(error, file=output)
                processes.append(None)
    manifest.write_text(json.dumps([p.wait() if p is not None else 127 for p in processes]))


def run_session(args, jobs):
    if args.jobs == 1:
        (log, command), = jobs
        with log.open("w") as output:
            result = subprocess.run([*args.runner, *command], stdout=output, stderr=subprocess.STDOUT)
        return [result.returncode]

    with TemporaryDirectory(dir=args.output) as directory:
        manifest = Path(directory).resolve() / "batch.json"
        manifest.write_text(json.dumps([(str(log), command) for log, command in jobs]))
        result = subprocess.run([*args.runner, sys.executable, str(FUZZ / "run.py"), "--worker", str(manifest)])
        if result.returncode:
            return [result.returncode] * len(jobs)
        return json.loads(manifest.read_text())


def campaign(args, build, selected):
    passed = True
    for start in range(0, len(selected), args.jobs):
        active = {}
        for target in selected[start:start + args.jobs]:
            dest = args.output / target
            corpus = dest / "corpus"
            shutil.copytree(FUZZ / "corpus" / target, corpus)
            (dest / "artifacts").mkdir()
            record = {"target": target, "seconds_requested": args.seconds, "jobs": args.jobs, "initial": digests(corpus),
                      "completed": False, "runs": 0, "seconds": 0, "sessions": []}
            (dest / "result.json").write_text(json.dumps(record, indent=2))
            active[target] = record

        remaining = args.seconds
        index = 1
        while active:
            # Keep each target's evolved corpus between bounded sessions.
            budget = min(1200, remaining)
            jobs = []
            for target in active:
                dest = args.output / target
                command = ["env", "CERT_FUZZ_TARGET=" + target, str(build / TARGET / "release" / "cert-fuzz"),
                           str(dest / "corpus"), f"-seed={index}", "-max_len=65536", f"-rss_limit_mb={RSS_MIB}",
                           "-timeout=15", f"-max_total_time={budget}", f"-artifact_prefix={dest / 'artifacts'}/"]
                jobs.append((dest / f"libfuzzer-{index}.log", command))
            exit_codes = run_session(args, jobs)
            for target, (log, command), code in zip(list(active), jobs, exit_codes, strict=True):
                record = active[target]
                dest = args.output / target
                text = log.read_text(errors="replace") if log.exists() else ""
                elapsed = re.search(r"Done (\d+) runs in (\d+) second", text)
                runs, seconds = map(int, elapsed.groups()) if elapsed else (0, 0)
                record["sessions"].append(dict(command=command, exit=code, runs=runs, seconds=seconds))
                record["seconds"] += seconds
                record["runs"] += runs
                record.update(final=digests(dest / "corpus"), artifacts=digests(dest / "artifacts"))
                failed = code != 0 or seconds < budget or not runs
                record["completed"] = not failed and remaining == budget
                done = failed or record["completed"]
                (dest / "result.json").write_text(json.dumps(record, indent=2) + ("\n" if done else ""))
                if done:
                    del active[target]
                    print(target, record["runs"], record["seconds"], "complete" if record["completed"] else "incomplete", flush=True)
                    passed &= record["completed"]
            remaining -= budget
            index += 1
    return 0 if passed else 1


def main():
    targets = sorted(p.stem for p in (FUZZ / "src/readers").glob("*.rs"))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=["all", *targets])
    parser.add_argument("--seconds", type=int, default=3600)
    parser.add_argument("--jobs", type=int, default=1,
                        help=f"targets per batch (default: 1); budget N × {RSS_MIB:,} MiB RSS plus a margin")
    parser.add_argument("--output", type=Path, required=True, help="new campaign directory")
    parser.add_argument("--config", type=Path, help="Cargo overlay for unpublished dependencies")
    parser.add_argument("--runner", nargs=argparse.REMAINDER, default=[], help="command prefix for each build and each batch session (last option)")
    argv = sys.argv[1:]
    # ArgumentParser treats a literal -- as its own separator even with REMAINDER.
    if "--runner" in argv:
        boundary = argv.index("--runner")
        args = parser.parse_args(argv[:boundary])
        args.runner = argv[boundary + 1:]
    else:
        args = parser.parse_args(argv)
    if args.seconds < 1:
        parser.error("--seconds must be positive")
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    args.output.mkdir(parents=True, exist_ok=False)
    env = os.environ.copy()
    runtime = subprocess.check_output(["clang++", "-print-file-name=libclang_rt.fuzzer-x86_64.a"], text=True).strip()
    if not Path(runtime).is_file():
        sys.exit("Clang's x86_64 libFuzzer runtime is not installed")
    flags = ("-Zsanitizer=address -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 "
                        "-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table "
                        f"-Cllvm-args=-sanitizer-coverage-trace-compares -Clinker=clang++ -Clink-arg={runtime} -Clink-arg=-lstdc++")
    build = Path(env.get("CARGO_TARGET_DIR", FUZZ / "target")).resolve()
    selected = targets if args.target == "all" else [args.target]
    # Supply instrumentation to Cargo even when the validation runner clears RUSTFLAGS.
    env.pop("RUSTFLAGS", None)
    command = [*args.runner, "cargo", NIGHTLY, "build", "--config", "build.rustflags=" + json.dumps(flags),
               *(["--config", str(args.config.resolve())] if args.config else []), "--locked", "--offline",
               "--release", "--target", TARGET, "--target-dir", str(build)]
    # Separate the instrumented library build from linking the executables, so
    # neither job consumes the other's memory or wall-time budget.
    subprocess.run([*command, "--lib"], cwd=FUZZ, env=env, check=True)
    subprocess.run([*command, "--bin", "cert-fuzz"], cwd=FUZZ, env=env, check=True)
    return campaign(args, build, selected)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--worker":
        batch_worker(Path(sys.argv[2]))
        sys.exit(0)
    sys.exit(main())
