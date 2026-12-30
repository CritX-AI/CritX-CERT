# SPDX-License-Identifier: SUL-1.0
"""Run the checkout's first-use examples in one native shell session."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = {"linux": "sh", "macos": "sh", "windows": "powershell"}
EXAMPLES = {
    "README.md": {
        "Build and run": "powershell sh",
        "Check the files you received": "sh text",
        "Find a test missing from a report": "powershell sh text",
    },
    "docs/content/en/pages/getting-started.md": {
        "Build and run": "powershell sh",
        "Check the files you received": "sh text",
    },
}
FENCE = re.compile(rb"^```([^\r\n]*)\r?\n(.*?)^```\r?$", re.M | re.S)


def launch(step, spawn, argv, **kwargs):
    try:
        return spawn(argv, **kwargs)
    except OSError as error:
        raise OSError(f"{step}: could not start {argv[0]!r}: {error}") from error


def check_siblings():
    expected = None
    for page in EXAMPLES:
        clones = re.findall(r"^git clone --branch (v\d+\.\d+\.\d+) --depth 1 (\S+) \.\./([\w-]+)$",
                            (ROOT / page).read_text(encoding="utf-8"), re.M)
        if sorted(name for _, _, name in clones) != ["ReGen", "critx-foundation"]:
            raise ValueError(f"{page}: expected one revision each for Foundation and ReGen")
        pins = {name: (revision, url) for revision, url, name in clones}
        if pins["critx-foundation"][0] != "v0.4.0":
            raise ValueError(f"{page}: expected Foundation v0.4.0 for ADD v2")
        if expected is not None and pins != expected:
            raise ValueError(f"{page}: sibling clone revisions differ from README.md")
        expected = pins
    # CI consumes the same frozen commits as the build, including before release tags exist.
    frozen = {"ReGen": os.environ.get("CERT_REGEN_SHA"),
              "critx-foundation": os.environ.get("CERT_FOUNDATION_SHA")}
    if any(pin is not None for pin in frozen.values()) and not all(
        re.fullmatch(r"[0-9a-f]{40}", pin or "") for pin in frozen.values()
    ):
        raise ValueError("expected full CI commit SHAs for both siblings")
    # An external Cargo overlay can select a separate directory of frozen providers.
    siblings = Path(os.environ.get("CERT_SIBLINGS_DIR", ROOT.parent))
    for name, (revision, url) in expected.items():
        directory = siblings / name
        remedy = f"get the named source with: git clone --branch {revision} --depth 1 {url} ../{name}"
        if not (directory / "Cargo.toml").is_file():
            raise ValueError(f"../{name}: missing source tree; {remedy}")
        if pin := frozen[name]:
            head = launch(f"checking ../{name} commit", subprocess.run,
                          ["git", "-C", str(directory), "rev-parse", "HEAD"],
                          capture_output=True, text=True)
            if head.returncode or head.stdout.strip() != pin:
                raise ValueError(f"../{name}: expected HEAD at frozen commit {pin}")
            continue
        if not (directory / ".git").exists():
            print(f"../{name}: no Git metadata; cannot compare revision {revision}", flush=True)
            continue
        refs = launch(f"checking ../{name} release tag", subprocess.run,
                      ["git", "-C", str(directory), "rev-parse", "HEAD", f"refs/tags/{revision}^{{commit}}"],
                      capture_output=True, text=True)
        commits = refs.stdout.splitlines()
        if refs.returncode or len(commits) != 2 or commits[0] != commits[1]:
            raise ValueError(f"../{name}: expected HEAD at release tag {revision}; {remedy}")


def examples(platform):
    blocks = []
    for page, sections in EXAMPLES.items():
        chapters = re.split(rb"^(?:## |:::heading level=2 id=[\w-]+\r?\n)([^\r\n]+)\r?$",
                            (ROOT / page).read_bytes(), flags=re.M)
        for heading, shape in sections.items():
            location = f"{page}: {heading}"
            match = [body for title, body in zip(chapters[1::2], chapters[2::2])
                     if title == heading.encode()]
            parsed = FENCE.findall(match[0]) if len(match) == 1 else []
            if [kind for kind, _ in parsed] != shape.encode().split() or any(
                not body.strip() for _, body in parsed
            ):
                raise ValueError(f"{location}: expected these fences in order: {shape}")
            # Setup has no stdout. A single command block runs in both shells;
            # platform-specific blocks share one expected examination.
            expected = parsed.pop()[1] if parsed[-1][0] == b"text" else b""
            for kind, commands in parsed:
                if len(parsed) == 1 or kind == PLATFORMS[platform].encode():
                    blocks.append((location, commands, expected))
    return blocks


def shell_script(blocks, marker, powershell):
    if powershell:
        script = (b"[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)\n"
                  b"$ErrorActionPreference = 'Stop'\n"
                  b"[Console]::WriteLine($PSVersionTable.PSVersion.ToString())\n")
        proceed = b"if ([Console]::ReadLine() -ne 'continue') { exit 1 }\n"
    else:
        script = b"printf '%s\\n' ready\n"
        proceed = b"IFS= read -r reply && [ \"$reply\" = continue ] || exit 1\n"
    for _, commands, _ in blocks:
        # The documented examples use one complete command per line. Keep those
        # bytes intact; separate commands only to collect their exit statuses.
        for command in commands.splitlines(keepends=True):
            if powershell:
                script += (b"$global:LASTEXITCODE = 0\ntry {\n" + command
                           + b"$firstUseStatus = if ($?) { 0 } elseif ($LASTEXITCODE) { $LASTEXITCODE } else { 1 }\n"
                           + b"} catch { [Console]::Error.WriteLine($_); $firstUseStatus = 1 }\n"
                           + b"[Console]::WriteLine('" + marker + b"' + $firstUseStatus)\n"
                           + b"if ($firstUseStatus -ne 0) { exit $firstUseStatus }\n")
            else:
                script += (command + b"first_use_status=$?\n"
                           + b"printf '" + marker + b"%s\\n' \"$first_use_status\"\n"
                           + b"[ \"$first_use_status\" -eq 0 ] || exit \"$first_use_status\"\n")
        script += proceed
    return script


def read_result(pipe, marker):
    output = bytearray()
    for line in pipe:
        before, token, status = line.rpartition(marker)
        if token:
            output.extend(before)
            return int(status), bytes(output)
        output.extend(line)
    return None, bytes(output)


def compare_blocks(session, blocks, marker):
    passed = True
    for location, commands, expected in blocks:
        print(location)
        actual = b""
        running = True
        for command in commands.splitlines():
            if running:
                status, output = read_result(session.stdout, marker)
                actual += output
                result = "ok" if status == 0 else f"exit {status}" if status is not None else "no status"
                running = status == 0
            else:
                result = "not run"
            print(f"  {result}: {command.decode('utf-8')}")
        expected = expected.replace(b"\r\n", b"\n")
        actual = actual.replace(b"\r\n", b"\n")
        if expected != actual:
            for label, output in (("Expected", expected), ("Actual", actual)):
                print(f"  {label}:")
                for line in output.splitlines(keepends=True):
                    print(f"    {line.decode('utf-8', errors='backslashreplace')!r}")
                if not output:
                    print("    (no stdout)")
            passed = False
        if not running:
            return False
        session.stdin.write(b"continue\n")
        session.stdin.flush()
    return passed


def run(blocks, executable, powershell, scratch):
    env = os.environ.copy()
    marker = f"first-use-{uuid4().hex}:".encode()
    source = scratch / "commands"
    source.write_bytes(shell_script(blocks, marker, powershell))
    if powershell:
        env["CERT_FIRST_USE_SCRIPT"] = str(source)
        args = ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                "& ([scriptblock]::Create([IO.File]::ReadAllText($env:CERT_FIRST_USE_SCRIPT)))"]
    else:
        args = [str(source)]
        version = launch("probing shell version", subprocess.run, [executable, "--version"],
                         env=env, cwd=ROOT, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        lines = version.stdout.splitlines()
        if not lines and Path(executable).resolve().name == "dash" and shutil.which("dpkg-query"):
            version = launch("probing dash package version", subprocess.run, ["dpkg-query", "-W", "dash"],
                             stdout=subprocess.PIPE, text=True)
            lines = version.stdout.splitlines()
        print(f"Shell: {Path(executable).name} ({lines[0] if lines else 'version not reported'})", flush=True)
    with launch("running first-use examples", subprocess.Popen, [executable, *args], cwd=ROOT, env=env,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE) as session:
        try:
            ready = session.stdout.readline()
            if powershell:
                print(f"Shell: {Path(executable).name} ({ready.decode('utf-8').strip()})", flush=True)
            passed = bool(ready) and compare_blocks(session, blocks, marker)
        finally:
            session.stdin.close()
        return session.wait() == 0 and passed


def clean_run(blocks, executable, powershell):
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    target.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".first-use-", dir=target) as directory:
        scratch = Path(directory)
        report = "README.md: Find a test missing from a report"
        if not run([b for b in blocks if b[0] != report], executable, powershell, scratch):
            return False
        # The report example writes a new directory and intentionally exits 1.
        _, commands, expected = next(b for b in blocks if b[0] == report)
        prepare, examine = (line.decode().split() for line in commands.splitlines())
        prepare[0] = sys.executable
        prepare[1] = str(ROOT / prepare[1])
        examine[0] = str(target / "debug" / (examine[0] + (".exe" if powershell else "")))
        launch(f"{report}: preparing sample files", subprocess.run, prepare, cwd=scratch, check=True)
        print(f"{report}: prepared sample files with {sys.executable}", flush=True)
        result = launch(f"{report}: examining sample report", subprocess.run, examine,
                        cwd=scratch, stdout=subprocess.PIPE)
        print(f"{report}: exit {result.returncode}")
        if result.returncode != 1 or result.stdout.replace(b"\r\n", b"\n") != expected.replace(b"\r\n", b"\n"):
            print(result.stdout.decode(errors="replace"), file=sys.stderr)
            return False
        return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="print the examples without running them")
    parser.add_argument("--platform", choices=PLATFORMS, help="choose a platform for --list")
    args = parser.parse_args()
    if args.platform and not args.list:
        parser.error("--platform requires --list")
    platform = args.platform or {"darwin": "macos", "win32": "windows"}.get(sys.platform, sys.platform)
    if platform not in PLATFORMS:
        parser.error(f"unsupported platform: {platform}")
    try:
        blocks = examples(platform)
        if not args.list:
            check_siblings()
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 2
    if args.list:
        for location, commands, expected in blocks:
            sys.stdout.buffer.write(f"{location}\n```{PLATFORMS[platform]}\n".encode() + commands + b"```\n")
            if expected:
                sys.stdout.buffer.write(b"```text\n" + expected + b"```\n")
        return 0

    powershell = platform == "windows"
    shells = ["powershell.exe"] if powershell else ["sh"]
    if powershell and (pwsh := shutil.which("pwsh.exe")):
        shells.append(pwsh)
    passed = True
    for shell in shells:
        executable = shutil.which(shell)
        try:
            if executable is None:
                raise OSError(f"running first-use examples: could not start {shell!r}: not found on PATH")
            passed = clean_run(blocks, executable, powershell) and passed
        except OSError as error:
            print(error, file=sys.stderr)
            passed = False
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
