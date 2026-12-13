#!/usr/bin/env python3
"""Run every shell block in docs/quickstart.md, in order, and check the output that it shows.

The quickstart is the first page that a new operator follows, so this test runs it verbatim in one
bash session from the repository root: build, write the config, run setup, start both services,
run doctor, provision an invitation, issue, redeem, and replay a token, read the Origin's counters,
and stop. The page's ```text blocks are the expected output. The quickstart uses the default
loopback ports 8081 and 8082, so the test refuses to start if either is in use.

The test prints the session's output, which contains no invitation or token: the page never prints
them.
"""
import os
from pathlib import Path
import re
import socket
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "docs/quickstart.md"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def blocks(text, language):
    return re.findall(rf"^```{language}\n(.*?)^```\n", text, flags=re.MULTILINE | re.DOTALL)


def port_free(number):
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", number))
        except OSError:
            return False
    return True


def main():
    page = PAGE.read_text(encoding="utf-8")
    commands = blocks(page, "sh")
    expected = blocks(page, "text")
    require(len(commands) == 6, f"expected six sh blocks in the quickstart, found {len(commands)}")
    require(len(expected) == 2, f"expected two text blocks in the quickstart, found {len(expected)}")
    for number in (8081, 8082):
        require(port_free(number), f"port {number} is in use; the quickstart needs it")

    # Stop the background services and remove the trial directory even if a step fails.
    # Each block runs as a unit so that a failure names the step.
    script = ["set -euo pipefail",
              'cleanup() { kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true; '
              'if [ -n "${trial:-}" ]; then rm -rf "$trial"; fi; }',
              "trap cleanup EXIT"]
    for index, block in enumerate(commands, 1):
        script.append(f"echo '>>> quickstart step {index}'")
        script.append(block)
    script.append("wait 2>/dev/null || true")
    script.append("echo '>>> quickstart finished'")
    environment = {**os.environ, "CARGO_TERM_COLOR": "never"}
    result = subprocess.run(["bash", "-c", "\n".join(script)], cwd=ROOT, env=environment,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1800)
    output = result.stdout.decode("utf-8", "replace")
    print(output, end="")
    require(result.returncode == 0, f"the quickstart session exited with {result.returncode}")
    require(">>> quickstart finished" in output, "the quickstart did not reach its end")

    doctor = output.split(">>> quickstart step 3", 1)[1].split(">>> quickstart step 4", 1)[0]
    summary = re.search(r"^summary: \d+ ok, (\d+) warnings, (\d+) failures$", doctor, re.MULTILINE)
    require(summary is not None and summary.group(2) == "0", "doctor reported a failure")
    require(re.search(r"^warn backup: backup_dir is empty", doctor, re.MULTILINE) is not None,
            "doctor did not warn about the unset backup directory, as the page says")
    require("ok   origin (loopback): the Origin challenges with the Issuer's current key" in doctor,
            "doctor did not confirm that the Origin trusts the Issuer's key")
    for text in expected:
        require(text in output, f"the quickstart output lacks the expected text:\n{text}")
    print("quickstart: every command ran and the shown output matched")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"quickstart: FAILED: {error}", file=sys.stderr)
        sys.exit(1)
