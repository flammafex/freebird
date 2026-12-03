#!/usr/bin/env python3
"""Exercise reverse issuance (refunds, batches, and standing tokens) on a live loopback deployment."""
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

from freebird_app_proof import KEY_BYTES

EXPECTED = (b"reverse: refund 200; finalization ok\n"
            b"reverse: retry identical; other request 409\n"
            b"reverse: batch of 3 redeemed; batch of 4 400\n"
            b"reverse: forged token 403\n"
            b"reverse: standing token issued\n"
            b"reverse: standing admission 200; reuse 403\n")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main():
    root = Path(__file__).resolve().parents[1]
    binary = root / "target/debug/freebird-privacy-pass-service"
    require(binary.is_file(), "build the service first")
    children, diagnostics, logs, secrets = [], [], [], []
    phase = "configuration"
    with tempfile.TemporaryDirectory(prefix="fb-rf-") as directory:
        tmp = Path(directory)
        tmp.chmod(0o700)
        require(len(os.fsencode(tmp / "issuer-state/control.sock")) < 104,
                "temporary base too long for control socket")

        def run(args, timeout=600):
            result = subprocess.run(list(map(str, args)), cwd=root, capture_output=True,
                                    timeout=timeout)
            diagnostics.append(result.stderr)
            require(result.returncode == 0, "command failed (diagnostics suppressed)")
            return result.stdout

        def start(role):
            path = tmp / f"{role}.diagnostic"
            logs.append(path)
            with path.open("xb") as stream:
                path.chmod(0o600)
                children.append(subprocess.Popen(
                    [str(binary), role, "--config", str(config)], stdout=stream, stderr=stream))

        def stop():
            for child in reversed(children):
                if child.poll() is None:
                    child.terminate()
            for child in reversed(children):
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            children.clear()

        def ready(number):
            for _ in range(200):
                require(all(c.poll() is None for c in children), "service exited during startup")
                try:
                    with socket.create_connection(("127.0.0.1", number), timeout=.1):
                        return
                except OSError:
                    time.sleep(.05)
            raise RuntimeError("listener startup timed out")

        try:
            issuer_port, origin_port = port(), port()
            require(issuer_port != origin_port, "port allocation collision")
            issuer = tmp / "issuer-state"
            config = tmp / "freebird.toml"
            text = (root / "deploy/freebird.conf.example").read_text()
            values = {
                "issuer_name": "issuer.test", "origin_name": "origin.test",
                "issuer_state": "issuer-state", "origin_state": "origin-state",
                "issuer_listen": f"127.0.0.1:{issuer_port}",
                "origin_listen": f"127.0.0.1:{origin_port}",
                "app_admission": True, "reverse_max_tokens": 3,
                "public_metadata": True, "standing_tokens": True,
            }
            for key, value in values.items():
                literal = (str(value).lower() if isinstance(value, bool) else
                           str(value) if isinstance(value, int) else json.dumps(value))
                pattern = rf"^{key}\s*=.*$"
                require(re.search(pattern, text, re.MULTILINE), "example config key missing")
                text = re.sub(pattern, lambda _: f"{key} = {literal}", text, flags=re.MULTILINE)
            config.write_text(text)

            phase = "setup"
            run([binary, "setup", config])
            require((issuer / "reverse.sqlite").is_file(), "reverse state missing")
            print("reverse flow setup: passed", flush=True)

            phase = "serve"
            start("serve-issuer")
            ready(issuer_port)
            start("serve-origin")
            ready(origin_port)
            match = KEY_BYTES.search(run([binary, "app-add", issuer, "refunds", "20"]))
            require(match is not None, "app credential missing")
            secrets.append(match.group())
            key_file = tmp / "app-key"
            with os.fdopen(os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                f.write(match.group() + b"\n")

            phase = "reverse flow"
            output = run(["node", root / "interop/ts/reverse.mjs", f"http://127.0.0.1:{issuer_port}",
                          f"http://127.0.0.1:{origin_port}", key_file, "--standing", "refunds"])
            require(output == EXPECTED, "reverse flow output mismatch")
            print("reverse flow interop: passed", flush=True)
        except RuntimeError as error:
            raise RuntimeError(f"{phase}: {error}") from None
        except (OSError, ValueError, subprocess.SubprocessError):
            raise RuntimeError(f"{phase}: failed (diagnostics suppressed)") from None
        finally:
            stop()
            captured = b"".join(diagnostics) + b"".join(p.read_bytes() for p in logs if p.exists())
            require(not any(secret in captured for secret in secrets),
                    "sensitive diagnostics detected (contents suppressed)")
    print("reverse flow: passed")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        print(str(error) if type(error) is RuntimeError else "reverse flow: process failure")
        raise SystemExit(1)
