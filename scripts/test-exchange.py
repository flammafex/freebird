#!/usr/bin/env python3
"""Exercise Issuer exchange with two loopback deployments and the pinned Node client."""
import fcntl
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

EXPECTED = (
    b"exchange: 200; finalization ok\n"
    b"exchange: B redemption 200; replay 401\n"
    b"exchange: A token replay 403\n"
    b"exchange: removed challenge 404; old token refused before and after re-add\n"
    b"exchange: cap 429 with Retry-After\n"
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def ports():
    with socket.socket() as a, socket.socket() as a_origin, socket.socket() as b, socket.socket() as b_origin:
        sockets = (a, a_origin, b, b_origin)
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


def config_text(label, issuer_port, origin_port, exchange):
    return (
        f'issuer_name = "issuer-{label}.test"\norigin_name = "origin-{label}.test"\n'
        f'issuer_state = "{label}-i"\norigin_state = "{label}-o"\n'
        f'issuer_listen = "127.0.0.1:{issuer_port}"\norigin_listen = "127.0.0.1:{origin_port}"\n'
        f'app_admission = {json.dumps(label == "a")}\n'
        f'exchange = {json.dumps(exchange)}\n'
    )


def main():
    root = Path(__file__).resolve().parents[1]
    binary = root / "target/debug/freebird-privacy-pass-service"
    require(binary.is_file(), "build the service first")
    diagnostics, children, logs = [], [], []
    phase = "configuration"
    with tempfile.TemporaryDirectory(prefix="fb-x-") as directory:
        tmp = Path(directory)
        tmp.chmod(0o700)
        require(len(os.fsencode(tmp / "b-i/control.sock")) < 104,
                "temporary base too long for control socket")
        secrets = tmp / "secrets"
        key_file = tmp / "app-key"
        node_log = tmp / "node-commands.diagnostic"

        def private(path, contents=b""):
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
                stream.write(contents)

        def run(args, expect=None, timeout=120):
            result = subprocess.run(list(map(str, args)), cwd=root, capture_output=True, timeout=timeout)
            diagnostics.append(result.stderr)
            if expect is not None:
                require(result.returncode != 0 and expect in result.stderr,
                        "expected refusal missing (diagnostics suppressed)")
            else:
                require(result.returncode == 0, "command failed (diagnostics suppressed)")
            return result.stdout

        def start(*args):
            path = tmp / f"service-{len(logs)}.diagnostic"
            private(path)
            logs.append(path)
            with path.open("ab") as stream:
                child = subprocess.Popen([str(binary), *map(str, args)], stdout=stream, stderr=stream)
                children.append(child)
                return child

        def stop(child):
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            children.remove(child)

        def ready(port):
            for _ in range(200):
                require(all(child.poll() is None for child in children), "service exited during startup")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.1):
                        return
                except OSError:
                    time.sleep(.05)
            raise RuntimeError("listener startup timed out")

        def challenge_status(port):
            connection = http.client.HTTPConnection("127.0.0.1", port=port, timeout=5)
            try:
                connection.request("GET", "/freebird/exchange/alpha")
                return connection.getresponse().status
            finally:
                connection.close()

        try:
            a_port, a_origin, b_port, b_origin = ports()
            a_base, b_base = f"http://127.0.0.1:{a_port}", f"http://127.0.0.1:{b_port}"
            a_config, b_config = tmp / "a.toml", tmp / "b.toml"
            a_config.write_text(config_text("a", a_port, a_origin, False))
            b_config.write_text(config_text("b", b_port, b_origin, True))
            a_state, b_state = tmp / "a-i", tmp / "b-i"

            phase = "setup"
            run([binary, "setup", a_config])
            run([binary, "setup", b_config])
            require(not (a_state / "exchange.sqlite").exists(), "exchange state created while off")
            require((b_state / "exchange.sqlite").is_file(), "setup did not create exchange state")
            print("exchange setup: passed", flush=True)

            phase = "startup gating"
            a_opt_in = tmp / "a-on.toml"
            a_opt_in.write_text(config_text("a", a_port, a_origin, True))
            run([binary, "serve-issuer", "--config", a_opt_in],
                expect=b"config enables exchange but its state is missing")
            run([binary, "init-issuer-exchange", a_state])
            run([binary, "init-issuer-exchange", a_state], expect=b"exchange initialization refused")
            with (a_state / "exchange.sqlite.lock").open("r+b") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                run([binary, "serve-issuer", "--config", a_opt_in], expect=b"cannot open exchange state")
            # This database is intentionally unused; corrupt it to verify startup's refusal.
            (a_state / "exchange.sqlite").write_bytes(b"not a database")
            run([binary, "serve-issuer", "--config", a_opt_in], expect=b"cannot open exchange state")
            start("serve-issuer", "--config", a_config)
            ready(a_port)
            require(challenge_status(a_port) == 404, "disabled route served")

            phase = "offline add and positional serve"
            url = f"{a_base}/.well-known/private-token-issuer-directory"
            add = [binary, "exchange-add", b_state, "alpha", "issuer-a.test", url, "2"]
            invalid_ca = tmp / "invalid-ca.pem"
            private(invalid_ca, b"not an exchange CA certificate\n")
            run([binary, "exchange-add", b_state, "alpha", "issuer-a.test",
                 "https://issuer-a.test/.well-known/private-token-issuer-directory",
                 "2", "--ca", invalid_ca], expect=b"exchange command failed")
            require(run([binary, "exchange-list", b_state]) == b"end\n", "invalid CA installed a source")
            key_id = run([*add, "--rate", "2"])
            require(re.fullmatch(rb"[0-9a-f]{64}\n", key_id), "public key ID missing")
            positional = start("serve-issuer", b_state, "issuer-b.test",
                               "https://issuer-b.test/private-token/issue", f"127.0.0.1:{b_port}")
            ready(b_port)
            require(challenge_status(b_port) == 401, "positional exchange route missing")
            stop(positional)
            require(b"exchange source's rate exceeds" in logs[-1].read_bytes(), "rate warning missing")
            run([binary, "exchange-set", b_state, "alpha", "--rate", "1"])
            print("exchange startup gating: passed", flush=True)

            phase = "serve and exchange"
            start("serve-issuer", "--config", b_config)
            ready(b_port)
            start("serve-origin", "--config", b_config)
            ready(b_origin)
            key = run([binary, "app-add", a_state, "exchange-test", "20"])
            require(re.fullmatch(rb"fba_[A-Za-z0-9_-]{43}\n", key), "app key missing")
            private(secrets, key)
            private(key_file, key)
            private(node_log)
            output = run(["node", root / "interop/ts/exchange.mjs", a_base, b_base,
                          f"http://127.0.0.1:{b_origin}", binary, b_state, key_file,
                          key_id.strip().decode("ascii"), secrets, node_log])
            require(output == EXPECTED, "interop output mismatch")
            print(output.decode("ascii"), end="", flush=True)
        except RuntimeError as error:
            raise RuntimeError(f"{phase}: {error}") from None
        except (OSError, ValueError, subprocess.SubprocessError):
            raise RuntimeError(f"{phase}: failed (diagnostics suppressed)") from None
        finally:
            for child in reversed(children.copy()):
                stop(child)
            captured = b"".join(diagnostics) + b"".join(
                path.read_bytes() for path in [*logs, node_log] if path.exists())
            values = secrets.read_bytes().splitlines() if secrets.exists() else []
            require(not any(secret and secret in captured for secret in values),
                    "sensitive diagnostics detected (contents suppressed)")
    print("exchange: passed")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        print(str(error) if type(error) is RuntimeError else "exchange: process failure")
        raise SystemExit(1)
