#!/usr/bin/env python3
"""Exercise Issuer exchange with two loopback deployments and the pinned Node client."""
from contextlib import closing
import fcntl
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time

from freebird_app_proof import KEY_BYTES

EXPECTED = (
    b"exchange: 200; finalization ok\n"
    b"exchange: B redemption 200; replay 401\n"
    b"exchange: A token replay 403\n"
    b"exchange: removed challenge 404; old token refused before and after re-add\n"
    b"exchange: cap 429 with Retry-After\n"
    b"exchange: scoped mismatch 400; scoped redemption 200; replay 401\n"
    b"exchange: POST route 401 with the source challenge; retry 200; redemption 200; replay 403\n"
    b"exchange: credit balance 10; source replay 403; ordinary source 400 without spending; native 401\n"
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
        + ('public_metadata = true\nmax_token_lifetime_hours = 48\ncredit_amount = 10\n'
           if label == "b" else '')
    )


def trust_list(port):
    with closing(http.client.HTTPConnection("127.0.0.1", port=port, timeout=5)) as connection:
        connection.request("GET", "/freebird/exchange-sources")
        response = connection.getresponse()
        require(response.status == 200 and response.getheader("Content-Type") == "application/json",
                "exchange trust list was not served as JSON")
        document = json.loads(response.read())
    require(document["format"] == "freebird-exchange-sources-v1"
            and document["issuer-name"] == "issuer-b.test", "wrong trust-list identity")

    def text(value):
        raw = value.encode("ascii")
        return struct.pack(">H", len(raw)) + raw

    def optional(value, spec):
        return b"\0" if value is None else b"\1" + struct.pack(spec, value)

    previous = b"freebird-exchange-sources-v1\0" + text("issuer-b.test")
    for number, version in enumerate(document["versions"], start=1):
        sources = version["sources"]
        require(version["version"] == number, "incorrect trust version")
        parts = [struct.pack(">QI", number, len(sources))]
        for source in sources:
            require(set(source) == {"name", "issuer-name", "directory", "rate", "output", "expires",
                                   "cutoff", "notice-hours", "active", "token-keys"},
                    "private or unknown field in trust-list source")
            keys = source["token-keys"]
            parts.extend((text(source["name"]), text(source["issuer-name"]),
                          text(source["directory"]), struct.pack(">H", source["rate"]),
                          text(source["output"]), optional(source["expires"], ">Q"),
                          optional(source["cutoff"], ">Q"),
                          optional(None if source["notice-hours"] == "default" else source["notice-hours"], ">H"),
                          struct.pack(">BI", source["active"], len(keys)),
                          b"".join(bytes.fromhex(key) for key in keys)))
        previous = hashlib.sha256(previous + b"".join(parts)).digest()
        require(previous.hex() == version["chain"], "invalid trust-list chain")
    require(bool(document["versions"]) and previous.hex() == document["head"], "bad trust-list head")
    return document["versions"]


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

        def wait_line(child, log, line):
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                require(child.poll() is None, "service exited before follower report")
                if line.encode("ascii") in log.read_bytes().splitlines():
                    return
                time.sleep(.1)
            raise RuntimeError("expected exchange follower line missing")

        def key_rows(state):
            # Inspect the evidence B actually persisted without opening the store for writes.
            with closing(sqlite3.connect((state / "exchange.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
                return db.execute(
                    "SELECT source, lower(hex(key_id)), starts_at, start_evidence FROM source_keys "
                    "WHERE retired_at IS NULL ORDER BY source, starts_at"
                ).fetchall()

        try:
            a_port, a_origin, b_port, b_origin = ports()
            a_base, b_base = f"http://127.0.0.1:{a_port}", f"http://127.0.0.1:{b_port}"
            a_config, b_config = tmp / "a.toml", tmp / "b.toml"
            a_config.write_text(config_text("a", a_port, a_origin, False))
            b_config.write_text(config_text("b", b_port, b_origin, True))
            a_state, b_state = tmp / "a-i", tmp / "b-i"

            phase = "setup"
            run([binary, "setup", a_config])
            # Debug builds can take several minutes to generate the metadata safe primes.
            run([binary, "setup", b_config], timeout=600)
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
            with closing(sqlite3.connect(a_state / "exchange.sqlite")) as db:
                db.execute("PRAGMA user_version=1")
            run([binary, "serve-issuer", "--config", a_opt_in], expect=b"initialize fresh state")
            # This database is intentionally unused; corrupt it to verify startup's refusal.
            (a_state / "exchange.sqlite").write_bytes(b"not a database")
            run([binary, "serve-issuer", "--config", a_opt_in], expect=b"cannot open exchange state")
            a_child = start("serve-issuer", "--config", a_config)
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
            run([*add, "--rate", "2"], expect=b"run while the Issuer serves")
            key_id = run([*add, "--rate", "2", "--allow-amplification"])
            require(re.fullmatch(rb"[0-9a-f]{64}\n", key_id), "public key ID missing")
            genesis_id = key_id.strip().decode("ascii")
            require([row[:2] + row[3:] for row in key_rows(b_state)] ==
                    [("alpha", genesis_id, "history")], "bootstrap key did not use history")
            # A source that exposes only its directory must warn when a cutoff is requested.
            warning_state = tmp / "warning"
            warning_state.mkdir(mode=0o700)
            run([binary, "init-issuer-exchange", warning_state])
            connection = http.client.HTTPConnection("127.0.0.1", a_port, timeout=5)
            with closing(connection) as conn:
                conn.request("GET", "/.well-known/private-token-issuer-directory")
                response = conn.getresponse()
                require(response.status == 200, "test source directory unavailable")
                source_directory = response.read(65536)

            class DirectoryOnly(BaseHTTPRequestHandler):
                def do_GET(self):
                    if self.path != "/directory":
                        self.send_response(404)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/private-token-issuer-directory")
                    self.send_header("Content-Length", str(len(source_directory)))
                    self.end_headers()
                    self.wfile.write(source_directory)

                def log_message(self, *_):
                    pass

            with HTTPServer(("127.0.0.1", 0), DirectoryOnly) as no_history:
                worker = threading.Thread(target=no_history.serve_forever, daemon=True)
                worker.start()
                try:
                    mock_url = f"http://127.0.0.1:{no_history.server_port}/directory"
                    cutoff = int(time.time()) + 3600
                    run([binary, "exchange-add", warning_state, "missing-history", "issuer-a.test",
                         mock_url, "1", "--notice-hours", "0", "--cutoff", cutoff])
                    require(b"warning: the exchange source serves no valid key history\n" in diagnostics[-1],
                            "cutoff add without valid history did not warn")
                    require(f"source missing-history issuer-a.test 1 0 1 ordinary active 0 {cutoff} -\n"
                            .encode("ascii") in run([binary, "exchange-list", warning_state]),
                            "offline add did not persist the notice and cutoff")
                finally:
                    no_history.shutdown()
                    worker.join()
            positional = start("serve-issuer", b_state, "issuer-b.test",
                               "https://issuer-b.test/private-token/issue", f"127.0.0.1:{b_port}")
            ready(b_port)
            require(challenge_status(b_port) == 401, "positional exchange route missing")
            stop(positional)
            require(b"exchange source's rate exceeds" in logs[-1].read_bytes(), "rate warning missing")
            run([binary, "exchange-set", b_state, "alpha", "--rate", "1"])
            print("exchange startup gating: passed", flush=True)

            phase = "serve and exchange"
            b_child = start("serve-issuer", "--config", b_config)
            ready(b_port)
            b_origin_child = start("serve-origin", "--config", b_config)
            ready(b_origin)
            key = run([binary, "app-add", a_state, "exchange-test", "20"])
            require(KEY_BYTES.fullmatch(key.rstrip(b"\n")) and key.endswith(b"\n"), "app key missing")
            private(secrets, key)
            private(key_file, key)
            private(node_log)
            node_exchange = ["node", root / "interop/ts/exchange.mjs", a_base, b_base,
                             f"http://127.0.0.1:{b_origin}", binary, b_state, key_file,
                             genesis_id, secrets, node_log]
            output = run(node_exchange)
            require(output == EXPECTED, "interop output mismatch")
            print(output.decode("ascii"), end="", flush=True)

            phase = "follow the public trust-list chain"
            before = trust_list(b_port)
            run([binary, "exchange-set", b_state, "alpha", "--cap", "6"])
            after = trust_list(b_port)
            require(after[:-1] == before, "exchange-set did not append to the previous chain")
            require(after[-1]["sources"] == before[-1]["sources"],
                    "changing a cap affected public source fields")
            print("exchange trust list: append, chain, and field whitelist passed", flush=True)

            phase = "admission recovery"
            recovery_file = tmp / "old-exchange-token"
            run([*node_exchange, "before-recovery", recovery_file])
            stop(b_child)
            stop(b_origin_child)
            catalog = tmp / "recovery-catalog.json"
            catalog_command = [sys.executable, root / "scripts/recovery-catalog.py"]
            catalog_args = [b_state / "issuer-keys.sqlite", tmp / "b-o/origin.sqlite", catalog]
            run([*catalog_command, "record", *catalog_args])
            trust = json.loads(catalog.read_text())["issuer_exchange"]
            require(trust == {"issuer_name": "issuer-b.test", "version_count": len(after),
                              "head": after[-1]["chain"], "sources": {
                                  name: {"non_retired": [genesis_id], "retired": []}
                                  for name in ("alpha", "credits")}},
                    "catalog did not match the served exchange head and keys")
            require(run([binary, "recover-issuer-admission", b_state]) ==
                    b"Exchange sources disabled; re-add them after recovery.\n",
                    "missing exchange recovery notice")
            run([*catalog_command, "check", *catalog_args])
            b_child = start("serve-issuer", "--config", b_config)
            b_origin_child = start("serve-origin", "--config", b_config)
            ready(b_port)
            ready(b_origin)
            disabled = trust_list(b_port)
            require(challenge_status(b_port) == 404 and disabled[:-1] == after
                    and len(disabled[-1]["sources"]) == 2
                    and not any(source["active"] for source in disabled[-1]["sources"]),
                    "recovery did not disable the sources in a new trust version")
            require(run(add) == key_id, "could not re-add exchange source after recovery")
            output = run([*node_exchange, "after-recovery", recovery_file])
            require(output == b"exchange: old token after admission recovery 403; fresh token 200\n",
                    "exchange recovery interop output mismatch")
            print(output.decode("ascii"), end="", flush=True)

            phase = "follow a real scheduled rotation"
            # Hold a second view of A at a longer notice so we can prove refusal at
            # installation as well as the cutoff on a key that B already holds.
            beta = [binary, "exchange-add", b_state, "beta", "issuer-a.test", url, "2"]
            require(run([*beta, "--notice-hours", "720", "--cutoff", "none"]) == key_id,
                    "live add did not accept the notice and cutoff options")
            stop(a_child)
            run([binary, "stage-issuer-key", a_state])
            staged = re.search(rb"^staged ([0-9a-f]{64}) - - -$",
                               run([binary, "issuer-key-status", a_state]), re.MULTILINE)
            require(staged is not None, "staged source key missing")
            new_id = staged.group(1).decode("ascii")
            start_at = (int(time.time()) // 3600 + 3) * 3600
            run([binary, "activate-issuer-key", a_state, new_id, start_at])
            start("serve-issuer", "--config", a_config)
            ready(a_port)
            stop(b_child)
            b_child = start("serve-issuer", "--config", b_config)
            b_log = logs[-1]
            ready(b_port)
            wait_line(b_child, b_log, f"exchange follower: alpha: installed key {new_id} "
                      f"to start at {start_at} (evidence announced)")
            wait_line(b_child, b_log, f"exchange follower: beta: announced key {new_id} "
                      "is less than the minimum notice away")
            cutoff = start_at - 1
            for source in ("alpha", "beta"):
                reply = run([binary, "exchange-set", b_state, source, "--notice-hours", "1",
                             "--cutoff", cutoff])
                require(reply == b"ok\n", "valid source history did not suppress the cutoff warning")
            wait_line(b_child, b_log, f"exchange follower: alpha: will not use key {new_id} at or after cutoff")
            wait_line(b_child, b_log, f"exchange follower: beta: will not install key {new_id} at or after cutoff")
            require([row for row in key_rows(b_state) if row[1] == new_id] ==
                    [("alpha", new_id, start_at, "announced")], "scheduled cutoff installation mismatch")
            print("exchange follower: bootstrap history, announced rotation, and cutoff passed", flush=True)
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
