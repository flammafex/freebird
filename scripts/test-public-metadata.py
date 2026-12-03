#!/usr/bin/env python3
"""Exercise public-metadata admission, live interoperability, and rotation on loopback."""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

from freebird_app_proof import KEY_BYTES, app_authorization


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def main():
    root = Path(__file__).resolve().parents[1]
    binary = root / "target/debug/freebird-privacy-pass-service"
    require(binary.is_file(), "build the service first")
    children, diagnostics, logs, secrets = [], [], [], []
    phase = "configuration"
    with tempfile.TemporaryDirectory(prefix="fb-pm-") as directory:
        tmp = Path(directory)
        tmp.chmod(0o700)
        require(len(os.fsencode(tmp / "issuer-state/control.sock")) < 104,
                "temporary base too long for control socket")

        def run(args, data=b"", timeout=600, succeeds=True, cwd=None):
            result = subprocess.run(list(map(str, args)), cwd=cwd or root, input=data,
                                    capture_output=True, timeout=timeout)
            diagnostics.append(result.stderr)
            require((result.returncode == 0) == succeeds,
                    "command failed (diagnostics suppressed)")
            return result.stdout if succeeds else result.stderr

        def start(role):
            path = tmp / f"{role}-{len(logs)}.diagnostic"
            logs.append(path)
            with path.open("xb") as stream:
                path.chmod(0o600)
                child = subprocess.Popen([str(binary), role, "--config", str(config)],
                                         stdout=stream, stderr=stream)
            children.append(child)
            return child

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

        def request(number, method, path, body=None, headers=None):
            conn = http.client.HTTPConnection("127.0.0.1", number, timeout=60)
            try:
                conn.request(method, path, body=body, headers=headers or {})
                response = conn.getresponse()
                return response.status, dict(response.getheaders()), response.read()
            finally:
                conn.close()

        try:
            issuer_port, origin_port = port(), port()
            require(issuer_port != origin_port, "port allocation collision")
            issuer, origin = tmp / "issuer-state", tmp / "origin-state"
            backup = tmp / "backup"
            backup.mkdir(mode=0o700)
            config = tmp / "freebird.toml"
            text = (root / "deploy/freebird.conf.example").read_text()
            values = {
                "issuer_name": "issuer.test", "origin_name": "origin.test",
                "issuer_state": "issuer-state", "origin_state": "origin-state",
                "issuer_listen": f"127.0.0.1:{issuer_port}",
                "origin_listen": f"127.0.0.1:{origin_port}",
                "app_admission": True, "public_metadata": True,
                "backup_dir": str(backup), "key_notice_hours": 1,
            }
            for key, value in values.items():
                literal = (str(value).lower() if isinstance(value, bool) else
                           str(value) if isinstance(value, int) else json.dumps(value))
                pattern = rf"^{key}\s*=.*$"
                require(re.search(pattern, text, re.MULTILINE), "example config key missing")
                text = re.sub(pattern, lambda _: f"{key} = {literal}", text,
                              flags=re.MULTILINE)
            config.write_text(text)
            phase = "setup"
            run([binary, "setup", config])
            require((issuer / "issuer-metadata-keys.sqlite").is_file(), "metadata database missing")
            require(b"metadata-advertising " in run([binary, "origin-key-status", origin]),
                    "Origin metadata key missing")
            print("public metadata setup: passed", flush=True)

            phase = "serve"
            start("serve-issuer")
            ready(issuer_port)
            start("serve-origin")
            ready(origin_port)
            phase = "admission"
            app_output = run([binary, "app-add", issuer, "ballots", "10"]).strip()
            match = KEY_BYTES.search(app_output)
            require(match is not None, "app credential missing")
            app_key = match.group()
            secrets.append(app_key)

            def admission(scope, expected=200):
                status, _, body = request(issuer_port, "POST", "/freebird/app/admission", b"",
                                         {"Authorization": app_authorization(
                                             app_key, "/freebird/app/admission", scope=scope),
                                          "Freebird-Scope": scope})
                require(status == expected, "scoped admission status mismatch")
                if expected != 200:
                    return
                document = json.loads(body)
                require(document["scope"] == scope, "admission scope mismatch")
                code = document["admission"]
                secrets.append(code.encode())
                return code

            code42, code43 = admission("ballot:42"), admission("ballot:43")
            admission("has space", 400)
            print("public metadata admission: passed", flush=True)

            def write_code(path, code):
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as stream:
                    stream.write(code + "\n")

            phase = "interop"
            code_file = tmp / "code"
            write_code(code_file, code42)
            output_dir = tmp / "interop"
            output_dir.mkdir(mode=0o700)
            output = run(["node", root / "interop/ts/issue.mjs",
                          f"http://127.0.0.1:{issuer_port}",
                          f"http://127.0.0.1:{origin_port}/private-token/protected",
                          code_file, output_dir, "--metadata", "ballot:42"])
            require(output == b"public metadata: issuance 200; finalization ok\n"
                    b"public metadata: redemption 200; replay 401\n", "interop status mismatch")
            print("public metadata interop: passed", flush=True)

            phase = "app redemption"
            scoped_code, unscoped_code = tmp / "app-scoped-code", tmp / "app-unscoped-code"
            scope = "ballot:44"
            write_code(scoped_code, admission(scope))
            invitation = run([binary, "provision-live", issuer])
            require(re.fullmatch(rb"[A-Za-z0-9_-]{43}\n", invitation) is not None,
                    "invalid invitation output")
            secrets.append(invitation[:-1])
            write_code(unscoped_code, invitation[:-1].decode())
            output = run(["node", root / "interop/ts/app-redeem.mjs",
                          f"http://127.0.0.1:{issuer_port}", f"http://127.0.0.1:{origin_port}",
                          scoped_code, scope, unscoped_code])
            require(output == b"app redemption: scoped wrong-scope false; redeemed true; replay false\n"
                    b"app redemption: unscoped redeemed true; replay false\n", "app redemption status mismatch")
            print("app redemption: passed", flush=True)

            phase = "go interop"
            go_code = tmp / "go-code"
            write_code(go_code, admission("ballot:42"))
            output = run(["go", "run", ".", "metadata", f"http://127.0.0.1:{issuer_port}",
                          f"http://127.0.0.1:{origin_port}/private-token/protected",
                          go_code, "ballot:42"], cwd=root / "interop/go")
            require(output == b"Go public metadata: issuance 200; finalization ok\n"
                    b"Go public metadata: redemption 200; replay 401\n",
                    "go interop status mismatch")
            print("public metadata go interop: passed", flush=True)

            phase = "issuer checks"

            def directory_keys():
                status, _, body = request(issuer_port, "GET",
                                         "/.well-known/private-token-issuer-directory")
                require(status == 200, "directory status mismatch")
                return json.loads(body)["token-keys"]

            entries = directory_keys()
            require({e["token-type"] for e in entries} == {2, 55930}, "directory types mismatch")
            entry = next(e for e in entries if e["token-type"] == 55930 and "not-before" not in e)
            truncated = hashlib.sha256(decode(entry["token-key"])).digest()[-1:]

            def extended(scope):
                scope = scope.encode()
                return (b"\xda\x7a" + truncated + b"\x00" + os.urandom(255),
                        (4 + len(scope)).to_bytes(2, "big") + b"\xfb\x01" +
                        len(scope).to_bytes(2, "big") + scope)

            def issue(code, body):
                return request(issuer_port, "POST", "/private-token/issue", body,
                               {"Content-Type": "application/private-token-request",
                                "Freebird-Admission": code})

            blinded, extensions = extended("ballot:42")
            require(issue(code43, blinded + extensions)[0] == 403, "wrong scope accepted")
            blinded, extensions = extended("ballot:43")
            status, _, body = issue(code43, blinded + extensions)
            require(status == 200 and len(body) == 256, "code consumed by wrong scope attempt")
            require(issue(admission("ballot:42"), blinded + b"\x00\x00")[0] == 400,
                    "empty extensions accepted")
            status, _, history = request(issuer_port, "GET", "/freebird/key-history")
            require(status == 200 and any(e["token-type"] == 55930
                                         for e in json.loads(history)["keys"]),
                    "metadata history missing")
            module = (root / "packages/freebird-server/src/index.mjs").as_uri()
            run(["node", "--input-type=module", "-e",
                 f"import {{ verifyKeyHistory }} from {json.dumps(module)};"
                 "let input=''; for await (const chunk of process.stdin) input+=chunk;"
                 "await verifyKeyHistory(JSON.parse(input), {issuerName:'issuer.test'});"],
                data=history)
            print("public metadata issuer checks: passed", flush=True)

            phase = "origin checks"
            for headers, token_type in (({"Freebird-Scope": "ballot:42"}, b"\xda\x7a"),
                                        ({}, b"\x00\x02")):
                status, response_headers, _ = request(origin_port, "GET",
                    "/private-token/protected", headers=headers)
                auth = response_headers.get("www-authenticate", "")
                challenge = re.search(r'challenge="([^"]+)"', auth)
                require(status == 401 and challenge is not None, "Origin challenge missing")
                require(decode(challenge.group(1)).startswith(token_type), "challenge type mismatch")
                require(('extensions="' in auth) == bool(headers), "challenge extensions mismatch")
            print("public metadata origin checks: passed", flush=True)

            phase = "rotation"
            stop()
            run([binary, "rotate", config])
            issuer_status = run([binary, "issuer-key-status", issuer]).decode()
            scheduled = re.search(r"^scheduled [0-9a-f]{64} (\d+) ", issuer_status, re.MULTILINE)
            require(scheduled is not None, "Issuer scheduled key missing")
            activation = int(scheduled.group(1))
            # Scoped-token keys follow the type-2 lines with a `metadata-` state prefix.
            metadata = re.findall(r"^metadata-scheduled [0-9a-f]{64} (\d+) ", issuer_status,
                                  re.MULTILINE)
            require(metadata == [str(activation)], "metadata Issuer activation mismatch")
            origin_status = run([binary, "origin-key-status", origin]).decode()
            for state in ("installed", "metadata-installed"):
                require(re.search(rf"^{state} [0-9a-f]{{64}} {activation} - -$",
                                  origin_status, re.MULTILINE), "Origin activation mismatch")
            start("serve-issuer")
            ready(issuer_port)
            start("serve-origin")
            ready(origin_port)
            scheduled_entries = [e for e in directory_keys() if "not-before" in e]
            require(len(scheduled_entries) == 2 and
                    {e["token-type"] for e in scheduled_entries} == {2, 55930} and
                    all(e["not-before"] == activation for e in scheduled_entries),
                    "scheduled directory activation mismatch")
            print("public metadata rotation: passed", flush=True)
            phase = "fetch-ahead"
            stop()
            fetch = tmp / "f"
            fetch.mkdir(mode=0o700)
            issuer, origin = fetch / "i", fetch / "o"
            require(len(os.fsencode(issuer / "control.sock")) < 104,
                    "fetch-ahead control socket path too long")
            issuer_port, origin_port = port(), port()
            require(issuer_port != origin_port, "fetch-ahead port allocation collision")
            fetch_backup = fetch / "backup"
            fetch_backup.mkdir(mode=0o700)
            config = fetch / "freebird.toml"
            fetch_text = text
            fetch_values = {
                "issuer_state": "i", "origin_state": "o",
                "issuer_listen": f"127.0.0.1:{issuer_port}",
                "origin_listen": f"127.0.0.1:{origin_port}",
                "backup_dir": str(fetch_backup), "max_token_lifetime_hours": 48,
            }
            for key, value in fetch_values.items():
                literal = str(value) if isinstance(value, int) else json.dumps(value)
                pattern = rf"^{key}\s*=.*$"
                line = f"{key} = {literal}"
                if re.search(pattern, fetch_text, re.MULTILINE):
                    fetch_text = re.sub(pattern, lambda _: line, fetch_text, flags=re.MULTILINE)
                else:
                    fetch_text += "\n" + line + "\n"
            config.write_text(fetch_text)
            phase = "fetch-ahead setup"
            run([binary, "setup", config])
            start("serve-issuer")
            ready(issuer_port)
            start("serve-origin")
            ready(origin_port)
            phase = "fetch-ahead admission"
            app_output = run([binary, "app-add", issuer, "fetch", "10"]).strip()
            match = KEY_BYTES.search(app_output)
            require(match is not None, "fetch-ahead app credential missing")
            app_key = match.group()
            secrets.append(app_key)
            now = int(time.time())
            expiry = (now // 3600 + 30) * 3600

            def expiring_code(expires=None, expected=200):
                headers = {"Authorization": app_authorization(
                    app_key, "/freebird/app/admission", scope="ballot:7", expires=expires),
                           "Freebird-Scope": "ballot:7"}
                if expires is not None:
                    headers["Freebird-Expires"] = str(expires)
                status, _, body = request(issuer_port, "POST",
                                         "/freebird/app/admission", b"", headers)
                require(status == expected, "fetch-ahead admission status mismatch")
                if expected != 200:
                    return
                document = json.loads(body)
                secrets.append(document["admission"].encode())
                require(document["scope"] == "ballot:7", "fetch-ahead scope mismatch")
                if expires is not None:
                    require(document["expires"] == expires, "fetch-ahead expiry mismatch")
                return document

            first = expiring_code(expiry)
            before = int(time.time())
            default = expiring_code()["expires"]
            require(default % 3600 == 0 and int(time.time()) + 3600 <= default
                    <= before + 48 * 3600, "default expiry outside allowed range")
            expiring_code(expiry + 1, 400)
            expiring_code((now // 3600 + 49) * 3600, 400)
            code_file = fetch / "code"
            fd = os.open(code_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as stream:
                stream.write(first["admission"] + "\n")
            output_dir = fetch / "interop"
            output_dir.mkdir(mode=0o700)
            phase = "fetch-ahead interop"
            output = run(["node", root / "interop/ts/issue.mjs",
                          f"http://127.0.0.1:{issuer_port}",
                          f"http://127.0.0.1:{origin_port}/private-token/protected",
                          code_file, output_dir, "--metadata", "ballot:7", "--expires", expiry])
            require(output == b"public metadata: fixed challenge ok\n"
                    b"public metadata: issuance 200; finalization ok\n"
                    b"public metadata: redemption 200; replay 401\n",
                    "fetch-ahead interop status mismatch")
            phase = "fetch-ahead go interop"
            go_code = fetch / "go-code"
            write_code(go_code, expiring_code(expiry)["admission"])
            output = run(["go", "run", ".", "metadata", f"http://127.0.0.1:{issuer_port}",
                          f"http://127.0.0.1:{origin_port}/private-token/protected",
                          go_code, "ballot:7", str(expiry)], cwd=root / "interop/go")
            require(output == b"Go public metadata: fixed challenge ok\n"
                    b"Go public metadata: issuance 200; finalization ok\n"
                    b"Go public metadata: redemption 200; replay 401\n",
                    "fetch-ahead go interop status mismatch")
            phase = "fetch-ahead issuer checks"
            entry = next(e for e in directory_keys()
                         if e["token-type"] == 55930 and "not-before" not in e)
            truncated = hashlib.sha256(decode(entry["token-key"])).digest()[-1:]
            blinded, scope_extensions = extended("ballot:7")
            require(issue(expiring_code(expiry)["admission"],
                          blinded + scope_extensions)[0] == 400,
                    "fetch-ahead scope-only extensions accepted")
            code = expiring_code(expiry)["admission"]

            def expiry_extensions(expires):
                expiration = (b"\x00\x01\x00\x10" + (3600).to_bytes(8, "big") +
                              expires.to_bytes(8, "big"))
                entries = expiration + scope_extensions[2:]
                return len(entries).to_bytes(2, "big") + entries

            require(issue(code, blinded + expiry_extensions(expiry + 3600))[0] == 403,
                    "wrong expiry accepted")
            status, _, body = issue(code, blinded + expiry_extensions(expiry))
            require(status == 200 and len(body) == 256,
                    "wrong expiry consumed admission")
            challenges = []
            phase = "fetch-ahead origin checks"
            for _ in range(2):
                status, headers, _ = request(origin_port, "GET", "/private-token/protected",
                                             headers={"Freebird-Scope": "ballot:7"})
                match = re.search(r'challenge="([^"]+)"', headers.get("www-authenticate", ""))
                require(status == 401 and match is not None, "fixed challenge missing")
                challenges.append(match.group(1))
            require(challenges[0] == challenges[1], "fetch-ahead challenge changed")
            challenge = decode(challenges[0])
            issuer_length = int.from_bytes(challenge[2:4], "big")
            require(challenge.startswith(b"\xda\x7a") and
                    len(challenge) > 4 + issuer_length and challenge[4 + issuer_length] == 32,
                    "fetch-ahead challenge context mismatch")
            stop()
            phase = "fetch-ahead lifetime change"
            config.write_text(re.sub(r"^max_token_lifetime_hours\s*=.*$",
                                     "max_token_lifetime_hours = 24", fetch_text,
                                     flags=re.MULTILINE))
            try:
                error = run([binary, "serve-origin", "--config", config],
                            succeeds=False, timeout=30)
                require(b"cannot change after setup" in error,
                        "lifetime change not refused")
            finally:
                config.write_text(fetch_text)
            print("public metadata fetch-ahead: passed", flush=True)
        except RuntimeError as error:
            raise RuntimeError(f"{phase}: {error}") from None
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            raise RuntimeError(f"{phase}: failed (diagnostics suppressed)") from None
        finally:
            stop()
            captured = b"".join(diagnostics) + b"".join(p.read_bytes() for p in logs)
            require(not any(secret in captured for secret in secrets),
                    "sensitive diagnostics detected (contents suppressed)")
    print("public metadata: passed")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        print(str(error) if type(error) is RuntimeError else "public metadata: process failure")
        raise SystemExit(1)
