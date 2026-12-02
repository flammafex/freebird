#!/usr/bin/env python3
"""Check that the Issuer enforces ALTCHA admission while keeping credentials out of diagnostics."""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile
import time


HEADLESS_SOLVE = r"""
import { pbkdf2, solveChallenge } from 'altcha/lib';
import { admissionFromPuzzle } from '../../packages/freebird-client/src/admission.mjs';

async function solve(challenge, { signal }) {
  const controller = new AbortController();
  const abort = () => controller.abort();
  if (signal.aborted) abort();
  signal.addEventListener('abort', abort, { once: true });
  try {
    return await solveChallenge({ challenge, controller, deriveKey: pbkdf2.deriveKey });
  } finally {
    signal.removeEventListener('abort', abort);
  }
}

const results = [];
try {
  const issuer = `http://127.0.0.1:${process.argv[2]}`;
  for (const scope of [undefined, process.argv[3]]) {
    const entry = {};
    results.push(entry);
    entry.result = await admissionFromPuzzle({
      issuer, solve, scope, allowInsecureLoopback: true, timeout: 90_000,
      fetch(url, init) {
        if (init.method === 'POST') entry.payload = JSON.parse(init.body).payload;
        return globalThis.fetch(url, init);
      },
    });
  }
} catch {
  process.stderr.write('Headless ALTCHA admission failed.\n');
  process.exitCode = 1;
} finally {
  // Captured privately by Python, which checks that none of these secrets appeared in diagnostics.
  process.stdout.write(JSON.stringify(results));
}
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main():
    root = Path(__file__).resolve().parents[1]
    web = root / "demo/web"
    altcha = web / "node_modules/altcha"
    require((altcha / "dist/lib/index.js").is_file()
            and (altcha / "package.json").is_file()
            and json.loads((altcha / "package.json").read_bytes()).get("version") == "3.6.0",
            "PoW test needs ALTCHA 3.6.0; run `npm ci --ignore-scripts` in demo/web first.")
    binary = root / "target/debug/freebird-privacy-pass-service"
    allowed = "https://origin.example"
    diagnostics, secrets = [], []
    child = None
    phase = "build"

    def run(command, succeeds=True, input_bytes=None, timeout=300, cwd=root, capture_stdout=None):
        result = subprocess.run(list(map(str, command)), cwd=cwd, input=input_bytes,
                                capture_output=True, timeout=timeout)
        diagnostics.append(result.stderr)
        if capture_stdout is not None:
            capture_stdout(result.stdout)
        require((result.returncode == 0) == succeeds, "unexpected command status")
        if not succeeds:
            require(not result.stdout, "failed command emitted stdout")
        return result.stdout

    def cli(*args, succeeds=True):
        return run([binary, *args], succeeds=succeeds)

    def request(number, method, path, body=None, origin=allowed, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", number, timeout=30)
        try:
            headers = dict(headers or {})
            if origin is not None:
                headers["Origin"] = origin
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read(16385)
        finally:
            conn.close()

    run(["cargo", "build", "--locked", "-q", "-p", "freebird-privacy-pass-service",
         "--bin", "freebird-privacy-pass-service"])
    # Build the optimized solver before issuing any challenges because debug PBKDF2
    # can take longer than a challenge remains valid.
    run(["cargo", "build", "--locked", "-q", "--release", "-p",
         "freebird-privacy-pass-service", "--example", "pow_solve"])
    with tempfile.TemporaryDirectory(prefix="freebird-pow-") as directory:
        tmp = Path(directory)
        tmp.chmod(0o700)
        logs = []
        paths = ("/freebird/pow/challenge", "/freebird/pow/admission",
                 "/.well-known/private-token-issuer-directory", "/private-token/issue")
        try:
            issuer = tmp / "issuer"

            def arguments_for(number):
                return ["serve-issuer", issuer, "issuer.test",
                        "https://issuer.test/private-token/issue", f"127.0.0.1:{number}"]

            def start(arguments, name):
                nonlocal child
                log = tmp / name
                logs.append(log)
                with log.open("xb") as stream:
                    log.chmod(0o600)
                    child = subprocess.Popen([str(binary), *map(str, arguments)],
                                             cwd=root, stdout=stream, stderr=stream)

            def stop():
                # Keep the finished child object so that later checks report a clean status.
                if child is not None and child.poll() is None:
                    child.terminate()
                if child is not None:
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=5)

            def wait_ready(number):
                for _ in range(200):
                    require(child.poll() is None, "issuer exited")
                    try:
                        with socket.create_connection(("127.0.0.1", number), timeout=.1):
                            return
                    except OSError:
                        time.sleep(.05)
                raise RuntimeError("issuer readiness timeout")

            def preflights(number, targets, allowed_origins=(allowed,)):
                for path in targets:
                    for origin in (*allowed_origins, "https://other.example"):
                        status, headers, _ = request(number, "OPTIONS", path, origin=origin, headers={
                            "Access-Control-Request-Method": "POST",
                            "Access-Control-Request-Headers": "Content-Type, Freebird-Admission",
                        })
                        require(status == 204, "preflight status")
                        require(headers.get("vary") == "Origin", "preflight Vary")
                        require("access-control-allow-credentials" not in headers, "credentials forbidden")
                        if origin in allowed_origins:
                            require(headers.get("access-control-allow-origin") == origin, "preflight origin")
                            require(headers.get("access-control-allow-methods") == "GET, POST", "preflight methods")
                            require(headers.get("access-control-allow-headers") ==
                                    "Content-Type, Freebird-Admission, Authorization, Freebird-Scope",
                                    "preflight headers")
                            require(headers.get("access-control-max-age") == "600", "preflight max-age")
                        else:
                            require("access-control-allow-origin" not in headers, "other origin allowed")

            phase = "initialization"
            cli("init-issuer", issuer)
            # Public metadata enables scoped puzzles. Its key takes about 17 seconds to generate.
            cli("init-issuer-public-metadata", issuer)
            phase = "browser origin without puzzle state"
            number = port()
            start([*arguments_for(number), allowed], "issuer-before-pow.diagnostic")
            wait_ready(number)
            # Puzzle routes exist only after `init-issuer-pow`, so they must return 404 without CORS.
            for method, path in (("GET", paths[0]), ("OPTIONS", paths[0]),
                                 ("OPTIONS", paths[1]), ("POST", paths[1])):
                status, headers, _ = request(number, method, path,
                                             body=b"{}" if method == "POST" else None,
                                             headers={"Content-Type": "application/json"})
                require(status == 404, "unprovisioned puzzle route status")
                require(not any(name.lower().startswith("access-control-") for name in headers),
                        "unprovisioned puzzle route CORS")
            preflights(number, (paths[2], paths[3]))
            require(child.poll() is None, "issuer stopped serving")
            stop()
            phase = "initialization"
            cli("init-issuer-pow", issuer)
            cli("init-issuer-pow", issuer, succeeds=False)
            for name in ("pow-key", "pow.sqlite", "pow.sqlite.lock"):
                metadata = (issuer / name).lstat()
                require(stat.S_ISREG(metadata.st_mode), "PoW state must be regular")
                require(stat.S_IMODE(metadata.st_mode) == 0o600, "PoW state must be private")
            require((issuer / "pow-key").stat().st_size == 32, "invalid PoW key size")
            for origin in ("http://origin.example", allowed + "/", allowed + "?x",
                           "https://user@origin.example", allowed + ":65536"):
                cli(*arguments_for(number), origin, succeeds=False)
            phase = "readiness"
            number = port()
            start([*arguments_for(number), allowed], "issuer.diagnostic")
            wait_ready(number)
            phase = "CORS"
            preflights(number, paths)
            phase = "challenge and solve"
            start_time = int(time.time())
            status, headers, challenge_bytes = request(number, "GET", paths[0])
            require(status == 200 and headers.get("cache-control") == "no-store", "challenge response")
            require(headers.get("access-control-allow-origin") == allowed, "challenge CORS")
            challenge = json.loads(challenge_bytes)
            require(start_time + 300 <= challenge["parameters"]["expiresAt"] <= int(time.time()) + 300,
                    "challenge expiry")
            require(challenge["parameters"]["algorithm"] == "PBKDF2/SHA-256", "challenge algorithm")
            payload = run(["cargo", "run", "--locked", "-q", "-p",
                           "freebird-privacy-pass-service", "--example", "pow_solve", "--release"],
                          input_bytes=challenge_bytes).strip()
            secrets.append(payload)
            submission = json.dumps({"payload": payload.decode()}).encode()
            phase = "admission and replay"
            status, headers, response = request(number, "POST", paths[1], submission,
                                               headers={"Content-Type": "application/json"})
            require(status == 200 and headers.get("cache-control") == "no-store", "admission response")
            require(headers.get("access-control-allow-origin") == allowed, "admission CORS")
            code = json.loads(response)["admission"]
            secrets.append(code.encode())
            require(re.fullmatch(r"[A-Za-z0-9_-]{43}", code) is not None, "admission encoding")
            status, _, _ = request(number, "POST", paths[1], submission,
                                   headers={"Content-Type": "application/json"})
            require(status == 403, "replay accepted")
            phase = "issuance admission"
            status, headers, document = request(number, "GET", paths[2])
            require(status == 200 and headers.get("access-control-allow-origin") == allowed,
                    "directory response")
            keys = json.loads(document)["token-keys"]
            spki = base64.urlsafe_b64decode(next(key for key in keys if key["token-type"] == 2)["token-key"])
            # Use the selected key ID to reach admission and check the code.
            # The Issuer returns `422` for a mismatched key before it checks the code.
            body = b"\x00\x02" + hashlib.sha256(spki).digest()[-1:] + bytes(256)
            issue_headers = {"Content-Type": "application/private-token-request",
                             "Freebird-Admission": "A" * 43}
            require(request(number, "POST", paths[3], body, headers=issue_headers)[0] == 403,
                    "unprovisioned admission accepted")
            issue_headers["Freebird-Admission"] = code
            status, headers, _ = request(number, "POST", paths[3], body, headers=issue_headers)
            require(status in (200, 500), "PoW admission did not pass admission check")
            require(headers.get("access-control-allow-origin") == allowed, "issue CORS")
            require(request(number, "POST", paths[3], body, headers=issue_headers)[0] == 403,
                    "admission reusable")
            status, headers, _ = request(number, "GET", paths[2], origin="https://other.example")
            require(status == 200 and "access-control-allow-origin" not in headers, "other origin CORS")
            require(child.poll() is None, "issuer stopped serving")
            phase = "scoped challenge and admission"
            scope = "ballot:42"
            # The scope travels in a header because nginx's puzzle location refuses query strings.
            status, headers, scoped_bytes = request(number, "GET", paths[0],
                                                     headers={"Freebird-Scope": scope})
            require(status == 200 and headers.get("cache-control") == "no-store", "scoped challenge")
            require(headers.get("access-control-allow-origin") == allowed, "scoped challenge CORS")
            scoped_challenge = json.loads(scoped_bytes)
            require(scoped_challenge["parameters"].get("data") == {"scope": scope},
                    "scoped challenge does not bind its scope")
            require(request(number, "GET", paths[0],
                            headers={"Freebird-Scope": "bad scope"})[0] == 400,
                    "malformed scope accepted")
            scoped_payload = run(["cargo", "run", "--locked", "-q", "-p",
                                  "freebird-privacy-pass-service", "--example", "pow_solve",
                                  "--release"], input_bytes=scoped_bytes).strip()
            secrets.append(scoped_payload)
            scoped_submission = json.dumps({"payload": scoped_payload.decode()}).encode()
            status, headers, response = request(number, "POST", paths[1], scoped_submission,
                                                headers={"Content-Type": "application/json"})
            require(status == 200 and headers.get("cache-control") == "no-store", "scoped admission")
            value = json.loads(response)
            require(value.get("scope") == scope and "expires" not in value,
                    "scoped admission reply")
            scoped_code = value["admission"]
            secrets.append(scoped_code.encode())
            require(request(number, "POST", paths[1], scoped_submission,
                            headers={"Content-Type": "application/json"})[0] == 403,
                    "scoped replay accepted")
            metadata = next(key for key in keys if key["token-type"] == 55930)
            key_id = hashlib.sha256(base64.urlsafe_b64decode(metadata["token-key"])).digest()[-1:]
            scope_bytes = scope.encode()
            # Type 0xda7a needs a valid blinded representative and the encoded scope extension.
            extended_body = (b"\xda\x7a" + key_id + b"\x00" + os.urandom(255)
                             + (4 + len(scope_bytes)).to_bytes(2, "big") + b"\xfb\x01"
                             + len(scope_bytes).to_bytes(2, "big") + scope_bytes)

            def check_scoped_issuance(code):
                headers = {**issue_headers, "Freebird-Admission": code}
                require(request(number, "POST", paths[3], body, headers=headers)[0] == 403,
                        "scoped admission accepted without its scope")
                status, _, signature = request(number, "POST", paths[3], extended_body, headers=headers)
                require(status == 200 and len(signature) == 256, "scoped PoW admission did not pass issuance")
                require(request(number, "POST", paths[3], extended_body, headers=headers)[0] == 403,
                        "scoped admission reusable")

            check_scoped_issuance(scoped_code)

            phase = "headless ALTCHA admission and issuance"
            headless = []

            def capture_headless(output):
                for entry in json.loads(output or b"[]"):
                    if "payload" in entry:
                        secrets.append(entry["payload"].encode())
                    result = entry.get("result")
                    code = result.get("admission") if isinstance(result, dict) else result
                    if isinstance(code, str):
                        secrets.append(code.encode())
                    headless.append(result)

            run(["node", "--input-type=module", "-", number, scope], cwd=web,
                input_bytes=HEADLESS_SOLVE.encode(), capture_stdout=capture_headless)
            require(len(headless) == 2 and isinstance(headless[0], str)
                    and isinstance(headless[1], dict) and headless[1].get("scope") == scope
                    and "expires" not in headless[1], "unexpected headless admission results")
            headless_headers = {**issue_headers, "Freebird-Admission": headless[0]}
            require(request(number, "POST", paths[3], body, headers=headless_headers)[0] in (200, 500),
                    "headless PoW admission did not pass admission check")
            require(request(number, "POST", paths[3], body, headers=headless_headers)[0] == 403,
                    "headless admission reusable")
            check_scoped_issuance(headless[1]["admission"])
            require(child.poll() is None, "issuer stopped serving")
            phase = "two browser origins"
            stop()
            number = port()
            second = "https://second.example:8443"
            start([*arguments_for(number), f"{allowed} {second}"], "issuer-two-origins.diagnostic")
            wait_ready(number)
            preflights(number, paths, (allowed, second))
            for origin in (allowed, second, "https://other.example"):
                status, headers, _ = request(number, "GET", paths[2], origin=origin)
                expected = origin if origin in (allowed, second) else None
                require(status == 200 and headers.get("access-control-allow-origin") == expected
                        and headers.get("vary") == "Origin", "two-origin directory CORS")
            phase = "without browser origin"
            stop()
            number = port()
            start(arguments_for(number), "issuer-no-origin.diagnostic")
            wait_ready(number)
            # With puzzle state and no browser origin, the challenge is served without CORS headers.
            status, headers, _ = request(number, "GET", paths[0], origin=None)
            require(status == 200, "challenge without browser origin")
            require(not any(name.lower().startswith("access-control-") for name in headers),
                    "CORS headers without browser origin")
            require(child.poll() is None, "issuer stopped serving")
        except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError):
            raise RuntimeError(f"PoW test failed during {phase}; diagnostics suppressed") from None
        finally:
            stop()
            captured = b"".join(diagnostics)
            for log in logs:
                if log.exists():
                    captured += log.read_bytes()
            require(not any(secret in captured for secret in secrets),
                    "PoW test failed: sensitive diagnostics detected; contents suppressed")
    print("PoW headless ALTCHA: unscoped and scoped admission passed issuance.")
    print("PoW: ALTCHA solved; admission accepted once; replay refused; "
          "scoped puzzle admitted once for its scope; single- and two-origin CORS; "
          "puzzle routes absent without state; "
          "no CORS without browser origin; diagnostics secret-free.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        print(str(error) if type(error) is RuntimeError else "PoW test failed; diagnostics suppressed")
        raise SystemExit(1)
