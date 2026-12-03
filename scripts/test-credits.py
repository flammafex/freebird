#!/usr/bin/env python3
"""Run the anonymous-credit example against real nginx TLS, the Issuer, an app sidecar, and a Node client.

The test uncomments the `BEGIN credit example` block in `deploy/nginx/freebird.conf`, places it in
the `app.test` server block, and substitutes the test ports. The Issuer runs as the real binary on
loopback, and `interop/ts/credits.mjs` runs the client flows through HTTPS names that resolve to
loopback. The test keeps the app key, tokens, and request bodies out of its output, and prints only
fixed statuses.

Build the service first: `cargo build --locked -p freebird-privacy-pass-service --bin freebird-privacy-pass-service`.
Set `FREEBIRD_NGINX` to the nginx binary, and make `node` and `openssl` available on PATH.
"""
import http.server
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

from freebird_app_proof import KEY, app_authorization


EXPECTED = [
    "credit fixed route: passed (balance 95, then 90)",
    "credit replay: refused",
    "credit hold route: passed (balance 88)",
    "credit lost response: passed (balance 83)",
    "credit challenge passthrough: passed",
]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def substitute(text, old, new, count):
    # Count matches so that an unexpected rendered layout fails instead of being silently skipped.
    require(text.count(old) == count, "rendered nginx text changed: substitution count")
    return text.replace(old, new)


# The application that settles the hold route. nginx sends this name, and the Issuer binds the spend to it.
APP_NAME = "creditdrill"


def credit_example(template, app_port, issuer_port):
    begin, end = "# BEGIN credit example\n", "# END credit example\n"
    require(template.count(begin) == 1 and template.count(end) == 1,
            "credit example markers changed")
    lines = []
    for line in template.split(begin, 1)[1].split(end, 1)[0].splitlines():
        require(line.startswith("#"), "credit example line is not commented")
        lines.append(line[2:] if line.startswith("# ") else line[1:])
    example = "\n".join(lines) + "\n"
    require("listen" not in example and "/credit/fixed/" in example
            and "/credit/hold/" in example, "credit example changed")
    example = substitute(example, 'Freebird-Credit-App "app-name"',
                         f'Freebird-Credit-App "{APP_NAME}"', 1)
    example = substitute(example, "127.0.0.1:9000", f"127.0.0.1:{app_port}", 2)
    return substitute(example, "127.0.0.1:8081", f"127.0.0.1:{issuer_port}", 2)


def settle_status(issuer_port, app_key, spend, used):
    """The HTTP status of a settlement, for checks that the Issuer refuses an application."""
    body = json.dumps({"spend": spend, "used": used}).encode()
    request = urllib.request.Request(
        f"http://127.0.0.1:{issuer_port}/freebird/app/credit/settle", data=body, method="POST",
        headers={"Authorization": app_authorization(app_key, "/freebird/app/credit/settle", body),
                 "Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=10) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


def settle(issuer_port, app_key, spend, used):
    """Settle a held spend at the Issuer's loopback listener, as an application does."""
    body = json.dumps({"spend": spend, "used": used}).encode()
    request = urllib.request.Request(
        f"http://127.0.0.1:{issuer_port}/freebird/app/credit/settle", data=body, method="POST",
        headers={"Authorization": app_authorization(app_key, "/freebird/app/credit/settle", body),
                 "Content-Type": "application/json"})
    # Ignore proxy variables: this request must reach the loopback Issuer directly.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=10) as response:
        refund = json.loads(response.read())["refund"]
    # The Issuer returns padded base64url, which the client's reader accepts as well.
    require(isinstance(refund, str) and re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", refund) is not None,
            "settlement refund is malformed")
    return refund


def application_server(bind_port, issuer_port, app_key, settled):
    """The sidecar behind the credit routes. It refuses requests that still carry credit headers, and
    it records each hold spend that it settled, so that the drill can check the binding afterwards."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def reply(self, status, body=b"", headers=()):
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            # nginx must strip the spent token and the spend ID before the app sees the request.
            if self.headers.get("Authorization") is not None:
                return self.reply(500)
            if self.path.startswith("/credit/fixed/"):
                if self.headers.get("Freebird-Credit-Spend") is not None:
                    return self.reply(500)
                return self.reply(200, b"fixed ok\n")
            if self.path.startswith("/credit/hold/"):
                spend = self.headers.get("Freebird-Credit-Spend") or ""
                if re.fullmatch(r"[0-9a-f]{64}", spend) is None:
                    return self.reply(500)
                try:
                    refund = settle(issuer_port, app_key, spend, used=2)
                except (OSError, ValueError, KeyError, RuntimeError):
                    return self.reply(502)
                settled.append(spend)
                # Return the Issuer's refund to the client, quoted as in `PrivacyPass-Reverse`.
                return self.reply(200, b"hold ok\n", [("PrivacyPass-Reverse", f'"{refund}"')])
            return self.reply(404)

        def log_message(self, *args):
            pass

    return http.server.ThreadingHTTPServer(("127.0.0.1", bind_port), Handler)


def main():
    nginx = os.environ.get("FREEBIRD_NGINX") or shutil.which("nginx")
    node = shutil.which("node")
    require(nginx and node and shutil.which("openssl"),
            "nginx, node, and openssl are required")
    root = Path(__file__).resolve().parents[1]
    binary = root / "target/debug/freebird-privacy-pass-service"
    harness = root / "interop/ts/credits.mjs"
    require(binary.is_file() and harness.is_file(),
            "build the service binary first (see module docstring)")
    diagnostics, secrets, logs, children = [], [], [], []
    application = None
    phase = "setup"

    def run(args, data=None):
        result = subprocess.run([str(x) for x in args], input=data,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        diagnostics.append(result.stderr)
        require(result.returncode == 0, "subprocess failed (diagnostics suppressed)")
        return result.stdout

    with tempfile.TemporaryDirectory(prefix="fb-credit-") as directory:
        tmp = Path(directory)
        tmp.chmod(0o700)
        # The Issuer's control socket path must fit in 103 bytes on macOS.
        require(len(os.fsencode(tmp / "issuer-state/control.sock")) < 104,
                "temporary base too long for issuer control socket")

        def start(args, name):
            log = tmp / f"{name}.diagnostic"
            logs.append(log)
            with log.open("xb") as stream:
                log.chmod(0o600)
                children.append(subprocess.Popen([str(x) for x in args], cwd=tmp,
                                                 stdout=stream, stderr=stream))

        def ready(numbers):
            for number in numbers:
                for _ in range(200):
                    require(all(child.poll() is None for child in children),
                            "child exited during startup")
                    try:
                        with socket.create_connection(("127.0.0.1", number), timeout=.1):
                            break
                    except OSError:
                        time.sleep(.05)
                else:
                    raise RuntimeError("listener startup timed out")

        try:
            tls, issuer_port, origin_port, app_port, http_port = [port() for _ in range(5)]
            require(len({tls, issuer_port, origin_port, app_port, http_port}) == 5,
                    "port allocation collision")

            phase = "certificates"
            ca, cert, key = tmp / "ca.pem", tmp / "leaf.pem", tmp / "leaf.key"
            run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", tmp / "ca.key", "-out", ca, "-days", "1",
                 "-subj", "/CN=Freebird credit test CA"])
            run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                 "-out", tmp / "leaf.csr", "-subj", "/CN=issuer.test"])
            (tmp / "extensions").write_text(
                "subjectAltName=DNS:issuer.test,DNS:app.test\n"
                "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
            run(["openssl", "x509", "-req", "-in", tmp / "leaf.csr", "-CA", ca,
                 "-CAkey", tmp / "ca.key", "-CAcreateserial", "-out", cert,
                 "-days", "1", "-extfile", tmp / "extensions"])

            # Credits and app admission must be on before setup, because setup creates their state.
            phase = "credit setup"
            config = tmp / "freebird.toml"
            # Credit challenges need port-free names, because `CreditParams` refuses `:` in the
            # issuer name. nginx still listens on the test port; the harness connects to it directly.
            config.write_text(
                'issuer_name = "issuer.test"\n'
                'origin_name = "app.test"\n'
                "app_admission = true\n"
                "credit_amount = 100\n"
                "credit_epoch_days = 30\n"
                'issuer_state = "issuer-state"\n'
                'origin_state = "origin-state"\n'
                f'issuer_listen = "127.0.0.1:{issuer_port}"\n'
                f'origin_listen = "127.0.0.1:{origin_port}"\n')
            run([binary, "setup", config])
            print("credit setup: passed", flush=True)

            phase = "nginx rendering"
            template = (root / "deploy/nginx/freebird.conf").read_text()
            conf = run([binary, "render-nginx", config]).decode()
            for host in ("issuer", "app"):
                conf = substitute(conf, f"/etc/letsencrypt/live/{host}.test/fullchain.pem",
                                  str(cert), 1)
                conf = substitute(conf, f"/etc/letsencrypt/live/{host}.test/privkey.pem",
                                  str(key), 1)
            conf = substitute(conf, "/var/log/nginx/freebird-access.log",
                              str(tmp / "access.log"), 1)
            conf = substitute(conf, "/var/log/nginx/freebird-error.log",
                              str(tmp / "error.log"), 1)
            conf = substitute(conf, "/var/lib/letsencrypt", str(tmp / "acme"), 2)
            conf = re.sub(r"^[ \t]*listen \[::\][^\n]*\n", "", conf, flags=re.MULTILINE)
            conf = substitute(conf, "listen 80;", f"listen 127.0.0.1:{http_port};", 2)
            # Port-free names render the default TLS port, which the test moves to loopback.
            conf = substitute(conf, "listen 443 ssl;", f"listen 127.0.0.1:{tls} ssl;", 2)
            # Place the example in the app's server block, before its protected location.
            # The app's TLS block starts with its loopback listener, which is unique to that block.
            tls_block = f"    listen 127.0.0.1:{tls} ssl;\n    server_name app.test;\n"
            require(conf.count(tls_block) == 1, "rendered nginx text changed: app TLS block")
            origin = conf.index(tls_block)
            anchor = conf.index("    location = /private-token/protected {\n", origin)
            conf = conf[:anchor] + credit_example(template, app_port, issuer_port) + conf[anchor:]
            nginx_conf = tmp / "nginx.conf"
            nginx_conf.write_text(
                f"daemon off;\nmaster_process off;\npid {tmp}/nginx.pid;\n"
                f"error_log {tmp}/error.log warn;\nevents {{}}\nhttp {{\n"
                f"client_body_temp_path {tmp}/body;\n{conf}\n}}\n")
            logs.extend([tmp / "access.log", tmp / "error.log"])
            run([nginx, "-t", "-p", str(tmp) + "/", "-c", nginx_conf])
            print("credit nginx configuration: passed", flush=True)

            phase = "credit services"
            start([binary, "serve-issuer", "--config", config], "issuer")
            ready([issuer_port])
            app_key = run([binary, "app-add", tmp / "issuer-state",
                           APP_NAME, "1000"]).decode().strip()
            other_key = run([binary, "app-add", tmp / "issuer-state",
                             "otherdrill", "1000"]).decode().strip()
            require(KEY.fullmatch(app_key) is not None,
                    "app key output invalid")
            secrets.append(app_key.encode())
            secrets.append(other_key.encode())
            settled = []
            application = application_server(app_port, issuer_port, app_key, settled)
            threading.Thread(target=application.serve_forever, daemon=True).start()
            start([nginx, "-p", str(tmp) + "/", "-c", nginx_conf], "nginx")
            ready([http_port, tls, app_port])

            phase = "credit client harness"
            environment = {
                **os.environ,
                "FREEBIRD_CREDIT_PORT": str(tls),
                "FREEBIRD_CREDIT_CA": str(ca),
                "FREEBIRD_CREDIT_CONNECT": "127.0.0.1",
                "FREEBIRD_CREDIT_APP_KEY": app_key,
            }
            result = subprocess.run([node, str(harness)], cwd=root, env=environment,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
            diagnostics.extend([result.stdout, result.stderr])
            lines = result.stdout.decode(errors="replace").splitlines()
            if result.returncode != 0:
                failed = next((line for line in lines if line.startswith("credits harness:")),
                              "credits harness: failed")
                raise RuntimeError(failed)
            require(lines == EXPECTED, "credit client status lines differ from expected")
            # The hold was settled for its own application. Another application is refused, and the
            # named one may still settle it, as an idempotent repeat.
            require(len(settled) == 1, "the sidecar did not settle the hold")
            require(settle_status(issuer_port, other_key, settled[0], 2) == 403,
                    "another application settled a held spend")
            require(settle_status(issuer_port, app_key, settled[0], 2) == 200,
                    "the named application could not repeat its settlement")
            for line in lines:
                print(line, flush=True)
        except (RuntimeError, OSError, subprocess.SubprocessError) as error:
            detail = str(error) if type(error) is RuntimeError else type(error).__name__
            raise RuntimeError(f"{phase}: {detail}") from None
        finally:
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
            if application is not None:
                application.shutdown()
                application.server_close()
            captured = b"".join(diagnostics)
            for log in logs:
                if log.exists():
                    captured += log.read_bytes()
            require(not any(secret in captured for secret in secrets)
                    and b"authorization" not in captured.lower()
                    and b"freebird-credit-spend" not in captured.lower(),
                    "sensitive material detected in logs (contents suppressed)")
    print("credits: passed")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        print(f"credits test: failed; {error}")
        raise SystemExit(1)
    except (OSError, subprocess.SubprocessError) as error:
        print("credits test: failed; prerequisite/process error "
              f"({type(error).__name__}; diagnostics suppressed)")
        raise SystemExit(1)
