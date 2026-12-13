#!/usr/bin/env python3
"""Protect routes of an existing nginx site, following docs/protect-a-service.md.

The test sets up both roles with `origin_site = false`, renders the Issuer's site and the auth
snippet with the real binary, and writes an operator-style server block for the protected site.
That block forwards request headers to its application, as ordinary sites do, includes the
snippet, protects `/api/` with `/_freebird_auth` (the location copied from the guide) and
`/register` with `/_freebird_auth_writes`, and leaves `/` open. It then checks, through nginx TLS
with real Issuer and Origin processes and a stand-in application:

- open routes and the form's GET work without a token, and the application sees no token;
- protected requests without a token get the Origin's challenge and never reach the application;
- a token works once on `POST /register` and once on `/api/`, and each replay is refused;
- the auth check forwards only the token: cookies and other headers never reach the Origin;
- `doctor`, locally and with `--public`, reports no failure for this layout.

Build first with `cargo build --locked -p freebird-privacy-pass-service --bin
freebird-privacy-pass-service --example sidecar_client`. Needs nginx (FREEBIRD_NGINX or PATH),
openssl, and a curl built with OpenSSL 3.5 or later. Invitations and tokens are never printed.
"""
import http.server
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def substitute(text, old, new, count):
    require(text.count(old) == count, f"rendered text changed: {old!r}")
    return text.replace(old, new)


class Recorder:
    """A loopback HTTP server that records request metadata and answers with a fixed status."""

    def __init__(self, status, headers=()):
        self.records = []
        lock = threading.Lock()
        records = self.records

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def handle_request(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                with lock:
                    records.append({"method": self.command, "path": self.path,
                                    "headers": sorted(k.lower() for k in self.headers.keys()),
                                    "body": len(body)})
                payload = b"app ok\n"
                self.send_response(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = do_HEAD = handle_request

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.lock = lock

    def snapshot(self):
        with self.lock:
            return [dict(record) for record in self.records]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def guide_location(root, app_port):
    """Return the `location /api/` block from the guide, pointed at the stand-in application."""
    guide = (root / "docs/protect-a-service.md").read_text(encoding="utf-8")
    blocks = re.findall(r"^```nginx\n(.*?)^```\n", guide, flags=re.MULTILINE | re.DOTALL)
    found = [block for block in blocks if block.startswith("location /api/ {")]
    require(len(found) == 1, "the guide's location /api/ example changed")
    location = substitute(found[0], "proxy_pass http://127.0.0.1:3000;",
                          f"proxy_pass http://127.0.0.1:{app_port};", 1)
    return "".join(f"    {line}\n" for line in location.splitlines())


def main():
    nginx = os.environ.get("FREEBIRD_NGINX") or shutil.which("nginx")
    require(nginx and shutil.which("openssl") and shutil.which("curl"),
            "nginx, openssl, and curl are required")
    root = Path(__file__).resolve().parents[1]
    binary = root / "target/debug/freebird-privacy-pass-service"
    client = root / "target/debug/examples/sidecar_client"
    require(binary.is_file() and client.is_file(), "build the service and sidecar_client first")
    diagnostics, secrets, children, servers = [], [], [], []

    def run(args, data=None, succeeds=True):
        result = subprocess.run([str(x) for x in args], input=data, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=180)
        diagnostics.append(result.stderr)
        if succeeds is not None:
            require((result.returncode == 0) == succeeds, f"unexpected status from {args[1]}")
        return result

    with tempfile.TemporaryDirectory(prefix="freebird-site-") as temporary:
        tmp = Path(temporary)
        try:
            tls, http_port, issuer_port, origin_port = [port() for _ in range(4)]
            require(len({tls, http_port, issuer_port, origin_port}) == 4, "port collision")
            ca, cert, key = tmp / "ca.pem", tmp / "leaf.pem", tmp / "leaf.key"
            run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout",
                 tmp / "ca.key", "-out", ca, "-days", "1", "-subj", "/CN=Freebird test CA"])
            run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                 "-out", tmp / "leaf.csr", "-subj", "/CN=app.test"])
            (tmp / "extensions").write_text(
                "subjectAltName=DNS:issuer.test,DNS:app.test,DNS:stub.test\n"
                "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
            run(["openssl", "x509", "-req", "-in", tmp / "leaf.csr", "-CA", ca, "-CAkey",
                 tmp / "ca.key", "-CAcreateserial", "-out", cert, "-days", "1",
                 "-extfile", tmp / "extensions"])

            # The operator's config: the defaults, the names, test listeners, and origin_site.
            config = tmp / "freebird.conf"
            config.write_text(
                f'issuer_name = "issuer.test:{tls}"\norigin_name = "app.test:{tls}"\n'
                'issuer_state = "issuer"\norigin_state = "origin"\n'
                f'issuer_listen = "127.0.0.1:{issuer_port}"\n'
                f'origin_listen = "127.0.0.1:{origin_port}"\norigin_site = false\n')
            run([binary, "setup", config])
            invitations = [run([binary, "provision", tmp / "issuer"]).stdout.strip()
                           for _ in range(2)]
            secrets.extend(invitations)

            rendered = run([binary, "render-nginx", config]).stdout.decode()
            require("server_name app.test;" not in rendered and "freebird-demo;" not in rendered,
                    "render-nginx wrote a server block for the operator's own site")
            require(rendered.count("\nserver {\n") == 2, "expected only the Issuer's two blocks")
            conf = substitute(rendered, "/etc/letsencrypt/live/issuer.test/fullchain.pem",
                              str(cert), 1)
            conf = substitute(conf, "/etc/letsencrypt/live/issuer.test/privkey.pem", str(key), 1)
            conf = substitute(conf, "/var/log/nginx/freebird-access.log",
                              str(tmp / "access.log"), 2)
            conf = substitute(conf, "/var/log/nginx/freebird-error.log",
                              str(tmp / "error.log"), 2)
            conf = substitute(conf, "/var/lib/letsencrypt", str(tmp / "acme"), 1)
            conf = re.sub(r"^[ \t]*listen \[::\][^\n]*\n", "", conf, flags=re.MULTILINE)
            conf = substitute(conf, "listen 80;", f"listen 127.0.0.1:{http_port};", 1)
            conf = substitute(conf, f"listen {tls} ssl;", f"listen 127.0.0.1:{tls} ssl;", 1)

            snippet = run([binary, "render-nginx", config, "--auth-snippet"]).stdout.decode()
            require(snippet.count(f"proxy_pass http://127.0.0.1:{origin_port}/private-token/"
                                  "protected;") == 2, "the snippet does not name origin_listen")
            snippets = tmp / "snippets"
            snippets.mkdir()
            (snippets / "freebird-auth.conf").write_text(snippet)

            application = Recorder(200)
            servers.append(application)
            # A stand-in for the Origin records exactly which headers the auth check forwards.
            stub = Recorder(401, [("WWW-Authenticate", 'PrivateToken challenge="AAAA"')])
            servers.append(stub)
            (snippets / "stub-auth.conf").write_text(substitute(
                snippet, f"127.0.0.1:{origin_port}", f"127.0.0.1:{stub.port}", 2))

            tls_lines = (f"    listen 127.0.0.1:{tls} ssl;\n"
                         f"    ssl_certificate {cert};\n    ssl_certificate_key {key};\n"
                         "    ssl_protocols TLSv1.3;\n"
                         "    ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768;\n")
            # An ordinary site: headers are forwarded to the application, as nginx does by default.
            site = ("server {\n    server_name app.test;\n" + tls_lines +
                    "    proxy_set_header Host $host;\n"
                    "    proxy_set_header X-Forwarded-For $remote_addr;\n"
                    f"    include {snippets}/freebird-auth.conf;\n"
                    + guide_location(root, application.port) +
                    "    location = /register {\n"
                    "        auth_request /_freebird_auth_writes;\n"
                    '        proxy_set_header Authorization "";\n'
                    '        proxy_set_header Freebird-Scope "";\n'
                    "        proxy_set_header Host $host;\n"
                    f"        proxy_pass http://127.0.0.1:{application.port};\n"
                    "    }\n"
                    f"    location / {{ proxy_pass http://127.0.0.1:{application.port}; }}\n"
                    "}\n"
                    "server {\n    server_name stub.test;\n" + tls_lines +
                    f"    include {snippets}/stub-auth.conf;\n"
                    "    location / {\n        auth_request /_freebird_auth;\n"
                    f"        proxy_pass http://127.0.0.1:{application.port};\n    }}\n"
                    "}\n")
            nginx_conf = tmp / "nginx.conf"
            nginx_conf.write_text(
                f"daemon off;\nmaster_process off;\npid {tmp}/nginx.pid;\n"
                f"error_log {tmp}/error.log warn;\nevents {{}}\nhttp {{\n"
                f"client_body_temp_path {tmp}/body;\n{conf}\n{site}}}\n")
            run([nginx, "-t", "-p", str(tmp) + "/", "-c", nginx_conf])
            print("existing site nginx configuration: passed", flush=True)

            def start(args, label):
                log = (tmp / f"{label}.diagnostic").open("wb")
                try:
                    children.append(subprocess.Popen([str(x) for x in args], stdout=log,
                                                     stderr=log, cwd=tmp))
                finally:
                    log.close()

            start([binary, "serve-issuer", "--config", config], "issuer")
            start([binary, "serve-origin", "--config", config], "origin")
            start([nginx, "-p", str(tmp) + "/", "-c", nginx_conf], "nginx")
            for number in (issuer_port, origin_port, tls):
                for _ in range(200):
                    require(all(c.poll() is None for c in children), "a child exited at startup")
                    try:
                        with socket.create_connection(("127.0.0.1", number), timeout=.1):
                            break
                    except OSError:
                        time.sleep(.05)
                else:
                    raise RuntimeError("listener startup timed out")

            def probe(method, host, path, extra=()):
                dump = tmp / "headers.txt"
                result = run(["curl", "--silent", "--show-error", "--noproxy", "*", "--cacert", ca,
                              "--resolve", f"{host}:{tls}:127.0.0.1", "--output", os.devnull,
                              "--max-time", "15", "--dump-header", dump, "-X", method,
                              "-w", "%{http_code}", *extra, f"https://{host}:{tls}{path}"])
                return int(result.stdout), dump.read_text(errors="replace").lower()

            def sidecar(invitation, path, method):
                result = run([client, "--method", method, "--tls-ca", ca, "--connect", "127.0.0.1",
                              f"https://issuer.test:{tls}/", f"https://app.test:{tls}{path}"],
                             invitation + b"\n")
                head, _, body = result.stdout.partition(b"\n")
                require(head == b"challenge: 401; first: 200; replay: 401" and body == b"app ok\n",
                        f"{method} {path}: a token did not work exactly once")

            status, _ = probe("GET", "app.test", "/")
            require(status == 200, "an open route needed a token")
            status, _ = probe("GET", "app.test", "/register")
            require(status == 200, "the form's GET needed a token")
            for method, path in (("POST", "/register"), ("GET", "/api/x"), ("POST", "/api/x")):
                status, headers = probe(method, "app.test", path)
                require(status == 401 and 'www-authenticate: privatetoken challenge="' in headers,
                        f"{method} {path} without a token was not challenged")
            before = [(r["method"], r["path"]) for r in application.snapshot()]
            require(before == [("GET", "/"), ("GET", "/register")],
                    "a protected request reached the application without a token")
            print("existing site: open routes stay open and protected routes challenge: passed",
                  flush=True)

            sidecar(invitations[0], "/register", "POST")
            sidecar(invitations[1], "/api/x", "GET")
            records = application.snapshot()
            require([(r["method"], r["path"]) for r in records[2:]] ==
                     [("POST", "/register"), ("GET", "/api/x")],
                     "accepted requests did not reach the application exactly once")
            require(records[2]["body"] == 4, "the POST body did not reach the application")
            require(all("authorization" not in r["headers"] and "freebird-scope" not in r["headers"]
                        for r in records), "the token or scope reached the application")
            print("existing site: each token works once on the protected routes: passed",
                  flush=True)

            status, _ = probe("GET", "stub.test", "/x", ["-H", "Cookie: session=secret",
                                                       "-H", "X-Private: yes",
                                                       "-H", "Authorization: PrivateToken token=x"])
            require(status == 401, "the stand-in Origin's refusal did not reach the client")
            forwarded = stub.snapshot()
            require(len(forwarded) == 1, "the auth check did not reach the stand-in Origin once")
            require(forwarded[0]["headers"] == ["authorization", "connection", "host"]
                    and forwarded[0]["method"] == "GET",
                    "the auth check forwarded headers other than the token")
            print("existing site: the auth check forwards only the token: passed", flush=True)

            for flags in ((), ("--public", "--ca", ca, "--connect", "127.0.0.1")):
                result = run([binary, "doctor", config, *flags], succeeds=None)
                report = result.stdout.decode()
                print(report, end="", flush=True)
                require(result.returncode == 0, "doctor reported a failure")
                require("accepted=2" in report and "replayed=2" in report,
                        "doctor's counters do not show the two tokens and their replays")
            require("info public: origin_site = false" in report,
                    "doctor --public probed the operator's own site")
            print("existing site: doctor: passed", flush=True)
        finally:
            for server in servers:
                server.close()
            for child in reversed(children):
                if child.poll() is None:
                    child.terminate()
            for child in reversed(children):
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            captured = b"".join(diagnostics)
            for name in ("error.log", "access.log", "issuer.diagnostic", "origin.diagnostic",
                         "nginx.diagnostic"):
                path = tmp / name
                if path.exists():
                    captured += path.read_bytes()
            require(not any(secret in captured for secret in secrets)
                    and b"privatetoken token=" not in captured.lower()
                    and b"session=secret" not in captured,
                    "sensitive material detected in logs (contents suppressed)")
    print("existing site: passed")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        print(f"existing site: FAILED: {error}")
        raise SystemExit(1)
