#!/usr/bin/env python3
"""Exchange A tokens at B and redeem at B's Origin through nginx and a private test CA."""
from contextlib import ExitStack
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time

from freebird_app_proof import KEY_BYTES

EXPECTED = (
    b"exchange TLS: source Issuer allows both page origins and refuses a third\n"
    b"exchange TLS: redemption 200; Origin replay 401\n"
    b"exchange TLS: source replay 403; unknown source 404\n"
    b"exchange TLS: native exchange through the POST route 200 on the browser retry\n"
    b"exchange TLS: cap 429 with Retry-After\n"
    b"exchange TLS: trust list extends the saved head\n"
)
NODE_STAGES = (
    "peer", "CORS", "redemption", "Origin replay", "source replay",
    "unknown source", "native exchange", "daily cap", "trust list", "trust continuation",
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def ports(count):
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


def substitute(text, old, new, count):
    require(text.count(old) == count, "rendered nginx text changed: substitution count")
    return text.replace(old, new)


def main():
    nginx = os.environ.get("FREEBIRD_NGINX")
    if not nginx:
        print("exchange TLS: skipped (FREEBIRD_NGINX unset)")
        return
    root = Path(__file__).resolve().parents[1]
    binary = root / "target/debug/freebird-privacy-pass-service"
    require(Path(nginx).is_file() and shutil.which("openssl") and shutil.which("node") and binary.is_file(),
            "build the service and install nginx, openssl, and Node")
    phase = "configuration"
    children, diagnostics, logs, secrets = [], [], [], []

    with tempfile.TemporaryDirectory(prefix="fb-xt-") as directory:
        tmp = Path(directory)
        require(len(os.fsencode(tmp / "b-i/control.sock")) < 104,
                "temporary base too long for issuer control socket")

        def run(args, timeout=120):
            result = subprocess.run(list(map(str, args)), cwd=tmp, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=timeout)
            diagnostics.append(result.stderr)
            if result.returncode != 0:
                for stage in NODE_STAGES:
                    if result.stderr == f"exchange TLS: failed at {stage}\n".encode("ascii"):
                        raise RuntimeError(f"Node drill failed at {stage}")
                raise RuntimeError("command failed (diagnostics suppressed)")
            return result.stdout

        def start(args, name, port):
            path = tmp / f"{name}.diagnostic"
            logs.append(path)
            with path.open("xb") as stream:
                path.chmod(0o600)
                child = subprocess.Popen(list(map(str, args)), cwd=tmp, stdout=stream, stderr=stream)
            children.append(child)
            for _ in range(200):
                require(child.poll() is None, "listener exited during startup")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.1):
                        return
                except OSError:
                    time.sleep(.05)
            raise RuntimeError("listener startup timed out")

        try:
            phase = "certificates"
            ca, cert, key = tmp / "ca.pem", tmp / "leaf.pem", tmp / "leaf.key"
            run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-keyout", tmp / "ca.key", "-out", ca, "-subj", "/CN=Freebird exchange test CA"])
            run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                 "-out", tmp / "leaf.csr", "-subj", "/CN=issuer-b.test"])
            (tmp / "extensions").write_text(
                "subjectAltName=IP:127.0.0.1,DNS:issuer-b.test,DNS:origin-b.test\n"
                "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n"
            )
            run(["openssl", "x509", "-req", "-in", tmp / "leaf.csr", "-CA", ca,
                 "-CAkey", tmp / "ca.key", "-CAcreateserial", "-out", cert,
                 "-days", "1", "-extfile", tmp / "extensions"])

            phase = "service setup"
            tls, http, port_a, port_b, port_origin, unused = ports(6)
            # The exchange follower has no DNS override, so A uses an IP SAN and a numeric
            # public name. B's two DNS names use the same TLS listener via the Node fetch mapping.
            issuer_a, issuer_b = f"127.0.0.1:{tls}", f"issuer-b.test:{tls}"
            origin_a, origin_b = f"origin-a.test:{tls}", f"origin-b.test:{tls}"
            config_a, config_b = tmp / "a.toml", tmp / "b.toml"
            for label, issuer, origin, issuer_port, origin_port, config in (
                ("a", issuer_a, origin_a, port_a, unused, config_a),
                ("b", issuer_b, origin_b, port_b, port_origin, config_b),
            ):
                browser_origins = f"https://{origin_a} https://{origin_b}" if label == "a" else f"https://{origin_b}"
                config.write_text(
                    f'issuer_name = "{issuer}"\norigin_name = "{origin}"\n'
                    f'browser_origin = "{browser_origins}"\n'
                    f'issuer_state = "{label}-i"\norigin_state = "{label}-o"\n'
                    f'issuer_listen = "127.0.0.1:{issuer_port}"\norigin_listen = "127.0.0.1:{origin_port}"\n'
                    + ("app_admission = true\n" if label == "a" else "exchange = true\n")
                )
                run([binary, "setup", config], timeout=900)

            phase = "nginx TLS"
            a = run([binary, "render-nginx", config_a]).decode("utf-8").split("\nserver {\n")
            b = run([binary, "render-nginx", config_b]).decode("utf-8").split("\nserver {\n")
            require(len(a) == len(b) == 5, "unexpected rendered server blocks")
            a_issuer = [block for block in a[1:] if "    server_name 127.0.0.1;" in block.splitlines()]
            # Retain A's HTTP and TLS Issuer blocks (B's render supplies both Origin blocks).
            require(len(a_issuer) == 2, "missing rendered A Issuer blocks")
            conf = "\nserver {\n".join([a[0], *a_issuer, *b[1:]])
            for host in ("127.0.0.1", "issuer-b.test", "origin-b.test"):
                conf = substitute(conf, f"/etc/letsencrypt/live/{host}/fullchain.pem", str(cert), 1)
                conf = substitute(conf, f"/etc/letsencrypt/live/{host}/privkey.pem", str(key), 1)
            # Each of the six server blocks (A's two Issuer blocks and all four of B's) sets its logs.
            conf = substitute(conf, "/var/log/nginx/freebird-access.log", str(tmp / "access.log"), 6)
            conf = substitute(conf, "/var/log/nginx/freebird-error.log", str(tmp / "error.log"), 6)
            conf = substitute(conf, "/var/lib/letsencrypt", str(tmp / "acme"), 3)
            conf = re.sub(r"^[ \t]*listen \[::\][^\n]*\n", "", conf, flags=re.MULTILINE)
            conf = substitute(conf, "listen 80;", f"listen 127.0.0.1:{http};", 3)
            conf = substitute(conf, f"listen {tls} ssl;", f"listen 127.0.0.1:{tls} ssl;", 3)
            nginx_conf = tmp / "nginx.conf"
            nginx_conf.write_text(
                f"daemon off;\nmaster_process off;\npid {tmp}/nginx.pid;\n"
                f"error_log {tmp}/error.log warn;\nevents {{}}\nhttp {{\n"
                f"client_body_temp_path {tmp}/body;\n{conf}\n}}\n")
            logs.extend([tmp / "access.log", tmp / "error.log"])
            nginx_args = [nginx, "-p", str(tmp) + "/", "-c", nginx_conf]
            run([*nginx_args, "-t"])
            start(nginx_args, "nginx", tls)

            phase = "service startup and source setup"
            start([binary, "serve-issuer", "--config", config_a], "issuer-a", port_a)
            start([binary, "serve-issuer", "--config", config_b], "issuer-b", port_b)
            start([binary, "serve-origin", "--config", config_b], "origin-b", port_origin)
            a_state, b_state = tmp / "a-i", tmp / "b-i"
            source_id = run([binary, "exchange-add", b_state, "alpha", issuer_a,
                             f"https://{issuer_a}/.well-known/private-token-issuer-directory",
                             "3", "--ca", ca]).strip()
            require(re.fullmatch(rb"[0-9a-f]{64}", source_id), "source key ID missing")
            app_key = run([binary, "app-add", a_state, "exchange-tls", "10"]).strip()
            require(KEY_BYTES.fullmatch(app_key), "app key missing")
            secrets.append(app_key)
            key_file = tmp / "app-key"
            with os.fdopen(os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
                stream.write(app_key)

            phase = "Node drill"
            output = run(["node", root / "interop/ts/exchange-tls.mjs", issuer_a, issuer_b, origin_a, origin_b,
                          ca, key_file, binary, b_state, source_id.decode("ascii")])
            require(output == EXPECTED, "unexpected Node drill output")
            print(output.decode("ascii"), end="", flush=True)
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
            detail = str(error) if type(error) is RuntimeError else "process failure (diagnostics suppressed)"
            raise RuntimeError(f"{phase}: {detail}") from None
        finally:
            for child in reversed(children):
                if child.poll() is None:
                    child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            captured = b"\n".join(diagnostics + [path.read_bytes() for path in logs if path.exists()])
            require(not any(secret in captured for secret in secrets)
                    and not re.search(rb"(?<![A-Za-z0-9_-])(?:[A-Za-z0-9_-]{43}|[A-Za-z0-9_-]{472})(?![A-Za-z0-9_-])",
                                      captured),
                    "sensitive diagnostics detected (contents suppressed)")
    print("exchange TLS: passed")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError) as error:
        print(f"exchange TLS: failed; {error}" if type(error) is RuntimeError else "exchange TLS: process failure")
        raise SystemExit(1)
