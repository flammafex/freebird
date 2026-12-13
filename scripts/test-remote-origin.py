#!/usr/bin/env python3
"""Check an Origin on a separate host that follows its Issuer over HTTPS through nginx TLS.

Host A runs the Issuer behind nginx TLS with a test CA. Host B has only an Origin, created with
`setup-origin` and pointed at A's loopback address through `issuer_address`. The test checks
refusal on an unreachable or untrusted Issuer, redemption across the two hosts, and key rotation
learned over HTTPS. It needs FREEBIRD_NGINX; without it, the test prints a skip message and exits 0.

Only fixed statuses and doctor findings are printed. The invitation is kept out of diagnostics.
"""
import base64
import hashlib
from http.client import HTTPConnection
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import time

EXPECTED = b"issuance: 200; redemption: 200; replay: 401; invitation retry: 403\n"
UNREACHABLE = b"cannot read the Issuer directory"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def set_value(text, key, literal):
    """Replace a top-level `key = ...` line with a TOML literal, or append it when absent."""
    line = f"{key} = {literal}"
    pattern = re.compile(rf"^{key} *=.*$", re.MULTILINE)
    if pattern.search(text):
        return pattern.sub(lambda _: line, text, count=1)
    return text + line + "\n"


def substitute(text, old, new, count):
    # Count matches so that an unexpected rendered layout fails instead of being silently skipped.
    require(text.count(old) == count, "rendered nginx text changed: substitution count")
    return text.replace(old, new)


def record_refusals(number, key_id):
    """Present one token with an unknown key and one with a bad signature to the test Origin."""
    conn = HTTPConnection("127.0.0.1", number, timeout=10)
    path = "/private-token/protected"
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        challenge = re.match(r'^PrivateToken challenge="([^"]+)"',
                             response.getheader("WWW-Authenticate", ""))
        require(response.status == 401 and challenge, "no challenge for metrics test")
        digest = hashlib.sha256(base64.urlsafe_b64decode(challenge.group(1))).digest()
        response.read()
        key = bytes.fromhex(key_id)
        unknown = bytes([key[0] ^ 1]) + key[1:]
        for token_key in (unknown, key):
            wire = b"\x00\x02" + bytes(32) + digest + token_key + bytes(256)
            token = base64.urlsafe_b64encode(wire).decode("ascii")
            conn.request("GET", path, headers={"Authorization": f'PrivateToken token="{token}"'})
            response = conn.getresponse()
            require(response.status == 401, "invalid token did not receive a challenge")
            response.read()
    finally:
        conn.close()


def main():
    nginx = os.environ.get("FREEBIRD_NGINX")
    if not nginx:
        print("remote origin: skipped (FREEBIRD_NGINX unset)")
        return
    root = Path(__file__).resolve().parents[1]
    binary = root / "target/debug/freebird-privacy-pass-service"
    client = root / "target/debug/examples/loopback_client"
    require(Path(nginx).is_file() and shutil.which("openssl") is not None,
            "FREEBIRD_NGINX must name nginx and openssl must be installed")
    phase = "build"
    children, logs, diagnostics, secrets = [], [], [], []

    # Use a short prefix because each Issuer's control socket path must fit in 103 bytes on macOS.
    with tempfile.TemporaryDirectory(prefix="fb-ro-") as directory:
        tmp = Path(directory)
        tmp.chmod(0o700)
        require(len(os.fsencode(tmp / "a/issuer-state/control.sock")) < 104,
                "temporary base too long for issuer control socket")

        def run(args, data=None, succeeds=True, timeout=120, cwd=tmp):
            result = subprocess.run([str(x) for x in args], cwd=cwd,
                                    input=data if data is not None else b"",
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=timeout)
            diagnostics.append(result.stderr)
            require(succeeds is None or (result.returncode == 0) == succeeds, "unexpected command status")
            return result

        def doctor(config, label, *flags):
            result = run([binary, "doctor", config, *flags], succeeds=None)
            report = result.stdout.decode()
            print(f"remote origin doctor ({label}, exit {result.returncode}):", flush=True)
            print(report, end="", flush=True)
            require(result.returncode == 0, "doctor found a failure")
            return report

        def start(args, name):
            log = tmp / f"{name}.diagnostic"
            logs.append(log)
            with log.open("xb") as stream:
                log.chmod(0o600)
                child = subprocess.Popen([str(x) for x in args], cwd=tmp,
                                         stdout=stream, stderr=stream)
            children.append(child)
            return child, log

        def stop(child):
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            if child in children:
                children.remove(child)

        def wait_ready(number, child):
            for _ in range(200):
                require(child.poll() is None, "service exited during startup")
                try:
                    with socket.create_connection(("127.0.0.1", number), timeout=.1):
                        return
                except OSError:
                    time.sleep(.05)
            raise RuntimeError("listener startup timed out")

        def wait_line(child, log, pattern, timeout=20):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                require(child.poll() is None, "service exited before the expected log line")
                if re.search(pattern, log.read_text(errors="replace"), re.MULTILINE):
                    return
                time.sleep(.1)
            raise RuntimeError("expected key follower line not logged in time")

        def next_hour_plus(extra):
            # The next whole hour, moved one hour later when it is under 120 s away, so the
            # scheduled start cannot pass during this test.
            now = int(time.time())
            hour = (now // 3600 + 1) * 3600
            if hour - now < 120:
                hour += 3600
            return hour + extra

        def stage_and_schedule(issuer_dir, at):
            run([binary, "stage-issuer-key", issuer_dir])
            staged = re.search(rb"^staged ([0-9a-f]{64}) - - -$",
                               run([binary, "issuer-key-status", issuer_dir]).stdout,
                               re.MULTILINE)
            require(staged is not None, "staged key missing from status")
            key = staged.group(1).decode()
            run([binary, "activate-issuer-key", issuer_dir, key, str(at)])
            return key

        children_by_name = {}
        try:
            phase = "build"
            run(["cargo", "build", "--locked", "-q", "-p", "freebird-privacy-pass-service",
                 "--bin", "freebird-privacy-pass-service", "--example", "loopback_client"],
                cwd=root, timeout=900)
            require(binary.is_file() and client.is_file(),
                    "service and loopback_client missing after build")

            phase = "certificates"
            ca, cert, key = tmp / "ca.pem", tmp / "leaf.pem", tmp / "leaf.key"
            run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", tmp / "ca.key", "-out", ca, "-days", "1",
                 "-subj", "/CN=Freebird remote test CA"])
            run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", tmp / "wrong.key", "-out", tmp / "wrong-ca.pem", "-days", "1",
                 "-subj", "/CN=Freebird wrong CA"])
            run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                 "-out", tmp / "leaf.csr", "-subj", "/CN=issuer.test"])
            (tmp / "extensions").write_text(
                "subjectAltName=DNS:issuer.test,DNS:origin.test\n"
                "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
            run(["openssl", "x509", "-req", "-in", tmp / "leaf.csr", "-CA", ca,
                 "-CAkey", tmp / "ca.key", "-CAcreateserial", "-out", cert,
                 "-days", "1", "-extfile", tmp / "extensions"])
            tls, http, issuer_port, a_origin, b_origin = [port() for _ in range(5)]
            require(len({tls, http, issuer_port, a_origin, b_origin}) == 5,
                    "port allocation collision")

            phase = "Issuer setup on host A"
            a = tmp / "a"
            a.mkdir()
            config_a = a / "freebird.conf"
            setup = run([binary, "setup", config_a], data=(
                f"issuer.test:{tls}\norigin.test:{tls}\n\nn\nn\n"
                "issuer-state\norigin-state\n\n").encode())
            genesis = re.search(rb"^Genesis key ID: ([0-9a-f]{64})$", setup.stdout, re.MULTILINE)
            require(genesis is not None, "genesis key ID missing from setup summary")
            genesis_id = genesis.group(1).decode()
            config_a.write_text(set_value(set_value(config_a.read_text(), "issuer_listen",
                                                    f'"127.0.0.1:{issuer_port}"'),
                                          "origin_listen", f'"127.0.0.1:{a_origin}"'))
            active = re.search(rb"^active ([0-9a-f]{64}) ",
                               run([binary, "issuer-key-status", a / "issuer-state"]).stdout,
                               re.MULTILINE)
            require(active is not None and active.group(1).decode() == genesis_id,
                    "host A active key differs from genesis key ID")
            print("remote origin host A setup: passed")

            phase = "Issuer and nginx TLS on host A"
            issuer, _ = start([binary, "serve-issuer", "--config", config_a], "issuer-a")
            children_by_name["issuer"] = issuer
            wait_ready(issuer_port, issuer)
            conf = run([binary, "render-nginx", config_a]).stdout.decode()
            for host in ("issuer", "origin"):
                conf = substitute(conf, f"/etc/letsencrypt/live/{host}.test/fullchain.pem",
                                  str(cert), 1)
                conf = substitute(conf, f"/etc/letsencrypt/live/{host}.test/privkey.pem",
                                  str(key), 1)
            conf = substitute(conf, "/var/log/nginx/freebird-access.log",
                              str(tmp / "access.log"), 4)
            conf = substitute(conf, "/var/log/nginx/freebird-error.log",
                              str(tmp / "error.log"), 4)
            conf = substitute(conf, "/var/lib/letsencrypt", str(tmp / "acme"), 2)
            conf = re.sub(r"^[ \t]*listen \[::\][^\n]*\n", "", conf, flags=re.MULTILINE)
            conf = substitute(conf, "listen 80;", f"listen 127.0.0.1:{http};", 2)
            conf = substitute(conf, f"listen {tls} ssl;", f"listen 127.0.0.1:{tls} ssl;", 2)
            nginx_conf = tmp / "nginx.conf"
            nginx_conf.write_text(
                f"daemon off;\nmaster_process off;\npid {tmp}/nginx.pid;\n"
                f"error_log {tmp}/error.log warn;\nevents {{}}\nhttp {{\n"
                f"client_body_temp_path {tmp}/body;\n{conf}\n}}\n")
            logs.extend([tmp / "access.log", tmp / "error.log"])
            run([nginx, "-t", "-p", str(tmp) + "/", "-c", nginx_conf])
            proxy, _ = start([nginx, "-p", str(tmp) + "/", "-c", nginx_conf], "nginx")
            children_by_name["nginx"] = proxy
            wait_ready(tls, proxy)
            print("remote origin host A TLS: passed")

            phase = "doctor on host A through public nginx TLS"
            local_origin, _ = start([binary, "serve-origin", "--config", config_a], "origin-a")
            wait_ready(a_origin, local_origin)
            report = doctor(config_a, "host A with nginx TLS", "--public", "--ca", ca,
                            "--connect", "127.0.0.1")
            require("the public directory's keys match" in report
                    and "the public challenge key matches loopback" in report,
                    "doctor did not compare both nginx TLS routes with loopback")
            stop(local_origin)

            phase = "origin setup without a route to the Issuer"
            b = tmp / "b"
            b.mkdir()
            shutil.copy(ca, b / "ca.pem")
            config_b = b / "freebird.conf"
            failed = run([binary, "setup-origin", config_b], data=(
                f"issuer.test:{tls}\nremote-origin.test\norigin-state\nca.pem\n").encode(),
                succeeds=False)
            require(UNREACHABLE in failed.stderr, "unreachable Issuer not reported")
            require(config_b.is_file() and stat.S_IMODE(config_b.stat().st_mode) == 0o644,
                    "origin config must be written with mode 0644")
            require(not (b / "origin-state").exists(), "failed origin setup created state")

            phase = "origin setup with the Issuer address"
            config_b.write_text(set_value(set_value(config_b.read_text(), "issuer_address",
                                                   '"127.0.0.1"'),
                                          "origin_listen", f'"127.0.0.1:{b_origin}"'))
            setup_b = run([binary, "setup", config_b], data=b"")
            require(b"Initialized Origin state:" in setup_b.stdout, "origin state not reported")
            current = re.search(rb"^Issuer's current key ID: ([0-9a-f]{64})$", setup_b.stdout,
                                re.MULTILINE)
            require(current is not None and current.group(1).decode() == genesis_id,
                    "Issuer's current key ID differs from host A")
            require(not any(line.startswith(b"Announced key ")
                            for line in setup_b.stdout.splitlines()),
                    "unexpected announced key at setup")
            print("remote origin host B setup: passed")

            phase = "Issuer role refused on host B"
            run([binary, "serve-issuer", "--config", config_b], succeeds=False, timeout=60)

            phase = "origin rendering"
            rendered = run([binary, "render-nginx", config_b]).stdout.decode()
            require(rendered.count("server {") == 2, "origin rendering must have two servers")
            require(re.search(r"server_name remote-origin\.test;", rendered) is not None,
                    "origin name missing from rendering")
            require(re.search(r"server_name issuer", rendered) is None,
                    "issuer server block rendered on the origin host")
            require("limit_req_zone" not in rendered, "issuer rate limit rendered on origin host")
            require("/private-token/issue" not in rendered, "issuer route rendered on origin host")
            require(f"connect-src 'self' https://issuer.test:{tls};" in rendered,
                    "origin CSP does not name the Issuer")

            phase = "origin serving and redemption"
            origin, origin_log = start([binary, "serve-origin", "--config", config_b],
                                       "origin-serve")
            children_by_name["origin"] = origin
            wait_ready(b_origin, origin)
            invitation = run([binary, "provision-live", a / "issuer-state"]).stdout.strip()
            require(re.fullmatch(rb"[A-Za-z0-9_-]{43}", invitation) is not None,
                    "invalid invitation output")
            secrets.append(invitation)
            output = run([client, f"http://127.0.0.1:{issuer_port}",
                          f"http://127.0.0.1:{b_origin}"], data=invitation + b"\n").stdout
            require(output == EXPECTED, "cross-host reference client status mismatch")
            print("remote origin redemption: passed")

            phase = "doctor on Origin-only host B with remote Issuer and live metrics"
            record_refusals(b_origin, genesis_id)
            report = doctor(config_b, "host B with remote Issuer")
            require("read the configured remote Issuer directory" in report
                    and "accepted=1" in report and "replayed=1" in report
                    and "unknown_key=1, bad_signature=1" in report
                    and "warn origin metrics:" in report,
                    "doctor did not report the issued and refused requests")

            phase = "public doctor with the Origin's site managed by the operator"
            external = b / "external.conf"
            external.write_text(set_value(config_b.read_text(), "origin_site", "false"))
            report = doctor(external, "host B with its own site", "--public", "--ca", ca,
                            "--connect", "127.0.0.1")
            require("info public: origin_site = false; your own site serves remote-origin.test."
                    in report and "origin (public)" not in report,
                    "doctor probed the operator's site instead of skipping it")

            phase = "key rotation over HTTPS"
            stop(children_by_name.pop("origin"))
            stop(children_by_name.pop("issuer"))
            later = next_hour_plus(3600)
            rotated = stage_and_schedule(a / "issuer-state", later)
            issuer, _ = start([binary, "serve-issuer", "--config", config_a], "issuer-rotated")
            children_by_name["issuer"] = issuer
            wait_ready(issuer_port, issuer)
            origin, origin_log = start([binary, "serve-origin", "--config", config_b],
                                       "origin-rotated")
            children_by_name["origin"] = origin
            wait_ready(b_origin, origin)
            wait_line(origin, origin_log, rf"key follower: installed key {rotated} "
                      rf"announced by the Issuer to start at {later}")
            stop(children_by_name.pop("origin"))
            origin_text = run([binary, "origin-key-status", b / "origin-state"]).stdout.decode()
            require(re.search(rf"^installed {rotated} {later} - -$", origin_text, re.MULTILINE),
                    "origin status lacks the installed key over HTTPS")
            print("remote origin rotation: passed")

            phase = "wrong Issuer CA"
            b2 = tmp / "b2"
            b2.mkdir()
            shutil.copy(tmp / "wrong-ca.pem", b2 / "wrong-ca.pem")
            config_b2 = b2 / "freebird.conf"
            failed = run([binary, "setup-origin", config_b2], data=(
                f"issuer.test:{tls}\nremote-origin.test\norigin-state\nwrong-ca.pem\n").encode(),
                succeeds=False)
            require(UNREACHABLE in failed.stderr, "unreachable Issuer not reported")
            config_b2.write_text(set_value(config_b2.read_text(), "issuer_address",
                                           '"127.0.0.1"'))
            failed = run([binary, "setup", config_b2], data=b"", succeeds=False)
            require(UNREACHABLE in failed.stderr, "untrusted Issuer certificate not reported")
            require(not (b2 / "origin-state").exists(), "untrusted setup created state")
            # Control: the same Origin with the real CA succeeds against the same Issuer.
            shutil.copy(ca, b2 / "ca.pem")
            config_b2.write_text(set_value(config_b2.read_text(), "issuer_ca", '"ca.pem"'))
            control = run([binary, "setup", config_b2], data=b"")
            control_id = re.search(rb"^Issuer's current key ID: ([0-9a-f]{64})$", control.stdout,
                                   re.MULTILINE)
            require(control_id is not None and control_id.group(1).decode() == genesis_id,
                    "control origin did not initialize from the current key")
            print("remote origin wrong CA: passed")

            phase = "follower wrong CA"
            # A serving Origin whose Issuer certificate stops matching its configured CA keeps
            # serving and logs why it cannot follow the directory.
            text = set_value(config_b2.read_text(), "issuer_ca", '"wrong-ca.pem"')
            config_b2.write_text(set_value(text, "origin_listen", f'"127.0.0.1:{port()}"'))
            follower, follower_log = start([binary, "serve-origin", "--config", config_b2],
                                           "origin-b2-wrong-ca")
            wait_line(follower, follower_log,
                      r"^key follower: directory check failed: cannot reach the Issuer directory")
            stop(follower)
            print("remote origin follower wrong CA: passed")
        except (RuntimeError, OSError, subprocess.SubprocessError) as error:
            detail = str(error) if type(error) is RuntimeError else type(error).__name__
            raise RuntimeError(f"{phase}: {detail}") from None
        finally:
            for child in list(children):
                stop(child)
            captured = b"".join(diagnostics)
            for log in logs:
                if log.exists():
                    captured += log.read_bytes()
            require(not any(secret in captured for secret in secrets)
                    and b"authorization" not in captured.lower()
                    and b"freebird-admission" not in captured.lower(),
                    "sensitive material detected in logs (contents suppressed)")
    print("remote origin: passed")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        print(f"remote origin test: failed; {error}")
        raise SystemExit(1)
    except (OSError, subprocess.SubprocessError) as error:
        print("remote origin test: failed; prerequisite/process error "
              f"({type(error).__name__}; diagnostics suppressed)")
        raise SystemExit(1)
