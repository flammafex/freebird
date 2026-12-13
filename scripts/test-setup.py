#!/usr/bin/env python3
"""Check guided setup, rendered nginx configuration, and config-driven services.

The test uses the operator's paths: answers go to `setup` on stdin, the generated config is edited
only to free loopback ports, and both services start with `--config`. Diagnostics are scanned for
secrets, but the test prints only fixed statuses.
"""
from http.client import HTTPConnection
import hashlib
import base64
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import time
import tomllib

EXPECTED = b"issuance: 200; redemption: 200; replay: 401; invitation retry: 403\n"
DEFAULTS = {"browser_origin": "", "pow": False, "app_admission": False,
            "issuer_listen": "127.0.0.1:8081", "origin_listen": "127.0.0.1:8082"}
KEYS = {"issuer_name", "origin_name", "browser_origin", "pow", "app_admission", "exchange", "issuer_state",
        "origin_state", "issuer_listen", "origin_listen", "issuer_user", "origin_user",
        "follow_issuer", "issuer_directory", "key_notice_hours", "backup_dir", "batch_size",
        "public_metadata", "max_token_lifetime_hours", "reverse_max_tokens",
        "standing_tokens", "credit_amount", "credit_epoch_days", "origin_site"}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def set_key(text, key, value):
    """Replace a top-level `key = ...` line, or append one when the config omits the key."""
    line = f'{key} = "{value}"'
    pattern = re.compile(rf"^{key} *=.*$", re.MULTILINE)
    if pattern.search(text):
        return pattern.sub(lambda _: line, text, count=1)
    return text + line + "\n"


def digest_tree(root):
    """Map every regular file below a directory to its SHA-256 digest."""
    return {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(root.rglob("*")) if path.is_file()}


def status_of(number, method, path, body=None):
    conn = HTTPConnection("127.0.0.1", number, timeout=30)
    try:
        conn.request(method, path, body=body, headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        response.read(16385)
        return response.status
    finally:
        conn.close()


def substitute(text, old, new, count):
    # Count matches so that an unexpected rendered layout fails instead of being silently skipped.
    require(text.count(old) == count, "rendered nginx text changed: substitution count")
    return text.replace(old, new)


def require_text(text, patterns, message):
    for pattern in patterns:
        require(re.search(pattern, text, re.MULTILINE) is not None, message)


def require_absent(text, patterns, message):
    for pattern in patterns:
        require(re.search(pattern, text, re.MULTILINE) is None, message)


def main():
    root = Path(__file__).resolve().parents[1]
    binary = root / "target/debug/freebird-privacy-pass-service"
    client = root / "target/debug/examples/loopback_client"
    nginx = os.environ.get("FREEBIRD_NGINX")
    require(binary.is_file() and client.is_file(), "build service and loopback_client first")
    if nginx:
        require(Path(nginx).is_file() and shutil.which("openssl") is not None,
                "FREEBIRD_NGINX must name nginx and openssl must be installed")
    diagnostics, secrets, logs, children = [], [], [], []
    phase = "setup"

    # Use a short prefix because the Issuer's control socket path must fit in 103 bytes on macOS.
    with tempfile.TemporaryDirectory(prefix="fb-setup-") as directory:
        tmp = Path(directory)
        tmp.chmod(0o700)
        require(len(os.fsencode(tmp / "flags/issuer-state/control.sock")) < 104,
                "temporary base too long for issuer control socket")

        def run(args, data=None, succeeds=True, timeout=120):
            result = subprocess.run([str(x) for x in args], cwd=tmp,
                                    input=data if data is not None else b"",
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=timeout)
            diagnostics.append(result.stderr)
            require((result.returncode == 0) == succeeds, "unexpected command status")
            return result.stdout

        def start(args, name):
            log = tmp / f"{name}.diagnostic"
            logs.append(log)
            with log.open("xb") as stream:
                log.chmod(0o600)
                children.append(subprocess.Popen([str(x) for x in args], cwd=tmp,
                                                 stdout=stream, stderr=stream))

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

        def ready(numbers):
            for number in numbers:
                for _ in range(200):
                    require(all(child.poll() is None for child in children),
                            "service exited during startup")
                    try:
                        with socket.create_connection(("127.0.0.1", number), timeout=.1):
                            break
                    except OSError:
                        time.sleep(.05)
                else:
                    raise RuntimeError("listener startup timed out")

        def write_config(name, values, extra=""):
            lines = []
            for key, value in values.items():
                if isinstance(value, bool):
                    lines.append(f"{key} = {'true' if value else 'false'}")
                elif isinstance(value, int):
                    lines.append(f"{key} = {value}")
                else:
                    lines.append(f'{key} = "{value}"')
            path = tmp / name
            path.write_text("\n".join(lines) + "\n" + extra)
            return path

        try:
            pool = [port() for _ in range(8)]
            require(len(set(pool)) == len(pool), "port allocation collision")
            (issuer_port, origin_port, nginx_issuer, nginx_origin, http, tls,
             scratch_a, scratch_b) = pool

            phase = "guided setup"
            config = tmp / "freebird.toml"
            issuer_dir, origin_dir = tmp / "issuer-state", tmp / "origin-state"
            answers = (b"issuer.test\norigin.test\n"  # public names
                       b"\n"  # no browser origin
                       b"maybe\ny\n"  # an invalid puzzle answer is re-asked
                       b"n\n"  # app admission off
                       b"issuer-state\norigin-state\n"
                       b"relative-backups\n"  # a relative backup directory is re-asked
                       + f"{tmp}/backups\n".encode())
            stdout = run([binary, "setup", config], data=answers)
            genesis = re.search(rb"^Genesis key ID: ([0-9a-f]{64})$", stdout, re.MULTILINE)
            require(genesis is not None, "genesis key ID missing from setup summary")
            key_id = genesis.group(1)
            require(config.is_file() and stat.S_IMODE(config.stat().st_mode) == 0o644,
                    "config must be created with mode 0644")
            parsed = tomllib.loads(config.read_text())
            require(set(parsed) <= KEYS, "setup wrote unexpected config keys")
            expected = {"issuer_name": "issuer.test", "origin_name": "origin.test",
                         "browser_origin": "", "pow": True, "app_admission": False, "exchange": False,
                         "batch_size": 1,
                        "issuer_state": "issuer-state", "origin_state": "origin-state",
                        "follow_issuer": True, "issuer_directory": "", "key_notice_hours": 1,
                        "backup_dir": f"{tmp}/backups"}
            settings = {**DEFAULTS, **parsed}
            for key, value in expected.items():
                require(settings.get(key) == value, f"config value mismatch: {key}")
            require(issuer_dir.is_dir() and origin_dir.is_dir(),
                    "setup did not create both state directories")
            first = re.search(rb"^First backup: (.+)$", stdout, re.MULTILINE)
            require(first is not None and (Path(first.group(1).decode()) / "key-history.json").is_file(),
                    "setup did not take the first backup")
            require(stat.S_IMODE((tmp / "backups").stat().st_mode) == 0o700,
                    "setup must create the backup directory with mode 0700")
            secrets.append((issuer_dir / "pow-key").read_bytes())
            require(not any(secret in stdout for secret in secrets),
                    "setup summary contains key material")
            print("setup guided configuration: passed")

            phase = "key status agreement"
            issuer_status = run([binary, "issuer-key-status", issuer_dir])
            active = re.search(rb"^active ([0-9a-f]{64}) ", issuer_status, re.MULTILINE)
            require(active is not None and active.group(1) == key_id,
                    "issuer active key differs from genesis key ID")
            origin_status = run([binary, "origin-key-status", origin_dir])
            advertising = re.search(rb"^advertising ([0-9a-f]{64}) ", origin_status, re.MULTILINE)
            require(advertising is not None and advertising.group(1) == key_id,
                    "origin advertising key differs from genesis key ID")

            phase = "re-run refusal"
            snapshot = (config.read_bytes(), digest_tree(issuer_dir), digest_tree(origin_dir))
            run([binary, "setup", config], data=answers, succeeds=False)
            require((config.read_bytes(), digest_tree(issuer_dir), digest_tree(origin_dir))
                    == snapshot, "refused re-run changed files")

            phase = "interrupted setup"
            interrupted = tmp / "interrupted"
            interrupted.mkdir()
            listing = sorted(path.name for path in tmp.iterdir())
            run([binary, "setup", interrupted / "freebird.toml"],
                data=b"issuer.test\norigin.test\n", succeeds=False)
            require(list(interrupted.iterdir()) == [], "interrupted setup wrote files")
            require(sorted(path.name for path in tmp.iterdir()) == listing,
                    "interrupted setup created entries")

            phase = "configuration edit"
            text = config.read_text()
            text = set_key(text, "issuer_listen", f"127.0.0.1:{issuer_port}")
            text = set_key(text, "origin_listen", f"127.0.0.1:{origin_port}")
            config.write_text(text)

            phase = "render-nginx"
            rendered = run([binary, "render-nginx", config]).decode()
            require_text(rendered, [
                r"server_name issuer\.test;", r"server_name origin\.test;",
                r"listen 80;", r"listen \[::\]:80;",
                r"listen 443 ssl;", r"listen \[::\]:443 ssl;",
                re.escape(f"proxy_pass http://127.0.0.1:{issuer_port};"),
                re.escape(f"proxy_pass http://127.0.0.1:{origin_port};"),
                r"/etc/letsencrypt/live/issuer\.test/fullchain\.pem",
                r"/etc/letsencrypt/live/origin\.test/privkey\.pem",
                r"/var/lib/letsencrypt", r"/var/log/nginx/freebird-access\.log",
                r"/var/www/freebird-demo",
                r"connect-src 'self' https://issuer\.test;",
                r'content="https://issuer\.test">',
                r"location \^~ /freebird/pow/", r"zone=freebird_pow:",
            ], "render-nginx output missing configured text")
            require_absent(rendered, [
                r"location = /freebird/app/admission", r"zone=freebird_app:", r"example\.org",
            ], "render-nginx output includes a disabled feature or template name")

            phase = "hand-written configuration"
            bare = tmp / "bare-state"
            run([binary, "init-issuer", bare])
            base = {"issuer_name": "issuer.test", "origin_name": "origin.test",
                    "browser_origin": "", "pow": False, "app_admission": False,
                    "issuer_state": str(bare), "origin_state": str(origin_dir),
                    "issuer_listen": f"127.0.0.1:{scratch_a}",
                    "origin_listen": f"127.0.0.1:{scratch_b}"}
            base_render = run([binary, "render-nginx", write_config("base.toml", base)]).decode()
            require_absent(base_render, [
                r"location \^~ /freebird/pow/", r"zone=freebird_pow:",
                r"location = /freebird/app/admission", r"zone=freebird_app:",
            ], "render-nginx included a feature disabled by config")
            full_render = run([binary, "render-nginx", write_config(
                "full.toml", {**base, "pow": True, "app_admission": True})]).decode()
            require_text(full_render, [
                r"location \^~ /freebird/pow/", r"zone=freebird_pow:",
                r"location = /freebird/app/admission", r"zone=freebird_app:",
            ], "render-nginx omitted a feature enabled by config")
            for name, values, extra in (
                ("unknown.toml", base, 'unexpected = "x"\n'),
                ("duplicate.toml", base, 'issuer_name = "other.test"\n'),
                ("non-loopback.toml", {**base, "issuer_listen": f"0.0.0.0:{scratch_a}"}, ""),
            ):
                run([binary, "render-nginx", write_config(name, values, extra)], succeeds=False)
            print("setup render-nginx: passed")

            phase = "PoW state required by config"
            run([binary, "serve-issuer", "--config", write_config(
                "pow-required.toml", {**base, "pow": True})], succeeds=False, timeout=60)

            phase = "provision and serve"
            invitation = run([binary, "provision", issuer_dir]).strip()
            require(re.fullmatch(rb"[A-Za-z0-9_-]{43}", invitation) is not None,
                    "invalid invitation output")
            secrets.append(invitation)
            start([binary, "serve-issuer", "--config", config], "issuer")
            start([binary, "serve-origin", "--config", config], "origin")
            ready([issuer_port, origin_port])
            output = run([client, f"http://127.0.0.1:{issuer_port}",
                          f"http://127.0.0.1:{origin_port}"], data=invitation + b"\n")
            require(output == EXPECTED, "reference client status mismatch")
            stop()
            print("setup config-driven services: passed")

            phase = "configuration flags"
            # A state with both optional admission methods lets the config switches decide.
            flags = tmp / "flags"
            flags.mkdir()
            run([binary, "setup", flags / "freebird.toml"], data=(
                b"issuer.test\norigin.test\n\ny\ny\nissuer-state\norigin-state\n\n"))
            flag_settings = tomllib.loads((flags / "freebird.toml").read_text())
            for label, flag in (("off", False), ("on", True)):
                number = port()
                path = write_config(f"flags-{label}.toml", {
                    **flag_settings,
                    "issuer_state": str(flags / "issuer-state"),
                    "origin_state": str(flags / "origin-state"),
                    "issuer_listen": f"127.0.0.1:{number}",
                    "pow": flag, "app_admission": flag,
                })
                start([binary, "serve-issuer", "--config", path], f"issuer-flags-{label}")
                ready([number])
                challenge = status_of(number, "GET", "/freebird/pow/challenge")
                admission = status_of(number, "POST", "/freebird/app/admission", b"{}")
                if flag:
                    # Without an application key the route answers 401, which proves it exists.
                    require(challenge == 200 and admission != 404,
                            "enabled admission routes are missing")
                else:
                    require(challenge == 404 and admission == 404,
                            "disabled admission routes answered despite state")
                stop()
            print("setup configuration flags: passed")

            if nginx is None:
                print("setup nginx TLS section: skipped (FREEBIRD_NGINX unset)")
            else:
                phase = "nginx TLS configuration"
                # The Origin pins its public names in state, so the TLS names need their own setup.
                tls_dir = tmp / "tls"
                tls_dir.mkdir()
                tls_config = tls_dir / "freebird.toml"
                run([binary, "setup", tls_config], data=(
                    f"issuer.test:{tls}\norigin.test:{tls}\n\nn\nn\n"
                    "issuer-state\norigin-state\n\n".encode()))
                tls_text = set_key(tls_config.read_text(), "issuer_listen",
                                   f"127.0.0.1:{nginx_issuer}")
                tls_text = set_key(tls_text, "origin_listen", f"127.0.0.1:{nginx_origin}")
                tls_text = re.sub(r"^exchange *=.*$", "exchange = true", tls_text,
                                  flags=re.MULTILINE)
                tls_text = re.sub(r"^batch_size *=.*$", "batch_size = 16", tls_text,
                                  flags=re.MULTILINE)
                tls_config.write_text(tls_text)
                tls_issuer_dir = tls_dir / "issuer-state"
                run([binary, "init-issuer-exchange", tls_issuer_dir])
                ca, cert, key = tmp / "ca.pem", tmp / "leaf.pem", tmp / "leaf.key"
                run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                     "-keyout", tmp / "ca.key", "-out", ca, "-days", "1",
                     "-subj", "/CN=Freebird setup test CA"])
                run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                     "-out", tmp / "leaf.csr", "-subj", "/CN=issuer.test"])
                (tmp / "extensions").write_text(
                    "subjectAltName=DNS:issuer.test,DNS:origin.test\n"
                    "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
                run(["openssl", "x509", "-req", "-in", tmp / "leaf.csr", "-CA", ca,
                     "-CAkey", tmp / "ca.key", "-CAcreateserial", "-out", cert,
                     "-days", "1", "-extfile", tmp / "extensions"])
                phase = "nginx TLS rendering"
                conf = run([binary, "render-nginx", tls_config]).decode()
                require("client_max_body_size 5k;" in conf, "batch issuance body limit missing")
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
                # Keep TLS test traffic on loopback, as test-deployment-proxy.py does.
                conf = substitute(conf, f"listen {tls} ssl;", f"listen 127.0.0.1:{tls} ssl;", 2)
                nginx_conf = tmp / "nginx.conf"
                nginx_conf.write_text(
                    f"daemon off;\nmaster_process off;\npid {tmp}/nginx.pid;\n"
                    f"error_log {tmp}/error.log warn;\nevents {{}}\nhttp {{\n"
                    f"client_body_temp_path {tmp}/body;\n{conf}\n}}\n")
                logs.extend([tmp / "access.log", tmp / "error.log"])
                run([nginx, "-t", "-p", str(tmp) + "/", "-c", nginx_conf])
                print("setup nginx configuration: passed")

                phase = "nginx TLS provision and serve"
                tls_invitation = run([binary, "provision", tls_issuer_dir]).strip()
                require(re.fullmatch(rb"[A-Za-z0-9_-]{43}", tls_invitation) is not None,
                        "invalid invitation output")
                secrets.append(tls_invitation)
                batch_invitations = []
                for _ in range(2):
                    code = run([binary, "provision", tls_issuer_dir]).strip()
                    require(re.fullmatch(rb"[A-Za-z0-9_-]{43}", code) is not None,
                            "invalid batch invitation output")
                    secrets.append(code)
                    batch_invitations.append(code)
                start([binary, "serve-issuer", "--config", tls_config], "issuer-tls")
                start([binary, "serve-origin", "--config", tls_config], "origin-tls")
                start([nginx, "-p", str(tmp) + "/", "-c", nginx_conf], "nginx")
                ready([nginx_issuer, nginx_origin, http, tls])
                output = run([client, "--tls-ca", ca, "--connect", "127.0.0.1",
                              f"https://issuer.test:{tls}", f"https://origin.test:{tls}"],
                             data=tls_invitation + b"\n")
                require(output == EXPECTED, "TLS reference client status mismatch")
                def tls_request(path, body=None, code=None):
                    args = ["curl", "--silent", "--show-error", "--noproxy", "*",
                            "--cacert", ca, "--resolve", f"issuer.test:{tls}:127.0.0.1",
                            "--max-time", "30", "-w", "\n%{http_code}\n%{content_type}"]
                    if body is not None:
                        args += ["-H", "Content-Type: application/private-token-generic-batch-request",
                                 "-H", "Freebird-Admission: " + code.decode(),
                                 "--data-binary", "@-"]
                    response = run([*args, f"https://issuer.test:{tls}{path}"], data=body)
                    payload, status, content_type = response.rsplit(b"\n", 2)
                    return payload, status, content_type.split(b";", 1)[0]

                phase = "nginx TLS exchange trust list"
                trust, status, content_type = tls_request("/freebird/exchange-sources")
                require(status == b"200" and content_type == b"application/json",
                        "exchange trust list did not pass through the Issuer proxy")
                require(json.loads(trust) == {
                    "format": "freebird-exchange-sources-v1", "issuer-name": f"issuer.test:{tls}",
                    "versions": [], "head": None,
                }, "unexpected exchange trust list")
                print("setup nginx TLS exchange trust list: passed")

                phase = "nginx TLS generic batching"
                directory, status, _ = tls_request("/.well-known/private-token-issuer-directory")
                require(status == b"200", "batch directory status mismatch")
                encoded = json.loads(directory)["token-keys"][0]["token-key"]
                spki = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
                truncated_id = hashlib.sha256(spki).digest()[-1:]

                def batch(count):
                    entries = b"".join(b"\x00\x02" + truncated_id + b"\x00" + os.urandom(255)
                                       for _ in range(count))
                    # These request lengths fit RFC 9000's two-byte QUIC varint.
                    return (len(entries) | 0x4000).to_bytes(2, "big") + entries

                def check_batch(response):
                    payload, status, content_type = response
                    require(status == b"200" and content_type ==
                            b"application/private-token-generic-batch-response",
                            "batch response status or content type mismatch")
                    require(bool(payload), "empty batch response")
                    width = 1 << (payload[0] >> 6)
                    require(len(payload) >= width, "truncated batch response length")
                    length = int.from_bytes(payload[:width], "big") & ((1 << (width * 8 - 2)) - 1)
                    entries = payload[width:]
                    require(length == len(entries) == 16 * 259, "batch response length mismatch")
                    require(all(entries[i:i + 3] == b"\x01\x00\x02"
                                for i in range(0, len(entries), 259)),
                            "batch response missing a present type-2 entry")

                check_batch(tls_request("/private-token/issue", batch(16), batch_invitations[0]))
                _, status, _ = tls_request("/private-token/issue", batch(17), batch_invitations[1])
                require(status == b"413", "oversized batch status mismatch: " +
                        (status.decode() if status.isdigit() else "invalid status"))
                check_batch(tls_request("/private-token/issue", batch(16), batch_invitations[1]))
                print("setup nginx TLS generic batching: passed")
                stop()
                print("setup nginx TLS services: passed")
        except (RuntimeError, OSError, subprocess.SubprocessError) as error:
            detail = str(error) if type(error) is RuntimeError else type(error).__name__
            raise RuntimeError(f"{phase}: {detail}") from None
        finally:
            stop()
            captured = b"".join(diagnostics)
            for log in logs:
                if log.exists():
                    captured += log.read_bytes()
            require(not any(secret in captured for secret in secrets)
                    and b"authorization" not in captured.lower()
                    and b"freebird-admission" not in captured.lower(),
                    "sensitive material detected in logs (contents suppressed)")
    print("setup: passed")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        print(f"setup test: failed; {error}")
        raise SystemExit(1)
    except (OSError, subprocess.SubprocessError) as error:
        print("setup test: failed; prerequisite/process error "
              f"({type(error).__name__}; diagnostics suppressed)")
        raise SystemExit(1)
