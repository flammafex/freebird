#!/usr/bin/env python3
"""Run the server Compose stack in deploy/compose/ end to end, following docs/compose.md.

A local Pebble ACME server stands in for Let's Encrypt, with a test DNS server that points
`issuer.test` and `origin.test` at the proxy. Pebble validates each name with a real HTTP-01
challenge on port 80, as Let's Encrypt does, so the stack's certbot obtains real ACME
certificates through the proxy's plain-HTTP site, and the proxy switches itself to HTTPS. The test
then checks what an operator does next:

- `./freebird doctor` reports only the stopped services, and why, before serving is enabled;
- creating config/serving-enabled starts both roles, and `doctor --public` passes through TLS;
- an invitation from `./freebird provision` buys a token that works once, inside the stack and
  through the published HTTPS port from the host;
- `./freebird rotate` schedules a key that the Origin installs, and `./freebird retire` takes the
  backup that follows a key change;
- a restart and a `down` and `up` keep both roles' state, and a spent invitation stays spent.

It needs Docker with Compose v2 and network access to pull the Pebble images, and builds the
server image from this checkout (several minutes the first time). The test network uses
172.31.251.0/24. Without Docker it prints a skip
message and exits 0, unless FREEBIRD_REQUIRE_DOCKER=1. Invitations are never printed.
"""
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time

EXPECTED = b"issuance: 200; redemption: 200; replay: 401; invitation retry: 403\n"
PEBBLE = "ghcr.io/letsencrypt/pebble:latest"
CHALLTESTSRV = "ghcr.io/letsencrypt/pebble-challtestsrv:latest"
# Pebble's own test configuration, except that HTTP-01 uses port 80 as Let's Encrypt does.
PEBBLE_CONFIG = """{
  "pebble": {
    "listenAddress": "0.0.0.0:14000",
    "managementListenAddress": "0.0.0.0:15000",
    "certificate": "test/certs/localhost/cert.pem",
    "privateKey": "test/certs/localhost/key.pem",
    "httpPort": 80,
    "tlsPort": 443,
    "ocspResponderURL": "",
    "externalAccountBindingRequired": false
  }
}
"""
# The proxy gets a fixed address that the test DNS server returns for every name.
OVERRIDE = """\
networks:
  default:
    ipam:
      config:
        - subnet: 172.31.251.0/24
services:
  challtestsrv:
    image: {challtestsrv}
    command: ["-defaultIPv4", "172.31.251.250", "-defaultIPv6", "", "-http01", "",
              "-https01", "", "-tlsalpn01", "", "-doh", ""]
    networks:
      default:
        ipv4_address: 172.31.251.251
  pebble:
    image: {pebble}
    command: ["-config", "/etc/pebble/pebble.json", "-dnsserver", "172.31.251.251:8053"]
    environment:
      PEBBLE_WFE_NONCEREJECT: "0"
    volumes:
      - {config}:/etc/pebble/pebble.json:ro
    depends_on:
      - challtestsrv
  certbot:
    depends_on:
      - proxy
      - pebble
    environment:
      FREEBIRD_ACME_INSECURE: "1"
      FREEBIRD_ACME_RETRY_SECONDS: "5"
  proxy:
    environment:
      FREEBIRD_PROXY_CHECK_SECONDS: "3"
    networks:
      default:
        ipv4_address: 172.31.251.250
"""
ROOT_SCRIPT = ("import ssl, urllib.request; print(urllib.request.urlopen("
               "'https://pebble:15000/roots/0', context=ssl._create_unverified_context())"
               ".read().decode(), end='')")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def docker_available():
    if not shutil.which("docker"):
        return False
    result = subprocess.run(["docker", "compose", "version"], capture_output=True, timeout=60)
    info = subprocess.run(["docker", "info"], capture_output=True, timeout=60)
    return result.returncode == 0 and info.returncode == 0


def main():
    if not docker_available():
        require(os.environ.get("FREEBIRD_REQUIRE_DOCKER") != "1", "Docker with Compose v2 is required")
        print("compose server: skipped (Docker with Compose v2 unavailable)")
        return
    root = Path(__file__).resolve().parents[1]
    stack = root / "deploy/compose"
    secrets = []
    phase = "setup"

    with tempfile.TemporaryDirectory(prefix="freebird-compose-") as temporary:
        tmp = Path(temporary)
        config, backups = tmp / "config", tmp / "backups"
        config.mkdir()
        backups.mkdir()
        shutil.copy(stack / "freebird.conf.example", config / "freebird.conf")
        text = (config / "freebird.conf").read_text()
        text = text.replace('"issuer.example.org"', '"issuer.test"')
        text = text.replace('"origin.example.org"', '"origin.test"')
        (config / "freebird.conf").write_text(text)
        (tmp / "pebble.json").write_text(PEBBLE_CONFIG)
        (tmp / "override.yaml").write_text(OVERRIDE.format(
            pebble=PEBBLE, challtestsrv=CHALLTESTSRV, config=tmp / "pebble.json"))
        http_port, https_port = port(), port()
        require(http_port != https_port, "port collision")
        environment = {
            **os.environ,
            "COMPOSE_FILE": f"{stack / 'compose.yaml'}{os.pathsep}{tmp / 'override.yaml'}",
            "COMPOSE_PROJECT_NAME": f"freebird-test-{os.getpid()}",
            "FREEBIRD_CONFIG_DIR": str(config),
            "FREEBIRD_BACKUP_DIR": str(backups),
            "FREEBIRD_ACME_SERVER": "https://pebble:14000/dir",
            "FREEBIRD_HTTP_PUBLISH": f"127.0.0.1:{http_port}",
            "FREEBIRD_HTTPS_PUBLISH": f"127.0.0.1:{https_port}",
        }

        def run(args, data=None, succeeds=True, timeout=600):
            result = subprocess.run([str(x) for x in args], input=data, cwd=stack, env=environment,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
            if succeeds is not None and (result.returncode == 0) != succeeds:
                raise RuntimeError(f"{' '.join(map(str, args[:4]))} exited with "
                                   f"{result.returncode}: {result.stderr.decode()[-2000:]}")
            return result

        def compose(*args, **options):
            return run(["docker", "compose", *args], **options)

        def freebird(*args, **options):
            return run([stack / "freebird", *args], **options)

        def until(check, what, seconds=180):
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                if check():
                    return
                time.sleep(2)
            raise RuntimeError(f"timed out waiting for {what}")

        def doctor(*flags):
            result = freebird("doctor", *flags, succeeds=None)
            return result.returncode, result.stdout.decode()

        def token(invitation):
            return compose("exec", "-T", "proxy", "freebird-loopback-client", "--tls-ca",
                           "/etc/freebird/pebble-root.pem", "--connect", "127.0.0.1",
                           "https://issuer.test/", "https://origin.test/",
                           data=invitation + b"\n", succeeds=None)

        def provision():
            code = freebird("provision").stdout.strip()
            require(re.fullmatch(rb"[A-Za-z0-9_-]{43}", code), "invalid invitation output")
            secrets.append(code)
            return code

        try:
            phase = "build and first start"
            for image in (PEBBLE, CHALLTESTSRV):
                run(["docker", "pull", "-q", image])
            compose("build", timeout=3600)
            compose("up", "-d")
            init_log = compose("logs", "--no-color", "init").stdout.decode()
            require("Initialized Issuer state" in init_log and "First backup:" in init_log,
                    "init did not set up both roles and take the first backup")
            require(len(list(backups.glob("freebird-*/key-history.json"))) == 1,
                    "the first backup is missing on the host")
            print("compose server init: passed", flush=True)

            phase = "doctor before serving"
            code, report = doctor()
            failed = re.findall(r"^FAIL ([^:]+): (.*)$", report, re.MULTILINE)
            require(code == 1 and [area for area, _ in failed] ==
                    ["issuer (loopback)", "origin (loopback)"],
                    f"doctor failed for unexpected reasons:\n{report}")
            require("docker compose logs" in report and "config/serving-enabled" in report,
                    f"doctor's hints do not fit the Compose stack:\n{report}")
            print("compose server doctor before serving: passed", flush=True)

            phase = "certificates"
            until(lambda: compose("exec", "-T", "proxy", "grep", "-q", "listen 443 ssl",
                                  "/etc/nginx/conf.d/freebird.conf", succeeds=None).returncode == 0,
                  "the proxy to switch to HTTPS")
            pem = compose("exec", "-T", "certbot", "python3", "-c", ROOT_SCRIPT).stdout
            require(pem.startswith(b"-----BEGIN CERTIFICATE-----"), "no Pebble root certificate")
            (config / "pebble-root.pem").write_bytes(pem)
            print("compose server certificates: passed", flush=True)

            phase = "serving"
            (config / "serving-enabled").touch()
            until(lambda: doctor()[0] == 0, "doctor to pass once serving is enabled", 120)
            code, report = doctor("--public", "--ca", "/etc/freebird/pebble-root.pem",
                                  "--connect", "127.0.0.1")
            require(code == 0 and "the public challenge key matches loopback" in report,
                    f"doctor --public failed:\n{report}")
            result = token(provision())
            require(result.returncode == 0 and result.stdout == EXPECTED,
                    "a token did not work exactly once through the stack's nginx")
            curl = shutil.which("curl")
            if curl:
                host = run([curl, "--silent", "--show-error", "--fail", "--cacert",
                            config / "pebble-root.pem", "--connect-to",
                            f"issuer.test:443:127.0.0.1:{https_port}",
                            "https://issuer.test/.well-known/private-token-issuer-directory"],
                           succeeds=None)
                require(host.returncode == 0 and b'"token-keys"' in host.stdout,
                        "the published HTTPS port did not serve the directory to the host "
                        "(a curl built with OpenSSL 3.5 or later is needed)")
            print("compose server serving and token: passed", flush=True)

            phase = "rotation and backup"
            rotated = freebird("rotate").stdout.decode()
            match = re.search(r"^New blind key: ([0-9a-f]{64})$", rotated, re.MULTILINE)
            require(match is not None, "rotate did not name the new key")
            compose("restart", "origin")  # The follower checks the directory at startup.
            until(lambda: f"Origin type-2 scheduled key {match.group(1)[:16]}" in doctor()[1],
                  "the Origin to install the scheduled key", 120)
            retired = freebird("retire").stdout.decode()
            require("Backup: " in retired, "retire did not write a backup after the key change")
            require(len(list(backups.glob("freebird-*/key-history.json"))) == 2,
                    "the host backup directory does not hold the new backup")
            until(lambda: doctor()[0] == 0, "both roles to serve again after retire", 120)
            require(freebird("retire").returncode == 0, "a second retire must do nothing")
            print("compose server rotation and backup: passed", flush=True)

            phase = "restart and recreate"
            spent = provision()
            require(token(spent).stdout == EXPECTED, "a token did not work before the restart")
            compose("restart", "issuer", "origin")
            until(lambda: doctor()[0] == 0, "both roles after a restart", 120)
            require(token(spent).returncode != 0, "a spent invitation worked after a restart")
            compose("down")
            compose("up", "-d")
            require("already initialized" in compose("logs", "--no-color", "init").stdout.decode(),
                    "init did not keep the existing state")
            until(lambda: doctor()[0] == 0, "both roles after down and up", 180)
            require(token(provision()).stdout == EXPECTED,
                    "a new invitation did not work after down and up")
            print("compose server restart and recreate: passed", flush=True)
        except (RuntimeError, OSError, subprocess.SubprocessError) as error:
            logs = subprocess.run(["docker", "compose", "logs", "--no-color", "--tail", "40"],
                                  cwd=stack, env=environment, capture_output=True, timeout=120)
            output = logs.stdout + logs.stderr
            for secret in secrets:
                output = output.replace(secret, b"<invitation>")
            print(output.decode(errors="replace"))
            raise RuntimeError(f"{phase}: {error}") from None
        finally:
            logs = subprocess.run(["docker", "compose", "logs", "--no-color"], cwd=stack,
                                  env=environment, capture_output=True, timeout=120).stdout
            subprocess.run(["docker", "compose", "down", "-v", "--remove-orphans"], cwd=stack,
                           env=environment, capture_output=True, timeout=300)
            require(not any(secret in logs for secret in secrets),
                    "an invitation appeared in a container log")
    print("compose server: passed")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        print(f"compose server: FAILED: {error}")
        raise SystemExit(1)
