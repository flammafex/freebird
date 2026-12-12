#!/usr/bin/env python3
"""Check key rotation, retirement planning, cold backups, and drift detection.

The test drives `rotate`, `retire`, and `rotation-due` through a guided setup with a configured
`backup_dir`, checks the backup against `scripts/recovery-catalog.py`, and verifies that services
still serve the old key until the scheduled start. If systemd-analyze is present, it also verifies
the rotation and retirement units with the built binary. Diagnostics stay free of secrets.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from http.client import HTTPConnection

EXPECTED = b"issuance: 200; redemption: 200; replay: 401; invitation retry: 403\n"
DIRECTORY = "/.well-known/private-token-issuer-directory"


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


def key_id(entry):
    """Return the key ID, which is the SHA-256 of the SPKI named by a directory entry."""
    encoded = entry["token-key"]
    return hashlib.sha256(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))).hexdigest()


def http_get(number, path):
    conn = HTTPConnection("127.0.0.1", number, timeout=30)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        return response.status, response.read(65536)
    finally:
        conn.close()


def main():
    root = Path(__file__).resolve().parents[1]
    binary = root / "target/debug/freebird-privacy-pass-service"
    client = root / "target/debug/examples/loopback_client"
    catalog_tool = root / "scripts/recovery-catalog.py"
    phase = "build"
    children, logs, diagnostics, secrets = [], [], [], []

    # Use a short prefix because the Issuer's control socket path must fit in 103 bytes on macOS.
    with tempfile.TemporaryDirectory(prefix="fb-rot-") as directory:
        tmp = Path(directory)
        tmp.chmod(0o700)
        require(len(os.fsencode(tmp / "issuer-state/control.sock")) < 104,
                "temporary base too long for issuer control socket")

        def run(args, data=None, expect=(0,), cwd=tmp, timeout=300):
            result = subprocess.run([str(x) for x in args], cwd=cwd,
                                    input=data if data is not None else b"",
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=timeout)
            diagnostics.append(result.stderr)
            require(result.returncode in expect, "unexpected command status")
            return result

        def start(args, name):
            log = tmp / f"{name}.diagnostic"
            logs.append(log)
            with log.open("xb") as stream:
                log.chmod(0o600)
                child = subprocess.Popen([str(x) for x in args], cwd=tmp,
                                         stdout=stream, stderr=stream)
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

        def backups():
            return sorted((tmp / "backups").glob("freebird-*"))

        def status_row(output, state, key, at):
            return re.search(rf"^{state} {key} {at} - -$", output, re.MULTILINE) is not None

        try:
            phase = "build"
            run(["cargo", "build", "--locked", "-q", "-p", "freebird-privacy-pass-service",
                 "--bin", "freebird-privacy-pass-service", "--example", "loopback_client"],
                cwd=root, timeout=900)
            require(binary.is_file() and client.is_file(),
                    "service and loopback_client missing after build")

            phase = "guided setup and backup configuration"
            config = tmp / "freebird.conf"
            issuer_dir, origin_dir = tmp / "issuer-state", tmp / "origin-state"
            setup = run([binary, "setup", config], data=(
                b"issuer.test\norigin.test\n\nn\nn\nissuer-state\norigin-state\n\n"))
            genesis = re.search(rb"^Genesis key ID: ([0-9a-f]{64})$", setup.stdout, re.MULTILINE)
            require(genesis is not None, "genesis key ID missing from setup summary")
            genesis_id = genesis.group(1).decode()
            issuer_port, origin_port = port(), port()
            require(issuer_port != origin_port, "port allocation collision")
            text = config.read_text()
            text = set_value(text, "issuer_listen", f'"127.0.0.1:{issuer_port}"')
            text = set_value(text, "origin_listen", f'"127.0.0.1:{origin_port}"')
            config.write_text(text)
            backup_root = tmp / "backups"
            backup_root.mkdir(mode=0o700)
            print("rotate setup: passed")

            phase = "backup configuration"
            run([binary, "rotation-due", config], expect=(255,))
            config.write_text(set_value(config.read_text(), "backup_dir", f'"{backup_root}"'))
            # Nothing has been backed up yet, so a backup is due.
            run([binary, "rotation-due", config], expect=(0,))
            require(backups() == [], "rotation-due must not create a backup")
            print("rotate backup configuration: passed")

            phase = "rotation refused while a service runs"
            issuer = start([binary, "serve-issuer", "--config", config], "issuer-refused")
            wait_ready(issuer_port, issuer)
            refused = run([binary, "rotate", config], expect=(1,))
            require(b"stop the Issuer first" in refused.stderr, "running Issuer not reported")
            require(backups() == [], "refused rotation created a backup")
            stop(issuer)
            origin = start([binary, "serve-origin", "--config", config], "origin-refused")
            wait_ready(origin_port, origin)
            refused = run([binary, "rotate", config], expect=(1,))
            require(b"stop the Origin first" in refused.stderr, "running Origin not reported")
            require(backups() == [], "refused rotation created a backup")
            stop(origin)
            print("rotate refusal: passed")

            phase = "rotation with services stopped"
            before = int(time.time())
            rotated = run([binary, "rotate", config]).stdout.decode()
            after = int(time.time())
            started = re.search(r"^Started rotation: key ([0-9a-f]{64}) starts at (\d+), "
                                r"in (\d+) seconds$", rotated, re.MULTILINE)
            require(started is not None, "rotation summary missing")
            key, at, seconds = started.group(1), int(started.group(2)), int(started.group(3))
            require(at % 3600 == 0, "scheduled start is not a whole hour")
            require(at >= before + 3600 + 900, "scheduled start is less than the notice window away")
            require(at - after <= seconds <= at - before, "reported seconds do not match the start")
            require("Catalog: " in rotated, "catalog path missing from summary")
            issuer_status = run([binary, "issuer-key-status", issuer_dir]).stdout.decode()
            require(status_row(issuer_status, "scheduled", key, at), "issuer row not scheduled")
            origin_status = run([binary, "origin-key-status", origin_dir]).stdout.decode()
            require(status_row(origin_status, "installed", key, at), "origin row not installed")
            found = backups()
            require(len(found) == 1, "expected exactly one backup directory")
            backup = found[0]
            require(re.fullmatch(r"freebird-\d+", backup.name) is not None, "backup name format")
            require((backup / "issuer-state/issuer-keys.sqlite").is_file()
                    and (backup / "origin-state/origin.sqlite").is_file(),
                    "backup lacks state databases")
            catalog = backup / "key-history.json"
            require(stat.S_IMODE(catalog.stat().st_mode) == 0o600, "catalog must be private")
            require(not any(p.is_socket() for p in backup.rglob("*")),
                    "backup must not copy sockets")
            run([sys.executable, catalog_tool, "check", issuer_dir / "issuer-keys.sqlite",
                 origin_dir / "origin.sqlite", catalog])
            run([sys.executable, catalog_tool, "check", backup / "issuer-state/issuer-keys.sqlite",
                 backup / "origin-state/origin.sqlite", catalog])
            print("rotate started: passed")

            phase = "retirement planning"
            run([binary, "rotation-due", config], expect=(1,))
            pending = run([binary, "rotate", config]).stdout.decode()
            require(f"Pending rotation: key {key} starts at {at}" in pending,
                    "pending rotation not reported")
            require("Key history unchanged since backup" in pending, "backup reported as changed")
            require("Started rotation" not in pending, "second rotation started")
            require(len(backups()) == 1, "unchanged history created another backup")
            # The reference `retire` also reports a pending rotation instead of "Nothing".
            retired = run([binary, "retire", config]).stdout.decode()
            require(f"Pending rotation: key {key} starts at {at}" in retired,
                    "pending rotation not reported by retire")
            require("Started rotation" not in retired and "Retired" not in retired,
                    "retire changed keys")
            require("Key history unchanged since backup" in retired, "retire reported a change")
            require(len(backups()) == 1, "retire created another backup")
            print("rotate planning: passed")

            phase = "old key serves until the scheduled start"
            invitation = run([binary, "provision", issuer_dir]).stdout.strip()
            require(re.fullmatch(rb"[A-Za-z0-9_-]{43}", invitation) is not None,
                    "invalid invitation output")
            secrets.append(invitation)
            issuer = start([binary, "serve-issuer", "--config", config], "issuer-serve")
            wait_ready(issuer_port, issuer)
            origin = start([binary, "serve-origin", "--config", config], "origin-serve")
            wait_ready(origin_port, origin)
            status, document = http_get(issuer_port, DIRECTORY)
            require(status == 200, "directory status mismatch")
            entries = json.loads(document)["token-keys"]
            require(len(entries) == 2 and entries[0].get("not-before") == at
                    and "not-before" not in entries[1]
                    and key_id(entries[0]) == key
                    and key_id(entries[1]) == genesis_id,
                    "directory must list the scheduled key first with not-before")
            output = run([client, f"http://127.0.0.1:{issuer_port}",
                          f"http://127.0.0.1:{origin_port}"], data=invitation + b"\n").stdout
            require(output == EXPECTED, "reference client status mismatch during scheduling")
            stop(origin)
            stop(issuer)
            print("rotate serving: passed")

            phase = "drift detection"
            # A newer backup that differs from the live key history makes a backup due.
            newest = json.loads(catalog.read_text())
            newest["origin"][0]["retired"] = not newest["origin"][0]["retired"]
            drift = backup_root / f"freebird-{int(time.time()) + 1000}"
            drift.mkdir(mode=0o700)
            drift_catalog = drift / "key-history.json"
            fd = os.open(drift_catalog, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as stream:
                json.dump(newest, stream, sort_keys=True, indent=2)
                stream.write("\n")
            run([binary, "rotation-due", config], expect=(0,))
            for path in (drift_catalog, drift):
                if path.is_file():
                    path.unlink()
            drift.rmdir()
            run([binary, "rotation-due", config], expect=(1,))
            require(len(backups()) == 1, "drift cleanup left a backup behind")
            print("rotate drift: passed")

            phase = "systemd units"
            analyzer = shutil.which("systemd-analyze")
            if analyzer is None:
                print("systemd units: skipped (systemd-analyze not found)")
            else:
                with tempfile.TemporaryDirectory(prefix="fb-unit-") as unit_directory:
                    units = Path(unit_directory)
                    names = ["freebird-rotate.service", "freebird-retire.service",
                             "freebird-retire.timer"]
                    for name in names:
                        text = (root / "deploy/systemd" / name).read_text()
                        (units / name).write_text(text.replace(
                            "/usr/local/bin/freebird-privacy-pass-service", str(binary)))
                    run([analyzer, "verify", *[units / name for name in names]], cwd=units)
                    print("systemd units: passed")
        except (RuntimeError, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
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
    print("rotate: passed")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        print(f"rotate test: failed; {error}")
        raise SystemExit(1)
    except (OSError, subprocess.SubprocessError) as error:
        print("rotate test: failed; prerequisite/process error "
              f"({type(error).__name__}; diagnostics suppressed)")
        raise SystemExit(1)
