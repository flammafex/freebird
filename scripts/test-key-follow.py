#!/usr/bin/env python3
"""Check that the Origin follows announced Issuer keys and installs them only with enough notice.

The test drives the real CLI through a guided setup, then changes only loopback listeners and the
notice window in the generated config. Services start with `--config`. Output is limited to fixed
statuses, and every child process is stopped on every path.
"""
import base64
from http.client import HTTPConnection
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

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
    spki = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    return hashlib.sha256(spki).hexdigest()


def http_get(number, path):
    conn = HTTPConnection("127.0.0.1", number, timeout=30)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        return response.status, response.read(65536)
    finally:
        conn.close()


def status_rows(output):
    """Return the state rows of a key status listing, split into fields."""
    return [line.split() for line in output.decode().splitlines()
            if line and not line.startswith(("now ", "high-water "))]


def main():
    root = Path(__file__).resolve().parents[1]
    binary = root / "target/debug/freebird-privacy-pass-service"
    phase = "build"
    children, logs = [], []

    # Use a short prefix because the Issuer's control socket path must fit in 103 bytes on macOS.
    with tempfile.TemporaryDirectory(prefix="fb-kf-") as directory:
        tmp = Path(directory)
        tmp.chmod(0o700)
        require(len(os.fsencode(tmp / "issuer-state/control.sock")) < 104,
                "temporary base too long for issuer control socket")

        def run(args, data=None, succeeds=True, timeout=120, cwd=tmp):
            result = subprocess.run([str(x) for x in args], cwd=cwd,
                                    input=data if data is not None else b"",
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=timeout)
            require((result.returncode == 0) == succeeds, "unexpected command status")
            return result.stdout

        def start(args, name):
            log = tmp / f"{name}.diagnostic"
            logs.append(log)
            with log.open("xb") as stream:
                log.chmod(0o600)
                child = subprocess.Popen([str(x) for x in args], cwd=tmp,
                                         stdout=stream, stderr=stream)
            children.append(child)
            return child, log

        def stop_all():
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

        def wait_ready(number, child):
            for _ in range(200):
                require(child.poll() is None, "service exited during startup")
                try:
                    with socket.create_connection(("127.0.0.1", number), timeout=.1):
                        return
                except OSError:
                    time.sleep(.05)
            raise RuntimeError("listener startup timed out")

        def wait_line(child, log, pattern, timeout=15):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                require(child.poll() is None, "service exited before the expected log line")
                if re.search(pattern, log.read_text(errors="replace"), re.MULTILINE):
                    return
                time.sleep(.1)
            raise RuntimeError("expected key follower line not logged in time")

        try:
            phase = "build"
            run(["cargo", "build", "--locked", "-q", "-p", "freebird-privacy-pass-service",
                 "--bin", "freebird-privacy-pass-service"], cwd=root, timeout=900)
            require(binary.is_file(), "service binary missing after build")

            phase = "guided setup and configuration"
            config = tmp / "freebird.toml"
            issuer_dir, origin_dir = tmp / "issuer-state", tmp / "origin-state"
            stdout = run([binary, "setup", config], data=(
                b"issuer.test\norigin.test\n\nn\nn\nissuer-state\norigin-state\n\n"))
            genesis = re.search(rb"^Genesis key ID: ([0-9a-f]{64})$", stdout, re.MULTILINE)
            require(genesis is not None, "genesis key ID missing from setup summary")
            genesis_id = genesis.group(1).decode()
            issuer_port, origin_port = port(), port()
            require(issuer_port != origin_port, "port allocation collision")
            text = config.read_text()
            text = set_value(text, "issuer_listen", f'"127.0.0.1:{issuer_port}"')
            text = set_value(text, "origin_listen", f'"127.0.0.1:{origin_port}"')
            # A two-hour notice makes the "too soon" and "installable" cases deterministic.
            text = set_value(text, "key_notice_hours", "2")
            config.write_text(text)

            phase = "directory before scheduling"
            issuer, _ = start([binary, "serve-issuer", "--config", config], "issuer-initial")
            wait_ready(issuer_port, issuer)
            origin, _ = start([binary, "serve-origin", "--config", config], "origin-initial")
            wait_ready(origin_port, origin)
            status, document = http_get(issuer_port, DIRECTORY)
            require(status == 200, "directory status mismatch")
            keys = json.loads(document)["token-keys"]
            require(len(keys) == 1 and keys[0]["token-type"] == 2 and "not-before" not in keys[0],
                    "directory before scheduling must list only the current key")
            require(key_id(keys[0]) == genesis_id, "directory key differs from genesis key ID")
            stop_all()
            print("key follow directory: passed")

            phase = "stage and schedule a key inside the notice window"
            run([binary, "stage-issuer-key", issuer_dir])
            staged = re.search(rb"^staged ([0-9a-f]{64}) - - -$",
                               run([binary, "issuer-key-status", issuer_dir]), re.MULTILINE)
            require(staged is not None, "staged key missing from status")
            new_id = staged.group(1).decode()
            now = int(time.time())
            soon = (now // 3600 + 1) * 3600
            if soon - now < 120:
                # Keep the scheduled start clear of this test's runtime; still less than two hours away.
                soon += 3600
            run([binary, "activate-issuer-key", issuer_dir, new_id, str(soon)])
            issuer, _ = start([binary, "serve-issuer", "--config", config], "issuer-notice")
            wait_ready(issuer_port, issuer)
            origin, origin_log = start([binary, "serve-origin", "--config", config],
                                       "origin-notice")
            wait_ready(origin_port, origin)
            wait_line(origin, origin_log, rf"key follower: announced key {new_id} "
                      rf"starts at {soon}, less than the minimum notice away")
            stop_all()
            origin_rows = status_rows(run([binary, "origin-key-status", origin_dir]))
            require(len(origin_rows) == 1 and origin_rows[0][:2] == ["advertising", genesis_id],
                    "origin installed a key that was too soon")
            print("key follow notice: passed")

            phase = "reschedule, then install with enough notice"
            later = soon + 2 * 3600
            run([binary, "activate-issuer-key", issuer_dir, new_id, str(later)])
            issuer, _ = start([binary, "serve-issuer", "--config", config], "issuer-install")
            wait_ready(issuer_port, issuer)
            status, document = http_get(issuer_port, DIRECTORY)
            require(status == 200, "directory status mismatch")
            keys = json.loads(document)["token-keys"]
            require(len(keys) == 2 and keys[0].get("not-before") == later
                    and "not-before" not in keys[1]
                    and key_id(keys[0]) == new_id and key_id(keys[1]) == genesis_id,
                    "directory must list the scheduled key first with not-before")
            origin, origin_log = start([binary, "serve-origin", "--config", config],
                                       "origin-install")
            wait_ready(origin_port, origin)
            wait_line(origin, origin_log, rf"key follower: installed key {new_id} "
                      rf"announced by the Issuer to start at {later}")
            stop_all()
            origin_text = run([binary, "origin-key-status", origin_dir]).decode()
            require(re.search(rf"^installed {new_id} {later} - -$", origin_text, re.MULTILINE),
                    "origin status lacks the installed announced key")
            issuer_text = run([binary, "issuer-key-status", issuer_dir]).decode()
            require(re.search(rf"^scheduled {new_id} {later} - -$", issuer_text, re.MULTILINE),
                    "issuer status lacks the scheduled key")
            print("key follow install: passed")

            phase = "follower disabled"
            disabled = tmp / "freebird-follow-off.toml"
            disabled.write_text(set_value(config.read_text(), "follow_issuer", "false"))
            origin, origin_log = start([binary, "serve-origin", "--config", disabled],
                                       "origin-disabled")
            wait_ready(origin_port, origin)
            time.sleep(3)
            require(origin.poll() is None, "origin exited with the follower disabled")
            require("key follower:" not in origin_log.read_text(errors="replace"),
                    "follower logged while disabled")
            stop_all()
            print("key follow disabled: passed")

            phase = "live rotation without an Issuer restart"
            live = tmp / "live"
            live.mkdir()
            live_config = live / "freebird.toml"
            live_issuer_dir = live / "issuer-state"
            live_origin_dir = live / "origin-state"
            backups = live / "backups"
            backups.mkdir()
            run([binary, "setup", live_config], data=(
                b"issuer.test\norigin.test\n\nn\nn\nissuer-state\norigin-state\n\n"))
            live_issuer_port, live_origin_port = port(), port()
            text = live_config.read_text()
            text = set_value(text, "issuer_listen", f'"127.0.0.1:{live_issuer_port}"')
            text = set_value(text, "origin_listen", f'"127.0.0.1:{live_origin_port}"')
            text = set_value(text, "key_notice_hours", "2")
            text = set_value(text, "follow_issuer", "true")
            text = set_value(text, "backup_dir", f'"{backups}"')
            live_config.write_text(text)
            # Without a following origin, the new key could not reach the origin, so rotation refuses.
            unfollowed = live / "freebird-unfollowed.toml"
            unfollowed.write_text(set_value(text, "follow_issuer", "false"))
            run([binary, "rotate-live", unfollowed], succeeds=False)
            issuer, _ = start([binary, "serve-issuer", "--config", live_config], "issuer-live")
            wait_ready(live_issuer_port, issuer)
            origin, _ = start([binary, "serve-origin", "--config", live_config], "origin-live")
            wait_ready(live_origin_port, origin)
            rotated = run([binary, "rotate-live", live_config]).decode()
            match = re.search(r"start at (\d+) \(Unix seconds\)", rotated)
            require(match is not None, "rotate-live did not report its start time")
            start_at = int(match.group(1))
            require(issuer.poll() is None, "issuer stopped during the live rotation")
            scheduled = re.search(rf"^scheduled ([0-9a-f]{{64}}) {start_at} - -$",
                                  run([binary, "issuer-key-status-live", live_issuer_dir]).decode(),
                                  re.MULTILINE)
            require(scheduled is not None, "live status lacks the scheduled key")
            live_new = scheduled.group(1)
            status, document = http_get(live_issuer_port, DIRECTORY)
            require(status == 200, "directory status mismatch")
            keys = json.loads(document)["token-keys"]
            require(key_id(keys[0]) == live_new and keys[0].get("not-before") == start_at,
                    "directory must list the live key first with its start time")
            # The following origin checks the directory at startup, so restart it to see the new key.
            origin.terminate()
            origin.wait(timeout=10)
            origin, origin_log = start([binary, "serve-origin", "--config", live_config],
                                       "origin-live-install")
            wait_ready(live_origin_port, origin)
            wait_line(origin, origin_log, rf"key follower: installed key {live_new} "
                      rf"announced by the Issuer to start at {start_at}")
            origin.terminate()
            origin.wait(timeout=10)
            require(issuer.poll() is None, "issuer stopped before the origin was stopped")
            origin_text = run([binary, "origin-key-status", live_origin_dir]).decode()
            require(re.search(rf"^installed {live_new} {start_at} - -$", origin_text, re.MULTILINE),
                    "origin status lacks the live key with the same start time")
            again = run([binary, "rotate-live", live_config]).decode()
            require(f"start at {start_at} (Unix seconds)" in again,
                    "a repeated rotate-live must keep the pending start time")
            # rotation-due exits 0 while the live key history differs from the newest backup.
            due = subprocess.run([str(binary), "rotation-due", str(live_config)], cwd=tmp,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            require(due.returncode == 0, "rotation-due must report the live change as due")
            require(issuer.poll() is None, "issuer stopped during the checks")
            issuer.terminate()
            issuer.wait(timeout=10)
            # The stopped retire writes the cold backup, after which nothing is due.
            run([binary, "retire", live_config])
            due = subprocess.run([str(binary), "rotation-due", str(live_config)], cwd=tmp,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            require(due.returncode == 1, "rotation-due must report nothing due after the backup")
            print("key follow live rotation: passed")

            phase = "credit rotation at an epoch boundary, offline and live"
            credit = tmp / "credit"
            credit.mkdir()
            credit_config = credit / "freebird.toml"
            credit_issuer_port = port()
            backups = credit / "backups"
            backups.mkdir()
            # With credits on before setup, setup creates the credit key store with the other stores.
            credit_config.write_text(
                'issuer_name = "issuer.test"\norigin_name = "origin.test"\n'
                "credit_amount = 100\ncredit_epoch_days = 1\nkey_notice_hours = 2\n"
                "follow_issuer = true\n"
                'issuer_state = "issuer-state"\norigin_state = "origin-state"\n'
                f'backup_dir = "{backups}"\n'
                f'issuer_listen = "127.0.0.1:{credit_issuer_port}"\n'
                f'origin_listen = "127.0.0.1:{port()}"\n')
            run([binary, "setup", credit_config])
            # The offline rotation runs with both services stopped, and it writes the catalog too.
            offline = run([binary, "rotate", credit_config]).decode()
            match = re.search(r"^Started credit rotation: key ([0-9a-f]{64}) starts at epoch "
                              r"boundary (\d+),", offline, re.MULTILINE)
            require(match is not None, "offline rotate did not start a credit rotation")
            offline_key, boundary = match.group(1), int(match.group(2))
            # The backup just written includes the credit store, so nothing is due yet.
            due = subprocess.run([str(binary), "rotation-due", str(credit_config)], cwd=tmp,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            require(due.returncode == 1, "rotation-due must be quiet after the credit backup")
            now = int(time.time())
            # A credit key starts at a whole-day boundary at least 15 minutes away, within one day more.
            require(boundary % 86400 == 0 and now + 900 <= boundary <= now + 2 * 86400,
                    "credit boundary is not the first day boundary at least 15 minutes away")
            issuer, _ = start([binary, "serve-issuer", "--config", credit_config], "issuer-credit")
            wait_ready(credit_issuer_port, issuer)
            # The live rotation finds the same pending boundary, so it changes nothing.
            live = run([binary, "rotate-live", credit_config]).decode()
            require(f"epoch boundary {boundary} (Unix seconds)" in live,
                    "live rotation reports a different credit boundary than the offline rotation")
            status = run([binary, "issuer-key-status-live", credit / "issuer-state"]).decode()
            require(re.search(rf"^credit-scheduled {offline_key} {boundary} - -$", status,
                              re.MULTILINE) is not None,
                    "live status lacks the scheduled credit key")
            status, document = http_get(credit_issuer_port, DIRECTORY)
            require(status == 200, "directory status mismatch")
            credit_keys = [key for key in json.loads(document)["token-keys"]
                           if key["token-type"] == 58797]
            require(len(credit_keys) == 2 and credit_keys[0].get("not-before") == boundary
                    and "not-before" not in credit_keys[1],
                    "directory must list the scheduled credit key first, with its boundary")
            require(issuer.poll() is None, "issuer stopped during the credit rotation")
            issuer.terminate()
            issuer.wait(timeout=10)
            stopped = run([binary, "issuer-key-status", credit / "issuer-state"]).decode()
            require(re.search(rf"^credit-scheduled {offline_key} {boundary} - -$", stopped,
                              re.MULTILINE) is not None,
                    "offline status lacks the scheduled credit key")
            print("key follow credit rotation: passed")
        except (RuntimeError, OSError, subprocess.SubprocessError) as error:
            detail = str(error) if type(error) is RuntimeError else type(error).__name__
            raise RuntimeError(f"{phase}: {detail}") from None
        finally:
            stop_all()
    print("key follow: passed")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        print(f"key follow test: failed; {error}")
        raise SystemExit(1)
    except (OSError, subprocess.SubprocessError) as error:
        print("key follow test: failed; prerequisite/process error "
              f"({type(error).__name__}; diagnostics suppressed)")
        raise SystemExit(1)
