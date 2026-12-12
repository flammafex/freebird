#!/usr/bin/env python3
"""Walk one deployment through the operator's lifecycle with the real binary and `doctor`.

Each phase is something an operator does or gets wrong, and each checks what the operator would
see. The services run on loopback without nginx; the nginx paths are covered by
test-existing-site.py, test-remote-origin.py, and test-setup.py.

1. Guided setup with a backup directory writes the config, both roles, and the first backup.
2. doctor before starting fails only because the services are not running, with a fix for each.
3. With both services running, doctor passes, and a token is issued, redeemed once, and refused
   on replay. The Origin's counters record exactly that.
4. A typo in the config stops the Issuer from starting with an actionable message; doctor names
   the line; fixing it restores service.
5. Changing a name that setup pinned is caught by doctor before a restart would fail.
6. An Origin that holds another Issuer's key is caught by doctor's trust check.
7. A live rotation is announced in the directory, installed by the following Origin, and shown
   by doctor; a stopped `retire` takes the backup that doctor then finds current.
8. After a restart, the spent invitation stays spent and a new one works.
9. A new binary's doctor refuses state in a format it cannot read (the upgrade preflight).

Build first with `cargo build --locked -p freebird-privacy-pass-service --bin
freebird-privacy-pass-service --example loopback_client`. Invitations are never printed.
"""
from http.client import HTTPConnection
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time

EXPECTED = b"issuance: 200; redemption: 200; replay: 401; invitation retry: 403\n"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def http_get(number, path):
    conn = HTTPConnection("127.0.0.1", number, timeout=10)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        return response.status, response.read().decode()
    finally:
        conn.close()


def findings(report, level):
    return re.findall(rf"^{level} +([^:]+): (.*)$", report, re.MULTILINE)


def main():
    root = Path(__file__).resolve().parents[1]
    binary = root / "target/debug/freebird-privacy-pass-service"
    client = root / "target/debug/examples/loopback_client"
    require(binary.is_file() and client.is_file(), "build the service and loopback_client first")
    children = {}
    secrets = []
    phase = "start"

    with tempfile.TemporaryDirectory(prefix="freebird-lifecycle-") as temporary:
        tmp = Path(temporary)

        def run(args, data=None, succeeds=True, cwd=tmp):
            result = subprocess.run([str(x) for x in args], input=data, cwd=cwd,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
            if succeeds is not None:
                require((result.returncode == 0) == succeeds,
                        f"{args[1]} exited with {result.returncode}")
            return result

        def doctor(config, expect_ok):
            result = run([binary, "doctor", config], succeeds=None)
            report = result.stdout.decode()
            require((result.returncode == 0) == expect_ok,
                    f"doctor exited with {result.returncode}:\n{report}")
            return report

        def start(role, config, ready_port):
            log = (tmp / f"{role}.log").open("ab")
            try:
                child = subprocess.Popen([str(binary), f"serve-{role}", "--config", str(config)],
                                         stdout=log, stderr=log, cwd=tmp)
            finally:
                log.close()
            children[role] = child
            for _ in range(200):
                require(child.poll() is None, f"{role} exited at startup")
                try:
                    with socket.create_connection(("127.0.0.1", ready_port), timeout=.1):
                        return child
                except OSError:
                    time.sleep(.05)
            raise RuntimeError(f"{role} did not start listening")

        def stop(role):
            child = children.pop(role)
            child.terminate()
            child.wait(timeout=10)

        def provision():
            code = run([binary, "provision-live", "issuer"]).stdout.strip()
            secrets.append(code)
            return code

        try:
            issuer_port, origin_port = port(), port()
            require(issuer_port != origin_port, "port collision")
            config = tmp / "freebird.conf"
            backups = tmp / "backups"

            phase = "guided setup with a backup directory"
            answers = (b"issuer.test\norigin.test\n\nn\nn\nissuer\norigin\n"
                       + f"{backups}\n".encode())
            output = run([binary, "setup", config], data=answers).stdout.decode()
            require(re.search(r"^First backup: .*freebird-\d+$", output, re.MULTILINE),
                    "setup did not report the first backup")
            require(len(list(backups.glob("freebird-*/key-history.json"))) == 1,
                    "setup did not write the first catalog")
            text = config.read_text()
            text = text.replace('issuer_listen = "127.0.0.1:8081"',
                                f'issuer_listen = "127.0.0.1:{issuer_port}"')
            text = text.replace('origin_listen = "127.0.0.1:8082"',
                                f'origin_listen = "127.0.0.1:{origin_port}"')
            config.write_text(text)
            print("lifecycle setup: passed", flush=True)

            phase = "doctor before starting"
            report = doctor(config, False)
            failed = findings(report, "FAIL")
            require([area for area, _ in failed] == ["issuer (loopback)", "origin (loopback)"]
                     and all("not running" in message for _, message in failed),
                    f"doctor failed for reasons other than the stopped services:\n{report}")
            require(report.count("      fix: ") >= 2, "a failure came without a fix")
            require(not findings(report, "warn"), f"unexpected warnings:\n{report}")
            print("lifecycle doctor before start: passed", flush=True)

            phase = "issue, redeem, and replay"
            start("issuer", config, issuer_port)
            start("origin", config, origin_port)
            doctor(config, True)
            spent = provision()
            result = run([client, f"http://127.0.0.1:{issuer_port}",
                          f"http://127.0.0.1:{origin_port}"], data=spent + b"\n")
            require(result.stdout == EXPECTED, "the token did not work exactly once")
            status, metrics = http_get(origin_port, "/freebird/metrics")
            require(status == 200
                    and 'freebird_origin_requests_total{outcome="accepted"} 1\n' in metrics
                    and 'freebird_origin_requests_total{outcome="replayed"} 1\n' in metrics,
                    "the Origin's counters do not show one acceptance and one replay")
            print("lifecycle token: passed", flush=True)

            phase = "configuration typo"
            stop("issuer")
            good = config.read_text()
            config.write_text(good + "pwo = true\n")
            line = len(good.splitlines()) + 1
            refused = run([binary, "serve-issuer", "--config", config], succeeds=False)
            message = refused.stderr.decode()
            require(f"error: invalid configuration: line {line}: unknown key `pwo`" in message
                    and "hint: run 'freebird-privacy-pass-service doctor" in message
                    and "Usage" not in message and len(message.splitlines()) <= 3,
                    f"the startup refusal is not short and actionable:\n{message}")
            report = doctor(config, False)
            require(f"FAIL config: line {line}: unknown key `pwo`" in report,
                    "doctor did not name the bad line")
            config.write_text(good)
            start("issuer", config, issuer_port)
            doctor(config, True)
            print("lifecycle configuration typo: passed", flush=True)

            phase = "pinned name change"
            renamed = tmp / "renamed.conf"
            renamed.write_text(good.replace('origin_name = "origin.test"',
                                            'origin_name = "www.test"'))
            report = doctor(renamed, False)
            require(any("pinned names differ" in message for _, message in findings(report, "FAIL")),
                    "doctor did not predict the Origin's refusal of a changed name")
            print("lifecycle pinned names: passed", flush=True)

            phase = "Origin trusting another Issuer"
            other = tmp / "other"
            other.mkdir()
            other_config = other / "freebird.conf"
            other_config.write_text('issuer_name = "issuer.test"\norigin_name = "origin.test"\n'
                                    'issuer_state = "issuer"\norigin_state = "origin"\n')
            run([binary, "setup", other_config])
            mixed = tmp / "mixed.conf"
            mixed_port = port()
            mixed.write_text(good.replace(f'origin_listen = "127.0.0.1:{origin_port}"',
                                          f'origin_listen = "127.0.0.1:{mixed_port}"')
                             .replace('origin_state = "origin"',
                                      f'origin_state = "{other}/origin"'))
            log = (tmp / "mixed.log").open("ab")
            mixed_origin = subprocess.Popen([str(binary), "serve-origin", "--config", str(mixed)],
                                            stdout=log, stderr=log, cwd=tmp)
            log.close()
            children["mixed"] = mixed_origin
            for _ in range(200):
                try:
                    with socket.create_connection(("127.0.0.1", mixed_port), timeout=.1):
                        break
                except OSError:
                    time.sleep(.05)
            report = doctor(mixed, False)
            require(any("tokens issued now will be refused" in message
                        for _, message in findings(report, "FAIL")),
                    f"doctor did not catch an Origin that trusts another key:\n{report}")
            stop("mixed")
            print("lifecycle trust check: passed", flush=True)

            phase = "live rotation followed by the Origin"
            rotated = run([binary, "rotate-live", config]).stdout.decode()
            match = re.search(r"^New blind key: ([0-9a-f]{64})$", rotated, re.MULTILINE)
            require(match is not None, "rotate-live did not name the new key")
            new_key = match.group(1)
            status, directory = http_get(issuer_port, "/.well-known/private-token-issuer-directory")
            require(status == 200 and '"not-before"' in directory,
                    "the directory does not announce the scheduled key")
            stop("origin")
            start("origin", config, origin_port)  # The follower checks at startup.
            for _ in range(100):
                report = doctor(config, True)
                if f"Origin type-2 scheduled key {new_key[:16]}" in report:
                    break
                time.sleep(.1)
            else:
                raise RuntimeError(f"doctor does not show the Origin's installed key:\n{report}")
            require(f"Issuer type-2 scheduled key {new_key[:16]}" in report,
                    "doctor does not show the Issuer's scheduled key")
            require(any(area == "backup" and "differs" in message
                        for area, message in findings(report, "warn")),
                    "doctor did not notice that the backup is behind the keys")
            stop("issuer")
            stop("origin")
            retired = run([binary, "retire", config]).stdout.decode()
            require("Backup: " in retired, "retire did not take a backup after the key change")
            print("lifecycle rotation and backup: passed", flush=True)

            phase = "restart keeps spent credentials spent"
            start("issuer", config, issuer_port)
            start("origin", config, origin_port)
            report = doctor(config, True)
            require(not findings(report, "warn"), f"warnings after the backup:\n{report}")
            run([client, f"http://127.0.0.1:{issuer_port}", f"http://127.0.0.1:{origin_port}"],
                data=spent + b"\n", succeeds=False)
            status, metrics = http_get(issuer_port, "/freebird/metrics")
            require('freebird_http_responses_total{route="/private-token/issue",status="403"} 1\n'
                    in metrics, "the spent invitation was not refused after a restart")
            result = run([client, f"http://127.0.0.1:{issuer_port}",
                          f"http://127.0.0.1:{origin_port}"], data=provision() + b"\n")
            require(result.stdout == EXPECTED, "a new invitation did not work after the restart")
            print("lifecycle restart: passed", flush=True)

            phase = "upgrade preflight"
            stop("issuer")
            stop("origin")
            future = tmp / "future"
            shutil.copytree(tmp / "issuer", future / "issuer", ignore=shutil.ignore_patterns("*.sock"))
            shutil.copytree(tmp / "origin", future / "origin")
            with sqlite3.connect(future / "origin/origin.sqlite") as db:
                # Stand in for state written by a different version of Freebird.
                db.execute("PRAGMA ignore_check_constraints = ON")
                db.execute("UPDATE metadata SET version = 4 WHERE singleton = 1")
            preflight = future / "freebird.conf"
            preflight.write_text(good.replace('backup_dir = "' + str(backups) + '"',
                                              'backup_dir = ""'))
            report = doctor(preflight, False)
            require(any("this binary cannot use this state" in message
                        for _, message in findings(report, "FAIL")),
                    f"doctor did not refuse state in another format:\n{report}")
            print("lifecycle upgrade preflight: passed", flush=True)
        except (RuntimeError, OSError, subprocess.SubprocessError) as error:
            raise RuntimeError(f"{phase}: {error}") from None
        finally:
            for child in children.values():
                if child.poll() is None:
                    child.terminate()
            for child in children.values():
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
            logs = b"".join(path.read_bytes() for path in tmp.glob("*.log"))
            require(not any(secret in logs for secret in secrets),
                    "an invitation appeared in a service log")
    print("operator lifecycle: passed")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        print(f"operator lifecycle: FAILED: {error}")
        raise SystemExit(1)
