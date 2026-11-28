#!/usr/bin/env python3
"""Check that stopped services can be restored from backups under an unprivileged user.

The drill runs the binaries directly and reports fixed results to keep
credentials out of the output.
"""
import base64
import http.client
import hashlib
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "target/debug/freebird-privacy-pass-service"
PHASE = "build"
PROCESSES = []
# Omit the Issuer control socket from backups because the Issuer recreates it at startup.
RUNTIME = shutil.ignore_patterns("control.sock")


def require(value):
    if not value:
        raise RuntimeError("assertion")


def run(args, expected=0, timeout=120):
    result = subprocess.run([str(x) for x in args], cwd=ROOT,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=timeout)
    if expected is None:
        require(result.returncode != 0)
    elif result.returncode != expected:
        raise RuntimeError("subprocess exit " + str(result.returncode))
    return result.stdout


def cli(*args):
    return run([BIN, *args])


def query(path, sql):
    with sqlite3.connect(path) as db:
        return db.execute(sql).fetchall()


def metadata_fixture(issuer, origin, canonical_spki, second=False):
    # Reuse the canonical PSS AlgorithmIdentifier and take (n,e) from a test-only PKCS#8.
    def read_der(data, offset=0):
        start = offset
        tag, length = data[offset:offset + 2]
        offset += 2
        if length & 128:
            count = length & 127
            length = int.from_bytes(data[offset:offset + count], "big")
            offset += count
        end = offset + length
        return tag, data[offset:end], end, data[start:end]

    def der(tag, body):
        size = len(body)
        length = bytes([size]) if size < 128 else size.to_bytes((size.bit_length() + 7) // 8, "big")
        if size >= 128:
            length = bytes([128 | len(length)]) + length
        return bytes([tag]) + length + body

    name = ("freebird-test-metadata-key-1.pk8" if second else
            "partially-blind-rsa-02-test-key.pk8")
    private = (ROOT / "common/test-fixtures/privacy-pass" / name).read_bytes()
    _, outer, _, _ = read_der(private)
    _, _, offset, _ = read_der(outer)
    _, _, offset, _ = read_der(outer, offset)
    _, rsa_private, _, _ = read_der(outer, offset)
    _, rsa_private, _, _ = read_der(rsa_private)
    _, _, offset, _ = read_der(rsa_private)
    _, _, offset, modulus = read_der(rsa_private, offset)
    _, _, _, exponent = read_der(rsa_private, offset)
    _, public_outer, _, _ = read_der(canonical_spki)
    _, _, _, algorithm = read_der(public_outer)
    spki = der(48, algorithm + der(3, b"\0" + der(48, modulus + exponent)))
    key_id = hashlib.sha256(spki).digest()
    path = issuer / "issuer-metadata-keys.sqlite"
    if not second:
        schema = query(issuer / "issuer-keys.sqlite",
                       "SELECT sql FROM sqlite_master WHERE type='table'")
        with sqlite3.connect(path) as db:
            db.execute("PRAGMA journal_mode=WAL")
            for (sql,) in schema:
                db.execute(sql.replace("CHECK(version=2)", "CHECK(version=55930)"))
            db.execute("INSERT INTO metadata VALUES(1,55930,0)")
        path.chmod(0o600)
        path.with_suffix(".sqlite.lock").touch(mode=0o600)
    with sqlite3.connect(path) as db:
        db.execute("INSERT INTO keys VALUES(?,?,?,?)",
                   (key_id, spki, private, None if second else 0))
    if not second:
        with sqlite3.connect(origin / "origin.sqlite") as db:
            db.execute("INSERT INTO origin_keys VALUES(?,?,0,0,55930)", (key_id, spki))


def request(port, headers=None, payload=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("POST" if payload is not None else "GET",
                     "/private-token/issue" if payload is not None else
                     "/private-token/protected", body=payload, headers=headers or {})
        response = conn.getresponse()
        response.read(16384)
        return response.status
    finally:
        conn.close()


def stop():
    for process in PROCESSES:
        if process.poll() is None:
            process.terminate()
    for process in PROCESSES:
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
    PROCESSES.clear()


def start(issuer, origin):
    ports = []
    for _ in range(2):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            ports.append(sock.getsockname()[1])
    commands = [
        ["serve-issuer", issuer, "issuer.test",
         "https://issuer.test/private-token/issue", f"127.0.0.1:{ports[0]}"],
        ["serve-origin", origin, "issuer.test", "origin.test",
         f"127.0.0.1:{ports[1]}"],
    ]
    for command, port in zip(commands, ports):
        process = subprocess.Popen([str(BIN), *map(str, command)], cwd=ROOT,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        PROCESSES.append(process)
        deadline = time.monotonic() + 15
        while True:
            if process.poll() is not None:
                raise RuntimeError("service exit " + str(process.returncode))
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.2):
                    break
            except OSError:
                require(time.monotonic() < deadline)
                time.sleep(.05)
    return ports


def invitation(issuer, path):
    path.write_bytes(cli("provision", issuer))
    path.chmod(0o600)
    return path


def issue(ports, invite, out):
    out.mkdir(mode=0o700)
    run(["node", ROOT / "interop/ts/issue.mjs",
         f"http://127.0.0.1:{ports[0]}", f"http://127.0.0.1:{ports[1]}",
         invite, out])
    return (out / "token.bin").read_bytes()


def redeem(port, token):
    return request(port, {"Authorization": 'PrivateToken token="' +
                          base64.urlsafe_b64encode(token).decode() + '"'})


def catalog(action, issuer, origin, path, expected=0):
    args = [sys.executable, ROOT / "scripts/recovery-catalog.py", action,
            issuer / "issuer-keys.sqlite", origin / "origin.sqlite", path]
    if expected is None:
        result = subprocess.run(list(map(str, args)), cwd=ROOT, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=120)
        require(result.returncode == 1 and result.stdout == b"" and
                result.stderr == b"recovery catalog operation refused\n")
    else:
        run(args, expected=expected)


def main():
    global PHASE
    os.umask(0o077)
    run(["cargo", "build", "--locked", "-p", "freebird-privacy-pass-service",
         "--bin", "freebird-privacy-pass-service"], timeout=300)
    with tempfile.TemporaryDirectory(prefix="freebird-recovery-") as directory:
        root = Path(directory)
        root.chmod(0o700)
        issuer, origin = root / "issuer", root / "origin"
        PHASE = "initialize"
        cli("init-issuer", issuer)
        key_id = query(issuer / "issuer-keys.sqlite", "SELECT key_id FROM keys")[0][0].hex()
        spki = root / "genesis.der"
        cli("export-issuer-spki", issuer, key_id, spki)
        cli("init-origin", origin, spki, key_id)
        metadata_fixture(issuer, origin, spki.read_bytes())
        used = invitation(issuer, root / "used.invite")
        spare = invitation(issuer, root / "spare.invite")
        PHASE = "initial issuance"
        ports = start(issuer, origin)
        token = issue(ports, used, root / "initial-token")
        stop()
        PHASE = "cold snapshot and external catalog"
        snapshot_i, snapshot_o = root / "snapshot-i", root / "snapshot-o"
        shutil.copytree(issuer, snapshot_i, ignore=RUNTIME)
        shutil.copytree(origin, snapshot_o, ignore=RUNTIME)
        require(any(p.stat().st_size for state in (snapshot_i, snapshot_o)
                    for p in state.glob("*.sqlite-wal")))
        external = root / "external"
        external.mkdir(mode=0o700)
        catalog_path = external / "history.json"
        catalog("record", issuer, origin, catalog_path)
        PHASE = "restart redemption"
        ports = start(issuer, origin)
        require(redeem(ports[1], token) == 200)
        require(redeem(ports[1], token) == 401)
        issue(ports, spare, root / "spare-token")
        stop()
        print("PASS cold snapshot; restart redemption 200 then 401; spare consumed")
        # Stage each restore in separate directories to keep live state untouched.
        for case in ("admission", "origin", "issuer-keys", "metadata", "full"):
            PHASE = "restore " + case
            stage_i, stage_o = root / (case + "-i"), root / (case + "-o")
            shutil.copytree(issuer, stage_i, ignore=RUNTIME)
            shutil.copytree(origin, stage_o, ignore=RUNTIME)
            components = {
                "admission": [(snapshot_i, stage_i, ("admission.sqlite", "generation"))],
                "origin": [(snapshot_o, stage_o, ("origin.sqlite", "context"))],
                "issuer-keys": [(snapshot_i, stage_i, ("issuer-keys.sqlite", "issuer-metadata-keys.sqlite"))],
                "metadata": [(snapshot_i, stage_i, ("issuer-metadata-keys.sqlite",))],
                "full": [(snapshot_i, stage_i, None), (snapshot_o, stage_o, None)],
            }[case]
            for source, target, names in components:
                if names is None:
                    shutil.rmtree(target)
                    shutil.copytree(source, target, ignore=RUNTIME)
                else:
                    for name in names:
                        for old in target.glob(name + "*"):
                            old.unlink()
                        for saved in source.glob(name + "*"):
                            shutil.copy2(saved, target / saved.name)
            catalog("check", stage_i, stage_o, catalog_path)
            before_keys = query(stage_o / "origin.sqlite", "SELECT * FROM origin_keys")
            before_high = query(stage_o / "origin.sqlite", "SELECT high_water FROM metadata")
            history = query(stage_i / "issuer-keys.sqlite", "SELECT * FROM keys ORDER BY key_id")
            metadata_history = query(stage_i / "issuer-metadata-keys.sqlite", "SELECT * FROM keys ORDER BY key_id")
            cli("recover-issuer-admission", stage_i)
            recovery_floor = int(time.time())
            cli("recover-origin-context", stage_o)
            require(query(stage_o / "origin.sqlite", "SELECT * FROM origin_keys") == before_keys)
            high = query(stage_o / "origin.sqlite", "SELECT high_water FROM metadata")[0][0]
            require(high >= before_high[0][0] and high >= recovery_floor)
            for table in ("challenges", "spent"):
                require(query(stage_o / "origin.sqlite", f"SELECT count(*) FROM {table}") == [(0,)])
            require(query(stage_i / "issuer-keys.sqlite", "SELECT * FROM keys ORDER BY key_id") == history)
            require(query(stage_i / "issuer-metadata-keys.sqlite", "SELECT * FROM keys ORDER BY key_id") == metadata_history)
            ports = start(stage_i, stage_o)
            valid_request = (root / "initial-token/request.bin").read_bytes()
            require(len(valid_request) == 259)
            for old in (used, spare):
                require(request(ports[0], {
                    "Freebird-Admission": old.read_text().strip(),
                    "Content-Type": "application/private-token-request",
                }, valid_request) == 403)
            require(redeem(ports[1], token) == 401)
            stop()
            ports = start(stage_i, stage_o)
            require(redeem(ports[1], token) == 401)
            stop()
            fresh = invitation(stage_i, root / (case + ".invite"))
            ports = start(stage_i, stage_o)
            new_token = issue(ports, fresh, root / (case + "-token"))
            require(redeem(ports[1], new_token) == 200)
            require(redeem(ports[1], new_token) == 401)
            require(request(ports[0], {
                "Freebird-Admission": fresh.read_text().strip(),
                "Content-Type": "application/private-token-request",
            }, valid_request) == 403)
            stop()
            print("PASS " + case + " restore; catalog first; invalidation; fresh token 200/401")
        PHASE = "stale key history refusal"
        cli("stage-issuer-key", issuer)
        newer = external / "newer.json"
        catalog("record", issuer, origin, newer)
        catalog("check", snapshot_i, snapshot_o, newer, expected=None)
        print("PASS stale issuer key history refused by newer external catalog")
        metadata_fixture(issuer, origin, spki.read_bytes(), second=True)
        newer_metadata = external / "newer-metadata.json"
        catalog("record", issuer, origin, newer_metadata)
        catalog("check", snapshot_i, snapshot_o, newer_metadata, expected=None)
        print("PASS stale metadata issuer key history refused by newer external catalog")
        print("OMITTED wrong/missing context startup and interruption cases; no fault injection")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        detail = str(error) if isinstance(error, RuntimeError) else type(error).__name__
        print(f"FAIL phase={PHASE}; {detail}; diagnostics redacted", file=sys.stderr)
        sys.exit(1)
    finally:
        stop()
