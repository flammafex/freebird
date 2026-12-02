#!/usr/bin/env python3
"""Record and check key and exchange trust history for a stopped, single-host restore.

Run `recovery-catalog.py {record,check} ISSUER_STATE ORIGIN_STATE CATALOG`.
Pass the SQLite database files as the two state arguments.

Keep the latest catalog outside all snapshot restore paths because restoring
an older catalog with the matching state defeats the rollback check.
After the check passes, invalidate the restore context before restarting.

The tool leaves state unchanged. It does not compare
the high-water value, context, or generation.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys


MAX_HOUR = ((1 << 63) - 1 - 300) // 3600


def require(condition):
    if not condition:
        raise ValueError("invalid recovery input")


def integer(value, maximum=(1 << 63) - 1):
    require(type(value) is int and 0 <= value <= maximum)


def blob(value, length=None):
    require(type(value) is bytes)
    require(len(value) == length if length is not None else 0 < len(value) <= 65536)


def history(path, issuer, version_expected=None):
    # Use `mode=ro` so that committed changes in the write-ahead log stay visible.
    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    try:
        connection.execute("BEGIN")
        require(connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
        metadata = connection.execute(
            "SELECT singleton, version, high_water FROM metadata"
        ).fetchall()
        require(len(metadata) == 1)
        singleton, version, high_water = metadata[0]
        require(type(singleton) is int and singleton == 1)
        require(type(version) is int and version == (version_expected if version_expected is not None else (2 if issuer else 3)))
        integer(high_water)
        query = ("SELECT key_id, spki, activation_hour, "
                 "typeof(pkcs8), length(pkcs8) FROM keys" if issuer else
                  "SELECT key_id, spki, activation_hour, retired, token_type FROM origin_keys")
        rows = connection.execute(query).fetchall()
        require(bool(rows))
        result, ids, hours = [], set(), set()
        for row in rows:
            key_id, spki, hour = row[:3]
            blob(key_id, 32)
            blob(spki)
            require(key_id not in ids)
            ids.add(key_id)
            if hour is not None:
                integer(hour, MAX_HOUR)
                series_hour = hour if issuer else (row[4], hour)
                require(series_hour not in hours)
                hours.add(series_hour)
            entry = dict(key_id=key_id.hex(),
                         spki_sha256=hashlib.sha256(spki).hexdigest(),
                         activation_hour=hour)
            if issuer:
                kind, size = row[3:]
                require(kind == "null" or
                        (kind == "blob" and type(size) is int and 0 < size <= 65536))
                require(kind != "null" or hour is not None)
                entry["has_private"] = kind != "null"
            else:
                require(type(row[4]) is int and row[4] in (2, 55930))
                entry["token_type"] = row[4]
                require(hour is not None)
                require(type(row[3]) is int and row[3] in (0, 1))
                entry["retired"] = bool(row[3])
            result.append(entry)
        require(sum(r["activation_hour"] is None for r in result) <= 1)
        return sorted(result, key=lambda row: row["key_id"])
    finally:
        connection.close()


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def source_name(name):
    return type(name) is str and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", name)


def key_ids(values):
    require(type(values) is list)
    require(all(type(key) is str and re.fullmatch(r"[0-9a-f]{64}", key) for key in values))
    require(values == sorted(set(values)))
    return set(values)


def trust_text(text):
    require(type(text) is str)
    raw = text.encode("ascii")
    return len(raw).to_bytes(2, "big") + raw


def trust_entry(version, sources):
    # Keep the byte encoding identical to exchange/trust.rs::entry_bytes.
    require(type(sources) is list)
    entry = bytearray(version.to_bytes(8, "big") + len(sources).to_bytes(4, "big"))
    previous = ""
    for source in sources:
        require(type(source) is dict and
                set(source) == {"name", "issuer-name", "directory", "rate", "output",
                                "expires", "cutoff", "notice-hours", "active", "token-keys"})
        name = source["name"]
        require(source_name(name) and name > previous)
        previous = name
        for field in ("name", "issuer-name", "directory"):
            entry.extend(trust_text(source[field]))
        rate = source["rate"]
        integer(rate, 64)
        require(rate >= 1)
        entry.extend(rate.to_bytes(2, "big"))
        entry.extend(trust_text(source["output"]))
        for field in ("expires", "cutoff", "notice-hours"):
            value = source[field]
            notice = field == "notice-hours"
            if value == ("default" if notice else None):
                entry.append(0)
            else:
                integer(value, 720 if notice else (1 << 63) - 1)
                entry.append(1)
                entry.extend(value.to_bytes(2 if notice else 8, "big"))
        active, keys = source["active"], source["token-keys"]
        key_ids(keys)
        require(type(active) is bool and (active or not keys))
        entry.append(active)
        entry.extend(len(keys).to_bytes(4, "big"))
        for key in keys:
            entry.extend(bytes.fromhex(key))
    return entry


def exchange_history(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None, [], []
    require(stat.S_ISREG(info.st_mode))
    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    try:
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("BEGIN")
        require(connection.execute("PRAGMA user_version").fetchone() == (3,))
        require(connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
        require(connection.execute("PRAGMA foreign_key_check").fetchone() is None)
        identity = connection.execute("SELECT singleton,name FROM issuer_identity").fetchall()
        name = None
        if identity:
            [(singleton, name)] = identity
            require(singleton == 1 and type(name) is str and
                    re.fullmatch(r"[A-Za-z0-9._:\[\]-]{1,65535}", name))
        domain = b"freebird-exchange-sources-v1\0"
        head, offline_head = domain + trust_text(name or ""), domain + trust_text("")
        heads, offline_heads = [None], [None]
        for version, snapshot in connection.execute(
                "SELECT version,sources FROM trust_versions ORDER BY version"):
            require(type(version) is int and version == len(heads))
            entry = trust_entry(version, json.loads(snapshot, object_pairs_hook=no_duplicates))
            head = hashlib.sha256(head + entry).digest()
            offline_head = hashlib.sha256(offline_head + entry).digest()
            heads.append(head.hex())
            offline_heads.append(offline_head.hex())

        sources = {}
        for source, key, retired in connection.execute(
                "SELECT s.name,k.key_id,k.retired_at IS NOT NULL FROM sources s "
                "LEFT JOIN source_keys k ON s.name=k.source ORDER BY s.name,k.key_id"):
            require(source_name(source) and type(retired) is int and retired in (0, 1))
            keys = sources.setdefault(source, dict(non_retired=[], retired=[]))
            if key is not None:
                blob(key, 32)
                keys["retired" if retired else "non_retired"].append(key.hex())
        return (dict(issuer_name=name, version_count=len(heads) - 1, head=heads[-1],
                     sources=sources), heads, offline_heads)
    finally:
        connection.close()


def check_exchange(recorded, restored, heads, offline_heads):
    require(type(recorded) is dict and set(recorded) == set(restored))
    count = recorded["version_count"]
    integer(count, restored["version_count"])
    name = recorded["issuer_name"]
    require(name is None or name == restored["issuer_name"])
    # Before the first serve there is no public Issuer identity. It can be bound once,
    # provided the previously cataloged (provisional) prefix still matches.
    require(recorded["head"] == (offline_heads if name is None else heads)[count])
    prior_sources, sources = recorded["sources"], restored["sources"]
    require(type(prior_sources) is dict)
    if count == restored["version_count"]:
        require(prior_sources == sources)
    else:
        for name, keys in prior_sources.items():
            require(name in sources and type(keys) is dict and set(keys) == {"non_retired", "retired"})
            live, retired = key_ids(keys["non_retired"]), key_ids(keys["retired"])
            require(not live & retired)
            now = sources[name]
            require(retired <= set(now["retired"]) and
                    live <= set(now["non_retired"]) | set(now["retired"]))


def run(action, issuer, origin, catalog):
    require(action in ("record", "check"))
    issuer, origin = Path(issuer).resolve(strict=True), Path(origin).resolve(strict=True)
    catalog = Path(catalog).resolve()
    require(issuer.is_file() and origin.is_file() and issuer != origin)
    for state in (issuer, origin):
        require(not catalog.is_relative_to(state.parent))
    expected = dict(format_version=1, issuer=history(issuer, True),
                    origin=history(origin, False))
    with sqlite3.connect(origin.as_uri() + "?mode=ro", uri=True) as connection:
        lifetime = connection.execute(
            "SELECT max_token_lifetime FROM metadata WHERE singleton=1").fetchone()[0]
    integer(lifetime)
    expected["origin_max_token_lifetime"] = lifetime
    metadata = issuer.with_name("issuer-metadata-keys.sqlite")
    if metadata.exists():
        expected["issuer_metadata"] = history(metadata, True, 55930)
    credit = issuer.with_name("issuer-credit-keys.sqlite")
    if credit.exists():
        expected["issuer_credit"] = history(credit, True, 58797)
    exchange, heads, offline_heads = exchange_history(issuer.with_name("exchange.sqlite"))
    if action == "record":
        if exchange is not None:
            expected["issuer_exchange"] = exchange
        data = (json.dumps(expected, sort_keys=True, indent=2) + "\n").encode()
        fd = os.open(catalog, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
    else:
        with catalog.open("rb") as source:
            info = os.fstat(source.fileno())
            require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600)
            data = source.read(16 * 1024 * 1024 + 1)
        require(len(data) <= 16 * 1024 * 1024)
        actual = json.loads(data, object_pairs_hook=no_duplicates)
        require(type(actual) is dict and ("issuer_exchange" in actual) == (exchange is not None))
        if exchange is not None:
            check_exchange(actual.pop("issuer_exchange"), exchange, heads, offline_heads)
        # Compare canonical JSON to distinguish `true` from `1`, which compare equal in Python.
        require(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True))


def main():
    try:
        require(len(sys.argv) == 5)
        run(*sys.argv[1:])
    except Exception:
        print("recovery catalog operation refused", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
