#!/usr/bin/env python3
"""Check that the recovery catalog accepts matching key history and rejects invalid inputs.

The tests use the Python standard library, so they need no extra packages.
"""
import json
from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("recovery-catalog.py")


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.issuer = root / "issuer" / "keys.db"
        self.origin = root / "origin" / "state.db"
        self.exchange = self.issuer.with_name("exchange.sqlite")
        self.catalog = root / "external" / "catalog.json"
        for path in (self.issuer, self.origin, self.catalog):
            path.parent.mkdir()
        for path, issuer in ((self.issuer, True), (self.origin, False)):
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("CREATE TABLE metadata(singleton INTEGER, version INTEGER, high_water INTEGER" +
                           (")" if issuer else ", max_token_lifetime INTEGER)"))
                db.execute("INSERT INTO metadata VALUES(1,?,100" + (")" if issuer else ",0)"),
                           (2 if issuer else 3,))
                db.execute("CREATE TABLE " + ("keys(key_id BLOB, spki BLOB, activation_hour INTEGER, pkcs8 BLOB)"
                           if issuer else "origin_keys(key_id BLOB, spki BLOB, activation_hour INTEGER, retired INTEGER, token_type INTEGER)"))
                for n in (1, 2):
                    db.execute("INSERT INTO " + ("keys" if issuer else "origin_keys") +
                               (" VALUES(?,?,?,?)" if issuer else " VALUES(?,?,?,?,?)"),
                               (bytes([n]) * 32, b"public" + bytes([n]), n, b"PRIVATE-SECRET")
                               if issuer else (bytes([n]) * 32, b"public" + bytes([n]), n, 0, 2))

    def cli(self, action, success=True, catalog=None):
        result = subprocess.run([sys.executable, str(SCRIPT), action, str(self.issuer),
                                 str(self.origin), str(catalog or self.catalog)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0 if success else 1, result.stderr)
        if not success:
            self.assertEqual(result.stderr, "recovery catalog operation refused\n")
        return result

    def mutate(self, path, sql):
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(sql)

    def test_roundtrip_permissions_exclusive_and_no_secrets(self):
        self.cli("record")
        self.assertEqual(self.catalog.stat().st_mode & 0o777, 0o600)
        data = self.catalog.read_text()
        self.assertNotIn("PRIVATE", data)
        self.assertNotIn(str(self.issuer), data)
        self.assertEqual(json.loads(data)["format_version"], 1)
        self.assertNotIn("issuer_exchange", json.loads(data))
        self.cli("check")
        self.cli("record", False)
        self.mutate(self.issuer, "UPDATE metadata SET high_water=0")
        self.cli("check")
        os.chmod(self.catalog, 0o644)
        self.cli("check", False)

    def test_changed_histories(self):
        for path, sql in [
            (self.issuer, "UPDATE keys SET pkcs8=NULL WHERE activation_hour=1"),
            (self.origin, "UPDATE origin_keys SET retired=1 WHERE activation_hour=1"),
            (self.origin, "UPDATE origin_keys SET activation_hour=3 WHERE activation_hour=2"),
            (self.issuer, "DELETE FROM keys WHERE activation_hour=1"),
            (self.origin, "DELETE FROM origin_keys WHERE activation_hour=1"),
        ]:
            with self.subTest(sql=sql):
                self.cli("record")
                self.mutate(path, sql)
                self.cli("check", False)
                self.catalog.unlink()

    def test_outside_directories(self):
        self.cli("record", False, self.issuer.parent / "catalog")
        self.cli("record", False, self.origin.parent / "catalog")
        link = self.catalog.parent / "link"
        link.symlink_to(self.issuer.parent, target_is_directory=True)
        self.cli("record", False, link / "catalog")

    def test_invalid_metadata_and_rows(self):
        for sql in [
            "UPDATE metadata SET version=1",
            "INSERT INTO metadata VALUES(1,2,0)",
            "DELETE FROM metadata",
            "UPDATE keys SET key_id=x'00'",
            "UPDATE keys SET activation_hour=-1",
            "UPDATE keys SET spki='not a blob'",
            "UPDATE keys SET pkcs8='private'",
            "DELETE FROM keys",
        ]:
            with self.subTest(sql=sql):
                with closing(sqlite3.connect(self.issuer)) as db, db:
                    db.execute("SAVEPOINT fixture")
                    db.execute(sql)
                    db.commit()
                self.cli("record", False)
                # Recreate the fixture so that each destructive case starts from intact state.
                self.temp.cleanup()
                self.setUp()

    def test_wal_is_visible(self):
        db = sqlite3.connect(self.issuer)
        self.addCleanup(db.close)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("UPDATE keys SET activation_hour=7 WHERE activation_hour=2")
        db.commit()
        self.cli("record")
        rows = json.loads(self.catalog.read_text())["issuer"]
        self.assertIn(7, [r["activation_hour"] for r in rows])
        self.cli("check")

    def metadata_state(self):
        path = self.issuer.with_name("issuer-metadata-keys.sqlite")
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE metadata(singleton INTEGER, version INTEGER, high_water INTEGER)")
            db.execute("INSERT INTO metadata VALUES(1,55930,100)")
            db.execute("CREATE TABLE keys(key_id BLOB, spki BLOB, activation_hour INTEGER, pkcs8 BLOB)")
            db.execute("INSERT INTO keys VALUES(?,?,1,?)", (b"m" * 32, b"metadata-public", b"PRIVATE"))
        return path

    def test_metadata_catalog_presence_is_checked_in_both_directions(self):
        # A catalog without metadata must reject newly appearing metadata state.
        self.cli("record")
        metadata = self.metadata_state()
        self.cli("check", False)
        self.catalog.unlink()
        self.cli("record")
        self.cli("check")
        self.assertEqual(len(json.loads(self.catalog.read_text())["issuer_metadata"]), 1)
        # Deleting the metadata file cannot silently shrink the restored catalog.
        saved = metadata.read_bytes()
        metadata.unlink()
        self.cli("check", False)
        metadata.write_bytes(saved)
        self.cli("check")
        self.mutate(metadata, "UPDATE metadata SET version=2")
        self.cli("check", False)

    def credit_state(self):
        path = self.issuer.with_name("issuer-credit-keys.sqlite")
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE metadata(singleton INTEGER, version INTEGER, high_water INTEGER)")
            db.execute("INSERT INTO metadata VALUES(1,58797,100)")
            db.execute("CREATE TABLE keys(key_id BLOB, spki BLOB, activation_hour INTEGER, pkcs8 BLOB)")
            db.execute("INSERT INTO keys VALUES(?,?,1,?)", (b"c" * 32, b"credit-public", b"PRIVATE"))
        return path

    def test_credit_catalog_presence_is_checked_in_both_directions(self):
        # A catalog without credit keys must reject newly appearing credit state, and the reverse.
        self.cli("record")
        credit = self.credit_state()
        self.cli("check", False)
        self.catalog.unlink()
        self.cli("record")
        self.cli("check")
        self.assertEqual(len(json.loads(self.catalog.read_text())["issuer_credit"]), 1)
        saved = credit.read_bytes()
        credit.unlink()
        self.cli("check", False)
        credit.write_bytes(saved)
        self.cli("check")
        self.mutate(credit, "UPDATE metadata SET version=2")
        self.cli("check", False)

    def exchange_state(self, bound=True):
        with closing(sqlite3.connect(self.exchange)) as db, db:
            db.executescript("""
                PRAGMA user_version=3;
                CREATE TABLE issuer_identity(singleton INTEGER PRIMARY KEY, name TEXT);
                CREATE TABLE trust_versions(version INTEGER PRIMARY KEY, sources TEXT);
                CREATE TABLE sources(name TEXT PRIMARY KEY);
                CREATE TABLE source_keys(source TEXT, key_id BLOB, retired_at INTEGER,
                                         PRIMARY KEY(source,key_id));
                INSERT INTO sources VALUES('a');
            """)
            if bound:
                db.execute("INSERT INTO issuer_identity VALUES(1,'b.test')")
            db.executemany("INSERT INTO source_keys VALUES('a',?,?)",
                           [(b"\xab" * 32, None), (b"\xcd" * 32, 100)])
            source = {"name": "a", "issuer-name": "a.test", "directory": "https://a.test/d",
                      "rate": 1, "output": "scoped:s", "expires": 3600, "cutoff": None,
                      "notice-hours": 2, "active": True, "token-keys": ["ab" * 32]}
            db.execute("INSERT INTO trust_versions VALUES(1,?)", (json.dumps([source]),))

    def append_exchange(self, db):
        source = json.loads(db.execute("SELECT sources FROM trust_versions WHERE version=1")
                            .fetchone()[0])[0]
        source.update(active=False, **{"token-keys": []})
        db.execute("INSERT INTO trust_versions VALUES(2,?)", (json.dumps([source]),))

    def test_exchange_catalog_matches_and_refuses_rollback_and_fork(self):
        self.cli("record")
        self.exchange_state()
        self.cli("check", False)
        self.catalog.unlink()
        self.cli("record")
        self.cli("check")
        # Match exchange/trust.rs's canonical vector, independently of the script encoder.
        head = hashlib.sha256(
            b"freebird-exchange-sources-v1\0\0\x06b.test"
            b"\0\0\0\0\0\0\0\x01\0\0\0\x01"
            b"\0\x01a\0\x06a.test\0\x10https://a.test/d\0\x01\0\x08scoped:s"
            b"\x01\0\0\0\0\0\0\x0e\x10\0\x01\0\x02\x01\0\0\0\x01" + b"\xab" * 32
        ).hexdigest()
        self.assertEqual(json.loads(self.catalog.read_text())["issuer_exchange"], {
            "issuer_name": "b.test", "head": head, "version_count": 1,
            "sources": {"a": {"non_retired": ["ab" * 32], "retired": ["cd" * 32]}},
        })

        self.mutate(self.exchange, "UPDATE source_keys SET retired_at=NULL WHERE retired_at=100")
        self.cli("check", False)
        self.mutate(self.exchange, "UPDATE source_keys SET retired_at=100 WHERE key_id=x'" +
                    "cd" * 32 + "'")
        older = self.exchange.read_bytes()
        with closing(sqlite3.connect(self.exchange)) as db, db:
            self.append_exchange(db)
            db.execute("UPDATE source_keys SET retired_at=101 WHERE retired_at IS NULL")
        self.cli("check")  # strict extension and a forward key retirement

        self.mutate(self.exchange, "DELETE FROM source_keys WHERE retired_at=100")
        self.cli("check", False)  # the prefix alone cannot protect unpublished retired IDs
        self.mutate(self.exchange, "INSERT INTO source_keys VALUES('a',x'" + "cd" * 32 + "',100)")
        self.cli("check")
        self.mutate(self.exchange, "UPDATE issuer_identity SET name='another.test'")
        self.cli("check", False)
        self.mutate(self.exchange, "UPDATE issuer_identity SET name='b.test'")
        self.mutate(self.exchange, "UPDATE trust_versions SET sources='[]' WHERE version=1")
        self.cli("check", False)  # longer, but a fork
        self.exchange.write_bytes(older)
        self.cli("check")
        with closing(sqlite3.connect(self.exchange)) as db, db:
            self.append_exchange(db)
        self.catalog.unlink()
        self.cli("record")
        self.exchange.write_bytes(older)
        self.cli("check", False)  # genuine prefix, but stale
        self.exchange.unlink()
        self.cli("check", False)

    def test_exchange_catalog_accepts_first_binding_but_not_a_different_offline_prefix(self):
        self.exchange_state(bound=False)
        self.cli("record")
        self.cli("check")
        self.assertIsNone(json.loads(self.catalog.read_text())["issuer_exchange"]["issuer_name"])
        self.mutate(self.exchange, "INSERT INTO issuer_identity VALUES(1,'b.test')")
        self.cli("check")
        with closing(sqlite3.connect(self.exchange)) as db, db:
            self.append_exchange(db)
        self.cli("check")
        self.mutate(self.exchange, "UPDATE trust_versions SET sources='[]' WHERE version=1")
        self.cli("check", False)

    def test_origin_metadata_rows_are_checked_in_both_directions(self):
        self.cli("record")
        with closing(sqlite3.connect(self.origin)) as db, db:
            db.execute("INSERT INTO origin_keys VALUES(?,?,1,0,55930)",
                       (b"m" * 32, b"metadata-public"))
        self.cli("check", False)

        self.catalog.unlink()
        self.cli("record")
        self.cli("check")
        rows = json.loads(self.catalog.read_text())["origin"]
        self.assertTrue(any(row["token_type"] == 55930 for row in rows))
        self.mutate(self.origin, "DELETE FROM origin_keys WHERE token_type=55930")
        self.cli("check", False)

    def test_origin_lifetime_is_part_of_the_catalog(self):
        self.cli("record")
        self.assertEqual(json.loads(self.catalog.read_text())["origin_max_token_lifetime"], 0)
        self.mutate(self.origin, "UPDATE metadata SET max_token_lifetime=172800")
        self.cli("check", False)


if __name__ == "__main__":
    unittest.main()
