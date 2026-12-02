//! Source keys, replay protection, and per-source UTC-day exchange caps.
use crate::{
    app_admission::{valid_name, MAX_DAILY_CAP},
    config::{loopback, PublicName},
    follow::{self, Announced, Follower},
    fsutil::{lock_exclusive, random_secret, require_plain_schema, sync_dir},
};
use anyhow::{ensure, Result};
use freebird_common::privacy_pass::{Token, TOKEN_TYPE};
use freebird_crypto::privacy_pass::PublicKey;
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use std::{
    fs::{self, File, OpenOptions},
    io::ErrorKind,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{Mutex, MutexGuard},
    time::Duration,
};

const DB: &str = "exchange.sqlite";
const LOCK: &str = "exchange.sqlite.lock";
const VERSION: i64 = 1;
const DAY: i64 = 86_400;
pub const MAX_CA_BYTES: usize = 8 * 1024;
const MAX_URL_BYTES: usize = 2048;
pub const MAX_RATE: usize = 64;

const SOURCES: &str = "CREATE TABLE sources (
    name TEXT PRIMARY KEY NOT NULL CHECK(length(name) BETWEEN 1 AND 64 AND instr(name,char(0))=0 AND name GLOB '[a-z0-9]*' AND name NOT GLOB '*[^a-z0-9-]*'),
    issuer_name TEXT NOT NULL CHECK(length(issuer_name) BETWEEN 1 AND 259 AND instr(issuer_name,char(0))=0 AND issuer_name NOT GLOB '*[^a-z0-9.:-]*'),
    directory_url TEXT NOT NULL CHECK(length(directory_url) BETWEEN 1 AND 2048 AND instr(directory_url,char(0))=0 AND (directory_url GLOB 'https://*' OR directory_url GLOB 'http://*')),
    ca_pem BLOB CHECK(length(ca_pem) BETWEEN 1 AND 8192),
    daily_cap INTEGER NOT NULL CHECK(daily_cap BETWEEN 1 AND 100000),
    rate INTEGER NOT NULL CHECK(rate BETWEEN 1 AND 64),
    output TEXT NOT NULL CHECK(output='ordinary'),
    epoch BLOB NOT NULL CHECK(length(epoch)=32),
    active INTEGER NOT NULL CHECK(active IN (0,1))
) STRICT";
const KEYS: &str = "CREATE TABLE source_keys (
    source TEXT NOT NULL REFERENCES sources(name),
    key_id BLOB NOT NULL CHECK(length(key_id)=32),
    spki BLOB NOT NULL CHECK(length(spki) BETWEEN 1 AND 1024),
    starts_at INTEGER NOT NULL CHECK(starts_at>=0),
    start_evidence TEXT NOT NULL CHECK(start_evidence='first-seen'),
    installed_at INTEGER NOT NULL CHECK(installed_at>=starts_at),
    retired_at INTEGER CHECK(retired_at>=installed_at),
    PRIMARY KEY(source,key_id)
) STRICT";
const KEY_INDEX: &str =
    "CREATE INDEX source_key_lookup ON source_keys(key_id) WHERE retired_at IS NULL";
const SPENDS: &str = "CREATE TABLE spends (
    key_id BLOB NOT NULL CHECK(length(key_id)=32),
    challenge_digest BLOB NOT NULL CHECK(length(challenge_digest)=32),
    nonce BLOB NOT NULL CHECK(length(nonce)=32),
    source TEXT NOT NULL,
    spent_at INTEGER NOT NULL CHECK(spent_at>=0),
    FOREIGN KEY(source,key_id) REFERENCES source_keys(source,key_id),
    PRIMARY KEY(key_id,challenge_digest,nonce)
) STRICT";
const USAGE: &str = "CREATE TABLE usage (
    source TEXT NOT NULL REFERENCES sources(name),
    day INTEGER NOT NULL CHECK(day>=0),
    used INTEGER NOT NULL CHECK(used BETWEEN 1 AND 100000),
    PRIMARY KEY(source,day)
) STRICT";
const SCHEMA: [(&str, &str); 5] = [
    ("sources", SOURCES),
    ("source_keys", KEYS),
    ("source_key_lookup", KEY_INDEX),
    ("spends", SPENDS),
    ("usage", USAGE),
];

pub struct Exchange {
    db: Mutex<Connection>,
    _lock: File,
    #[cfg(test)]
    checkpoint: Mutex<Option<std::path::PathBuf>>,
}

pub struct SourceSettings {
    pub name: String,
    pub issuer_name: String,
    pub directory_url: String,
    pub ca_pem: Option<Vec<u8>>,
    pub cap: i64,
    pub rate: usize,
}

pub struct SourceRow {
    pub name: String,
    pub issuer_name: String,
    pub cap: i64,
    pub used: i64,
    pub rate: usize,
    pub active: bool,
}

pub(crate) struct SourceKey {
    pub name: String,
    pub issuer_name: String,
    pub epoch: [u8; 32],
    pub rate: usize,
    pub public: PublicKey,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Spend {
    Accepted,
    Forbidden,
    Rate,
    Capped { retry_after: i64 },
}

pub fn valid_cap(cap: i64) -> bool {
    (1..=MAX_DAILY_CAP).contains(&cap)
}

pub fn valid_rate(rate: usize) -> bool {
    (1..=MAX_RATE).contains(&rate)
}

fn valid_directory_url(text: &str) -> bool {
    if text.len() > MAX_URL_BYTES || !text.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return false;
    }
    let Some((scheme, rest)) = text.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(text) else {
        return false;
    };
    url.has_host()
        && url.fragment().is_none()
        && match scheme {
            "https" => true,
            "http" => loopback(authority).is_ok(),
            _ => false,
        }
}

impl SourceSettings {
    pub fn valid(&self) -> bool {
        valid_name(&self.name)
            && PublicName::parse(&self.issuer_name).is_ok()
            && valid_directory_url(&self.directory_url)
            && valid_cap(self.cap)
            && valid_rate(self.rate)
            && self.ca_pem.as_ref().is_none_or(|pem| {
                !pem.is_empty()
                    && pem.len() <= MAX_CA_BYTES
                    && self.directory_url.starts_with("https://")
                    // The rustls-backed from_pem constructor alone accepts arbitrary bytes.
                    // Require one certificate and let the actual follower TLS client check it.
                    && reqwest::Certificate::from_pem_bundle(pem).is_ok_and(|certs| certs.len() == 1)
                    && Follower::new(&self.directory_url, &self.issuer_name, 0, Some(pem), None).is_ok()
            })
    }

    /// Used by the operator's CLI only; the receiving Issuer does not fetch during phase 1a.
    pub async fn fetch_key(&self) -> Result<Announced> {
        ensure!(self.valid(), "invalid exchange source");
        let client = Follower::new(
            &self.directory_url,
            &self.issuer_name,
            0,
            self.ca_pem.as_deref(),
            None,
        )?;
        let body = client.fetch().await?;
        let now = crate::app_admission::now_seconds().ok_or_else(|| anyhow::anyhow!("no clock"))?;
        // As with the Origin follower, use the first eligible entry in directory order.
        follow::parse_directory(&body, &self.issuer_name)?
            .into_iter()
            .find(|key| {
                key.token_type == TOKEN_TYPE && key.not_before.is_none_or(|at| at <= now as u64)
            })
            .ok_or_else(|| anyhow::anyhow!("directory has no current type-2 key"))
    }
}

pub fn enabled(dir: &Path) -> Result<bool> {
    match fs::symlink_metadata(dir.join(DB)) {
        Ok(metadata) => {
            ensure!(metadata.is_file(), "invalid exchange database");
            Ok(true)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn configure(db: &Connection, initialize: bool) -> Result<()> {
    db.busy_timeout(Duration::ZERO)?;
    let query = if initialize {
        "PRAGMA journal_mode=WAL"
    } else {
        "PRAGMA journal_mode"
    };
    let mode: String = db.query_row(query, [], |r| r.get(0))?;
    ensure!(mode.eq_ignore_ascii_case("wal"), "exchange WAL unavailable");
    db.pragma_update(None, "synchronous", "FULL")?;
    db.pragma_update(None, "foreign_keys", "ON")?;
    let sync: i64 = db.pragma_query_value(None, "synchronous", |r| r.get(0))?;
    let fk: i64 = db.pragma_query_value(None, "foreign_keys", |r| r.get(0))?;
    ensure!(sync == 2 && fk == 1, "exchange durability unavailable");
    Ok(())
}

fn validate_schema(db: &Connection) -> Result<()> {
    let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let count: i64 = db.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE sql IS NOT NULL",
        [],
        |r| r.get(0),
    )?;
    ensure!(
        version == VERSION && count == SCHEMA.len() as i64,
        "invalid exchange schema"
    );
    for (name, expected) in SCHEMA {
        let found: String =
            db.query_row("SELECT sql FROM sqlite_schema WHERE name=?1", [name], |r| {
                r.get(0)
            })?;
        ensure!(found == expected, "invalid exchange schema");
    }
    let integrity: String = db.pragma_query_value(None, "integrity_check", |r| r.get(0))?;
    let mut fk = db.prepare("PRAGMA foreign_key_check")?;
    ensure!(
        integrity == "ok" && !fk.exists([])?,
        "invalid exchange database"
    );
    Ok(())
}

fn lock(dir: &Path) -> Result<File> {
    lock_exclusive(&dir.join(LOCK), "exchange state already owned")
}

fn begin(db: &mut Connection) -> Result<Transaction<'_>> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_plain_schema(&tx)?;
    Ok(tx)
}

/// Creates only a new store and holds its exclusive advisory lock throughout initialization.
pub fn initialize(dir: &Path) -> Result<()> {
    let _lock = lock(dir)?;
    let path = dir.join(DB);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?
        .sync_all()?;
    sync_dir(dir)?;
    let mut db = Connection::open(&path)?;
    configure(&db, true)?;
    let tx = begin(&mut db)?;
    for (_, sql) in SCHEMA {
        tx.execute_batch(sql)?;
    }
    tx.pragma_update(None, "user_version", VERSION)?;
    tx.commit()?;
    db.close().map_err(|(_, error)| error)?;
    sync_dir(dir)
}

fn checked_key(spki: &[u8], key_id: &[u8]) -> Result<PublicKey> {
    let public = PublicKey::from_spki(spki)?;
    ensure!(public.key_id() == key_id, "invalid exchange key");
    Ok(public)
}

type KeyRow = (String, String, [u8; 32], usize, Vec<u8>, [u8; 32]);

fn source_key(row: &rusqlite::Row<'_>) -> rusqlite::Result<KeyRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        usize::from(row.get::<_, u8>(3)?),
        row.get(4)?,
        row.get(5)?,
    ))
}

fn decode_key((name, issuer_name, epoch, rate, spki, key_id): KeyRow) -> Result<SourceKey> {
    Ok(SourceKey {
        name,
        issuer_name,
        epoch,
        rate,
        public: checked_key(&spki, &key_id)?,
    })
}

impl Exchange {
    pub fn open(dir: &Path) -> Result<Self> {
        let lock = lock(dir)?;
        let path = dir.join(DB);
        ensure!(
            enabled(dir)? && fs::metadata(&path)?.permissions().mode() & 0o777 == 0o600,
            "invalid exchange database"
        );
        let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure(&db, false)?;
        let tx = begin(&mut db)?;
        validate_schema(&tx)?;
        {
            let mut statement = tx.prepare(
                "SELECT name,issuer_name,directory_url,ca_pem,daily_cap,rate FROM sources",
            )?;
            let mut rows = statement.query([])?;
            while let Some(r) = rows.next()? {
                let settings = SourceSettings {
                    name: r.get(0)?,
                    issuer_name: r.get(1)?,
                    directory_url: r.get(2)?,
                    ca_pem: r.get(3)?,
                    cap: r.get(4)?,
                    rate: usize::from(r.get::<_, u8>(5)?),
                };
                ensure!(settings.valid(), "invalid exchange source");
            }
            let mut statement = tx.prepare("SELECT spki,key_id FROM source_keys")?;
            let mut rows = statement.query([])?;
            while let Some(r) = rows.next()? {
                let spki: Vec<u8> = r.get(0)?;
                let id: [u8; 32] = r.get(1)?;
                checked_key(&spki, &id)?;
            }
        }
        tx.commit()?;
        Ok(Self {
            db: Mutex::new(db),
            _lock: lock,
            #[cfg(test)]
            checkpoint: Mutex::new(None),
        })
    }

    fn db(&self) -> Result<MutexGuard<'_, Connection>> {
        self.db
            .lock()
            .map_err(|_| anyhow::anyhow!("exchange store poisoned"))
    }

    /// Reactivation changes the epoch without resetting the day's usage or deleting spends.
    pub fn add(&self, source: &SourceSettings, spki: &[u8], now: i64) -> Result<Option<[u8; 32]>> {
        if !source.valid() || now < 0 {
            return Ok(None);
        }
        let id = PublicKey::from_spki(spki)?.key_id();
        let epoch = random_secret()?;
        let mut db = self.db()?;
        let tx = begin(&mut db)?;
        let changed = tx.execute(
            "INSERT INTO sources(name,issuer_name,directory_url,ca_pem,daily_cap,rate,output,epoch,active)
             VALUES(?1,?2,?3,?4,?5,?6,'ordinary',?7,1)
             ON CONFLICT(name) DO UPDATE SET issuer_name=excluded.issuer_name,
             directory_url=excluded.directory_url,ca_pem=excluded.ca_pem,daily_cap=excluded.daily_cap,
             rate=excluded.rate,epoch=excluded.epoch,active=1 WHERE sources.active=0",
            params![source.name, source.issuer_name, source.directory_url, source.ca_pem, source.cap, source.rate as u8, epoch],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        tx.execute(
            "UPDATE source_keys SET retired_at=MAX(installed_at,?3)
             WHERE source=?1 AND key_id<>?2 AND retired_at IS NULL",
            params![source.name, id, now],
        )?;
        tx.execute(
            "INSERT INTO source_keys(source,key_id,spki,starts_at,start_evidence,installed_at,retired_at)
             VALUES(?1,?2,?3,?4,'first-seen',?4,NULL)
             ON CONFLICT(source,key_id) DO UPDATE SET retired_at=NULL",
            params![source.name, id, spki, now],
        )?;
        tx.commit()?;
        Ok(Some(id))
    }

    pub fn set(&self, name: &str, cap: Option<i64>, rate: Option<usize>) -> Result<bool> {
        if !valid_name(name)
            || (cap.is_none() && rate.is_none())
            || cap.is_some_and(|v| !valid_cap(v))
            || rate.is_some_and(|v| !valid_rate(v))
        {
            return Ok(false);
        }
        let mut db = self.db()?;
        let tx = begin(&mut db)?;
        let changed = tx.execute(
            "UPDATE sources SET daily_cap=COALESCE(?2,daily_cap),rate=COALESCE(?3,rate) WHERE name=?1",
            params![name, cap, rate.map(|rate| rate as u8)],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    pub fn remove(&self, name: &str) -> Result<bool> {
        let mut db = self.db()?;
        let tx = begin(&mut db)?;
        let changed = tx.execute("UPDATE sources SET active=0 WHERE name=?1", [name])?;
        tx.commit()?;
        Ok(changed == 1)
    }

    pub fn list(&self, now: i64) -> Result<Vec<SourceRow>> {
        let db = self.db()?;
        require_plain_schema(&db)?;
        let mut statement = db.prepare(
            "SELECT s.name,s.issuer_name,s.daily_cap,COALESCE(u.used,0),s.rate,s.active
             FROM sources s LEFT JOIN usage u ON u.source=s.name AND u.day=?1 ORDER BY s.name",
        )?;
        let rows = statement.query_map([now.div_euclid(DAY)], |r| {
            Ok(SourceRow {
                name: r.get(0)?,
                issuer_name: r.get(1)?,
                cap: r.get(2)?,
                used: r.get(3)?,
                rate: usize::from(r.get::<_, u8>(4)?),
                active: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn current(&self, name: &str, now: i64) -> Result<Option<SourceKey>> {
        if !valid_name(name) {
            return Ok(None);
        }
        let db = self.db()?;
        require_plain_schema(&db)?;
        db.query_row(
            "SELECT s.name,s.issuer_name,s.epoch,s.rate,k.spki,k.key_id
             FROM sources s JOIN source_keys k ON k.source=s.name
             WHERE s.name=?1 AND s.active=1 AND k.retired_at IS NULL AND k.starts_at<=?2
             ORDER BY k.starts_at DESC,k.installed_at DESC,k.key_id LIMIT 1",
            params![name, now],
            source_key,
        )
        .optional()?
        .map(decode_key)
        .transpose()
    }

    pub(crate) fn sources_for_key(&self, id: &[u8; 32], now: i64) -> Result<Vec<SourceKey>> {
        let db = self.db()?;
        require_plain_schema(&db)?;
        let mut statement = db.prepare(
            "SELECT s.name,s.issuer_name,s.epoch,s.rate,k.spki,k.key_id
             FROM source_keys k JOIN sources s ON k.source=s.name
             WHERE k.key_id=?1 AND s.active=1 AND k.retired_at IS NULL AND k.starts_at<=?2",
        )?;
        let rows = statement.query_map(params![id, now], source_key)?;
        rows.map(|row| decode_key(row?)).collect()
    }

    pub(crate) fn spend(
        &self,
        source: &SourceKey,
        token: &Token,
        count: usize,
        now: i64,
    ) -> Result<Spend> {
        let mut db = self.db()?;
        let tx = begin(&mut db)?;
        // A source can change while signature verification runs. Re-check the precise epoch,
        // key and current rate in the transaction that will make the spend durable.
        let policy: Option<(i64, u8)> = tx
            .query_row(
                "SELECT s.daily_cap,s.rate FROM sources s JOIN source_keys k ON k.source=s.name
             WHERE s.name=?1 AND s.active=1 AND s.epoch=?2 AND k.key_id=?3
             AND k.retired_at IS NULL AND k.starts_at<=?4",
                params![source.name, source.epoch, token.token_key_id, now],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((cap, rate)) = policy else {
            return Ok(Spend::Forbidden);
        };
        if count == 0 || count > usize::from(rate) {
            return Ok(Spend::Rate);
        }
        let day = now.div_euclid(DAY);
        let used: i64 = tx
            .query_row(
                "SELECT used FROM usage WHERE source=?1 AND day=?2",
                params![source.name, day],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        if used >= cap {
            return Ok(Spend::Capped {
                retry_after: DAY - now.rem_euclid(DAY),
            });
        }
        let changed = tx.execute(
            "INSERT INTO spends(key_id,challenge_digest,nonce,source,spent_at)
             VALUES(?1,?2,?3,?4,?5) ON CONFLICT(key_id,challenge_digest,nonce) DO NOTHING",
            params![
                token.token_key_id,
                token.challenge_digest,
                token.nonce,
                source.name,
                now
            ],
        )?;
        if changed == 0 {
            return Ok(Spend::Forbidden);
        }
        tx.execute(
            "INSERT INTO usage(source,day,used) VALUES(?1,?2,1)
             ON CONFLICT(source,day) DO UPDATE SET used=used+1",
            params![source.name, day],
        )?;
        #[cfg(test)]
        self.before_commit();
        tx.commit()?;
        Ok(Spend::Accepted)
    }

    #[cfg(test)]
    pub(crate) fn fail_commit(&self, fail: bool) {
        self.db()
            .unwrap()
            .commit_hook(fail.then_some(|| true))
            .unwrap();
    }

    #[cfg(test)]
    pub(crate) fn pause_before_commit(&self, path: std::path::PathBuf) {
        *self.checkpoint.lock().unwrap() = Some(path);
    }

    #[cfg(test)]
    fn before_commit(&self) {
        if let Some(path) = self.checkpoint.lock().unwrap().as_ref() {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap()
                .sync_all()
                .unwrap();
            loop {
                std::thread::park();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn spend_count(&self) -> i64 {
        self.db()
            .unwrap()
            .query_row("SELECT count(*) FROM spends", [], |r| r.get(0))
            .unwrap()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use freebird_crypto::privacy_pass::SecretKey;
    use std::sync::OnceLock;

    pub(crate) fn secret() -> &'static SecretKey {
        static KEY: OnceLock<SecretKey> = OnceLock::new();
        KEY.get_or_init(|| SecretKey::generate().unwrap())
    }

    pub(crate) fn settings(cap: i64, rate: usize) -> SourceSettings {
        SourceSettings {
            name: "alpha".into(),
            issuer_name: "source.test".into(),
            directory_url: "https://source.test/directory".into(),
            cap,
            rate,
            ca_pem: None,
        }
    }

    #[test]
    fn schema_integrity_lock_and_fresh_initialization() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        assert!(!enabled(path).unwrap());
        assert!(Exchange::open(path).is_err());
        initialize(path).unwrap();
        assert!(enabled(path).unwrap());
        assert!(initialize(path).is_err());
        let store = Exchange::open(path).unwrap();
        assert!(Exchange::open(path).is_err());
        let db = store.db().unwrap();
        let insert = "INSERT INTO sources VALUES(?1,'source.test','https://source.test/directory',NULL,?2,?3,'ordinary',?4,1)";
        for (name, cap, rate, epoch) in [
            ("-alpha", 1, 1, 32),
            ("a\0b", 1, 1, 32),
            ("Alpha", 1, 1, 32),
            ("alpha", 0, 1, 32),
            ("alpha", 100_001, 1, 32),
            ("alpha", 1, 0, 32),
            ("alpha", 1, 65, 32),
            ("alpha", 1, 1, 31),
        ] {
            assert!(db
                .execute(insert, params![name, cap, rate, vec![0u8; epoch]])
                .is_err());
        }
        assert!(db
            .execute(insert, params!["alpha", 1.5, 1, [0u8; 32]])
            .is_err());
        assert!(db
            .execute("INSERT INTO usage VALUES('unknown',0,1)", [])
            .is_err());
        db.execute_batch("PRAGMA user_version=2").unwrap();
        drop(db);
        drop(store);
        assert!(Exchange::open(path).is_err());
        let db = Connection::open(path.join(DB)).unwrap();
        db.execute_batch("PRAGMA user_version=1; CREATE VIEW unexpected AS SELECT * FROM sources")
            .unwrap();
        assert!(Exchange::open(path).is_err());
        db.execute_batch("DROP VIEW unexpected").unwrap();
        let _tx = db.unchecked_transaction().unwrap();
        db.execute("INSERT INTO sources VALUES('alpha','source.test','https://source.test/directory',NULL,1,1,'ordinary',zeroblob(32),1)", []).unwrap();
        assert!(
            Exchange::open(path).is_err(),
            "external writer holds the SQLite lock"
        );
    }

    #[test]
    fn validates_source_policy_and_transport() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let mut source = settings(1, 1);
        for valid in [
            "https://source.test/directory",
            "http://127.0.0.1:8080/directory",
            "http://[::1]:8080/directory",
        ] {
            source.directory_url = valid.to_owned();
            assert!(source.valid());
        }
        for invalid in [
            "http://source.test/directory",
            "http://192.0.2.1:80/dir",
            "http://2130706433:80/dir",
            "http://127.0.0.1/dir",
            "ftp://source.test/dir",
            "https://user@source.test/dir",
            "https://source.test/dir#fragment",
            "https:////source.test/dir",
            "https://source.test/dir\n",
        ] {
            source.directory_url = invalid.to_owned();
            assert!(!source.valid(), "{invalid}");
        }
        source = settings(100_000, 64);
        assert!(source.valid());
        source.issuer_name = "bad name".into();
        assert!(!source.valid());
        source = settings(0, 1);
        assert!(!source.valid());
        source = settings(1, 65);
        assert!(!source.valid());
        source = settings(1, 1);
        source.ca_pem = Some(vec![b'x'; MAX_CA_BYTES + 1]);
        assert!(!source.valid());
        source.ca_pem = Some(b"invalid CA".to_vec());
        assert!(!source.valid());
        let dir = tempfile::tempdir().unwrap();
        initialize(dir.path()).unwrap();
        let store = Exchange::open(dir.path()).unwrap();
        let public = secret().public_key().unwrap();
        assert!(store.add(&source, public.to_spki(), 0).unwrap().is_none());
        assert!(store.list(0).unwrap().is_empty());
    }

    #[test]
    fn readding_changes_epoch_and_preserves_spends_and_daily_usage() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let dir = tempfile::tempdir().unwrap();
        initialize(dir.path()).unwrap();
        let store = Exchange::open(dir.path()).unwrap();
        let source = settings(2, 1);
        let public = secret().public_key().unwrap();
        let now = DAY * 20_000 + 4;
        assert_eq!(
            store.add(&source, public.to_spki(), now).unwrap(),
            Some(public.key_id())
        );
        assert_eq!(store.add(&source, public.to_spki(), now).unwrap(), None);
        let first = store.current("alpha", now).unwrap().unwrap();
        let token = Token {
            token_key_id: public.key_id(),
            challenge_digest: [1; 32],
            nonce: [2; 32],
            authenticator: [0; 256],
        };
        assert_eq!(
            store.spend(&first, &token, 1, now).unwrap(),
            Spend::Accepted
        );
        assert_eq!(
            store.spend(&first, &token, 1, now).unwrap(),
            Spend::Forbidden
        );
        assert!(store.set("alpha", Some(3), Some(2)).unwrap());
        assert!(store.remove("alpha").unwrap());
        assert!(store.current("alpha", now).unwrap().is_none());
        assert_eq!(
            store.spend(&first, &token, 1, now).unwrap(),
            Spend::Forbidden
        );
        let [row]: [_; 1] = store.list(now).unwrap().try_into().ok().unwrap();
        assert_eq!((row.cap, row.used, row.rate, row.active), (3, 1, 2, false));
        assert!(store
            .add(&source, public.to_spki(), now + 1)
            .unwrap()
            .is_some());
        let renewed = store.current("alpha", now + 1).unwrap().unwrap();
        assert_ne!(first.epoch, renewed.epoch);
        assert_eq!(
            store.spend(&first, &token, 1, now + 1).unwrap(),
            Spend::Forbidden
        );
        assert_eq!(store.list(now + 1).unwrap()[0].used, 1);
        assert_eq!(store.list(now + DAY).unwrap()[0].used, 0);
        assert_eq!(store.spend_count(), 1);
    }
}
