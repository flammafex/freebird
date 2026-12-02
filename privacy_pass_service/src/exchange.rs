//! Source keys, replay protection, and per-source UTC-day exchange caps.
use crate::{
    app_admission::{valid_name, MAX_DAILY_CAP},
    config::{loopback, PublicName, MAX_KEY_NOTICE_HOURS},
    follow::{self, Announced, Follower},
    fsutil::{lock_exclusive, random_secret, require_plain_schema, sync_dir},
    key_history::{self, Entry},
};
use anyhow::{ensure, Result};
use freebird_common::privacy_pass::{extensions::valid_scope, Token, TOKEN_TYPE};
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
use tokio::sync::watch;

mod follower;
pub mod trust;

const DB: &str = "exchange.sqlite";
const LOCK: &str = "exchange.sqlite.lock";
const VERSION: i64 = 3;
pub const V1_REFUSAL: &str =
    "exchange schema v1 unsupported; no migration — initialize fresh state";
pub const V2_REFUSAL: &str =
    "exchange schema v2 unsupported; no migration — initialize fresh state";
const DAY: i64 = 86_400;
const SPEND_GRACE: i64 = 120;
pub const MAX_CA_BYTES: usize = 8 * 1024;
const MAX_URL_BYTES: usize = 2048;
pub const MAX_RATE: usize = 64;
pub(crate) const CHALLENGE_PREFIX: &str = "/freebird/exchange/";

const SOURCES: &str = "CREATE TABLE sources (
    name TEXT PRIMARY KEY NOT NULL CHECK(length(name) BETWEEN 1 AND 64 AND instr(name,char(0))=0 AND name GLOB '[a-z0-9]*' AND name NOT GLOB '*[^a-z0-9-]*'),
    issuer_name TEXT NOT NULL CHECK(length(issuer_name) BETWEEN 1 AND 259 AND instr(issuer_name,char(0))=0 AND issuer_name NOT GLOB '*[^a-z0-9.:-]*'),
    directory_url TEXT NOT NULL CHECK(length(directory_url) BETWEEN 1 AND 2048 AND instr(directory_url,char(0))=0 AND (directory_url GLOB 'https://*' OR directory_url GLOB 'http://*')),
    ca_pem BLOB CHECK(length(ca_pem) BETWEEN 1 AND 8192),
    daily_cap INTEGER NOT NULL CHECK(daily_cap BETWEEN 1 AND 100000),
    rate INTEGER NOT NULL CHECK(rate BETWEEN 1 AND 64),
    output TEXT NOT NULL CHECK(output IN ('ordinary','credit') OR (output GLOB 'scoped:*' AND length(output) BETWEEN 8 AND 135)),
    expires INTEGER CHECK(expires IS NULL OR (expires>0 AND expires%3600=0 AND output GLOB 'scoped:*')),
    epoch BLOB NOT NULL CHECK(length(epoch)=32),
    active INTEGER NOT NULL CHECK(active IN (0,1)),
    notice_hours INTEGER CHECK(notice_hours BETWEEN 0 AND 720),
    cutoff INTEGER CHECK(cutoff>=0),
    CHECK(output='ordinary' OR rate=1)
) STRICT";
const KEYS: &str = "CREATE TABLE source_keys (
    source TEXT NOT NULL REFERENCES sources(name),
    key_id BLOB NOT NULL CHECK(length(key_id)=32),
    spki BLOB NOT NULL CHECK(length(spki) BETWEEN 1 AND 1024),
    starts_at INTEGER NOT NULL CHECK(starts_at>=0),
    start_evidence TEXT NOT NULL CHECK(start_evidence IN ('history','announced','first-seen')),
    installed_at INTEGER NOT NULL CHECK(installed_at>=0),
    usable_at INTEGER NOT NULL CHECK(usable_at>=0),
    superseded_at INTEGER CHECK(superseded_at>=usable_at),
    retired_at INTEGER CHECK(retired_at>=installed_at),
    PRIMARY KEY(source,key_id)
) STRICT";
const KEY_INDEX: &str =
    "CREATE INDEX source_key_lookup ON source_keys(key_id) WHERE retired_at IS NULL";
const HELD_INDEX: &str =
    "CREATE INDEX source_key_held ON source_keys(source,usable_at) WHERE retired_at IS NULL";
const KEY_SCHEDULE_INDEX: &str =
    "CREATE INDEX source_key_schedule ON source_keys(source,usable_at)";
const KEY_START_INDEX: &str = "CREATE INDEX source_key_start ON source_keys(source,starts_at)";
const RETIRED_INDEX: &str =
    "CREATE INDEX source_key_retired ON source_keys(retired_at) WHERE retired_at IS NOT NULL";
const OBSERVATIONS: &str = "CREATE TABLE source_observations (
    source TEXT NOT NULL REFERENCES sources(name),
    key_id BLOB NOT NULL CHECK(length(key_id)=32),
    starts_at INTEGER NOT NULL CHECK(starts_at>=0),
    start_evidence TEXT NOT NULL CHECK(start_evidence IN ('announced','first-seen')),
    PRIMARY KEY(source,key_id)
) STRICT";
const SPENDS: &str = "CREATE TABLE spends (
    key_id BLOB NOT NULL CHECK(length(key_id)=32),
    challenge_digest BLOB NOT NULL CHECK(length(challenge_digest)=32),
    nonce BLOB NOT NULL CHECK(length(nonce)=32),
    source TEXT NOT NULL,
    spent_at INTEGER NOT NULL CHECK(spent_at>=0),
    FOREIGN KEY(source,key_id) REFERENCES source_keys(source,key_id),
    PRIMARY KEY(key_id,challenge_digest,nonce)
) STRICT";
const SPEND_INDEX: &str = "CREATE INDEX spends_source_key ON spends(source,key_id)";
const USAGE: &str = "CREATE TABLE usage (
    source TEXT NOT NULL REFERENCES sources(name),
    day INTEGER NOT NULL CHECK(day>=0),
    used INTEGER NOT NULL CHECK(used BETWEEN 1 AND 100000),
    PRIMARY KEY(source,day)
) STRICT";
const VERSIONS: &str = "CREATE TABLE trust_versions (
    version INTEGER PRIMARY KEY CHECK(version>0),
    sources TEXT NOT NULL
) STRICT";
const IDENTITY: &str = "CREATE TABLE issuer_identity (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    name TEXT NOT NULL,
    notice_hours INTEGER NOT NULL CHECK(notice_hours BETWEEN 0 AND 720)
) STRICT";
const SCHEMA: [(&str, &str); 13] = [
    ("sources", SOURCES),
    ("source_keys", KEYS),
    ("source_key_lookup", KEY_INDEX),
    ("source_key_held", HELD_INDEX),
    ("source_key_schedule", KEY_SCHEDULE_INDEX),
    ("source_key_start", KEY_START_INDEX),
    ("source_key_retired", RETIRED_INDEX),
    ("source_observations", OBSERVATIONS),
    ("spends", SPENDS),
    ("spends_source_key", SPEND_INDEX),
    ("usage", USAGE),
    ("trust_versions", VERSIONS),
    ("issuer_identity", IDENTITY),
];

pub struct Exchange {
    db: Mutex<Connection>,
    _lock: File,
    changed: watch::Sender<()>,
    refetch: follower::Refetch,
    #[cfg(test)]
    checkpoint: Mutex<Option<std::path::PathBuf>>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SourceSettings {
    pub name: String,
    pub issuer_name: String,
    pub directory_url: String,
    pub ca_pem: Option<Vec<u8>>,
    pub cap: i64,
    pub rate: usize,
    pub output: Output,
    pub expires: Option<i64>,
    pub notice_hours: Option<u16>,
    pub cutoff: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Output {
    #[default]
    Ordinary,
    Scoped(String),
    Credit,
}

impl Output {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "ordinary" => Some(Self::Ordinary),
            "credit" => Some(Self::Credit),
            text => {
                let scope = text.strip_prefix("scoped:")?;
                valid_scope(scope.as_bytes()).then(|| Self::Scoped(scope.to_owned()))
            }
        }
    }

    pub fn valid_policy(&self, rate: usize, expires: Option<i64>) -> bool {
        valid_rate(rate)
            && match self {
                Self::Ordinary => expires.is_none(),
                Self::Scoped(scope) => {
                    rate == 1
                        && valid_scope(scope.as_bytes())
                        && expires.is_none_or(|at| at > 0 && at % 3600 == 0)
                }
                Self::Credit => rate == 1 && expires.is_none(),
            }
    }

    pub fn supported(
        &self,
        expires: Option<i64>,
        metadata: bool,
        lifetime: u64,
        credit: bool,
    ) -> bool {
        match self {
            Self::Ordinary => true,
            Self::Scoped(_) => metadata && (expires.is_none() || lifetime > 0),
            Self::Credit => credit,
        }
    }
}

impl std::fmt::Display for Output {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ordinary => f.write_str("ordinary"),
            Self::Scoped(scope) => write!(f, "scoped:{scope}"),
            Self::Credit => f.write_str("credit"),
        }
    }
}

#[derive(Default)]
pub struct SourceChanges {
    pub cap: Option<i64>,
    pub rate: Option<usize>,
    pub notice_hours: Option<u16>,
    /// None keeps the old cutoff; Some(None) clears it.
    pub cutoff: Option<Option<i64>>,
    pub output: Option<Output>,
    /// None keeps the expiry for a scoped output; Some(None) clears it.
    pub expires: Option<Option<i64>>,
}

impl SourceChanges {
    pub(crate) fn apply(&self, source: &mut SourceSettings) -> bool {
        if self.cap.is_none()
            && self.rate.is_none()
            && self.notice_hours.is_none()
            && self.cutoff.is_none()
            && self.output.is_none()
            && self.expires.is_none()
        {
            return false;
        }
        source.cap = self.cap.unwrap_or(source.cap);
        source.rate = self.rate.unwrap_or(source.rate);
        source.notice_hours = self.notice_hours.or(source.notice_hours);
        source.cutoff = self.cutoff.unwrap_or(source.cutoff);
        if let Some(output) = &self.output {
            source.output = output.clone();
        }
        if matches!(source.output, Output::Scoped(_)) {
            source.expires = self.expires.unwrap_or(source.expires);
        } else if self.expires.is_some() {
            return false;
        } else {
            source.expires = None;
        }
        source.valid()
    }
}

pub struct SourceRow {
    pub name: String,
    pub issuer_name: String,
    pub cap: i64,
    pub used: i64,
    pub rate: usize,
    pub output: Output,
    pub expires: Option<i64>,
    pub active: bool,
    pub notice_hours: Option<u16>,
    pub cutoff: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    History,
    Announced,
    FirstSeen,
}

impl Evidence {
    pub fn label(self) -> &'static str {
        match self {
            Self::History => "history",
            Self::Announced => "announced",
            Self::FirstSeen => "first-seen",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "history" => Some(Self::History),
            "announced" => Some(Self::Announced),
            "first-seen" => Some(Self::FirstSeen),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    pub at: i64,
    pub evidence: Evidence,
}

impl Start {
    pub(crate) fn first_seen(at: i64) -> Self {
        Self {
            at,
            evidence: Evidence::FirstSeen,
        }
    }

    fn from_history(history: &[Entry], spki: &[u8], now: i64) -> Option<Self> {
        history.iter().find_map(|entry| {
            let at = i64::try_from(entry.not_before).ok()?;
            (entry.token_type == TOKEN_TYPE && entry.spki == spki && at <= now).then_some(Self {
                at,
                evidence: Evidence::History,
            })
        })
    }

    fn allowed(self, cutoff: Option<i64>) -> bool {
        cutoff.is_none_or(|cutoff| self.at < cutoff)
    }
}

fn read_start(row: &rusqlite::Row<'_>, col: usize) -> rusqlite::Result<Start> {
    let label: String = row.get(col + 1)?;
    Ok(Start {
        at: row.get(col)?,
        evidence: Evidence::parse(&label).ok_or(rusqlite::Error::InvalidQuery)?,
    })
}

fn retirement_threshold(now: i64) -> i64 {
    now.saturating_sub(follow::RETIRE_AFTER as i64)
}

pub(crate) struct SourceKey {
    pub name: String,
    pub issuer_name: String,
    pub epoch: [u8; 32],
    pub rate: usize,
    pub output: Output,
    pub expires: Option<i64>,
    pub public: PublicKey,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Spend {
    Accepted,
    Forbidden,
    Rate,
    Policy,
    Capped { retry_after: i64 },
}

pub fn valid_cap(cap: i64) -> bool {
    (1..=MAX_DAILY_CAP).contains(&cap)
}

pub fn valid_rate(rate: usize) -> bool {
    (1..=MAX_RATE).contains(&rate)
}

pub fn valid_notice_hours(hours: u16) -> bool {
    u64::from(hours) <= MAX_KEY_NOTICE_HOURS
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
            && self.output.valid_policy(self.rate, self.expires)
            && self.notice_hours.is_none_or(valid_notice_hours)
            && self.cutoff.is_none_or(|at| at >= 0)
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

    fn follower(&self) -> Result<Follower> {
        Follower::new(
            &self.directory_url,
            &self.issuer_name,
            0,
            self.ca_pem.as_deref(),
            None,
        )
    }

    async fn history(&self, client: &Follower) -> Result<Vec<Entry>> {
        key_history::verify(&client.fetch_history().await?, &self.issuer_name)
    }

    pub async fn has_history(&self) -> bool {
        match self.follower() {
            Ok(client) => self.history(&client).await.is_ok(),
            Err(_) => false,
        }
    }

    pub(crate) async fn amplification(&self, client: &Follower, issuer_name: &str) -> Result<bool> {
        let body = client.fetch_exchange_sources().await?;
        let versions = trust::verify(&body, &self.issuer_name, None)?;
        Ok(versions.last().is_some_and(|version| {
            version.sources.iter().any(|source| {
                source.active && source.issuer_name == issuer_name && source.rate * self.rate > 1
            })
        }))
    }

    pub(crate) async fn check_amplification(&self, issuer_name: &str) -> Result<bool> {
        self.amplification(&self.follower()?, issuer_name).await
    }

    /// Fetches bootstrap evidence in the operator's CLI, before sending it to the local socket.
    pub async fn fetch_key(&self) -> Result<(Announced, Start, bool)> {
        ensure!(self.valid(), "invalid exchange source");
        let client = self.follower()?;
        let body = client.fetch().await?;
        let now = crate::app_admission::now_seconds().ok_or_else(|| anyhow::anyhow!("no clock"))?;
        // As with the Origin follower, use the first eligible entry in directory order.
        let key = follow::parse_directory(&body, &self.issuer_name)?
            .into_iter()
            .find(|key| {
                key.token_type == TOKEN_TYPE && key.not_before.is_none_or(|at| at <= now as u64)
            })
            .ok_or_else(|| anyhow::anyhow!("directory has no current type-2 key"))?;
        let history = self.history(&client).await.ok();
        let start = history
            .as_deref()
            .and_then(|history| Start::from_history(history, &key.spki, now))
            .unwrap_or_else(|| Start::first_seen(now));
        Ok((key, start, history.is_some()))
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
    ensure!(version != 1, V1_REFUSAL);
    ensure!(version != 2, V2_REFUSAL);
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

type KeyRow = (
    String,
    String,
    [u8; 32],
    usize,
    Vec<u8>,
    [u8; 32],
    Output,
    Option<i64>,
);

const SETTINGS: &str =
    "name,issuer_name,directory_url,ca_pem,daily_cap,rate,notice_hours,cutoff,output,expires";

fn read_output(row: &rusqlite::Row<'_>, col: usize) -> rusqlite::Result<Output> {
    Output::parse(&row.get::<_, String>(col)?).ok_or(rusqlite::Error::InvalidQuery)
}

fn settings(row: &rusqlite::Row<'_>) -> rusqlite::Result<SourceSettings> {
    Ok(SourceSettings {
        name: row.get(0)?,
        issuer_name: row.get(1)?,
        directory_url: row.get(2)?,
        ca_pem: row.get(3)?,
        cap: row.get(4)?,
        rate: usize::from(row.get::<_, u8>(5)?),
        notice_hours: row.get(6)?,
        cutoff: row.get(7)?,
        output: read_output(row, 8)?,
        expires: row.get(9)?,
    })
}

fn get_settings(db: &Connection, name: &str) -> Result<Option<SourceSettings>> {
    Ok(db
        .query_row(
            &format!("SELECT {SETTINGS} FROM sources WHERE name=?1"),
            [name],
            settings,
        )
        .optional()?)
}

fn prune(tx: &Transaction<'_>, now: i64) -> Result<usize> {
    Ok(tx.execute(
        "DELETE FROM spends WHERE rowid IN (
             SELECT p.rowid FROM source_keys k INDEXED BY source_key_retired
             JOIN spends p ON p.source=k.source AND p.key_id=k.key_id
             WHERE k.retired_at<=?1 LIMIT 256
         )",
        [now.saturating_sub(SPEND_GRACE)],
    )?)
}

fn source_key(row: &rusqlite::Row<'_>) -> rusqlite::Result<KeyRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        usize::from(row.get::<_, u8>(3)?),
        row.get(4)?,
        row.get(5)?,
        read_output(row, 6)?,
        row.get(7)?,
    ))
}

fn decode_key(
    (name, issuer_name, epoch, rate, spki, key_id, output, expires): KeyRow,
) -> Result<SourceKey> {
    Ok(SourceKey {
        name,
        issuer_name,
        epoch,
        rate,
        output,
        expires,
        public: checked_key(&spki, &key_id)?,
    })
}

impl Exchange {
    pub(crate) fn start_followers(
        self: &std::sync::Arc<Self>,
        notice: u64,
        issuer_name: String,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.clone().follow_sources(notice, issuer_name))
    }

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
            let mut statement = tx.prepare(&format!("SELECT {SETTINGS} FROM sources"))?;
            let mut rows = statement.query([])?;
            while let Some(r) = rows.next()? {
                ensure!(settings(r)?.valid(), "invalid exchange source");
            }
            let mut statement = tx.prepare("SELECT spki,key_id FROM source_keys")?;
            let mut rows = statement.query([])?;
            while let Some(r) = rows.next()? {
                let spki: Vec<u8> = r.get(0)?;
                let id: [u8; 32] = r.get(1)?;
                checked_key(&spki, &id)?;
            }
            trust::load(&tx)?;
        }
        tx.commit()?;
        Ok(Self {
            db: Mutex::new(db),
            _lock: lock,
            changed: watch::Sender::new(()),
            refetch: follower::Refetch::default(),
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
    pub fn add(
        &self,
        source: &SourceSettings,
        spki: &[u8],
        start: Start,
        now: i64,
    ) -> Result<Option<[u8; 32]>> {
        if !source.valid() || !(0..=now).contains(&start.at) {
            return Ok(None);
        }
        let id = PublicKey::from_spki(spki)?.key_id();
        let epoch = random_secret()?;
        let mut db = self.db()?;
        let tx = begin(&mut db)?;
        let previous_issuer: Option<String> = tx
            .query_row(
                "SELECT issuer_name FROM sources WHERE name=?1",
                [&source.name],
                |r| r.get(0),
            )
            .optional()?;
        let same_issuer = previous_issuer.as_ref() == Some(&source.issuer_name);
        let old = tx
            .query_row(
                "SELECT starts_at,start_evidence,retired_at,superseded_at
                 FROM source_keys WHERE source=?1 AND key_id=?2",
                params![source.name, id],
                |r| {
                    Ok((
                        read_start(r, 0)?,
                        r.get::<_, Option<i64>>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                    ))
                },
            )
            .optional()?;
        let start = match old {
            Some((_, Some(_), _)) => return Ok(None),
            Some((_, _, Some(at))) if now >= at.saturating_add(follow::RETIRE_AFTER as i64) => {
                return Ok(None);
            }
            Some((prior, _, _))
                if same_issuer && (prior.evidence == Evidence::History || start.evidence != Evidence::History) =>
            {
                prior
            }
            None if same_issuer && start.evidence != Evidence::History => tx.query_row(
                "SELECT starts_at,start_evidence FROM source_observations WHERE source=?1 AND key_id=?2",
                params![source.name, id],
                |r| read_start(r, 0),
            ).optional()?.unwrap_or(start),
            _ => start,
        };
        if !start.allowed(source.cutoff) {
            return Ok(None);
        }
        let changed = tx.execute(
            "INSERT INTO sources(name,issuer_name,directory_url,ca_pem,daily_cap,rate,output,expires,epoch,active,notice_hours,cutoff)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,1,?10,?11)
             ON CONFLICT(name) DO UPDATE SET issuer_name=excluded.issuer_name,
             directory_url=excluded.directory_url,ca_pem=excluded.ca_pem,daily_cap=excluded.daily_cap,
             rate=excluded.rate,epoch=excluded.epoch,active=1,notice_hours=excluded.notice_hours,
              output=excluded.output,expires=excluded.expires,cutoff=excluded.cutoff WHERE sources.active=0",
             params![source.name, source.issuer_name, source.directory_url, source.ca_pem, source.cap, source.rate as u8, source.output.to_string(), source.expires, epoch, source.notice_hours, source.cutoff],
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
            "INSERT INTO source_keys(source,key_id,spki,starts_at,start_evidence,installed_at,usable_at)
             VALUES(?1,?2,?3,?4,?5,?6,?6)
             ON CONFLICT(source,key_id) DO UPDATE SET starts_at=excluded.starts_at,
             start_evidence=excluded.start_evidence,usable_at=MIN(usable_at,excluded.usable_at),superseded_at=NULL",
            params![source.name, id, spki, start.at, start.evidence.label(), now],
        )?;
        tx.execute(
            "DELETE FROM source_observations WHERE source=?1 AND (?3 OR key_id=?2)",
            params![source.name, id, !same_issuer],
        )?;
        trust::append(&tx)?;
        tx.commit()?;
        self.changed.send_replace(());
        Ok(Some(id))
    }

    pub fn set(&self, name: &str, changes: &SourceChanges) -> Result<bool> {
        if !valid_name(name) {
            return Ok(false);
        }
        let mut db = self.db()?;
        let tx = begin(&mut db)?;
        let Some(mut source) = get_settings(&tx, name)? else {
            return Ok(false);
        };
        if !changes.apply(&mut source) {
            return Ok(false);
        }
        tx.execute(
            "UPDATE sources SET daily_cap=?2,rate=?3,notice_hours=?4,cutoff=?5,output=?6,expires=?7
             WHERE name=?1",
            params![
                name,
                source.cap,
                source.rate as u8,
                source.notice_hours,
                source.cutoff,
                source.output.to_string(),
                source.expires,
            ],
        )?;
        trust::append(&tx)?;
        tx.commit()?;
        if changes.notice_hours.is_some() || changes.cutoff.is_some() || changes.rate.is_some() {
            self.changed.send_replace(());
        }
        Ok(true)
    }

    pub fn settings(&self, name: &str) -> Result<Option<SourceSettings>> {
        let db = self.db()?;
        require_plain_schema(&db)?;
        get_settings(&db, name)
    }

    pub fn remove(&self, name: &str) -> Result<bool> {
        let mut db = self.db()?;
        let tx = begin(&mut db)?;
        let changed = tx.execute("UPDATE sources SET active=0 WHERE name=?1", [name])?;
        if changed == 1 {
            trust::append(&tx)?;
        }
        tx.commit()?;
        self.changed.send_replace(());
        Ok(changed == 1)
    }

    /// Disable every restored source and discard its spends and usage before rotating admission.
    pub fn disable_all_for_restore(&self) -> Result<()> {
        let mut db = self.db()?;
        let tx = begin(&mut db)?;
        tx.execute("UPDATE sources SET active=0", [])?;
        tx.execute("DELETE FROM spends", [])?;
        tx.execute("DELETE FROM usage", [])?;
        trust::append(&tx)?;
        tx.commit()?;
        Ok(())
    }

    pub fn list(&self, now: i64) -> Result<Vec<SourceRow>> {
        let db = self.db()?;
        require_plain_schema(&db)?;
        let mut statement = db.prepare(
            "SELECT s.name,s.issuer_name,s.daily_cap,COALESCE(u.used,0),s.rate,s.active,s.notice_hours,s.cutoff,s.output,s.expires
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
                notice_hours: r.get(6)?,
                cutoff: r.get(7)?,
                output: read_output(r, 8)?,
                expires: r.get(9)?,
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
            "SELECT s.name,s.issuer_name,s.epoch,s.rate,k.spki,k.key_id,s.output,s.expires
             FROM sources s JOIN source_keys k ON k.source=s.name
              WHERE s.name=?1 AND s.active=1 AND k.retired_at IS NULL AND k.usable_at<=?2
              AND k.starts_at<=?2 AND (s.cutoff IS NULL OR k.starts_at<s.cutoff)
              AND (k.superseded_at IS NULL OR k.superseded_at>?3)
              ORDER BY k.usable_at DESC,k.key_id LIMIT 1",
            params![name, now, retirement_threshold(now)],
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
            "SELECT s.name,s.issuer_name,s.epoch,s.rate,k.spki,k.key_id,s.output,s.expires
             FROM source_keys k JOIN sources s ON k.source=s.name
             WHERE k.key_id=?1 AND s.active=1 AND k.retired_at IS NULL AND k.usable_at<=?2
             AND k.starts_at<=?2 AND (s.cutoff IS NULL OR k.starts_at<s.cutoff)
             AND (k.superseded_at IS NULL OR k.superseded_at>?3)",
        )?;
        let rows = statement.query_map(params![id, now, retirement_threshold(now)], source_key)?;
        let sources: Vec<_> = rows.map(|row| decode_key(row?)).collect::<Result<_>>()?;
        let unknown = sources.is_empty()
            && !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM source_keys k JOIN sources s ON k.source=s.name
             WHERE k.key_id=?1 AND s.active=1 AND k.retired_at IS NULL
             AND (k.superseded_at IS NULL OR k.superseded_at>?2))",
                params![id, retirement_threshold(now)],
                |r| r.get::<_, bool>(0),
            )?;
        drop(statement);
        drop(db);
        if unknown {
            self.refetch.signal(tokio::time::Instant::now());
        }
        Ok(sources)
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
        // key, output and current rate in the transaction that will make the spend durable.
        let policy = tx
            .query_row(
                "SELECT s.daily_cap,s.rate,s.output,s.expires FROM sources s JOIN source_keys k ON k.source=s.name
             WHERE s.name=?1 AND s.active=1 AND s.epoch=?2 AND k.key_id=?3
              AND k.retired_at IS NULL AND k.usable_at<=?4 AND k.starts_at<=?4
              AND (s.cutoff IS NULL OR k.starts_at<s.cutoff)
              AND (k.superseded_at IS NULL OR k.superseded_at>?5)",
                params![
                    source.name,
                    source.epoch,
                    token.token_key_id,
                    now,
                    retirement_threshold(now)
                ],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, u8>(1)?, read_output(r, 2)?, r.get::<_, Option<i64>>(3)?)),
            )
            .optional()?;
        let Some((cap, rate, output, expires)) = policy else {
            return Ok(Spend::Forbidden);
        };
        if output != source.output || expires != source.expires {
            return Ok(Spend::Policy);
        }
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
        prune(&tx, now)?;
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
            output: Output::Ordinary,
            expires: None,
            ca_pem: None,
            notice_hours: None,
            cutoff: None,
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
        let insert = "INSERT INTO sources VALUES(?1,'source.test','https://source.test/directory',NULL,?2,?3,'ordinary',NULL,?4,1,NULL,NULL)";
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
        db.execute_batch("PRAGMA user_version=1").unwrap();
        drop(db);
        drop(store);
        assert_eq!(Exchange::open(path).err().unwrap().to_string(), V1_REFUSAL);
        let db = Connection::open(path.join(DB)).unwrap();
        db.execute_batch("PRAGMA user_version=2").unwrap();
        assert_eq!(Exchange::open(path).err().unwrap().to_string(), V2_REFUSAL);
        db.execute_batch("PRAGMA user_version=3; CREATE VIEW unexpected AS SELECT * FROM sources")
            .unwrap();
        assert!(Exchange::open(path).is_err());
        db.execute_batch("DROP VIEW unexpected").unwrap();
        let _tx = db.unchecked_transaction().unwrap();
        db.execute(insert, params!["alpha", 1, 1, [0u8; 32]])
            .unwrap();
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
        assert!(store
            .add(&source, public.to_spki(), Start::first_seen(0), 0)
            .unwrap()
            .is_none());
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
        let start = Start::first_seen(now);
        assert_eq!(
            store.add(&source, public.to_spki(), start, now).unwrap(),
            Some(public.key_id())
        );
        assert_eq!(
            store.add(&source, public.to_spki(), start, now).unwrap(),
            None
        );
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
        assert!(store
            .set(
                "alpha",
                &SourceChanges {
                    cap: Some(3),
                    rate: Some(2),
                    ..Default::default()
                }
            )
            .unwrap());
        assert!(store.remove("alpha").unwrap());
        assert!(store.current("alpha", now).unwrap().is_none());
        assert_eq!(
            store.spend(&first, &token, 1, now).unwrap(),
            Spend::Forbidden
        );
        let [row]: [_; 1] = store.list(now).unwrap().try_into().ok().unwrap();
        assert_eq!((row.cap, row.used, row.rate, row.active), (3, 1, 2, false));
        assert!(store
            .add(
                &source,
                public.to_spki(),
                Start::first_seen(now + 1),
                now + 1
            )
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

    #[test]
    fn recovery_disables_sources_and_clears_spend_and_usage_in_a_new_version() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let dir = tempfile::tempdir().unwrap();
        initialize(dir.path()).unwrap();
        let store = Exchange::open(dir.path()).unwrap();
        let name = "issuer.test";
        store.record_issuer(name, 1).unwrap();
        let public = secret().public_key().unwrap();
        for (source, now) in [("alpha", 0), ("beta", DAY)] {
            let settings = SourceSettings {
                name: source.into(),
                ..settings(3, 1)
            };
            assert_eq!(
                store
                    .add(&settings, public.to_spki(), Start::first_seen(now), now)
                    .unwrap(),
                Some(public.key_id())
            );
            let key = store.current(source, now).unwrap().unwrap();
            let token = Token {
                token_key_id: public.key_id(),
                challenge_digest: [now.div_euclid(DAY) as u8; 32],
                nonce: [2; 32],
                authenticator: [0; 256],
            };
            assert_eq!(store.spend(&key, &token, 1, now).unwrap(), Spend::Accepted);
        }
        assert_eq!(store.spend_count(), 2);
        assert!(store.remove("beta").unwrap());
        let versions =
            trust::verify(store.trust_document(name).unwrap().as_bytes(), name, None).unwrap();
        let head = crate::key_status::parse_key_id(&versions.last().unwrap().chain).unwrap();
        store.disable_all_for_restore().unwrap();
        assert_eq!(store.spend_count(), 0);
        for now in [0, DAY] {
            let rows = store.list(now).unwrap();
            assert_eq!(rows.len(), 2);
            assert!(rows.iter().all(|r| !r.active && r.used == 0));
        }
        let after = trust::verify(
            store.trust_document(name).unwrap().as_bytes(),
            name,
            Some(&head),
        )
        .unwrap();
        assert_eq!(after.len(), versions.len() + 1);
        assert!(after
            .last()
            .unwrap()
            .sources
            .iter()
            .all(|s| !s.active && s.token_keys.is_empty()));
    }

    #[test]
    fn pruning_is_bounded_and_starts_at_retirement_plus_120_seconds() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let dir = tempfile::tempdir().unwrap();
        initialize(dir.path()).unwrap();
        let store = Exchange::open(dir.path()).unwrap();
        let source = settings(1, 1);
        let first = secret().public_key().unwrap();
        let other = SecretKey::generate().unwrap().public_key().unwrap();
        store
            .add(&source, first.to_spki(), Start::first_seen(0), 0)
            .unwrap()
            .unwrap();
        store.remove("alpha").unwrap();
        let retired = 3600;
        store
            .add(
                &source,
                other.to_spki(),
                Start::first_seen(retired),
                retired,
            )
            .unwrap()
            .unwrap();
        let mut db = store.db().unwrap();
        let tx = begin(&mut db).unwrap();
        for i in 0..257u32 {
            let mut nonce = [0; 32];
            nonce[..4].copy_from_slice(&i.to_be_bytes());
            tx.execute(
                "INSERT INTO spends VALUES(?1,zeroblob(32),?2,'alpha',1)",
                params![first.key_id(), nonce],
            )
            .unwrap();
        }
        tx.execute(
            "INSERT INTO spends VALUES(?1,zeroblob(32),zeroblob(32),'alpha',1)",
            [other.key_id()],
        )
        .unwrap();
        assert_eq!(prune(&tx, retired + 119).unwrap(), 0);
        assert_eq!(prune(&tx, retired + 120).unwrap(), 256);
        assert_eq!(prune(&tx, retired + 120).unwrap(), 1);
        assert_eq!(prune(&tx, retired + DAY).unwrap(), 0);
        tx.commit().unwrap();
        drop(db);
        assert_eq!(store.spend_count(), 1);
        let key = other.key_id();
        assert_eq!(
            store
                .db()
                .unwrap()
                .query_row("SELECT key_id FROM spends", [], |r| r.get::<_, [u8; 32]>(0))
                .unwrap(),
            key
        );
        store.remove("alpha").unwrap();
        assert_eq!(
            store
                .add(
                    &source,
                    first.to_spki(),
                    Start::first_seen(retired + 121),
                    retired + 121
                )
                .unwrap(),
            None
        );
    }
}
