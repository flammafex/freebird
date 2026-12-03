//! An application server proves that it holds its key to obtain a single-use admission code.
//! Each application has a separate cap for each UTC day. Initializing the separate
//! SQLite file enables application admission. If the database is rolled back, run
//! offline recovery to revoke every application's key.
//!
//! The key never crosses the network. Each request carries an HMAC-SHA256 proof over the
//! request, its time, and a fresh nonce, keyed by a value derived from the key, so recorded
//! traffic reveals nothing that can be reused, even if its TLS were broken later. The Issuer
//! stores that derived value, accepts a proof within `PROOF_WINDOW` seconds of its clock, and
//! accepts each nonce once.
//!
//! When the Issuer serves type `0xDA7A`, an application can ask for a scoped code by sending
//! one `Freebird-Scope` header. A scoped code buys one token for exactly that scope, so the
//! application decides who is eligible for each scope, such as each ballot.
use crate::admission::AdmissionStore;
use crate::fsutil::{lock_exclusive, no_store, random_secret, require_plain_schema, sync_dir};
use anyhow::{ensure, Result};
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::Response,
    routing::post,
    Json, Router,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use freebird_common::privacy_pass::extensions::valid_scope;
use hmac::{Hmac, Mac};
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::ErrorKind,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;

const DB: &str = "app-clients.sqlite";
const DAY: i64 = 86_400;
const MAX_CLIENTS: i64 = 256;
const ISSUE_CAPACITY: usize = 2;
pub const KEY_PREFIX: &str = "fba_";
pub const MAX_DAILY_CAP: i64 = 100_000;
/// How far a request's time may differ from the Issuer's clock, in seconds.
pub const PROOF_WINDOW: u64 = 60;
/// The `Authorization` scheme of a request proof.
pub const PROOF_SCHEME: &str = "Freebird-App";
/// The most nonces held for replay detection; a full table refuses new requests with 503.
const MAX_NONCES: usize = 65_536;
const MAC_KEY_LABEL: &[u8] = b"freebird-app-mac-v1";
const REQUEST_LABEL: &[u8] = b"freebird-app-request-v1";
/// Request headers that change a request's meaning. The proof covers them in this order.
const SIGNED_HEADERS: [&str; 2] = ["freebird-scope", "freebird-expires"];
const CLIENTS_SCHEMA: &str = "CREATE TABLE clients (name TEXT PRIMARY KEY NOT NULL CHECK(name GLOB '[a-z0-9]*' AND length(name) BETWEEN 1 AND 64 AND name NOT GLOB '*[^a-z0-9-]*'), mac_key BLOB NOT NULL CHECK(typeof(mac_key)='blob' AND length(mac_key)=32), daily_cap INTEGER NOT NULL CHECK(daily_cap BETWEEN 1 AND 100000), revoked INTEGER NOT NULL CHECK(revoked IN (0,1)))";

type HmacSha256 = Hmac<Sha256>;
// A `REFERENCES` clause would not enforce the link to `clients` unless SQLite foreign keys were enabled.
const USAGE_SCHEMA: &str =
    "CREATE TABLE usage (name TEXT NOT NULL, day INTEGER NOT NULL, issued INTEGER NOT NULL, PRIMARY KEY(name, day))";

/// Reports why admission was refused without including secret material.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    BadRequest,
    Unauthorized,
    Capped { retry_after: i64 },
    Unavailable,
}

/// Reports one application in the operator listing and counts admissions in `issued` for the UTC day.
pub struct AppRow {
    pub name: String,
    pub daily_cap: i64,
    pub issued: i64,
    pub revoked: bool,
}

/// Keeps the database lock until drop, so only one process can use the store.
/// Omits `Debug` to keep internal state out of debug output.
pub struct AppClients {
    db: Mutex<Connection>,
    /// Accepted proofs' application and nonce, until the time after which the proof expires.
    nonces: Mutex<HashMap<(String, [u8; 16]), u64>>,
    _lock: File,
}

/// A parsed `Authorization: Freebird-App` value.
struct Proof {
    name: String,
    time: u64,
    nonce: [u8; 16],
    mac: [u8; 32],
}

/// A request proof with the bytes that it covers, checked by [`AppClients::authenticate`].
pub(crate) struct SignedRequest {
    proof: Proof,
    message: Vec<u8>,
}

impl SignedRequest {
    /// Parses the proof and builds the covered bytes. A missing or malformed proof is
    /// unauthorized; a repeated covered header is a bad request.
    pub(crate) fn new(
        headers: &HeaderMap,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> std::result::Result<Self, Refusal> {
        let proof = parse_proof(headers).ok_or(Refusal::Unauthorized)?;
        let message = request_message(
            &proof.name,
            proof.time,
            &proof.nonce,
            method,
            path,
            headers,
            body,
        )
        .ok_or(Refusal::BadRequest)?;
        Ok(Self { proof, message })
    }
}

/// Derives the value that the Issuer stores and that keys every request proof.
fn mac_key(secret: &[u8; 32]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(MAC_KEY_LABEL);
    mac.finalize().into_bytes().into()
}

/// Splits a key, `fba_<name>.<43 base64url characters>`, into the application's name and its
/// 32-byte secret. Noncanonical encodings are refused.
pub fn parse_key(key: &str) -> Option<(String, [u8; 32])> {
    let (name, secret) = key.strip_prefix(KEY_PREFIX)?.split_once('.')?;
    if !valid_name(name) || secret.len() != 43 {
        return None;
    }
    let raw: [u8; 32] = Base64UrlUnpadded::decode_vec(secret)
        .ok()?
        .try_into()
        .ok()?;
    (Base64UrlUnpadded::encode_string(&raw) == secret).then(|| (name.to_owned(), raw))
}

fn field(out: &mut Vec<u8>, value: &[u8]) -> Option<()> {
    out.extend_from_slice(&u16::try_from(value.len()).ok()?.to_be_bytes());
    out.extend_from_slice(value);
    Some(())
}

/// The bytes that a proof covers:
/// `"freebird-app-request-v1" || u16 len || name || u64 time || nonce[16] || u16 len || method ||
/// u16 len || path || header(Freebird-Scope) || header(Freebird-Expires) || SHA-256(body)`, where
/// `header(h)` is `0x00` if absent or `0x01 || u16 len || value`. Returns `None` if a covered
/// header repeats or a field exceeds 65,535 bytes.
fn request_message(
    name: &str,
    time: u64,
    nonce: &[u8; 16],
    method: &str,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Option<Vec<u8>> {
    let mut out = REQUEST_LABEL.to_vec();
    field(&mut out, name.as_bytes())?;
    out.extend_from_slice(&time.to_be_bytes());
    out.extend_from_slice(nonce);
    field(&mut out, method.as_bytes())?;
    field(&mut out, path.as_bytes())?;
    for header in SIGNED_HEADERS {
        let mut values = headers.get_all(header).iter();
        match values.next() {
            None => out.push(0),
            Some(value) => {
                if values.next().is_some() {
                    return None;
                }
                out.push(1);
                field(&mut out, value.as_bytes())?;
            }
        }
    }
    out.extend_from_slice(&Sha256::digest(body));
    Some(out)
}

/// The `Authorization` value that proves possession of `key` for one request at Unix time
/// `time`, with a fresh nonce. `headers` must hold the request's `Freebird-Scope` and
/// `Freebird-Expires` headers, if any. The server package builds the same value in JavaScript.
pub fn authorization(
    key: &str,
    method: &str,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
    time: u64,
) -> Option<String> {
    let (name, secret) = parse_key(key)?;
    let nonce: [u8; 16] = random_secret().ok()?[..16].try_into().ok()?;
    let message = request_message(&name, time, &nonce, method, path, headers, body)?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&mac_key(&secret)).ok()?;
    mac.update(&message);
    Some(format!(
        "{PROOF_SCHEME} app=\"{name}\", time=\"{time}\", nonce=\"{}\", mac=\"{}\"",
        Base64UrlUnpadded::encode_string(&nonce),
        Base64UrlUnpadded::encode_string(&mac.finalize().into_bytes())
    ))
}

fn canonical<const N: usize>(text: &str) -> Option<[u8; N]> {
    let raw: [u8; N] = Base64UrlUnpadded::decode_vec(text).ok()?.try_into().ok()?;
    (Base64UrlUnpadded::encode_string(&raw) == text).then_some(raw)
}

/// Accepts exactly one `Authorization: Freebird-App app="…", time="…", nonce="…", mac="…"`
/// header, with the parameters in that order, a canonical decimal time, and canonical base64url.
fn parse_proof(headers: &HeaderMap) -> Option<Proof> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let mut parts = value.strip_prefix("Freebird-App ")?.split(", ");
    let mut param = |key: &str| {
        let part = parts.next()?;
        part.strip_prefix(key)?
            .strip_prefix("=\"")?
            .strip_suffix('"')
            .map(str::to_owned)
    };
    let (name, time, nonce, mac) = (
        param("app")?,
        param("time")?,
        param("nonce")?,
        param("mac")?,
    );
    if parts.next().is_some() || !valid_name(&name) {
        return None;
    }
    let parsed: u64 = time.parse().ok()?;
    (parsed.to_string() == time).then_some(())?;
    Some(Proof {
        name,
        time: parsed,
        nonce: canonical(&nonce)?,
        mac: canonical(&mac)?,
    })
}

/// Issues codes from the shared invitation store through an HTTP route.
/// Manage applications through `AppClients` over the control socket or offline.
pub struct AppAdmission {
    clients: Arc<AppClients>,
    admission: Arc<AdmissionStore>,
    workers: Arc<Semaphore>,
    /// Whether scoped codes can be requested, which requires type `0xDA7A` issuance.
    scopes: bool,
    max_token_lifetime: u64,
}

/// Accepts only names that match `[a-z0-9][a-z0-9-]{0,63}`.
pub fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    matches!(bytes.first(), Some(b'a'..=b'z' | b'0'..=b'9'))
        && bytes.len() <= 64
        && bytes
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

pub fn now_seconds() -> Option<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
}

/// Returns `true` for a regular store file and `false` if it is absent.
/// An entry that is not a regular file produces an error.
pub fn enabled(dir: &Path) -> Result<bool> {
    match fs::symlink_metadata(dir.join(DB)) {
        Ok(metadata) => {
            ensure!(
                metadata.file_type().is_file(),
                "invalid app admission state"
            );
            Ok(true)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn require_regular(path: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(path)?.file_type().is_file(),
        "invalid app admission state"
    );
    Ok(())
}

fn require_absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        _ => anyhow::bail!("app admission state already exists or cannot be inspected"),
    }
}

fn configure(db: &Connection, initialize: bool) -> Result<()> {
    let query = if initialize {
        "PRAGMA journal_mode=WAL"
    } else {
        "PRAGMA journal_mode"
    };
    let mode: String = db.query_row(query, [], |r| r.get(0))?;
    ensure!(mode.eq_ignore_ascii_case("wal"), "WAL unavailable");
    db.pragma_update(None, "synchronous", "FULL")?;
    let synchronous: i64 = db.query_row("PRAGMA synchronous", [], |r| r.get(0))?;
    ensure!(synchronous == 2, "FULL synchronization unavailable");
    Ok(())
}

fn require_table(db: &Connection, name: &str, sql: &str) -> Result<()> {
    let found: String = db.query_row(
        "SELECT sql FROM sqlite_schema WHERE type='table' AND name=?1",
        [name],
        |r| r.get(0),
    )?;
    // Stores from before request proofs kept SHA-256 hashes of bearer keys.
    ensure!(
        !found.contains("key_hash"),
        "app admission state predates request proofs and cannot be migrated: move \
         app-clients.sqlite aside, run init-issuer-app-admission, and add each application again"
    );
    ensure!(found == sql, "invalid app admission schema");
    Ok(())
}

fn open_db(dir: &Path) -> Result<Connection> {
    let path = dir.join(DB);
    require_regular(&path)?;
    ensure!(
        fs::metadata(&path)?.permissions().mode() & 0o777 == 0o600,
        "invalid app admission database"
    );
    let db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    configure(&db, false)?;
    require_plain_schema(&db)?;
    let integrity: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    ensure!(integrity == "ok", "invalid app admission database");
    let tables: i64 = db.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type='table'",
        [],
        |r| r.get(0),
    )?;
    ensure!(tables == 2, "invalid app admission schema");
    require_table(&db, "clients", CLIENTS_SCHEMA)?;
    require_table(&db, "usage", USAGE_SCHEMA)?;
    Ok(db)
}

fn begin(db: &mut Connection) -> Result<Transaction<'_>> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_plain_schema(&tx)?;
    Ok(tx)
}

/// Creates the application store only if its database is absent, so existing state is preserved.
pub fn initialize(dir: &Path) -> Result<()> {
    let _lock = lock_exclusive(
        &dir.join("app-clients.sqlite.lock"),
        "app admission state already owned",
    )?;
    let path = dir.join(DB);
    require_absent(&path)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?
        .sync_all()?;
    sync_dir(dir)?;
    let mut db = Connection::open(&path)?;
    configure(&db, true)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(CLIENTS_SCHEMA)?;
    tx.execute_batch(USAGE_SCHEMA)?;
    tx.commit()?;
    db.close().map_err(|(_, error)| error)?;
    sync_dir(dir)
}

fn day_of(now: i64) -> i64 {
    now.div_euclid(DAY)
}

fn reserve_in(
    db: &mut Connection,
    name: &str,
    now: i64,
) -> Result<std::result::Result<(), Refusal>> {
    let day = day_of(now);
    let tx = begin(db)?;
    // Recheck that the application is active, because it may have been revoked since its proof
    // was checked.
    let daily_cap: Option<i64> = tx
        .query_row(
            "SELECT daily_cap FROM clients WHERE name=?1 AND revoked=0",
            [name],
            |r| r.get(0),
        )
        .optional()?;
    let Some(daily_cap) = daily_cap else {
        return Ok(Err(Refusal::Unauthorized));
    };
    let issued: i64 = tx
        .query_row(
            "SELECT issued FROM usage WHERE name=?1 AND day=?2",
            params![name, day],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    if issued >= daily_cap {
        return Ok(Err(Refusal::Capped {
            retry_after: (day + 1) * DAY - now,
        }));
    }
    // Delete usage older than two days because it does not affect the cap.
    tx.execute("DELETE FROM usage WHERE day<?1", [day - 2])?;
    tx.execute(
        "INSERT INTO usage(name,day,issued) VALUES(?1,?2,1) ON CONFLICT(name,day) DO UPDATE SET issued=issued+1",
        params![name, day],
    )?;
    // Commit the charge to the quota before provisioning a code so that it persists after a crash.
    tx.commit()?;
    Ok(Ok(()))
}

impl AppClients {
    /// Locks and validates an existing store before opening it for use.
    pub fn open(dir: &Path) -> Result<Self> {
        let lock = lock_exclusive(
            &dir.join("app-clients.sqlite.lock"),
            "app admission state already owned",
        )?;
        let db = open_db(dir)?;
        Ok(Self {
            db: Mutex::new(db),
            nonces: Mutex::new(HashMap::new()),
            _lock: lock,
        })
    }

    fn db(&self) -> Result<MutexGuard<'_, Connection>> {
        self.db
            .lock()
            .map_err(|_| anyhow::anyhow!("app admission store poisoned"))
    }

    /// Creates or reactivates an application and returns a fresh key.
    /// Reactivation preserves the UTC day's usage so that revoking and re-adding an application
    /// cannot bypass its daily cap. Returns `None` for invalid input, an active name, or a name
    /// that would exceed the client limit.
    pub fn add(&self, name: &str, daily_cap: i64) -> Result<Option<String>> {
        if !valid_name(name) || !(1..=MAX_DAILY_CAP).contains(&daily_cap) {
            return Ok(None);
        }
        let raw = random_secret()?;
        let stored = mac_key(&raw);
        let mut db = self.db()?;
        let tx = begin(&mut db)?;
        let existing: Option<i64> = tx
            .query_row("SELECT revoked FROM clients WHERE name=?1", [name], |r| {
                r.get(0)
            })
            .optional()?;
        let changed = match existing {
            Some(0) => return Ok(None),
            Some(_) => tx.execute(
                "UPDATE clients SET mac_key=?2, daily_cap=?3, revoked=0 WHERE name=?1 AND revoked=1",
                params![name, stored.as_slice(), daily_cap],
            )?,
            None => {
                let count: i64 = tx.query_row("SELECT count(*) FROM clients", [], |r| r.get(0))?;
                if count >= MAX_CLIENTS {
                    return Ok(None);
                }
                tx.execute(
                    "INSERT INTO clients(name,mac_key,daily_cap,revoked) VALUES(?1,?2,?3,0)",
                    params![name, stored.as_slice(), daily_cap],
                )?
            }
        };
        ensure!(changed == 1, "app admission update failed");
        tx.commit()?;
        Ok(Some(format!(
            "{KEY_PREFIX}{name}.{}",
            Base64UrlUnpadded::encode_string(&raw)
        )))
    }

    /// Revokes the named application and returns `true` if it exists, even if it was already revoked.
    pub fn revoke(&self, name: &str) -> Result<bool> {
        let mut db = self.db()?;
        let tx = begin(&mut db)?;
        let changed = tx.execute("UPDATE clients SET revoked=1 WHERE name=?1", [name])?;
        tx.commit()?;
        Ok(changed == 1)
    }

    pub fn set_cap(&self, name: &str, daily_cap: i64) -> Result<bool> {
        if !(1..=MAX_DAILY_CAP).contains(&daily_cap) {
            return Ok(false);
        }
        let mut db = self.db()?;
        let tx = begin(&mut db)?;
        let changed = tx.execute(
            "UPDATE clients SET daily_cap=?2 WHERE name=?1",
            params![name, daily_cap],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    pub fn list(&self, now: i64) -> Result<Vec<AppRow>> {
        let db = self.db()?;
        require_plain_schema(&db)?;
        let mut statement = db.prepare(
            "SELECT c.name, c.daily_cap, c.revoked, COALESCE(u.issued, 0) \
             FROM clients c LEFT JOIN usage u ON u.name=c.name AND u.day=?1 ORDER BY c.name",
        )?;
        let rows = statement
            .query_map([day_of(now)], |r| {
                Ok(AppRow {
                    name: r.get(0)?,
                    daily_cap: r.get(1)?,
                    revoked: r.get::<_, i64>(2)? == 1,
                    issued: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// During offline recovery, revoke every application and clear its usage in one transaction.
    /// This prevents restored rows from making a previously revoked key usable again.
    pub fn revoke_all_for_restore(&self) -> Result<()> {
        let mut db = self.db()?;
        let tx = begin(&mut db)?;
        tx.execute("UPDATE clients SET revoked=1", [])?;
        tx.execute("DELETE FROM usage", [])?;
        tx.commit()?;
        Ok(())
    }

    /// Charges one unit against the daily cap if `name` is an active application with quota left.
    pub(crate) fn reserve(&self, name: &str, now: i64) -> std::result::Result<(), Refusal> {
        let mut db = self.db().map_err(|_| Refusal::Unavailable)?;
        match reserve_in(&mut db, name, now) {
            Ok(outcome) => outcome,
            Err(_) => Err(Refusal::Unavailable),
        }
    }

    /// Checks a request proof and returns the application's name. The proof must come from an
    /// active application, be within `PROOF_WINDOW` seconds of `now`, verify, and carry a nonce
    /// that this process has not accepted. Nonces live in memory, so a restart forgets them;
    /// replaying a proof then still requires reading it from TLS within its window.
    pub(crate) fn authenticate(
        &self,
        request: &SignedRequest,
        now: i64,
    ) -> std::result::Result<String, Refusal> {
        let now = u64::try_from(now).map_err(|_| Refusal::Unavailable)?;
        let proof = &request.proof;
        if proof.time.abs_diff(now) > PROOF_WINDOW {
            return Err(Refusal::Unauthorized);
        }
        let stored: Option<Vec<u8>> = {
            let db = self.db().map_err(|_| Refusal::Unavailable)?;
            require_plain_schema(&db).map_err(|_| Refusal::Unavailable)?;
            db.query_row(
                "SELECT mac_key FROM clients WHERE name=?1 AND revoked=0",
                [&proof.name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| Refusal::Unavailable)?
        };
        let stored = stored.ok_or(Refusal::Unauthorized)?;
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(&stored).map_err(|_| Refusal::Unavailable)?;
        mac.update(&request.message);
        // A constant-time comparison.
        mac.verify_slice(&proof.mac)
            .map_err(|_| Refusal::Unauthorized)?;
        let mut nonces = self.nonces.lock().map_err(|_| Refusal::Unavailable)?;
        nonces.retain(|_, until| *until >= now);
        let entry = (proof.name.clone(), proof.nonce);
        if nonces.contains_key(&entry) {
            return Err(Refusal::Unauthorized);
        }
        if nonces.len() >= MAX_NONCES {
            return Err(Refusal::Unavailable);
        }
        nonces.insert(entry, proof.time.max(now) + PROOF_WINDOW);
        Ok(proof.name.clone())
    }

    /// Reports whether `name` is a registered, non-revoked application.
    pub(crate) fn is_active(&self, name: &str) -> Result<bool> {
        let db = self.db()?;
        require_plain_schema(&db)?;
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM clients WHERE name=?1 AND revoked=0)",
            [name],
            |row| row.get(0),
        )?)
    }
}

impl AppAdmission {
    pub fn new(clients: Arc<AppClients>, admission: Arc<AdmissionStore>) -> Self {
        Self {
            clients,
            admission,
            workers: Arc::new(Semaphore::new(ISSUE_CAPACITY)),
            scopes: false,
            max_token_lifetime: 0,
        }
    }

    /// Allows scoped codes. Enable this only when the Issuer serves type `0xDA7A`.
    pub fn with_scopes(mut self, enabled: bool) -> Self {
        self.scopes = enabled;
        self
    }

    pub fn with_max_token_lifetime(mut self, hours: u64) -> Self {
        self.max_token_lifetime = hours.saturating_mul(3600);
        self
    }

    /// Commits the charge to the quota before provisioning a code, so a provisioning failure leaves the unit spent.
    fn issue(
        &self,
        name: &str,
        scope: Option<&[u8]>,
        now: i64,
    ) -> std::result::Result<String, Refusal> {
        self.issue_for(name, scope, None, now)
    }

    fn issue_for(
        &self,
        name: &str,
        scope: Option<&[u8]>,
        expires: Option<u64>,
        now: i64,
    ) -> std::result::Result<String, Refusal> {
        self.clients.reserve(name, now)?;
        match (scope, expires) {
            (None, _) => self.admission.provision(now),
            (Some(scope), None) => self.admission.provision_scoped(now, scope),
            (Some(scope), Some(expires)) => {
                self.admission.provision_scoped_until(now, scope, expires)
            }
        }
        .map_err(|_| Refusal::Unavailable)
    }
}

pub(crate) const ADMISSION_PATH: &str = "/freebird/app/admission";

pub fn router(app: Arc<AppAdmission>) -> Router {
    Router::new()
        .route(ADMISSION_PATH, post(admission))
        .with_state(app)
}

pub(crate) fn unauthorized() -> Response {
    let mut response = no_store(StatusCode::UNAUTHORIZED);
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static(PROOF_SCHEME),
    );
    response
}

/// Reads the optional `Freebird-Scope` header. One valid scope of 1 to 128 visible ASCII
/// characters is accepted; a repeated, empty, or invalid header is refused, so that a mistake
/// cannot silently yield an unscoped code.
pub(crate) fn requested_scope(headers: &HeaderMap) -> std::result::Result<Option<Vec<u8>>, ()> {
    let mut values = headers.get_all("freebird-scope").iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() || !valid_scope(first.as_bytes()) {
        return Err(());
    }
    Ok(Some(first.as_bytes().to_vec()))
}

fn requested_expiry(headers: &HeaderMap, enabled: bool) -> std::result::Result<Option<u64>, ()> {
    let mut values = headers.get_all("freebird-expires").iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if !enabled || values.next().is_some() {
        return Err(());
    }
    let text = first.to_str().map_err(|_| ())?;
    parse_expiry(text).map(Some).ok_or(())
}

fn expiry_for(now: u64, max: u64, explicit: Option<u64>) -> Option<u64> {
    let min = now.checked_add(3600)?;
    let limit = now.checked_add(max)?;
    let expires = explicit.unwrap_or_else(|| {
        let day = limit / 86400 * 86400;
        if day >= min {
            day
        } else {
            limit / 3600 * 3600
        }
    });
    (expires >= min && expires <= limit && expires.is_multiple_of(3600)).then_some(expires)
}

/// The Issuer's scoped-code settings: whether it serves type `0xDA7A`, and its lifetime cap in
/// seconds (0 for none). App admission, the operator's live command, and the puzzle apply them alike.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScopedPolicy {
    enabled: bool,
    max_token_lifetime: u64,
}

impl ScopedPolicy {
    /// `enabled` is whether public metadata is on. `max_token_lifetime_hours` is the configured cap.
    pub fn new(enabled: bool, max_token_lifetime_hours: u64) -> Self {
        Self {
            enabled,
            max_token_lifetime: max_token_lifetime_hours.saturating_mul(3600),
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }
}

/// Why a scoped code's explicit expiry was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiryRefusal {
    /// An explicit expiry needs a lifetime cap, because without one scoped codes do not expire.
    NeedsLifetime,
    /// The expiry is not a whole hour between one hour from now and the lifetime cap.
    OutOfRange,
}

/// The expiry of a scoped code under the shared rules. Without a lifetime cap (`max == 0`) the code
/// does not expire, and an explicit expiry is refused. With a cap, the code takes `explicit`, or the
/// default expiry when none is given: the end of the UTC day if that is at least an hour away, or
/// else the last whole hour before the cap.
pub(crate) fn scoped_expiry(
    now: u64,
    max: u64,
    explicit: Option<u64>,
) -> std::result::Result<Option<u64>, ExpiryRefusal> {
    if max == 0 {
        return match explicit {
            Some(_) => Err(ExpiryRefusal::NeedsLifetime),
            None => Ok(None),
        };
    }
    expiry_for(now, max, explicit)
        .map(Some)
        .ok_or(ExpiryRefusal::OutOfRange)
}

/// Parses a decimal expiry that is a nonzero whole hour. Only ASCII digits are accepted.
pub fn parse_expiry(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let expires: u64 = text.parse().ok()?;
    (expires != 0 && expires.is_multiple_of(3600)).then_some(expires)
}

/// Why a scoped code was not provisioned.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ScopedError {
    /// Public metadata is off, so the Issuer does not serve type `0xDA7A`.
    MetadataOff,
    Scope,
    Expiry(ExpiryRefusal),
    Unavailable,
}

/// Provisions one scoped code under the shared rules and returns it with its expiry, if any.
/// The live operator command, the scoped puzzle, and app admission all call this or its parts.
pub(crate) fn provision_scoped(
    store: &AdmissionStore,
    policy: ScopedPolicy,
    now: i64,
    scope: &[u8],
    explicit: Option<u64>,
) -> std::result::Result<(String, Option<u64>), ScopedError> {
    if !policy.enabled {
        return Err(ScopedError::MetadataOff);
    }
    if !valid_scope(scope) {
        return Err(ScopedError::Scope);
    }
    let clock = u64::try_from(now).map_err(|_| ScopedError::Unavailable)?;
    let expires =
        scoped_expiry(clock, policy.max_token_lifetime, explicit).map_err(ScopedError::Expiry)?;
    let code = match expires {
        Some(expires) => store.provision_scoped_until(now, scope, expires),
        None => store.provision_scoped(now, scope),
    }
    .map_err(|_| ScopedError::Unavailable)?;
    Ok((code, expires))
}

async fn admission(State(app): State<Arc<AppAdmission>>, request: Request) -> Response {
    admission_with_clock(app, request, now_seconds).await
}

async fn admission_with_clock(
    app: Arc<AppAdmission>,
    request: Request,
    clock: impl FnOnce() -> Option<i64> + Send + 'static,
) -> Response {
    let (parts, body) = request.into_parts();
    // Enforce the server-to-server requirement for an empty body with a limit of zero bytes.
    if to_bytes(body, 0).await.is_err() {
        return no_store(StatusCode::BAD_REQUEST);
    }
    let signed = match SignedRequest::new(&parts.headers, "POST", ADMISSION_PATH, &[]) {
        Ok(signed) => signed,
        Err(Refusal::BadRequest) => return no_store(StatusCode::BAD_REQUEST),
        Err(_) => return unauthorized(),
    };
    // Refuse a scope that is malformed or not served by this Issuer before the credential
    // lookup, because that lookup also charges the quota.
    let scope = match requested_scope(&parts.headers) {
        Ok(Some(_)) if !app.scopes => return no_store(StatusCode::BAD_REQUEST),
        Ok(scope) => scope,
        Err(()) => return no_store(StatusCode::BAD_REQUEST),
    };
    let explicit = match requested_expiry(
        &parts.headers,
        app.max_token_lifetime > 0 && scope.is_some(),
    ) {
        Ok(expires) => expires,
        Err(()) => return no_store(StatusCode::BAD_REQUEST),
    };
    let permit = match app.workers.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => return no_store(StatusCode::TOO_MANY_REQUESTS),
    };
    // Move the permit into the blocking job so that cancelling the request cannot free it before the job ends.
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let now = clock().ok_or(Refusal::Unavailable)?;
        let name = app.clients.authenticate(&signed, now)?;
        let expires = match scope {
            Some(_) => scoped_expiry(
                u64::try_from(now).map_err(|_| Refusal::Unavailable)?,
                app.max_token_lifetime,
                explicit,
            )
            .map_err(|_| Refusal::BadRequest)?,
            None => None,
        };
        let code = match expires {
            Some(_) => app.issue_for(&name, scope.as_deref(), expires, now)?,
            None => app.issue(&name, scope.as_deref(), now)?,
        };
        Ok((code, scope, expires))
    })
    .await;
    match result {
        Ok(Ok((code, None, _))) => no_store(Json(serde_json::json!({ "admission": code }))),
        // The scope is visible ASCII, so it is valid UTF-8.
        Ok(Ok((code, Some(scope), None))) => no_store(Json(serde_json::json!({
            "admission": code,
            "scope": String::from_utf8_lossy(&scope),
        }))),
        Ok(Ok((code, Some(scope), Some(expires)))) => no_store(Json(serde_json::json!({
            "admission": code, "scope": String::from_utf8_lossy(&scope), "expires": expires,
        }))),
        Ok(Err(Refusal::BadRequest)) => no_store(StatusCode::BAD_REQUEST),
        Ok(Err(Refusal::Unauthorized)) => unauthorized(),
        Ok(Err(Refusal::Capped { retry_after })) => {
            let mut response = no_store(StatusCode::TOO_MANY_REQUESTS);
            if let Ok(value) = HeaderValue::from_str(&retry_after.to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
            response
        }
        Ok(Err(Refusal::Unavailable)) | Err(_) => no_store(StatusCode::SERVICE_UNAVAILABLE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::BrowserOrigin;
    use crate::issuer::{self, Issuer};
    use crate::pow::{self, Pow};
    use axum::{body::Body, http::Method};
    use std::os::unix::fs::symlink;
    use tower::Service;

    const PATH: &str = "/freebird/app/admission";
    const NOW: i64 = 20_000 * DAY;

    fn fixture() -> (tempfile::TempDir, Arc<AppAdmission>) {
        let dir = tempfile::tempdir().unwrap();
        AdmissionStore::initialize(
            dir.path().join("admission.sqlite"),
            dir.path().join("generation"),
        )
        .unwrap();
        let admission = Arc::new(
            AdmissionStore::open(
                dir.path().join("admission.sqlite"),
                dir.path().join("generation"),
            )
            .unwrap(),
        );
        initialize(dir.path()).unwrap();
        let clients = Arc::new(AppClients::open(dir.path()).unwrap());
        (dir, Arc::new(AppAdmission::new(clients, admission)))
    }

    fn key_for(name: &str, raw: &[u8; 32]) -> String {
        format!(
            "{KEY_PREFIX}{name}.{}",
            Base64UrlUnpadded::encode_string(raw)
        )
    }

    fn post(authorization: Option<&str>) -> Request {
        let mut builder = Request::builder().method(Method::POST).uri(PATH);
        if let Some(value) = authorization {
            builder = builder.header(header::AUTHORIZATION, value);
        }
        builder.body(Body::empty()).unwrap()
    }

    /// A proof for an empty admission request without covered headers, at the real clock.
    fn proof(key: &str) -> String {
        authorization(
            key,
            "POST",
            PATH,
            &HeaderMap::new(),
            &[],
            now_seconds().unwrap() as u64,
        )
        .unwrap()
    }

    /// Adds a proof over the request's first scope and expiry, at `time`. A repeated header is
    /// left uncovered, because the Issuer refuses such requests with 400 before checking proofs.
    fn sign(mut request: Request, key: &str, time: i64) -> Request {
        let mut covered = HeaderMap::new();
        for name in SIGNED_HEADERS {
            if let Some(value) = request.headers().get(name) {
                covered.insert(name, value.clone());
            }
        }
        let value = authorization(key, "POST", PATH, &covered, &[], time as u64).unwrap();
        request
            .headers_mut()
            .insert(header::AUTHORIZATION, value.parse().unwrap());
        request
    }

    fn signed_post(key: &str) -> Request {
        sign(post(None), key, now_seconds().unwrap())
    }

    async fn body_code(response: Response) -> String {
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["admission"].as_str().unwrap().to_owned()
    }

    fn list(app: &AppAdmission) -> Vec<(String, i64, i64, bool)> {
        app.clients
            .list(now_seconds().unwrap())
            .unwrap()
            .into_iter()
            .map(|row| (row.name, row.daily_cap, row.issued, row.revoked))
            .collect()
    }

    #[test]
    fn store_is_explicit_refuses_existing_symlinks_and_locked_state() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let dir = tempfile::tempdir().unwrap();
        assert!(!enabled(dir.path()).unwrap());
        assert!(AppClients::open(dir.path()).is_err());
        initialize(dir.path()).unwrap();
        assert!(enabled(dir.path()).unwrap());
        assert!(initialize(dir.path()).is_err());
        let open = AppClients::open(dir.path()).unwrap();
        assert!(AppClients::open(dir.path()).is_err(), "lock must exclude");
        drop(open);
        AppClients::open(dir.path()).unwrap();
        for name in [DB, "app-clients.sqlite.lock"] {
            assert_eq!(
                fs::metadata(dir.path().join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        fs::remove_file(dir.path().join(DB)).unwrap();
        fs::write(dir.path().join("target"), b"not state").unwrap();
        symlink(dir.path().join("target"), dir.path().join(DB)).unwrap();
        assert!(enabled(dir.path()).is_err());
        assert!(initialize(dir.path()).is_err());
        assert!(AppClients::open(dir.path()).is_err());
        assert_eq!(fs::read(dir.path().join("target")).unwrap(), b"not state");
    }

    #[test]
    fn strict_schema_refuses_extra_objects_and_altered_tables() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let dir = tempfile::tempdir().unwrap();
        initialize(dir.path()).unwrap();
        let path = dir.path().join(DB);
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE VIEW extra AS SELECT * FROM usage")
            .unwrap();
        assert!(AppClients::open(dir.path()).is_err());
        Connection::open(&path)
            .unwrap()
            .execute_batch("DROP VIEW extra")
            .unwrap();
        AppClients::open(dir.path()).unwrap();
        Connection::open(&path)
            .unwrap()
            .execute_batch("ALTER TABLE usage RENAME TO usage_old")
            .unwrap();
        assert!(AppClients::open(dir.path()).is_err());
    }

    #[test]
    fn names_caps_and_client_count_are_validated() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (_dir, app) = fixture();
        for name in ["", "-a", "A", "a_b", "a.b", "a b", &"a".repeat(65)] {
            assert!(!valid_name(name), "{name}");
            assert_eq!(app.clients.add(name, 1).unwrap(), None, "{name}");
        }
        assert!(valid_name("a") && valid_name("0-x") && valid_name(&"a".repeat(64)));
        for cap in [0, -1, MAX_DAILY_CAP + 1] {
            assert_eq!(app.clients.add("alpha", cap).unwrap(), None);
        }
        {
            let mut db = app.clients.db().unwrap();
            let tx = db.transaction().unwrap();
            for index in 0..MAX_CLIENTS {
                let hash: [u8; 32] = Sha256::digest(index.to_le_bytes()).into();
                tx.execute(
                    "INSERT INTO clients(name,mac_key,daily_cap,revoked) VALUES(?1,?2,1,1)",
                    params![format!("c{index}"), hash.as_slice()],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        assert_eq!(app.clients.add("overflow", 1).unwrap(), None);
        // Reactivating a revoked name reuses its row, so it succeeds even at the client limit.
        assert!(app.clients.add("c0", 1).unwrap().is_some());
    }

    #[test]
    fn quota_is_per_app_per_utc_day_and_old_usage_is_pruned() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (_dir, app) = fixture();
        app.clients.add("alpha", 2).unwrap().unwrap();
        let hash = "alpha";
        let day = NOW;
        let first = app.issue(hash, None, day + 10).unwrap();
        assert_eq!(first.len(), 43);
        assert!(app.admission.consume(&first, day + 10).unwrap());
        let second = app.issue(hash, None, day + 20).unwrap();
        assert_ne!(first, second);
        assert!(app.admission.consume(&second, day + 20).unwrap());
        assert_eq!(
            app.issue(hash, None, day + 30),
            Err(Refusal::Capped {
                retry_after: DAY - 30
            })
        );
        assert_eq!(
            app.issue(hash, None, day + DAY - 1),
            Err(Refusal::Capped { retry_after: 1 })
        );
        let next = app.issue(hash, None, day + DAY).unwrap();
        assert!(app.admission.consume(&next, day + DAY).unwrap());
        // On day 20003, pruning removes usage from day 20000 because it is more than two days old.
        app.issue(hash, None, day + 3 * DAY).unwrap();
        let rows: Vec<i64> = {
            let db = app.clients.db().unwrap();
            let mut statement = db.prepare("SELECT day FROM usage ORDER BY day").unwrap();
            statement
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        assert_eq!(rows, vec![day_of(day) + 1, day_of(day) + 3]);
        assert_eq!(
            app.clients.reserve("missing", day),
            Err(Refusal::Unauthorized)
        );
    }

    #[test]
    fn keys_and_proofs_must_be_exact_and_canonical() {
        let raw = [7u8; 32];
        let key = key_for("alpha", &raw);
        assert_eq!(parse_key(&key), Some(("alpha".to_owned(), raw)));
        let secret = &key["fba_alpha.".len()..];
        let other_last = if secret.ends_with('B') { 'C' } else { 'B' };
        for invalid in [
            format!("fba_{secret}"),
            format!("fba_Alpha.{secret}"),
            format!("fba_.{secret}"),
            format!("fbb_alpha.{secret}"),
            format!("fba_alpha.{}", &secret[..42]),
            format!("fba_alpha.{}{other_last}", &secret[..42]),
            format!("fba_alpha.{secret}A"),
            format!("fba_alpha:{secret}"),
        ] {
            assert_eq!(parse_key(&invalid), None, "{invalid}");
        }

        let headers = |values: &[&str]| {
            let mut map = HeaderMap::new();
            for value in values {
                map.append(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
            }
            map
        };
        let valid =
            authorization(&key, "POST", PATH, &HeaderMap::new(), &[], 1_700_000_000).unwrap();
        let parsed = parse_proof(&headers(&[&valid])).unwrap();
        assert_eq!(
            (parsed.name.as_str(), parsed.time),
            ("alpha", 1_700_000_000)
        );
        let (nonce, mac) = (
            Base64UrlUnpadded::encode_string(&parsed.nonce),
            Base64UrlUnpadded::encode_string(&parsed.mac),
        );
        let field = |app: &str, time: &str, nonce: &str, mac: &str| {
            format!("Freebird-App app=\"{app}\", time=\"{time}\", nonce=\"{nonce}\", mac=\"{mac}\"")
        };
        assert_eq!(valid, field("alpha", "1700000000", &nonce, &mac));
        for value in [
            format!("Bearer {key}"),
            key.clone(),
            field("Alpha", "1700000000", &nonce, &mac),
            field("alpha", "01700000000", &nonce, &mac),
            field("alpha", "+1700000000", &nonce, &mac),
            field("alpha", "18446744073709551616", &nonce, &mac),
            field("alpha", "1700000000", &nonce[..21], &mac),
            field("alpha", "1700000000", &format!("{nonce}="), &mac),
            field("alpha", "1700000000", &nonce, &mac[..42]),
            valid.replace("Freebird-App ", "freebird-app "),
            valid.replace(", ", ","),
            valid.replacen("app=", "name=", 1),
            format!("{valid}, extra=\"1\""),
            format!("{valid} "),
            format!(
                "Freebird-App time=\"1700000000\", app=\"alpha\", nonce=\"{nonce}\", mac=\"{mac}\""
            ),
        ] {
            assert!(parse_proof(&headers(&[&value])).is_none(), "{value}");
        }
        assert!(parse_proof(&headers(&[])).is_none());
        assert!(
            parse_proof(&headers(&[&valid, &valid])).is_none(),
            "duplicate Authorization headers must be refused"
        );
    }

    #[test]
    fn proofs_are_bound_to_the_request_fresh_and_accepted_once() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (_dir, app) = fixture();
        let key = app.clients.add("alpha", 5).unwrap().unwrap();
        let other = app.clients.add("beta", 5).unwrap().unwrap();
        let now = NOW as u64;
        let scoped = || {
            let mut map = HeaderMap::new();
            map.insert("freebird-scope", HeaderValue::from_static("ballot:1"));
            map
        };
        let request = |authorization: &str, headers: HeaderMap, path: &str, body: &[u8]| {
            let mut headers = headers;
            headers.insert(header::AUTHORIZATION, authorization.parse().unwrap());
            SignedRequest::new(&headers, "POST", path, body)
        };
        let check = |authorization: &str, headers: HeaderMap, path: &str, body: &[u8], at: u64| {
            app.clients
                .authenticate(&request(authorization, headers, path, body)?, at as i64)
        };
        let value = authorization(&key, "POST", PATH, &scoped(), b"", now).unwrap();
        assert_eq!(
            check(&value, scoped(), PATH, b"", now),
            Ok("alpha".to_owned())
        );
        // The same proof is accepted once.
        assert_eq!(
            check(&value, scoped(), PATH, b"", now),
            Err(Refusal::Unauthorized)
        );
        // A proof covers the scope, the path, the body, and the application's own key.
        let value = authorization(&key, "POST", PATH, &scoped(), b"", now).unwrap();
        for (headers, path, body) in [
            (HeaderMap::new(), PATH, &b""[..]),
            (scoped(), "/freebird/app/reverse", &b""[..]),
            (scoped(), PATH, &b"x"[..]),
        ] {
            assert_eq!(
                check(&value, headers, path, body, now),
                Err(Refusal::Unauthorized)
            );
        }
        let forged = value.replace("app=\"alpha\"", "app=\"beta\"");
        assert_eq!(
            check(&forged, scoped(), PATH, b"", now),
            Err(Refusal::Unauthorized)
        );
        let unknown = key_for("gamma", &[9; 32]);
        let wrong = key_for("alpha", &[9; 32]);
        for key in [&unknown, &wrong] {
            let value = authorization(key, "POST", PATH, &scoped(), b"", now).unwrap();
            assert_eq!(
                check(&value, scoped(), PATH, b"", now),
                Err(Refusal::Unauthorized)
            );
        }
        // The proof's time must be within the window of the Issuer's clock.
        for (time, accepted) in [
            (now - PROOF_WINDOW, true),
            (now + PROOF_WINDOW, true),
            (now - PROOF_WINDOW - 1, false),
            (now + PROOF_WINDOW + 1, false),
        ] {
            let value = authorization(&other, "POST", PATH, &scoped(), b"", time).unwrap();
            assert_eq!(
                check(&value, scoped(), PATH, b"", now).is_ok(),
                accepted,
                "{time}"
            );
        }
        // A repeated covered header is a bad request.
        let mut repeated = scoped();
        repeated.append("freebird-scope", HeaderValue::from_static("ballot:2"));
        assert!(matches!(
            request(&value, repeated, PATH, b""),
            Err(Refusal::BadRequest)
        ));
        // A revoked application's proofs are refused.
        assert!(app.clients.revoke("alpha").unwrap());
        let value = authorization(&key, "POST", PATH, &scoped(), b"", now).unwrap();
        assert_eq!(
            check(&value, scoped(), PATH, b"", now),
            Err(Refusal::Unauthorized)
        );
        // Accepted nonces are forgotten once their proofs expire.
        let late = now + 3 * PROOF_WINDOW;
        let value = authorization(&other, "POST", PATH, &scoped(), b"", late).unwrap();
        assert!(check(&value, scoped(), PATH, b"", late).is_ok());
        assert_eq!(app.clients.nonces.lock().unwrap().len(), 1);
    }

    #[test]
    fn stores_with_bearer_key_hashes_are_refused_without_migration() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let dir = tempfile::tempdir().unwrap();
        initialize(dir.path()).unwrap();
        Connection::open(dir.path().join(DB))
            .unwrap()
            .execute_batch("ALTER TABLE clients RENAME COLUMN mac_key TO key_hash")
            .unwrap();
        let error = AppClients::open(dir.path()).err().unwrap().to_string();
        assert!(error.contains("cannot be migrated"), "{error}");
    }

    #[tokio::test]
    async fn handler_admits_per_request_and_refuses_bad_credentials_generically() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, app) = fixture();
        let key = app.clients.add("alpha", 5).unwrap().unwrap();
        assert!(key.starts_with("fba_alpha.") && parse_key(&key).is_some());
        let response = admission(State(app.clone()), signed_post(&key)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let code = body_code(response).await;
        assert_eq!(code.len(), 43);
        let response = admission(State(app.clone()), signed_post(&key)).await;
        let second = body_code(response).await;
        assert_ne!(code, second);
        let now = now_seconds().unwrap();
        assert!(app.admission.consume(&code, now).unwrap());
        assert!(!app.admission.consume(&code, now).unwrap());
        assert!(app.admission.consume(&second, now).unwrap());

        let unknown = key_for("alpha", &[9; 32]);
        let truncated = proof(&key);
        for value in [
            None,
            Some(proof(&unknown)),
            Some(truncated[..truncated.len() - 2].to_owned() + "\""),
            Some(format!("Bearer {key}")),
            Some(key.clone()),
        ] {
            let response = admission(State(app.clone()), post(value.as_deref())).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Freebird-App");
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
        // A replayed proof is refused.
        let replayed = proof(&key);
        assert_eq!(
            admission(State(app.clone()), post(Some(&replayed)))
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            admission(State(app.clone()), post(Some(&replayed)))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let mut duplicated = signed_post(&key);
        duplicated
            .headers_mut()
            .append(header::AUTHORIZATION, proof(&key).parse().unwrap());
        assert_eq!(
            admission(State(app.clone()), duplicated).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let with_body = Request::builder()
            .method(Method::POST)
            .uri(PATH)
            .header(header::AUTHORIZATION, proof(&key))
            .body(Body::from("x"))
            .unwrap();
        assert_eq!(
            admission(State(app.clone()), with_body).await.status(),
            StatusCode::BAD_REQUEST
        );
        // Refused requests leave the quota unchanged.
        assert_eq!(list(&app)[0].2, 3);

        assert!(app.clients.revoke("alpha").unwrap());
        assert!(!app.clients.revoke("missing").unwrap());
        assert_eq!(
            admission(State(app.clone()), signed_post(&key))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    fn scoped(scopes: &[&str]) -> Request {
        let mut request = post(None);
        for scope in scopes {
            request
                .headers_mut()
                .append("freebird-scope", scope.parse().unwrap());
        }
        request
    }

    fn scoped_post(key: &str, scopes: &[&str]) -> Request {
        sign(scoped(scopes), key, now_seconds().unwrap())
    }

    #[tokio::test]
    async fn expiring_scoped_codes_round_default_and_explicit_bounds_without_charging_refusals() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        assert_eq!(
            expiry_for(NOW as u64 + 123, 48 * 3600, None),
            Some(NOW as u64 + 2 * DAY as u64)
        );
        assert_eq!(
            expiry_for(NOW as u64 + 23 * 3600 + 1800, 24 * 3600, None),
            Some(NOW as u64 + 47 * 3600)
        );
        let now = NOW + 123;
        let default = expiry_for(now as u64, 2 * 3600, None).unwrap();
        assert_eq!(default, NOW as u64 + 7200);
        assert!(default >= now as u64 + 3600);
        assert_eq!(
            expiry_for(NOW as u64, 7200, Some(NOW as u64 + 3600)),
            Some(NOW as u64 + 3600)
        );
        assert_eq!(
            expiry_for(NOW as u64, 7200, Some(NOW as u64 + 7200)),
            Some(NOW as u64 + 7200)
        );
        let (_dir, plain) = fixture();
        let app = Arc::new(
            AppAdmission::new(plain.clients.clone(), plain.admission.clone())
                .with_scopes(true)
                .with_max_token_lifetime(2),
        );
        let key = app.clients.add("alpha", 10).unwrap().unwrap();
        for headers in [
            vec!["".to_owned()],
            vec!["+3600".to_owned()],
            vec!["-1".to_owned()],
            vec!["1.5".to_owned()],
            vec!["18446744073709551616".to_owned()],
            vec![(NOW + 3600).to_string()], // Less than an hour from non-aligned now.
            vec![(NOW + 10800).to_string()],
            vec![(NOW + 7201).to_string()],
            vec![(NOW + 7200).to_string(), (NOW + 7200).to_string()],
        ] {
            let mut request = scoped(&["ballot:1"]);
            for value in headers {
                request
                    .headers_mut()
                    .append("freebird-expires", value.parse().unwrap());
            }
            let request = sign(request, &key, now);
            assert_eq!(
                admission_with_clock(app.clone(), request, move || Some(now))
                    .await
                    .status(),
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(app.clients.list(now).unwrap()[0].issued, 0);
        for explicit in [None, Some(default)] {
            let mut request = scoped(&["ballot:1"]);
            if let Some(expires) = explicit {
                request
                    .headers_mut()
                    .insert("freebird-expires", expires.to_string().parse().unwrap());
            }
            let request = sign(request, &key, now);
            let response = admission_with_clock(app.clone(), request, move || Some(now)).await;
            assert_eq!(response.status(), StatusCode::OK);
            let value: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap())
                    .unwrap();
            assert_eq!(value["scope"], "ballot:1");
            assert_eq!(value["expires"], default);
            assert!(app
                .admission
                .consume_scoped_until(
                    value["admission"].as_str().unwrap(),
                    b"ballot:1",
                    default,
                    now
                )
                .unwrap());
        }
        let off = Arc::new(
            AppAdmission::new(app.clients.clone(), app.admission.clone()).with_scopes(true),
        );
        let mut request = scoped(&["ballot:1"]);
        request
            .headers_mut()
            .insert("freebird-expires", default.to_string().parse().unwrap());
        let request = sign(request, &key, now);
        assert_eq!(
            admission_with_clock(off, request, move || Some(now))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        let mut request = post(None);
        request
            .headers_mut()
            .insert("freebird-expires", default.to_string().parse().unwrap());
        let request = sign(request, &key, now);
        assert_eq!(
            admission_with_clock(app.clone(), request, move || Some(now))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(app.clients.list(now).unwrap()[0].issued, 2);
    }

    #[tokio::test]
    async fn scoped_codes_need_the_feature_and_one_valid_scope() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, plain) = fixture();
        let key = plain.clients.add("alpha", 5).unwrap().unwrap();
        // Without type 0xDA7A issuance, a scope is refused before the quota is charged.
        let response = admission(State(plain.clone()), scoped_post(&key, &["ballot:1"])).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(list(&plain)[0].2, 0);

        let (_dir, app) = fixture();
        let app = Arc::new(
            AppAdmission::new(app.clients.clone(), app.admission.clone()).with_scopes(true),
        );
        let key = app.clients.add("alpha", 5).unwrap().unwrap();
        let response = admission(State(app.clone()), scoped_post(&key, &["ballot:1"])).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["scope"], "ballot:1");
        let code = value["admission"].as_str().unwrap();
        let now = now_seconds().unwrap();
        assert!(!app.admission.consume(code, now).unwrap());
        assert!(!app
            .admission
            .consume_scoped(code, b"ballot:2", now)
            .unwrap());
        assert!(app
            .admission
            .consume_scoped(code, b"ballot:1", now)
            .unwrap());
        // Repeated, empty, or invalid scopes are refused without charging the quota.
        for scopes in [&["a", "b"][..], &[""], &["has space"]] {
            let response = admission(State(app.clone()), scoped_post(&key, scopes)).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{scopes:?}");
        }
        // Unknown credentials with a valid scope are 401. A malformed scope is refused before
        // credentials are looked up, since that lookup charges the quota.
        let response = admission(
            State(app.clone()),
            scoped_post(&key_for("alpha", &[9; 32]), &["ballot:1"]),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(list(&app)[0].2, 1);
        // Unscoped requests still get unscoped codes.
        let code = body_code(admission(State(app.clone()), signed_post(&key)).await).await;
        assert!(app.admission.consume(&code, now).unwrap());
    }

    #[tokio::test]
    async fn busy_is_429_without_spending_quota_and_cap_is_429_with_retry_after() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, app) = fixture();
        let key = app.clients.add("alpha", 1).unwrap().unwrap();
        let permits = app
            .workers
            .clone()
            .acquire_many_owned(ISSUE_CAPACITY as u32)
            .await
            .unwrap();
        assert_eq!(
            admission(State(app.clone()), signed_post(&key))
                .await
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        drop(permits);
        assert_eq!(list(&app)[0].2, 0, "busy refusal must not spend quota");
        let response = admission(State(app.clone()), signed_post(&key)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let response = admission(State(app.clone()), signed_post(&key)).await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry: i64 = response.headers()[header::RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=DAY).contains(&retry), "{retry}");
        assert!(response.headers().get(header::CACHE_CONTROL).is_some());
    }

    #[tokio::test]
    async fn provisioning_failure_burns_quota_and_is_503() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (dir, app) = fixture();
        let key = app.clients.add("beta", 1).unwrap().unwrap();
        let db = Connection::open(dir.path().join("admission.sqlite")).unwrap();
        db.execute_batch("CREATE VIEW extra AS SELECT * FROM invitations")
            .unwrap();
        assert_eq!(
            admission(State(app.clone()), signed_post(&key))
                .await
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        db.execute_batch("DROP VIEW extra").unwrap();
        assert_eq!(list(&app)[0].2, 1, "failed provisioning burns the unit");
        assert_eq!(
            admission(State(app.clone()), signed_post(&key))
                .await
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn recovery_revokes_everything_and_reactivation_gets_a_new_key() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, app) = fixture();
        let old = app.clients.add("alpha", 5).unwrap().unwrap();
        let other = app.clients.add("beta", 5).unwrap().unwrap();
        assert!(
            app.clients.add("alpha", 5).unwrap().is_none(),
            "active name"
        );
        assert_eq!(
            admission(State(app.clone()), signed_post(&old))
                .await
                .status(),
            StatusCode::OK
        );
        app.clients.revoke_all_for_restore().unwrap();
        assert_eq!(
            list(&app),
            vec![
                ("alpha".to_owned(), 5, 0, true),
                ("beta".to_owned(), 5, 0, true)
            ]
        );
        for key in [&old, &other] {
            assert_eq!(
                admission(State(app.clone()), signed_post(key))
                    .await
                    .status(),
                StatusCode::UNAUTHORIZED
            );
        }
        let fresh = app.clients.add("alpha", 3).unwrap().unwrap();
        assert_ne!(fresh, old);
        assert_eq!(
            admission(State(app.clone()), signed_post(&fresh))
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            admission(State(app.clone()), signed_post(&old))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(list(&app)[0], ("alpha".to_owned(), 3, 1, false));
    }

    #[tokio::test]
    async fn app_route_has_no_browser_cors_even_when_browser_origin_is_configured() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (dir, app) = fixture();
        let key_path = dir.path().join("issuer-keys.sqlite");
        Issuer::initialize_key(&key_path).unwrap();
        pow::initialize(dir.path()).unwrap();
        let pow = Arc::new(Pow::open(dir.path(), app.admission.clone()).unwrap());
        let issuer = Arc::new(
            Issuer::open(
                key_path,
                app.admission.clone(),
                "issuer.test",
                "https://issuer.test/private-token/issue",
                now_seconds().unwrap() as u64,
            )
            .unwrap(),
        );
        let key = app.clients.add("alpha", 10).unwrap().unwrap();
        let origin = BrowserOrigin::parse("https://origin.example").unwrap();
        // Share the issuer and PoW instances between routers so that each file lock has only one owner.
        let plain = issuer::router_with(issuer.clone(), Some(pow.clone()), Some(origin.clone()));
        let router = issuer::with_app_admission(
            issuer::router_with(issuer, Some(pow), Some(origin)),
            Some(app.clone()),
        );
        for origin in ["https://origin.example", "https://other.example"] {
            for method in [Method::OPTIONS, Method::GET] {
                let response = router
                    .clone()
                    .call(
                        Request::builder()
                            .method(method)
                            .uri(PATH)
                            .header(header::ORIGIN, origin)
                            .header(header::AUTHORIZATION, proof(&key))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert!(!response
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
                assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
            }
            let response = router
                .clone()
                .call(
                    Request::builder()
                        .method(Method::POST)
                        .uri(PATH)
                        .header(header::ORIGIN, origin)
                        .header(header::AUTHORIZATION, proof(&key))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert!(!response
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
            assert!(!response.headers().contains_key(header::VARY));
        }
        // Omitting the application route leaves the endpoint unrouted, so requests return HTTP 404.
        let response = plain.clone().call(signed_post(&key)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn scoped_expiry_rules_are_deterministic() {
        let base: u64 = 10 * 86_400;
        // Without a lifetime cap, a scoped code does not expire, and an explicit expiry is refused.
        assert_eq!(scoped_expiry(base + 100, 0, None), Ok(None));
        assert_eq!(
            scoped_expiry(base + 100, 0, Some(base + 5 * 3600)),
            Err(ExpiryRefusal::NeedsLifetime)
        );
        // Default: the last whole hour before a two-hour cap, when the end of the day is too close.
        assert_eq!(scoped_expiry(base + 100, 7200, None), Ok(Some(base + 7200)));
        // Default: the end of the UTC day when it is at least an hour away.
        assert_eq!(
            scoped_expiry(base + 40_000, 2 * 86_400, None),
            Ok(Some(base + 2 * 86_400))
        );
        // Explicit: a whole hour between one hour from now and the cap is used as given.
        assert_eq!(
            scoped_expiry(base + 100, 7200, Some(base + 7200)),
            Ok(Some(base + 7200))
        );
        // Explicit: outside the window, not a whole hour, or past the clock's range is refused.
        for explicit in [base + 3600, base + 10_800, base + 7201] {
            assert_eq!(
                scoped_expiry(base + 100, 7200, Some(explicit)),
                Err(ExpiryRefusal::OutOfRange),
                "{explicit}"
            );
        }
        assert_eq!(
            scoped_expiry(u64::MAX - 100, 7200, None),
            Err(ExpiryRefusal::OutOfRange)
        );
    }

    #[test]
    fn expiry_text_accepts_only_nonzero_whole_hours_in_digits() {
        assert_eq!(parse_expiry("3600"), Some(3600));
        assert_eq!(parse_expiry("03600"), Some(3600));
        for invalid in ["", "0", "3601", "+3600", "-3600", "3600 ", "1e3"] {
            assert_eq!(parse_expiry(invalid), None, "{invalid}");
        }
    }
}
