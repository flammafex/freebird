//! An application server presents its own secret to obtain a single-use admission code.
//! Each application has a separate cap for each UTC day. Initializing the separate
//! SQLite file enables application admission. If the database is rolled back, run
//! offline recovery to revoke every application's key.
//!
//! When the Issuer serves type `0xDA7A`, an application can ask for a scoped code by sending
//! one `Freebird-Scope` header. A scoped code buys one token for exactly that scope, so the
//! application decides who is eligible for each scope, such as each ballot.
use crate::admission::AdmissionStore;
use anyhow::{ensure, Result};
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use freebird_common::privacy_pass::extensions::valid_scope;
use fs2::FileExt;
use rand::{rngs::OsRng, RngCore};
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use sha2::{Digest, Sha256};
use std::{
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
const CLIENTS_SCHEMA: &str = "CREATE TABLE clients (name TEXT PRIMARY KEY NOT NULL CHECK(name GLOB '[a-z0-9]*' AND length(name) BETWEEN 1 AND 64 AND name NOT GLOB '*[^a-z0-9-]*'), key_hash BLOB UNIQUE NOT NULL CHECK(typeof(key_hash)='blob' AND length(key_hash)=32), daily_cap INTEGER NOT NULL CHECK(daily_cap BETWEEN 1 AND 100000), revoked INTEGER NOT NULL CHECK(revoked IN (0,1)))";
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
    _lock: File,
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

fn random_secret() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    OsRng.try_fill_bytes(&mut bytes)?;
    Ok(bytes)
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

fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn lock(dir: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("app-clients.sqlite.lock"))?;
    ensure!(file.metadata()?.is_file(), "invalid app admission lock");
    FileExt::try_lock_exclusive(&file)?;
    Ok(file)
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

fn require_plain_schema(db: &Connection) -> Result<()> {
    let count: i64 = db.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type IN ('trigger','view')",
        [],
        |r| r.get(0),
    )?;
    ensure!(count == 0, "unexpected schema objects");
    Ok(())
}

fn require_table(db: &Connection, name: &str, sql: &str) -> Result<()> {
    let found: String = db.query_row(
        "SELECT sql FROM sqlite_schema WHERE type='table' AND name=?1",
        [name],
        |r| r.get(0),
    )?;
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
    let _lock = lock(dir)?;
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
    key_hash: &[u8; 32],
    now: i64,
) -> Result<std::result::Result<(), Refusal>> {
    let day = day_of(now);
    let tx = begin(db)?;
    // Look up the SHA-256 digest in the index so that SQLite never compares the raw 256-bit key.
    let client: Option<(String, i64)> = tx
        .query_row(
            "SELECT name, daily_cap FROM clients WHERE key_hash=?1 AND revoked=0",
            params![key_hash.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((name, daily_cap)) = client else {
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
        let lock = lock(dir)?;
        let db = open_db(dir)?;
        Ok(Self {
            db: Mutex::new(db),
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
        let key_hash: [u8; 32] = Sha256::digest(raw).into();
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
                "UPDATE clients SET key_hash=?2, daily_cap=?3, revoked=0 WHERE name=?1 AND revoked=1",
                params![name, key_hash.as_slice(), daily_cap],
            )?,
            None => {
                let count: i64 = tx.query_row("SELECT count(*) FROM clients", [], |r| r.get(0))?;
                if count >= MAX_CLIENTS {
                    return Ok(None);
                }
                tx.execute(
                    "INSERT INTO clients(name,key_hash,daily_cap,revoked) VALUES(?1,?2,?3,0)",
                    params![name, key_hash.as_slice(), daily_cap],
                )?
            }
        };
        ensure!(changed == 1, "app admission update failed");
        tx.commit()?;
        Ok(Some(format!(
            "{KEY_PREFIX}{}",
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

    /// Charges one unit against the daily cap if the key belongs to an active application with quota left.
    pub(crate) fn reserve(
        &self,
        key_hash: &[u8; 32],
        now: i64,
    ) -> std::result::Result<(), Refusal> {
        let mut db = self.db().map_err(|_| Refusal::Unavailable)?;
        match reserve_in(&mut db, key_hash, now) {
            Ok(outcome) => outcome,
            Err(_) => Err(Refusal::Unavailable),
        }
    }

    /// Returns the name of the active application that holds `key_hash`.
    pub(crate) fn authorize(&self, key_hash: &[u8; 32]) -> std::result::Result<String, Refusal> {
        let db = self.db().map_err(|_| Refusal::Unavailable)?;
        require_plain_schema(&db).map_err(|_| Refusal::Unavailable)?;
        let name: Option<String> = db
            .query_row(
                "SELECT name FROM clients WHERE key_hash=?1 AND revoked=0",
                [key_hash.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| Refusal::Unavailable)?;
        name.ok_or(Refusal::Unauthorized)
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
        key_hash: &[u8; 32],
        scope: Option<&[u8]>,
        now: i64,
    ) -> std::result::Result<String, Refusal> {
        self.issue_for(key_hash, scope, None, now)
    }

    fn issue_for(
        &self,
        key_hash: &[u8; 32],
        scope: Option<&[u8]>,
        expires: Option<u64>,
        now: i64,
    ) -> std::result::Result<String, Refusal> {
        self.clients.reserve(key_hash, now)?;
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

pub fn router(app: Arc<AppAdmission>) -> Router {
    Router::new()
        .route("/freebird/app/admission", post(admission))
        .with_state(app)
}

fn no_store(response: impl IntoResponse) -> Response {
    let mut response = response.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn unauthorized() -> Response {
    let mut response = no_store(StatusCode::UNAUTHORIZED);
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

/// Accepts one `Authorization: Bearer fba_<43 base64url>` header and returns the decoded key.
/// Any other scheme spelling, duplicate header, or noncanonical encoding returns `None`.
pub(crate) fn bearer_key(headers: &HeaderMap) -> Option<[u8; 32]> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let token = value.strip_prefix("Bearer ")?.strip_prefix(KEY_PREFIX)?;
    if token.len() != 43 {
        return None;
    }
    let raw: [u8; 32] = Base64UrlUnpadded::decode_vec(token).ok()?.try_into().ok()?;
    // Re-encode the key to reject alternate spellings of the same bytes.
    (Base64UrlUnpadded::encode_string(&raw) == token).then_some(raw)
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
    let Some(secret) = bearer_key(&parts.headers) else {
        return unauthorized();
    };
    let key_hash: [u8; 32] = Sha256::digest(secret).into();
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
            Some(_) => app.issue_for(&key_hash, scope.as_deref(), expires, now)?,
            None => app.issue(&key_hash, scope.as_deref(), now)?,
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

    fn key_for(raw: &[u8; 32]) -> String {
        format!("{KEY_PREFIX}{}", Base64UrlUnpadded::encode_string(raw))
    }

    fn raw_of(key: &str) -> [u8; 32] {
        Base64UrlUnpadded::decode_vec(&key[KEY_PREFIX.len()..])
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn digest(key: &str) -> [u8; 32] {
        Sha256::digest(raw_of(key)).into()
    }

    fn post(authorization: Option<&str>) -> Request {
        let mut builder = Request::builder().method(Method::POST).uri(PATH);
        if let Some(value) = authorization {
            builder = builder.header(header::AUTHORIZATION, value);
        }
        builder.body(Body::empty()).unwrap()
    }

    fn bearer(key: &str) -> String {
        format!("Bearer {key}")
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
                    "INSERT INTO clients(name,key_hash,daily_cap,revoked) VALUES(?1,?2,1,1)",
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
        let key = app.clients.add("alpha", 2).unwrap().unwrap();
        let hash = digest(&key);
        let day = NOW;
        let first = app.issue(&hash, None, day + 10).unwrap();
        assert_eq!(first.len(), 43);
        assert!(app.admission.consume(&first, day + 10).unwrap());
        let second = app.issue(&hash, None, day + 20).unwrap();
        assert_ne!(first, second);
        assert!(app.admission.consume(&second, day + 20).unwrap());
        assert_eq!(
            app.issue(&hash, None, day + 30),
            Err(Refusal::Capped {
                retry_after: DAY - 30
            })
        );
        assert_eq!(
            app.issue(&hash, None, day + DAY - 1),
            Err(Refusal::Capped { retry_after: 1 })
        );
        let next = app.issue(&hash, None, day + DAY).unwrap();
        assert!(app.admission.consume(&next, day + DAY).unwrap());
        // On day 20003, pruning removes usage from day 20000 because it is more than two days old.
        app.issue(&hash, None, day + 3 * DAY).unwrap();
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
            app.clients.reserve(&[9; 32], day),
            Err(Refusal::Unauthorized)
        );
    }

    #[test]
    fn bearer_key_must_be_one_exact_canonical_key() {
        let raw = [7u8; 32];
        let key = key_for(&raw);
        let headers = |values: &[&str]| {
            let mut map = HeaderMap::new();
            for value in values {
                map.append(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
            }
            map
        };
        assert_eq!(bearer_key(&headers(&[&bearer(&key)])), Some(raw));
        let token = &key[KEY_PREFIX.len()..];
        let other_last = if token.ends_with('B') { 'C' } else { 'B' };
        let noncanonical = format!("{}{other_last}", &token[..42]);
        for value in [
            key.clone(),
            format!("Basic {key}"),
            format!("bearer {key}"),
            format!("Bearer  {key}"),
            format!("Bearer {key} "),
            format!("Bearer {}", &key[..key.len() - 1]),
            format!("Bearer {key}A"),
            format!("Bearer fbb_{token}"),
            format!("Bearer fba_{}+", &token[..42]),
            format!("Bearer fba_{}/", &token[..42]),
            format!("Bearer fba_{}=", &token[..42]),
            format!("Bearer fba_{noncanonical}"),
            format!("Bearer fba_{}é", &token[..41]),
        ] {
            assert_eq!(bearer_key(&headers(&[&value])), None, "{value}");
        }
        assert_eq!(bearer_key(&headers(&[])), None);
        assert_eq!(
            bearer_key(&headers(&[&bearer(&key), &bearer(&key)])),
            None,
            "duplicate Authorization headers must be refused"
        );
    }

    #[tokio::test]
    async fn handler_admits_per_request_and_refuses_bad_credentials_generically() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, app) = fixture();
        let key = app.clients.add("alpha", 5).unwrap().unwrap();
        let response = admission(State(app.clone()), post(Some(&bearer(&key)))).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let code = body_code(response).await;
        assert_eq!(code.len(), 43);
        let response = admission(State(app.clone()), post(Some(&bearer(&key)))).await;
        let second = body_code(response).await;
        assert_ne!(code, second);
        let now = now_seconds().unwrap();
        assert!(app.admission.consume(&code, now).unwrap());
        assert!(!app.admission.consume(&code, now).unwrap());
        assert!(app.admission.consume(&second, now).unwrap());

        let unknown = key_for(&[9; 32]);
        for value in [
            None,
            Some(bearer(&unknown)),
            Some(bearer(&key[..key.len() - 1])),
            Some(key.clone()),
        ] {
            let response = admission(State(app.clone()), post(value.as_deref())).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
        let mut duplicated = post(Some(&bearer(&key)));
        duplicated
            .headers_mut()
            .append(header::AUTHORIZATION, bearer(&key).parse().unwrap());
        assert_eq!(
            admission(State(app.clone()), duplicated).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let with_body = Request::builder()
            .method(Method::POST)
            .uri(PATH)
            .header(header::AUTHORIZATION, bearer(&key))
            .body(Body::from("x"))
            .unwrap();
        assert_eq!(
            admission(State(app.clone()), with_body).await.status(),
            StatusCode::BAD_REQUEST
        );
        // Refused requests leave the quota unchanged.
        assert_eq!(list(&app)[0].2, 2);

        assert!(app.clients.revoke("alpha").unwrap());
        assert!(!app.clients.revoke("missing").unwrap());
        assert_eq!(
            admission(State(app.clone()), post(Some(&bearer(&key))))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    fn scoped_post(key: &str, scopes: &[&str]) -> Request {
        let mut request = post(Some(&bearer(key)));
        for scope in scopes {
            request
                .headers_mut()
                .append("freebird-scope", scope.parse().unwrap());
        }
        request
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
            let mut request = scoped_post(&key, &["ballot:1"]);
            for value in headers {
                request
                    .headers_mut()
                    .append("freebird-expires", value.parse().unwrap());
            }
            assert_eq!(
                admission_with_clock(app.clone(), request, move || Some(now))
                    .await
                    .status(),
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(app.clients.list(now).unwrap()[0].issued, 0);
        for explicit in [None, Some(default)] {
            let mut request = scoped_post(&key, &["ballot:1"]);
            if let Some(expires) = explicit {
                request
                    .headers_mut()
                    .insert("freebird-expires", expires.to_string().parse().unwrap());
            }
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
        let mut request = scoped_post(&key, &["ballot:1"]);
        request
            .headers_mut()
            .insert("freebird-expires", default.to_string().parse().unwrap());
        assert_eq!(
            admission_with_clock(off, request, move || Some(now))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        let mut request = post(Some(&bearer(&key)));
        request
            .headers_mut()
            .insert("freebird-expires", default.to_string().parse().unwrap());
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
            scoped_post(&key_for(&[9; 32]), &["ballot:1"]),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(list(&app)[0].2, 1);
        // Unscoped requests still get unscoped codes.
        let code = body_code(admission(State(app.clone()), post(Some(&bearer(&key)))).await).await;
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
            admission(State(app.clone()), post(Some(&bearer(&key))))
                .await
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        drop(permits);
        assert_eq!(list(&app)[0].2, 0, "busy refusal must not spend quota");
        let response = admission(State(app.clone()), post(Some(&bearer(&key)))).await;
        assert_eq!(response.status(), StatusCode::OK);
        let response = admission(State(app.clone()), post(Some(&bearer(&key)))).await;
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
            admission(State(app.clone()), post(Some(&bearer(&key))))
                .await
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        db.execute_batch("DROP VIEW extra").unwrap();
        assert_eq!(list(&app)[0].2, 1, "failed provisioning burns the unit");
        assert_eq!(
            admission(State(app.clone()), post(Some(&bearer(&key))))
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
            admission(State(app.clone()), post(Some(&bearer(&old))))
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
                admission(State(app.clone()), post(Some(&bearer(key))))
                    .await
                    .status(),
                StatusCode::UNAUTHORIZED
            );
        }
        let fresh = app.clients.add("alpha", 3).unwrap().unwrap();
        assert_ne!(fresh, old);
        assert_eq!(
            admission(State(app.clone()), post(Some(&bearer(&fresh))))
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            admission(State(app.clone()), post(Some(&bearer(&old))))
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
                            .header(header::AUTHORIZATION, bearer(&key))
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
                        .header(header::AUTHORIZATION, bearer(&key))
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
        let response = plain.clone().call(post(Some(&bearer(&key)))).await.unwrap();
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
