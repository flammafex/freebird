//! The optional ALTCHA v2 gate records a proof as spent before issuing an admission code.
//! If the database is rolled back, run offline recovery to invalidate old proofs.
use crate::admission::AdmissionStore;
use crate::app_admission::{self, ScopedError, ScopedPolicy};
use crate::fsutil::{lock_exclusive, no_store, require_plain_schema, sync_dir};
use altcha::{
    create_challenge, verify_solution, Challenge, CreateChallengeOptions, Payload,
    VerifySolutionOptions,
};
use anyhow::{ensure, Context, Result};
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header, HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use freebird_common::privacy_pass::extensions::valid_scope;
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;

const EXPIRY_SECONDS: i64 = 300;
const HOUR_SECONDS: i64 = 3600;
// This cost targets one to five seconds in a laptop browser at an average of 256 trials.
// Each trial runs 20,000 iterations of PBKDF2 with SHA-256. Solve time depends on device
// speed, worker count, and how many trials it takes to find a match.
const POW_COST: u32 = 20_000;
const POW_KEY_PREFIX: &str = "00";
const VERIFY_CAPACITY: usize = 2;
const BODY_LIMIT: usize = 8192;
const SCHEMA: &str = "CREATE TABLE spent (challenge_id BLOB PRIMARY KEY NOT NULL CHECK(typeof(challenge_id)='blob' AND length(challenge_id)=32), expires_at INTEGER NOT NULL)";

fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}

enum ProofOutcome {
    Accepted { expires_at: i64 },
    Refused,
}

#[derive(Default)]
struct HourStats {
    start: i64,
    buckets: [u64; 5],
    refused: u64,
}

fn solve_bucket(at: i64, expires_at: i64) -> usize {
    let issued_at = expires_at.saturating_sub(EXPIRY_SECONDS);
    match at.saturating_sub(issued_at).clamp(0, EXPIRY_SECONDS) {
        0 => 0,
        1 => 1,
        2..=5 => 2,
        6..=30 => 3,
        31..=EXPIRY_SECONDS => 4,
        _ => unreachable!("solve time is clamped to the challenge lifetime"),
    }
}

impl HourStats {
    fn update(&mut self, at: i64, outcome: Option<ProofOutcome>) -> Option<Self> {
        let start = at.div_euclid(HOUR_SECONDS) * HOUR_SECONDS;
        // If the wall clock moves backwards, don't reopen a completed hour.
        if start < self.start {
            return None;
        }
        let mut completed = None;
        if start > self.start {
            let previous = std::mem::replace(
                self,
                Self {
                    start,
                    ..Self::default()
                },
            );
            if previous.refused != 0 || previous.buckets != [0; 5] {
                completed = Some(previous);
            }
        }
        match outcome {
            Some(ProofOutcome::Accepted { expires_at }) => {
                self.buckets[solve_bucket(at, expires_at)] += 1
            }
            Some(ProofOutcome::Refused) => self.refused += 1,
            None => {}
        }
        completed
    }
}

impl fmt::Display for HourStats {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e] = self.buckets;
        let accepted = a + b + c + d + e;
        write!(
            out,
            "pow stats: hour {} accepted {accepted} (0s {a}, 1s {b}, 2-5s {c}, 6-30s {d}, 31-300s {e}) refused {}",
            self.start, self.refused
        )
    }
}

fn random_key() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    OsRng.try_fill_bytes(&mut bytes)?;
    Ok(bytes)
}

fn require_regular(path: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(path)?.file_type().is_file(),
        "invalid PoW state"
    );
    Ok(())
}

fn require_absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => anyhow::bail!("PoW state already exists or cannot be inspected"),
    }
}

fn read_key(dir: &Path) -> Result<String> {
    let path = dir.join("pow-key");
    require_regular(&path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.len() == 32
            && metadata.permissions().mode() & 0o777 == 0o600,
        "invalid PoW key"
    );
    let mut key = [0; 32];
    file.read_exact(&mut key)?;
    // Encode the random bytes as base64url to pass the secret to ALTCHA as UTF-8
    // while preserving all 256 bits of entropy.
    Ok(Base64UrlUnpadded::encode_string(&key))
}

fn write_key(dir: &Path, key: &[u8; 32], rotate: bool) -> Result<()> {
    let path = dir.join("pow-key");
    let temporary = dir.join(format!(
        ".pow-key-{}",
        Base64UrlUnpadded::encode_string(&random_key()?)
    ));
    let output = if rotate { &temporary } else { &path };
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(output)?;
        file.write_all(key)?;
        file.sync_all()?;
        if rotate {
            require_regular(&path)?;
            fs::rename(&temporary, &path)?;
        }
        sync_dir(dir)
    })();
    if result.is_err() && rotate {
        let _ = fs::remove_file(&temporary);
    }
    result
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

fn open_db(dir: &Path) -> Result<Connection> {
    let path = dir.join("pow.sqlite");
    require_regular(&path)?;
    ensure!(
        fs::metadata(&path)?.permissions().mode() & 0o777 == 0o600,
        "invalid PoW database"
    );
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    configure(&db, false)?;
    require_plain_schema(&db)?;
    let integrity: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    ensure!(integrity == "ok", "invalid PoW database");
    let schema: String = db.query_row(
        "SELECT sql FROM sqlite_schema WHERE type='table' AND name='spent'",
        [],
        |r| r.get(0),
    )?;
    ensure!(schema == SCHEMA, "invalid PoW schema");
    Ok(db)
}

/// Reports whether puzzle state exists. `init-issuer-pow` creates it, and only its presence,
/// never browser access, turns on the puzzle routes for the positional `serve-issuer` form.
/// Either file counts so that a damaged pair refuses startup instead of silently disabling the puzzle.
pub fn enabled(dir: &Path) -> Result<bool> {
    let mut found = false;
    for name in ["pow-key", "pow.sqlite"] {
        match fs::symlink_metadata(dir.join(name)) {
            Ok(_) => found = true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(found)
}

/// Creates PoW state only if its files are absent, so existing state is preserved.
/// Initialization takes the PoW lock and does not require the admission lock.
pub fn initialize(dir: &Path) -> Result<()> {
    let _lock = lock_exclusive(&dir.join("pow.sqlite.lock"), "PoW state already owned")?;
    require_absent(&dir.join("pow-key"))?;
    require_absent(&dir.join("pow.sqlite"))?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("pow.sqlite"))?
        .sync_all()?;
    sync_dir(dir)?;
    write_key(dir, &random_key()?, false)?;
    let mut db = Connection::open(dir.join("pow.sqlite"))?;
    configure(&db, true)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(SCHEMA)?;
    tx.commit()?;
    db.close().map_err(|(_, error)| error)?;
    sync_dir(dir)
}

/// Rotates the key before clearing spent proofs so that a crash cannot leave old proofs
/// valid against an empty table. Call during offline recovery while holding the admission lock.
/// If both PoW files are absent, recovery succeeds without changing PoW state.
pub fn invalidate_for_restore(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir.join("pow-key")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            require_absent(&dir.join("pow.sqlite"))?;
            return Ok(());
        }
        result => {
            result?;
        }
    }
    let _lock = lock_exclusive(&dir.join("pow.sqlite.lock"), "PoW state already owned")?;
    read_key(dir)?;
    let mut db = open_db(dir)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_plain_schema(&tx)?;
    write_key(dir, &random_key()?, true)?;
    tx.execute("DELETE FROM spent", [])?;
    tx.commit()?;
    Ok(())
}

pub struct Pow {
    secret: String,
    db: Mutex<Connection>,
    admission: Arc<AdmissionStore>,
    workers: Arc<Semaphore>,
    scoped: ScopedPolicy,
    stats: Mutex<HourStats>,
    _lock: File,
}

/// The result of a solved puzzle. A scoped puzzle also reports its scope and, when the code expires, its expiry.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Redeemed {
    code: String,
    scope: Option<Vec<u8>>,
    expires: Option<u64>,
    challenge_expires_at: i64,
}

impl Redeemed {
    fn reply(self) -> serde_json::Value {
        match self.scope {
            None => serde_json::json!({ "admission": self.code }),
            Some(scope) => {
                let mut value = serde_json::json!({
                    "admission": self.code,
                    "scope": String::from_utf8_lossy(&scope),
                });
                if let Some(expires) = self.expires {
                    value["expires"] = serde_json::json!(expires);
                }
                value
            }
        }
    }
}

/// Reads the scope that a puzzle binds. The HMAC covers `data`, so the solver cannot add or change it.
/// A puzzle without `data` is unscoped, and any other `data` is refused.
fn bound_scope(
    data: &Option<BTreeMap<String, serde_json::Value>>,
) -> std::result::Result<Option<Vec<u8>>, StatusCode> {
    let Some(data) = data else {
        return Ok(None);
    };
    match (data.len(), data.get("scope")) {
        (1, Some(serde_json::Value::String(scope))) if valid_scope(scope.as_bytes()) => {
            Ok(Some(scope.as_bytes().to_vec()))
        }
        _ => Err(StatusCode::FORBIDDEN),
    }
}

fn scoped_status(error: ScopedError) -> StatusCode {
    match error {
        ScopedError::MetadataOff => StatusCode::FORBIDDEN,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

impl Pow {
    pub fn open(dir: &Path, admission: Arc<AdmissionStore>) -> Result<Self> {
        let lock = lock_exclusive(&dir.join("pow.sqlite.lock"), "PoW state already owned")?;
        Ok(Self {
            secret: read_key(dir)?,
            db: Mutex::new(open_db(dir)?),
            admission,
            workers: Arc::new(Semaphore::new(VERIFY_CAPACITY)),
            scoped: ScopedPolicy::default(),
            stats: Mutex::default(),
            _lock: lock,
        })
    }

    /// Allows scoped puzzles under the Issuer's scoped-code rules. Without it, a scoped puzzle is refused.
    pub fn with_scoped_policy(mut self, policy: ScopedPolicy) -> Self {
        self.scoped = policy;
        self
    }

    fn update_stats(&self, outcome: Option<ProofOutcome>) {
        let completed = {
            let Ok(mut stats) = self.stats.lock() else {
                return;
            };
            // Sample the clock under the lock so concurrent responses and flushes use the same order.
            now().ok().and_then(|at| stats.update(at, outcome))
        };
        if let Some(hour) = completed {
            eprintln!("{hour}");
        }
    }

    pub async fn flush_stats(&self) {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            self.update_stats(None);
        }
    }

    /// A scoped challenge binds its scope into the signed parameters under `data`. The client
    /// cannot change the scope after solving, because the HMAC covers `data`. Without a scope,
    /// the challenge has no `data`, as before.
    fn challenge(&self, scope: Option<&[u8]>) -> Result<Challenge> {
        let data = scope
            .map(|scope| -> Result<_> {
                Ok(BTreeMap::from([(
                    "scope".to_owned(),
                    serde_json::Value::String(std::str::from_utf8(scope)?.to_owned()),
                )]))
            })
            .transpose()?;
        Ok(create_challenge(CreateChallengeOptions {
            cost: POW_COST,
            key_prefix: POW_KEY_PREFIX.to_owned(),
            data,
            expires_at: Some(
                now()?
                    .checked_add(EXPIRY_SECONDS)
                    .context("clock overflow")?,
            ),
            hmac_signature_secret: Some(self.secret.clone()),
            ..Default::default()
        })?)
    }

    fn redeem(&self, encoded: &str) -> std::result::Result<Redeemed, StatusCode> {
        let bytes = Base64::decode_vec(encoded).map_err(|_| StatusCode::FORBIDDEN)?;
        let payload: Payload = serde_json::from_slice(&bytes).map_err(|_| StatusCode::FORBIDDEN)?;
        let expires_at = payload
            .challenge
            .parameters
            .expires_at
            .filter(|&expiry| expiry > 0)
            .ok_or(StatusCode::FORBIDDEN)?;
        let verified = verify_solution(VerifySolutionOptions::new(
            &payload.challenge,
            &payload.solution,
            &self.secret,
        ))
        .map_err(|_| StatusCode::FORBIDDEN)?;
        if !verified.verified {
            return Err(StatusCode::FORBIDDEN);
        }
        let scope = bound_scope(&payload.challenge.parameters.data)?;
        // Refuse a scoped puzzle before the proof is spent, so that a refusal costs the solver nothing.
        if scope.is_some() && !self.scoped.enabled() {
            return Err(StatusCode::FORBIDDEN);
        }
        // Hash the decoded signature so that different solutions or encodings of the same
        // challenge share one ID. The HMAC covers a fresh random nonce and salt for each challenge.
        let signature = payload
            .challenge
            .signature
            .as_deref()
            .ok_or(StatusCode::FORBIDDEN)?;
        let mut signature_bytes = [0u8; 32];
        if signature.len() != 64 {
            return Err(StatusCode::FORBIDDEN);
        }
        for (i, byte) in signature_bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&signature[i * 2..i * 2 + 2], 16)
                .map_err(|_| StatusCode::FORBIDDEN)?;
        }
        let challenge_id: [u8; 32] = Sha256::digest(signature_bytes).into();
        let now = now().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if expires_at <= now {
            return Err(StatusCode::FORBIDDEN);
        }
        {
            let mut db = self
                .db
                .lock()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let result = (|| -> Result<bool> {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                require_plain_schema(&tx)?;
                tx.execute("DELETE FROM spent WHERE expires_at<=?1", [now])?;
                let inserted = tx.execute(
                    "INSERT INTO spent(challenge_id,expires_at) VALUES (?1,?2) ON CONFLICT(challenge_id) DO NOTHING",
                    params![challenge_id.as_slice(), expires_at],
                )?;
                tx.commit()?;
                Ok(inserted == 1)
            })().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            if !result {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        // Commit the spent proof before provisioning so that each challenge yields at most
        // one admission code. The proof stays spent if provisioning fails or the request is cancelled.
        // A scoped puzzle proves only work for its scope, not eligibility: the application that
        // serves the scope decides who may solve. The code takes the Issuer's default expiry.
        match scope {
            None => {
                let code = self
                    .admission
                    .provision(now)
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                Ok(Redeemed {
                    code,
                    scope: None,
                    expires: None,
                    challenge_expires_at: expires_at,
                })
            }
            Some(scope) => {
                let (code, expires) = app_admission::provision_scoped(
                    &self.admission,
                    self.scoped,
                    now,
                    &scope,
                    None,
                )
                .map_err(scoped_status)?;
                Ok(Redeemed {
                    code,
                    scope: Some(scope),
                    expires,
                    challenge_expires_at: expires_at,
                })
            }
        }
    }
}

pub fn router(pow: Arc<Pow>) -> Router {
    Router::new()
        .route("/freebird/pow/challenge", get(challenge))
        .route("/freebird/pow/admission", post(admission))
        .with_state(pow)
}

/// `GET /freebird/pow/challenge`, with an optional `Freebird-Scope` header for a scoped puzzle. The scope
/// is a header rather than a query string because nginx's puzzle location refuses query strings.
async fn challenge(State(pow): State<Arc<Pow>>, headers: HeaderMap) -> Response {
    let scope = match app_admission::requested_scope(&headers) {
        Ok(scope) => scope,
        Err(()) => return no_store(StatusCode::BAD_REQUEST),
    };
    // Refuse a scoped puzzle when public metadata is off, because no scoped code could then be issued.
    if scope.is_some() && !pow.scoped.enabled() {
        return no_store(StatusCode::BAD_REQUEST);
    }
    match pow.challenge(scope.as_deref()) {
        Ok(challenge) => no_store(Json(challenge)),
        Err(_) => no_store(StatusCode::SERVICE_UNAVAILABLE),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    payload: String,
}

async fn admission(State(pow): State<Arc<Pow>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = match to_bytes(body, BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(_) => return no_store(StatusCode::BAD_REQUEST),
    };
    let mut media = parts.headers.get_all(header::CONTENT_TYPE).iter();
    if media
        .next()
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("application/json"))
        != Some(true)
        || media.next().is_some()
    {
        return no_store(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let submission: Submission = match serde_json::from_slice(&bytes) {
        Ok(submission) => submission,
        Err(_) => return no_store(StatusCode::BAD_REQUEST),
    };
    let permit = match pow.workers.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => return no_store(StatusCode::TOO_MANY_REQUESTS),
    };
    // Move the permit into the blocking job so that cancelling the request cannot free it before the job ends.
    let worker = pow.clone();
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        worker.redeem(&submission.payload)
    })
    .await
    {
        Ok(Ok(redeemed)) => {
            pow.update_stats(Some(ProofOutcome::Accepted {
                expires_at: redeemed.challenge_expires_at,
            }));
            no_store(Json(redeemed.reply()))
        }
        Ok(Err(StatusCode::FORBIDDEN)) => {
            pow.update_stats(Some(ProofOutcome::Refused));
            no_store(StatusCode::FORBIDDEN)
        }
        Ok(Err(status)) => no_store(status),
        Err(_) => no_store(StatusCode::SERVICE_UNAVAILABLE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::BrowserOrigin;
    use crate::issuer::{self, Issuer};
    use altcha::{solve_challenge, SolveChallengeOptions};
    use axum::{
        body::Body,
        http::{HeaderValue, Method},
    };
    use std::os::unix::fs::symlink;
    use tower::Service;

    #[test]
    fn solve_time_buckets_cover_boundaries_and_clamp() {
        let issued_at = 7200;
        for (seconds, bucket) in [
            (-1, 0),
            (0, 0),
            (1, 1),
            (2, 2),
            (5, 2),
            (6, 3),
            (30, 3),
            (31, 4),
            (300, 4),
            (301, 4),
        ] {
            assert_eq!(
                solve_bucket(issued_at + seconds, issued_at + EXPIRY_SECONDS),
                bucket
            );
        }
    }

    #[test]
    fn stats_report_only_hourly_counts_once_on_event_or_quiet_rollover() {
        let mut stats = HourStats::default();
        assert!(stats.update(3600, None).is_none()); // Empty hour.
        for seconds in [0, 1, 2, 5, 6, 31] {
            assert!(stats
                .update(
                    7200 + seconds,
                    Some(ProofOutcome::Accepted {
                        expires_at: 7200 + EXPIRY_SECONDS,
                    })
                )
                .is_none());
        }
        for _ in 0..2 {
            assert!(stats.update(10_799, Some(ProofOutcome::Refused)).is_none());
        }
        let completed = stats.update(10_800, Some(ProofOutcome::Refused)).unwrap();
        assert_eq!(
            completed.to_string(),
            "pow stats: hour 7200 accepted 6 (0s 1, 1s 1, 2-5s 2, 6-30s 1, 31-300s 1) refused 2"
        );
        assert!(stats.update(10_800, None).is_none());
        let completed = stats.update(14_400, None).unwrap();
        assert_eq!(
            completed.to_string(),
            "pow stats: hour 10800 accepted 0 (0s 0, 1s 0, 2-5s 0, 6-30s 0, 31-300s 0) refused 1"
        );
        assert!(stats.update(10_800, Some(ProofOutcome::Refused)).is_none());
        assert!(stats.update(18_000, None).is_none());
    }

    fn fixture() -> (tempfile::TempDir, Arc<Pow>) {
        fixture_with(ScopedPolicy::default())
    }

    fn fixture_with(policy: ScopedPolicy) -> (tempfile::TempDir, Arc<Pow>) {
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
        let pow = Arc::new(
            Pow::open(dir.path(), admission)
                .unwrap()
                .with_scoped_policy(policy),
        );
        (dir, pow)
    }

    fn solved(pow: &Pow, expires_at: Option<i64>) -> Payload {
        solved_for(pow, None, expires_at)
    }

    /// Solves a cost-1 puzzle whose `data` binds `scope` as `challenge` does, or no `data` for `None`.
    fn solved_for(pow: &Pow, scope: Option<&str>, expires_at: Option<i64>) -> Payload {
        let data = scope.map(|scope| {
            BTreeMap::from([(
                "scope".to_owned(),
                serde_json::Value::String(scope.to_owned()),
            )])
        });
        solved_with(pow, data, expires_at)
    }

    /// Solves a cost-1 puzzle whose signed `data` is exactly `data`, even when the server would not issue it.
    fn solved_with(
        pow: &Pow,
        data: Option<BTreeMap<String, serde_json::Value>>,
        expires_at: Option<i64>,
    ) -> Payload {
        let challenge = create_challenge(CreateChallengeOptions {
            cost: 1,
            key_prefix: String::new(),
            data,
            expires_at,
            hmac_signature_secret: Some(pow.secret.clone()),
            ..Default::default()
        })
        .unwrap();
        let solution = solve_challenge(SolveChallengeOptions::new(&challenge))
            .unwrap()
            .unwrap();
        Payload {
            challenge,
            solution,
        }
    }

    fn encoded(payload: &Payload) -> String {
        Base64::encode_string(&serde_json::to_vec(payload).unwrap())
    }

    fn submission(payload: &str) -> Request {
        Request::builder()
            .method("POST")
            .uri("/freebird/pow/admission")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({ "payload": payload }).to_string(),
            ))
            .unwrap()
    }

    #[tokio::test]
    async fn solved_challenge_admits_once_even_with_another_solution_and_restart() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (dir, pow) = fixture();
        let mut payload = solved(&pow, Some(now().unwrap() + 300));
        let original = encoded(&payload);
        let response = admission(State(pow.clone()), submission(&original)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let value: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        let code = value["admission"].as_str().unwrap();
        assert_eq!(code.len(), 43);
        assert!(pow.admission.consume(code, now().unwrap()).unwrap());
        assert!(!pow.admission.consume(code, now().unwrap()).unwrap());
        assert_eq!(
            admission(State(pow.clone()), submission(&original))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        let mut options = SolveChallengeOptions::new(&payload.challenge);
        options.counter_start = payload.solution.counter + 1;
        payload.solution = solve_challenge(options).unwrap().unwrap();
        assert_eq!(pow.redeem(&encoded(&payload)), Err(StatusCode::FORBIDDEN));
        let admission_store = pow.admission.clone();
        drop(pow);
        let pow = Pow::open(dir.path(), admission_store).unwrap();
        assert_eq!(pow.redeem(&original), Err(StatusCode::FORBIDDEN));
    }

    #[tokio::test]
    async fn tampered_unsigned_expired_missing_expiry_wrong_key_and_invalid_solution_are_forbidden()
    {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, pow) = fixture();
        let payload = solved(&pow, Some(now().unwrap() + 300));
        let mut tampered = payload.clone();
        tampered.challenge.parameters.cost += 1;
        let mut unsigned = payload.clone();
        unsigned.challenge.signature = None;
        let mut bad_solution = payload.clone();
        bad_solution.solution.derived_key = "00".repeat(32);
        let mut wrong_key = solved(&pow, Some(now().unwrap() + 300));
        wrong_key.challenge = create_challenge(CreateChallengeOptions {
            cost: 1,
            key_prefix: String::new(),
            expires_at: wrong_key.challenge.parameters.expires_at,
            hmac_signature_secret: Some("wrong key".to_owned()),
            ..Default::default()
        })
        .unwrap();
        wrong_key.solution = solve_challenge(SolveChallengeOptions::new(&wrong_key.challenge))
            .unwrap()
            .unwrap();
        for invalid in [
            tampered,
            unsigned,
            bad_solution,
            wrong_key,
            solved(&pow, Some(now().unwrap() - 1)),
            solved(&pow, Some(0)),
            solved(&pow, None),
        ] {
            assert_eq!(
                admission(State(pow.clone()), submission(&encoded(&invalid)))
                    .await
                    .status(),
                StatusCode::FORBIDDEN
            );
        }
        assert_eq!(pow.redeem("not a payload"), Err(StatusCode::FORBIDDEN));
    }

    #[tokio::test]
    async fn busy_is_429_and_transport_errors_are_bounded() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, pow) = fixture();
        let payload = encoded(&solved(&pow, Some(now().unwrap() + 300)));
        let permit = pow
            .workers
            .clone()
            .acquire_many_owned(VERIFY_CAPACITY as u32)
            .await
            .unwrap();
        assert_eq!(
            admission(State(pow.clone()), submission(&payload))
                .await
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        drop(permit);
        let mut unsupported = submission(&payload);
        unsupported.headers_mut().remove(header::CONTENT_TYPE);
        assert_eq!(
            admission(State(pow.clone()), unsupported).await.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        for body in ["{}".to_owned(), "{".to_owned(), "A".repeat(BODY_LIMIT + 1)] {
            let request = Request::builder()
                .method("POST")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap();
            assert_eq!(
                admission(State(pow.clone()), request).await.status(),
                StatusCode::BAD_REQUEST
            );
        }
    }

    #[test]
    fn recovery_rotates_key_clears_spent_and_invalidates_unspent_solution() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (dir, pow) = fixture();
        let old = encoded(&solved(&pow, Some(now().unwrap() + 300)));
        let spent = encoded(&solved(&pow, Some(now().unwrap() + 300)));
        pow.redeem(&spent).unwrap();
        let key = fs::read(dir.path().join("pow-key")).unwrap();
        assert!(
            invalidate_for_restore(dir.path()).is_err(),
            "must exclude serving process"
        );
        let admission_store = pow.admission.clone();
        drop(pow);
        invalidate_for_restore(dir.path()).unwrap();
        assert_ne!(key, fs::read(dir.path().join("pow-key")).unwrap());
        let pow = Pow::open(dir.path(), admission_store).unwrap();
        assert_eq!(pow.redeem(&old), Err(StatusCode::FORBIDDEN));
        let count: i64 = pow
            .db
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM spent", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
        pow.redeem(&encoded(&solved(&pow, Some(now().unwrap() + 300))))
            .unwrap();
    }

    #[test]
    fn provision_failure_burns_proof_but_failed_spent_commit_does_not() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (dir, pow) = fixture();
        let payload = encoded(&solved(&pow, Some(now().unwrap() + 300)));
        pow.db.lock().unwrap().commit_hook(Some(|| true)).unwrap();
        assert_eq!(pow.redeem(&payload), Err(StatusCode::SERVICE_UNAVAILABLE));
        pow.db
            .lock()
            .unwrap()
            .commit_hook(None::<fn() -> bool>)
            .unwrap();
        let db = Connection::open(dir.path().join("admission.sqlite")).unwrap();
        db.execute_batch("CREATE VIEW extra AS SELECT * FROM invitations")
            .unwrap();
        assert_eq!(pow.redeem(&payload), Err(StatusCode::SERVICE_UNAVAILABLE));
        db.execute_batch("DROP VIEW extra").unwrap();
        assert_eq!(pow.redeem(&payload), Err(StatusCode::FORBIDDEN));
    }

    #[test]
    fn initialization_permissions_locks_and_bad_files_fail_closed() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (dir, pow) = fixture();
        assert!(initialize(dir.path()).is_err());
        assert!(Pow::open(dir.path(), pow.admission.clone()).is_err());
        for name in ["pow-key", "pow.sqlite", "pow.sqlite.lock"] {
            assert_eq!(
                fs::metadata(dir.path().join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let admission_store = pow.admission.clone();
        drop(pow);
        fs::write(dir.path().join("pow-key"), [1; 31]).unwrap();
        assert!(Pow::open(dir.path(), admission_store.clone()).is_err());
        fs::rename(dir.path().join("pow-key"), dir.path().join("other-key")).unwrap();
        symlink(dir.path().join("other-key"), dir.path().join("pow-key")).unwrap();
        assert!(Pow::open(dir.path(), admission_store).is_err());
        assert!(initialize(dir.path()).is_err());
        assert!(invalidate_for_restore(dir.path()).is_err());
        let empty = tempfile::tempdir().unwrap();
        invalidate_for_restore(empty.path()).unwrap();
        assert_eq!(fs::read_dir(empty.path()).unwrap().count(), 0);
    }

    #[test]
    fn enabled_follows_either_state_file() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!enabled(dir.path()).unwrap());
        // A stray lock file is not puzzle state.
        fs::write(dir.path().join("pow.sqlite.lock"), b"").unwrap();
        assert!(!enabled(dir.path()).unwrap());
        fs::write(dir.path().join("pow.sqlite"), b"").unwrap();
        assert!(enabled(dir.path()).unwrap());
        let other = tempfile::tempdir().unwrap();
        initialize(other.path()).unwrap();
        assert!(enabled(other.path()).unwrap());
    }

    #[tokio::test]
    async fn browser_access_and_puzzle_routes_are_independent() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (dir, pow) = fixture();
        let key = dir.path().join("issuer-keys.sqlite");
        Issuer::initialize_key(&key).unwrap();
        let issuer = Arc::new(
            Issuer::open(
                key,
                pow.admission.clone(),
                "issuer.test",
                "https://issuer.test/private-token/issue",
                now().unwrap() as u64,
            )
            .unwrap(),
        );
        let origin = BrowserOrigin::parse("https://origin.example").unwrap();
        let legacy = issuer::router(issuer.clone());
        // Share one PoW instance between routers so that its file lock has only one owner.
        let configured =
            issuer::router_with(issuer.clone(), Some(pow.clone()), Some(origin.clone()));
        let browser_only = issuer::router_with(issuer.clone(), None, Some(origin));
        let puzzle_only = issuer::router_with(issuer, Some(pow), None);
        for path in [
            "/freebird/pow/challenge",
            "/freebird/pow/admission",
            "/.well-known/private-token-issuer-directory",
            "/private-token/issue",
        ] {
            for origin in ["https://origin.example", "https://other.example"] {
                for method in [Method::OPTIONS, Method::GET, Method::POST] {
                    let response = configured
                        .clone()
                        .call(
                            Request::builder()
                                .method(method.clone())
                                .uri(path)
                                .header(header::ORIGIN, origin)
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    assert_eq!(
                        response.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
                        (origin == "https://origin.example")
                            .then(|| HeaderValue::from_static("https://origin.example"))
                            .as_ref()
                    );
                    assert_eq!(response.headers()[header::VARY], "Origin");
                    assert!(!response
                        .headers()
                        .contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));
                    if method == Method::OPTIONS {
                        assert_eq!(response.status(), StatusCode::NO_CONTENT);
                        if origin == "https://origin.example" {
                            assert_eq!(
                                response.headers()[header::ACCESS_CONTROL_ALLOW_METHODS],
                                "GET, POST"
                            );
                            assert_eq!(
                                response.headers()[header::ACCESS_CONTROL_ALLOW_HEADERS],
                                "Content-Type, Freebird-Admission, Authorization, Freebird-Scope"
                            );
                            assert_eq!(response.headers()[header::ACCESS_CONTROL_MAX_AGE], "600");
                        }
                    }
                }
            }
            let response = legacy
                .clone()
                .call(
                    Request::builder()
                        .uri(path)
                        .header(header::ORIGIN, "https://origin.example")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert!(!response
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
            if path.starts_with("/freebird/") {
                assert_eq!(response.status(), StatusCode::NOT_FOUND);
            }
            // Browser access without the puzzle adds CORS to the token routes only.
            // The puzzle paths stay unrouted, so they return 404 without CORS headers.
            for method in [Method::OPTIONS, Method::GET, Method::POST] {
                let response = browser_only
                    .clone()
                    .call(
                        Request::builder()
                            .method(method.clone())
                            .uri(path)
                            .header(header::ORIGIN, "https://origin.example")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                if path.starts_with("/freebird/") {
                    assert_eq!(response.status(), StatusCode::NOT_FOUND);
                    assert!(!response
                        .headers()
                        .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
                } else {
                    assert_eq!(
                        response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
                        "https://origin.example"
                    );
                    if method == Method::OPTIONS {
                        assert_eq!(response.status(), StatusCode::NO_CONTENT);
                    }
                }
            }
            // The puzzle without browser access serves its routes with no CORS headers.
            let response = puzzle_only
                .clone()
                .call(
                    Request::builder()
                        .uri(path)
                        .header(header::ORIGIN, "https://origin.example")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert!(!response
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
            if path == "/freebird/pow/challenge" {
                assert_eq!(response.status(), StatusCode::OK);
            }
        }
        let start = now().unwrap();
        let response = configured
            .clone()
            .call(
                Request::builder()
                    .uri("/freebird/pow/challenge")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(!response
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
        let challenge: Challenge =
            serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(challenge.parameters.algorithm, "PBKDF2/SHA-256");
        assert_eq!(challenge.parameters.cost, POW_COST);
        assert_eq!(challenge.parameters.key_prefix, POW_KEY_PREFIX);
        assert!((start + 300..=now().unwrap() + 300)
            .contains(&challenge.parameters.expires_at.unwrap()));
    }

    fn count_spent(pow: &Pow) -> i64 {
        let db = pow.db.lock().unwrap();
        db.query_row("SELECT count(*) FROM spent", [], |row| row.get(0))
            .unwrap()
    }

    fn scoped_header(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("freebird-scope", HeaderValue::from_str(value).unwrap());
        headers
    }

    #[tokio::test]
    async fn scoped_puzzle_redeems_one_code_for_exactly_its_scope() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        // A zero lifetime cap means that a scoped code does not expire.
        let (_dir, pow) = fixture_with(ScopedPolicy::new(true, 0));
        let encoded_payload = encoded(&solved_for(
            &pow,
            Some("ballot:42"),
            Some(now().unwrap() + 300),
        ));
        let redeemed = pow.redeem(&encoded_payload).unwrap();
        assert_eq!(redeemed.scope.as_deref(), Some(b"ballot:42".as_slice()));
        assert_eq!(redeemed.expires, None);
        let code = redeemed.code.clone();
        let at = now().unwrap();
        // The code buys exactly its own scope: another scope and the unscoped path refuse it, and the
        // refused attempts leave it unspent.
        assert!(!pow
            .admission
            .consume_scoped(&code, b"ballot:43", at)
            .unwrap());
        assert!(!pow.admission.consume(&code, at).unwrap());
        assert!(pow
            .admission
            .consume_scoped(&code, b"ballot:42", at)
            .unwrap());
        assert!(!pow
            .admission
            .consume_scoped(&code, b"ballot:42", at)
            .unwrap());
        // Each solved challenge yields at most one code, which the durable spend record enforces.
        assert_eq!(pow.redeem(&encoded_payload), Err(StatusCode::FORBIDDEN));
    }

    #[test]
    fn scoped_reply_has_the_scope_and_an_expiry_only_when_the_code_has_one() {
        let plain = Redeemed {
            code: "c".to_owned(),
            scope: None,
            expires: None,
            challenge_expires_at: 1,
        };
        assert_eq!(plain.reply(), serde_json::json!({ "admission": "c" }));
        let open = Redeemed {
            code: "c".to_owned(),
            scope: Some(b"ballot:42".to_vec()),
            expires: None,
            challenge_expires_at: 1,
        };
        assert_eq!(
            open.reply(),
            serde_json::json!({ "admission": "c", "scope": "ballot:42" })
        );
        let capped = Redeemed {
            code: "c".to_owned(),
            scope: Some(b"ballot:42".to_vec()),
            expires: Some(7200),
            challenge_expires_at: 1,
        };
        assert_eq!(
            capped.reply(),
            serde_json::json!({ "admission": "c", "scope": "ballot:42", "expires": 7200 })
        );
    }

    #[tokio::test]
    async fn scoped_challenge_binds_the_header_scope_and_is_refused_when_metadata_is_off() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_on_dir, on) = fixture_with(ScopedPolicy::new(true, 0));
        let (_off_dir, off) = fixture();
        let bound: Challenge = serde_json::from_slice(
            &to_bytes(
                challenge(State(on.clone()), scoped_header("ballot:42"))
                    .await
                    .into_body(),
                8192,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            bound.parameters.data.as_ref().unwrap()["scope"],
            serde_json::json!("ballot:42")
        );
        // A malformed scope is a bad request, and an unscoped challenge has no `data`.
        assert_eq!(
            challenge(State(on.clone()), scoped_header("bad scope"))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        let unscoped: Challenge = serde_json::from_slice(
            &to_bytes(
                challenge(State(on.clone()), HeaderMap::new())
                    .await
                    .into_body(),
                8192,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert!(unscoped.parameters.data.is_none());
        // With metadata off, a scoped challenge is refused, and a scoped puzzle that a solver
        // submits anyway is refused before its proof is spent.
        assert_eq!(
            challenge(State(off.clone()), scoped_header("ballot:42"))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        let payload = solved_for(&off, Some("ballot:42"), Some(now().unwrap() + 300));
        assert_eq!(off.redeem(&encoded(&payload)), Err(StatusCode::FORBIDDEN));
        assert_eq!(count_spent(&off), 0);
    }

    #[tokio::test]
    async fn puzzle_scope_cannot_be_swapped_removed_added_or_reshaped() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, pow) = fixture_with(ScopedPolicy::new(true, 0));
        let expires = Some(now().unwrap() + 300);
        let scope = |value: serde_json::Value| BTreeMap::from([("scope".to_owned(), value)]);
        // Changing the scope after solving breaks the signature, as do removing or adding `data`.
        let mut swapped = solved_for(&pow, Some("ballot:42"), expires);
        swapped
            .challenge
            .parameters
            .data
            .as_mut()
            .unwrap()
            .insert("scope".to_owned(), serde_json::json!("ballot:43"));
        let mut stripped = solved_for(&pow, Some("ballot:42"), expires);
        stripped.challenge.parameters.data = None;
        let mut added = solved(&pow, expires);
        added.challenge.parameters.data = Some(scope(serde_json::json!("ballot:42")));
        // A correctly signed `data` that is not exactly one valid scope is refused too.
        let mut extra_key = scope(serde_json::json!("ballot:42"));
        extra_key.insert("extra".to_owned(), serde_json::json!(1));
        for invalid in [
            swapped,
            stripped,
            added,
            solved_with(&pow, Some(extra_key), expires),
            solved_with(&pow, Some(scope(serde_json::json!(42))), expires),
            solved_with(&pow, Some(scope(serde_json::json!("bad scope"))), expires),
        ] {
            assert_eq!(pow.redeem(&encoded(&invalid)), Err(StatusCode::FORBIDDEN));
        }
        assert_eq!(count_spent(&pow), 0);
    }

    #[tokio::test]
    async fn capped_scoped_code_takes_the_default_expiry() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, pow) = fixture_with(ScopedPolicy::new(true, 2));
        let before = now().unwrap() as u64;
        let payload = solved_for(&pow, Some("ballot:42"), Some(now().unwrap() + 300));
        let expires = pow
            .redeem(&encoded(&payload))
            .unwrap()
            .expires
            .expect("a capped scoped code has an expiry");
        let after = now().unwrap() as u64;
        assert_eq!(expires % 3600, 0);
        assert!(expires >= before + 3600 && expires <= after + 7200);
    }

    #[tokio::test]
    async fn unscoped_puzzle_is_unchanged_by_the_scoped_policy() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, pow) = fixture_with(ScopedPolicy::new(true, 2));
        let redeemed = pow
            .redeem(&encoded(&solved(&pow, Some(now().unwrap() + 300))))
            .unwrap();
        assert_eq!(redeemed.scope, None);
        assert_eq!(redeemed.expires, None);
        assert!(pow
            .admission
            .consume(&redeemed.code, now().unwrap())
            .unwrap());
    }
}
