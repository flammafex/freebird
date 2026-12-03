//! Anonymous credit spending, settlement, and refund collection.
//!
//! `GET /freebird/credit/spend` checks a credit token for nginx's `auth_request`. nginx's public
//! Issuer block does not forward it, so only the loopback listener serves it. A valid spend is
//! recorded before its response is sent. Fixed mode returns the whole refund in `PrivacyPass-Reverse`.
//! Hold mode keeps the spend for an app to settle, which returns the spend ID to the app in
//! `Freebird-Credit-Spend`.
//!
//! `POST /freebird/app/credit/settle` lets an app settle a held spend with the amount it used. It
//! returns the refund, which the app forwards to the client in `PrivacyPass-Reverse`.
//! `POST /freebird/credit/refund` lets a client collect a refund whose response it lost, and it
//! settles a held spend at full price once `HOLD_WINDOW` has passed.
//!
//! The draft does not name a header for an ACT refund. Freebird uses `PrivacyPass-Reverse` from
//! the reverse-flow HTTP transport, because the reverse-flow draft lists ACT as one of its instances.
use crate::{
    app_admission::{now_seconds, unauthorized, valid_name, AppClients, Refusal, SignedRequest},
    config::MAX_CREDIT_AMOUNT,
    fsutil::{hex, lock_exclusive},
    issuer::{CreditIssuing, Issuer, Keys},
    reverse::refusal,
};
use anyhow::{ensure, Context, Result};
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64ct::{Base64Url, Encoding};
use freebird_common::privacy_pass::credit::{
    build_credit_challenge_header, parse_credit_authorization_header, CreditToken,
    CreditTokenChallenge,
};
use freebird_crypto::credit::{request_context, spend_nullifier, CREDIT_BITS};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex},
};

const DB: &str = "credit.sqlite";
const SPENDS: &str = "CREATE TABLE credit_spends (nullifier BLOB PRIMARY KEY CHECK(length(nullifier)=32), epoch INTEGER NOT NULL, key_id BLOB NOT NULL CHECK(length(key_id)=32), charge INTEGER NOT NULL, proof BLOB NOT NULL, proof_hash BLOB NOT NULL CHECK(length(proof_hash)=32), held_at INTEGER NOT NULL, used INTEGER, refund BLOB, prune_at INTEGER NOT NULL, app TEXT CHECK(app IS NULL OR (typeof(app)='text' AND length(app) BETWEEN 1 AND 64)))";
/// A held spend waits this long for its app to settle it before the client may collect a full refund.
const SETTLE_PATH: &str = "/freebird/app/credit/settle";
const HOLD_WINDOW: u64 = 300;
/// A spend row outlives its epoch by a day. Credentials of a finished epoch no longer verify, so the
/// row is never needed for replay protection after that.
const PRUNE_GRACE: u64 = 86_400;
const CHALLENGE_MAX_AGE: u64 = 3600;
const BODY_LIMIT: usize = 1024;
// A refund body carries a whole credit token: its base64 is under 6144 bytes (see the spend-proof
// size test in freebird-crypto), so 1 KiB is too small for a real refund.
const REFUND_BODY_LIMIT: usize = 8192;

fn regular(path: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(path)?.file_type().is_file(),
        "invalid credit state"
    );
    ensure!(
        fs::metadata(path)?.permissions().mode() & 0o777 == 0o600,
        "credit state permissions must be 0600"
    );
    Ok(())
}

fn configure(db: &Connection, initialize: bool) -> Result<()> {
    let mode: String = db.query_row(
        if initialize {
            "PRAGMA journal_mode=WAL"
        } else {
            "PRAGMA journal_mode"
        },
        [],
        |row| row.get(0),
    )?;
    ensure!(
        mode.eq_ignore_ascii_case("wal"),
        "credit state must use WAL"
    );
    db.pragma_update(None, "synchronous", "FULL")?;
    let sync: i64 = db.query_row("PRAGMA synchronous", [], |row| row.get(0))?;
    ensure!(sync == 2, "FULL synchronization unavailable");
    Ok(())
}

fn validate(db: &Connection) -> Result<()> {
    let objects: i64 = db.query_row("SELECT COUNT(*) FROM sqlite_schema WHERE type NOT IN ('table','index') OR (type='index' AND sql IS NOT NULL)", [], |row| row.get(0))?;
    let tables: i64 = db.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type='table'",
        [],
        |row| row.get(0),
    )?;
    ensure!(objects == 0 && tables == 1, "invalid credit schema");
    let sql: String = db.query_row(
        "SELECT sql FROM sqlite_schema WHERE name='credit_spends' AND type='table'",
        [],
        |row| row.get(0),
    )?;
    ensure!(sql == SPENDS, "invalid credit schema");
    let bad: bool = db.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM credit_spends WHERE typeof(nullifier)<>'blob' OR length(nullifier)<>32 \
             OR typeof(epoch)<>'integer' OR epoch<0 OR typeof(key_id)<>'blob' OR length(key_id)<>32 \
             OR typeof(charge)<>'integer' OR charge<1 OR charge>{max} OR typeof(proof)<>'blob' OR length(proof)=0 \
             OR typeof(proof_hash)<>'blob' OR length(proof_hash)<>32 OR typeof(held_at)<>'integer' OR held_at<0 \
             OR typeof(prune_at)<>'integer' OR prune_at<0 OR (used IS NULL)<>(refund IS NULL) \
             OR (used IS NOT NULL AND (typeof(used)<>'integer' OR used<0 OR used>charge)) \
             OR (refund IS NOT NULL AND (typeof(refund)<>'blob' OR length(refund)=0)))",
            max = (1u64 << CREDIT_BITS) - 1
        ),
        [],
        |row| row.get(0),
    )?;
    ensure!(!bad, "invalid credit row");
    Ok(())
}

/// One recorded spend. A held spend has no `used` and no `refund` until it is settled.
#[derive(Clone)]
pub(crate) struct Spend {
    pub(crate) epoch: u64,
    pub(crate) key_id: [u8; 32],
    pub(crate) charge: u64,
    pub(crate) proof: Vec<u8>,
    pub(crate) proof_hash: [u8; 32],
    pub(crate) held_at: u64,
    pub(crate) used: Option<u64>,
    pub(crate) refund: Option<Vec<u8>>,
    /// The application that must settle a held spend. Fixed spends have none.
    pub(crate) app: Option<String>,
}

/// The spend state for anonymous credits. Its lock is held while the Issuer serves, and every
/// operation runs in one immediate transaction on the single connection.
pub struct CreditDb {
    db: Mutex<Connection>,
    _lock: File,
}

impl CreditDb {
    /// Creates the empty spend state. Setup calls this only when `credit_amount` is above 0.
    pub fn initialize(dir: &Path) -> Result<()> {
        let _lock = lock_exclusive(
            &dir.join("credit.sqlite.lock"),
            "credit state already owned",
        )?;
        let path = dir.join(DB);
        ensure!(
            matches!(fs::symlink_metadata(&path), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "credit state already exists"
        );
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?
            .sync_all()?;
        File::open(dir)?.sync_all()?;
        let mut db = Connection::open(&path)?;
        configure(&db, true)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SPENDS)?;
        tx.commit()?;
        db.close().map_err(|(_, error)| error)?;
        File::open(dir)?.sync_all()?;
        Ok(())
    }

    /// Locks and validates the existing spend state.
    pub fn open(dir: &Path) -> Result<Self> {
        let lock = lock_exclusive(
            &dir.join("credit.sqlite.lock"),
            "credit state already owned",
        )?;
        let path = dir.join(DB);
        regular(&path)?;
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure(&db, false)?;
        let integrity: String = db.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        ensure!(integrity == "ok", "invalid credit state");
        validate(&db)?;
        Ok(Self {
            db: Mutex::new(db),
            _lock: lock,
        })
    }

    /// Runs `work` in one immediate transaction after pruning expired rows, and commits only if
    /// `work` succeeds.
    fn transact<T>(&self, now: u64, work: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("credit state mutex poisoned"))?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        validate(&tx)?;
        tx.execute(
            "DELETE FROM credit_spends WHERE nullifier IN (SELECT nullifier FROM credit_spends WHERE prune_at<=?1 ORDER BY prune_at,nullifier LIMIT 256)",
            [i64::try_from(now)?],
        )?;
        let value = work(&tx)?;
        tx.commit()?;
        Ok(value)
    }
}

fn fetch(db: &Connection, nullifier: &[u8; 32]) -> Result<Option<Spend>> {
    let row = db
        .query_row(
            "SELECT epoch,key_id,charge,proof,proof_hash,held_at,used,refund,app FROM credit_spends WHERE nullifier=?1",
            [nullifier.as_slice()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, Option<Vec<u8>>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                ))
            },
        )
        .optional()?;
    row.map(
        |(epoch, key_id, charge, proof, proof_hash, held_at, used, refund, app)| -> Result<Spend> {
            Ok(Spend {
                epoch: u64::try_from(epoch)?,
                key_id: key_id.as_slice().try_into()?,
                charge: u64::try_from(charge)?,
                proof,
                proof_hash: proof_hash.as_slice().try_into()?,
                held_at: u64::try_from(held_at)?,
                used: used.map(u64::try_from).transpose()?,
                refund,
                app,
            })
        },
    )
    .transpose()
}

/// Records a spend. Returns `false` if the nullifier is already recorded, which is a replay.
fn insert(db: &Connection, nullifier: &[u8; 32], spend: &Spend, prune_at: u64) -> Result<bool> {
    let inserted = db.execute(
        "INSERT OR IGNORE INTO credit_spends VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![
            nullifier.as_slice(),
            i64::try_from(spend.epoch)?,
            spend.key_id.as_slice(),
            i64::try_from(spend.charge)?,
            spend.proof,
            spend.proof_hash.as_slice(),
            i64::try_from(spend.held_at)?,
            spend.used.map(i64::try_from).transpose()?,
            spend.refund,
            i64::try_from(prune_at)?,
            spend.app,
        ],
    )?;
    Ok(inserted == 1)
}

fn settle(db: &Connection, nullifier: &[u8; 32], used: u64, refund: &[u8]) -> Result<()> {
    let changed = db.execute(
        "UPDATE credit_spends SET used=?1, refund=?2 WHERE nullifier=?3 AND used IS NULL",
        params![i64::try_from(used)?, refund, nullifier.as_slice()],
    )?;
    ensure!(changed == 1, "settlement did not update one spend");
    Ok(())
}

fn hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16).ok()?;
    }
    Some(out)
}

/// Accepts only canonical padded base64url, as the request bodies require.
fn padded(value: &str) -> Option<Vec<u8>> {
    let bytes = Base64Url::decode_vec(value).ok()?;
    (Base64Url::encode_string(&bytes) == value).then_some(bytes)
}

fn one<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a HeaderValue> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

/// Accepts only decimal digits, so that `+5` and other spellings are refused.
fn parse_cost(value: &HeaderValue) -> Option<u64> {
    let text = value.to_str().ok()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u64>()
        .ok()
        .filter(|cost| (1..=MAX_CREDIT_AMOUNT).contains(cost))
}

fn refund_header(refund: &[u8]) -> Option<HeaderValue> {
    HeaderValue::from_str(&format!("\"{}\"", Base64Url::encode_string(refund))).ok()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefundBody {
    token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettleBody {
    spend: String,
    used: u64,
}

/// A spend that was recorded, with its nullifier and the refund for fixed mode.
type Recorded = Option<([u8; 32], Option<Vec<u8>>)>;

/// What a client's refund request found.
enum Collect {
    Unknown,
    Mismatch,
    Wait(u64),
    Refund(Vec<u8>),
}

impl Issuer {
    /// Enables spending. The database must come from `CreditDb::open` on this Issuer's state.
    pub fn with_credit_spends(mut self, db: Arc<CreditDb>) -> Self {
        self.credit_db = Some(db);
        self
    }

    async fn credit_context_for(&self, epoch: u64) -> Option<[u8; 32]> {
        let admission = self.admission.clone();
        match tokio::task::spawn_blocking(move || admission.credit_context(epoch)).await {
            Ok(Ok(context)) => Some(context),
            _ => None,
        }
    }

    /// The 401 that asks for a credential worth `cost`, for the current epoch and selected key.
    async fn credit_refused(&self, cost: u64, now: u64) -> Response {
        let Some(credit) = self.credit.as_ref() else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let keys = self.snapshot();
        let Some(index) = self.selected_credit(&keys, now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let Some(context) = self.credit_context_for(now / credit.epoch_seconds).await else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let Ok(challenge) =
            CreditTokenChallenge::new(&self.issuer_name, &[], &credit.origin_name, &context)
        else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let header = build_credit_challenge_header(
            &challenge,
            keys.credit[index].public.to_bytes(),
            cost,
            CHALLENGE_MAX_AGE,
        );
        match HeaderValue::from_str(&header) {
            Ok(value) => (
                StatusCode::UNAUTHORIZED,
                [
                    (header::WWW_AUTHENTICATE, value),
                    (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                ],
            )
                .into_response(),
            Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }

    /// Checks a credit token for `Freebird-Cost` in one request. A token is spent only when its
    /// proof verifies for the current epoch, its challenge digest matches that epoch, and its charge
    /// equals the cost. Every other case gets a 401 with a fresh challenge.
    pub(crate) async fn credit_spend(self: &Arc<Self>, headers: &HeaderMap, now: u64) -> Response {
        let (Some(credit), Some(db)) = (self.credit.as_ref(), self.credit_db.clone()) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let Some(cost) = one(headers, "freebird-cost").and_then(parse_cost) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let hold = match headers
            .get_all("freebird-credit-mode")
            .iter()
            .collect::<Vec<_>>()
            .as_slice()
        {
            [] => false,
            [value] if value.as_bytes() == b"hold" => true,
            _ => return StatusCode::BAD_REQUEST.into_response(),
        };
        // A hold names the application that will settle it, so that only that application can.
        let app = if hold {
            let Some(name) = one(headers, "freebird-credit-app")
                .and_then(|value| value.to_str().ok())
                .filter(|name| valid_name(name))
            else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            Some(name.to_owned())
        } else {
            None
        };
        let Some(token) = one(headers, "authorization")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| parse_credit_authorization_header(value).ok())
        else {
            return self.credit_refused(cost, now).await;
        };
        let keys = self.snapshot();
        let Some(index) = keys
            .credit
            .iter()
            .position(|key| key.public.key_id() == token.issuer_key_id)
        else {
            return self.credit_refused(cost, now).await;
        };
        let epoch = now / credit.epoch_seconds;
        let Some(context) = self.credit_context_for(epoch).await else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let Ok(challenge) =
            CreditTokenChallenge::new(&self.issuer_name, &[], &credit.origin_name, &context)
        else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        if challenge.digest() != token.challenge_digest {
            return self.credit_refused(cost, now).await;
        }
        let Ok(ctx) = request_context(
            &self.issuer_name,
            &credit.origin_name,
            &context,
            &token.issuer_key_id,
        ) else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let Some(prune_at) = epoch
            .checked_add(1)
            .and_then(|next| next.checked_mul(credit.epoch_seconds))
            .and_then(|end| end.checked_add(PRUNE_GRACE))
        else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let permit = match self.signers.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => return StatusCode::TOO_MANY_REQUESTS.into_response(),
        };
        let params = credit.params.clone();
        let key_id = token.issuer_key_id;
        let proof = token.encoded_spend_proof;
        let result = tokio::task::spawn_blocking(move || -> Result<Recorded> {
            let _permit = permit;
            let proof_hash: [u8; 32] = Sha256::digest(&proof).into();
            let (nullifier, charge, refund) = match keys.credit[index]
                .secret
                .verify_and_refund(&params, &proof, &ctx, 0)
            {
                Ok(verified) => verified,
                Err(_) => return Ok(None),
            };
            if charge != cost {
                return Ok(None);
            }
            // A hold keeps only the proof. Verification above still ran in full, so the held
            // spend is as good as a fixed one, and the refund is computed later by settlement.
            let spend = Spend {
                epoch,
                key_id,
                charge,
                proof,
                proof_hash,
                held_at: now,
                used: (!hold).then_some(charge),
                refund: (!hold).then_some(refund),
                app,
            };
            let inserted = db.transact(now, |tx| insert(tx, &nullifier, &spend, prune_at))?;
            Ok(inserted.then_some((nullifier, spend.refund)))
        })
        .await;
        match result {
            Ok(Ok(Some((_, Some(refund))))) => {
                let Some(value) = refund_header(&refund) else {
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                };
                let mut response = StatusCode::OK.into_response();
                let headers = response.headers_mut();
                headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                headers.insert(HeaderName::from_static("privacypass-reverse"), value);
                response
            }
            Ok(Ok(Some((nullifier, None)))) => {
                let mut response = StatusCode::OK.into_response();
                let headers = response.headers_mut();
                headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                if let Ok(value) = HeaderValue::from_str(&hex(&nullifier)) {
                    headers.insert(HeaderName::from_static("freebird-credit-spend"), value);
                }
                response
            }
            Ok(Ok(None)) => self.credit_refused(cost, now).await,
            Ok(Err(_)) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }

    /// Recomputes the refund for a stored spend with `t` credits returned. The stored proof is
    /// verified again under its own epoch, so the refund is bound to that spend.
    fn refund_for(
        &self,
        keys: &Keys,
        spend: &Spend,
        nullifier: &[u8; 32],
        t: u64,
    ) -> Result<Vec<u8>> {
        let credit: &CreditIssuing = self.credit.as_ref().context("credits are off")?;
        let key = keys
            .credit
            .iter()
            .find(|key| key.public.key_id() == spend.key_id)
            .context("unknown credit key for a stored spend")?;
        let context = self.admission.credit_context(spend.epoch)?;
        let ctx = request_context(
            &self.issuer_name,
            &credit.origin_name,
            &context,
            &spend.key_id,
        )?;
        let (found, charge, refund) =
            key.secret
                .verify_and_refund(&credit.params, &spend.proof, &ctx, t)?;
        ensure!(
            &found == nullifier && charge == spend.charge,
            "stored spend does not verify"
        );
        Ok(refund)
    }

    /// Lets a client collect the refund of a spend whose response it lost. A held spend that is
    /// older than `HOLD_WINDOW` settles at full price, so the app's silence cannot hold credits.
    pub(crate) async fn credit_refund(self: &Arc<Self>, bytes: &[u8], now: u64) -> Response {
        let Some(db) = self.credit_db.clone() else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let Some(token) = serde_json::from_slice::<RefundBody>(bytes)
            .ok()
            .and_then(|body| padded(&body.token))
            .and_then(|raw| CreditToken::from_bytes(&raw).ok())
        else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let Ok(nullifier) = spend_nullifier(&token.encoded_spend_proof) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let proof_hash: [u8; 32] = Sha256::digest(&token.encoded_spend_proof).into();
        let permit = match self.signers.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => return StatusCode::TOO_MANY_REQUESTS.into_response(),
        };
        let this = self.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let keys = this.snapshot();
            db.transact(now, |tx| {
                let Some(spend) = fetch(tx, &nullifier)? else {
                    return Ok(Collect::Unknown);
                };
                if spend.proof_hash != proof_hash {
                    return Ok(Collect::Mismatch);
                }
                if let Some(refund) = spend.refund.clone() {
                    return Ok(Collect::Refund(refund));
                }
                if now < spend.held_at.saturating_add(HOLD_WINDOW) {
                    return Ok(Collect::Wait(spend.held_at + HOLD_WINDOW - now));
                }
                // Settling at `used = charge` returns no credits, which is the full price.
                let refund = this.refund_for(&keys, &spend, &nullifier, 0)?;
                settle(tx, &nullifier, spend.charge, &refund)?;
                Ok(Collect::Refund(refund))
            })
        })
        .await;
        match result {
            Ok(Ok(Collect::Unknown)) => StatusCode::NOT_FOUND.into_response(),
            Ok(Ok(Collect::Mismatch)) => StatusCode::FORBIDDEN.into_response(),
            Ok(Ok(Collect::Wait(seconds))) => (
                StatusCode::TOO_EARLY,
                [
                    (header::RETRY_AFTER, seconds.to_string()),
                    (header::CACHE_CONTROL, "no-store".to_owned()),
                ],
            )
                .into_response(),
            Ok(Ok(Collect::Refund(refund))) => (
                [(header::CACHE_CONTROL, "no-store")],
                Json(serde_json::json!({ "refund": Base64Url::encode_string(&refund) })),
            )
                .into_response(),
            Ok(Err(_)) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }

    /// Settles a held spend with the amount the app used. Repeating the same amount returns the
    /// same refund. A different amount, or an amount above the charge, is refused.
    pub(crate) async fn credit_settle(
        self: &Arc<Self>,
        clients: Arc<AppClients>,
        headers: &HeaderMap,
        bytes: &[u8],
        now: u64,
    ) -> Response {
        let Some(db) = self.credit_db.clone() else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let signed = match SignedRequest::new(headers, "POST", SETTLE_PATH, bytes) {
            Ok(signed) => signed,
            Err(Refusal::BadRequest) => return StatusCode::BAD_REQUEST.into_response(),
            Err(_) => return unauthorized(),
        };
        let Ok(body) = serde_json::from_slice::<SettleBody>(bytes) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let Some(nullifier) = hex32(&body.spend) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let permit = match self.signers.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => return StatusCode::TOO_MANY_REQUESTS.into_response(),
        };
        let this = self.clone();
        let result = tokio::task::spawn_blocking(
            move || -> Result<std::result::Result<Vec<u8>, StatusCode>> {
                let _permit = permit;
                // Settlement is not charged to the app's cap, because the credits are the payment.
                let clock = i64::try_from(now).context("clock out of range")?;
                let name = match clients.authenticate(&signed, clock) {
                    Ok(name) => name,
                    Err(error) => return Ok(Err(refusal(error))),
                };
                let keys = this.snapshot();
                db.transact(now, |tx| {
                    let Some(spend) = fetch(tx, &nullifier)? else {
                        return Ok(Err(StatusCode::NOT_FOUND));
                    };
                    // Only the application that the hold named may settle it.
                    if spend.app.as_deref() != Some(name.as_str()) {
                        return Ok(Err(StatusCode::FORBIDDEN));
                    }
                    if body.used > spend.charge {
                        return Ok(Err(StatusCode::BAD_REQUEST));
                    }
                    match spend.used {
                        Some(used) if used == body.used => Ok(Ok(spend
                            .refund
                            .clone()
                            .context("settled spend has no refund")?)),
                        Some(_) => Ok(Err(StatusCode::CONFLICT)),
                        None => {
                            let refund = this.refund_for(
                                &keys,
                                &spend,
                                &nullifier,
                                spend.charge - body.used,
                            )?;
                            settle(tx, &nullifier, body.used, &refund)?;
                            Ok(Ok(refund))
                        }
                    }
                })
            },
        )
        .await;
        match result {
            Ok(Ok(Ok(refund))) => (
                [(header::CACHE_CONTROL, "no-store")],
                Json(serde_json::json!({ "refund": Base64Url::encode_string(&refund) })),
            )
                .into_response(),
            Ok(Ok(Err(StatusCode::UNAUTHORIZED))) => unauthorized(),
            Ok(Ok(Err(status))) => status.into_response(),
            Ok(Err(_)) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
}

#[derive(Clone)]
struct Spending {
    issuer: Arc<Issuer>,
    clients: Option<Arc<AppClients>>,
}

/// The loopback-only spend check, plus settlement when app admission is on. The public Issuer
/// block of nginx does not forward these paths.
pub fn router(issuer: Arc<Issuer>, clients: Option<Arc<AppClients>>) -> Router {
    let mut router = Router::new().route("/freebird/credit/spend", get(spend));
    if clients.is_some() {
        router = router.route(SETTLE_PATH, post(settle_route));
    }
    router.with_state(Spending { issuer, clients })
}

async fn spend(State(state): State<Spending>, headers: HeaderMap) -> Response {
    let Some(now) = now_seconds().and_then(|now| u64::try_from(now).ok()) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    state.issuer.credit_spend(&headers, now).await
}

async fn settle_route(State(state): State<Spending>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let Ok(bytes) = to_bytes(body, BODY_LIMIT).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let Some(now) = now_seconds().and_then(|now| u64::try_from(now).ok()) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(clients) = state.clients.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    state
        .issuer
        .credit_settle(clients, &parts.headers, &bytes, now)
        .await
}

/// The client-facing refund route. `issuer::router` merges it inside the browser CORS layer.
pub async fn refund(State(issuer): State<Arc<Issuer>>, request: Request) -> Response {
    let (_, body) = request.into_parts();
    let Ok(bytes) = to_bytes(body, REFUND_BODY_LIMIT).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let Some(now) = now_seconds().and_then(|now| u64::try_from(now).ok()) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    issuer.credit_refund(&bytes, now).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        admission::AdmissionStore,
        app_admission,
        issuer::credit_support::{challenge, client, credential, parts},
        key_store::CreditKeyStore,
    };
    use axum::body::to_bytes as body_bytes;
    use freebird_common::privacy_pass::credit::{build_credit_authorization_header, CreditToken};
    use freebird_crypto::credit::{Credential, CreditParams, CreditPublicKey, PendingRefund};

    const T0: u64 = 1_000;
    const DAY: u64 = 86_400;
    const EPOCH: u64 = 30 * DAY;
    const ISSUER_URL: &str = "https://issuer.test/private-token/issue";

    struct Fixture {
        dir: tempfile::TempDir,
        issuer: Arc<Issuer>,
        adm: Arc<AdmissionStore>,
        clients: Arc<AppClients>,
        app: String,
    }

    /// An Issuer with credits of 100 per 30-day epoch and spend state, and one application.
    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("admission.sqlite");
        let generation = dir.path().join("generation");
        AdmissionStore::initialize(&db, &generation).unwrap();
        let adm = Arc::new(AdmissionStore::open(&db, &generation).unwrap());
        let key = dir.path().join("pp-signing.sqlite");
        Issuer::initialize_key(&key).unwrap();
        CreditKeyStore::initialize_at(dir.path().join("issuer-credit-keys.sqlite"), T0).unwrap();
        CreditDb::initialize(dir.path()).unwrap();
        app_admission::initialize(dir.path()).unwrap();
        let clients = Arc::new(AppClients::open(dir.path()).unwrap());
        let app = clients.add("alpha", 10).unwrap().unwrap();
        let issuer = Issuer::open(&key, adm.clone(), "issuer.test", ISSUER_URL, T0)
            .unwrap()
            .with_credit(
                dir.path().join("issuer-credit-keys.sqlite"),
                T0,
                100,
                30,
                "origin.test",
            )
            .unwrap()
            .with_credit_spends(Arc::new(CreditDb::open(dir.path()).unwrap()));
        Fixture {
            dir,
            issuer: Arc::new(issuer),
            adm,
            clients,
            app,
        }
    }

    /// Issues one credential worth 100 at `now`, with a code.
    async fn issue(
        f: &Fixture,
        now: u64,
    ) -> (
        Credential,
        CreditParams,
        CreditPublicKey,
        CreditTokenChallenge,
    ) {
        let (ch, key) = challenge(&f.issuer, now).await;
        let code = f.adm.provision(now as i64).unwrap();
        let c = client(&ch, &key);
        let body = c.body.clone();
        let (params, public) = (c.params.clone(), c.public.clone());
        let response = f
            .issuer
            .issue_at(&parts(None, Some(&code)), &body, now)
            .await;
        (credential(response, c).await, params, public, ch)
    }

    /// Spends `cost` from `cred` against `ch`. Returns the Authorization value, the spend bytes, and
    /// the state that finishes the refund.
    fn spend(
        cred: &Credential,
        params: &CreditParams,
        ch: &CreditTokenChallenge,
        public: &CreditPublicKey,
        cost: u64,
    ) -> (String, Vec<u8>, PendingRefund) {
        let (proof, pending) = cred.prove_spend(params, cost).unwrap();
        let token = CreditToken {
            challenge_digest: ch.digest(),
            issuer_key_id: public.key_id(),
            encoded_spend_proof: proof.clone(),
        };
        (build_credit_authorization_header(&token), proof, pending)
    }

    fn token_json(ch: &CreditTokenChallenge, public: &CreditPublicKey, proof: &[u8]) -> Vec<u8> {
        let token = CreditToken {
            challenge_digest: ch.digest(),
            issuer_key_id: public.key_id(),
            encoded_spend_proof: proof.to_vec(),
        };
        serde_json::json!({ "token": Base64Url::encode_string(&token.to_bytes()) })
            .to_string()
            .into_bytes()
    }

    /// The spend request that nginx builds. A hold names the application that settles it, which is
    /// the fixture's application "alpha".
    fn spend_headers(authorization: &str, cost: Option<&str>, mode: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, authorization.parse().unwrap());
        if let Some(cost) = cost {
            headers.insert("freebird-cost", cost.parse().unwrap());
        }
        if let Some(mode) = mode {
            headers.insert("freebird-credit-mode", mode.parse().unwrap());
        }
        if mode == Some("hold") {
            headers.insert("freebird-credit-app", "alpha".parse().unwrap());
        }
        headers
    }

    /// A request proof for settling with `body` at `now`, from the holder of `key`.
    fn proof(key: &str, body: &str, now: u64) -> HeaderMap {
        let value = crate::app_admission::authorization(
            key,
            "POST",
            SETTLE_PATH,
            &HeaderMap::new(),
            body.as_bytes(),
            now,
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, value.parse().unwrap());
        headers
    }

    /// Reads one quoted parameter from a PrivateToken challenge header.
    fn quoted<'a>(value: &'a str, name: &str) -> &'a str {
        let prefix = format!("{name}=\"");
        let start = value.find(&prefix).unwrap() + prefix.len();
        let end = value[start..].find('"').unwrap() + start;
        &value[start..end]
    }

    /// The challenge in a 401 response, with its cost.
    fn refusal_challenge(response: &Response) -> (CreditTokenChallenge, u64) {
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let value = response.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap();
        let challenge = CreditTokenChallenge::parse(
            &Base64Url::decode_vec(quoted(value, "challenge")).unwrap(),
        )
        .unwrap();
        let cost = value
            .split("cost=")
            .nth(1)
            .unwrap()
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap()
            .parse()
            .unwrap();
        (challenge, cost)
    }

    /// The refund in a fixed-mode `PrivacyPass-Reverse` header.
    fn reverse_refund(response: &Response) -> Vec<u8> {
        let value = response.headers()["privacypass-reverse"].to_str().unwrap();
        Base64Url::decode_vec(value.trim_matches('"')).unwrap()
    }

    async fn json_refund(response: Response) -> Vec<u8> {
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response.into_body(), 4096).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        Base64Url::decode_vec(value["refund"].as_str().unwrap()).unwrap()
    }

    async fn settle_with(f: &Fixture, spend_id: &str, used: u64) -> Response {
        let body = serde_json::json!({ "spend": spend_id, "used": used }).to_string();
        f.issuer
            .credit_settle(
                f.clients.clone(),
                &proof(&f.app, &body, T0),
                body.as_bytes(),
                T0,
            )
            .await
    }

    /// The number of spend rows, read through a second connection.
    fn rows(f: &Fixture) -> i64 {
        Connection::open(f.dir.path().join(DB))
            .unwrap()
            .query_row("SELECT COUNT(*) FROM credit_spends", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn state_is_created_once_and_validated_on_open() {
        let dir = tempfile::tempdir().unwrap();
        CreditDb::initialize(dir.path()).unwrap();
        assert!(CreditDb::initialize(dir.path()).is_err());
        assert!(CreditDb::open(dir.path()).is_ok());
        // A state file that is not owner-only is refused.
        fs::set_permissions(dir.path().join(DB), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(CreditDb::open(dir.path()).is_err());
    }

    #[tokio::test]
    async fn fixed_spend_returns_a_refund_that_leaves_the_balance_less_the_cost() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let f = fixture();
        let (cred, params, public, ch) = issue(&f, T0).await;
        let (auth, proof, pending) = spend(&cred, &params, &ch, &public, 30);
        let response = f
            .issuer
            .credit_spend(&spend_headers(&auth, Some("30"), None), T0)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let refund = reverse_refund(&response);
        let left = pending.finalize(&params, &public, &proof, &refund).unwrap();
        assert_eq!(left.balance().unwrap(), 70);
        assert_eq!(rows(&f), 1);

        // A repeated token is refused with a fresh challenge and grants nothing.
        let replay = f
            .issuer
            .credit_spend(&spend_headers(&auth, Some("30"), None), T0)
            .await;
        let (fresh, cost) = refusal_challenge(&replay);
        assert_eq!(cost, 30);
        assert_eq!(fresh, ch);
        assert_eq!(rows(&f), 1);

        // A charge that differs from the requested cost is refused.
        let (other, _, _) = spend(&left, &params, &ch, &public, 5);
        let refused = f
            .issuer
            .credit_spend(&spend_headers(&other, Some("4"), None), T0)
            .await;
        assert_eq!(refusal_challenge(&refused).1, 4);
        assert_eq!(rows(&f), 1);

        // The cost and mode headers are required and strictly formatted.
        for cost in [None, Some("+5"), Some("0"), Some("16777216"), Some("5 ")] {
            let response = f
                .issuer
                .credit_spend(&spend_headers(&other, cost, None), T0)
                .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{cost:?}");
        }
        let response = f
            .issuer
            .credit_spend(&spend_headers(&other, Some("5"), Some("fast")), T0)
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn hold_spend_is_settled_by_the_app_for_the_amount_used() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let f = fixture();
        let (cred, params, public, ch) = issue(&f, T0).await;
        let (auth, proof, pending) = spend(&cred, &params, &ch, &public, 5);
        let response = f
            .issuer
            .credit_spend(&spend_headers(&auth, Some("5"), Some("hold")), T0)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get("privacypass-reverse").is_none());
        let spend_id = response.headers()["freebird-credit-spend"]
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(spend_id.len(), 64);

        let settled = settle_with(&f, &spend_id, 3).await;
        let refund = json_refund(settled).await;
        let left = pending.finalize(&params, &public, &proof, &refund).unwrap();
        // 100 - 5 charged + 2 returned for the 3 credits the app used.
        assert_eq!(left.balance().unwrap(), 97);

        // Settling again with the same amount returns the same refund; another amount is a conflict.
        assert_eq!(
            json_refund(settle_with(&f, &spend_id, 3).await).await,
            refund
        );
        assert_eq!(
            settle_with(&f, &spend_id, 4).await.status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            settle_with(&f, &spend_id, 6).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            settle_with(&f, &"00".repeat(32), 1).await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            settle_with(&f, "xyz", 1).await.status(),
            StatusCode::BAD_REQUEST
        );
        let no_app = f
            .issuer
            .credit_settle(
                f.clients.clone(),
                &HeaderMap::new(),
                br#"{"spend":"00","used":1}"#,
                T0,
            )
            .await;
        assert_eq!(no_app.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn refund_collection_recovers_lost_responses_and_settles_held_spends() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let f = fixture();

        // A fixed spend whose response was lost is collected from the endpoint.
        let (cred, params, public, ch) = issue(&f, T0).await;
        let (auth, proof, _) = spend(&cred, &params, &ch, &public, 30);
        let first = f
            .issuer
            .credit_spend(&spend_headers(&auth, Some("30"), None), T0)
            .await;
        let refund = reverse_refund(&first);
        let collected = f
            .issuer
            .credit_refund(&token_json(&ch, &public, &proof), T0)
            .await;
        assert_eq!(json_refund(collected).await, refund);

        // A held spend is not settled inside the hold window.
        let (cred, params, public, ch) = issue(&f, T0).await;
        let (auth, proof, pending) = spend(&cred, &params, &ch, &public, 5);
        f.issuer
            .credit_spend(&spend_headers(&auth, Some("5"), Some("hold")), T0)
            .await;
        let early = f
            .issuer
            .credit_refund(&token_json(&ch, &public, &proof), T0 + 10)
            .await;
        assert_eq!(early.status(), StatusCode::TOO_EARLY);
        assert_eq!(early.headers()[header::RETRY_AFTER], "290");

        // After the window, the held spend settles at full price: the client keeps the rest.
        let late = f
            .issuer
            .credit_refund(&token_json(&ch, &public, &proof), T0 + HOLD_WINDOW)
            .await;
        let refund = json_refund(late).await;
        let left = pending.finalize(&params, &public, &proof, &refund).unwrap();
        assert_eq!(left.balance().unwrap(), 95);

        // The app's later settlement now sees the full price, so only the same amount succeeds.
        let spend_id = hex(&freebird_crypto::credit::spend_nullifier(&proof).unwrap());
        assert_eq!(
            json_refund(settle_with(&f, &spend_id, 5).await).await,
            refund
        );
        assert_eq!(
            settle_with(&f, &spend_id, 3).await.status(),
            StatusCode::CONFLICT
        );

        // A spend that was never recorded is unknown, and a stored proof that no longer matches its
        // hash is refused.
        let (fresh, params, public, ch) = issue(&f, T0).await;
        let (_, unrecorded, _) = spend(&fresh, &params, &ch, &public, 1);
        assert_eq!(
            f.issuer
                .credit_refund(&token_json(&ch, &public, &unrecorded), T0)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        // A mismatch needs a different proof with the same nullifier, which the protocol cannot make.
        // This test corrupts the stored hash through a second connection to exercise the check.
        Connection::open(f.dir.path().join(DB))
            .unwrap()
            .execute("UPDATE credit_spends SET proof_hash=zeroblob(32)", [])
            .unwrap();
        assert_eq!(
            f.issuer
                .credit_refund(&token_json(&ch, &public, &proof), T0 + HOLD_WINDOW)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn an_epoch_rollover_and_recovery_refuse_old_credentials_with_a_new_challenge() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let f = fixture();
        let (cred, params, public, ch) = issue(&f, T0).await;
        let (auth, _, _) = spend(&cred, &params, &ch, &public, 5);
        // The credential works in its own epoch.
        let (other, _, _) = spend(&cred, &params, &ch, &public, 5);
        assert_eq!(
            f.issuer
                .credit_spend(&spend_headers(&other, Some("5"), None), T0)
                .await
                .status(),
            StatusCode::OK
        );

        // In the next epoch the old challenge digest is refused with the new challenge.
        let response = f
            .issuer
            .credit_spend(&spend_headers(&auth, Some("5"), None), EPOCH)
            .await;
        let (new, cost) = refusal_challenge(&response);
        assert_eq!(cost, 5);
        assert_eq!(
            new.credential_context(),
            f.adm.credit_context(1).unwrap().as_slice()
        );
        assert_ne!(new.digest(), ch.digest());

        // Recovery rotates the generation, which changes the context of the current epoch.
        f.adm.rotate_generation_for_restore().unwrap();
        let response = f
            .issuer
            .credit_spend(&spend_headers(&auth, Some("5"), None), T0)
            .await;
        let (rotated, _) = refusal_challenge(&response);
        assert_ne!(rotated.digest(), ch.digest());
    }

    #[tokio::test]
    async fn rows_are_pruned_a_day_after_their_epoch() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let f = fixture();
        let (cred, params, public, ch) = issue(&f, T0).await;
        let (auth, _, _) = spend(&cred, &params, &ch, &public, 5);
        assert_eq!(
            f.issuer
                .credit_spend(&spend_headers(&auth, Some("5"), Some("hold")), T0)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(rows(&f), 1);
        // A spend row is kept through the epoch and the day after it.
        let (unknown, unknown_params, unknown_public, unknown_ch) = issue(&f, T0).await;
        let (_, proof, _) = spend(&unknown, &unknown_params, &unknown_ch, &unknown_public, 1);
        let body = token_json(&unknown_ch, &unknown_public, &proof);
        f.issuer.credit_refund(&body, EPOCH + DAY - 1).await;
        assert_eq!(rows(&f), 1);
        f.issuer.credit_refund(&body, EPOCH + DAY).await;
        assert_eq!(rows(&f), 0);
    }

    /// Settles a held spend as `now`, proving possession of the key `app`.
    async fn settle_as(f: &Fixture, app: &str, spend_id: &str, used: u64, now: u64) -> Response {
        let body = serde_json::json!({ "spend": spend_id, "used": used }).to_string();
        f.issuer
            .credit_settle(
                f.clients.clone(),
                &proof(app, &body, now),
                body.as_bytes(),
                now,
            )
            .await
    }

    /// A hold names its application, so only that application can settle it.
    #[tokio::test]
    async fn a_hold_settles_only_for_the_app_it_named() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let f = fixture();
        let other = f.clients.add("beta", 10).unwrap().unwrap();
        let (cred, params, public, ch) = issue(&f, T0).await;
        let (auth, proof, pending) = spend(&cred, &params, &ch, &public, 5);
        let response = f
            .issuer
            .credit_spend(&spend_headers(&auth, Some("5"), Some("hold")), T0)
            .await;
        let spend_id = response.headers()["freebird-credit-spend"]
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            settle_as(&f, &other, &spend_id, 3, T0).await.status(),
            StatusCode::FORBIDDEN
        );
        let refund = json_refund(settle_as(&f, &f.app, &spend_id, 3, T0).await).await;
        let left = pending.finalize(&params, &public, &proof, &refund).unwrap();
        assert_eq!(left.balance().unwrap(), 97);
    }

    /// A hold without a valid application name is refused before any spend is recorded.
    #[tokio::test]
    async fn a_hold_without_an_app_name_is_refused_before_anything_is_spent() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let f = fixture();
        let (cred, params, public, ch) = issue(&f, T0).await;
        let (auth, _, _) = spend(&cred, &params, &ch, &public, 5);
        let mut headers = spend_headers(&auth, Some("5"), Some("hold"));
        headers.remove("freebird-credit-app");
        assert_eq!(
            f.issuer.credit_spend(&headers, T0).await.status(),
            StatusCode::BAD_REQUEST
        );
        headers.insert("freebird-credit-app", "bad name".parse().unwrap());
        assert_eq!(
            f.issuer.credit_spend(&headers, T0).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(rows(&f), 0);
    }

    /// A fixed spend ignores the application header, and its row records no application.
    #[tokio::test]
    async fn fixed_spends_ignore_the_app_header_and_store_no_app() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let f = fixture();
        let (cred, params, public, ch) = issue(&f, T0).await;
        let (auth, _, _) = spend(&cred, &params, &ch, &public, 5);
        let mut headers = spend_headers(&auth, Some("5"), None);
        headers.insert("freebird-credit-app", "beta".parse().unwrap());
        assert_eq!(
            f.issuer.credit_spend(&headers, T0).await.status(),
            StatusCode::OK
        );
        let db = rusqlite::Connection::open(f.dir.path().join("credit.sqlite")).unwrap();
        let app: Option<String> = db
            .query_row("SELECT app FROM credit_spends", [], |row| row.get(0))
            .unwrap();
        assert_eq!(app, None);
    }

    /// A credit key starts only at an epoch boundary. At the boundary the Issuer switches keys, a
    /// spend held before it settles with its old key after it, and the old key keeps its private
    /// material for a day after the boundary.
    #[tokio::test]
    async fn a_credit_rotation_switches_keys_at_the_boundary_and_keeps_the_old_key_for_refunds() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let f = fixture();
        let old = f.issuer.snapshot().credit[0].public.key_id();
        let (cred, params, public, ch) = issue(&f, T0).await;
        let new = f
            .issuer
            .live_stage(crate::issuer::LiveSeries::Credit, T0)
            .unwrap();
        assert_eq!(
            f.issuer
                .live_schedule(crate::issuer::LiveSeries::Credit, new, EPOCH + 3600, T0),
            Err(crate::issuer::LiveError::Refused(
                crate::issuer::CREDIT_NOT_BOUNDARY
            ))
        );
        f.issuer
            .live_schedule(crate::issuer::LiveSeries::Credit, new, EPOCH, T0)
            .unwrap();
        // The directory lists the new credit key first, with its start time, at once.
        let directory: serde_json::Value =
            serde_json::from_str(&f.issuer.directory_at(T0).unwrap()).unwrap();
        let credit: Vec<_> = directory["token-keys"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["token-type"] == 58797)
            .collect();
        assert_eq!(credit[0]["not-before"], EPOCH);
        // Before the boundary the old key is selected, and at the boundary the new one.
        let keys = f.issuer.snapshot();
        let selected = |at| {
            let index = f.issuer.selected_credit(&keys, at).unwrap();
            keys.credit[index].public.key_id()
        };
        assert_eq!(selected(EPOCH - 1), old);
        assert_eq!(selected(EPOCH), new);
        // A spend held just before the boundary settles after it, refunded with the old key.
        let (auth, proof, pending) = spend(&cred, &params, &ch, &public, 5);
        let response = f
            .issuer
            .credit_spend(&spend_headers(&auth, Some("5"), Some("hold")), EPOCH - 60)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let spend_id = response.headers()["freebird-credit-spend"]
            .to_str()
            .unwrap()
            .to_owned();
        let refund = json_refund(settle_as(&f, &f.app, &spend_id, 3, EPOCH + 60).await).await;
        let left = pending.finalize(&params, &public, &proof, &refund).unwrap();
        assert_eq!(left.balance().unwrap(), 97);
        // After the boundary the old credential is refused with the new epoch's challenge.
        let (auth, _, _) = spend(&cred, &params, &ch, &public, 5);
        let refused = f
            .issuer
            .credit_spend(&spend_headers(&auth, Some("5"), None), EPOCH + 60)
            .await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
        let (fresh, _) = refusal_challenge(&refused);
        assert_ne!(fresh.digest(), ch.digest());
        // The old key keeps its private material until a day after the boundary.
        assert_eq!(
            f.issuer
                .live_retire(crate::issuer::LiveSeries::Credit, old, EPOCH + DAY - 1),
            Err(crate::issuer::LiveError::Refused(
                crate::key_store::RETIRE_REFUSED
            ))
        );
        f.issuer
            .live_retire(crate::issuer::LiveSeries::Credit, old, EPOCH + DAY)
            .unwrap();
        assert_eq!(f.issuer.snapshot().credit.len(), 1);
    }
}
