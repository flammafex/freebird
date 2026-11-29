//! App-authorized reverse issuance. The app is trusted to forward only tokens
//! redeemed through nginx after auth_request succeeds: the Issuer cannot prove spend.
use crate::{
    app_admission::{bearer_key, AppClients, Refusal},
    issuer::{Issuer, Keys, LiveKeys},
    key_store::KeyRecord,
    standing::{scope_for, StandingSpend, STANDING_PREFIX},
};
use anyhow::{ensure, Context, Result};
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use base64ct::{Base64Url, Base64UrlUnpadded, Encoding};
use freebird_common::privacy_pass::{
    batch::{self, GenericRequestEntry},
    extensions::Extensions,
    parse_presented_token,
    public_metadata::ExtendedTokenRequest,
    PresentedToken, TokenRequest,
};
use freebird_crypto::{privacy_pass::PublicKey, public_metadata::MetadataPublicKey};
use fs2::FileExt;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex},
};

const DB: &str = "reverse.sqlite";
const REVERSE_TABLE: &str = "CREATE TABLE reverse_issued (token_id BLOB PRIMARY KEY CHECK(length(token_id)=32), request_hash BLOB NOT NULL CHECK(length(request_hash)=32), key_id BLOB NOT NULL CHECK(length(key_id)=32), prune_at INTEGER, response BLOB NOT NULL)";
// Standing spends are keyed by the metadata key, so filling `prune_at` after a successor
// appears needs the key ID, just as for reverse rows.
const STANDING_TABLE: &str = "CREATE TABLE standing_spent (token_id BLOB PRIMARY KEY CHECK(length(token_id)=32), key_id BLOB NOT NULL CHECK(length(key_id)=32), prune_at INTEGER)";
/// A reverse row outlives its key's successor by this long (the Origin's acceptance grace).
const REVERSE_GRACE: u64 = 600;
/// A standing token is accepted for a superseded key for this long after its successor starts.
pub(crate) const STANDING_WINDOW: u64 = 24 * 3600;
const LIMIT: usize = 32 * 1024;
type Verified = ([u8; 32], [u8; 32], Option<u64>);

fn regular(path: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(path)?.file_type().is_file(),
        "invalid reverse state"
    );
    ensure!(
        fs::metadata(path)?.permissions().mode() & 0o777 == 0o600,
        "reverse state permissions must be 0600"
    );
    Ok(())
}

pub fn enabled(dir: &Path) -> Result<bool> {
    match fs::symlink_metadata(dir.join(DB)) {
        Ok(_) => {
            regular(&dir.join(DB))?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn lock(dir: &Path) -> Result<File> {
    let path = dir.join("reverse.sqlite.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)?;
    regular(&path)?;
    FileExt::try_lock_exclusive(&file).context("reverse state already owned")?;
    Ok(file)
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
        "reverse state must use WAL"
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
    ensure!(objects == 0 && tables == 2, "invalid reverse schema");
    for (name, schema) in [
        ("reverse_issued", REVERSE_TABLE),
        ("standing_spent", STANDING_TABLE),
    ] {
        let sql: String = db.query_row(
            "SELECT sql FROM sqlite_schema WHERE name=?1 AND type='table'",
            [name],
            |row| row.get(0),
        )?;
        ensure!(sql == schema, "invalid reverse schema");
    }
    let bad: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM reverse_issued WHERE typeof(token_id)<>'blob' OR length(token_id)<>32 OR typeof(request_hash)<>'blob' OR length(request_hash)<>32 OR typeof(key_id)<>'blob' OR length(key_id)<>32 OR (prune_at IS NOT NULL AND (typeof(prune_at)<>'integer' OR prune_at<0)) OR typeof(response)<>'blob' OR length(response)=0)", [], |row| row.get(0))?;
    ensure!(!bad, "invalid reverse row");
    let bad: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM standing_spent WHERE typeof(token_id)<>'blob' OR length(token_id)<>32 OR typeof(key_id)<>'blob' OR length(key_id)<>32 OR (prune_at IS NOT NULL AND (typeof(prune_at)<>'integer' OR prune_at<0)))", [], |row| row.get(0))?;
    ensure!(!bad, "invalid standing row");
    Ok(())
}

pub fn initialize(dir: &Path) -> Result<()> {
    let _lock = lock(dir)?;
    let path = dir.join(DB);
    ensure!(
        matches!(fs::symlink_metadata(&path), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
        "reverse state already exists"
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
    tx.execute_batch(REVERSE_TABLE)?;
    tx.execute_batch(STANDING_TABLE)?;
    tx.commit()?;
    db.close().map_err(|(_, error)| error)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

struct Store {
    db: Connection,
    last_fill: u64,
}

/// The reverse and standing spend state. Its lock is held while the Issuer serves, and every
/// write runs in one immediate transaction on the single connection.
pub struct ReverseDb {
    store: Arc<Mutex<Store>>,
    /// The Issuer's live key records. A live key change swaps them, and each check takes one snapshot.
    live: Arc<LiveKeys>,
    _lock: File,
}

pub struct Reverse {
    issuer: Arc<Issuer>,
    clients: Arc<AppClients>,
    max_tokens: usize,
    store: Arc<Mutex<Store>>,
    _db: Arc<ReverseDb>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    authorization: String,
    request: String,
}

/// CredentialRequest's uint16 type is already present in RFC 9578/0xDA7A
/// requests (and in every generic-batch entry), so Freebird sends these as-is.
pub(crate) enum CredentialRequest {
    Blind(Vec<TokenRequest>, bool),
    Metadata(Box<ExtendedTokenRequest>),
}

fn decode(value: &str) -> Option<Vec<u8>> {
    let value = if value.starts_with('"') {
        value.strip_prefix('"')?.strip_suffix('"')?
    } else {
        value
    };
    if value.contains('=') {
        let bytes = Base64Url::decode_vec(value).ok()?;
        (Base64Url::encode_string(&bytes) == value).then_some(bytes)
    } else {
        let bytes = Base64UrlUnpadded::decode_vec(value).ok()?;
        (Base64UrlUnpadded::encode_string(&bytes) == value).then_some(bytes)
    }
}

/// Reads the CredentialRequest that matches the redeemed token. `standing` is the caller's own
/// standing scope, which an app may request for any redeemed token; it is the only request
/// that may differ from the token's extensions.
fn credential(
    token: &PresentedToken,
    bytes: &[u8],
    max: usize,
    standing: Option<&[u8]>,
) -> Option<CredentialRequest> {
    if let Some(scope) = standing {
        if let Ok(request) = ExtendedTokenRequest::from_bytes(bytes) {
            if request.extensions == Extensions::scope(scope).ok()? {
                return Some(CredentialRequest::Metadata(Box::new(request)));
            }
        }
    }
    match token {
        PresentedToken::Blind(_) => {
            if let Ok(request) = TokenRequest::from_bytes(bytes) {
                return Some(CredentialRequest::Blind(vec![request], false));
            }
            let entries = batch::parse_generic_batch_request(bytes).ok()?;
            if max < 2 || !(2..=max).contains(&entries.len()) {
                return None;
            }
            let requests: Option<Vec<_>> = entries
                .into_iter()
                .map(|entry| match entry {
                    GenericRequestEntry::BlindRsa(request) => Some(*request),
                    _ => None,
                })
                .collect();
            Some(CredentialRequest::Blind(requests?, true))
        }
        PresentedToken::Metadata(_, extensions) => {
            let request = ExtendedTokenRequest::from_bytes(bytes).ok()?;
            (request.extensions.serialize() == extensions.serialize())
                .then_some(CredentialRequest::Metadata(Box::new(request)))
        }
    }
}

/// Fills in `prune_at` for rows of keys that now have a successor. A row of a current key has
/// no expiry yet, so it is kept until its key is superseded.
fn fill_windows(db: &Connection, keys: &[(u16, KeyRecord)]) -> Result<()> {
    for (_, key) in keys {
        if let Some(end) = key.issuance_end {
            db.execute(
                "UPDATE reverse_issued SET prune_at=?1 WHERE key_id=?2 AND prune_at IS NULL",
                params![
                    i64::try_from(
                        end.checked_add(REVERSE_GRACE)
                            .context("reverse window overflow")?
                    )?,
                    key.key_id.as_slice()
                ],
            )?;
            db.execute(
                "UPDATE standing_spent SET prune_at=?1 WHERE key_id=?2 AND prune_at IS NULL",
                params![
                    i64::try_from(
                        end.checked_add(STANDING_WINDOW)
                            .context("standing window overflow")?
                    )?,
                    key.key_id.as_slice()
                ],
            )?;
        }
    }
    Ok(())
}

/// Validates the state, refreshes windows when `fill` is set, and prunes at most 256 expired
/// rows of each table. A pruned row's window has already closed, so it can never be needed.
fn maintain(db: &Connection, keys: &[(u16, KeyRecord)], now: u64, fill: bool) -> Result<()> {
    validate(db)?;
    if fill {
        fill_windows(db, keys)?;
    }
    let now = i64::try_from(now)?;
    db.execute(
        "DELETE FROM reverse_issued WHERE token_id IN (SELECT token_id FROM reverse_issued WHERE prune_at<=?1 ORDER BY prune_at,token_id LIMIT 256)",
        [now],
    )?;
    db.execute(
        "DELETE FROM standing_spent WHERE token_id IN (SELECT token_id FROM standing_spent WHERE prune_at<=?1 ORDER BY prune_at,token_id LIMIT 256)",
        [now],
    )?;
    Ok(())
}

pub(crate) fn refusal(error: Refusal) -> StatusCode {
    match error {
        Refusal::Unauthorized => StatusCode::UNAUTHORIZED,
        Refusal::Capped { .. } => StatusCode::TOO_MANY_REQUESTS,
        Refusal::BadRequest => StatusCode::BAD_REQUEST,
        Refusal::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    }
}

impl ReverseDb {
    /// Locks and validates the state, then fills in windows from the Issuer's key records.
    /// Run this at startup, before the Issuer is shared.
    pub fn open(dir: &Path, issuer: &Issuer, now: u64) -> Result<Self> {
        let lock = lock(dir)?;
        let path = dir.join(DB);
        regular(&path)?;
        let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure(&db, false)?;
        let integrity: String = db.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        ensure!(integrity == "ok", "invalid reverse state");
        validate(&db)?;
        let live = issuer.live();
        let keys = live.snapshot();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        fill_windows(&tx, &keys.records)?;
        tx.commit()?;
        Ok(Self {
            store: Arc::new(Mutex::new(Store { db, last_fill: now })),
            live,
            _lock: lock,
        })
    }

    /// The Issuer's key records as of the latest live change. A check takes one snapshot and uses it throughout.
    pub(crate) fn keys(&self) -> Arc<Keys> {
        self.live.snapshot()
    }

    /// Records a standing spend in a committed transaction before the token is signed, so a lost
    /// response still uses it. Returns `false` if the token was already spent.
    pub(crate) fn spend_standing(&self, spend: &StandingSpend, now: u64) -> Result<bool> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| anyhow::anyhow!("reverse state mutex poisoned"))?;
        let fill = now.saturating_sub(store.last_fill) >= 60;
        let tx = store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        maintain(&tx, &self.keys().records, now, fill)?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO standing_spent VALUES(?1,?2,?3)",
            params![
                spend.token_id.as_slice(),
                spend.key_id.as_slice(),
                spend.prune_at
            ],
        )?;
        tx.commit()?;
        if fill {
            store.last_fill = now;
        }
        Ok(inserted == 1)
    }
}

impl Reverse {
    pub fn new(
        issuer: Arc<Issuer>,
        clients: Arc<AppClients>,
        max_tokens: usize,
        db: Arc<ReverseDb>,
    ) -> Result<Self> {
        ensure!((1..=64).contains(&max_tokens), "invalid reverse_max_tokens");
        Ok(Self {
            issuer,
            clients,
            max_tokens,
            store: db.store.clone(),
            _db: db,
        })
    }

    fn verify(
        &self,
        token: &PresentedToken,
        now: u64,
    ) -> std::result::Result<Verified, StatusCode> {
        // A standing token is not redeemed at the Origin, so it never gates reverse issuance.
        if let PresentedToken::Metadata(_, extensions) = token {
            if extensions
                .freebird_scope()
                .is_some_and(|scope| scope.starts_with(STANDING_PREFIX))
            {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        let (kind, id, bytes, expiry) = match token {
            PresentedToken::Blind(token) => {
                (2, token.token_key_id, token.to_bytes().to_vec(), None)
            }
            PresentedToken::Metadata(token, extensions) => {
                let (_, expires) = extensions
                    .freebird_metadata()
                    .ok_or(StatusCode::FORBIDDEN)?;
                (
                    55930,
                    token.token_key_id,
                    token.to_bytes().to_vec(),
                    expires,
                )
            }
        };
        let snapshot = self._db.keys();
        let key = snapshot
            .records
            .iter()
            .find(|(token_type, key)| *token_type == kind && key.key_id == id)
            .map(|(_, key)| key)
            .ok_or(StatusCode::FORBIDDEN)?;
        if key
            .activation_hour
            .is_none_or(|hour| hour.saturating_mul(3600) > now)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let prune_at = if let Some(expires) = expiry {
            let lifetime = self.issuer.reverse_lifetime();
            if lifetime == 0
                || now >= expires
                || key.issuance_end.is_some_and(|start| {
                    start.checked_add(lifetime).is_none_or(|end| expires > end)
                })
            {
                return Err(StatusCode::FORBIDDEN);
            }
            Some(expires.checked_add(3600).ok_or(StatusCode::FORBIDDEN)?)
        } else {
            if kind == 55930 && self.issuer.reverse_lifetime() > 0 {
                return Err(StatusCode::FORBIDDEN);
            }
            let end = key.issuance_end.map(|start| start.saturating_add(600));
            if end.is_some_and(|end| now >= end) {
                return Err(StatusCode::FORBIDDEN);
            }
            end
        };
        let valid = match token {
            PresentedToken::Blind(token) => PublicKey::from_spki(&key.spki).is_ok_and(|public| {
                public
                    .verify(&token.token_input(), &token.authenticator)
                    .is_ok()
            }),
            PresentedToken::Metadata(token, extensions) => MetadataPublicKey::from_spki(&key.spki)
                .is_ok_and(|public| {
                    public
                        .verify(
                            &extensions.serialize(),
                            &token.token_input(),
                            &token.authenticator,
                        )
                        .is_ok()
                }),
        };
        if !valid {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok((Sha256::digest(bytes).into(), id, prune_at))
    }

    fn process(
        &self,
        app_key: &[u8; 32],
        body: Body,
        now: u64,
    ) -> std::result::Result<Vec<u8>, StatusCode> {
        let name = self.clients.authorize(app_key).map_err(refusal)?;
        let token =
            parse_presented_token(&body.authorization).map_err(|_| StatusCode::FORBIDDEN)?;
        let (id, key_id, prune_at) = self.verify(&token, now)?;
        let bytes = decode(&body.request).ok_or(StatusCode::BAD_REQUEST)?;
        let standing = self
            .issuer
            .standing_enabled()
            .then(|| scope_for(&name).into_bytes());
        let request = credential(&token, &bytes, self.max_tokens, standing.as_deref())
            .ok_or(StatusCode::BAD_REQUEST)?;
        let hash: [u8; 32] = Sha256::digest(&bytes).into();
        let mut store = self
            .store
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let fill = now.saturating_sub(store.last_fill) >= 60;
        let tx = store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let records = self._db.keys();
        maintain(&tx, &records.records, now, fill).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let existing: Option<(Vec<u8>, Vec<u8>)> = tx
            .query_row(
                "SELECT request_hash,response FROM reverse_issued WHERE token_id=?1",
                [id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let response = if let Some((old_hash, response)) = existing {
            if old_hash != hash {
                return Err(StatusCode::CONFLICT);
            }
            response
        } else {
            let keys = self.issuer.snapshot();
            let index = self.issuer.reverse_target(&keys, &request, now)?;
            self.clients
                .reserve(
                    app_key,
                    i64::try_from(now).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
                )
                .map_err(refusal)?;
            let response = self.issuer.reverse_sign(&keys, &request, index)?;
            // Stored blind signatures cover blinded messages, so they link nothing.
            // The immediate transaction and mutex serialize first attempts; the PK
            // additionally prevents overwriting a winner if another writer races.
            let inserted = tx
                .execute(
                    "INSERT OR IGNORE INTO reverse_issued VALUES(?1,?2,?3,?4,?5)",
                    params![
                        id.as_slice(),
                        hash.as_slice(),
                        key_id.as_slice(),
                        prune_at
                            .map(i64::try_from)
                            .transpose()
                            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
                        &response
                    ],
                )
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            if inserted == 0 {
                let (old_hash, old_response): (Vec<u8>, Vec<u8>) = tx
                    .query_row(
                        "SELECT request_hash,response FROM reverse_issued WHERE token_id=?1",
                        [id.as_slice()],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                if old_hash != hash {
                    return Err(StatusCode::CONFLICT);
                }
                old_response
            } else {
                response
            }
        };
        tx.commit().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if fill {
            store.last_fill = now;
        }
        Ok(response)
    }

    pub async fn issue_at(
        self: &Arc<Self>,
        headers: &HeaderMap,
        bytes: &[u8],
        now: u64,
    ) -> Response {
        let response = async {
            let raw = bearer_key(headers).ok_or(StatusCode::UNAUTHORIZED)?;
            if bytes.len() > LIMIT {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            let body: Body = serde_json::from_slice(bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
            let permit = self.issuer.reverse_permit()?;
            let this = self.clone();
            let hash: [u8; 32] = Sha256::digest(raw).into();
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                this.process(&hash, body, now)
            })
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        }
        .await;
        let mut response = match response {
            Ok(bytes) => Json(serde_json::json!({ "response": Base64Url::encode_string(&bytes) }))
                .into_response(),
            Err(status) => status.into_response(),
        };
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
        if response.status() == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, "Bearer".parse().unwrap());
        }
        response
    }
}

pub fn router(reverse: Arc<Reverse>) -> Router {
    Router::new()
        .route("/freebird/app/reverse", post(issue))
        .with_state(reverse)
}

async fn issue(State(reverse): State<Arc<Reverse>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = match to_bytes(body, LIMIT).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                [(header::CACHE_CONTROL, "no-store")],
            )
                .into_response()
        }
    };
    let Some(now) = crate::app_admission::now_seconds().and_then(|now| u64::try_from(now).ok())
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    reverse.issue_at(&parts.headers, &bytes, now).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        admission::AdmissionStore,
        app_admission,
        key_store::{KeyStore, MetadataKeyStore},
    };
    use freebird_common::privacy_pass::{
        build_authorization_header, build_metadata_authorization_header,
        extensions::Extensions,
        public_metadata::{MetadataToken, MetadataTokenRequest},
        token_input, Token,
    };
    use freebird_crypto::{privacy_pass::SecretKey, public_metadata::MetadataSecretKey};

    const NOW: u64 = 1000;

    struct Fixture {
        dir: tempfile::TempDir,
        issuer: Arc<Issuer>,
        admission: Arc<AdmissionStore>,
        clients: Arc<AppClients>,
        key: String,
        secret: SecretKey,
        reverse: Arc<Reverse>,
    }

    fn fixture(cap: i64, max: usize) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let secret = SecretKey::generate().unwrap();
        KeyStore::initialize_with_key_at(
            dir.path().join("keys.sqlite"),
            SecretKey::from_pkcs8(&secret.to_pkcs8().unwrap()).unwrap(),
            0,
        )
        .unwrap();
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
        app_admission::initialize(dir.path()).unwrap();
        let clients = Arc::new(AppClients::open(dir.path()).unwrap());
        let key = clients.add("test", cap).unwrap().unwrap();
        let issuer = Arc::new(
            Issuer::open(
                dir.path().join("keys.sqlite"),
                admission.clone(),
                "issuer.test",
                "https://issuer.test/private-token/issue",
                NOW,
            )
            .unwrap(),
        );
        initialize(dir.path()).unwrap();
        let reverse = Arc::new(
            Reverse::new(
                issuer.clone(),
                clients.clone(),
                max,
                Arc::new(ReverseDb::open(dir.path(), &issuer, NOW).unwrap()),
            )
            .unwrap(),
        );
        Fixture {
            dir,
            issuer,
            admission,
            clients,
            key,
            secret,
            reverse,
        }
    }

    fn token(secret: &SecretKey, nonce: u8) -> Token {
        let public = secret.public_key().unwrap();
        let mut token = Token {
            nonce: [nonce; 32],
            challenge_digest: [8; 32],
            token_key_id: public.key_id(),
            authenticator: [0; 256],
        };
        let (request, state) = public.blind(&token.token_input()).unwrap();
        token.authenticator = public
            .finalize(state, &secret.blind_sign(&request).unwrap())
            .unwrap();
        token
    }

    fn blind(
        public: &PublicKey,
    ) -> (
        TokenRequest,
        freebird_crypto::privacy_pass::BlindState,
        [u8; 98],
    ) {
        let input = token_input(&[3; 32], &[8; 32], &public.key_id());
        let (blinded_msg, state) = public.blind(&input).unwrap();
        (
            TokenRequest {
                blinded_msg,
                truncated_token_key_id: public.key_id()[31],
            },
            state,
            input,
        )
    }

    async fn send(
        reverse: &Arc<Reverse>,
        key: &str,
        authorization: &str,
        request: &str,
        now: u64,
    ) -> Response {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {key}").parse().unwrap(),
        );
        let body = serde_json::to_vec(
            &serde_json::json!({ "authorization": authorization, "request": request }),
        )
        .unwrap();
        reverse.issue_at(&headers, &body, now).await
    }

    async fn response_bytes(response: Response) -> Vec<u8> {
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let value: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), LIMIT).await.unwrap()).unwrap();
        Base64Url::decode_vec(value["response"].as_str().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn refunds_batches_retries_caps_and_foreign_tokens() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let f = fixture(3, 3);
        let public = f.secret.public_key().unwrap();
        let authorization = build_authorization_header(&token(&f.secret, 1));
        let (request, state, input) = blind(&public);
        let encoded = Base64Url::encode_string(&request.to_bytes());
        let first = response_bytes(
            send(
                &f.reverse,
                &f.key,
                &authorization,
                &format!("\"{encoded}\""),
                NOW,
            )
            .await,
        )
        .await;
        let retry = response_bytes(
            send(
                &f.reverse,
                &f.key,
                &authorization,
                &Base64UrlUnpadded::encode_string(&request.to_bytes()),
                NOW,
            )
            .await,
        )
        .await;
        assert_eq!(first, retry);
        let signature = public
            .finalize(state, first.as_slice().try_into().unwrap())
            .unwrap();
        public.verify(&input, &signature).unwrap();
        assert_eq!(f.clients.list(NOW as i64).unwrap()[0].issued, 1);
        let (different, _, _) = blind(&public);
        assert_eq!(
            send(
                &f.reverse,
                &f.key,
                &authorization,
                &Base64Url::encode_string(&different.to_bytes()),
                NOW
            )
            .await
            .status(),
            StatusCode::CONFLICT
        );
        let requests: Vec<_> = (0..3).map(|_| blind(&public)).collect();
        let batch = batch::generic_batch_request(
            &requests
                .iter()
                .map(|(request, _, _)| request.clone())
                .collect::<Vec<_>>(),
        );
        let reply = response_bytes(
            send(
                &f.reverse,
                &f.key,
                &build_authorization_header(&token(&f.secret, 2)),
                &Base64Url::encode_string(&batch),
                NOW,
            )
            .await,
        )
        .await;
        let responses = batch::parse_generic_batch_response(&reply).unwrap();
        for ((_, state, input), response) in requests.into_iter().zip(responses) {
            let signature = public
                .finalize(state, &response.unwrap().blind_sig)
                .unwrap();
            public.verify(&input, &signature).unwrap();
        }
        let four = batch::generic_batch_request(&vec![different.clone(); 4]);
        assert_eq!(
            send(
                &f.reverse,
                &f.key,
                &build_authorization_header(&token(&f.secret, 3)),
                &Base64Url::encode_string(&four),
                NOW
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(f.clients.list(NOW as i64).unwrap()[0].issued, 2);
        let foreign = SecretKey::generate().unwrap();
        assert_eq!(
            send(
                &f.reverse,
                &f.key,
                &build_authorization_header(&token(&foreign, 1)),
                &encoded,
                NOW
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        let mut invalid = token(&f.secret, 4);
        invalid.authenticator[0] ^= 1;
        assert_eq!(
            send(
                &f.reverse,
                &f.key,
                &build_authorization_header(&invalid),
                &encoded,
                NOW
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        response_bytes(
            send(
                &f.reverse,
                &f.key,
                &build_authorization_header(&token(&f.secret, 3)),
                &encoded,
                NOW,
            )
            .await,
        )
        .await;
        assert_eq!(
            send(
                &f.reverse,
                &f.key,
                &build_authorization_header(&token(&f.secret, 4)),
                &encoded,
                NOW
            )
            .await
            .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            response_bytes(send(&f.reverse, &f.key, &authorization, &encoded, NOW).await).await,
            first
        );
    }

    #[tokio::test]
    async fn retry_survives_retirement_and_current_rows_gain_a_window_then_prune() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let f = fixture(10, 3);
        let authorization = build_authorization_header(&token(&f.secret, 1));
        let public = f.secret.public_key().unwrap();
        let (request, _, _) = blind(&public);
        let encoded = Base64Url::encode_string(&request.to_bytes());
        let first =
            response_bytes(send(&f.reverse, &f.key, &authorization, &encoded, NOW).await).await;
        let PresentedToken::Blind(original) = parse_presented_token(&authorization).unwrap() else {
            panic!()
        };
        let id: [u8; 32] = Sha256::digest(original.to_bytes()).into();
        assert_eq!(
            f.reverse
                .store
                .lock()
                .unwrap()
                .db
                .query_row(
                    "SELECT COUNT(*) FROM reverse_issued WHERE prune_at IS NULL",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        drop(f.reverse);
        drop(f.issuer);
        let next_secret = SecretKey::generate().unwrap();
        let next_public = next_secret.public_key().unwrap();
        let at = 3600;
        {
            let store = KeyStore::open(f.dir.path().join("keys.sqlite")).unwrap();
            store
                .stage_key(
                    NOW,
                    SecretKey::from_pkcs8(&next_secret.to_pkcs8().unwrap()).unwrap(),
                )
                .unwrap();
            store.schedule_activation(at, NOW).unwrap();
            store.retire(public.key_id(), at).unwrap();
        }
        let issuer = Arc::new(
            Issuer::open(
                f.dir.path().join("keys.sqlite"),
                f.admission,
                "issuer.test",
                "https://issuer.test/private-token/issue",
                at,
            )
            .unwrap(),
        );
        let reverse = Arc::new(
            Reverse::new(
                issuer.clone(),
                f.clients.clone(),
                3,
                Arc::new(ReverseDb::open(f.dir.path(), &issuer, at).unwrap()),
            )
            .unwrap(),
        );
        assert_eq!(
            reverse
                .store
                .lock()
                .unwrap()
                .db
                .query_row("SELECT prune_at FROM reverse_issued", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            at as i64 + 600
        );
        assert_eq!(
            response_bytes(send(&reverse, &f.key, &authorization, &encoded, at + 599).await).await,
            first
        );
        assert_eq!(
            send(&reverse, &f.key, &authorization, &encoded, at + 600)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        let (new_request, _, _) = blind(&next_public);
        response_bytes(
            send(
                &reverse,
                &f.key,
                &build_authorization_header(&token(&next_secret, 2)),
                &Base64Url::encode_string(&new_request.to_bytes()),
                at + 600,
            )
            .await,
        )
        .await;
        assert_eq!(
            reverse
                .store
                .lock()
                .unwrap()
                .db
                .query_row(
                    "SELECT COUNT(*) FROM reverse_issued WHERE token_id=?1",
                    [id.as_slice()],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        assert_eq!(
            send(&reverse, &f.key, &authorization, &encoded, at + 601)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn metadata_refund_preserves_extensions_and_fetch_ahead_expiry_window() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let f = fixture(10, 3);
        drop(f.reverse);
        drop(f.issuer);
        let secret = MetadataSecretKey::from_pkcs8(include_bytes!(
            "../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-test-key.pk8"
        ))
        .unwrap();
        let public = secret.public_key().unwrap();
        MetadataKeyStore::initialize_with_key_at(
            f.dir.path().join("metadata.sqlite"),
            MetadataSecretKey::from_pkcs8(&secret.to_pkcs8().unwrap()).unwrap(),
            0,
        )
        .unwrap();
        let issuer = Arc::new(
            Issuer::open(
                f.dir.path().join("keys.sqlite"),
                f.admission,
                "issuer.test",
                "https://issuer.test/private-token/issue",
                NOW,
            )
            .unwrap()
            .with_metadata_keys(f.dir.path().join("metadata.sqlite"), NOW)
            .unwrap()
            .with_max_token_lifetime(2),
        );
        let reverse = Arc::new(
            Reverse::new(
                issuer.clone(),
                f.clients.clone(),
                3,
                Arc::new(ReverseDb::open(f.dir.path(), &issuer, NOW).unwrap()),
            )
            .unwrap(),
        );
        let extensions = Extensions::scope_with_expiry(b"ballot:1", 3600).unwrap();
        let mut token = MetadataToken {
            nonce: [1; 32],
            challenge_digest: [8; 32],
            token_key_id: public.key_id(),
            authenticator: [0; 256],
        };
        let (blinded, state) = public
            .blind(&extensions.serialize(), &token.token_input())
            .unwrap();
        token.authenticator = public
            .finalize(
                state,
                &secret
                    .blind_sign(&extensions.serialize(), &blinded)
                    .unwrap(),
            )
            .unwrap();
        let authorization = build_metadata_authorization_header(&token, &extensions);
        let input = freebird_common::privacy_pass::public_metadata::metadata_token_input(
            &[3; 32],
            &[8; 32],
            &public.key_id(),
        );
        let (blinded_msg, state) = public.blind(&extensions.serialize(), &input).unwrap();
        let request = ExtendedTokenRequest {
            request: MetadataTokenRequest {
                truncated_token_key_id: public.key_id()[31],
                blinded_msg,
            },
            extensions: extensions.clone(),
        };
        let mut wrong = request.clone();
        wrong.extensions = Extensions::scope_with_expiry(b"ballot:2", 3600).unwrap();
        assert_eq!(
            send(
                &reverse,
                &f.key,
                &authorization,
                &Base64Url::encode_string(&wrong.to_bytes()),
                NOW
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        let reply = response_bytes(
            send(
                &reverse,
                &f.key,
                &authorization,
                &Base64Url::encode_string(&request.to_bytes()),
                NOW,
            )
            .await,
        )
        .await;
        let signature = public
            .finalize(state, reply.as_slice().try_into().unwrap())
            .unwrap();
        public
            .verify(&extensions.serialize(), &input, &signature)
            .unwrap();
        assert_eq!(
            reverse
                .store
                .lock()
                .unwrap()
                .db
                .query_row("SELECT prune_at FROM reverse_issued", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            7200
        );
        assert_eq!(
            send(
                &reverse,
                &f.key,
                &authorization,
                &Base64Url::encode_string(&request.to_bytes()),
                3600
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(f.clients.list(NOW as i64).unwrap()[0].issued, 1);
    }

    #[tokio::test]
    async fn state_is_exclusive_pruning_is_bounded_and_default_route_is_absent() {
        use tower::Service;
        let _guard = crate::SPAWN_LOCK.read().await;
        let f = fixture(10, 3);
        assert!(initialize(f.dir.path()).is_err());
        assert!(ReverseDb::open(f.dir.path(), &f.issuer, NOW).is_err());
        {
            let store = f.reverse.store.lock().unwrap();
            for i in 0u32..300 {
                let mut id = [0u8; 32];
                id[..4].copy_from_slice(&i.to_be_bytes());
                store
                    .db
                    .execute(
                        "INSERT INTO reverse_issued VALUES(?1,?2,?3,0,?4)",
                        params![id.as_slice(), &[1u8; 32][..], &[2u8; 32][..], &[3u8][..]],
                    )
                    .unwrap();
            }
        }
        let request = blind(&f.secret.public_key().unwrap()).0;
        response_bytes(
            send(
                &f.reverse,
                &f.key,
                &build_authorization_header(&token(&f.secret, 1)),
                &Base64Url::encode_string(&request.to_bytes()),
                NOW,
            )
            .await,
        )
        .await;
        assert_eq!(
            f.reverse
                .store
                .lock()
                .unwrap()
                .db
                .query_row("SELECT COUNT(*) FROM reverse_issued", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            45
        );
        let response = crate::issuer::router(f.issuer.clone())
            .call(
                Request::builder()
                    .method("POST")
                    .uri("/freebird/app/reverse")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        f.reverse
            .store
            .lock()
            .unwrap()
            .db
            .execute_batch(
                "CREATE TRIGGER corrupt AFTER INSERT ON reverse_issued BEGIN SELECT 1; END;",
            )
            .unwrap();
        assert_eq!(
            send(
                &f.reverse,
                &f.key,
                &build_authorization_header(&token(&f.secret, 2)),
                &Base64Url::encode_string(&request.to_bytes()),
                NOW
            )
            .await
            .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    /// The reverse flow and standing checks share the Issuer's live key records, so a live change
    /// shows in both at once: the new key has its activation, and the old key gets its successor window.
    #[test]
    fn a_live_key_change_reaches_the_reverse_and_standing_records() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let f = fixture(1, 1);
        let new_key = f
            .issuer
            .live_stage(crate::issuer::LiveSeries::Blind, NOW)
            .unwrap();
        f.issuer
            .live_schedule(crate::issuer::LiveSeries::Blind, new_key, 10 * 3600, NOW)
            .unwrap();
        let keys = f.reverse._db.keys();
        let record = keys
            .records
            .iter()
            .find(|(_, record)| record.key_id == new_key)
            .map(|(_, record)| record.clone())
            .unwrap();
        assert_eq!(record.activation_hour, Some(10));
        let genesis = keys
            .records
            .iter()
            .find(|(_, record)| record.activation_hour == Some(0))
            .map(|(_, record)| record.clone())
            .unwrap();
        assert_eq!(genesis.issuance_end, Some(10 * 3600));
        assert_eq!(genesis.acceptance_deadline, Some(10 * 3600 + 300));
    }
}
