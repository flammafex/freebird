//! The experimental RFC 9578 issuer signs with the key whose activation hour is the latest that
//! does not exceed the highest observed hour. The keys loaded at startup stay in memory until restart.
use crate::admission::AdmissionStore;
use crate::app_admission::valid_name;
use crate::app_admission::AppAdmission;
use crate::browser::{self, BrowserOrigin, BrowserOrigins};
use crate::exchange::{Exchange, Output, SourceKey, Spend};
use crate::key_history::{self, Entry};
use crate::key_status;
use crate::key_store::{
    select_active, CreditKeyStore, CreditSigningKey, KeyKind, KeyRecord, KeyState, KeyStore,
    MetadataKeyStore, MetadataSigningKey, SigningKey, Store, ACTIVATE_CANDIDATE_MISMATCH,
    ACTIVATE_REFUSED, RETIRE_REFUSED, STAGE_REFUSED, STATUS_UNREADABLE,
};
use crate::pow::Pow;
use crate::reverse::CredentialRequest;
use crate::standing::{scope_for, Standing, StandingSpend, STANDING_PREFIX};
use anyhow::{bail, ensure, Context, Result};
use axum::{
    body::{to_bytes, Body},
    extract::{Path as RoutePath, Request, State},
    http::{header, request::Parts, HeaderValue, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use base64ct::{Base64Url, Base64UrlUnpadded, Encoding};
use freebird_common::privacy_pass::credit::{
    build_credit_issuance_challenge_header, truncated_credit_key_id, CreditTokenChallenge,
    CreditTokenRequest, CreditTokenResponse, CREDIT_TOKEN_TYPE,
};
use freebird_common::privacy_pass::{
    batch::{self, GenericRequestEntry},
    build_challenge_header_with_extensions, build_challenge_header_without_max_age,
    extensions::Extensions,
    parse_presented_token,
    public_metadata::{ExtendedTokenRequest, METADATA_TOKEN_TYPE},
    PresentedToken, Token, TokenChallenge, TokenRequest, TokenResponse, TOKEN_REQUEST_LEN,
    TOKEN_TYPE,
};
use freebird_crypto::credit::{request_context, validate_request, CreditParams, CREDIT_BITS};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, RwLock,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;

const REQUEST_MEDIA: &str = "application/private-token-request";
const SIGNER_CAPACITY: usize = 2;
const SECONDS_PER_HOUR: u64 = 3600;
const SECONDS_PER_DAY: u64 = 86_400;
const CREDIT_REQUEST_MEDIA: &str = "application/private-credential-request";
const CREDIT_RESPONSE_MEDIA: &str = "application/private-credential-response";

/// What the Issuer needs to issue credits: the parameters for its name, the amount in each
/// credential, the length of an epoch, and the Origin name that every credit challenge names.
#[derive(Clone)]
pub(crate) struct CreditIssuing {
    pub(crate) params: CreditParams,
    pub(crate) amount: u64,
    pub(crate) epoch_seconds: u64,
    pub(crate) origin_name: String,
}

/// The key state that a live change replaces: the signing keys of each series, the merged key
/// history, and the records that the reverse flow and standing tokens check. A request takes one
/// `Arc<Keys>` and uses it from key selection to signing, so a reload never changes a request's keys.
pub(crate) struct Keys {
    /// Type-2 private keys that have an activation hour, in activation order.
    pub(crate) blind: Vec<SigningKey>,
    /// Public-metadata private keys in activation order. Empty when public metadata is off.
    pub(crate) metadata: Vec<MetadataSigningKey>,
    /// Every key with a start time, in start order, including retired keys. The published history
    /// lists the ones that have started.
    history: Vec<Entry>,
    /// Records of the type-2 and metadata series for the reverse flow and standing tokens, with
    /// successor windows. Credit keys are verified privately, so they are not listed.
    pub(crate) records: Vec<(u16, KeyRecord)>,
    /// Anonymous-credit private keys in activation order. Empty when credits are off.
    pub(crate) credit: Vec<CreditSigningKey>,
}

impl Keys {
    /// Reads every series from its store, as startup does. The stores are locked by the caller's
    /// Issuer, so the result is consistent with the stores' high-water marks.
    fn load(
        blind: &KeyStore,
        metadata: Option<&MetadataKeyStore>,
        credit: Option<&CreditKeyStore>,
        now: u64,
    ) -> Result<Self> {
        let blind_manifest = blind.manifest(now)?;
        let blind_keys = blind.signing_keys(now)?;
        let mut history = key_history::started(&blind_manifest.keys, u64::MAX, 2);
        let mut records: Vec<(u16, KeyRecord)> = blind_manifest
            .keys
            .into_iter()
            .map(|key| (2, key))
            .collect();
        let mut metadata_keys = Vec::new();
        if let Some(store) = metadata {
            let manifest = store.manifest(now)?;
            metadata_keys = store.signing_keys(now)?;
            history = key_history::merge(
                history,
                key_history::started(&manifest.keys, u64::MAX, METADATA_TOKEN_TYPE),
            );
            records.extend(
                manifest
                    .keys
                    .into_iter()
                    .map(|key| (METADATA_TOKEN_TYPE, key)),
            );
        }
        let credit_keys = match credit {
            Some(store) => store.signing_keys(now)?,
            None => Vec::new(),
        };
        Ok(Self {
            blind: blind_keys,
            metadata: metadata_keys,
            history,
            records,
            credit: credit_keys,
        })
    }
}

/// The swappable holder for `Keys`. Readers clone the `Arc` under a short read lock, so a reload
/// never waits for a request, and a request never sees a partly replaced schedule.
pub(crate) struct LiveKeys {
    current: RwLock<Arc<Keys>>,
}

impl LiveKeys {
    fn new(keys: Keys) -> Self {
        Self {
            current: RwLock::new(Arc::new(keys)),
        }
    }

    pub(crate) fn snapshot(&self) -> Arc<Keys> {
        match self.current.read() {
            Ok(current) => current.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn replace(&self, keys: Keys) {
        match self.current.write() {
            Ok(mut current) => *current = Arc::new(keys),
            Err(poisoned) => *poisoned.into_inner() = Arc::new(keys),
        }
    }
}

/// A key series that operators can change while the Issuer runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveSeries {
    Blind,
    Metadata,
    /// Anonymous credits. A credit key starts only at an epoch boundary.
    Credit,
}

/// Why a live key change did not complete. `Refused` means nothing changed, and its message is the
/// offline command's message. `Failed` means the change was committed but the running Issuer could
/// not reload it, so the Issuer keeps serving from its previous schedule until it restarts.
#[derive(Debug, PartialEq, Eq)]
pub enum LiveError {
    Refused(&'static str),
    Failed(&'static str),
}

pub const RELOAD_FAILED: &str =
    "key change committed, but the running issuer could not reload its keys; restart the issuer before relying on it";
pub const METADATA_STATUS_UNREADABLE: &str = "cannot read public metadata key status";
pub const CREDIT_STATUS_UNREADABLE: &str = "cannot read credit key status";
pub const CREDIT_OFF: &str =
    "anonymous credits are off on this issuer, so it has no credit key series";
pub const CREDIT_NOT_BOUNDARY: &str =
    "a credit key starts at an epoch boundary: choose a whole epoch start in Unix seconds";
pub const METADATA_OFF: &str =
    "public metadata is off on this issuer, so it has no metadata key series";

pub struct Issuer {
    /// Keeps the type-2 key store locked while the issuer serves. Live changes go through this
    /// handle, which the control socket also holds.
    key_store: Arc<KeyStore>,
    /// The optional type `0xDA7A` key series, also locked while the issuer serves. It shares
    /// the latch with the type-2 series.
    metadata_store: Option<Arc<MetadataKeyStore>>,
    /// The anonymous-credit key series, when credits are on. It is locked while the issuer serves.
    credit_store: Option<Arc<CreditKeyStore>>,
    /// The signing keys, history, and records for the reverse flow and standing tokens. A live
    /// change swaps in a new snapshot, and requests keep the one they started with.
    live: Arc<LiveKeys>,
    /// Records the highest observed hour so that a clock rollback cannot select an older key.
    latch: AtomicU64,
    pub(crate) admission: Arc<AdmissionStore>,
    pub(crate) issuer_name: String,
    request_url: String,
    pub(crate) signers: Arc<Semaphore>,
    /// The most tokens one admission can buy in a generic batch; 1 turns batching off.
    batch_size: usize,
    max_token_lifetime: u64,
    /// Standing tokens, when enabled. They are checked before the request's admission code.
    standing: Option<Arc<Standing>>,
    exchange: Option<Arc<Exchange>>,
    pub(crate) credit: Option<CreditIssuing>,
    /// The spend state for anonymous credits, opened at startup when credits are on.
    pub(crate) credit_db: Option<Arc<crate::credit_spend::CreditDb>>,
}

impl Issuer {
    pub(crate) fn standing_enabled(&self) -> bool {
        self.standing.is_some()
    }

    /// Enables standing tokens as an alternative to admission codes.
    pub fn with_standing(mut self, standing: Standing) -> Self {
        self.standing = Some(Arc::new(standing));
        self
    }

    pub fn with_exchange(mut self, exchange: Exchange) -> Self {
        self.exchange = Some(Arc::new(exchange));
        self
    }

    pub(crate) fn exchange_policy(
        &self,
    ) -> Option<(Arc<Exchange>, crate::control::LiveExchangePolicy)> {
        Some((
            self.exchange.clone()?,
            crate::control::LiveExchangePolicy {
                max_rate: self.batch_size,
                metadata: self.metadata_store.is_some(),
                max_lifetime: self.max_token_lifetime,
                credit: self.credit.is_some(),
                issuer_name: self.issuer_name.clone(),
            },
        ))
    }

    pub fn start_exchange_followers(&self, notice: u64) -> Option<tokio::task::JoinHandle<()>> {
        Some(
            self.exchange
                .as_ref()?
                .start_followers(notice, self.issuer_name.clone()),
        )
    }

    /// The live key holder, for the reverse and standing state that reads the same records.
    pub(crate) fn live(&self) -> Arc<LiveKeys> {
        self.live.clone()
    }

    /// The current key snapshot. A request takes one and uses it until it finishes.
    pub(crate) fn snapshot(&self) -> Arc<Keys> {
        self.live.snapshot()
    }

    pub(crate) fn reverse_permit(
        &self,
    ) -> std::result::Result<tokio::sync::OwnedSemaphorePermit, StatusCode> {
        self.signers
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)
    }

    pub(crate) fn reverse_target(
        &self,
        keys: &Keys,
        request: &CredentialRequest,
        now: u64,
    ) -> std::result::Result<usize, StatusCode> {
        match request {
            CredentialRequest::Blind(requests, _) => {
                let index = self
                    .selected(keys, now)
                    .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
                if requests.iter().any(|request| {
                    request.truncated_token_key_id != keys.blind[index].public.key_id()[31]
                }) {
                    return Err(StatusCode::BAD_REQUEST);
                }
                Ok(index)
            }
            CredentialRequest::Metadata(extended) => {
                let index = self
                    .selected_metadata(keys, now)
                    .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
                if extended.request.truncated_token_key_id
                    != keys.metadata[index].public.key_id()[31]
                {
                    return Err(StatusCode::BAD_REQUEST);
                }
                match (
                    self.max_token_lifetime,
                    extended.extensions.freebird_metadata(),
                ) {
                    // A standing token never expires, so the lifetime cap does not apply to it.
                    // `reverse` has already matched it to the caller's own standing scope.
                    (_, Some((scope, None))) if scope.starts_with(STANDING_PREFIX) => {}
                    (0, Some((_, None))) => {}
                    (max, Some((_, Some(expires))))
                        if max > 0
                            && expires > now
                            && now.checked_add(max).is_some_and(|limit| expires <= limit) => {}
                    _ => return Err(StatusCode::BAD_REQUEST),
                }
                Ok(index)
            }
        }
    }

    pub(crate) fn reverse_sign(
        &self,
        keys: &Keys,
        request: &CredentialRequest,
        index: usize,
    ) -> std::result::Result<Vec<u8>, StatusCode> {
        match request {
            CredentialRequest::Blind(requests, batch) => {
                let responses: Vec<_> = requests
                    .iter()
                    .map(|request| {
                        keys.blind[index]
                            .secret
                            .blind_sign(&request.blinded_msg)
                            .map(|blind_sig| Some(TokenResponse { blind_sig }))
                            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
                    })
                    .collect::<std::result::Result<_, _>>()?;
                if *batch {
                    Ok(batch::generic_batch_response(&responses))
                } else {
                    Ok(responses[0]
                        .as_ref()
                        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
                        .blind_sig
                        .to_vec())
                }
            }
            CredentialRequest::Metadata(extended) => keys.metadata[index]
                .secret
                .blind_sign(
                    &extended.extensions.serialize(),
                    &extended.request.blinded_msg,
                )
                .map(|signature| signature.to_vec())
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR),
        }
    }

    pub(crate) fn reverse_lifetime(&self) -> u64 {
        self.max_token_lifetime
    }
    /// Initializes a key store at a dedicated path for Privacy Pass.
    pub fn initialize_key(key_path: impl AsRef<Path>) -> Result<()> {
        KeyStore::initialize(key_path)
    }

    pub fn open(
        key_path: impl AsRef<Path>,
        admission: Arc<AdmissionStore>,
        issuer_name: impl Into<String>,
        request_url: impl Into<String>,
        now: u64,
    ) -> Result<Self> {
        let issuer_name = issuer_name.into();
        let request_url = request_url.into();
        if issuer_name.is_empty()
            || !issuer_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b))
        {
            bail!("invalid issuer name");
        }
        let uri: axum::http::Uri = request_url.parse().context("invalid issuer request URI")?;
        if !matches!(uri.scheme_str(), Some("http" | "https"))
            || uri.authority().map(|a| a.as_str()) != Some(issuer_name.as_str())
            || uri.path() != "/private-token/issue"
            || uri.query().is_some()
        {
            bail!("issuer request URI must identify this issuer's issuance endpoint");
        }
        let key_store = Arc::new(KeyStore::open(key_path)?);
        // Credit keys are deliberately absent: credit tokens are verified privately by the Issuer,
        // so an offline verifier of the published history could not check them.
        let keys = Keys::load(&key_store, None, None, now)?;
        let hour = now / SECONDS_PER_HOUR;
        let hours: Vec<u64> = keys.blind.iter().map(|k| k.activation_hour).collect();
        ensure!(
            select_active(&hours, hour).is_some(),
            "no active issuer key at this time"
        );
        Ok(Self {
            key_store,
            metadata_store: None,
            credit_store: None,
            live: Arc::new(LiveKeys::new(keys)),
            latch: AtomicU64::new(hour),
            admission,
            issuer_name,
            request_url,
            signers: Arc::new(Semaphore::new(SIGNER_CAPACITY)),
            batch_size: 1,
            max_token_lifetime: 0,
            standing: None,
            exchange: None,
            credit: None,
            credit_db: None,
        })
    }

    /// Enables anonymous credits from the credit key store at `path`, which stays locked while the
    /// issuer serves. Each credential holds `amount` credits and covers one epoch of `epoch_days`.
    /// Credit keys stay out of the key history and the reverse flow, because the Issuer verifies
    /// credit spends privately.
    pub fn with_credit(
        mut self,
        path: impl AsRef<Path>,
        now: u64,
        amount: u64,
        epoch_days: u64,
        origin_name: &str,
    ) -> Result<Self> {
        ensure!(
            (1..=(1u64 << CREDIT_BITS) - 1).contains(&amount),
            "credit amount out of range"
        );
        ensure!(
            (1..=365).contains(&epoch_days),
            "credit epoch must be between 1 and 365 days"
        );
        let params = CreditParams::new(&self.issuer_name)?;
        CreditTokenChallenge::new(&self.issuer_name, &[], origin_name, &[0; 32])
            .context("invalid origin name for credit challenges")?;
        let store = Arc::new(CreditKeyStore::open(path)?);
        self.credit = Some(CreditIssuing {
            params,
            amount,
            epoch_seconds: epoch_days * SECONDS_PER_DAY,
            origin_name: origin_name.to_owned(),
        });
        self.credit_store = Some(store.clone());
        let keys = Keys::load(
            &self.key_store,
            self.metadata_store.as_deref(),
            Some(store.as_ref()),
            now,
        )?;
        let hour = self.latch.load(Ordering::SeqCst);
        let hours: Vec<u64> = keys.credit.iter().map(|key| key.activation_hour).collect();
        ensure!(
            select_active(&hours, hour).is_some(),
            "no active credit issuer key at this time"
        );
        self.live.replace(keys);
        Ok(self)
    }

    /// The credit key selected at `now` in `keys`, with the same latch as the other series.
    pub(crate) fn selected_credit(&self, keys: &Keys, now: u64) -> Option<usize> {
        let hour = now / SECONDS_PER_HOUR;
        let effective = self.latch.fetch_max(hour, Ordering::SeqCst).max(hour);
        let hours: Vec<u64> = keys.credit.iter().map(|key| key.activation_hour).collect();
        select_active(&hours, effective)
    }

    /// Enables the separate public-metadata key series, keeping its store locked.
    pub fn with_metadata_keys(mut self, path: impl AsRef<Path>, now: u64) -> Result<Self> {
        let store = Arc::new(MetadataKeyStore::open(path)?);
        let keys = Keys::load(
            &self.key_store,
            Some(store.as_ref()),
            self.credit_store.as_deref(),
            now,
        )?;
        let hour = self.latch.load(Ordering::SeqCst);
        let hours: Vec<_> = keys
            .metadata
            .iter()
            .map(|key| key.activation_hour)
            .collect();
        ensure!(
            select_active(&hours, hour).is_some(),
            "no active metadata issuer key at this time"
        );
        self.live.replace(keys);
        self.metadata_store = Some(store);
        Ok(self)
    }

    /// Reads every series from its store and swaps the result in. The caller has just committed a
    /// change, so `now` is at or after each store's high-water mark. The latch rules are unchanged:
    /// the active key must exist at the later of the latch and `now`, for each enabled series.
    pub(crate) fn reload(&self, now: u64) -> Result<()> {
        let keys = Keys::load(
            &self.key_store,
            self.metadata_store.as_deref(),
            self.credit_store.as_deref(),
            now,
        )?;
        let effective = self
            .latch
            .load(Ordering::SeqCst)
            .max(now / SECONDS_PER_HOUR);
        let hours: Vec<u64> = keys.blind.iter().map(|key| key.activation_hour).collect();
        ensure!(
            select_active(&hours, effective).is_some(),
            "no active issuer key at this time"
        );
        if self.metadata_store.is_some() {
            let hours: Vec<u64> = keys
                .metadata
                .iter()
                .map(|key| key.activation_hour)
                .collect();
            ensure!(
                select_active(&hours, effective).is_some(),
                "no active metadata issuer key at this time"
            );
        }
        if self.credit_store.is_some() {
            let hours: Vec<u64> = keys.credit.iter().map(|key| key.activation_hour).collect();
            ensure!(
                select_active(&hours, effective).is_some(),
                "no active credit issuer key at this time"
            );
        }
        self.live.replace(keys);
        Ok(())
    }

    fn metadata_store(&self) -> std::result::Result<&MetadataKeyStore, LiveError> {
        self.metadata_store
            .as_deref()
            .ok_or(LiveError::Refused(METADATA_OFF))
    }

    fn credit_store(&self) -> std::result::Result<&CreditKeyStore, LiveError> {
        self.credit_store
            .as_deref()
            .ok_or(LiveError::Refused(CREDIT_OFF))
    }

    /// Swaps in the stores' current state after a committed change.
    fn commit(&self, now: u64) -> std::result::Result<(), LiveError> {
        self.reload(now)
            .map_err(|_| LiveError::Failed(RELOAD_FAILED))
    }

    /// Stages a new key in `series` and returns its ID. Refused as the offline `stage-issuer-key` is.
    pub(crate) fn live_stage(
        &self,
        series: LiveSeries,
        now: u64,
    ) -> std::result::Result<[u8; 32], LiveError> {
        let id = match series {
            LiveSeries::Blind => self.key_store.stage(now),
            LiveSeries::Metadata => self.metadata_store()?.stage(now),
            LiveSeries::Credit => self.credit_store()?.stage(now),
        }
        .map_err(|_| LiveError::Refused(STAGE_REFUSED))?;
        self.commit(now)?;
        Ok(id)
    }

    /// Schedules the staged or scheduled key `key_id` to start at `at`, as the offline activation does.
    pub(crate) fn live_schedule(
        &self,
        series: LiveSeries,
        key_id: [u8; 32],
        at: u64,
        now: u64,
    ) -> std::result::Result<(), LiveError> {
        match series {
            LiveSeries::Blind => schedule_in(&self.key_store, key_id, at, now)?,
            LiveSeries::Metadata => schedule_in(self.metadata_store()?, key_id, at, now)?,
            LiveSeries::Credit => {
                // Credit keys change only at an epoch boundary, so that no credential spans two keys.
                let epoch = self
                    .credit
                    .as_ref()
                    .ok_or(LiveError::Refused(CREDIT_OFF))?
                    .epoch_seconds;
                if !at.is_multiple_of(epoch) {
                    return Err(LiveError::Refused(CREDIT_NOT_BOUNDARY));
                }
                schedule_in(self.credit_store()?, key_id, at, now)?
            }
        }
        self.commit(now)
    }

    /// Removes the private material of a superseded key in `series`, as the offline retirement does.
    pub(crate) fn live_retire(
        &self,
        series: LiveSeries,
        key_id: [u8; 32],
        now: u64,
    ) -> std::result::Result<(), LiveError> {
        match series {
            LiveSeries::Blind => self.key_store.retire(key_id, now),
            LiveSeries::Metadata => self.metadata_store()?.retire(key_id, now),
            LiveSeries::Credit => self.credit_store()?.retire(key_id, now),
        }
        .map_err(|_| LiveError::Refused(RETIRE_REFUSED))?;
        self.commit(now)
    }

    /// The status listing, with the same lines as the offline `issuer-key-status`. Metadata lines
    /// appear when public metadata is on, and credit lines when credits are on.
    pub(crate) fn status_text(&self, now: u64) -> std::result::Result<String, &'static str> {
        let manifest = self
            .key_store
            .manifest(now)
            .map_err(|_| STATUS_UNREADABLE)?;
        let mut rows = key_status::rows(&manifest.keys, key_status::issuer_state)?;
        if let Some(store) = &self.metadata_store {
            let metadata = store
                .manifest(now)
                .map_err(|_| METADATA_STATUS_UNREADABLE)?;
            rows.extend(key_status::rows(
                &metadata.keys,
                key_status::metadata_state,
            )?);
        }
        if let Some(store) = &self.credit_store {
            let credit = store.manifest(now).map_err(|_| CREDIT_STATUS_UNREADABLE)?;
            rows.extend(key_status::rows(&credit.keys, key_status::credit_state)?);
        }
        Ok(key_status::render(manifest.now, manifest.high_water, &rows))
    }

    /// Stages a metadata key from a fixture secret. Generating a metadata key takes too long for
    /// unit tests, so tests that need a staged metadata key use this instead of `live_stage`.
    #[cfg(test)]
    pub(crate) fn stage_metadata_fixture(
        &self,
        secret: freebird_crypto::public_metadata::MetadataSecretKey,
        now: u64,
    ) -> [u8; 32] {
        self.metadata_store
            .as_ref()
            .expect("public metadata is on")
            .stage_key(now, secret)
            .expect("stage metadata fixture")
    }

    fn selected_metadata(&self, keys: &Keys, now: u64) -> Option<usize> {
        let hour = now / SECONDS_PER_HOUR;
        let effective = self.latch.fetch_max(hour, Ordering::SeqCst).max(hour);
        let hours: Vec<_> = keys
            .metadata
            .iter()
            .map(|key| key.activation_hour)
            .collect();
        select_active(&hours, effective)
    }

    /// Updates the highest observed hour with `now` if it is later, then returns the index of the selected key.
    fn selected(&self, keys: &Keys, now: u64) -> Option<usize> {
        let hour = now / SECONDS_PER_HOUR;
        let previous = self.latch.fetch_max(hour, Ordering::SeqCst);
        let effective = previous.max(hour);
        let hours: Vec<u64> = keys.blind.iter().map(|k| k.activation_hour).collect();
        select_active(&hours, effective)
    }

    /// Returns the directory body at `now`: every scheduled key, then the key selected at `now`.
    pub fn directory_at(&self, now: u64) -> Result<String> {
        let keys = self.snapshot();
        let index = self.selected(&keys, now).context("no active issuer key")?;
        Ok(self.directory_for(&keys, index, now))
    }

    /// Lists keys in RFC 9578 Section 4 preference order. Scheduled keys come first, latest
    /// activation first, each with `not-before` set to its activation time, so an Origin can
    /// install it before it activates. The selected key comes last without `not-before`, as in
    /// the RFC's example, so a Client uses it now even if the Client's clock is slightly behind.
    /// Superseded keys are omitted. The Issuer still signs only with the selected key.
    fn directory_for(&self, keys: &Keys, index: usize, now: u64) -> String {
        let entry = |key: &SigningKey, scheduled: bool| {
            let mut entry = serde_json::json!({
                "token-type": 2,
                "token-key": Base64Url::encode_string(key.public.to_spki()),
            });
            if scheduled {
                entry["not-before"] = key.activation_hour.saturating_mul(SECONDS_PER_HOUR).into();
            }
            entry
        };
        // `blind` is sorted by activation hour, so the keys after `index` are the scheduled ones.
        let mut token_keys: Vec<_> = keys.blind[index + 1..]
            .iter()
            .rev()
            .map(|key| entry(key, true))
            .chain(std::iter::once(entry(&keys.blind[index], false)))
            .collect();
        if let Some(index) = self.selected_metadata(keys, now) {
            let entry = |key: &MetadataSigningKey, scheduled: bool| {
                let mut entry = serde_json::json!({
                    "token-type": METADATA_TOKEN_TYPE,
                    "token-key": Base64Url::encode_string(key.public.to_spki()),
                });
                if scheduled {
                    entry["not-before"] =
                        key.activation_hour.saturating_mul(SECONDS_PER_HOUR).into();
                }
                entry
            };
            token_keys.extend(
                keys.metadata[index + 1..]
                    .iter()
                    .rev()
                    .map(|key| entry(key, true))
                    .chain(std::iter::once(entry(&keys.metadata[index], false))),
            );
        }
        if let Some(index) = self.selected_credit(keys, now) {
            let entry = |key: &CreditSigningKey, scheduled: bool| {
                let mut entry = serde_json::json!({
                    "token-type": CREDIT_TOKEN_TYPE,
                    "token-key": Base64Url::encode_string(key.public.to_bytes()),
                });
                if scheduled {
                    entry["not-before"] =
                        key.activation_hour.saturating_mul(SECONDS_PER_HOUR).into();
                }
                entry
            };
            token_keys.extend(
                keys.credit[index + 1..]
                    .iter()
                    .rev()
                    .map(|key| entry(key, true))
                    .chain(std::iter::once(entry(&keys.credit[index], false))),
            );
        }
        serde_json::json!({
            "issuer-request-uri": self.request_url,
            "token-keys": token_keys,
        })
        .to_string()
    }

    /// Returns the published key history at `now`: every key that has started, as of the
    /// highest hour this process has observed, so it never shrinks when the clock steps back.
    pub fn key_history_at(&self, now: u64) -> String {
        let keys = self.snapshot();
        self.key_history_for(&keys, now)
    }

    fn key_history_for(&self, keys: &Keys, now: u64) -> String {
        let hour = self
            .latch
            .fetch_max(now / SECONDS_PER_HOUR, Ordering::SeqCst);
        let effective = now.max(hour.saturating_mul(SECONDS_PER_HOUR));
        let started: Vec<Entry> = keys
            .history
            .iter()
            .filter(|entry| entry.not_before <= effective)
            .cloned()
            .collect();
        key_history::document(&self.issuer_name, &started)
    }

    /// The cache lifetime for the directory and key history: at most 60 seconds, and never past
    /// the next scheduled activation, when both documents change.
    fn max_age(&self, keys: &Keys, index: usize, now: u64) -> u64 {
        let next_type_two = keys.blind.get(index + 1).map(|key| key.activation_hour);
        let next_metadata = self
            .selected_metadata(keys, now)
            .and_then(|index| keys.metadata.get(index + 1))
            .map(|key| key.activation_hour);
        let next_credit = self
            .selected_credit(keys, now)
            .and_then(|index| keys.credit.get(index + 1))
            .map(|key| key.activation_hour);
        next_type_two
            .into_iter()
            .chain(next_metadata)
            .chain(next_credit)
            .min()
            .map_or(60, |hour| {
                (hour * SECONDS_PER_HOUR).saturating_sub(now).min(60)
            })
    }

    fn key_history_response_at(&self, now: u64) -> Response {
        let keys = self.snapshot();
        let Some(index) = self.selected(&keys, now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        (
            [
                (header::CONTENT_TYPE, "application/json".to_owned()),
                (
                    header::CACHE_CONTROL,
                    format!("public, max-age={}", self.max_age(&keys, index, now)),
                ),
            ],
            self.key_history_for(&keys, now),
        )
            .into_response()
    }

    /// Use the same key selection for the body and cache lifetime so that the cached directory
    /// expires by the next scheduled activation.
    fn directory_response_at(&self, now: u64) -> Response {
        let keys = self.snapshot();
        let Some(index) = self.selected(&keys, now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let max_age = self.max_age(&keys, index, now);
        (
            [
                (
                    header::CONTENT_TYPE,
                    "application/private-token-issuer-directory".to_owned(),
                ),
                (header::CACHE_CONTROL, format!("public, max-age={max_age}")),
            ],
            self.directory_for(&keys, index, now),
        )
            .into_response()
    }

    /// Allows generic batched issuance of up to `batch_size` tokens per admission
    /// (draft-ietf-privacypass-batched-tokens-10). A size of 1 keeps batching off.
    pub fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = batch_size.max(1);
        self
    }

    pub fn with_max_token_lifetime(mut self, hours: u64) -> Self {
        self.max_token_lifetime = hours.saturating_mul(SECONDS_PER_HOUR);
        self
    }

    /// The request body limit: one token request, or a full batch with its length prefix.
    pub fn body_limit(&self) -> usize {
        4096.max(8 + self.batch_size * TOKEN_REQUEST_LEN)
    }

    /// Dispatches on the media type: a single RFC 9578 request, or a generic batch when enabled.
    pub async fn issue_at(&self, parts: &Parts, bytes: &[u8], now: u64) -> Response {
        // Any admission header takes precedence, even if malformed or repeated.
        if !parts.headers.contains_key("freebird-admission") {
            if let Some(authorization) = sole_authorization(parts) {
                if let Some(exchange) = &self.exchange {
                    if let Some(token) = exchange_token(authorization) {
                        return self
                            .issue_exchange_at(exchange.clone(), token, parts, bytes, now, None)
                            .await;
                    }
                }
                if let Some(standing) = &self.standing {
                    return self
                        .issue_standing_at(standing.clone(), authorization, parts, bytes, now)
                        .await;
                }
            }
        }
        if only_media(parts, CREDIT_REQUEST_MEDIA) {
            return self.issue_credit_at(parts, bytes, now, None).await;
        }
        if only_media(parts, REQUEST_MEDIA) {
            if self.metadata_store.is_some()
                && bytes.starts_with(&METADATA_TOKEN_TYPE.to_be_bytes())
            {
                self.issue_metadata_at(parts, bytes, now).await
            } else {
                self.issue_one_at(parts, bytes, now, None).await
            }
        } else if self.batch_size > 1 && only_media(parts, batch::REQUEST_MEDIA_TYPE) {
            self.issue_batch_at(parts, bytes, now, None).await
        } else {
            StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response()
        }
    }

    fn exchange_challenge(
        admission: &AdmissionStore,
        issuer_name: &str,
        source: &SourceKey,
    ) -> Result<TokenChallenge> {
        let context = admission.exchange_context(&source.name, &source.epoch)?;
        Ok(TokenChallenge::new_typed(
            TOKEN_TYPE,
            &source.issuer_name,
            &context,
            issuer_name,
        )?)
    }

    async fn exchange_challenge_at(&self, name: String, now: u64) -> Response {
        let Some(exchange) = self.exchange.clone() else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let admission = self.admission.clone();
        let issuer_name = self.issuer_name.clone();
        let response = tokio::task::spawn_blocking(move || -> Result<Option<HeaderValue>> {
            let Some(source) = exchange.current(&name, i64::try_from(now)?)? else {
                return Ok(None);
            };
            let challenge = Self::exchange_challenge(&admission, &issuer_name, &source)?;
            let value = build_challenge_header_without_max_age(&challenge, source.public.to_spki());
            Ok(Some(HeaderValue::from_str(&value)?))
        })
        .await;
        match response {
            Ok(Ok(Some(value))) => crate::fsutil::no_store((
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, value)],
            )),
            Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
            _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }

    /// `POST /freebird/exchange/<name>`: an issuance request that a browser can complete on its
    /// own retry. Safari attaches a Private Access Token only to its retry of the request that
    /// received the 401, so this route answers 401 with the source's challenge and exchanges the
    /// token on the retry. The body is checked first, so a client never obtains a source token for
    /// a request that cannot succeed, and nothing is spent until the exchange itself.
    pub async fn exchange_issue_at(
        &self,
        name: String,
        parts: &Parts,
        bytes: &[u8],
        now: u64,
    ) -> Response {
        let Some(exchange) = self.exchange.clone() else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if let Err(status) = ExchangeRequest::parse(parts, bytes) {
            return status.into_response();
        }
        let Some(token) = sole_authorization(parts).and_then(exchange_token) else {
            return self.exchange_challenge_at(name, now).await;
        };
        let lookup = exchange.clone();
        let source = name.clone();
        let known = tokio::task::spawn_blocking(move || {
            lookup
                .current(&source, i64::try_from(now).ok()?)
                .ok()
                .map(|key| key.is_some())
        })
        .await;
        match known {
            Ok(Some(true)) => {
                self.issue_exchange_at(exchange, token, parts, bytes, now, Some(name))
                    .await
            }
            Ok(Some(false)) => StatusCode::NOT_FOUND.into_response(),
            _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }

    async fn issue_exchange_at(
        &self,
        exchange: Arc<Exchange>,
        token: Token,
        parts: &Parts,
        bytes: &[u8],
        now: u64,
        named: Option<String>,
    ) -> Response {
        let request = match ExchangeRequest::parse(parts, bytes) {
            Ok(request) => request,
            Err(status) => return status.into_response(),
        };
        let keys = self.snapshot();
        let index = match &request {
            ExchangeRequest::Ordinary(..) => self.selected(&keys, now),
            ExchangeRequest::Scoped(_) => self.selected_metadata(&keys, now),
            ExchangeRequest::Credit(_) => self.selected_credit(&keys, now),
        };
        let batch_size = self.batch_size;
        let max_lifetime = self.max_token_lifetime;
        let metadata = self.metadata_store.is_some();
        let credit = self.credit.clone();
        let admission = self.admission.clone();
        let issuer_name = self.issuer_name.clone();
        let signers = self.signers.clone();
        let result = tokio::task::spawn_blocking(move || -> Result<Response, StatusCode> {
            let unavailable = |_| StatusCode::SERVICE_UNAVAILABLE;
            let clock = i64::try_from(now).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let mut sources = exchange
                .sources_for_key(&token.token_key_id, clock)
                .map_err(unavailable)?;
            // On the named route, only that source's keys and challenge can match.
            if let Some(name) = &named {
                sources.retain(|source| &source.name == name);
            }
            // Normally the full key ID uniquely identifies the source. If an operator trusts
            // the same key under two names, the fixed challenge identifies the intended source.
            let mut matched_digest = false;
            let source = if sources.len() == 1 {
                sources.pop().ok_or(StatusCode::FORBIDDEN)?
            } else {
                let mut matched = None;
                for source in sources {
                    if Self::exchange_challenge(&admission, &issuer_name, &source)
                        .map_err(unavailable)?
                        .digest()
                        == token.challenge_digest
                    {
                        matched = Some(source);
                        break;
                    }
                }
                matched_digest = true;
                matched.ok_or(StatusCode::FORBIDDEN)?
            };
            let count = match (&request, &source.output) {
                (ExchangeRequest::Ordinary(batch, entries), Output::Ordinary)
                    if (!batch || batch_size > 1)
                        && entries.len() <= source.rate
                        && entries.len() <= batch_size =>
                {
                    entries.len()
                }
                (ExchangeRequest::Scoped(extended), Output::Scoped(scope))
                    if source
                        .output
                        .supported(source.expires, metadata, max_lifetime, false) =>
                {
                    let expiry = crate::app_admission::scoped_expiry(
                        now,
                        max_lifetime,
                        source.expires.map(|at| at as u64),
                    )
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                    if extended.extensions.freebird_metadata() != Some((scope.as_bytes(), expiry)) {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    1
                }
                (ExchangeRequest::Credit(_), Output::Credit) if credit.is_some() => 1,
                _ => return Err(StatusCode::BAD_REQUEST),
            };
            if (!matched_digest
                && Self::exchange_challenge(&admission, &issuer_name, &source)
                    .map_err(unavailable)?
                    .digest()
                    != token.challenge_digest)
                || source
                    .public
                    .verify(&token.token_input(), &token.authenticator)
                    .is_err()
            {
                return Err(StatusCode::FORBIDDEN);
            }
            let index = index.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            let sign: Box<dyn FnOnce() -> Result<Response, StatusCode>> = match request {
                ExchangeRequest::Ordinary(batch, entries) => {
                    let selected = keys.blind[index].public.key_id()[31];
                    let requests: Vec<_> = entries
                        .into_iter()
                        .map(|entry| (entry.truncated_token_key_id == selected).then_some(entry))
                        .collect();
                    if requests.iter().all(Option::is_none) {
                        return Err(StatusCode::UNPROCESSABLE_ENTITY);
                    }
                    Box::new(move || {
                        Ok(blind_response(
                            batch,
                            sign_requests(&keys, index, requests)?,
                        ))
                    })
                }
                ExchangeRequest::Scoped(extended) => {
                    if extended.request.truncated_token_key_id
                        != keys.metadata[index].public.key_id()[31]
                    {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    Box::new(move || Ok(metadata_response(sign_metadata(&keys, index, *extended)?)))
                }
                ExchangeRequest::Credit(request) => {
                    let credit = credit.ok_or(StatusCode::BAD_REQUEST)?;
                    let sign = prepare_credit(
                        credit,
                        keys,
                        index,
                        &admission,
                        &issuer_name,
                        now,
                        request,
                    )?;
                    Box::new(move || Ok(credit_response(sign()?)))
                }
            };
            // No spend on overload. The blocking job keeps the permit through commit and signing,
            // even if the connection is lost while the exchange is in progress.
            let _permit = signers
                .try_acquire_owned()
                .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
            match exchange
                .spend(&source, &token, count, clock)
                .map_err(unavailable)?
            {
                Spend::Accepted => {}
                Spend::Forbidden => return Err(StatusCode::FORBIDDEN),
                Spend::Rate | Spend::Policy => return Err(StatusCode::BAD_REQUEST),
                Spend::Capped { retry_after } => {
                    return Ok((
                        StatusCode::TOO_MANY_REQUESTS,
                        [(header::RETRY_AFTER, retry_after.to_string())],
                    )
                        .into_response())
                }
            }
            sign()
        })
        .await;
        match result {
            Ok(Ok(response)) => response,
            Ok(Err(status)) => status.into_response(),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }

    /// Issues for a standing token. It buys what an admission code buys: one type-2 request, or
    /// a generic batch. Scoped requests are refused, because standing tokens carry no expiry and
    /// their scope is not a code's scope.
    async fn issue_standing_at(
        &self,
        standing: Arc<Standing>,
        authorization: &HeaderValue,
        parts: &Parts,
        bytes: &[u8],
        now: u64,
    ) -> Response {
        let Some(presented) = authorization
            .to_str()
            .ok()
            .and_then(|value| parse_presented_token(value).ok())
        else {
            return StatusCode::FORBIDDEN.into_response();
        };
        let checked =
            tokio::task::spawn_blocking(move || standing.authorize(&presented, now)).await;
        let spend = match checked {
            Ok(Ok(spend)) => spend,
            Ok(Err(status)) => return status.into_response(),
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
        if only_media(parts, REQUEST_MEDIA) {
            if bytes.starts_with(&METADATA_TOKEN_TYPE.to_be_bytes()) {
                return StatusCode::FORBIDDEN.into_response();
            }
            self.issue_one_at(parts, bytes, now, Some(spend)).await
        } else if self.batch_size > 1 && only_media(parts, batch::REQUEST_MEDIA_TYPE) {
            self.issue_batch_at(parts, bytes, now, Some(spend)).await
        } else if only_media(parts, CREDIT_REQUEST_MEDIA) {
            self.issue_credit_at(parts, bytes, now, Some(spend)).await
        } else {
            StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response()
        }
    }

    async fn issue_metadata_at(&self, parts: &Parts, bytes: &[u8], now: u64) -> Response {
        let extended = match ExtendedTokenRequest::from_bytes(bytes) {
            Ok(request) => request,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        };
        let Some((scope, expires)) = extended.extensions.freebird_metadata() else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        match (self.max_token_lifetime, expires) {
            (0, None) => {}
            (max, Some(expires))
                if max > 0
                    && expires > now
                    && now.checked_add(max).is_some_and(|limit| expires <= limit) => {}
            _ => return StatusCode::BAD_REQUEST.into_response(),
        }
        let scope = scope.to_vec();
        let keys = self.snapshot();
        let Some(index) = self.selected_metadata(&keys, now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        if extended.request.truncated_token_key_id != keys.metadata[index].public.key_id()[31] {
            return StatusCode::BAD_REQUEST.into_response();
        }
        match self
            .consume_and_sign(parts, now, Some((scope, expires)), move || {
                sign_metadata(&keys, index, extended)
            })
            .await
        {
            Ok(signature) => metadata_response(signature),
            Err(status) => status.into_response(),
        }
    }

    /// Uses `now` to select a single signing key and checks that the request targets it before consuming admission.
    async fn issue_one_at(
        &self,
        parts: &Parts,
        bytes: &[u8],
        now: u64,
        standing: Option<StandingSpend>,
    ) -> Response {
        let token_request = match TokenRequest::from_bytes(bytes) {
            Ok(request) => request,
            Err(_) => return StatusCode::UNPROCESSABLE_ENTITY.into_response(),
        };
        let keys = self.snapshot();
        let Some(index) = self.selected(&keys, now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        if token_request.truncated_token_key_id != keys.blind[index].public.key_id()[31] {
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        }
        match self
            .sign(parts, keys, index, vec![Some(token_request)], now, standing)
            .await
        {
            Ok(signatures) => blind_response(false, signatures),
            Err(status) => status.into_response(),
        }
    }

    /// Issues a generic batch for one admission. Entries of other token types, or for a key
    /// other than the selected one, are refused and come back absent, as the draft allows.
    /// A batch larger than `batch_size`, or one with no entry to issue, is refused before the
    /// admission code is consumed.
    async fn issue_batch_at(
        &self,
        parts: &Parts,
        bytes: &[u8],
        now: u64,
        standing: Option<StandingSpend>,
    ) -> Response {
        let entries = match batch::parse_generic_batch_request(bytes) {
            Ok(entries) if entries.len() <= self.batch_size => entries,
            _ => return StatusCode::UNPROCESSABLE_ENTITY.into_response(),
        };
        let keys = self.snapshot();
        let Some(index) = self.selected(&keys, now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let selected = keys.blind[index].public.key_id()[31];
        let requests: Vec<Option<TokenRequest>> = entries
            .into_iter()
            .map(|entry| match entry {
                GenericRequestEntry::BlindRsa(request)
                    if request.truncated_token_key_id == selected =>
                {
                    Some(*request)
                }
                _ => None,
            })
            .collect();
        if requests.iter().all(Option::is_none) {
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        }
        match self.sign(parts, keys, index, requests, now, standing).await {
            Ok(signatures) => blind_response(true, signatures),
            Err(status) => status.into_response(),
        }
    }

    /// The challenge for the current credit epoch and credit key. It is a 401 with no price,
    /// because the spend endpoint prices each request. Credits that are off get 404.
    async fn credit_challenge_at(&self, now: u64) -> Response {
        let Some(credit) = self.credit.as_ref() else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let keys = self.snapshot();
        let Some(index) = self.selected_credit(&keys, now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let epoch = now / credit.epoch_seconds;
        let admission = self.admission.clone();
        let context =
            match tokio::task::spawn_blocking(move || admission.credit_context(epoch)).await {
                Ok(Ok(context)) => context,
                _ => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
            };
        let Ok(challenge) =
            CreditTokenChallenge::new(&self.issuer_name, &[], &credit.origin_name, &context)
        else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let header = build_credit_issuance_challenge_header(
            &challenge,
            keys.credit[index].public.to_bytes(),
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

    /// Issues one anonymous credential, bought by an admission code or a standing token. The
    /// request is checked before admission is spent. A malformed request, or one for another key,
    /// gets 422 and leaves the code or token unspent.
    async fn issue_credit_at(
        &self,
        parts: &Parts,
        bytes: &[u8],
        now: u64,
        standing: Option<StandingSpend>,
    ) -> Response {
        let Some(credit) = self.credit.clone() else {
            return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
        };
        let request = match CreditTokenRequest::from_bytes(bytes) {
            Ok(request) => request,
            Err(_) => return StatusCode::UNPROCESSABLE_ENTITY.into_response(),
        };
        let keys = self.snapshot();
        let Some(index) = self.selected_credit(&keys, now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let admission = self.admission.clone();
        let issuer_name = self.issuer_name.clone();
        let sign = match tokio::task::spawn_blocking(move || {
            prepare_credit(credit, keys, index, &admission, &issuer_name, now, request)
        })
        .await
        {
            Ok(Ok(sign)) => sign,
            Ok(Err(status)) => return status.into_response(),
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
        let signed = match standing {
            None => self.consume_and_sign(parts, now, None, sign).await,
            Some(spend) => self.spend_and_sign(spend, now, sign).await,
        };
        match signed {
            Ok(response) => credit_response(response),
            Err(status) => status.into_response(),
        }
    }

    /// The challenge a browser or app uses to obtain a standing token for `name`. The response is
    /// a 401 challenge, whose `extensions` suggest the standing scope and whose `token-key` is the
    /// current metadata key. Unknown or revoked apps, malformed names, and a disabled feature get 404.
    async fn standing_challenge_at(&self, name: String, now: u64) -> Response {
        let Some(standing) = self.standing.clone() else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if !valid_name(&name) {
            return StatusCode::NOT_FOUND.into_response();
        }
        let keys = self.snapshot();
        let Some(index) = self.selected_metadata(&keys, now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let spki = keys.metadata[index].public.to_spki().to_vec();
        let Ok(extensions) = Extensions::scope(scope_for(&name).as_bytes()) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let lookup = name.clone();
        let challenge =
            match tokio::task::spawn_blocking(move || standing.challenge_for_name(&lookup)).await {
                Ok(Ok(Some(challenge))) => challenge,
                Ok(Ok(None)) => return StatusCode::NOT_FOUND.into_response(),
                _ => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
            };
        let header = build_challenge_header_with_extensions(&challenge, &spki, &extensions, 3600);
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

    /// Checks the admission header, takes a signer permit, and in one blocking job commits the
    /// code's removal and then signs each present request with the selected key. A lost or
    /// failed response still consumes the code, which is never refunded.
    /// Signs with the key that `index` selected in `keys`, the same snapshot the request selected from.
    async fn sign(
        &self,
        parts: &Parts,
        keys: Arc<Keys>,
        index: usize,
        requests: Vec<Option<TokenRequest>>,
        now: u64,
        standing: Option<StandingSpend>,
    ) -> std::result::Result<Vec<Option<[u8; 256]>>, StatusCode> {
        let sign = move || sign_requests(&keys, index, requests);
        match standing {
            None => self.consume_and_sign(parts, now, None, sign).await,
            Some(spend) => self.spend_and_sign(spend, now, sign).await,
        }
    }

    /// Takes a signer permit, then in one blocking job records the standing spend and signs. The
    /// spend is committed before signing, so a lost response still uses the token.
    async fn spend_and_sign<T: Send + 'static>(
        &self,
        spend: StandingSpend,
        now: u64,
        sign: impl FnOnce() -> std::result::Result<T, StatusCode> + Send + 'static,
    ) -> std::result::Result<T, StatusCode> {
        let standing = self.standing.clone().ok_or(StatusCode::FORBIDDEN)?;
        let permit = self
            .signers
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            match standing.spend(&spend, now) {
                Ok(true) => {}
                Ok(false) => return Err(StatusCode::FORBIDDEN),
                Err(_) => return Err(StatusCode::SERVICE_UNAVAILABLE),
            }
            sign()
        })
        .await;
        result.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    }

    async fn consume_and_sign<T: Send + 'static>(
        &self,
        parts: &Parts,
        now: u64,
        scope: Option<(Vec<u8>, Option<u64>)>,
        sign: impl FnOnce() -> std::result::Result<T, StatusCode> + Send + 'static,
    ) -> std::result::Result<T, StatusCode> {
        let code = admission_code(parts)?;
        let permit = self
            .signers
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        let admission = self.admission.clone();
        // Move the permit into the blocking job so that cancelling the request cannot free it
        // before the job ends.
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let now = i64::try_from(now).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let consumed = match scope {
                Some((scope, None)) => admission.consume_scoped(&code, &scope, now),
                Some((scope, Some(expires))) => {
                    admission.consume_scoped_until(&code, &scope, expires, now)
                }
                None => admission.consume(&code, now),
            };
            match consumed {
                Ok(true) => {}
                Ok(false) => return Err(StatusCode::FORBIDDEN),
                Err(_) => return Err(StatusCode::SERVICE_UNAVAILABLE),
            }
            sign()
        })
        .await;
        result.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    }
}

enum ExchangeRequest {
    Ordinary(bool, Vec<TokenRequest>),
    Scoped(Box<ExtendedTokenRequest>),
    Credit(CreditTokenRequest),
}

impl ExchangeRequest {
    fn parse(parts: &Parts, bytes: &[u8]) -> Result<Self, StatusCode> {
        let malformed = |_| StatusCode::UNPROCESSABLE_ENTITY;
        if only_media(parts, REQUEST_MEDIA) {
            if bytes.starts_with(&METADATA_TOKEN_TYPE.to_be_bytes()) {
                return ExtendedTokenRequest::from_bytes(bytes)
                    .map(Box::new)
                    .map(Self::Scoped)
                    .map_err(malformed);
            }
            return Ok(Self::Ordinary(
                false,
                vec![TokenRequest::from_bytes(bytes).map_err(malformed)?],
            ));
        }
        if only_media(parts, CREDIT_REQUEST_MEDIA) {
            return CreditTokenRequest::from_bytes(bytes)
                .map(Self::Credit)
                .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY);
        }
        if only_media(parts, batch::REQUEST_MEDIA_TYPE) {
            let requests = batch::parse_generic_batch_request(bytes)
                .map_err(malformed)?
                .into_iter()
                .map(|entry| match entry {
                    GenericRequestEntry::BlindRsa(request) => Ok(*request),
                    GenericRequestEntry::Unsupported { .. } => Err(StatusCode::BAD_REQUEST),
                })
                .collect::<Result<_, _>>()?;
            return Ok(Self::Ordinary(true, requests));
        }
        Err(StatusCode::UNSUPPORTED_MEDIA_TYPE)
    }
}

fn sign_metadata(
    keys: &Keys,
    index: usize,
    extended: ExtendedTokenRequest,
) -> Result<[u8; 256], StatusCode> {
    keys.metadata[index]
        .secret
        .blind_sign(
            &extended.extensions.serialize(),
            &extended.request.blinded_msg,
        )
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

fn metadata_response(signature: [u8; 256]) -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/private-token-response"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from(signature.to_vec()),
    )
        .into_response()
}

fn prepare_credit(
    credit: CreditIssuing,
    keys: Arc<Keys>,
    index: usize,
    admission: &AdmissionStore,
    issuer_name: &str,
    now: u64,
    request: CreditTokenRequest,
) -> Result<impl FnOnce() -> Result<CreditTokenResponse, StatusCode> + Send + 'static, StatusCode> {
    let key_id = keys.credit[index].public.key_id();
    if request.truncated_issuer_key_id != truncated_credit_key_id(&key_id) {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let encoded = request.encoded_request;
    validate_request(&credit.params, &encoded).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    let context = admission
        .credit_context(now / credit.epoch_seconds)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let ctx = request_context(issuer_name, &credit.origin_name, &context, &key_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(move || {
        keys.credit[index]
            .secret
            .issue(&credit.params, &encoded, credit.amount, &ctx)
            .map(|encoded_response| CreditTokenResponse { encoded_response })
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    })
}

fn credit_response(response: CreditTokenResponse) -> Response {
    (
        [
            (header::CONTENT_TYPE, CREDIT_RESPONSE_MEDIA),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from(response.to_bytes()),
    )
        .into_response()
}

type BlindSignatures = Vec<Option<[u8; 256]>>;

fn sign_requests(
    keys: &Keys,
    index: usize,
    requests: Vec<Option<TokenRequest>>,
) -> Result<BlindSignatures, StatusCode> {
    requests
        .into_iter()
        .map(|request| {
            request
                .map(|request| keys.blind[index].secret.blind_sign(&request.blinded_msg))
                .transpose()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
        })
        .collect()
}

fn blind_response(batch: bool, mut signatures: BlindSignatures) -> Response {
    let (media, body) = if batch {
        let responses: Vec<_> = signatures
            .into_iter()
            .map(|signature| signature.map(|blind_sig| TokenResponse { blind_sig }))
            .collect();
        (
            batch::RESPONSE_MEDIA_TYPE,
            batch::generic_batch_response(&responses),
        )
    } else if let Some(signature) = signatures.pop().flatten() {
        ("application/private-token-response", signature.to_vec())
    } else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    (
        [
            (header::CONTENT_TYPE, media),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from(body),
    )
        .into_response()
}

/// Schedules `key_id` for `at` in one series, with the offline activation's candidate check and
/// refusals. The candidate is the staged key, or else the scheduled key.
fn schedule_in<K: KeyKind>(
    store: &Store<K>,
    key_id: [u8; 32],
    at: u64,
    now: u64,
) -> std::result::Result<(), LiveError> {
    let manifest = store
        .manifest(now)
        .map_err(|_| LiveError::Refused(STATUS_UNREADABLE))?;
    let candidate = manifest
        .keys
        .iter()
        .find(|key| key.state == KeyState::Staged)
        .or_else(|| {
            manifest
                .keys
                .iter()
                .find(|key| key.state == KeyState::Scheduled)
        });
    if candidate.map(|key| key.key_id) != Some(key_id) {
        return Err(LiveError::Refused(ACTIVATE_CANDIDATE_MISMATCH));
    }
    store
        .schedule_activation(at, now)
        .map(|_| ())
        .map_err(|_| LiveError::Refused(ACTIVATE_REFUSED))
}

pub fn router(issuer: Arc<Issuer>) -> Router {
    let router = Router::new()
        .route(
            "/.well-known/private-token-issuer-directory",
            get(directory),
        )
        .route("/private-token/issue", post(issue))
        .route(crate::key_history::PATH, get(key_history))
        .route("/freebird/standing/:name", get(standing_challenge))
        .route("/freebird/credit/challenge", get(credit_challenge))
        .route("/freebird/credit/refund", post(crate::credit_spend::refund));
    let router = if issuer.exchange.is_some() {
        router
            .route(
                "/freebird/exchange/:name",
                get(exchange_challenge).post(exchange_issue),
            )
            .route(crate::exchange::trust::PATH, get(exchange_sources))
    } else {
        router
    };
    router.with_state(issuer)
}

async fn exchange_sources(State(issuer): State<Arc<Issuer>>) -> Response {
    let Some(exchange) = issuer.exchange.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let name = issuer.issuer_name.clone();
    match tokio::task::spawn_blocking(move || exchange.trust_document(&name)).await {
        Ok(Ok(document)) => {
            ([(header::CONTENT_TYPE, "application/json")], document).into_response()
        }
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn exchange_challenge(
    State(issuer): State<Arc<Issuer>>,
    RoutePath(name): RoutePath<String>,
) -> Response {
    let Some(now) = unix_now() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    issuer.exchange_challenge_at(name, now).await
}

async fn exchange_issue(
    State(issuer): State<Arc<Issuer>>,
    RoutePath(name): RoutePath<String>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    // Allow a batch one entry above the largest rate, so that the route can answer 400.
    let limit = issuer
        .body_limit()
        .max(8 + (crate::exchange::MAX_RATE + 1) * TOKEN_REQUEST_LEN);
    let bytes = match to_bytes(body, limit).await {
        Ok(bytes) => bytes,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    let Some(now) = unix_now() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    issuer.exchange_issue_at(name, &parts, &bytes, now).await
}

async fn credit_challenge(State(issuer): State<Arc<Issuer>>) -> Response {
    let Some(now) = unix_now() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    issuer.credit_challenge_at(now).await
}

async fn standing_challenge(
    State(issuer): State<Arc<Issuer>>,
    RoutePath(name): RoutePath<String>,
) -> Response {
    let Some(now) = unix_now() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    issuer.standing_challenge_at(name, now).await
}

/// Returns the one `Authorization` header, or `None` if there are zero or several.
fn sole_authorization(parts: &Parts) -> Option<&HeaderValue> {
    let mut values = parts.headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn exchange_token(authorization: &HeaderValue) -> Option<Token> {
    match parse_presented_token(authorization.to_str().ok()?).ok()? {
        PresentedToken::Blind(token) => Some(token),
        PresentedToken::Metadata(..) => None,
    }
}

/// Adds optional puzzle routes and optional browser CORS for one page origin.
pub fn router_with(
    issuer: Arc<Issuer>,
    pow: Option<Arc<Pow>>,
    browser: Option<BrowserOrigin>,
) -> Router {
    router_with_browser_origins(issuer, pow, browser.map(BrowserOrigins::from))
}

/// Adds the optional puzzle routes and the optional browser CORS layer. The two are independent:
/// a browser page can use invitations or app admission without the puzzle, and the puzzle can
/// serve same-origin or non-browser clients without CORS. Issuance and admission checks are unchanged.
pub fn router_with_browser_origins(
    issuer: Arc<Issuer>,
    pow: Option<Arc<Pow>>,
    browser: Option<BrowserOrigins>,
) -> Router {
    let router = match pow {
        Some(pow) => router(issuer).merge(crate::pow::router(pow)),
        None => router(issuer),
    };
    match browser {
        Some(origins) => router.route_layer(middleware::from_fn_with_state(origins, browser::cors)),
        None => router,
    }
}

/// Merge the application route after attaching browser CORS so that the server-to-server
/// endpoint does not receive CORS headers. Passing `None` leaves the path unrouted, so it returns HTTP 404.
pub fn with_app_admission(router: Router, app: Option<Arc<AppAdmission>>) -> Router {
    match app {
        Some(app) => router.merge(crate::app_admission::router(app)),
        None => router,
    }
}

/// Requires exactly one `Content-Type` header equal to `media`, ignoring case.
fn only_media(parts: &Parts, media: &str) -> bool {
    let mut values = parts.headers.get_all(header::CONTENT_TYPE).iter();
    values
        .next()
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case(media))
        && values.next().is_none()
}

/// Reads the one `Freebird-Admission` header: 403 if absent, 400 if repeated or not the
/// canonical 43-character encoding of 32 bytes.
fn admission_code(parts: &Parts) -> std::result::Result<String, StatusCode> {
    let mut values = parts.headers.get_all("freebird-admission").iter();
    let code = values
        .next()
        .ok_or(StatusCode::FORBIDDEN)?
        .to_str()
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .to_owned();
    let decoded = Base64UrlUnpadded::decode_vec(&code);
    if values.next().is_some()
        || code.len() != 43
        || !matches!(decoded, Ok(ref bytes) if bytes.len() == 32 && Base64UrlUnpadded::encode_string(bytes) == code)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(code)
}

fn unix_now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

async fn directory(State(issuer): State<Arc<Issuer>>) -> Response {
    let Some(now) = unix_now() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    issuer.directory_response_at(now)
}

async fn key_history(State(issuer): State<Arc<Issuer>>) -> Response {
    let Some(now) = unix_now() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    issuer.key_history_response_at(now)
}

async fn issue(State(issuer): State<Arc<Issuer>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    // Limit the request body before checking the media type so that unsupported types are bounded too.
    let mut limit = issuer.body_limit();
    if issuer.exchange.is_some()
        && !parts.headers.contains_key("freebird-admission")
        && only_media(&parts, batch::REQUEST_MEDIA_TYPE)
        && sole_authorization(&parts)
            .and_then(exchange_token)
            .is_some()
    {
        // Let the exchange branch return 400 for an over-rate batch even when the
        // configured batch_size is the maximum rate. Keep other request limits unchanged.
        limit = limit.max(8 + (crate::exchange::MAX_RATE + 1) * TOKEN_REQUEST_LEN);
    }
    let bytes = match to_bytes(body, limit).await {
        Ok(bytes) => bytes,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    let Some(now) = unix_now() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    issuer.issue_at(&parts, &bytes, now).await
}

/// Client-side helpers for the anonymous-credit tests. They build the request the way a client
/// does, from the challenge the Issuer returns.
#[cfg(test)]
pub(crate) mod credit_support {
    use super::*;
    use freebird_crypto::credit::{Credential, CreditPublicKey, CreditRequest};

    pub(crate) struct Client {
        pub(crate) state: CreditRequest,
        pub(crate) request: Vec<u8>,
        pub(crate) body: Vec<u8>,
        pub(crate) public: CreditPublicKey,
        pub(crate) params: CreditParams,
    }

    /// Reads one quoted parameter from a PrivateToken challenge header.
    fn quoted<'a>(header: &'a str, name: &str) -> &'a str {
        let prefix = format!("{name}=\"");
        let start = header.find(&prefix).unwrap() + prefix.len();
        let end = header[start..].find('"').unwrap() + start;
        &header[start..end]
    }

    /// Fetches the challenge at `now` and returns it with the Issuer's canonical public key.
    pub(crate) async fn challenge(issuer: &Issuer, now: u64) -> (CreditTokenChallenge, Vec<u8>) {
        let response = issuer.credit_challenge_at(now).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let value = response.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(!value.contains("cost="), "the challenge names no price");
        let challenge = CreditTokenChallenge::parse(
            &Base64Url::decode_vec(quoted(&value, "challenge")).unwrap(),
        )
        .unwrap();
        let key = Base64Url::decode_vec(quoted(&value, "token-key")).unwrap();
        (challenge, key)
    }

    /// Builds a request for `challenge`: the request context comes from the challenge fields and
    /// the key ID, as the protocol requires.
    pub(crate) fn client(challenge: &CreditTokenChallenge, key: &[u8]) -> Client {
        let public = CreditPublicKey::from_bytes(key).unwrap();
        let key_id = public.key_id();
        let params = CreditParams::new(challenge.issuer_name()).unwrap();
        let ctx = request_context(
            challenge.issuer_name(),
            challenge.origin_info(),
            challenge.credential_context(),
            &key_id,
        )
        .unwrap();
        let (state, request) = CreditRequest::new(&params, &ctx).unwrap();
        let body = CreditTokenRequest {
            truncated_issuer_key_id: truncated_credit_key_id(&key_id),
            encoded_request: request.clone(),
        }
        .to_bytes();
        Client {
            state,
            request,
            body,
            public,
            params,
        }
    }

    /// The request headers for a credit issuance, with an optional admission code or standing token.
    pub(crate) fn parts(authorization: Option<&str>, code: Option<&str>) -> Parts {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/private-token/issue")
            .header(header::CONTENT_TYPE, CREDIT_REQUEST_MEDIA);
        if let Some(value) = authorization {
            builder = builder.header(header::AUTHORIZATION, value);
        }
        if let Some(value) = code {
            builder = builder.header("freebird-admission", value);
        }
        builder.body(()).unwrap().into_parts().0
    }

    /// Finalizes the issued credential, checking the media type of the response.
    pub(crate) async fn credential(response: Response, client: Client) -> Credential {
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            CREDIT_RESPONSE_MEDIA
        );
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        client
            .state
            .finalize(&client.params, &client.public, &client.request, &bytes)
            .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_status;
    use crate::key_store::KeyStore;
    use freebird_common::privacy_pass::{
        extensions::{Extension, Extensions},
        public_metadata::{metadata_token_input, MetadataTokenRequest},
    };
    use freebird_common::privacy_pass::{token_input, token_key_id};
    use freebird_crypto::privacy_pass::{BlindState, PublicKey};
    use freebird_crypto::public_metadata::{
        MetadataBlindState, MetadataPublicKey, MetadataSecretKey,
    };
    use std::fs;

    const T0: u64 = 1_000;
    const H: u64 = 10;
    const S: u64 = H * SECONDS_PER_HOUR;
    const ISSUER_URL: &str = "https://issuer.test/private-token/issue";

    fn admission(dir: &Path) -> Arc<AdmissionStore> {
        let db = dir.join("admission.sqlite");
        let generation = dir.join("generation");
        AdmissionStore::initialize(&db, &generation).unwrap();
        Arc::new(AdmissionStore::open(&db, &generation).unwrap())
    }

    fn open_at(key: &Path, admission: Arc<AdmissionStore>, now: u64) -> Result<Issuer> {
        Issuer::open(key, admission, "issuer.test", ISSUER_URL, now)
    }

    /// Creates the initial key K0 and stages K1 at `T0` for activation at `S`.
    /// Closes the store and returns the IDs of K0 and K1 in that order.
    fn two_key_store(key: &Path) -> ([u8; 32], [u8; 32]) {
        Issuer::initialize_key(key).unwrap();
        let store = KeyStore::open(key).unwrap();
        let k1 = store.stage(T0).unwrap();
        assert_eq!(store.schedule_activation(S, T0).unwrap(), k1);
        let k0 = store
            .manifest(T0)
            .unwrap()
            .keys
            .iter()
            .find(|k| k.activation_hour == Some(0))
            .unwrap()
            .key_id;
        (k0, k1)
    }

    fn fixture() -> (tempfile::TempDir, Arc<Issuer>) {
        let dir = tempfile::tempdir().unwrap();
        let adm = admission(dir.path());
        let key = dir.path().join("pp-signing.sqlite");
        Issuer::initialize_key(&key).unwrap();
        let issuer = Arc::new(open_at(&key, adm, T0).unwrap());
        (dir, issuer)
    }

    fn metadata_secret(second: bool) -> MetadataSecretKey {
        let der: &[u8] = if second {
            include_bytes!(
                "../../common/test-fixtures/privacy-pass/freebird-test-metadata-key-1.pk8"
            )
        } else {
            include_bytes!(
                "../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-test-key.pk8"
            )
        };
        MetadataSecretKey::from_pkcs8(der).unwrap()
    }

    fn metadata_fixture(scheduled: bool) -> (tempfile::TempDir, Issuer) {
        let dir = tempfile::tempdir().unwrap();
        let adm = admission(dir.path());
        let key = dir.path().join("issuer-keys.sqlite");
        if scheduled {
            two_key_store(&key);
        } else {
            Issuer::initialize_key(&key).unwrap();
        }
        let metadata = dir.path().join("issuer-metadata-keys.sqlite");
        MetadataKeyStore::initialize_with_key_at(&metadata, metadata_secret(false), T0).unwrap();
        if scheduled {
            let store = MetadataKeyStore::open(&metadata).unwrap();
            store.stage_key(T0, metadata_secret(true)).unwrap();
            store.schedule_activation(S - SECONDS_PER_HOUR, T0).unwrap();
        }
        let issuer = open_at(&key, adm, T0)
            .unwrap()
            .with_metadata_keys(&metadata, T0)
            .unwrap();
        (dir, issuer)
    }

    fn metadata_blinded(
        public: &MetadataPublicKey,
        scope: &[u8],
    ) -> (ExtendedTokenRequest, MetadataBlindState, [u8; 98]) {
        let extensions = Extensions::scope(scope).unwrap();
        let input = metadata_token_input(&[7; 32], &[8; 32], &public.key_id());
        let (blinded_msg, state) = public.blind(&extensions.serialize(), &input).unwrap();
        (
            ExtendedTokenRequest {
                request: MetadataTokenRequest {
                    truncated_token_key_id: public.key_id()[31],
                    blinded_msg,
                },
                extensions,
            },
            state,
            input,
        )
    }

    #[tokio::test]
    async fn expiration_metadata_is_enforced_bound_to_admission_and_signed_in_full() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, issuer) = metadata_fixture(false);
        let issuer = issuer.with_max_token_lifetime(2);
        let keys = issuer.snapshot();
        let public = &keys.metadata[0].public;
        let extensions = Extensions::scope_with_expiry(b"ballot:1", 3600).unwrap();
        let input = metadata_token_input(&[7; 32], &[8; 32], &public.key_id());
        let (blinded_msg, state) = public.blind(&extensions.serialize(), &input).unwrap();
        let extended = ExtendedTokenRequest {
            request: MetadataTokenRequest {
                truncated_token_key_id: public.key_id()[31],
                blinded_msg,
            },
            extensions: extensions.clone(),
        };
        let code = issuer
            .admission
            .provision_scoped_until(T0 as i64, b"ballot:1", 3600)
            .unwrap();
        let mut wrong = extended.clone();
        wrong.extensions = Extensions::scope_with_expiry(b"ballot:1", 7200).unwrap();
        assert_eq!(
            issue_at_with(&issuer, wrong.to_bytes(), &code, T0)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        wrong.extensions = Extensions::scope_with_expiry(b"ballot:1", 10800).unwrap();
        assert_eq!(
            issue_at_with(&issuer, wrong.to_bytes(), &code, T0)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            issue_at_with(&issuer, extended.to_bytes(), &code, 3600)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        wrong.extensions = Extensions::scope(b"ballot:1").unwrap();
        assert_eq!(
            issue_at_with(&issuer, wrong.to_bytes(), &code, T0)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        let response = issue_at_with(&issuer, extended.to_bytes(), &code, T0).await;
        assert_eq!(response.status(), StatusCode::OK);
        let signature: [u8; 256] = to_bytes(response.into_body(), 256)
            .await
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let signature = public.finalize(state, &signature).unwrap();
        public
            .verify(&extensions.serialize(), &input, &signature)
            .unwrap();
        assert!(public
            .verify(
                &Extensions::scope(b"ballot:1").unwrap().serialize(),
                &input,
                &signature
            )
            .is_err());
        assert!(public
            .verify(
                &Extensions::scope_with_expiry(b"ballot:1", 7200)
                    .unwrap()
                    .serialize(),
                &input,
                &signature
            )
            .is_err());
        let code = issuer
            .admission
            .provision_scoped_until(T0 as i64, b"ballot:1", 3600)
            .unwrap();
        let issuer = issuer.with_max_token_lifetime(0);
        assert_eq!(
            issue_at_with(&issuer, extended.to_bytes(), &code, T0)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert!(issuer
            .admission
            .consume_scoped_until(&code, b"ballot:1", 3600, T0 as i64)
            .unwrap());
    }

    #[tokio::test]
    async fn metadata_issuance_binds_scope_and_rejects_wrong_admission_scopes() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, issuer) = metadata_fixture(false);
        let keys = issuer.snapshot();
        let public = &keys.metadata[0].public;
        let (extended, state, input) = metadata_blinded(public, b"ballot:1");
        let wrong_scope = issuer
            .admission
            .provision_scoped(T0 as i64, b"ballot:2")
            .unwrap();
        assert_eq!(
            issue_at_with(&issuer, extended.to_bytes(), &wrong_scope, T0)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        let (right_scope, _, _) = metadata_blinded(public, b"ballot:2");
        assert_eq!(
            issue_at_with(&issuer, right_scope.to_bytes(), &wrong_scope, T0)
                .await
                .status(),
            StatusCode::OK
        );
        let unscoped = issuer.admission.provision(T0 as i64).unwrap();
        assert_eq!(
            issue_at_with(&issuer, extended.to_bytes(), &unscoped, T0)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert!(issuer.admission.consume(&unscoped, T0 as i64).unwrap());
        let code = issuer
            .admission
            .provision_scoped(T0 as i64, b"ballot:1")
            .unwrap();
        let keys = issuer.snapshot();
        let ordinary = blinded(&keys.blind[0].public, &keys.blind[0].public.key_id());
        assert_eq!(
            issue_at_with(&issuer, ordinary.wire, &code, T0)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        let response = issue_at_with(&issuer, extended.to_bytes(), &code, T0).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/private-token-response"
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let response: [u8; 256] = to_bytes(response.into_body(), 256)
            .await
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let signature = public.finalize(state, &response).unwrap();
        public
            .verify(&extended.extensions.serialize(), &input, &signature)
            .unwrap();
        assert!(public
            .verify(
                &Extensions::scope(b"ballot:2").unwrap().serialize(),
                &input,
                &signature
            )
            .is_err());
    }

    #[tokio::test]
    async fn metadata_bad_requests_leave_admission_unspent() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, issuer) = metadata_fixture(false);
        let keys = issuer.snapshot();
        let (extended, _, _) = metadata_blinded(&keys.metadata[0].public, b"ballot:1");
        let code = issuer
            .admission
            .provision_scoped(T0 as i64, b"ballot:1")
            .unwrap();
        let mut empty = extended.clone();
        empty.extensions = Extensions::new(vec![]).unwrap();
        let mut foreign = extended.clone();
        foreign.extensions = Extensions::new(vec![Extension {
            extension_type: 1,
            data: vec![1],
        }])
        .unwrap();
        let mut wrong_key = extended.clone();
        wrong_key.request.truncated_token_key_id =
            wrong_key.request.truncated_token_key_id.wrapping_add(1);
        for bytes in [
            vec![0xDA, 0x7A],
            empty.to_bytes(),
            foreign.to_bytes(),
            wrong_key.to_bytes(),
        ] {
            assert_eq!(
                issue_at_with(&issuer, bytes, &code, T0).await.status(),
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(
            issue_at_with(&issuer, extended.to_bytes(), &code, T0)
                .await
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn metadata_disabled_keeps_422_and_does_not_consume_admission() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, issuer) = fixture();
        let code = issuer.admission.provision(T0 as i64).unwrap();
        assert_eq!(
            issue_at_with(&issuer, vec![0xDA, 0x7A], &code, T0)
                .await
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert!(issuer.admission.consume(&code, T0 as i64).unwrap());
    }

    #[test]
    fn metadata_directory_history_cache_and_latch_share_the_schedule() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (dir, issuer) = metadata_fixture(true);
        assert!(MetadataKeyStore::open(dir.path().join("issuer-metadata-keys.sqlite")).is_err());
        let directory: serde_json::Value =
            serde_json::from_str(&issuer.directory_at(T0).unwrap()).unwrap();
        let keys = directory["token-keys"].as_array().unwrap();
        assert_eq!(keys.len(), 4);
        assert_eq!(keys[0]["token-type"], 2);
        assert_eq!(keys[1]["token-type"], 2);
        assert_eq!(keys[2]["token-type"], METADATA_TOKEN_TYPE);
        assert_eq!(keys[2]["not-before"], S - SECONDS_PER_HOUR);
        assert_eq!(keys[3]["token-type"], METADATA_TOKEN_TYPE);
        assert!(keys[3].get("not-before").is_none());
        let just_before = S - SECONDS_PER_HOUR - 10;
        let keys = issuer.snapshot();
        assert_eq!(issuer.max_age(&keys, 0, just_before), 10);
        let history: serde_json::Value = serde_json::from_str(&issuer.key_history_at(S)).unwrap();
        let entries = history["keys"].as_array().unwrap();
        let order: Vec<_> = entries
            .iter()
            .map(|entry| {
                (
                    entry["not-before"].as_u64().unwrap(),
                    entry["token-type"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            order,
            vec![
                (0, 2),
                (0, METADATA_TOKEN_TYPE as u64),
                (S - SECONDS_PER_HOUR, METADATA_TOKEN_TYPE as u64),
                (S, 2)
            ]
        );
        let keys = issuer.snapshot();
        assert_eq!(issuer.selected_metadata(&keys, T0), Some(1));
        assert_eq!(issuer.selected(&keys, T0), Some(1));
        assert_eq!(issuer.key_history_at(T0), issuer.key_history_at(S));
    }

    fn request(body: Vec<u8>, code: &str) -> Request {
        Request::builder()
            .method("POST")
            .uri("/private-token/issue")
            .header(header::CONTENT_TYPE, REQUEST_MEDIA)
            .header("freebird-admission", code)
            .body(Body::from(body))
            .unwrap()
    }

    fn unix_seconds_i64() -> i64 {
        i64::try_from(unix_now().unwrap()).unwrap()
    }

    struct Blinded {
        wire: Vec<u8>,
        state: BlindState,
        input: [u8; 98],
    }

    fn blinded(public: &PublicKey, key_id: &[u8; 32]) -> Blinded {
        let input = token_input(&[7; 32], &[8; 32], key_id);
        let (blinded_msg, state) = public.blind(&input).unwrap();
        let wire = TokenRequest {
            truncated_token_key_id: key_id[31],
            blinded_msg,
        }
        .to_bytes()
        .to_vec();
        Blinded { wire, state, input }
    }

    async fn issue_at_with(issuer: &Issuer, body: Vec<u8>, code: &str, now: u64) -> Response {
        let (parts, body) = request(body, code).into_parts();
        let bytes = to_bytes(body, 4096).await.unwrap();
        issuer.issue_at(&parts, &bytes, now).await
    }

    async fn assert_signed(response: Response, public: &PublicKey, request: Blinded) {
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/private-token-response"
        );
        let signature: [u8; 256] = to_bytes(response.into_body(), 256)
            .await
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let signature = public.finalize(request.state, &signature).unwrap();
        public.verify(&request.input, &signature).unwrap();
    }

    fn exchange_fixture_at(dir: &Path, cap: i64, rate: usize) -> Issuer {
        let admission = admission(dir);
        let key = dir.join("issuer-keys.sqlite");
        Issuer::initialize_key(&key).unwrap();
        crate::exchange::initialize(dir).unwrap();
        let store = Exchange::open(dir).unwrap();
        let public = crate::exchange::tests::secret().public_key().unwrap();
        assert!(store
            .add(
                &crate::exchange::tests::settings(cap, rate),
                public.to_spki(),
                crate::exchange::Start::first_seen(T0 as i64),
                T0 as i64
            )
            .unwrap()
            .is_some());
        open_at(&key, admission, T0)
            .unwrap()
            .with_exchange(store)
            .with_batch_size(4)
    }

    fn exchange_source(issuer: &Issuer) -> TokenChallenge {
        let source = issuer
            .exchange
            .as_ref()
            .unwrap()
            .current("alpha", T0 as i64)
            .unwrap()
            .unwrap();
        Issuer::exchange_challenge(&issuer.admission, &issuer.issuer_name, &source).unwrap()
    }

    fn source_token(challenge: &TokenChallenge, nonce: u8) -> Token {
        let signer = crate::exchange::tests::secret();
        let public = signer.public_key().unwrap();
        let mut token = Token {
            nonce: [nonce; 32],
            challenge_digest: challenge.digest(),
            token_key_id: public.key_id(),
            authenticator: [0; 256],
        };
        let (request, state) = public.blind(&token.token_input()).unwrap();
        token.authenticator = public
            .finalize(state, &signer.blind_sign(&request).unwrap())
            .unwrap();
        token
    }

    fn exchange_parts(auth: &str, media: &str, code: Option<&str>) -> Parts {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/private-token/issue")
            .header(header::AUTHORIZATION, auth)
            .header(header::CONTENT_TYPE, media);
        if let Some(code) = code {
            builder = builder.header("freebird-admission", code);
        }
        builder.body(Body::empty()).unwrap().into_parts().0
    }

    fn exchange_request(issuer: &Issuer) -> (PublicKey, Blinded) {
        let spki = issuer.snapshot().blind[0].public.to_spki().to_vec();
        let public = PublicKey::from_spki(&spki).unwrap();
        let request = blinded(&public, &public.key_id());
        (public, request)
    }

    #[tokio::test]
    async fn exchange_challenge_is_fixed_and_routes_refuse_missing_sources() {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        use tower::Service;

        let _guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let issuer = Arc::new(exchange_fixture_at(dir.path(), 2, 1));
        let store = issuer.exchange.as_ref().unwrap();
        let source = store.current("alpha", T0 as i64).unwrap().unwrap();
        let generation = fs::read(dir.path().join("generation")).unwrap();
        let mut mac = Hmac::<Sha256>::new_from_slice(&generation).unwrap();
        mac.update(
            &[
                b"freebird-exchange-v1".as_slice(),
                &source.epoch,
                b"\x05alpha",
            ]
            .concat(),
        );
        let expected = TokenChallenge::new_typed(
            2,
            "source.test",
            &mac.finalize().into_bytes(),
            "issuer.test",
        )
        .unwrap();
        let expected_header = format!(
            "PrivateToken challenge=\"{}\", token-key=\"{}\"",
            Base64Url::encode_string(&expected.serialize()),
            Base64Url::encode_string(source.public.to_spki())
        );
        for now in [T0, T0 + 43_200] {
            let response = issuer.exchange_challenge_at("alpha".into(), now).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                response.headers()[header::WWW_AUTHENTICATE],
                expected_header
            );
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
        assert_eq!(
            issuer
                .exchange_challenge_at("alpha".into(), T0 - 1)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        let router = router(issuer.clone());
        for (name, status) in [
            ("missing", StatusCode::NOT_FOUND),
            ("alpha", StatusCode::UNAUTHORIZED),
        ] {
            let request = Request::builder()
                .uri(format!("/freebird/exchange/{name}"))
                .body(Body::empty())
                .unwrap();
            assert_eq!(router.clone().call(request).await.unwrap().status(), status);
        }
        let response = router
            .clone()
            .call(
                Request::builder()
                    .uri(crate::exchange::trust::PATH)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let versions = crate::exchange::trust::verify(&body, "issuer.test", None).unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].sources[0].name, "alpha");
        store.remove("alpha").unwrap();
        assert_eq!(
            issuer
                .exchange_challenge_at("alpha".into(), T0)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(store.spend_count(), 0);
    }

    #[tokio::test]
    async fn exchange_browser_cors_exposes_challenge_and_permits_authorized_issuance() {
        use axum::http::Method;
        use freebird_common::privacy_pass::build_authorization_header;
        use tower::Service;

        let _guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let issuer = Arc::new(exchange_fixture_at(dir.path(), 2, 1));
        let origin = "https://origin.test";
        let router = router_with(
            issuer.clone(),
            None,
            Some(BrowserOrigin::parse(origin).unwrap()),
        );
        for (path, status) in [
            ("/freebird/exchange/alpha", StatusCode::UNAUTHORIZED),
            (crate::exchange::trust::PATH, StatusCode::OK),
        ] {
            for method in [Method::GET, Method::OPTIONS] {
                let options = method == Method::OPTIONS;
                let response = router
                    .clone()
                    .call(
                        Request::builder()
                            .uri(path)
                            .method(method)
                            .header(header::ORIGIN, origin)
                            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
                    origin
                );
                assert_eq!(
                    response.status(),
                    if options {
                        StatusCode::NO_CONTENT
                    } else {
                        status
                    }
                );
                if options {
                    assert_eq!(
                        response.headers()[header::ACCESS_CONTROL_ALLOW_METHODS],
                        "GET, POST"
                    );
                } else if status == StatusCode::UNAUTHORIZED {
                    assert!(response.headers().contains_key(header::WWW_AUTHENTICATE));
                    assert_eq!(
                        response.headers()[header::ACCESS_CONTROL_EXPOSE_HEADERS],
                        "WWW-Authenticate"
                    );
                }
            }
        }
        let denied = router
            .clone()
            .call(
                Request::builder()
                    .uri("/freebird/exchange/alpha")
                    .header(header::ORIGIN, "https://other.test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(!denied
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
        assert!(!denied
            .headers()
            .contains_key(header::ACCESS_CONTROL_EXPOSE_HEADERS));
        let preflight = router
            .clone()
            .call(
                Request::builder()
                    .uri("/private-token/issue")
                    .method(Method::OPTIONS)
                    .header(header::ORIGIN, origin)
                    .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                    .header(
                        header::ACCESS_CONTROL_REQUEST_HEADERS,
                        "authorization, content-type",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            preflight.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            origin
        );
        assert!(preflight.headers()[header::ACCESS_CONTROL_ALLOW_HEADERS]
            .to_str()
            .unwrap()
            .split(", ")
            .any(|name| name.eq_ignore_ascii_case("authorization")));
        let token = source_token(&exchange_source(&issuer), 19);
        let (public, request) = exchange_request(&issuer);
        let response = router
            .clone()
            .call(
                Request::builder()
                    .uri("/private-token/issue")
                    .method(Method::POST)
                    .header(header::ORIGIN, origin)
                    .header(header::AUTHORIZATION, build_authorization_header(&token))
                    .header(header::CONTENT_TYPE, REQUEST_MEDIA)
                    .body(Body::from(request.wire.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            origin
        );
        assert_signed(response, &public, request).await;
    }

    #[tokio::test]
    async fn exchange_browser_cors_exposes_retry_after_only_to_the_configured_origin() {
        use freebird_common::privacy_pass::build_authorization_header;
        use tower::Service;

        let _guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let issuer = Arc::new(exchange_fixture_at(dir.path(), 1, 1));
        let origin = "https://origin.test";
        let router = router_with(
            issuer.clone(),
            None,
            Some(BrowserOrigin::parse(origin).unwrap()),
        );
        let challenge = exchange_source(&issuer);
        let (_, request) = exchange_request(&issuer);
        let post = |browser_origin, nonce| {
            Request::builder()
                .uri("/private-token/issue")
                .method("POST")
                .header(header::ORIGIN, browser_origin)
                .header(
                    header::AUTHORIZATION,
                    build_authorization_header(&source_token(&challenge, nonce)),
                )
                .header(header::CONTENT_TYPE, REQUEST_MEDIA)
                .body(Body::from(request.wire.clone()))
                .unwrap()
        };
        assert_eq!(
            router.clone().call(post(origin, 1)).await.unwrap().status(),
            StatusCode::OK
        );
        for (nonce, browser_origin) in [(2, origin), (3, "https://other.test")] {
            let response = router
                .clone()
                .call(post(browser_origin, nonce))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            assert!(response.headers().contains_key(header::RETRY_AFTER));
            if browser_origin == origin {
                assert_eq!(
                    response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
                    origin
                );
                assert_eq!(
                    response.headers()[header::ACCESS_CONTROL_EXPOSE_HEADERS],
                    "Retry-After"
                );
            } else {
                assert!(!response
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
                assert!(!response
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_EXPOSE_HEADERS));
            }
        }
    }

    fn exchange_post_parts(name: &str, auth: Option<&str>, media: &str) -> Parts {
        let mut builder = Request::builder()
            .method("POST")
            .uri(format!("/freebird/exchange/{name}"))
            .header(header::CONTENT_TYPE, media);
        if let Some(auth) = auth {
            builder = builder.header(header::AUTHORIZATION, auth);
        }
        builder.body(Body::empty()).unwrap().into_parts().0
    }

    #[tokio::test]
    async fn exchange_post_route_challenges_then_exchanges_on_the_retry() {
        use freebird_common::privacy_pass::build_authorization_header;

        let _guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let issuer = exchange_fixture_at(dir.path(), 3, 1);
        let store = issuer.exchange.as_ref().unwrap();
        // A second name for the same source key has its own epoch and challenge.
        let mut beta = crate::exchange::tests::settings(3, 1);
        beta.name = "beta".into();
        let public = crate::exchange::tests::secret().public_key().unwrap();
        assert!(store
            .add(
                &beta,
                public.to_spki(),
                crate::exchange::Start::first_seen(T0 as i64),
                T0 as i64
            )
            .unwrap()
            .is_some());
        let challenge = exchange_source(&issuer);
        let (signer, request) = exchange_request(&issuer);
        let expected = issuer.exchange_challenge_at("alpha".into(), T0).await;
        let expected = expected.headers()[header::WWW_AUTHENTICATE].clone();

        // The body is checked first, so a browser never fetches a token for a hopeless request.
        let bare = exchange_post_parts("alpha", None, REQUEST_MEDIA);
        let response = issuer
            .exchange_issue_at("alpha".into(), &bare, &[], T0)
            .await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!response.headers().contains_key(header::WWW_AUTHENTICATE));

        // Without a token, the route answers with the source's fixed challenge and spends nothing.
        let response = issuer
            .exchange_issue_at("alpha".into(), &bare, &request.wire, T0)
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[header::WWW_AUTHENTICATE], expected);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            issuer
                .exchange_issue_at(
                    "missing".into(),
                    &exchange_post_parts("missing", None, REQUEST_MEDIA),
                    &request.wire,
                    T0
                )
                .await
                .status(),
            StatusCode::NOT_FOUND
        );

        // A token for alpha's challenge is refused on beta's route.
        let auth = build_authorization_header(&source_token(&challenge, 1));
        let on_beta = exchange_post_parts("beta", Some(&auth), REQUEST_MEDIA);
        assert_eq!(
            issuer
                .exchange_issue_at("beta".into(), &on_beta, &request.wire, T0)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(store.spend_count(), 0);

        // The retry with the token completes the exchange; a replay is refused.
        let on_alpha = exchange_post_parts("alpha", Some(&auth), REQUEST_MEDIA);
        let replay = request.wire.clone();
        let response = issuer
            .exchange_issue_at("alpha".into(), &on_alpha, &request.wire, T0)
            .await;
        assert_signed(response, &signer, request).await;
        assert_eq!(
            issuer
                .exchange_issue_at("alpha".into(), &on_alpha, &replay, T0)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(store.spend_count(), 1);

        // A removed source is not found, with or without a token.
        store.remove("beta").unwrap();
        let fresh = build_authorization_header(&source_token(&challenge, 2));
        assert_eq!(
            issuer
                .exchange_issue_at(
                    "beta".into(),
                    &exchange_post_parts("beta", Some(&fresh), REQUEST_MEDIA),
                    &replay,
                    T0
                )
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn exchange_post_route_exposes_its_challenge_to_configured_origins_only() {
        use tower::Service;

        let _guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let issuer = Arc::new(exchange_fixture_at(dir.path(), 2, 1));
        let (_, request) = exchange_request(&issuer);
        let origin = "https://origin.test";
        let router = router_with(
            issuer.clone(),
            None,
            Some(BrowserOrigin::parse(origin).unwrap()),
        );
        for (from, exposed) in [(origin, true), ("https://other.test", false)] {
            let response = router
                .clone()
                .call(
                    Request::builder()
                        .method("POST")
                        .uri("/freebird/exchange/alpha")
                        .header(header::ORIGIN, from)
                        .header(header::CONTENT_TYPE, REQUEST_MEDIA)
                        .body(Body::from(request.wire.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert!(response.headers().contains_key(header::WWW_AUTHENTICATE));
            assert_eq!(
                response
                    .headers()
                    .get(header::ACCESS_CONTROL_EXPOSE_HEADERS)
                    .is_some(),
                exposed
            );
        }
        assert_eq!(issuer.exchange.as_ref().unwrap().spend_count(), 0);
    }

    #[tokio::test]
    async fn exchange_single_batch_replay_and_day_cap() {
        use freebird_common::privacy_pass::build_authorization_header;

        let _guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let issuer = exchange_fixture_at(dir.path(), 2, 2);
        let challenge = exchange_source(&issuer);
        let (public, request) = exchange_request(&issuer);
        let media = REQUEST_MEDIA;
        let single = exchange_parts(
            &build_authorization_header(&source_token(&challenge, 1)),
            media,
            None,
        );
        let response = issuer.issue_at(&single, &request.wire, T0).await;
        let replay = request.wire.clone();
        assert_signed(response, &public, request).await;
        assert_eq!(
            issuer.issue_at(&single, &replay, T0).await.status(),
            StatusCode::FORBIDDEN
        );

        let targets = [
            blinded(&public, &public.key_id()),
            blinded(&public, &public.key_id()),
        ];
        let wire = batch::generic_batch_request(
            &targets
                .each_ref()
                .map(|r| TokenRequest::from_bytes(&r.wire).unwrap()),
        );
        let multi = exchange_parts(
            &build_authorization_header(&source_token(&challenge, 2)),
            batch::REQUEST_MEDIA_TYPE,
            None,
        );
        let response = issuer.issue_at(&multi, &wire, T0).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            batch::RESPONSE_MEDIA_TYPE
        );
        let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
        let signatures = batch::parse_generic_batch_response(&bytes).unwrap();
        assert_eq!(signatures.len(), 2);
        for (signature, request) in signatures.into_iter().zip(targets) {
            let signed = public
                .finalize(request.state, &signature.unwrap().blind_sig)
                .unwrap();
            public.verify(&request.input, &signed).unwrap();
        }

        let store = issuer.exchange.as_ref().unwrap();
        let last = exchange_parts(
            &build_authorization_header(&source_token(&challenge, 3)),
            media,
            None,
        );
        let response = issuer.issue_at(&last, &replay, SECONDS_PER_DAY - 2).await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "2");
        assert_eq!(
            store.spend_count(),
            2,
            "each source token costs one exchange, including the batch"
        );
        assert_eq!(
            issuer
                .issue_at(&last, &replay, SECONDS_PER_DAY)
                .await
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn exchange_refuses_malformed_wrong_output_and_over_rate_without_spending() {
        use freebird_common::privacy_pass::build_authorization_header;

        let _guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let issuer = exchange_fixture_at(dir.path(), 3, 1);
        let auth = build_authorization_header(&source_token(&exchange_source(&issuer), 4));
        let (_, request) = exchange_request(&issuer);
        let ordinary = TokenRequest::from_bytes(&request.wire).unwrap();
        let metadata = ExtendedTokenRequest {
            request: MetadataTokenRequest {
                truncated_token_key_id: 0,
                blinded_msg: [0; 256],
            },
            extensions: Extensions::scope(b"ballot").unwrap(),
        }
        .to_bytes();
        let credit = CreditTokenRequest {
            truncated_issuer_key_id: 0,
            encoded_request: vec![0x80],
        }
        .to_bytes();
        let over_rate = batch::generic_batch_request(&[ordinary.clone(), ordinary]);
        let mut wrong_target = request.wire.clone();
        wrong_target[2] ^= 1;

        for (media, wire, status) in [
            (
                REQUEST_MEDIA,
                &b"truncated"[..],
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                REQUEST_MEDIA,
                &wrong_target,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                batch::REQUEST_MEDIA_TYPE,
                &b"\x01\x00"[..],
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (REQUEST_MEDIA, &metadata, StatusCode::BAD_REQUEST),
            (CREDIT_REQUEST_MEDIA, &credit, StatusCode::BAD_REQUEST),
            (
                batch::REQUEST_MEDIA_TYPE,
                &over_rate,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let parts = exchange_parts(&auth, media, None);
            assert_eq!(issuer.issue_at(&parts, wire, T0).await.status(), status);
        }
        let parts = exchange_parts(&auth, REQUEST_MEDIA, None);
        let store = issuer.exchange.as_ref().unwrap();
        assert_eq!(store.spend_count(), 0);
        assert_eq!(store.list(T0 as i64).unwrap()[0].used, 0);
        assert_eq!(
            issuer.issue_at(&parts, &request.wire, T0).await.status(),
            StatusCode::OK
        );
    }

    fn set_exchange_output(issuer: &Issuer, output: Output, expires: Option<i64>) {
        assert!(issuer
            .exchange
            .as_ref()
            .unwrap()
            .set(
                "alpha",
                &crate::exchange::SourceChanges {
                    expires: matches!(output, Output::Scoped(_)).then_some(expires),
                    output: Some(output),
                    ..Default::default()
                }
            )
            .unwrap());
    }

    #[tokio::test]
    async fn scoped_exchange_checks_exact_extensions_and_signs_only_after_commit() {
        use freebird_common::privacy_pass::build_authorization_header;

        let _guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let bare = exchange_fixture_at(dir.path(), 4, 1);
        let store = bare.exchange.as_ref().unwrap().clone();
        let scope = b"ballot:1";
        let output = Output::Scoped("ballot:1".into());
        set_exchange_output(&bare, output.clone(), None);
        let auth = build_authorization_header(&source_token(&exchange_source(&bare), 4));
        let token_parts = exchange_parts(&auth, REQUEST_MEDIA, None);
        let credit_parts = exchange_parts(&auth, CREDIT_REQUEST_MEDIA, None);
        let path = dir.path().join("issuer-metadata-keys.sqlite");
        MetadataKeyStore::initialize_with_key_at(&path, metadata_secret(false), T0).unwrap();
        let public = metadata_secret(false).public_key().unwrap();
        let (scope_only, state, input) = metadata_blinded(&public, scope);
        let mismatched = |extensions| {
            ExtendedTokenRequest {
                extensions,
                ..scope_only.clone()
            }
            .to_bytes()
        };
        let expiry = 7200;
        let extensions = Extensions::scope_with_expiry(scope, expiry).unwrap();
        assert_eq!(
            bare.issue_at(&token_parts, &scope_only.to_bytes(), T0)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        let issuer = bare.with_metadata_keys(path, T0).unwrap();
        let credit = CreditTokenRequest {
            truncated_issuer_key_id: 0,
            encoded_request: vec![0x80],
        }
        .to_bytes();
        let (_, ordinary) = exchange_request(&issuer);
        for (parts, wire) in [
            (&token_parts, ordinary.wire),
            (&token_parts, mismatched(extensions.clone())),
            (
                &token_parts,
                mismatched(Extensions::scope(b"ballot:2").unwrap()),
            ),
            (&token_parts, mismatched(Extensions::new(vec![]).unwrap())),
            (&credit_parts, credit),
        ] {
            assert_eq!(
                issuer.issue_at(parts, &wire, T0).await.status(),
                StatusCode::BAD_REQUEST
            );
        }
        set_exchange_output(&issuer, output.clone(), Some(expiry as i64));
        assert_eq!(
            issuer
                .issue_at(&token_parts, &mismatched(extensions.clone()), T0)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        set_exchange_output(&issuer, output.clone(), None);
        assert_eq!(store.spend_count(), 0);
        store.fail_commit(true);
        assert_eq!(
            issuer
                .issue_at(&token_parts, &scope_only.to_bytes(), T0)
                .await
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        store.fail_commit(false);
        assert_eq!(store.spend_count(), 0);
        let response = issuer
            .issue_at(&token_parts, &scope_only.to_bytes(), T0)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let raw = to_bytes(response.into_body(), 256).await.unwrap();
        let signing = public
            .finalize(state, raw.as_ref().try_into().unwrap())
            .unwrap();
        public
            .verify(&scope_only.extensions.serialize(), &input, &signing)
            .unwrap();
        assert_eq!(store.spend_count(), 1);

        let issuer = issuer.with_max_token_lifetime(2);
        let now = T0; // [4600, 8200]: only 7200 is a valid whole-hour expiry.
        let auth = build_authorization_header(&source_token(&exchange_source(&issuer), 5));
        let parts = exchange_parts(&auth, REQUEST_MEDIA, None);
        let mut wrong_precision = extensions.entries().to_vec();
        wrong_precision[0].data[..8].copy_from_slice(&60u64.to_be_bytes());
        let mut extra = extensions.entries().to_vec();
        extra.push(extra[1].clone());
        for wire in [
            scope_only.to_bytes(),
            mismatched(Extensions::scope_with_expiry(scope, 3600).unwrap()),
            mismatched(Extensions::scope_with_expiry(b"ballot:2", expiry).unwrap()),
            mismatched(Extensions::new(wrong_precision).unwrap()),
            mismatched(Extensions::new(extra).unwrap()),
        ] {
            assert_eq!(
                issuer.issue_at(&parts, &wire, now).await.status(),
                StatusCode::BAD_REQUEST
            );
        }
        for outside in [3600, 10800] {
            set_exchange_output(&issuer, output.clone(), Some(outside));
            let wire = mismatched(Extensions::scope_with_expiry(scope, outside as u64).unwrap());
            assert_eq!(
                issuer.issue_at(&parts, &wire, now).await.status(),
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(store.spend_count(), 1);
        assert_eq!(store.list(now as i64).unwrap()[0].used, 1);
        for configured in [None, Some(expiry as i64)] {
            set_exchange_output(&issuer, output.clone(), configured);
            let auth = build_authorization_header(&source_token(
                &exchange_source(&issuer),
                if configured.is_some() { 6 } else { 5 },
            ));
            let parts = exchange_parts(&auth, REQUEST_MEDIA, None);
            let (msg, state) = public.blind(&extensions.serialize(), &input).unwrap();
            let mut request = scope_only.clone();
            request.extensions = extensions.clone();
            request.request.blinded_msg = msg;
            let response = issuer.issue_at(&parts, &request.to_bytes(), now).await;
            assert_eq!(response.status(), StatusCode::OK);
            let raw = to_bytes(response.into_body(), 256).await.unwrap();
            let sig = public
                .finalize(state, raw.as_ref().try_into().unwrap())
                .unwrap();
            public
                .verify(&extensions.serialize(), &input, &sig)
                .unwrap();
        }
        assert_eq!(store.spend_count(), 3);
    }

    #[tokio::test]
    async fn credit_exchange_checks_the_request_then_issues_after_commit() {
        use super::credit_support::{challenge, client, credential};
        use freebird_common::privacy_pass::build_authorization_header;

        let _guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let issuer = exchange_fixture_at(dir.path(), 2, 1);
        set_exchange_output(&issuer, Output::Credit, None);
        let store = issuer.exchange.as_ref().unwrap().clone();
        let auth = build_authorization_header(&source_token(&exchange_source(&issuer), 4));
        let credit_parts = exchange_parts(&auth, CREDIT_REQUEST_MEDIA, None);
        let ordinary = exchange_request(&issuer).1.wire;
        let request_parts = exchange_parts(&auth, REQUEST_MEDIA, None);
        let path = dir.path().join("issuer-credit-keys.sqlite");
        CreditKeyStore::initialize_at(&path, T0).unwrap();
        let disabled = CreditTokenRequest {
            truncated_issuer_key_id: 0,
            encoded_request: vec![0x80],
        }
        .to_bytes();
        assert_eq!(
            issuer.issue_at(&credit_parts, &disabled, T0).await.status(),
            StatusCode::BAD_REQUEST
        );
        let issuer = issuer
            .with_credit(path, T0, 123, 30, "origin.test")
            .unwrap();
        assert_eq!(
            issuer
                .issue_at(&request_parts, &ordinary, T0)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        let metadata = ExtendedTokenRequest {
            request: MetadataTokenRequest {
                truncated_token_key_id: 0,
                blinded_msg: [0; 256],
            },
            extensions: Extensions::scope(b"ballot").unwrap(),
        };
        assert_eq!(
            issuer
                .issue_at(&request_parts, &metadata.to_bytes(), T0)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        let (challenge, key) = challenge(&issuer, T0).await;
        let prepared = client(&challenge, &key);
        let good = CreditTokenRequest::from_bytes(&prepared.body).unwrap();
        let wrong_key = CreditTokenRequest {
            truncated_issuer_key_id: good.truncated_issuer_key_id ^ 1,
            ..good.clone()
        };
        let malformed = CreditTokenRequest {
            encoded_request: vec![0x80],
            ..good
        };
        for bytes in [vec![0], wrong_key.to_bytes(), malformed.to_bytes()] {
            assert_eq!(
                issuer.issue_at(&credit_parts, &bytes, T0).await.status(),
                StatusCode::UNPROCESSABLE_ENTITY
            );
        }
        assert_eq!(store.spend_count(), 0);
        assert_eq!(store.list(T0 as i64).unwrap()[0].used, 0);
        store.fail_commit(true);
        assert_eq!(
            issuer
                .issue_at(&credit_parts, &prepared.body, T0)
                .await
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        store.fail_commit(false);
        assert_eq!(store.spend_count(), 0);
        let wire = prepared.body.clone();
        let response = issuer.issue_at(&credit_parts, &wire, T0).await;
        assert_eq!(credential(response, prepared).await.balance().unwrap(), 123);
        assert_eq!(store.spend_count(), 1);
        assert_eq!(
            issuer.issue_at(&credit_parts, &wire, T0).await.status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn exchange_rejects_unknown_key_wrong_challenge_bad_signature_and_old_epoch() {
        use freebird_common::privacy_pass::build_authorization_header;

        let _guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let issuer = exchange_fixture_at(dir.path(), 2, 1);
        let (_, request) = exchange_request(&issuer);
        let challenge = exchange_source(&issuer);
        let wrong_origin =
            TokenChallenge::new("source.test", challenge.redemption_context(), "other.test")
                .unwrap();
        let wrong_issuer =
            TokenChallenge::new("other.test", challenge.redemption_context(), "issuer.test")
                .unwrap();
        let valid = source_token(&challenge, 5);
        let mut unknown = valid.clone();
        unknown.token_key_id[0] ^= 1;
        let mut bad = valid.clone();
        bad.authenticator[0] ^= 1;
        for token in [
            unknown,
            bad,
            source_token(&wrong_origin, 6),
            source_token(&wrong_issuer, 7),
        ] {
            let parts = exchange_parts(&build_authorization_header(&token), REQUEST_MEDIA, None);
            assert_eq!(
                issuer.issue_at(&parts, &request.wire, T0).await.status(),
                StatusCode::FORBIDDEN
            );
        }
        let store = issuer.exchange.as_ref().unwrap();
        let old = exchange_parts(&build_authorization_header(&valid), REQUEST_MEDIA, None);
        store.remove("alpha").unwrap();
        assert_eq!(
            issuer.issue_at(&old, &request.wire, T0).await.status(),
            StatusCode::FORBIDDEN
        );
        let settings = crate::exchange::tests::settings(2, 1);
        let public = crate::exchange::tests::secret().public_key().unwrap();
        store
            .add(
                &settings,
                public.to_spki(),
                crate::exchange::Start::first_seen(T0 as i64),
                T0 as i64,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            issuer.issue_at(&old, &request.wire, T0).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(store.spend_count(), 0);
        let fresh = source_token(&exchange_source(&issuer), 5);
        let parts = exchange_parts(&build_authorization_header(&fresh), REQUEST_MEDIA, None);
        assert_eq!(
            issuer.issue_at(&parts, &request.wire, T0).await.status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn exchange_admission_precedence_and_disabled_behavior() {
        use freebird_common::privacy_pass::build_authorization_header;
        use tower::Service;

        let _guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let mut issuer = exchange_fixture_at(dir.path(), 2, 1);
        let auth = build_authorization_header(&source_token(&exchange_source(&issuer), 8));
        let (_, request) = exchange_request(&issuer);
        let invalid = exchange_parts(&auth, REQUEST_MEDIA, Some("invalid"));
        assert_eq!(
            issuer.issue_at(&invalid, &request.wire, T0).await.status(),
            StatusCode::BAD_REQUEST
        );
        let code = issuer.admission.provision(T0 as i64).unwrap();
        let parts = exchange_parts(&auth, REQUEST_MEDIA, Some(&code));
        assert_eq!(
            issuer.issue_at(&parts, &request.wire, T0).await.status(),
            StatusCode::OK
        );
        assert!(!issuer.admission.consume(&code, T0 as i64).unwrap());
        let exchange = issuer.exchange.take().unwrap();
        assert_eq!(exchange.spend_count(), 0);
        let no_code = exchange_parts(&auth, REQUEST_MEDIA, None);
        assert_eq!(
            issuer.issue_at(&no_code, &request.wire, T0).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            issuer.issue_at(&no_code, &[], T0).await.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let get = Request::builder()
            .uri("/freebird/exchange/alpha")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            router(Arc::new(issuer)).call(get).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(exchange.spend_count(), 0);
    }

    #[tokio::test]
    async fn exchange_refuses_a_held_key_at_the_cutoff_without_spending() {
        use crate::exchange::SourceChanges;
        use freebird_common::privacy_pass::build_authorization_header;
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let issuer = exchange_fixture_at(dir.path(), 2, 1);
        let (_, request) = exchange_request(&issuer);
        let token = source_token(&exchange_source(&issuer), 91);
        let parts = exchange_parts(&build_authorization_header(&token), REQUEST_MEDIA, None);
        let store = issuer.exchange.as_ref().unwrap();
        let held = store.current("alpha", T0 as i64).unwrap().unwrap();
        assert!(store
            .set(
                "alpha",
                &SourceChanges {
                    cutoff: Some(Some(T0 as i64)),
                    ..Default::default()
                }
            )
            .unwrap());
        assert_eq!(
            issuer.issue_at(&parts, &request.wire, T0).await.status(),
            StatusCode::FORBIDDEN
        );
        // A cutoff changed between signature verification and spend must also be obeyed.
        assert_eq!(
            store.spend(&held, &token, 1, T0 as i64).unwrap(),
            Spend::Forbidden
        );
        assert_eq!(store.spend_count(), 0);
        assert!(store
            .set(
                "alpha",
                &SourceChanges {
                    cutoff: Some(Some(T0 as i64 + 1)),
                    ..Default::default()
                }
            )
            .unwrap());
        assert_eq!(
            issuer.issue_at(&parts, &request.wire, T0).await.status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn exchange_and_standing_keep_separate_admission_and_caps() {
        use crate::{app_admission::AppClients, reverse::ReverseDb};
        use freebird_common::privacy_pass::{
            build_authorization_header, build_metadata_authorization_header,
            public_metadata::MetadataToken,
        };

        let _guard = crate::SPAWN_LOCK.read().await;
        let (dir, issuer) = metadata_fixture(false);
        crate::app_admission::initialize(dir.path()).unwrap();
        crate::reverse::initialize(dir.path()).unwrap();
        crate::exchange::initialize(dir.path()).unwrap();
        let clients = Arc::new(AppClients::open(dir.path()).unwrap());
        clients.add("alpha", 1).unwrap().unwrap();
        let reverse = Arc::new(ReverseDb::open(dir.path(), &issuer, T0).unwrap());
        let standing = Standing::new(
            reverse,
            clients.clone(),
            issuer.admission.clone(),
            &issuer.issuer_name,
        );
        let store = Exchange::open(dir.path()).unwrap();
        let public = crate::exchange::tests::secret().public_key().unwrap();
        store
            .add(
                &crate::exchange::tests::settings(1, 1),
                public.to_spki(),
                crate::exchange::Start::first_seen(T0 as i64),
                T0 as i64,
            )
            .unwrap()
            .unwrap();
        let issuer = issuer.with_standing(standing).with_exchange(store);
        let (_, request) = exchange_request(&issuer);
        let auth = build_authorization_header(&source_token(&exchange_source(&issuer), 11));
        let parts = exchange_parts(&auth, REQUEST_MEDIA, None);
        assert_eq!(
            issuer.issue_at(&parts, &request.wire, T0).await.status(),
            StatusCode::OK
        );

        let secret = metadata_secret(false);
        let public = secret.public_key().unwrap();
        let scope = scope_for("alpha");
        let extensions = Extensions::scope(scope.as_bytes()).unwrap();
        let context = issuer.admission.standing_context(scope.as_bytes()).unwrap();
        let challenge =
            TokenChallenge::new_typed(METADATA_TOKEN_TYPE, "issuer.test", &context, "issuer.test")
                .unwrap();
        let mut token = MetadataToken {
            nonce: [11; 32],
            challenge_digest: challenge.digest(),
            token_key_id: public.key_id(),
            authenticator: [0; 256],
        };
        let extension_bytes = extensions.serialize();
        let (blind, state) = public
            .blind(&extension_bytes, &token.token_input())
            .unwrap();
        token.authenticator = public
            .finalize(state, &secret.blind_sign(&extension_bytes, &blind).unwrap())
            .unwrap();
        let auth = build_metadata_authorization_header(&token, &extensions);
        let parts = exchange_parts(&auth, REQUEST_MEDIA, None);
        assert_eq!(
            issuer.issue_at(&parts, &request.wire, T0).await.status(),
            StatusCode::OK
        );
        assert_eq!(
            issuer.issue_at(&parts, &request.wire, T0).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(issuer.exchange.as_ref().unwrap().spend_count(), 1);
        assert_eq!(clients.list(T0 as i64).unwrap()[0].issued, 0);
    }

    #[tokio::test]
    async fn exchange_concurrent_spend_only_signs_once_and_commit_failure_does_not_sign() {
        use freebird_common::privacy_pass::build_authorization_header;

        let _guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let issuer = exchange_fixture_at(dir.path(), 3, 1);
        let auth = build_authorization_header(&source_token(&exchange_source(&issuer), 9));
        let (_, request) = exchange_request(&issuer);
        let parts = exchange_parts(&auth, REQUEST_MEDIA, None);
        let store = issuer.exchange.as_ref().unwrap();
        store.fail_commit(true);
        let response = issuer.issue_at(&parts, &request.wire, T0).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(to_bytes(response.into_body(), 1).await.unwrap().is_empty());
        store.fail_commit(false);
        assert_eq!(store.spend_count(), 0);
        assert_eq!(store.list(T0 as i64).unwrap()[0].used, 0);
        let (first, second) = tokio::join!(
            issuer.issue_at(&parts, &request.wire, T0),
            issuer.issue_at(&parts, &request.wire, T0),
        );
        let statuses = [first.status(), second.status()];
        assert!(statuses.contains(&StatusCode::OK) && statuses.contains(&StatusCode::FORBIDDEN));
        assert_eq!(store.spend_count(), 1);
        assert_eq!(store.list(T0 as i64).unwrap()[0].used, 1);
    }

    #[tokio::test]
    async fn exchange_crash_child() {
        let Some(dir) = std::env::var_os("FREEBIRD_EXCHANGE_CRASH_DIR") else {
            return;
        };
        let dir = Path::new(&dir);
        let admission = Arc::new(
            AdmissionStore::open(dir.join("admission.sqlite"), dir.join("generation")).unwrap(),
        );
        let store = Exchange::open(dir).unwrap();
        store.pause_before_commit(dir.join("exchange-ready"));
        let issuer = open_at(&dir.join("issuer-keys.sqlite"), admission, T0)
            .unwrap()
            .with_exchange(store);
        let auth = fs::read_to_string(dir.join("exchange-auth")).unwrap();
        let wire = fs::read(dir.join("exchange-request")).unwrap();
        let parts = exchange_parts(&auth, REQUEST_MEDIA, None);
        let _ = issuer.issue_at(&parts, &wire, T0).await;
        panic!("exchange returned without reaching the crash checkpoint");
    }

    #[tokio::test]
    async fn exchange_crash_before_commit_rolls_back_spend_and_allows_retry() {
        use freebird_common::privacy_pass::build_authorization_header;
        use std::{
            io::Write,
            os::unix::fs::OpenOptionsExt,
            process::{Child, Command, Stdio},
            time::{Duration, Instant},
        };
        struct KillOnDrop(Child);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let _guard = crate::SPAWN_LOCK.write().await;
        let dir = tempfile::tempdir().unwrap();
        let issuer = exchange_fixture_at(dir.path(), 2, 1);
        let auth = build_authorization_header(&source_token(&exchange_source(&issuer), 10));
        let (public, request) = exchange_request(&issuer);
        drop(issuer);
        for (name, contents) in [
            ("exchange-auth", auth.as_bytes()),
            ("exchange-request", request.wire.as_slice()),
        ] {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.path().join(name))
                .unwrap()
                .write_all(contents)
                .unwrap();
        }
        let mut child = KillOnDrop(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "issuer::tests::exchange_crash_child"])
                .env("FREEBIRD_EXCHANGE_CRASH_DIR", dir.path())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        while !dir.path().join("exchange-ready").exists() {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "child exited before checkpoint"
            );
            assert!(Instant::now() < deadline, "exchange checkpoint timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        let path = dir.path();
        let admission = Arc::new(
            AdmissionStore::open(path.join("admission.sqlite"), path.join("generation")).unwrap(),
        );
        let store = Exchange::open(path).unwrap();
        assert_eq!(store.spend_count(), 0);
        assert_eq!(store.list(T0 as i64).unwrap()[0].used, 0);
        let issuer = open_at(&path.join("issuer-keys.sqlite"), admission, T0)
            .unwrap()
            .with_exchange(store);
        let parts = exchange_parts(&auth, REQUEST_MEDIA, None);
        let response = issuer.issue_at(&parts, &request.wire, T0).await;
        assert_signed(response, &public, request).await;
    }

    /// Checks that every directory entry has token type 2, and returns the decoded public keys
    /// in directory order.
    fn advertised(body: &str) -> Vec<Vec<u8>> {
        advertised_with_times(body)
            .into_iter()
            .map(|(spki, _)| spki)
            .collect()
    }

    /// Returns each key with its `not-before` time. Only the last entry, the selected key,
    /// omits the field.
    fn advertised_with_times(body: &str) -> Vec<(Vec<u8>, Option<u64>)> {
        let document: serde_json::Value = serde_json::from_str(body).unwrap();
        let keys = document["token-keys"].as_array().unwrap();
        keys.iter()
            .enumerate()
            .map(|(index, entry)| {
                assert_eq!(entry["token-type"], 2);
                let selected = index + 1 == keys.len();
                assert_eq!(
                    entry.as_object().unwrap().len(),
                    if selected { 2 } else { 3 }
                );
                (
                    Base64Url::decode_vec(entry["token-key"].as_str().unwrap()).unwrap(),
                    entry.get("not-before").map(|v| v.as_u64().unwrap()),
                )
            })
            .collect()
    }

    #[test]
    fn open_refuses_missing_corrupt_and_below_high_water() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let dir = tempfile::tempdir().unwrap();
        let adm = admission(dir.path());
        let key = dir.path().join("pp-signing.sqlite");
        assert!(open_at(&key, adm.clone(), T0).is_err());
        Issuer::initialize_key(&key).unwrap();
        assert!(Issuer::initialize_key(&key).is_err());
        let corrupt = dir.path().join("corrupt");
        fs::write(&corrupt, b"not a key").unwrap();
        assert!(open_at(&corrupt, adm.clone(), T0).is_err());
        KeyStore::open(&key).unwrap().stage(T0).unwrap();
        let behind = open_at(&key, adm.clone(), T0 - 1)
            .err()
            .expect("open below the high-water mark must refuse");
        assert!(behind.to_string().contains("high-water"), "{behind:#}");
        assert!(open_at(&key, adm, T0).is_ok());
    }

    #[test]
    fn open_refuses_when_no_key_is_active() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let dir = tempfile::tempdir().unwrap();
        let adm = admission(dir.path());
        let key = dir.path().join("pp-signing.sqlite");
        Issuer::initialize_key(&key).unwrap();
        // Set activation to hour 5 so that the store is valid but has no active key before then.
        rusqlite::Connection::open(&key)
            .unwrap()
            .execute(
                "UPDATE keys SET activation_hour=5 WHERE activation_hour=0",
                [],
            )
            .unwrap();
        assert!(open_at(&key, adm.clone(), 0).is_err());
        assert!(open_at(&key, adm, 5 * SECONDS_PER_HOUR).is_ok());
    }

    #[tokio::test]
    async fn no_selected_key_yields_503_without_consuming_invitation() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let adm = admission(dir.path());
        let key = dir.path().join("pp-signing.sqlite");
        Issuer::initialize_key(&key).unwrap();
        rusqlite::Connection::open(&key)
            .unwrap()
            .execute(
                "UPDATE keys SET activation_hour=5 WHERE activation_hour=0",
                [],
            )
            .unwrap();
        let store = KeyStore::open(&key).unwrap();
        let wire = {
            let keys = store.signing_keys(5 * SECONDS_PER_HOUR).unwrap();
            blinded(&keys[0].public, &keys[0].public.key_id()).wire
        };
        // Build the issuer directly with an empty key set to exercise failed selection.
        // `Issuer::open` rejects an empty key set before any request can arrive.
        let empty = Issuer {
            key_store: Arc::new(store),
            metadata_store: None,
            live: Arc::new(LiveKeys::new(Keys {
                blind: Vec::new(),
                metadata: Vec::new(),
                history: Vec::new(),
                records: Vec::new(),
                credit: Vec::new(),
            })),
            latch: AtomicU64::new(0),
            admission: adm.clone(),
            issuer_name: "issuer.test".to_owned(),
            request_url: ISSUER_URL.to_owned(),
            signers: Arc::new(Semaphore::new(SIGNER_CAPACITY)),
            batch_size: 1,
            max_token_lifetime: 0,
            standing: None,
            exchange: None,
            credit_store: None,
            credit: None,
            credit_db: None,
        };
        assert!(empty.directory_at(0).is_err());
        let code = adm.provision(0).unwrap();
        assert_eq!(
            issue_at_with(&empty, wire, &code, 0).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(adm.consume(&code, 0).unwrap(), "503 must not consume");
    }

    #[tokio::test]
    async fn directory_and_requests_follow_the_scheduled_hour() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let adm = admission(dir.path());
        let key = dir.path().join("pp-signing.sqlite");
        let (k0, k1) = two_key_store(&key);

        let early = open_at(&key, adm.clone(), T0).unwrap();
        assert_eq!(early.snapshot().blind.len(), 2);
        let k0_spki = early.snapshot().blind[0].public.to_spki().to_vec();
        let k1_spki = early.snapshot().blind[1].public.to_spki().to_vec();
        // Before `S`, the scheduled key comes first with its future `not-before`, then the
        // selected key without `not-before`. Clients use the selected key.
        assert_eq!(
            advertised_with_times(&early.directory_at(T0).unwrap()),
            vec![(k1_spki.clone(), Some(S)), (k0_spki, None)]
        );
        let code = adm.provision(T0 as i64).unwrap();
        // A request for the wrong key returns HTTP 422 and leaves the invitation usable.
        let wrong = blinded(&early.snapshot().blind[1].public, &k1);
        assert_eq!(
            issue_at_with(&early, wrong.wire, &code, T0).await.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let right = blinded(&early.snapshot().blind[0].public, &k0);
        let response = issue_at_with(&early, right.wire.clone(), &code, T0).await;
        assert_signed(response, &early.snapshot().blind[0].public, right).await;
        drop(early);

        let late = open_at(&key, adm.clone(), S).unwrap();
        // From `S`, the superseded key leaves the directory.
        assert_eq!(
            advertised_with_times(&late.directory_at(S).unwrap()),
            vec![(k1_spki.clone(), None)]
        );
        assert_eq!(
            advertised(&late.directory_at(S + 3599).unwrap()),
            vec![k1_spki]
        );
        let code = adm.provision(S as i64).unwrap();
        let stale = blinded(&late.snapshot().blind[0].public, &k0);
        assert_eq!(
            issue_at_with(&late, stale.wire, &code, S).await.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let fresh = blinded(&late.snapshot().blind[1].public, &k1);
        let response = issue_at_with(&late, fresh.wire.clone(), &code, S).await;
        assert_signed(response, &late.snapshot().blind[1].public, fresh).await;
    }

    #[tokio::test]
    async fn directory_cache_expires_at_next_activation() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let adm = admission(dir.path());
        let key = dir.path().join("pp-signing.sqlite");
        let (old, new) = two_key_store(&key);
        let issuer = open_at(&key, adm, T0).unwrap();
        for (now, max_age, id) in [
            (S - 61, 60, old),
            (S - 60, 60, old),
            (S - 59, 59, old),
            (S - 1, 1, old),
            (S, 60, new),
            (S + 1, 60, new),
        ] {
            let response = issuer.directory_response_at(now);
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers()[header::CACHE_CONTROL],
                format!("public, max-age={max_age}")
            );
            let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
            let body = std::str::from_utf8(&bytes).unwrap();
            let keys = advertised(body);
            // The selected key is always last; before `S` the scheduled key precedes it.
            assert_eq!(keys.len(), if now < S { 2 } else { 1 });
            assert_eq!(PublicKey::from_spki(&keys[0]).unwrap().key_id(), new);
            assert_eq!(
                PublicKey::from_spki(keys.last().unwrap()).unwrap().key_id(),
                id
            );
        }
    }

    #[tokio::test]
    async fn key_history_grows_at_activation_and_never_shrinks() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let adm = admission(dir.path());
        let key = dir.path().join("pp-signing.sqlite");
        let (k0, k1) = two_key_store(&key);
        let issuer = open_at(&key, adm, T0).unwrap();
        let ids = |body: String| -> Vec<[u8; 32]> {
            let value: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(value["issuer-name"], "issuer.test");
            value["keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| {
                    let spki = Base64Url::decode_vec(entry["token-key"].as_str().unwrap()).unwrap();
                    PublicKey::from_spki(&spki).unwrap().key_id()
                })
                .collect()
        };
        // Before `S`, the scheduled key is in the directory but not yet in the history.
        assert_eq!(ids(issuer.key_history_at(T0)), vec![k0]);
        let before: serde_json::Value = serde_json::from_str(&issuer.key_history_at(T0)).unwrap();
        // From `S`, the history grows, keeps its first chain value, and has a new head.
        let after: serde_json::Value = serde_json::from_str(&issuer.key_history_at(S)).unwrap();
        assert_eq!(ids(issuer.key_history_at(S)), vec![k0, k1]);
        assert_eq!(after["keys"][0]["chain"], before["keys"][0]["chain"]);
        assert_eq!(after["head"], after["keys"][1]["chain"]);
        assert_eq!(after["keys"][1]["not-before"], S);
        // A clock step back does not remove a started key.
        assert_eq!(ids(issuer.key_history_at(T0)), vec![k0, k1]);
        let response = issuer.key_history_response_at(S);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, max-age=60"
        );
    }

    #[tokio::test]
    async fn clock_step_back_never_returns_to_an_older_key() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let adm = admission(dir.path());
        let key = dir.path().join("pp-signing.sqlite");
        let (k0, k1) = two_key_store(&key);
        let issuer = open_at(&key, adm.clone(), T0).unwrap();
        let k1_spki = issuer.snapshot().blind[1].public.to_spki().to_vec();
        // Advancing to K1's activation hour keeps K1 selected even if the clock goes back.
        assert_eq!(
            advertised(&issuer.directory_at(S).unwrap()),
            vec![k1_spki.clone()]
        );
        assert_eq!(
            advertised(&issuer.directory_at(S - 1).unwrap()),
            vec![k1_spki.clone()]
        );
        let code = adm.provision((S - 1) as i64).unwrap();
        let stale = blinded(&issuer.snapshot().blind[0].public, &k0);
        assert_eq!(
            issue_at_with(&issuer, stale.wire, &code, S - 1)
                .await
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let fresh = blinded(&issuer.snapshot().blind[1].public, &k1);
        let response = issue_at_with(&issuer, fresh.wire.clone(), &code, S - 1).await;
        assert_signed(response, &issuer.snapshot().blind[1].public, fresh).await;
        assert_eq!(advertised(&issuer.directory_at(T0).unwrap()), vec![k1_spki]);
    }

    #[tokio::test]
    async fn staged_key_is_not_advertised_or_issued_and_preserves_invitation() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, issuer) = fixture();
        let staged_id = issuer.key_store.stage(T0).expect("stage a key");
        let staged_spki = issuer.key_store.spki(staged_id).unwrap();
        let staged = PublicKey::from_spki(&staged_spki).unwrap();
        let code = issuer.admission.provision(unix_seconds_i64()).unwrap();
        let staged_request = blinded(&staged, &staged_id);
        assert_eq!(
            issue(State(issuer.clone()), request(staged_request.wire, &code))
                .await
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let response = directory(State(issuer.clone())).await;
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        assert_eq!(
            advertised(&body),
            vec![issuer.snapshot().blind[0].public.to_spki().to_vec()]
        );
        let active_id = issuer.snapshot().blind[0].public.key_id();
        let active_request = blinded(&issuer.snapshot().blind[0].public, &active_id);
        let response = issue(
            State(issuer.clone()),
            request(active_request.wire.clone(), &code),
        )
        .await;
        assert_signed(response, &issuer.snapshot().blind[0].public, active_request).await;
    }

    fn batch_body(requests: &[&Blinded]) -> Vec<u8> {
        let requests: Vec<TokenRequest> = requests
            .iter()
            .map(|request| TokenRequest::from_bytes(&request.wire).unwrap())
            .collect();
        batch::generic_batch_request(&requests)
    }

    async fn issue_batch(issuer: &Issuer, body: Vec<u8>, code: &str) -> Response {
        let request = Request::builder()
            .method("POST")
            .uri("/private-token/issue")
            .header(header::CONTENT_TYPE, batch::REQUEST_MEDIA_TYPE)
            .header("freebird-admission", code)
            .body(Body::from(body))
            .unwrap();
        let (parts, body) = request.into_parts();
        let bytes = to_bytes(body, issuer.body_limit()).await.unwrap();
        issuer.issue_at(&parts, &bytes, T0).await
    }

    #[tokio::test]
    async fn batches_issue_up_to_the_limit_for_one_admission() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let adm = admission(dir.path());
        let key = dir.path().join("pp-signing.sqlite");
        Issuer::initialize_key(&key).unwrap();
        let issuer = open_at(&key, adm.clone(), T0).unwrap().with_batch_size(4);
        assert_eq!(issuer.body_limit(), 4096);
        let public = PublicKey::from_spki(issuer.snapshot().blind[0].public.to_spki()).unwrap();
        let key_id = public.key_id();
        let requests: Vec<Blinded> = (0..3).map(|_| blinded(&public, &key_id)).collect();
        let code = adm.provision(T0 as i64).unwrap();

        // Too many entries, or nothing issuable, is refused before the code is consumed.
        let five: Vec<Blinded> = (0..5).map(|_| blinded(&public, &key_id)).collect();
        let refs: Vec<&Blinded> = five.iter().collect();
        assert_eq!(
            issue_batch(&issuer, batch_body(&refs), &code)
                .await
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let mut wrong = blinded(&public, &key_id);
        wrong.wire[2] ^= 1;
        assert_eq!(
            issue_batch(&issuer, batch_body(&[&wrong]), &code)
                .await
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            issue_batch(&issuer, vec![0x00], &code).await.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            issue_batch(&issuer, batch_body(&[&requests[0]]), "malformed")
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );

        // A refused entry comes back absent; the others are signed with the selected key.
        let body = batch_body(&[&requests[0], &wrong, &requests[1], &requests[2]]);
        let response = issue_batch(&issuer, body, &code).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            batch::RESPONSE_MEDIA_TYPE
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let bytes = to_bytes(response.into_body(), 8192).await.unwrap();
        let responses = batch::parse_generic_batch_response(&bytes).unwrap();
        assert_eq!(responses.len(), 4);
        assert!(responses[1].is_none());
        let signed = [&responses[0], &responses[2], &responses[3]];
        for (request, response) in requests.into_iter().zip(signed) {
            let signature = public
                .finalize(request.state, &response.as_ref().unwrap().blind_sig)
                .unwrap();
            public.verify(&request.input, &signature).unwrap();
        }
        // The one code bought the whole batch.
        let again = blinded(&public, &key_id);
        assert_eq!(
            issue_batch(&issuer, batch_body(&[&again]), &code)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn batching_is_off_by_default_and_limits_the_body() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, issuer) = fixture();
        let public = PublicKey::from_spki(issuer.snapshot().blind[0].public.to_spki()).unwrap();
        let request = blinded(&public, &public.key_id());
        let code = issuer.admission.provision(T0 as i64).unwrap();
        assert_eq!(
            issue_batch(&issuer, batch_body(&[&request]), &code)
                .await
                .status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        // A batch of 64 needs more than the single-request limit.
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("pp-signing.sqlite");
        Issuer::initialize_key(&key).unwrap();
        let large = open_at(&key, admission(dir.path()), T0)
            .unwrap()
            .with_batch_size(64);
        assert_eq!(large.body_limit(), 8 + 64 * TOKEN_REQUEST_LEN);
    }

    #[tokio::test]
    async fn directory_and_one_use_issuance() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, issuer) = fixture();
        let response = directory(State(issuer.clone())).await;
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/private-token-issuer-directory"
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, max-age=60"
        );
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            document["issuer-request-uri"],
            "https://issuer.test/private-token/issue"
        );
        assert_eq!(document["token-keys"].as_array().unwrap().len(), 1);
        assert_eq!(document["token-keys"][0]["token-type"], 2);
        let encoded = document["token-keys"][0]["token-key"].as_str().unwrap();
        let spki = Base64Url::decode_vec(encoded).unwrap();
        assert_eq!(Base64Url::encode_string(&spki), encoded);
        let key_id = issuer.snapshot().blind[0].public.key_id();
        assert_eq!(token_key_id(&spki), key_id);
        let public = PublicKey::from_spki(&spki).unwrap();
        let input = token_input(&[7; 32], &[8; 32], &key_id);
        let (blinded_msg, state) = public.blind(&input).unwrap();
        let wire = TokenRequest {
            truncated_token_key_id: key_id[31],
            blinded_msg,
        }
        .to_bytes();
        let code = issuer.admission.provision(unix_seconds_i64()).unwrap();
        for length in [0, 258, 260, 4096] {
            assert_eq!(
                issue(State(issuer.clone()), request(vec![0; length], &code))
                    .await
                    .status(),
                StatusCode::UNPROCESSABLE_ENTITY
            );
        }
        let mut wrong_key = wire;
        wrong_key[2] ^= 1;
        assert_eq!(
            issue(State(issuer.clone()), request(wrong_key.to_vec(), &code))
                .await
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            issue(State(issuer.clone()), request(vec![0; 4097], &code))
                .await
                .status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            issue(State(issuer.clone()), request(wire.to_vec(), "malformed"))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        let mut duplicate = request(wire.to_vec(), &code);
        duplicate
            .headers_mut()
            .append("freebird-admission", code.parse().unwrap());
        assert_eq!(
            issue(State(issuer.clone()), duplicate).await.status(),
            StatusCode::BAD_REQUEST
        );
        let mut unsupported = request(wire.to_vec(), &code);
        unsupported
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        assert_eq!(
            issue(State(issuer.clone()), unsupported).await.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        let permit = issuer
            .signers
            .clone()
            .acquire_many_owned(SIGNER_CAPACITY as u32)
            .await
            .unwrap();
        assert_eq!(
            issue(State(issuer.clone()), request(wire.to_vec(), &code))
                .await
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        drop(permit);
        let response = issue(State(issuer.clone()), request(wire.to_vec(), &code)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/private-token-response"
        );
        let signature: [u8; 256] = to_bytes(response.into_body(), 256)
            .await
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let signature = public.finalize(state, &signature).unwrap();
        public.verify(&input, &signature).unwrap();
        assert_eq!(
            issue(State(issuer), request(wire.to_vec(), &code))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    fn history_len(issuer: &Issuer, now: u64) -> usize {
        let document: serde_json::Value =
            serde_json::from_str(&issuer.key_history_at(now)).unwrap();
        document["keys"].as_array().unwrap().len()
    }

    /// A live change moves the directory, the history, and the signing key together, at the
    /// change's own clock: the scheduled key is listed at once, the history grows at its start, and
    /// the old key stops signing then. Refusals match the offline commands' messages and change nothing.
    #[tokio::test]
    async fn live_changes_move_the_directory_history_and_signing_key_at_their_start() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let adm = admission(dir.path());
        let key = dir.path().join("pp-signing.sqlite");
        Issuer::initialize_key(&key).unwrap();
        let issuer = open_at(&key, adm.clone(), T0).unwrap();
        let k0 = issuer.snapshot().blind[0].public.key_id();
        let k0_spki = issuer.snapshot().blind[0].public.to_spki().to_vec();

        let k1 = issuer.live_stage(LiveSeries::Blind, T0).unwrap();
        assert_eq!(
            issuer.live_stage(LiveSeries::Blind, T0),
            Err(LiveError::Refused(STAGE_REFUSED))
        );
        assert_eq!(
            issuer.live_schedule(LiveSeries::Blind, k0, S, T0),
            Err(LiveError::Refused(ACTIVATE_CANDIDATE_MISMATCH))
        );
        assert_eq!(
            issuer.live_retire(LiveSeries::Blind, k0, T0),
            Err(LiveError::Refused(RETIRE_REFUSED))
        );

        issuer.live_schedule(LiveSeries::Blind, k1, S, T0).unwrap();
        let k1_spki = issuer.snapshot().blind[1].public.to_spki().to_vec();
        // The directory lists the scheduled key with its start time at once, and the history
        // lists only the keys that have started by T0.
        assert_eq!(
            advertised_with_times(&issuer.directory_at(T0).unwrap()),
            vec![(k1_spki.clone(), Some(S)), (k0_spki, None)]
        );
        assert_eq!(history_len(&issuer, T0), 1);
        let status = issuer.status_text(T0).unwrap();
        assert!(status.contains(&format!(
            "scheduled {} {S} - -\n",
            key_status::public_id(&k1)
        )));

        // At S the history grows, and the new key signs while the old one is refused.
        assert_eq!(history_len(&issuer, S), 2);
        let code = adm.provision(S as i64).unwrap();
        let stale = blinded(&issuer.snapshot().blind[0].public, &k0);
        assert_eq!(
            issue_at_with(&issuer, stale.wire, &code, S).await.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let fresh = blinded(&issuer.snapshot().blind[1].public, &k1);
        let response = issue_at_with(&issuer, fresh.wire.clone(), &code, S).await;
        assert_signed(response, &issuer.snapshot().blind[1].public, fresh).await;

        // Retirement at S removes the old key's private material, and the store refuses a repeat.
        issuer.live_retire(LiveSeries::Blind, k0, S).unwrap();
        assert_eq!(issuer.snapshot().blind.len(), 1);
        let old = issuer
            .snapshot()
            .records
            .iter()
            .find(|(_, record)| record.key_id == k0)
            .map(|(_, record)| record.has_private)
            .unwrap();
        assert!(!old);
        assert_eq!(history_len(&issuer, S), 2);
        assert_eq!(
            issuer.live_retire(LiveSeries::Blind, k0, S),
            Err(LiveError::Refused(RETIRE_REFUSED))
        );
    }

    /// The metadata series follows the same rules as the type-2 series. Its key is staged from a
    /// fixture, because generating one takes too long for a unit test.
    #[test]
    fn live_metadata_changes_follow_the_same_rules_and_reach_the_history() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (_dir, issuer) = metadata_fixture(false);
        let k0 = issuer.snapshot().metadata[0].public.key_id();
        let k1 = issuer.stage_metadata_fixture(metadata_secret(true), T0);
        assert_eq!(
            issuer.live_stage(LiveSeries::Metadata, T0),
            Err(LiveError::Refused(STAGE_REFUSED))
        );
        issuer
            .live_schedule(LiveSeries::Metadata, k1, S, T0)
            .unwrap();
        let document: serde_json::Value =
            serde_json::from_str(&issuer.directory_at(T0).unwrap()).unwrap();
        let entries = document["token-keys"].as_array().unwrap();
        assert!(entries
            .iter()
            .any(|entry| entry["token-type"] == METADATA_TOKEN_TYPE && entry["not-before"] == S));
        assert_eq!(history_len(&issuer, S), 3);
        issuer.live_retire(LiveSeries::Metadata, k0, S).unwrap();
        assert_eq!(issuer.snapshot().metadata.len(), 1);
        assert_eq!(
            issuer.live_retire(LiveSeries::Metadata, k0, S),
            Err(LiveError::Refused(RETIRE_REFUSED))
        );
    }
}

#[cfg(test)]
mod credit_tests {
    use super::credit_support::{challenge, client, credential, parts};
    use super::*;
    use crate::key_store::CreditKeyStore;
    use freebird_crypto::credit::CreditPublicKey;

    const T0: u64 = 1_000;
    const H: u64 = 10;
    const S: u64 = H * SECONDS_PER_HOUR;
    const DAY: u64 = SECONDS_PER_DAY;
    const ISSUER_URL: &str = "https://issuer.test/private-token/issue";

    fn admission(dir: &Path) -> Arc<AdmissionStore> {
        let db = dir.join("admission.sqlite");
        let generation = dir.join("generation");
        AdmissionStore::initialize(&db, &generation).unwrap();
        Arc::new(AdmissionStore::open(&db, &generation).unwrap())
    }

    /// An Issuer with one type-2 key and a credit series that starts at `T0`. With `scheduled`, a
    /// second credit key is staged and scheduled for `S`. With `credits` off, the Issuer has no
    /// credit series.
    fn fixture(scheduled: bool, credits: bool) -> (tempfile::TempDir, Arc<AdmissionStore>, Issuer) {
        let dir = tempfile::tempdir().unwrap();
        let adm = admission(dir.path());
        let key = dir.path().join("pp-signing.sqlite");
        Issuer::initialize_key(&key).unwrap();
        let credit = dir.path().join("issuer-credit-keys.sqlite");
        CreditKeyStore::initialize_at(&credit, T0).unwrap();
        if scheduled {
            let store = CreditKeyStore::open(&credit).unwrap();
            store.stage(T0).unwrap();
            store.schedule_activation(S, T0).unwrap();
        }
        let issuer = Issuer::open(&key, adm.clone(), "issuer.test", ISSUER_URL, T0).unwrap();
        let issuer = if credits {
            issuer
                .with_credit(&credit, T0, 100, 30, "origin.test")
                .unwrap()
        } else {
            issuer
        };
        (dir, adm, issuer)
    }

    #[tokio::test]
    async fn the_challenge_names_the_epoch_the_origin_and_the_key() {
        let (_dir, adm, issuer) = fixture(false, true);
        let (first, key) = challenge(&issuer, T0).await;
        assert_eq!(first.issuer_name(), "issuer.test");
        assert_eq!(first.origin_info(), "origin.test");
        assert!(first.redemption_context().is_empty());
        assert_eq!(first.credential_context(), adm.credit_context(0).unwrap());
        assert!(CreditPublicKey::from_bytes(&key).is_ok());
        // Within an epoch the challenge is unchanged, and the next epoch gets a new context.
        assert_eq!(challenge(&issuer, T0 + DAY - 1).await.0, first);
        let (next, _) = challenge(&issuer, 30 * DAY).await;
        assert_eq!(next.credential_context(), adm.credit_context(1).unwrap());
        assert_ne!(next.credential_context(), first.credential_context());
        // Recovery rotates the generation, which changes every credit context.
        adm.rotate_generation_for_restore().unwrap();
        let (after, _) = challenge(&issuer, T0).await;
        assert_ne!(after.credential_context(), first.credential_context());
    }

    #[tokio::test]
    async fn a_code_buys_one_credential_worth_the_configured_amount() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let (_dir, adm, issuer) = fixture(false, true);
        let (ch, key) = challenge(&issuer, T0).await;
        let code = adm.provision(T0 as i64).unwrap();
        let c = client(&ch, &key);
        let body = c.body.clone();
        let response = issuer.issue_at(&parts(None, Some(&code)), &body, T0).await;
        let cred = credential(response, c).await;
        assert_eq!(cred.balance().unwrap(), 100);
        // The code is spent by that credential, so a second one needs a second code.
        let again = client(&ch, &key);
        let body = again.body.clone();
        assert_eq!(
            issuer
                .issue_at(&parts(None, Some(&code)), &body, T0)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn malformed_or_mismatched_requests_are_refused_and_keep_the_code() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let (_dir, adm, issuer) = fixture(false, true);
        let (ch, key) = challenge(&issuer, T0).await;
        let code = adm.provision(T0 as i64).unwrap();
        let good = client(&ch, &key).body;
        let mut wrong_key = good.clone();
        wrong_key[2] ^= 1;
        let mut tampered = good.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        let bodies = [
            wrong_key,
            vec![0xE5, 0xAD, good[2], 1, 2, 3],
            tampered,
            vec![0x00, 0x02, good[2], 1],
        ];
        for body in bodies {
            assert_eq!(
                issuer
                    .issue_at(&parts(None, Some(&code)), &body, T0)
                    .await
                    .status(),
                StatusCode::UNPROCESSABLE_ENTITY
            );
        }
        // Every refusal left the code unspent, so a valid request still succeeds.
        let c = client(&ch, &key);
        let body = c.body.clone();
        let response = issuer.issue_at(&parts(None, Some(&code)), &body, T0).await;
        assert_eq!(credential(response, c).await.balance().unwrap(), 100);
    }

    #[tokio::test]
    async fn scoped_codes_cannot_buy_credits_and_stay_unspent() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let (_dir, adm, issuer) = fixture(false, true);
        let (ch, key) = challenge(&issuer, T0).await;
        let scoped = adm.provision_scoped(T0 as i64, b"ballot:1").unwrap();
        let c = client(&ch, &key);
        let body = c.body.clone();
        assert_eq!(
            issuer
                .issue_at(&parts(None, Some(&scoped)), &body, T0)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert!(adm.consume_scoped(&scoped, b"ballot:1", T0 as i64).unwrap());
    }

    #[tokio::test]
    async fn credits_off_refuse_the_challenge_and_the_media_type() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let (_dir, adm, issuer) = fixture(false, false);
        assert_eq!(
            issuer.credit_challenge_at(T0).await.status(),
            StatusCode::NOT_FOUND
        );
        let code = adm.provision(T0 as i64).unwrap();
        let body = [0xE5, 0xAD, 0, 1];
        assert_eq!(
            issuer
                .issue_at(&parts(None, Some(&code)), &body, T0)
                .await
                .status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        assert!(adm.consume(&code, T0 as i64).unwrap());
    }

    #[tokio::test]
    async fn the_directory_lists_credit_keys_after_the_type_two_keys_and_history_omits_them() {
        let (_dir, _adm, issuer) = fixture(true, true);
        let document: serde_json::Value =
            serde_json::from_str(&issuer.directory_at(T0).unwrap()).unwrap();
        let entries = document["token-keys"].as_array().unwrap();
        let credit: Vec<_> = entries
            .iter()
            .filter(|entry| entry["token-type"] == 58797)
            .collect();
        // The scheduled credit key comes first with its start time, then the selected key.
        assert_eq!(credit.len(), 2);
        assert_eq!(credit[0]["not-before"], S);
        assert!(credit[1].get("not-before").is_none());
        let key = Base64Url::decode_vec(credit[1]["token-key"].as_str().unwrap()).unwrap();
        assert!(CreditPublicKey::from_bytes(&key).is_ok());
        // The type-2 series is unchanged and still comes first.
        assert_eq!(entries[0]["token-type"], 2);
        assert_eq!(entries.iter().filter(|e| e["token-type"] == 2).count(), 1);
        // Credit keys are verified privately, so the published history omits them.
        assert!(!issuer
            .key_history_at(T0)
            .contains(&Base64Url::encode_string(&key)));
    }
}
