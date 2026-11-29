//! The experimental RFC 9578 issuer signs with the key whose activation hour is the latest that
//! does not exceed the highest observed hour. The keys loaded at startup stay in memory until restart.
use crate::admission::AdmissionStore;
use crate::app_admission::valid_name;
use crate::app_admission::AppAdmission;
use crate::browser::{self, BrowserOrigin};
use crate::key_history::{self, Entry};
use crate::key_store::{
    select_active, CreditKeyStore, CreditSigningKey, KeyRecord, KeyStore, MetadataKeyStore,
    MetadataSigningKey, SigningKey,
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
    build_challenge_header_with_extensions,
    extensions::Extensions,
    parse_presented_token,
    public_metadata::{ExtendedTokenRequest, METADATA_TOKEN_TYPE},
    TokenRequest, TokenResponse, TOKEN_REQUEST_LEN,
};
use freebird_crypto::credit::{request_context, validate_request, CreditParams, CREDIT_BITS};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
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
pub(crate) struct CreditIssuing {
    pub(crate) params: CreditParams,
    pub(crate) amount: u64,
    pub(crate) epoch_seconds: u64,
    pub(crate) origin_name: String,
}

pub struct Issuer {
    /// Keeps the key store locked while the issuer serves so that offline maintenance cannot change it.
    _key_store: KeyStore,
    /// Stores activated and scheduled private keys in order of activation hour.
    keys: Arc<Vec<SigningKey>>,
    /// The optional type `0xDA7A` key series, also locked while the issuer serves. It shares
    /// the latch with the type-2 series.
    metadata_store: Option<MetadataKeyStore>,
    metadata_keys: Arc<Vec<MetadataSigningKey>>,
    /// Records the highest observed hour so that a clock rollback cannot select an older key.
    latch: AtomicU64,
    pub(crate) admission: Arc<AdmissionStore>,
    pub(crate) issuer_name: String,
    request_url: String,
    pub(crate) signers: Arc<Semaphore>,
    /// Every key with a start time, in start order, including retired keys. The published
    /// history lists the ones that have started.
    history: Vec<Entry>,
    /// The most tokens one admission can buy in a generic batch; 1 turns batching off.
    batch_size: usize,
    max_token_lifetime: u64,
    /// Standing tokens, when enabled. They are checked before the request's admission code.
    standing: Option<Arc<Standing>>,
    /// The credit key series (token type 0xE5AD), when `credit_amount` is set. Its store stays
    /// locked while the issuer serves.
    _credit_store: Option<CreditKeyStore>,
    pub(crate) credit_keys: Arc<Vec<CreditSigningKey>>,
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

    pub(crate) fn reverse_keys(&self, now: u64) -> Result<Vec<(u16, KeyRecord)>> {
        let mut keys: Vec<_> = self
            ._key_store
            .manifest(now)?
            .keys
            .into_iter()
            .map(|key| (2, key))
            .collect();
        if let Some(store) = &self.metadata_store {
            keys.extend(
                store
                    .manifest(now)?
                    .keys
                    .into_iter()
                    .map(|key| (METADATA_TOKEN_TYPE, key)),
            );
        }
        Ok(keys)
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
        request: &CredentialRequest,
        now: u64,
    ) -> std::result::Result<usize, StatusCode> {
        match request {
            CredentialRequest::Blind(requests, _) => {
                let index = self.selected(now).ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
                if requests.iter().any(|request| {
                    request.truncated_token_key_id != self.keys[index].public.key_id()[31]
                }) {
                    return Err(StatusCode::BAD_REQUEST);
                }
                Ok(index)
            }
            CredentialRequest::Metadata(extended) => {
                let index = self
                    .selected_metadata(now)
                    .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
                if extended.request.truncated_token_key_id
                    != self.metadata_keys[index].public.key_id()[31]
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
        request: &CredentialRequest,
        index: usize,
    ) -> std::result::Result<Vec<u8>, StatusCode> {
        match request {
            CredentialRequest::Blind(requests, batch) => {
                let responses: Vec<_> = requests
                    .iter()
                    .map(|request| {
                        self.keys[index]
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
            CredentialRequest::Metadata(extended) => self.metadata_keys[index]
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
        let key_store = KeyStore::open(key_path)?;
        let keys = key_store.signing_keys(now)?;
        // Credit keys are deliberately absent: credit tokens are verified privately by the Issuer,
        // so an offline verifier of the published history could not check them.
        let history = key_history::started(&key_store.manifest(now)?.keys, u64::MAX, 2);
        let hour = now / SECONDS_PER_HOUR;
        let hours: Vec<u64> = keys.iter().map(|k| k.activation_hour).collect();
        ensure!(
            select_active(&hours, hour).is_some(),
            "no active issuer key at this time"
        );
        Ok(Self {
            _key_store: key_store,
            keys: Arc::new(keys),
            metadata_store: None,
            metadata_keys: Arc::new(Vec::new()),
            latch: AtomicU64::new(hour),
            admission,
            issuer_name,
            request_url,
            signers: Arc::new(Semaphore::new(SIGNER_CAPACITY)),
            history,
            batch_size: 1,
            max_token_lifetime: 0,
            standing: None,
            _credit_store: None,
            credit_keys: Arc::new(Vec::new()),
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
        let store = CreditKeyStore::open(path)?;
        let keys = store.signing_keys(now)?;
        let hour = self.latch.load(Ordering::SeqCst);
        let hours: Vec<u64> = keys.iter().map(|key| key.activation_hour).collect();
        ensure!(
            select_active(&hours, hour).is_some(),
            "no active credit issuer key at this time"
        );
        self.credit = Some(CreditIssuing {
            params,
            amount,
            epoch_seconds: epoch_days * SECONDS_PER_DAY,
            origin_name: origin_name.to_owned(),
        });
        self.credit_keys = Arc::new(keys);
        self._credit_store = Some(store);
        Ok(self)
    }

    /// The credit key selected at `now`, with the same latch as the other series.
    pub(crate) fn selected_credit(&self, now: u64) -> Option<usize> {
        let hour = now / SECONDS_PER_HOUR;
        let effective = self.latch.fetch_max(hour, Ordering::SeqCst).max(hour);
        let hours: Vec<u64> = self
            .credit_keys
            .iter()
            .map(|key| key.activation_hour)
            .collect();
        select_active(&hours, effective)
    }

    /// Enables the separate public-metadata key series, keeping its store locked.
    pub fn with_metadata_keys(mut self, path: impl AsRef<Path>, now: u64) -> Result<Self> {
        let store = MetadataKeyStore::open(path)?;
        let keys = store.signing_keys(now)?;
        let hour = self.latch.load(Ordering::SeqCst);
        let hours: Vec<_> = keys.iter().map(|key| key.activation_hour).collect();
        ensure!(
            select_active(&hours, hour).is_some(),
            "no active metadata issuer key at this time"
        );
        self.history = key_history::merge(
            self.history,
            key_history::started(&store.manifest(now)?.keys, u64::MAX, METADATA_TOKEN_TYPE),
        );
        self.metadata_keys = Arc::new(keys);
        self.metadata_store = Some(store);
        Ok(self)
    }

    fn selected_metadata(&self, now: u64) -> Option<usize> {
        let hour = now / SECONDS_PER_HOUR;
        let effective = self.latch.fetch_max(hour, Ordering::SeqCst).max(hour);
        let hours: Vec<_> = self
            .metadata_keys
            .iter()
            .map(|key| key.activation_hour)
            .collect();
        select_active(&hours, effective)
    }

    /// Updates the highest observed hour with `now` if it is later, then returns the index of the selected key.
    fn selected(&self, now: u64) -> Option<usize> {
        let hour = now / SECONDS_PER_HOUR;
        let previous = self.latch.fetch_max(hour, Ordering::SeqCst);
        let effective = previous.max(hour);
        let hours: Vec<u64> = self.keys.iter().map(|k| k.activation_hour).collect();
        select_active(&hours, effective)
    }

    /// Returns the directory body at `now`: every scheduled key, then the key selected at `now`.
    pub fn directory_at(&self, now: u64) -> Result<String> {
        let index = self.selected(now).context("no active issuer key")?;
        Ok(self.directory_for(index, now))
    }

    /// Lists keys in RFC 9578 Section 4 preference order. Scheduled keys come first, latest
    /// activation first, each with `not-before` set to its activation time, so an Origin can
    /// install it before it activates. The selected key comes last without `not-before`, as in
    /// the RFC's example, so a Client uses it now even if the Client's clock is slightly behind.
    /// Superseded keys are omitted. The Issuer still signs only with the selected key.
    fn directory_for(&self, index: usize, now: u64) -> String {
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
        // `keys` is sorted by activation hour, so the keys after `index` are the scheduled ones.
        let mut token_keys: Vec<_> = self.keys[index + 1..]
            .iter()
            .rev()
            .map(|key| entry(key, true))
            .chain(std::iter::once(entry(&self.keys[index], false)))
            .collect();
        if let Some(index) = self.selected_metadata(now) {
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
                self.metadata_keys[index + 1..]
                    .iter()
                    .rev()
                    .map(|key| entry(key, true))
                    .chain(std::iter::once(entry(&self.metadata_keys[index], false))),
            );
        }
        if let Some(index) = self.selected_credit(now) {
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
                self.credit_keys[index + 1..]
                    .iter()
                    .rev()
                    .map(|key| entry(key, true))
                    .chain(std::iter::once(entry(&self.credit_keys[index], false))),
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
        let hour = self
            .latch
            .fetch_max(now / SECONDS_PER_HOUR, Ordering::SeqCst);
        let effective = now.max(hour.saturating_mul(SECONDS_PER_HOUR));
        let started: Vec<Entry> = self
            .history
            .iter()
            .filter(|entry| entry.not_before <= effective)
            .cloned()
            .collect();
        key_history::document(&self.issuer_name, &started)
    }

    /// The cache lifetime for the directory and key history: at most 60 seconds, and never past
    /// the next scheduled activation, when both documents change.
    fn max_age(&self, index: usize, now: u64) -> u64 {
        let next_type_two = self.keys.get(index + 1).map(|key| key.activation_hour);
        let next_metadata = self
            .selected_metadata(now)
            .and_then(|index| self.metadata_keys.get(index + 1))
            .map(|key| key.activation_hour);
        let next_credit = self
            .selected_credit(now)
            .and_then(|index| self.credit_keys.get(index + 1))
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
        let Some(index) = self.selected(now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        (
            [
                (header::CONTENT_TYPE, "application/json".to_owned()),
                (
                    header::CACHE_CONTROL,
                    format!("public, max-age={}", self.max_age(index, now)),
                ),
            ],
            self.key_history_at(now),
        )
            .into_response()
    }

    /// Use the same key selection for the body and cache lifetime so that the cached directory
    /// expires by the next scheduled activation.
    fn directory_response_at(&self, now: u64) -> Response {
        let Some(index) = self.selected(now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let max_age = self.max_age(index, now);
        (
            [
                (
                    header::CONTENT_TYPE,
                    "application/private-token-issuer-directory".to_owned(),
                ),
                (header::CACHE_CONTROL, format!("public, max-age={max_age}")),
            ],
            self.directory_for(index, now),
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
        // A standing token takes the place of an admission code only when no code is sent,
        // so every request that carries `Freebird-Admission` follows the code path below.
        if let Some(standing) = &self.standing {
            if parts.headers.get("freebird-admission").is_none() {
                if let Some(authorization) = sole_authorization(parts) {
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
        let Some(index) = self.selected_metadata(now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        if extended.request.truncated_token_key_id != self.metadata_keys[index].public.key_id()[31]
        {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let keys = self.metadata_keys.clone();
        match self
            .consume_and_sign(parts, now, Some((scope, expires)), move || {
                keys[index]
                    .secret
                    .blind_sign(
                        &extended.extensions.serialize(),
                        &extended.request.blinded_msg,
                    )
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
            })
            .await
        {
            Ok(signature) => (
                [
                    (header::CONTENT_TYPE, "application/private-token-response"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                Body::from(signature.to_vec()),
            )
                .into_response(),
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
        let Some(index) = self.selected(now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        if token_request.truncated_token_key_id != self.keys[index].public.key_id()[31] {
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        }
        match self
            .sign(parts, index, vec![Some(token_request)], now, standing)
            .await
        {
            Ok(mut signatures) => match signatures.pop().flatten() {
                Some(signature) => (
                    [
                        (header::CONTENT_TYPE, "application/private-token-response"),
                        (header::CACHE_CONTROL, "no-store"),
                    ],
                    Body::from(signature.to_vec()),
                )
                    .into_response(),
                None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            },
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
        let Some(index) = self.selected(now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let selected = self.keys[index].public.key_id()[31];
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
        match self.sign(parts, index, requests, now, standing).await {
            Ok(signatures) => {
                let responses: Vec<Option<TokenResponse>> = signatures
                    .into_iter()
                    .map(|signature| signature.map(|blind_sig| TokenResponse { blind_sig }))
                    .collect();
                (
                    [
                        (header::CONTENT_TYPE, batch::RESPONSE_MEDIA_TYPE),
                        (header::CACHE_CONTROL, "no-store"),
                    ],
                    Body::from(batch::generic_batch_response(&responses)),
                )
                    .into_response()
            }
            Err(status) => status.into_response(),
        }
    }

    /// The challenge for the current credit epoch and credit key. It is a 401 with no price,
    /// because the spend endpoint prices each request. Credits that are off get 404.
    async fn credit_challenge_at(&self, now: u64) -> Response {
        let Some(credit) = self.credit.as_ref() else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let Some(index) = self.selected_credit(now) else {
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
            self.credit_keys[index].public.to_bytes(),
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
        let Some(credit) = self.credit.as_ref() else {
            return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
        };
        let request = match CreditTokenRequest::from_bytes(bytes) {
            Ok(request) => request,
            Err(_) => return StatusCode::UNPROCESSABLE_ENTITY.into_response(),
        };
        let Some(index) = self.selected_credit(now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let key_id = self.credit_keys[index].public.key_id();
        if request.truncated_issuer_key_id != truncated_credit_key_id(&key_id) {
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        }
        let checked = (credit.params.clone(), request.encoded_request.clone());
        match tokio::task::spawn_blocking(move || validate_request(&checked.0, &checked.1)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return StatusCode::UNPROCESSABLE_ENTITY.into_response(),
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
        let epoch = now / credit.epoch_seconds;
        let admission = self.admission.clone();
        let context =
            match tokio::task::spawn_blocking(move || admission.credit_context(epoch)).await {
                Ok(Ok(context)) => context,
                _ => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
            };
        let Ok(ctx) = request_context(&self.issuer_name, &credit.origin_name, &context, &key_id)
        else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let keys = self.credit_keys.clone();
        let params = credit.params.clone();
        let amount = credit.amount;
        let encoded = request.encoded_request;
        let sign = move || {
            keys[index]
                .secret
                .issue(&params, &encoded, amount, &ctx)
                .map(|encoded_response| CreditTokenResponse { encoded_response })
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
        };
        let signed = match standing {
            None => self.consume_and_sign(parts, now, None, sign).await,
            Some(spend) => self.spend_and_sign(spend, now, sign).await,
        };
        match signed {
            Ok(response) => (
                [
                    (header::CONTENT_TYPE, CREDIT_RESPONSE_MEDIA),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                Body::from(response.to_bytes()),
            )
                .into_response(),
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
        let Some(index) = self.selected_metadata(now) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let spki = self.metadata_keys[index].public.to_spki().to_vec();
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
    async fn sign(
        &self,
        parts: &Parts,
        index: usize,
        requests: Vec<Option<TokenRequest>>,
        now: u64,
        standing: Option<StandingSpend>,
    ) -> std::result::Result<Vec<Option<[u8; 256]>>, StatusCode> {
        let keys = self.keys.clone();
        let sign = move || {
            requests
                .into_iter()
                .map(|request| {
                    request
                        .map(|request| keys[index].secret.blind_sign(&request.blinded_msg))
                        .transpose()
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
                })
                .collect()
        };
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

pub fn router(issuer: Arc<Issuer>) -> Router {
    Router::new()
        .route(
            "/.well-known/private-token-issuer-directory",
            get(directory),
        )
        .route("/private-token/issue", post(issue))
        .route("/freebird/key-history", get(key_history))
        .route("/freebird/standing/:name", get(standing_challenge))
        .route("/freebird/credit/challenge", get(credit_challenge))
        .route("/freebird/credit/refund", post(crate::credit_spend::refund))
        .with_state(issuer)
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

/// Adds the optional puzzle routes and the optional browser CORS layer. The two are independent:
/// a browser page can use invitations or app admission without the puzzle, and the puzzle can
/// serve same-origin or non-browser clients without CORS. Issuance and admission checks are unchanged.
pub fn router_with(
    issuer: Arc<Issuer>,
    pow: Option<Arc<Pow>>,
    browser: Option<BrowserOrigin>,
) -> Router {
    let router = match pow {
        Some(pow) => router(issuer).merge(crate::pow::router(pow)),
        None => router(issuer),
    };
    match browser {
        Some(origin) => router.route_layer(middleware::from_fn_with_state(origin, browser::cors)),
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
    let bytes = match to_bytes(body, issuer.body_limit()).await {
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
        let public = &issuer.metadata_keys[0].public;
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
        let public = &issuer.metadata_keys[0].public;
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
        let ordinary = blinded(&issuer.keys[0].public, &issuer.keys[0].public.key_id());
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
        let (extended, _, _) = metadata_blinded(&issuer.metadata_keys[0].public, b"ballot:1");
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
        assert_eq!(issuer.max_age(0, just_before), 10);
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
        assert_eq!(issuer.selected_metadata(T0), Some(1));
        assert_eq!(issuer.selected(T0), Some(1));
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
            _key_store: store,
            keys: Arc::new(Vec::new()),
            metadata_store: None,
            metadata_keys: Arc::new(Vec::new()),
            latch: AtomicU64::new(0),
            admission: adm.clone(),
            issuer_name: "issuer.test".to_owned(),
            request_url: ISSUER_URL.to_owned(),
            signers: Arc::new(Semaphore::new(SIGNER_CAPACITY)),
            history: Vec::new(),
            batch_size: 1,
            max_token_lifetime: 0,
            standing: None,
            _credit_store: None,
            credit_keys: Arc::new(Vec::new()),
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
        assert_eq!(early.keys.len(), 2);
        let k0_spki = early.keys[0].public.to_spki().to_vec();
        let k1_spki = early.keys[1].public.to_spki().to_vec();
        // Before `S`, the scheduled key comes first with its future `not-before`, then the
        // selected key without `not-before`. Clients use the selected key.
        assert_eq!(
            advertised_with_times(&early.directory_at(T0).unwrap()),
            vec![(k1_spki.clone(), Some(S)), (k0_spki, None)]
        );
        let code = adm.provision(T0 as i64).unwrap();
        // A request for the wrong key returns HTTP 422 and leaves the invitation usable.
        let wrong = blinded(&early.keys[1].public, &k1);
        assert_eq!(
            issue_at_with(&early, wrong.wire, &code, T0).await.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let right = blinded(&early.keys[0].public, &k0);
        let response = issue_at_with(&early, right.wire.clone(), &code, T0).await;
        assert_signed(response, &early.keys[0].public, right).await;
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
        let stale = blinded(&late.keys[0].public, &k0);
        assert_eq!(
            issue_at_with(&late, stale.wire, &code, S).await.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let fresh = blinded(&late.keys[1].public, &k1);
        let response = issue_at_with(&late, fresh.wire.clone(), &code, S).await;
        assert_signed(response, &late.keys[1].public, fresh).await;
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
        let k1_spki = issuer.keys[1].public.to_spki().to_vec();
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
        let stale = blinded(&issuer.keys[0].public, &k0);
        assert_eq!(
            issue_at_with(&issuer, stale.wire, &code, S - 1)
                .await
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let fresh = blinded(&issuer.keys[1].public, &k1);
        let response = issue_at_with(&issuer, fresh.wire.clone(), &code, S - 1).await;
        assert_signed(response, &issuer.keys[1].public, fresh).await;
        assert_eq!(advertised(&issuer.directory_at(T0).unwrap()), vec![k1_spki]);
    }

    #[tokio::test]
    async fn staged_key_is_not_advertised_or_issued_and_preserves_invitation() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (_dir, issuer) = fixture();
        let staged_id = issuer._key_store.stage(T0).expect("stage a key");
        let staged_spki = issuer._key_store.spki(staged_id).unwrap();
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
            vec![issuer.keys[0].public.to_spki().to_vec()]
        );
        let active_id = issuer.keys[0].public.key_id();
        let active_request = blinded(&issuer.keys[0].public, &active_id);
        let response = issue(
            State(issuer.clone()),
            request(active_request.wire.clone(), &code),
        )
        .await;
        assert_signed(response, &issuer.keys[0].public, active_request).await;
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
        let public = PublicKey::from_spki(issuer.keys[0].public.to_spki()).unwrap();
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
        let public = PublicKey::from_spki(issuer.keys[0].public.to_spki()).unwrap();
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
        let key_id = issuer.keys[0].public.key_id();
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
