//! The Origin follows its Issuer's directory (RFC 9578 Section 4), so that an operator rotates
//! keys on the Issuer alone. Each announced key is installed before it starts, and each
//! superseded key is retired once its last tokens have expired, without restarting the Origin.
//!
//! The directory is trusted as far as its transport: loopback HTTP on one host, or HTTPS to
//! the Issuer's own name. Whoever can serve that directory can add a key that this Origin
//! accepts, which is the same trust that Clients already place in it. To limit a brief
//! takeover, a key is installed automatically only if its start time is a whole hour at least
//! the configured notice away and later than every key here, and only when no other key is
//! pending. Every change and every refusal is logged. A failed fetch or a malformed directory
//! changes nothing.
use crate::{
    fsutil::hex,
    origin::{Origin, OriginKeyState, OriginStatus},
};
use anyhow::{bail, ensure, Context, Result};
use base64ct::{Base64Url, Encoding};
use freebird_crypto::privacy_pass::PublicKey;
use freebird_crypto::public_metadata::MetadataPublicKey;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(crate) const HOUR: u64 = 3600;
/// Tokens for a superseded key are accepted for 300 seconds after its successor starts. The
/// Origin then waits 120 more seconds before it may retire the key.
pub(crate) const RETIRE_AFTER: u64 = 300 + 120;
/// The interval between directory checks. The first check runs at startup.
pub const POLL: Duration = Duration::from_secs(300);
/// After a failed check, retry after 15 s, then 30 s, 60 s, and so on up to `POLL`, so that an
/// Origin that starts just before its Issuer catches up quickly.
pub(crate) const FIRST_RETRY: Duration = Duration::from_secs(15);
const TIMEOUT: Duration = Duration::from_secs(10);
const BODY_LIMIT: usize = 64 * 1024;
const MAX_ENTRIES: usize = 16;
/// Each series makes at most this many changes per check, such as retirement then installation.
const MAX_STEPS: usize = 3;
const MEDIA_TYPE: &str = "application/private-token-issuer-directory";

pub(crate) fn announcement_timing(at: u64, now: u64, notice: u64) -> (bool, bool) {
    (at.is_multiple_of(HOUR), at < now.saturating_add(notice))
}

/// One supported key from the Issuer's directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announced {
    pub token_type: u16,
    pub key_id: [u8; 32],
    pub spki: Vec<u8>,
    /// The key's start time in Unix seconds. The Issuer's current key has none.
    pub not_before: Option<u64>,
}

/// Parses a directory strictly. Entries of other token types are skipped; any malformed
/// supported entry, repeated key, or `issuer-request-uri` for another Issuer rejects the document.
pub fn parse_directory(body: &[u8], issuer_name: &str) -> Result<Vec<Announced>> {
    let document: serde_json::Value =
        serde_json::from_slice(body).context("directory is not JSON")?;
    let uri = document
        .get("issuer-request-uri")
        .and_then(|value| value.as_str())
        .context("directory has no issuer-request-uri")?;
    match uri.strip_prefix("https://") {
        Some(rest) => ensure!(
            rest.split('/').next() == Some(issuer_name),
            "directory names a different Issuer"
        ),
        None => ensure!(
            uri.starts_with('/') && !uri.starts_with("//"),
            "issuer-request-uri must be an https URL or a relative path"
        ),
    }
    let entries = document
        .get("token-keys")
        .and_then(|value| value.as_array())
        .context("directory has no token-keys")?;
    ensure!(
        !entries.is_empty() && entries.len() <= MAX_ENTRIES,
        "directory has an unexpected number of token keys"
    );
    let mut announced: Vec<Announced> = Vec::new();
    for entry in entries {
        let entry = entry.as_object().context("token key is not an object")?;
        let token_type = match entry.get("token-type").and_then(|value| value.as_u64()) {
            Some(2) => 2,
            Some(55930) => 55930,
            Some(_) => continue,
            None => bail!("token key has no numeric token-type"),
        };
        let encoded = entry
            .get("token-key")
            .and_then(|value| value.as_str())
            .context("token key has no token-key")?;
        let spki = Base64Url::decode_vec(encoded).context("token-key is not base64url")?;
        ensure!(
            Base64Url::encode_string(&spki) == encoded,
            "token-key is not canonical padded base64url"
        );
        let key_id = if token_type == 2 {
            let key =
                PublicKey::from_spki(&spki).context("token-key is not a type-2 public key")?;
            ensure!(
                key.to_spki() == spki.as_slice(),
                "token-key is not canonical SPKI"
            );
            key.key_id()
        } else {
            let key = MetadataPublicKey::from_spki(&spki)
                .context("token-key is not a metadata public key")?;
            ensure!(
                key.to_spki() == spki.as_slice(),
                "token-key is not canonical SPKI"
            );
            key.key_id()
        };
        let not_before = match entry.get("not-before") {
            None => None,
            Some(value) => Some(
                value
                    .as_u64()
                    .context("not-before must be a non-negative whole number")?,
            ),
        };
        ensure!(
            announced.iter().all(|other| other.key_id != key_id),
            "directory repeats a token key"
        );
        announced.push(Announced {
            token_type,
            key_id,
            spki,
            not_before,
        });
    }
    ensure!(
        !announced.is_empty(),
        "directory has no supported token key"
    );
    Ok(announced)
}

/// The one change that a check makes next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Retire a superseded key whose last tokens have expired.
    Retire([u8; 32]),
    /// Install an announced key, or move an installed key that has not started, to start at `at`.
    Install {
        key_id: [u8; 32],
        spki: Vec<u8>,
        at: u64,
    },
    Idle,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub step: Step,
    /// Conditions that need an operator, in plain language for the log.
    pub notices: Vec<String>,
}

/// Decides the next change from the directory and this Origin's committed schedule.
/// `notice` is the minimum number of seconds between first sight of a key and its start.
pub fn plan(announced: &[Announced], status: &OriginStatus, notice: u64) -> Plan {
    plan_typed(announced, status, notice, 2)
}

/// Plan one series independently; an empty series requires explicit bootstrapping.
pub fn plan_typed(
    announced: &[Announced],
    status: &OriginStatus,
    notice: u64,
    token_type: u16,
) -> Plan {
    let announced: Vec<_> = announced
        .iter()
        .filter(|key| key.token_type == token_type)
        .cloned()
        .collect();
    let status = OriginStatus {
        max_token_lifetime: status.max_token_lifetime,
        now: status.now,
        high_water: status.high_water,
        keys: status
            .keys
            .iter()
            .filter(|key| key.token_type == token_type)
            .cloned()
            .collect(),
    };
    let now = status.now;
    let mut notices = Vec::new();
    let idle = |notices| Plan {
        step: Step::Idle,
        notices,
    };
    if status.keys.is_empty() {
        return idle(vec![format!("token type {token_type} series has no keys; set public_metadata before running setup; continuing to follow the other series")]);
    }
    // Retire first, because a new key can be installed only after the old one is retired.
    for key in &status.keys {
        if key.state == OriginKeyState::Verifying
            && key
                .acceptance_deadline
                .and_then(|end| end.checked_add(RETIRE_AFTER - 300))
                .is_some_and(|due| now >= due)
        {
            return Plan {
                step: Step::Retire(key.key_id),
                notices,
            };
        }
    }
    let known = |id: &[u8; 32]| status.keys.iter().find(|key| key.key_id == *id);
    // Clients use the first key whose start time has passed, so this Origin must have it.
    if let Some(current) = announced
        .iter()
        .find(|key| key.not_before.is_none_or(|at| at <= now))
    {
        match known(&current.key_id) {
            Some(key) if key.state != OriginKeyState::Retired => {}
            Some(_) => notices.push(format!(
                "the Issuer's current key {} is retired at this Origin; tokens will fail",
                hex(&current.key_id)
            )),
            None => notices.push(format!(
                "the Issuer's current key {} is not installed at this Origin; tokens will fail until an operator installs it",
                hex(&current.key_id)
            )),
        }
    }
    let Some(next) = announced
        .iter()
        .filter(|key| key.not_before.is_some_and(|at| at > now))
        .min_by_key(|key| key.not_before)
    else {
        return idle(notices);
    };
    let at = next.not_before.unwrap_or_default();
    let id = hex(&next.key_id);
    let (whole_hour, soon) = announcement_timing(at, now, notice);
    if !whole_hour {
        notices.push(format!(
            "announced key {id} starts at {at}, which is not a whole hour; not installed"
        ));
        return idle(notices);
    }
    let install = |notices| Plan {
        step: Step::Install {
            key_id: next.key_id,
            spki: next.spki.clone(),
            at,
        },
        notices,
    };
    match known(&next.key_id) {
        Some(key) if key.state == OriginKeyState::Retired => {
            notices.push(format!(
                "announced key {id} was retired at this Origin and cannot return"
            ));
            idle(notices)
        }
        Some(key) if key.state == OriginKeyState::Installed => {
            if key.activation_hour.saturating_mul(HOUR) == at {
                idle(notices)
            } else if soon {
                notices.push(format!(
                    "the Issuer moved key {id} to start at {at}, less than the minimum notice away; it stays at {}",
                    key.activation_hour.saturating_mul(HOUR)
                ));
                idle(notices)
            } else {
                install(notices)
            }
        }
        Some(_) => {
            notices.push(format!(
                "announced key {id} already started at this Origin, but the Issuer starts it at {at}"
            ));
            idle(notices)
        }
        None if soon => {
            notices.push(format!(
                "announced key {id} starts at {at}, less than the minimum notice away; install it by hand if you expected it"
            ));
            idle(notices)
        }
        None if status
            .keys
            .iter()
            .any(|key| key.state == OriginKeyState::Installed) =>
        {
            notices.push(format!(
                "announced key {id} waits because another key is already pending at this Origin"
            ));
            idle(notices)
        }
        // The superseded key is retired once its tokens expire. Then the next check installs.
        None if status
            .keys
            .iter()
            .any(|key| key.state == OriginKeyState::Verifying) =>
        {
            idle(notices)
        }
        None => install(notices),
    }
}

fn now_seconds() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

/// Fetches the Issuer's directory and applies the plan to a running Origin.
pub struct Follower {
    client: reqwest::Client,
    url: String,
    issuer_name: String,
    notice: u64,
    last_report: Vec<String>,
}

impl Follower {
    /// `ca_pem` replaces the built-in Web PKI roots with one private certificate authority.
    /// `address` connects to that IP instead of looking up the Issuer's host; TLS still checks
    /// the certificate against the Issuer's name.
    pub fn new(
        url: &str,
        issuer_name: &str,
        notice: u64,
        ca_pem: Option<&[u8]>,
        address: Option<IpAddr>,
    ) -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(TIMEOUT)
            .https_only(url.starts_with("https://"));
        if let Some(ip) = address {
            let host = issuer_name.split(':').next().unwrap_or(issuer_name);
            // The client takes the port from the URL and ignores this one.
            builder = builder.resolve(host, SocketAddr::new(ip, 0));
        }
        if let Some(pem) = ca_pem {
            builder = builder.tls_built_in_root_certs(false).add_root_certificate(
                reqwest::Certificate::from_pem(pem).context("invalid CA certificate")?,
            );
        }
        Ok(Self {
            client: builder.build().context("cannot build directory client")?,
            url: url.to_owned(),
            issuer_name: issuer_name.to_owned(),
            notice,
            last_report: Vec::new(),
        })
    }

    /// Fetches the directory body with the RFC media type and a size limit.
    pub async fn fetch(&self) -> Result<Vec<u8>> {
        let mut response = self
            .client
            .get(&self.url)
            .header(reqwest::header::ACCEPT, MEDIA_TYPE)
            .send()
            .await
            .context("cannot reach the Issuer directory")?;
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "the Issuer directory returned HTTP {}",
            response.status().as_u16()
        );
        let media = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(|value| {
                value
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            });
        ensure!(
            media.as_deref() == Some(MEDIA_TYPE),
            "the Issuer directory has the wrong media type"
        );
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .context("cannot read the Issuer directory")?
        {
            ensure!(
                body.len() + chunk.len() <= BODY_LIMIT,
                "the Issuer directory is too large"
            );
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// Uses the directory's transport and authority, not its path or query.
    pub(crate) async fn fetch_history(&self) -> Result<Vec<u8>> {
        self.fetch_document(crate::key_history::PATH, BODY_LIMIT)
            .await
    }

    pub(crate) async fn fetch_exchange_sources(&self) -> Result<Vec<u8>> {
        // Trust lists contain full snapshots, not one record per key.
        self.fetch_document(crate::exchange::trust::PATH, 4 * 1024 * 1024)
            .await
    }

    async fn fetch_document(&self, path: &str, limit: usize) -> Result<Vec<u8>> {
        let url = reqwest::Url::parse(&self.url)?.join(path)?;
        let mut response = self.client.get(url).send().await?;
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "issuer document unavailable"
        );
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                body.len() + chunk.len() <= limit,
                "issuer document too large"
            );
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// Runs one check: fetch, then plan and apply up to `MAX_STEPS` changes per series. Returns the
    /// log lines for changes made and the notices that remain.
    pub async fn check(&self, origin: &Arc<Origin>) -> Result<(Vec<String>, Vec<String>)> {
        let body = self.fetch().await?;
        let announced = parse_directory(&body, &self.issuer_name)?;
        let mut changes = Vec::new();
        let mut notices = Vec::new();
        let types: &[u16] = if origin.public_metadata_enabled() {
            &[2, 55930]
        } else {
            &[2]
        };
        for &token_type in types {
            for _ in 0..MAX_STEPS {
                let live = origin.clone();
                let status = tokio::task::spawn_blocking(move || live.status_live(now_seconds()?))
                    .await
                    .context("key status task failed")??;
                let plan = plan_typed(&announced, &status, self.notice, token_type);
                let live = origin.clone();
                match plan.step {
                    Step::Idle => {
                        notices.extend(plan.notices);
                        break;
                    }
                    Step::Retire(key_id) => {
                        tokio::task::spawn_blocking(move || {
                            live.retire_key_typed_live(token_type, key_id)
                        })
                        .await
                        .context("retirement task failed")?
                        .with_context(|| format!("retiring key {} failed", hex(&key_id)))?;
                        changes.push(format!("retired superseded key {}", hex(&key_id)));
                    }
                    Step::Install { key_id, spki, at } => {
                        tokio::task::spawn_blocking(move || {
                            live.install_key_typed_live(token_type, &spki, key_id, at)
                        })
                        .await
                        .context("installation task failed")?
                        .with_context(|| format!("installing key {} failed", hex(&key_id)))?;
                        changes.push(format!(
                            "installed key {} announced by the Issuer to start at {at}",
                            hex(&key_id)
                        ));
                    }
                }
            }
        }
        Ok((changes, notices))
    }

    /// Checks at startup and then every `POLL`, sooner after a failure. Changes are always
    /// logged; a notice or an error is logged when it differs from the previous check, to keep
    /// the journal readable.
    pub async fn run(mut self, origin: Arc<Origin>) {
        let mut retry = FIRST_RETRY;
        loop {
            let (report, delay) = match self.check(&origin).await {
                Ok((changes, notices)) => {
                    for change in changes {
                        eprintln!("key follower: {change}");
                    }
                    retry = FIRST_RETRY;
                    (notices, POLL)
                }
                Err(error) => {
                    let delay = retry;
                    retry = (retry * 2).min(POLL);
                    (vec![format!("directory check failed: {error:#}")], delay)
                }
            };
            if report != self.last_report {
                for line in &report {
                    eprintln!("key follower: {line}");
                }
                self.last_report = report;
            }
            tokio::time::sleep(delay).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::origin::OriginKeyRecord;
    use freebird_crypto::privacy_pass::SecretKey;

    const S: u64 = 500_000 * HOUR;

    fn key() -> PublicKey {
        SecretKey::generate().unwrap().public_key().unwrap()
    }

    fn entry(key: &PublicKey, not_before: Option<u64>) -> serde_json::Value {
        let mut entry = serde_json::json!({
            "token-type": 2,
            "token-key": Base64Url::encode_string(key.to_spki()),
        });
        if let Some(at) = not_before {
            entry["not-before"] = at.into();
        }
        entry
    }

    fn directory(entries: Vec<serde_json::Value>) -> Vec<u8> {
        serde_json::json!({
            "issuer-request-uri": "https://issuer.test/private-token/issue",
            "token-keys": entries,
        })
        .to_string()
        .into_bytes()
    }

    fn announced(key: &PublicKey, not_before: Option<u64>) -> Announced {
        Announced {
            token_type: 2,
            key_id: key.key_id(),
            spki: key.to_spki().to_vec(),
            not_before,
        }
    }

    fn record(
        key: &PublicKey,
        hour: u64,
        state: OriginKeyState,
        end: Option<u64>,
    ) -> OriginKeyRecord {
        OriginKeyRecord {
            token_type: 2,
            key_id: key.key_id(),
            spki: key.to_spki().to_vec(),
            activation_hour: hour,
            state,
            issuance_end: end,
            acceptance_deadline: end.map(|e| e + 300),
        }
    }

    fn status(now: u64, keys: Vec<OriginKeyRecord>) -> OriginStatus {
        OriginStatus {
            max_token_lifetime: 0,
            now,
            high_water: 0,
            keys,
        }
    }

    fn metadata_public(second: bool) -> MetadataPublicKey {
        let der: &[u8] = if second {
            include_bytes!(
                "../../common/test-fixtures/privacy-pass/freebird-test-metadata-key-1.pk8"
            )
        } else {
            include_bytes!(
                "../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-test-key.pk8"
            )
        };
        freebird_crypto::public_metadata::MetadataSecretKey::from_pkcs8(der)
            .unwrap()
            .public_key()
            .unwrap()
    }

    fn metadata_entry(key: &MetadataPublicKey, at: Option<u64>) -> serde_json::Value {
        let mut entry = serde_json::json!({
            "token-type": 55930,
            "token-key": Base64Url::encode_string(key.to_spki()),
        });
        if let Some(at) = at {
            entry["not-before"] = at.into();
        }
        entry
    }

    #[test]
    fn fetch_ahead_metadata_retirement_waits_for_stored_lifetime() {
        let (old, current) = (key(), key());
        let lifetime = 48 * HOUR;
        let mut old = record(&old, 0, OriginKeyState::Verifying, Some(S));
        old.token_type = 55930;
        old.acceptance_deadline = Some(S + lifetime + 300);
        let id = old.key_id;
        let mut current = record(&current, S / HOUR, OriginKeyState::Advertising, None);
        current.token_type = 55930;
        let mut status = status(S + 420, vec![old, current]);
        status.max_token_lifetime = lifetime;
        assert_eq!(plan_typed(&[], &status, HOUR, 55930).step, Step::Idle);
        status.now = S + lifetime + 419;
        assert_eq!(plan_typed(&[], &status, HOUR, 55930).step, Step::Idle);
        status.now += 1;
        assert_eq!(plan_typed(&[], &status, HOUR, 55930).step, Step::Retire(id));
    }

    #[test]
    fn typed_directories_validate_both_series_and_global_duplicates() {
        let ordinary = key();
        let metadata = metadata_public(false);
        let body = directory(vec![
            entry(&ordinary, None),
            metadata_entry(&metadata, None),
            serde_json::json!({"token-type": 99}),
        ]);
        let keys = parse_directory(&body, "issuer.test").unwrap();
        assert_eq!(
            keys.iter().map(|key| key.token_type).collect::<Vec<_>>(),
            vec![2, 55930]
        );
        let mut malformed = metadata_entry(&metadata, None);
        malformed["token-key"] = Base64Url::encode_string(&[0]).into();
        assert!(parse_directory(
            &directory(vec![entry(&ordinary, None), malformed]),
            "issuer.test"
        )
        .is_err());
        let mut noncanonical = metadata.to_spki().to_vec();
        noncanonical.push(0);
        let mut malformed = metadata_entry(&metadata, None);
        malformed["token-key"] = Base64Url::encode_string(&noncanonical).into();
        assert!(parse_directory(
            &directory(vec![entry(&ordinary, None), malformed]),
            "issuer.test"
        )
        .is_err());
        let mut duplicate = metadata_entry(&metadata, None);
        duplicate["token-type"] = 2.into();
        assert!(parse_directory(
            &directory(vec![duplicate, metadata_entry(&metadata, None)]),
            "issuer.test"
        )
        .is_err());
    }

    #[test]
    fn typed_plans_are_independent_and_never_bootstrap_active_metadata() {
        use OriginKeyState::*;
        let (ordinary, metadata, next_ordinary, next_metadata, pending) =
            (key(), key(), key(), key(), key());
        let now = S - 2 * HOUR;
        let mut metadata_record = record(&metadata, 0, Advertising, None);
        metadata_record.token_type = 55930;
        let mut metadata_next = announced(&next_metadata, Some(S));
        metadata_next.token_type = 55930;
        let announcements = vec![announced(&next_ordinary, Some(S)), metadata_next.clone()];
        let status = status(
            now,
            vec![
                record(&ordinary, 0, Advertising, None),
                record(&pending, S / HOUR - 1, Installed, None),
                metadata_record.clone(),
            ],
        );
        assert_eq!(plan(&announcements, &status, HOUR).step, Step::Idle);
        assert!(
            matches!(plan_typed(&announcements, &status, HOUR, 55930).step, Step::Install { key_id, .. } if key_id == next_metadata.key_id())
        );
        let mut status = status;
        status.keys[1].token_type = 55930;
        assert!(
            matches!(plan(&announcements, &status, HOUR).step, Step::Install { key_id, .. } if key_id == next_ordinary.key_id())
        );
        assert_eq!(
            plan_typed(&announcements, &status, HOUR, 55930).step,
            Step::Idle
        );
        status.keys.retain(|key| key.key_id != pending.key_id());
        for at in [None, Some(now - HOUR)] {
            metadata_next.not_before = at;
            let plan = plan_typed(&[metadata_next.clone()], &status, HOUR, 55930);
            assert_eq!(plan.step, Step::Idle);
            assert!(plan
                .notices
                .iter()
                .any(|line| line.contains("not installed")));
        }
        status.keys.retain(|key| key.token_type == 2);
        let empty = plan_typed(&announcements, &status, HOUR, 55930);
        assert_eq!(empty.step, Step::Idle);
        assert!(empty.notices[0].contains("set public_metadata before running setup"));
    }

    #[tokio::test]
    async fn metadata_following_is_opt_in_and_live_apply_installs_and_retires() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let (db, context) = (dir.path().join("origin.sqlite"), dir.path().join("context"));
        let ordinary = key();
        let first = metadata_public(false);
        let second = metadata_public(true);
        let now = now_seconds().unwrap();
        let at = (now / HOUR + 3) * HOUR;
        Origin::initialize(&db, &context, ordinary.to_spki(), ordinary.key_id()).unwrap();
        Origin::install_first_key(&db, 55930, first.to_spki(), first.key_id(), 0, 0).unwrap();
        let origin = Arc::new(Origin::open(&db, &context, "issuer.test", "origin.test").unwrap());
        let body = directory(vec![
            entry(&ordinary, None),
            metadata_entry(&second, Some(at)),
            metadata_entry(&first, None),
        ]);
        let url = serve(body, MEDIA_TYPE).await;
        let follower = Follower::new(&url, "issuer.test", HOUR, None, None).unwrap();
        assert_eq!(follower.check(&origin).await.unwrap(), (vec![], vec![]));
        assert_eq!(origin.status_live(now).unwrap().keys.len(), 2);
        let origin = Arc::new(
            Arc::try_unwrap(origin)
                .ok()
                .unwrap()
                .with_public_metadata(true, now)
                .unwrap(),
        );
        let (changes, notices) = follower.check(&origin).await.unwrap();
        assert_eq!(changes.len(), 1);
        assert!(notices.is_empty());
        assert_eq!(origin.status_live(now).unwrap().keys.len(), 3);
        drop(origin);
        // Recreate the same fixture schedule with a successor already active,
        // avoiding a wall-clock wait while still exercising check's live apply path.
        let dir = tempfile::tempdir().unwrap();
        let (db, context) = (dir.path().join("origin.sqlite"), dir.path().join("context"));
        Origin::initialize(&db, &context, ordinary.to_spki(), ordinary.key_id()).unwrap();
        Origin::install_first_key(&db, 55930, first.to_spki(), first.key_id(), 0, 0).unwrap();
        let activated = (now / HOUR - 1) * HOUR;
        Origin::install_key_typed(
            &db,
            55930,
            second.to_spki(),
            second.key_id(),
            activated,
            activated - HOUR,
        )
        .unwrap();
        let origin = Arc::new(
            Origin::open(&db, &context, "issuer.test", "origin.test")
                .unwrap()
                .with_public_metadata(true, now)
                .unwrap(),
        );
        let url = serve(
            directory(vec![entry(&ordinary, None), metadata_entry(&second, None)]),
            MEDIA_TYPE,
        )
        .await;
        let follower = Follower::new(&url, "issuer.test", HOUR, None, None).unwrap();
        let (changes, notices) = follower.check(&origin).await.unwrap();
        assert_eq!(changes.len(), 1);
        assert!(notices.is_empty());
        assert_eq!(
            origin
                .status_live(now)
                .unwrap()
                .keys
                .iter()
                .find(|key| key.key_id == first.key_id())
                .unwrap()
                .state,
            OriginKeyState::Retired
        );
    }

    #[test]
    fn parses_rfc_directories_and_refuses_malformed_ones() {
        let (current, next) = (key(), key());
        let body = directory(vec![entry(&next, Some(S)), entry(&current, None)]);
        assert_eq!(
            parse_directory(&body, "issuer.test").unwrap(),
            vec![announced(&next, Some(S)), announced(&current, None)]
        );
        // Other token types are skipped, and a relative request URI is allowed.
        let mixed = serde_json::json!({
            "issuer-request-uri": "/private-token/issue",
            "token-keys": [{"token-type": 1, "token-key": "AAAA"}, entry(&current, None)],
        });
        assert_eq!(
            parse_directory(mixed.to_string().as_bytes(), "issuer.test").unwrap(),
            vec![announced(&current, None)]
        );
        let encoded = Base64Url::encode_string(current.to_spki());
        let mut long = current.to_spki().to_vec();
        long.push(0);
        for bad in [
            b"not json".to_vec(),
            directory(vec![]),
            directory(vec![entry(&current, None), entry(&current, Some(S))]),
            directory(vec![serde_json::json!({"token-type": 2})]),
            directory(vec![
                serde_json::json!({"token-type": "2", "token-key": encoded}),
            ]),
            directory(vec![
                serde_json::json!({"token-type": 2, "token-key": format!("{encoded}==")}),
            ]),
            directory(vec![
                serde_json::json!({"token-type": 2, "token-key": Base64Url::encode_string(&long)}),
            ]),
            directory(vec![
                serde_json::json!({"token-type": 2, "token-key": encoded, "not-before": -1}),
            ]),
            directory(vec![
                serde_json::json!({"token-type": 2, "token-key": encoded, "not-before": 1.5}),
            ]),
            directory(vec![
                serde_json::json!({"token-type": 2, "token-key": encoded, "not-before": "1"}),
            ]),
            directory(vec![
                serde_json::json!({"token-type": 1, "token-key": "AAAA"}),
            ]),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                parse_directory(&bad.1, "issuer.test").is_err(),
                "case {}",
                bad.0
            );
        }
        assert!(parse_directory(&body, "other.test").is_err());
        let sneaky = serde_json::json!({
            "issuer-request-uri": "//other.test/private-token/issue",
            "token-keys": [entry(&current, None)],
        });
        assert!(parse_directory(sneaky.to_string().as_bytes(), "issuer.test").is_err());
    }

    #[test]
    fn installs_announced_keys_with_enough_notice_after_the_old_key_retires() {
        use OriginKeyState::*;
        let (old, current, next) = (key(), key(), key());
        let now = S - 2 * HOUR;
        let directory = [announced(&next, Some(S)), announced(&current, None)];
        let only_current = vec![record(&current, 0, Advertising, None)];
        let install = Step::Install {
            key_id: next.key_id(),
            spki: next.to_spki().to_vec(),
            at: S,
        };
        // A key with enough notice is installed when nothing else is pending.
        assert_eq!(
            plan(&directory, &status(now, only_current.clone()), HOUR).step,
            install
        );
        // Exactly the minimum notice is enough; less is refused with a notice.
        assert_eq!(
            plan(&directory, &status(S - HOUR, only_current.clone()), HOUR).step,
            install
        );
        let late = plan(
            &directory,
            &status(S - HOUR + 1, only_current.clone()),
            HOUR,
        );
        assert_eq!(late.step, Step::Idle);
        assert!(late.notices[0].contains("less than the minimum notice"));
        // Installed at the announced time: nothing to do.
        let installed = vec![
            record(&current, 0, Advertising, Some(S)),
            record(&next, S / HOUR, Installed, None),
        ];
        assert_eq!(
            plan(&directory, &status(now, installed), HOUR),
            Plan {
                step: Step::Idle,
                notices: vec![]
            }
        );
        // The Issuer moved the pending key later: follow it. Sooner than the notice: refuse.
        let moved = vec![
            record(&current, 0, Advertising, Some(S - HOUR)),
            record(&next, S / HOUR - 1, Installed, None),
        ];
        assert_eq!(
            plan(&directory, &status(now, moved.clone()), HOUR).step,
            install
        );
        assert_eq!(
            plan(&directory, &status(S - 30 * 60, moved), HOUR).step,
            Step::Idle
        );
        // Another pending key blocks installation.
        let other = key();
        let pending = vec![
            record(&current, 0, Advertising, Some(S - HOUR)),
            record(&other, S / HOUR - 1, Installed, None),
        ];
        let blocked = plan(&directory, &status(now, pending), HOUR);
        assert_eq!(blocked.step, Step::Idle);
        assert!(blocked.notices[0].contains("another key is already pending"));
        // A superseded key is retired 420 seconds after its successor starts, then the next
        // check installs the announced key.
        let rotated = now - HOUR;
        let superseded = vec![
            record(&old, 0, Verifying, Some(rotated)),
            record(&current, rotated / HOUR, Advertising, None),
        ];
        assert_eq!(
            plan(&directory, &status(rotated + 419, superseded.clone()), HOUR).step,
            Step::Idle
        );
        assert_eq!(
            plan(&directory, &status(rotated + 420, superseded), HOUR).step,
            Step::Retire(old.key_id())
        );
    }

    #[test]
    fn refuses_retired_misaligned_and_unknown_current_keys() {
        use OriginKeyState::*;
        let (current, next) = (key(), key());
        let now = S - 2 * HOUR;
        let retired = vec![
            record(&next, 1, Retired, Some(2 * HOUR)),
            record(&current, 2, Advertising, None),
        ];
        let result = plan(
            &[announced(&next, Some(S)), announced(&current, None)],
            &status(now, retired),
            HOUR,
        );
        assert_eq!(result.step, Step::Idle);
        assert!(result.notices[0].contains("cannot return"));
        let fresh = vec![record(&current, 0, Advertising, None)];
        let misaligned = plan(
            &[announced(&next, Some(S + 1)), announced(&current, None)],
            &status(now, fresh.clone()),
            HOUR,
        );
        assert_eq!(misaligned.step, Step::Idle);
        assert!(misaligned.notices[0].contains("not a whole hour"));
        let unknown = plan(&[announced(&next, None)], &status(now, fresh), HOUR);
        assert_eq!(unknown.step, Step::Idle);
        assert!(unknown.notices[0].contains("not installed at this Origin"));
    }

    /// Serves `body` with `media` as the directory on a loopback port and returns its URL.
    async fn serve(body: Vec<u8>, media: &'static str) -> String {
        use axum::{routing::get, Router};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}{}",
            listener.local_addr().unwrap(),
            crate::config::DIRECTORY_PATH
        );
        let router = Router::new().route(
            crate::config::DIRECTORY_PATH,
            get(move || {
                let body = body.clone();
                async move { ([(axum::http::header::CONTENT_TYPE, media)], body) }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        url
    }

    #[tokio::test]
    async fn check_installs_a_live_key_and_ignores_bad_responses() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let (db, secret) = (dir.path().join("origin.sqlite"), dir.path().join("context"));
        let (current, next) = (key(), key());
        Origin::initialize(&db, &secret, current.to_spki(), current.key_id()).unwrap();
        let origin = Arc::new(Origin::open(&db, &secret, "issuer.test", "origin.test").unwrap());
        let now = now_seconds().unwrap();
        let at = (now / HOUR + 3) * HOUR;
        let body = directory(vec![entry(&next, Some(at)), entry(&current, None)]);
        let schedule = |origin: &Origin| {
            origin
                .status_live(now)
                .unwrap()
                .keys
                .iter()
                .map(|k| (k.key_id, k.activation_hour))
                .collect::<Vec<_>>()
        };
        let before = schedule(&origin);

        for (body, media) in [
            (body.clone(), "application/json"),
            (b"{}".to_vec(), MEDIA_TYPE),
            (vec![b' '; BODY_LIMIT + 1], MEDIA_TYPE),
        ] {
            let url = serve(body, media).await;
            let follower = Follower::new(&url, "issuer.test", HOUR, None, None).unwrap();
            assert!(follower.check(&origin).await.is_err());
            assert_eq!(schedule(&origin), before);
        }

        let url = serve(body, MEDIA_TYPE).await;
        let follower = Follower::new(&url, "issuer.test", HOUR, None, None).unwrap();
        let (changes, notices) = follower.check(&origin).await.unwrap();
        assert_eq!(changes.len(), 1, "{changes:?}");
        assert!(notices.is_empty(), "{notices:?}");
        assert_eq!(
            schedule(&origin),
            vec![(current.key_id(), 0), (next.key_id(), at / HOUR)]
        );
        // A second check finds nothing to do.
        assert_eq!(follower.check(&origin).await.unwrap(), (vec![], vec![]));
    }
}
