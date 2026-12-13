//! Key rotation for a host that runs both roles, with both services stopped.
//!
//! `advance` retires keys whose successors have taken over, then optionally starts a rotation:
//! it stages a key, installs it on the Origin first, and schedules the Issuer for the same
//! whole hour. `backup` copies both stopped state directories and writes the key-history
//! catalog that `scripts/recovery-catalog.py` checks. `due` tells a timer, without stopping
//! anything, whether a retirement is due or the live state differs from the last catalog.
//!
//! Every key change goes through the same store functions as the offline commands, so each
//! refusal leaves the stores unchanged. A failure part way through a rotation leaves at most a
//! staged or installed key, which the next run continues with.
use crate::{
    config::Config,
    exchange,
    fsutil::{hex, inspect_sqlite, require_plain_schema, sync_dir},
    issuer::LiveSeries,
    key_store::{CreditKeyStore, CreditKind, KeyKind, KeyState, KeyStore, MetadataKeyStore, Store},
    origin::{Origin, OriginKeyState},
};
use anyhow::{bail, ensure, Context, Result};
use rusqlite::Connection;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const HOUR: u64 = 3600;
/// An Origin retires a superseded key 300 seconds of grace plus 120 seconds after its successor starts.
const ORIGIN_RETIRE_AFTER: u64 = 420;
/// Extra time beyond the notice period, so that every following Origin sees the new key in
/// the directory, which it checks every five minutes, with the full notice still ahead.
pub const SCHEDULE_MARGIN: u64 = 15 * 60;
const CATALOG: &str = "key-history.json";
/// The schema version of a credit key store, which is the credit token type.
const CREDIT_VERSION: i64 = 58797;
const BACKUP_PREFIX: &str = "freebird-";

/// What one run changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub retired_issuer: Vec<[u8; 32]>,
    pub retired_origin: Vec<[u8; 32]>,
    /// The key that this run staged and scheduled, with its start time.
    pub started: Option<([u8; 32], u64)>,
    /// A rotation that was already scheduled, with its start time.
    pub pending: Option<([u8; 32], u64)>,
    pub metadata_retired_issuer: Vec<[u8; 32]>,
    pub metadata_retired_origin: Vec<[u8; 32]>,
    pub metadata_started: Option<([u8; 32], u64)>,
    pub metadata_pending: Option<([u8; 32], u64)>,
    /// The anonymous-credit series, which has no follower: only the Issuer's own keys change.
    pub credit: CreditReport,
}

/// What one run changed in the credit series.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CreditReport {
    pub retired: Vec<[u8; 32]>,
    /// The key that this run scheduled, with the epoch boundary at which it starts.
    pub started: Option<([u8; 32], u64)>,
    pub pending: Option<([u8; 32], u64)>,
}

/// The seconds that a superseded credit key keeps its private material after its successor starts:
/// a spend held in its epoch can still be settled and refunded for a day after the boundary.
pub const CREDIT_RETIRE_GRACE: u64 = <CreditKind as KeyKind>::RETIRE_GRACE;

/// The first credit epoch boundary at least 15 minutes after `now`. A credit key starts there, so
/// that the operators have time to see it in the directory before it signs.
pub fn credit_activation(now: u64, epoch_seconds: u64) -> u64 {
    now.saturating_add(SCHEDULE_MARGIN)
        .div_ceil(epoch_seconds)
        .saturating_mul(epoch_seconds)
}

/// Retires credit keys whose grace has passed, and, if `start`, schedules the next credit key at the
/// epoch boundary from `credit_activation`. A key still in its grace blocks a new rotation, because
/// the store refuses a schedule while a superseded key keeps private material.
fn advance_credit(
    store: &CreditKeyStore,
    epoch_seconds: u64,
    now: u64,
    start: bool,
) -> Result<CreditReport> {
    let mut report = CreditReport::default();
    for key in store.manifest(now)?.keys {
        let due = key.state == KeyState::RetiredForIssuance
            && key
                .issuance_end
                .is_some_and(|end| end.saturating_add(CREDIT_RETIRE_GRACE) <= now);
        if due {
            store
                .retire(key.key_id, now)
                .with_context(|| format!("cannot retire credit key {}", hex(&key.key_id)))?;
            report.retired.push(key.key_id);
        }
    }
    let manifest = store.manifest(now)?;
    if let Some(ready) = manifest
        .keys
        .iter()
        .filter(|key| key.state == KeyState::RetiredForIssuance)
        .filter_map(|key| key.issuance_end)
        .map(|end| end.saturating_add(CREDIT_RETIRE_GRACE))
        .min()
    {
        if start {
            bail!("the previous credit key is kept until its refunds settle, at {ready} UTC Unix seconds; run rotate again after that time");
        }
    }
    if let Some(key) = manifest
        .keys
        .iter()
        .find(|key| key.state == KeyState::Scheduled)
    {
        let at = key.activation_hour.unwrap_or(0).saturating_mul(HOUR);
        report.pending = Some((key.key_id, at));
        return Ok(report);
    }
    if !start {
        return Ok(report);
    }
    let key_id = match manifest
        .keys
        .iter()
        .find(|key| key.state == KeyState::Staged)
    {
        Some(key) => key.key_id,
        None => store.stage(now).context("cannot stage a new credit key")?,
    };
    let at = credit_activation(now, epoch_seconds);
    let scheduled = store
        .schedule_activation(at, now)
        .context("cannot schedule the credit key")?;
    ensure!(
        scheduled == key_id,
        "the credit Issuer scheduled a different key"
    );
    report.started = Some((key_id, at));
    Ok(report)
}

/// Returns the first whole hour at least `notice` plus the margin after `now`.
pub fn activation_for(now: u64, notice: u64) -> u64 {
    now.saturating_add(notice)
        .saturating_add(SCHEDULE_MARGIN)
        .div_ceil(HOUR)
        .saturating_mul(HOUR)
}

fn issuer_db(config: &Config) -> PathBuf {
    config.issuer_state.join("issuer-keys.sqlite")
}

fn origin_db(config: &Config) -> PathBuf {
    config.origin_state.join("origin.sqlite")
}

/// Retires due keys on both roles and, if `start`, begins a rotation unless one is pending.
/// Both services must be stopped, because every step takes the role's lifetime lock.
pub fn advance(config: &Config, now: u64, start: bool) -> Result<Report> {
    advance_with_metadata_stage(config, now, start, |store, now| {
        eprintln!("Generating public metadata key; this can take a minute.");
        store.stage(now)
    })
}

fn advance_with_metadata_stage(
    config: &Config,
    now: u64,
    start: bool,
    stage: impl FnOnce(&MetadataKeyStore, u64) -> Result<[u8; 32]>,
) -> Result<Report> {
    let store = KeyStore::open(issuer_db(config))
        .context("cannot open the Issuer's keys; stop the Issuer first")?;
    let metadata = if config.public_metadata {
        Some(MetadataKeyStore::open(config.issuer_state.join("issuer-metadata-keys.sqlite"))
            .context("cannot open metadata Issuer keys; stop the Issuer and initialize metadata state before rotating")?)
    } else {
        None
    };
    let scheduled = |keys: Vec<crate::key_store::KeyRecord>| {
        keys.into_iter()
            .find(|key| key.state == KeyState::Scheduled)
            .and_then(|key| key.activation_hour)
            .map(|hour| hour * HOUR)
    };
    let normal_at = scheduled(store.manifest(now)?.keys);
    let metadata_at = metadata
        .as_ref()
        .map(|store| store.manifest(now).map(|manifest| scheduled(manifest.keys)))
        .transpose()?
        .flatten();
    if let (Some(a), Some(b)) = (normal_at, metadata_at) {
        ensure!(a == b, "type-2 and metadata keys are pending at different UTC Unix seconds ({a} and {b}); keep the current schedules and run rotate again after {} to rotate both series together", a.max(b).saturating_add(ORIGIN_RETIRE_AFTER));
    }
    let at = normal_at
        .or(metadata_at)
        .unwrap_or_else(|| activation_for(now, config.key_notice));
    if start && metadata.is_some() && normal_at.is_some() != metadata_at.is_some() {
        let (pending, missing) = if normal_at.is_some() {
            ("type-2", "metadata")
        } else {
            ("metadata", "type-2")
        };
        ensure!(at >= now.saturating_add(config.key_notice),
            "the {pending} key is already scheduled for {at} UTC Unix seconds, too soon to give the {missing} key {} hours' notice; run rotate again after {} to rotate both series", config.key_notice / HOUR, at.saturating_add(ORIGIN_RETIRE_AFTER));
    }
    let origin = origin_db(config);
    if start && (normal_at.is_none() || (metadata.is_some() && metadata_at.is_none())) {
        let status = Origin::status(&origin, now)
            .context("cannot open the Origin's keys; stop the Origin first")?;
        if let Some(ready) = status
            .keys
            .iter()
            .filter(|_| config.public_metadata && status.max_token_lifetime > 0)
            .filter(|key| {
                (key.token_type == 2 || config.public_metadata)
                    && key.state == OriginKeyState::Verifying
            })
            .filter_map(|key| key.acceptance_deadline.map(|end| end.saturating_add(120)))
            .filter(|ready| *ready > now)
            .max()
        {
            bail!("the previous rotation finishes at {ready}; run rotate again after that time");
        }
    }
    let mut report = advance_series(&store, config, now, start, at, |store, now| {
        store.stage(now)
    })?;
    if let Some(metadata) = metadata {
        let extra = advance_series(&metadata, config, now, start, at, stage)?;
        report.metadata_retired_issuer = extra.retired_issuer;
        report.metadata_retired_origin = extra.retired_origin;
        report.metadata_started = extra.started;
        report.metadata_pending = extra.pending;
        agree(&metadata, &origin, now)?;
    }
    if config.credit_amount > 0 {
        let store = CreditKeyStore::open(config.issuer_state.join("issuer-credit-keys.sqlite"))
            .context("cannot open credit Issuer keys; stop the Issuer first")?;
        report.credit = advance_credit(
            &store,
            config.credit_epoch_days.saturating_mul(86_400),
            now,
            start,
        )?;
    }
    Ok(report)
}

fn advance_series<K: KeyKind>(
    store: &Store<K>,
    config: &Config,
    now: u64,
    start: bool,
    activation: u64,
    stage: impl FnOnce(&Store<K>, u64) -> Result<[u8; 32]>,
) -> Result<Report> {
    let mut report = Report::default();
    let origin = origin_db(config);
    Origin::status(&origin, now).context("cannot open the Origin's keys; stop the Origin first")?;

    // The Issuer stops signing with a superseded key when its successor starts. Remove its
    // private key now. The store refuses if no successor is active.
    for key in store.manifest(now)?.keys {
        if key.state == KeyState::RetiredForIssuance {
            store
                .retire(key.key_id, now)
                .with_context(|| format!("cannot retire Issuer key {}", hex(&key.key_id)))?;
            report.retired_issuer.push(key.key_id);
        }
    }
    // The Origin keeps accepting the superseded key's tokens for 300 seconds, then waits 120 more.
    for key in Origin::status(&origin, now)?.keys {
        if key.token_type != K::TOKEN_TYPE {
            continue;
        }
        let due = key
            .acceptance_deadline
            .is_some_and(|end| now >= end.saturating_add(120));
        if key.state == OriginKeyState::Verifying && due {
            Origin::retire_key_typed(&origin, K::TOKEN_TYPE, key.key_id, now)
                .with_context(|| format!("cannot retire Origin key {}", hex(&key.key_id)))?;
            report.retired_origin.push(key.key_id);
        }
    }

    let manifest = store.manifest(now)?;
    let scheduled = manifest
        .keys
        .iter()
        .find(|key| key.state == KeyState::Scheduled);
    let staged = manifest
        .keys
        .iter()
        .find(|key| key.state == KeyState::Staged);
    let target = if let Some(key) = scheduled {
        let at = key
            .activation_hour
            .context("scheduled key has no start time")?
            .saturating_mul(HOUR);
        report.pending = Some((key.key_id, at));
        Some((key.key_id, key.spki.clone(), at, false))
    } else if start {
        // A new key needs the Origin's previous rotation to be finished.
        if let Some(key) = Origin::status(&origin, now)?
            .keys
            .iter()
            .find(|key| key.token_type == K::TOKEN_TYPE && key.state == OriginKeyState::Verifying)
        {
            let ready = key
                .acceptance_deadline
                .map_or(now, |end| end.saturating_add(120));
            bail!("the previous rotation finishes at {ready}; run rotate again after that time");
        }
        // Continue with a key that an interrupted run staged, or stage a new one.
        let (key_id, spki) = match staged {
            Some(key) => (key.key_id, key.spki.clone()),
            None => {
                let key_id = stage(store, now).context("cannot stage a new Issuer key")?;
                (key_id, store.spki(key_id)?)
            }
        };
        let at = activation;
        report.started = Some((key_id, at));
        Some((key_id, spki, at, true))
    } else {
        None
    };

    if let Some((key_id, spki, at, schedule)) = target {
        // Install on the Origin first, so it can verify the key's tokens before the Issuer signs.
        match Origin::status(&origin, now)?
            .keys
            .iter()
            .find(|key| key.key_id == key_id)
        {
            Some(key) if key.activation_hour.saturating_mul(HOUR) == at => {}
            Some(key) if key.state == OriginKeyState::Installed => {
                Origin::install_key_typed(&origin, K::TOKEN_TYPE, &spki, key_id, at, now)?
            }
            Some(_) => bail!(
                "the Origin already uses key {} with a different start time",
                hex(&key_id)
            ),
            None => Origin::install_key_typed(&origin, K::TOKEN_TYPE, &spki, key_id, at, now)
                .with_context(|| format!("cannot install key {} on the Origin", hex(&key_id)))?,
        }
        if schedule {
            let scheduled = store
                .schedule_activation(at, now)
                .context("cannot schedule the Issuer key")?;
            ensure!(scheduled == key_id, "the Issuer scheduled a different key");
        }
    }
    agree(store, &origin, now)?;
    Ok(report)
}

/// Requires the two roles to agree: the Issuer's active key is the Origin's advertised key,
/// and a scheduled Issuer key is installed on the Origin for the same hour.
fn agree<K: KeyKind>(store: &Store<K>, origin: &Path, now: u64) -> Result<()> {
    let manifest = store.manifest(now)?;
    let status = Origin::status(origin, now)?;
    let find = |id: &[u8; 32]| {
        status
            .keys
            .iter()
            .find(|key| key.token_type == K::TOKEN_TYPE && key.key_id == *id)
    };
    for key in &manifest.keys {
        match key.state {
            KeyState::Active => ensure!(
                find(&key.key_id).is_some_and(|k| k.state == OriginKeyState::Advertising),
                "the Origin does not advertise the Issuer's active key {}",
                hex(&key.key_id)
            ),
            KeyState::Scheduled => ensure!(
                find(&key.key_id).is_some_and(|k| {
                    k.state == OriginKeyState::Installed
                        && Some(k.activation_hour) == key.activation_hour
                }),
                "the Origin has not installed the Issuer's scheduled key {} for the same hour",
                hex(&key.key_id)
            ),
            _ => {}
        }
    }
    Ok(())
}

fn integer(value: i64) -> Result<u64> {
    u64::try_from(value).context("negative value in key history")
}

/// Reads one role's key history the way `scripts/recovery-catalog.py` does, from a read-only
/// connection that sees committed WAL changes. It works while the service runs.
fn history(path: &Path, issuer: bool, expected_version: i64) -> Result<Vec<Value>> {
    inspect_sqlite(path, |db| {
        let tx = db.transaction()?;
        history_snapshot(&tx, issuer, expected_version)
    })
    .with_context(|| format!("cannot read {}", path.display()))
}

fn history_snapshot(db: &Connection, issuer: bool, expected_version: i64) -> Result<Vec<Value>> {
    require_plain_schema(db)?;
    let integrity: String = db.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    ensure!(integrity == "ok", "failed its integrity check");
    let version: i64 = db.query_row(
        "SELECT version FROM metadata WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    ensure!(version == expected_version, "unsupported key store version");
    let query = if issuer {
        "SELECT key_id, spki, activation_hour, pkcs8 IS NOT NULL FROM keys"
    } else {
        "SELECT key_id, spki, activation_hour, retired, token_type FROM origin_keys"
    };
    let mut statement = db.prepare(query)?;
    let mut rows = statement.query([])?;
    let mut entries = Vec::new();
    while let Some(row) = rows.next()? {
        let key_id: Vec<u8> = row.get(0)?;
        let spki: Vec<u8> = row.get(1)?;
        let hour: Option<i64> = row.get(2)?;
        let flag: i64 = row.get(3)?;
        ensure!(key_id.len() == 32 && !spki.is_empty(), "malformed key row");
        let hour = hour.map(integer).transpose()?;
        let mut entry = json!({
            "key_id": hex(&key_id.try_into().unwrap_or([0; 32])),
            "spki_sha256": Sha256::digest(&spki).iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "activation_hour": hour,
        });
        if issuer {
            entry["has_private"] = (flag != 0).into();
        } else {
            let token_type: u16 = row.get(4)?;
            ensure!(
                matches!(token_type, 2 | 55930),
                "unsupported origin token type"
            );
            entry["token_type"] = token_type.into();
            ensure!(
                hour.is_some() && matches!(flag, 0 | 1),
                "malformed Origin key row"
            );
            entry["retired"] = (flag == 1).into();
        }
        entries.push(entry);
    }
    ensure!(!entries.is_empty(), "key store has no keys");
    entries.sort_by(|a, b| a["key_id"].as_str().cmp(&b["key_id"].as_str()));
    Ok(entries)
}

/// Reads just the Origin's key history for an Origin-only host or an unavailable Issuer.
pub fn origin_history(origin_db: &Path) -> Result<Vec<Value>> {
    history(origin_db, false, 3)
}

pub(crate) fn issuer_history(db: &Path, series: LiveSeries) -> Result<Vec<Value>> {
    let version = match series {
        LiveSeries::Blind => 2,
        LiveSeries::Metadata => 55930,
        LiveSeries::Credit => CREDIT_VERSION,
    };
    history(db, true, version)
}

/// Returns the catalog document for a pair of key stores, in the format of
/// `scripts/recovery-catalog.py record`.
pub fn catalog(issuer_db: &Path, origin_db: &Path) -> Result<Value> {
    let mut catalog = json!({
        "format_version": 1,
        "issuer": issuer_history(issuer_db, LiveSeries::Blind)?,
        "origin": origin_history(origin_db)?,
    });
    let lifetime: i64 = inspect_sqlite(origin_db, |db| {
        Ok(db.query_row(
            "SELECT max_token_lifetime FROM metadata WHERE singleton=1",
            [],
            |row| row.get(0),
        )?)
    })?;
    catalog["origin_max_token_lifetime"] = json!(integer(lifetime)?);
    let metadata = issuer_db.with_file_name("issuer-metadata-keys.sqlite");
    if metadata.try_exists()? {
        catalog["issuer_metadata"] = json!(issuer_history(&metadata, LiveSeries::Metadata)?);
    }
    // Credit keys are recorded like the metadata keys: present in the catalog exactly when the store exists.
    let credit = issuer_db.with_file_name("issuer-credit-keys.sqlite");
    if credit.try_exists()? {
        catalog["issuer_credit"] = json!(issuer_history(&credit, LiveSeries::Credit)?);
    }
    if let Some(exchange) = exchange::trust::catalog(
        issuer_db
            .parent()
            .context("missing Issuer state directory")?,
    )? {
        catalog["issuer_exchange"] = exchange;
    }
    Ok(catalog)
}

/// Copies a stopped state directory: directories and regular files keep their modes, sockets
/// are skipped because the Issuer recreates its control socket, and links are refused.
fn copy_tree(source: &Path, target: &Path) -> Result<()> {
    let mode = fs::symlink_metadata(source)?.permissions().mode() & 0o777;
    DirBuilder::new().mode(mode).create(target)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let from = entry.path();
        let to = target.join(entry.file_name());
        if kind.is_dir() {
            copy_tree(&from, &to)?;
        } else if kind.is_file() {
            let mode = entry.metadata()?.permissions().mode() & 0o777;
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&to)?;
            std::io::copy(&mut File::open(&from)?, &mut output)?;
            output.sync_all()?;
        } else {
            use std::os::unix::fs::FileTypeExt;
            ensure!(
                kind.is_socket(),
                "unexpected file type in state: {}",
                from.display()
            );
        }
    }
    sync_dir(target)
}

/// Copies both stopped state directories to `root/freebird-<now>/` and writes the catalog
/// there. The catalog of the copies must equal the catalog of the live state.
pub fn backup(config: &Config, root: &Path, now: u64) -> Result<PathBuf> {
    ensure!(
        fs::metadata(root)
            .context("backup_dir does not exist")?
            .is_dir(),
        "backup_dir is not a directory"
    );
    // Name each backup after a later second than the newest one, so that two backups in the
    // same second, or after the clock stepped back, still sort newest last.
    let stamp = match newest_stamp(root)? {
        Some(newest) if newest >= now => newest.checked_add(1).context("backup stamp overflow")?,
        _ => now,
    };
    let dir = root.join(format!("{BACKUP_PREFIX}{stamp}"));
    DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .with_context(|| format!("cannot create {} (it must not exist)", dir.display()))?;
    copy_tree(&config.issuer_state, &dir.join("issuer-state"))?;
    copy_tree(&config.origin_state, &dir.join("origin-state"))?;
    let copied = catalog(
        &dir.join("issuer-state/issuer-keys.sqlite"),
        &dir.join("origin-state/origin.sqlite"),
    )?;
    ensure!(
        copied == catalog(&issuer_db(config), &origin_db(config))?,
        "the backup's catalog differs from the live state"
    );
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(CATALOG))?;
    file.write_all(format!("{}\n", serde_json::to_string_pretty(&copied)?).as_bytes())?;
    file.sync_all()?;
    sync_dir(&dir)?;
    sync_dir(root)?;
    Ok(dir)
}

/// Returns the stamp of the newest backup directory in `root`, if any.
fn newest_stamp(root: &Path) -> Result<Option<u64>> {
    Ok(newest_backup(root)?.map(|(stamp, _)| stamp))
}

/// Returns the newest backup directory in `root` and its catalog, if any.
pub fn latest_backup(root: &Path) -> Result<Option<(PathBuf, Value)>> {
    newest_backup(root)?
        .map(|(_, dir)| -> Result<(PathBuf, Value)> {
            let text = fs::read_to_string(dir.join(CATALOG))
                .with_context(|| format!("cannot read the catalog in {}", dir.display()))?;
            Ok((dir, serde_json::from_str(&text)?))
        })
        .transpose()
}

fn newest_backup(root: &Path) -> Result<Option<(u64, PathBuf)>> {
    let mut newest: Option<(u64, PathBuf)> = None;
    for entry in fs::read_dir(root).context("cannot read backup_dir")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(stamp) = name
            .to_str()
            .and_then(|name| name.strip_prefix(BACKUP_PREFIX))
            .and_then(|stamp| stamp.parse::<u64>().ok())
        else {
            continue;
        };
        if newest.as_ref().is_none_or(|(best, _)| stamp > *best) {
            newest = Some((stamp, entry.path()));
        }
    }
    Ok(newest)
}

/// Takes a backup only if the live key history or exchange trust state differs from the newest catalog. Returns the
/// backup directory and whether this call created it.
pub fn backup_if_changed(config: &Config, root: &Path, now: u64) -> Result<(PathBuf, bool)> {
    let live = catalog(&issuer_db(config), &origin_db(config))?;
    match latest_backup(root)? {
        Some((dir, recorded)) if recorded == live => Ok((dir, false)),
        _ => Ok((backup(config, root, now)?, true)),
    }
}

fn hours(entries: &Value) -> Vec<(u64, &Value)> {
    entries
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| Some((entry["activation_hour"].as_u64()?, entry)))
        .collect()
}

/// Reports whether a key retirement is due at `now` in a catalog document.
pub fn retirement_due(catalog: &Value, now: u64) -> bool {
    retirement_due_for(catalog, now, true)
}

fn retirement_due_for(catalog: &Value, now: u64, metadata: bool) -> bool {
    let started = |hour: u64| hour.saturating_mul(HOUR) <= now;
    let issuer_due = ["issuer", "issuer_metadata"]
        .into_iter()
        .filter(|series| metadata || *series == "issuer")
        .any(|series| {
            let issuer = hours(&catalog[series]);
            issuer.iter().any(|(hour, key)| {
                key["has_private"] == true
                    && issuer.iter().any(|(next, _)| next > hour && started(*next))
            })
        });
    let origin = hours(&catalog["origin"]);
    let origin_due = origin.iter().any(|(hour, key)| {
        (metadata || key["token_type"] == 2)
            && key["retired"] == false
            && origin.iter().any(|(next, other)| {
                other["token_type"] == key["token_type"]
                    && next > hour
                    && other["retired"] == false
                    && next
                        .saturating_mul(HOUR)
                        .saturating_add(if key["token_type"] == 55930 {
                            catalog["origin_max_token_lifetime"].as_u64().unwrap_or(0)
                        } else {
                            0
                        })
                        .saturating_add(ORIGIN_RETIRE_AFTER)
                        <= now
            })
    });
    let credit = hours(&catalog["issuer_credit"]);
    let credit_due = credit.iter().any(|(hour, key)| {
        key["has_private"] == true
            && credit.iter().any(|(next, _)| {
                next > hour
                    && next
                        .saturating_mul(HOUR)
                        .saturating_add(CREDIT_RETIRE_GRACE)
                        <= now
            })
    });
    issuer_due || origin_due || credit_due
}

/// Reports whether `retire` should run: a retirement is due, or the live state differs
/// from the newest catalog, including changes to followed Origin keys or exchange trust.
pub fn due(config: &Config, root: &Path, now: u64) -> Result<bool> {
    let live = catalog(&issuer_db(config), &origin_db(config))?;
    let recorded = latest_backup(root)?.map(|(_, catalog)| catalog);
    Ok(recorded.as_ref() != Some(&live) || retirement_due_for(&live, now, config.public_metadata))
}

/// What a live rotation does with one series, decided from the Issuer's own key status.
#[derive(Debug, PartialEq, Eq)]
pub struct LiveSeriesPlan {
    pub series: LiveSeries,
    /// Superseded keys whose private material the Issuer removes first.
    pub retire: Vec<[u8; 32]>,
    pub action: LiveAction,
    /// When the series' new key starts: the shared time of the type-2 and metadata series, or the
    /// epoch boundary of the credit series.
    pub at: u64,
}

/// The change that a series needs before its start time is scheduled.
#[derive(Debug, PartialEq, Eq)]
pub enum LiveAction {
    Nothing,
    /// Stage a new key, then schedule it.
    Stage,
    /// Schedule a key that an interrupted run already staged.
    Schedule([u8; 32]),
}

/// The live rotation for every enabled series.
#[derive(Debug, PartialEq, Eq)]
pub struct LivePlan {
    pub series: Vec<LiveSeriesPlan>,
}

struct StatusLine {
    series: LiveSeries,
    state: String,
    key_id: [u8; 32],
    activation: Option<u64>,
    issuance_end: Option<u64>,
}

/// Reads the key status listing, which has one line per key in each enabled series.
fn status_lines(status: &str) -> Result<Vec<StatusLine>> {
    let mut lines = Vec::new();
    for line in status.lines() {
        if line.starts_with("now ") || line.starts_with("high-water ") {
            continue;
        }
        let fields: Vec<&str> = line.split(' ').collect();
        ensure!(fields.len() == 5, "invalid key status line");
        let (series, state) = match fields[0].strip_prefix("metadata-") {
            Some(state) => (LiveSeries::Metadata, state),
            None => match fields[0].strip_prefix("credit-") {
                Some(state) => (LiveSeries::Credit, state),
                None => (LiveSeries::Blind, fields[0]),
            },
        };
        let key_id =
            crate::key_status::parse_key_id(fields[1]).context("invalid key ID in status")?;
        let number = |text: &str| -> Result<Option<u64>> {
            match text {
                "-" => Ok(None),
                text => Ok(Some(text.parse::<u64>().context("invalid time in status")?)),
            }
        };
        lines.push(StatusLine {
            series,
            state: state.to_owned(),
            key_id,
            activation: number(fields[2])?,
            issuance_end: number(fields[3])?,
        });
    }
    Ok(lines)
}

/// Plans a live rotation from the key status, with the offline `rotate` rules: the pending schedule
/// of each series, the shared start time of the type-2 and metadata series, the two-series checks, and
/// the interrupted-run continuation. The credit series has its own start time, the epoch boundary from
/// `credit_activation`, so it does not join those checks. The Origin side is not checked, because a
/// running Origin does not expose its state to another process. The following Origin installs the
/// key from the directory.
pub fn live_plan(
    status: &str,
    metadata: bool,
    credit_epoch: Option<u64>,
    now: u64,
    notice: u64,
    start: bool,
) -> Result<LivePlan> {
    let lines = status_lines(status)?;
    let of = |series: LiveSeries| -> Vec<&StatusLine> {
        lines.iter().filter(|line| line.series == series).collect()
    };
    let scheduled = |series: LiveSeries| -> Option<u64> {
        of(series)
            .into_iter()
            .find(|line| line.state == "scheduled")
            .and_then(|line| line.activation)
    };
    let normal_at = scheduled(LiveSeries::Blind);
    let metadata_at = metadata.then(|| scheduled(LiveSeries::Metadata)).flatten();
    if let (Some(a), Some(b)) = (normal_at, metadata_at) {
        ensure!(
            a == b,
            "type-2 and metadata keys are pending at different UTC Unix seconds ({a} and {b}); keep the current schedules and run rotate-live again once they have started"
        );
    }
    let at = normal_at
        .or(metadata_at)
        .unwrap_or_else(|| activation_for(now, notice));
    if start && metadata && normal_at.is_some() != metadata_at.is_some() {
        let (pending, missing) = if normal_at.is_some() {
            ("type-2", "metadata")
        } else {
            ("metadata", "type-2")
        };
        ensure!(
            at >= now.saturating_add(notice),
            "the {pending} key is already scheduled for {at} UTC Unix seconds, too soon to give the {missing} key {} hours' notice; run rotate-live again after it starts",
            notice / HOUR
        );
    }
    let mut series = vec![plan_series(
        &of(LiveSeries::Blind),
        LiveSeries::Blind,
        start,
        at,
    )];
    if metadata {
        series.push(plan_series(
            &of(LiveSeries::Metadata),
            LiveSeries::Metadata,
            start,
            at,
        ));
    }
    if let Some(epoch) = credit_epoch {
        let credit = of(LiveSeries::Credit);
        let credit_at = credit
            .iter()
            .find(|line| line.state == "scheduled")
            .and_then(|line| line.activation)
            .unwrap_or_else(|| credit_activation(now, epoch));
        series.push(plan_credit(&credit, now, start, credit_at)?);
    }
    Ok(LivePlan { series })
}

fn plan_series(lines: &[&StatusLine], series: LiveSeries, start: bool, at: u64) -> LiveSeriesPlan {
    let retire = lines
        .iter()
        .filter(|line| line.state == "retired-for-issuance")
        .map(|line| line.key_id)
        .collect();
    let action = if !start || lines.iter().any(|line| line.state == "scheduled") {
        LiveAction::Nothing
    } else if let Some(line) = lines.iter().find(|line| line.state == "staged") {
        LiveAction::Schedule(line.key_id)
    } else {
        LiveAction::Stage
    };
    LiveSeriesPlan {
        series,
        retire,
        action,
        at,
    }
}

/// Credit keys keep their private material for a day after their successor starts, so a rotation
/// waits for the earliest such retirement that is still ahead.
fn plan_credit(lines: &[&StatusLine], now: u64, start: bool, at: u64) -> Result<LiveSeriesPlan> {
    let grace = CREDIT_RETIRE_GRACE;
    let due = |line: &StatusLine| {
        line.state == "retired-for-issuance"
            && line
                .issuance_end
                .is_some_and(|end| end.saturating_add(grace) <= now)
    };
    if start {
        let blocked = lines
            .iter()
            .filter(|line| !due(line) && line.state == "retired-for-issuance")
            .filter_map(|line| line.issuance_end.map(|end| end.saturating_add(grace)))
            .min();
        if let Some(ready) = blocked {
            bail!("the previous credit key is kept until its refunds settle, at {ready} UTC Unix seconds; run rotate-live again after that time");
        }
    }
    let mut plan = plan_series(lines, LiveSeries::Credit, start, at);
    plan.retire = lines
        .iter()
        .filter(|line| due(line))
        .map(|line| line.key_id)
        .collect();
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        admission::AdmissionStore,
        config::{Config, Settings},
        issuer::Issuer,
    };

    /// Builds a both-roles store pair in a temporary directory, as `setup` does.
    fn fixture() -> (tempfile::TempDir, Config) {
        fixture_with_lifetime(0)
    }

    fn fixture_with_lifetime(hours: u64) -> (tempfile::TempDir, Config) {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = Settings::new("issuer.test", "origin.test");
        settings.issuer_state = "issuer".into();
        settings.origin_state = "origin".into();
        settings.public_metadata = hours > 0;
        settings.max_token_lifetime_hours = hours;
        let config = Config::from_settings(&settings, dir.path()).unwrap();
        for state in [&config.issuer_state, &config.origin_state] {
            DirBuilder::new().mode(0o700).create(state).unwrap();
        }
        AdmissionStore::initialize(
            config.issuer_state.join("admission.sqlite"),
            config.issuer_state.join("generation"),
        )
        .unwrap();
        Issuer::initialize_key(issuer_db(&config)).unwrap();
        let (key_id, spki) = {
            let store = KeyStore::open(issuer_db(&config)).unwrap();
            let key = store.manifest(0).unwrap().keys.remove(0);
            (key.key_id, key.spki)
        };
        Origin::initialize_with_max_token_lifetime(
            origin_db(&config),
            config.origin_state.join("context"),
            &spki,
            key_id,
            hours,
        )
        .unwrap();
        (dir, config)
    }

    const T0: u64 = 500_000 * HOUR + 1234;

    fn metadata_key(second: bool) -> freebird_crypto::public_metadata::MetadataSecretKey {
        let der: &[u8] = if second {
            include_bytes!(
                "../../common/test-fixtures/privacy-pass/freebird-test-metadata-key-1.pk8"
            )
        } else {
            include_bytes!(
                "../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-test-key.pk8"
            )
        };
        freebird_crypto::public_metadata::MetadataSecretKey::from_pkcs8(der).unwrap()
    }

    fn metadata_fixture() -> (tempfile::TempDir, Config) {
        metadata_fixture_with_lifetime(0)
    }

    fn metadata_fixture_with_lifetime(hours: u64) -> (tempfile::TempDir, Config) {
        let (dir, mut config) = fixture_with_lifetime(hours);
        config.public_metadata = true;
        let secret = metadata_key(false);
        let public = secret.public_key().unwrap();
        MetadataKeyStore::initialize_with_key_at(
            config.issuer_state.join("issuer-metadata-keys.sqlite"),
            secret,
            T0,
        )
        .unwrap();
        Origin::install_first_key(
            origin_db(&config),
            55930,
            public.to_spki(),
            public.key_id(),
            T0 / HOUR * HOUR,
            T0,
        )
        .unwrap();
        (dir, config)
    }

    #[test]
    fn exchange_trust_catalog_and_wal_drive_due_and_changed_backups() {
        use crate::exchange::{tests, Exchange, Start};

        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (dir, config) = fixture();
        let root = dir.path().join("backups");
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let read_catalog = || catalog(&issuer_db(&config), &origin_db(&config)).unwrap();
        assert!(read_catalog().get("issuer_exchange").is_none());
        exchange::initialize(&config.issuer_state).unwrap();
        let store = Exchange::open(&config.issuer_state).unwrap();
        assert_eq!(
            read_catalog()["issuer_exchange"],
            json!({"issuer_name": null, "version_count": 0, "head": null, "sources": {}})
        );
        store.record_issuer(&config.issuer_name, 1).unwrap();
        let source = tests::settings(2, 1);
        let old_key = tests::secret().public_key().unwrap();
        store
            .add(&source, old_key.to_spki(), Start::first_seen(0), 0)
            .unwrap()
            .unwrap();
        store.remove(&source.name).unwrap();
        let local_key = KeyStore::open(issuer_db(&config))
            .unwrap()
            .manifest(0)
            .unwrap()
            .keys
            .remove(0);
        store
            .add(&source, &local_key.spki, Start::first_seen(1), 1)
            .unwrap()
            .unwrap();
        let before = read_catalog();
        let doc: Value =
            serde_json::from_str(&store.trust_document(&config.issuer_name).unwrap()).unwrap();
        assert_eq!(
            before["issuer_exchange"],
            json!({
                "issuer_name": config.issuer_name,
                "version_count": 3,
                "head": doc["head"],
                "sources": {"alpha":{
                    "non_retired":[hex(&local_key.key_id)],
                    "retired":[hex(&old_key.key_id())]
                }}
            })
        );
        let (first, changed) = backup_if_changed(&config, &root, T0).unwrap();
        assert!(changed);
        assert!(first.join("issuer-state/exchange.sqlite").is_file());
        let wal = "exchange.sqlite-wal";
        assert_eq!(
            fs::read(first.join("issuer-state").join(wal)).unwrap(),
            fs::read(config.issuer_state.join(wal)).unwrap()
        );
        assert!(!due(&config, &root, T0 + 1).unwrap());
        assert_eq!(
            backup_if_changed(&config, &root, T0 + 1).unwrap(),
            (first, false)
        );

        store.remove(&source.name).unwrap();
        let after = read_catalog();
        assert_eq!(after["issuer"], before["issuer"]);
        assert_eq!(after["origin"], before["origin"]);
        assert_eq!(
            after["issuer_exchange"]["sources"],
            before["issuer_exchange"]["sources"]
        );
        assert_ne!(
            after["issuer_exchange"]["head"],
            before["issuer_exchange"]["head"]
        );
        assert!(due(&config, &root, T0 + 2).unwrap());
        let (second, changed) = backup_if_changed(&config, &root, T0 + 2).unwrap();
        assert!(changed);
        assert_eq!(latest_backup(&root).unwrap(), Some((second, after)));
        assert!(!due(&config, &root, T0 + 3).unwrap());
    }

    #[test]
    fn fetch_ahead_retirement_delays_both_series_next_rotation_and_due() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (dir, config) = metadata_fixture_with_lifetime(48);
        let report = advance_with_metadata_stage(&config, T0, true, |store, now| {
            store.stage_key(now, metadata_key(true))
        })
        .unwrap();
        let at = report.started.unwrap().1;
        let retired = advance(&config, at + 420, false).unwrap();
        assert_eq!(retired.retired_origin.len(), 1);
        assert!(retired.metadata_retired_origin.is_empty());
        let root = dir.path().join("backups");
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        backup(&config, &root, at + 420).unwrap();
        assert!(!due(&config, &root, at + 420).unwrap());
        let before = catalog(&issuer_db(&config), &origin_db(&config)).unwrap();
        assert_eq!(before["origin_max_token_lifetime"], 48 * HOUR);
        let error = advance(&config, at + 421, true).unwrap_err().to_string();
        assert!(error.contains("previous rotation finishes"));
        assert_eq!(
            before,
            catalog(&issuer_db(&config), &origin_db(&config)).unwrap(),
            "neither series stages a key early"
        );
        let due_at = at + 48 * HOUR + 420;
        assert!(!due(&config, &root, due_at - 1).unwrap());
        assert!(due(&config, &root, due_at).unwrap());
        assert_eq!(
            advance(&config, due_at, false)
                .unwrap()
                .metadata_retired_origin
                .len(),
            1
        );
    }

    #[test]
    fn metadata_rotation_shares_start_retires_both_and_backs_up_both_series() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (dir, config) = metadata_fixture();
        let root = dir.path().join("backups");
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let report = advance_with_metadata_stage(&config, T0, true, |store, now| {
            store.stage_key(now, metadata_key(true))
        })
        .unwrap();
        let at = report.started.unwrap().1;
        assert_eq!(report.metadata_started.unwrap().1, at);
        let backup_path = backup(&config, &root, T0).unwrap();
        assert!(backup_path
            .join("issuer-state/issuer-metadata-keys.sqlite")
            .is_file());
        let catalog = catalog(&issuer_db(&config), &origin_db(&config)).unwrap();
        assert_eq!(catalog["issuer"].as_array().unwrap().len(), 2);
        assert_eq!(catalog["issuer_metadata"].as_array().unwrap().len(), 2);
        let origin = catalog["origin"].as_array().unwrap();
        assert_eq!(
            origin
                .iter()
                .filter(|key| key["token_type"] == 55930)
                .count(),
            2
        );
        let mut metadata_issuer_only = catalog.clone();
        metadata_issuer_only["issuer"] = json!([]);
        metadata_issuer_only["origin"] = json!([]);
        assert!(retirement_due(&metadata_issuer_only, at));
        assert!(!retirement_due_for(&metadata_issuer_only, at, false));
        assert!(!due(&config, &root, at - 1).unwrap());
        let early = advance(&config, at, false).unwrap();
        assert_eq!(early.retired_issuer.len(), 1);
        assert_eq!(early.metadata_retired_issuer.len(), 1);
        assert!(early.retired_origin.is_empty() && early.metadata_retired_origin.is_empty());
        let now = at + ORIGIN_RETIRE_AFTER;
        let normal_old = origin
            .iter()
            .find(|key| key["token_type"] == 2 && key["activation_hour"] == 0)
            .unwrap();
        let normal_old: [u8; 32] = core::array::from_fn(|i| {
            u8::from_str_radix(
                &normal_old["key_id"].as_str().unwrap()[2 * i..2 * i + 2],
                16,
            )
            .unwrap()
        });
        Origin::retire_key(origin_db(&config), normal_old, now).unwrap();
        backup(&config, &root, now).unwrap();
        let live = super::catalog(&issuer_db(&config), &origin_db(&config)).unwrap();
        assert!(!retirement_due_for(&live, now, false));
        assert!(
            due(&config, &root, now).unwrap(),
            "metadata-only Origin work is due"
        );
        let late = advance(&config, now, false).unwrap();
        assert!(late.retired_origin.is_empty());
        assert_eq!(late.metadata_retired_origin.len(), 1);
        backup(&config, &root, now + 1).unwrap();
        assert!(!due(&config, &root, now + 1).unwrap());
    }

    #[test]
    fn interrupted_metadata_rotation_uses_existing_start_and_errors_explain_recovery() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (_dir, config) = metadata_fixture();
        let at = activation_for(T0, config.key_notice);
        {
            let store = KeyStore::open(issuer_db(&config)).unwrap();
            store.stage(T0).unwrap();
            store.schedule_activation(at, T0).unwrap();
        }
        let report = advance_with_metadata_stage(&config, T0, true, |store, now| {
            store.stage_key(now, metadata_key(true))
        })
        .unwrap();
        assert_eq!(report.metadata_started.unwrap().1, at);
        assert_eq!(report.pending.unwrap().1, at);
        // A deliberately inconsistent pending start must never be silently rewritten.
        MetadataKeyStore::open(config.issuer_state.join("issuer-metadata-keys.sqlite"))
            .unwrap()
            .schedule_activation(at + HOUR, T0)
            .unwrap();
        let error = advance(&config, T0, true).unwrap_err().to_string();
        assert!(
            error.contains("different UTC Unix seconds")
                && error.contains("run rotate again after")
        );
        let (_dir, config) = metadata_fixture();
        {
            let store = KeyStore::open(issuer_db(&config)).unwrap();
            store.stage(T0).unwrap();
            store
                .schedule_activation((T0 / HOUR + 1) * HOUR, T0)
                .unwrap();
        }
        let error = advance(&config, T0, true).unwrap_err().to_string();
        assert!(
            error.contains("too soon")
                && error.contains("metadata")
                && error.contains("run rotate again after")
        );
    }

    #[test]
    fn activation_is_the_first_whole_hour_after_notice_and_margin() {
        assert_eq!(activation_for(0, HOUR), 2 * HOUR);
        assert_eq!(activation_for(HOUR - SCHEDULE_MARGIN, HOUR), 2 * HOUR);
        assert_eq!(activation_for(HOUR - SCHEDULE_MARGIN + 1, HOUR), 3 * HOUR);
        assert_eq!(activation_for(T0, 24 * HOUR) % HOUR, 0);
    }

    #[test]
    fn backups_in_the_same_second_or_after_a_clock_step_sort_newest_last() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (dir, config) = fixture();
        let root = dir.path().join("backups");
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let first = backup(&config, &root, T0).unwrap();
        // `setup` takes a backup, and a `rotate` run in the same second takes the next one.
        let second = backup(&config, &root, T0).unwrap();
        let third = backup(&config, &root, T0 - 10).unwrap();
        assert_eq!(
            first.file_name().unwrap(),
            format!("freebird-{T0}").as_str()
        );
        assert_eq!(
            second.file_name().unwrap(),
            format!("freebird-{}", T0 + 1).as_str()
        );
        assert_eq!(
            third.file_name().unwrap(),
            format!("freebird-{}", T0 + 2).as_str()
        );
        assert_eq!(latest_backup(&root).unwrap().unwrap().0, third);
    }

    #[test]
    fn a_full_rotation_cycle_with_backups_and_due_checks() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (dir, config) = fixture();
        let root = dir.path().join("backups");
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let genesis = catalog(&issuer_db(&config), &origin_db(&config)).unwrap();
        // With no backup yet, a backup is due; nothing is due to retire.
        assert!(due(&config, &root, T0).unwrap());
        assert!(!retirement_due(&genesis, T0));

        // Start: stage, install on the Origin first, schedule the Issuer for the same hour.
        let report = advance(&config, T0, true).unwrap();
        let (key_id, at) = report.started.unwrap();
        assert_eq!(at, activation_for(T0, HOUR));
        assert!(report.retired_issuer.is_empty() && report.retired_origin.is_empty());
        let first = backup(&config, &root, T0).unwrap();
        assert!(!due(&config, &root, T0).unwrap());
        let recorded: Value =
            serde_json::from_str(&fs::read_to_string(first.join(CATALOG)).unwrap()).unwrap();
        assert_eq!(recorded["issuer"].as_array().unwrap().len(), 2);
        assert_eq!(recorded["origin"].as_array().unwrap().len(), 2);
        assert!(first.join("issuer-state/issuer-keys.sqlite").is_file());
        assert_eq!(
            fs::metadata(first.join(CATALOG))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // A second run while the rotation is pending changes nothing, starts nothing, and
        // takes no new backup.
        let again = advance(&config, T0 + 1, true).unwrap();
        assert_eq!(again.pending, Some((key_id, at)));
        assert_eq!(again.started, None);
        assert!(!due(&config, &root, T0 + 1).unwrap());
        assert_eq!(
            backup_if_changed(&config, &root, T0 + 1).unwrap(),
            (first.clone(), false)
        );

        // At `at`, the Issuer's old key is due; the Origin's is due 420 seconds later.
        let live = catalog(&issuer_db(&config), &origin_db(&config)).unwrap();
        assert!(!retirement_due(&live, at - 1));
        assert!(retirement_due(&live, at));
        assert!(due(&config, &root, at).unwrap());
        let early = advance(&config, at, false).unwrap();
        assert_eq!(early.retired_issuer.len(), 1);
        assert!(early.retired_origin.is_empty());
        // A new rotation must wait until the Origin finishes the previous one.
        let error = advance(&config, at + 1, true).unwrap_err();
        assert!(
            error.to_string().contains("previous rotation finishes"),
            "{error:#}"
        );
        let late = advance(&config, at + ORIGIN_RETIRE_AFTER, false).unwrap();
        assert!(late.retired_issuer.is_empty());
        assert_eq!(late.retired_origin.len(), 1);
        // The live history changed, so a backup is due until one is taken.
        assert!(due(&config, &root, at + ORIGIN_RETIRE_AFTER).unwrap());
        backup(&config, &root, at + ORIGIN_RETIRE_AFTER).unwrap();
        assert!(!due(&config, &root, at + ORIGIN_RETIRE_AFTER).unwrap());

        // The next rotation starts from the new key.
        let next = advance(&config, at + ORIGIN_RETIRE_AFTER + 1, true).unwrap();
        assert_ne!(next.started.unwrap().0, key_id);
    }

    #[test]
    fn a_running_role_refuses_and_an_interrupted_rotation_continues() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (_dir, config) = fixture();
        {
            let _running = KeyStore::open(issuer_db(&config)).unwrap();
            let error = advance(&config, T0, true).unwrap_err();
            assert!(
                error.to_string().contains("stop the Issuer first"),
                "{error:#}"
            );
        }
        // A key staged by an interrupted run is the one that the next run schedules.
        let staged = KeyStore::open(issuer_db(&config))
            .unwrap()
            .stage(T0)
            .unwrap();
        let report = advance(&config, T0, true).unwrap();
        assert_eq!(report.started.unwrap().0, staged);
        // Running again while that rotation is pending reports it and starts nothing.
        let (key_id, at) = report.started.unwrap();
        assert_eq!(
            advance(&config, T0 + 1, true).unwrap().pending,
            Some((key_id, at))
        );
    }
}

#[cfg(test)]
mod live_plan_tests {
    use super::*;

    const NOW: u64 = 100 * HOUR + 1234;
    const NOTICE: u64 = 2 * HOUR;
    const DAY: u64 = 24 * HOUR;

    fn id(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn bytes(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn series(plan: &LivePlan, which: LiveSeries) -> &LiveSeriesPlan {
        plan.series.iter().find(|s| s.series == which).unwrap()
    }

    #[test]
    fn a_fresh_rotation_stages_and_schedules_at_the_normal_start_time() {
        let status = format!("now {NOW}\nhigh-water {NOW}\nactive {} 0 - -\n", id(1));
        let plan = live_plan(&status, false, None, NOW, NOTICE, true).unwrap();
        let blind = series(&plan, LiveSeries::Blind);
        assert_eq!(blind.at, activation_for(NOW, NOTICE));
        assert_eq!(blind.action, LiveAction::Stage);
        assert!(blind.retire.is_empty());
        assert_eq!(plan.series.len(), 1);
    }

    #[test]
    fn an_interrupted_rotation_schedules_the_staged_key_and_a_pending_schedule_is_kept() {
        let staged = format!(
            "now {NOW}\nhigh-water {NOW}\nactive {} 0 - -\nstaged {} - - -\n",
            id(1),
            id(2)
        );
        let plan = live_plan(&staged, false, None, NOW, NOTICE, true).unwrap();
        assert_eq!(
            series(&plan, LiveSeries::Blind).action,
            LiveAction::Schedule(bytes(2))
        );
        let pending_at = 200 * HOUR;
        let scheduled = format!(
            "active {} 0 - -\nscheduled {} {pending_at} - -\n",
            id(1),
            id(2)
        );
        let plan = live_plan(&scheduled, false, None, NOW, NOTICE, true).unwrap();
        assert_eq!(series(&plan, LiveSeries::Blind).at, pending_at);
        assert_eq!(series(&plan, LiveSeries::Blind).action, LiveAction::Nothing);
    }

    #[test]
    fn superseded_keys_are_retired_and_retirement_runs_without_a_start() {
        let status = format!(
            "active {} 0 - -\nretired-for-issuance {} 0 - -\nretired {} 0 - -\n",
            id(2),
            id(1),
            id(3)
        );
        let plan = live_plan(&status, false, None, NOW, NOTICE, false).unwrap();
        assert_eq!(series(&plan, LiveSeries::Blind).retire, vec![bytes(1)]);
        assert_eq!(series(&plan, LiveSeries::Blind).action, LiveAction::Nothing);
    }

    #[test]
    fn both_type_two_series_share_one_start_time_and_credit_lines_join_their_own() {
        let status = format!(
            "active {} 0 - -\nmetadata-active {} 0 - -\ncredit-active {} 0 - -\n",
            id(1),
            id(5),
            id(6)
        );
        let plan = live_plan(&status, true, None, NOW, NOTICE, true).unwrap();
        assert_eq!(
            series(&plan, LiveSeries::Blind).at,
            activation_for(NOW, NOTICE)
        );
        assert_eq!(
            series(&plan, LiveSeries::Metadata).at,
            activation_for(NOW, NOTICE)
        );
        assert_eq!(
            series(&plan, LiveSeries::Metadata).action,
            LiveAction::Stage
        );
        assert_eq!(plan.series.len(), 2);
    }

    #[test]
    fn two_pending_schedules_at_different_times_are_refused() {
        let status = format!(
            "scheduled {} {} - -\nmetadata-scheduled {} {} - -\n",
            id(1),
            200 * HOUR,
            id(2),
            201 * HOUR
        );
        let error = live_plan(&status, true, None, NOW, NOTICE, true).unwrap_err();
        assert!(error.to_string().contains("at different UTC Unix seconds"));
    }

    #[test]
    fn a_lone_pending_schedule_too_soon_for_the_other_series_is_refused() {
        let soon = NOW + HOUR;
        let status = format!("scheduled {} {} - -\n", id(1), soon.div_ceil(HOUR) * HOUR);
        let error = live_plan(&status, true, None, NOW, NOTICE, true).unwrap_err();
        assert!(error.to_string().contains("too soon"));
        // Without a start, nothing is scheduled, so the same status is only checked for retirement.
        assert!(live_plan(&status, true, None, NOW, NOTICE, false).is_ok());
    }

    #[test]
    fn malformed_status_lines_are_refused() {
        assert!(live_plan("active only-two\n", false, None, NOW, NOTICE, true).is_err());
        assert!(live_plan("active nothex 0 - -\n", false, None, NOW, NOTICE, true).is_err());
    }

    #[test]
    fn a_credit_key_starts_at_the_first_boundary_at_least_fifteen_minutes_away() {
        let epoch = DAY;
        // The boundary 10 minutes away is too near, so the next one is used.
        let now = 100 * DAY - 600;
        assert_eq!(credit_activation(now, epoch), 101 * DAY);
        // A boundary exactly 15 minutes away is far enough.
        assert_eq!(
            credit_activation(100 * DAY - SCHEDULE_MARGIN, epoch),
            100 * DAY
        );
        let status = format!("active {} 0 - -\ncredit-active {} 0 - -\n", id(1), id(7));
        let plan = live_plan(&status, false, Some(epoch), now, NOTICE, true).unwrap();
        let credit = series(&plan, LiveSeries::Credit);
        assert_eq!(credit.at, 101 * DAY);
        assert_eq!(credit.action, LiveAction::Stage);
        // The credit start does not depend on the type-2 start, which uses the notice.
        assert_eq!(
            series(&plan, LiveSeries::Blind).at,
            activation_for(now, NOTICE)
        );
    }

    #[test]
    fn a_pending_credit_schedule_is_kept_and_a_superseded_credit_key_waits_for_its_grace() {
        let epoch = DAY;
        let boundary = 100 * DAY;
        // The previous key is superseded at the boundary, and it keeps its key for a day.
        let waiting = format!(
            "credit-active {} {} - -\ncredit-retired-for-issuance {} 0 {boundary} {}\n",
            id(8),
            boundary,
            id(7),
            boundary + 300
        );
        let before = boundary + DAY - 1;
        // Without a start, nothing is scheduled, so the waiting key blocks nothing.
        assert!(live_plan(&waiting, false, Some(epoch), before, NOTICE, false).is_ok());
        let error = live_plan(&waiting, false, Some(epoch), before, NOTICE, true).unwrap_err();
        assert!(error.to_string().contains("kept until its refunds settle"));
        // After the grace, the key is retired and the next credit key may be staged.
        let plan = live_plan(&waiting, false, Some(epoch), boundary + DAY, NOTICE, true).unwrap();
        let credit = series(&plan, LiveSeries::Credit);
        assert_eq!(credit.retire, vec![bytes(7)]);
        assert_eq!(credit.action, LiveAction::Stage);
        // A pending credit schedule keeps its boundary, whatever the other series do.
        let pending = format!(
            "active {} 0 - -\ncredit-scheduled {} {} - -\n",
            id(1),
            id(9),
            103 * DAY
        );
        let plan = live_plan(
            &pending,
            false,
            Some(epoch),
            now_for_pending(),
            NOTICE,
            true,
        )
        .unwrap();
        assert_eq!(series(&plan, LiveSeries::Credit).at, 103 * DAY);
        assert_eq!(
            series(&plan, LiveSeries::Credit).action,
            LiveAction::Nothing
        );
    }

    fn now_for_pending() -> u64 {
        100 * DAY
    }

    #[test]
    fn credit_is_absent_when_credits_are_off() {
        let status = format!("active {} 0 - -\ncredit-active {} 0 - -\n", id(1), id(7));
        let plan = live_plan(&status, false, None, NOW, NOTICE, true).unwrap();
        assert!(plan.series.iter().all(|s| s.series != LiveSeries::Credit));
    }
}

#[cfg(test)]
mod credit_rotation_tests {
    use super::*;
    use crate::key_store::CreditKeyStore;
    use serde_json::json;

    const DAY: u64 = 24 * HOUR;
    const EPOCH: u64 = 30 * DAY;

    /// Offline credit steps: a new key starts at the boundary, a superseded key waits its grace before
    /// it is retired, and a rotation during the grace is refused.
    #[test]
    fn offline_credit_rotation_schedules_at_boundaries_and_retires_after_the_grace() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("issuer-credit-keys.sqlite");
        CreditKeyStore::initialize_at(&path, 0).unwrap();
        let store = CreditKeyStore::open(&path).unwrap();
        let genesis = store.manifest(1000).unwrap().keys[0].key_id;
        let first = advance_credit(&store, EPOCH, 1000, true).unwrap();
        let (key, at) = first.started.unwrap();
        assert_eq!(at, EPOCH);
        let repeat = advance_credit(&store, EPOCH, 1001, true).unwrap();
        assert_eq!(repeat.started, None);
        assert_eq!(repeat.pending, Some((key, EPOCH)));
        // At the boundary the genesis key is superseded but kept, so a new rotation is refused.
        assert!(advance_credit(&store, EPOCH, EPOCH, true).is_err());
        assert!(advance_credit(&store, EPOCH, EPOCH, false)
            .unwrap()
            .retired
            .is_empty());
        // A day later the genesis key is retired, and the next key starts at the following boundary.
        let after = advance_credit(&store, EPOCH, EPOCH + DAY, true).unwrap();
        assert_eq!(after.retired, vec![genesis]);
        assert_eq!(after.started.unwrap().1, 2 * EPOCH);
    }

    /// The catalog's due check gives a superseded credit key its grace, as the live rotation does.
    #[test]
    fn a_superseded_credit_key_is_due_only_after_its_grace() {
        let catalog = json!({
            "issuer": [],
            "origin": [],
            "origin_max_token_lifetime": 0,
            "issuer_credit": [
                {"key_id": "aa", "spki_sha256": "x", "activation_hour": 0, "has_private": true},
                {"key_id": "bb", "spki_sha256": "y", "activation_hour": EPOCH / HOUR, "has_private": true},
            ]
        });
        assert!(!retirement_due_for(&catalog, EPOCH + DAY - 1, false));
        assert!(retirement_due_for(&catalog, EPOCH + DAY, false));
    }
}
