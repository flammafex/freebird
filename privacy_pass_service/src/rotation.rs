//! Key rotation for a host that runs both roles, with both services stopped.
//!
//! `advance` retires keys whose successors have taken over, then optionally starts a rotation:
//! it stages a key, installs it on the Origin first, and schedules the Issuer for the same
//! whole hour. `backup` copies both stopped state directories and writes the key-history
//! catalog that `scripts/recovery-catalog.py` checks. `due` tells a timer, without stopping
//! anything, whether a retirement is due or the live key history differs from the last catalog.
//!
//! Every key change goes through the same store functions as the offline commands, so each
//! refusal leaves the stores unchanged. A failure part way through a rotation leaves at most a
//! staged or installed key, which the next run continues with.
use crate::{
    config::Config,
    follow::hex,
    key_store::{KeyState, KeyStore},
    origin::{Origin, OriginKeyState},
};
use anyhow::{bail, ensure, Context, Result};
use rusqlite::{Connection, OpenFlags};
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
    let mut report = Report::default();
    let origin = origin_db(config);
    let store = KeyStore::open(issuer_db(config))
        .context("cannot open the Issuer's keys; stop the Issuer first")?;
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
        let due = key
            .issuance_end
            .is_some_and(|end| now >= end.saturating_add(ORIGIN_RETIRE_AFTER));
        if key.state == OriginKeyState::Verifying && due {
            Origin::retire_key(&origin, key.key_id, now)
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
            .find(|key| key.state == OriginKeyState::Verifying)
        {
            let ready = key
                .issuance_end
                .map_or(now, |end| end.saturating_add(ORIGIN_RETIRE_AFTER));
            bail!("the previous rotation finishes at {ready}; run rotate again after that time");
        }
        // Continue with a key that an interrupted run staged, or stage a new one.
        let (key_id, spki) = match staged {
            Some(key) => (key.key_id, key.spki.clone()),
            None => {
                let key_id = store.stage(now).context("cannot stage a new Issuer key")?;
                (key_id, store.spki(key_id)?)
            }
        };
        let at = activation_for(now, config.key_notice);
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
                Origin::install_key(&origin, &spki, key_id, at, now)?
            }
            Some(_) => bail!(
                "the Origin already uses key {} with a different start time",
                hex(&key_id)
            ),
            None => Origin::install_key(&origin, &spki, key_id, at, now)
                .with_context(|| format!("cannot install key {} on the Origin", hex(&key_id)))?,
        }
        if schedule {
            let scheduled = store
                .schedule_activation(at, now)
                .context("cannot schedule the Issuer key")?;
            ensure!(scheduled == key_id, "the Issuer scheduled a different key");
        }
    }
    agree(&store, &origin, now)?;
    Ok(report)
}

/// Requires the two roles to agree: the Issuer's active key is the Origin's advertised key,
/// and a scheduled Issuer key is installed on the Origin for the same hour.
fn agree(store: &KeyStore, origin: &Path, now: u64) -> Result<()> {
    let manifest = store.manifest(now)?;
    let status = Origin::status(origin, now)?;
    let find = |id: &[u8; 32]| status.keys.iter().find(|key| key.key_id == *id);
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
fn history(path: &Path, issuer: bool) -> Result<Vec<Value>> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("cannot read {}", path.display()))?;
    let integrity: String = db.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    ensure!(
        integrity == "ok",
        "{} failed its integrity check",
        path.display()
    );
    let version: i64 = db.query_row(
        "SELECT version FROM metadata WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    ensure!(
        version == if issuer { 2 } else { 3 },
        "unsupported key store version"
    );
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

/// Returns the catalog document for a pair of key stores, in the format of
/// `scripts/recovery-catalog.py record`.
pub fn catalog(issuer_db: &Path, origin_db: &Path) -> Result<Value> {
    Ok(json!({
        "format_version": 1,
        "issuer": history(issuer_db, true)?,
        "origin": history(origin_db, false)?,
    }))
}

fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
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
    let dir = root.join(format!("{BACKUP_PREFIX}{now}"));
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
        "the backup's key history differs from the live state"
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

/// Returns the newest backup directory in `root` and its catalog, if any.
pub fn latest_backup(root: &Path) -> Result<Option<(PathBuf, Value)>> {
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
    newest
        .map(|(_, dir)| -> Result<(PathBuf, Value)> {
            let text = fs::read_to_string(dir.join(CATALOG))
                .with_context(|| format!("cannot read the catalog in {}", dir.display()))?;
            Ok((dir, serde_json::from_str(&text)?))
        })
        .transpose()
}

/// Takes a backup only if the live key history differs from the newest catalog. Returns the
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
    let started = |hour: u64| hour.saturating_mul(HOUR) <= now;
    let issuer = hours(&catalog["issuer"]);
    let issuer_due = issuer.iter().any(|(hour, key)| {
        key["has_private"] == true && issuer.iter().any(|(next, _)| next > hour && started(*next))
    });
    let origin = hours(&catalog["origin"]);
    let origin_due = origin.iter().any(|(hour, key)| {
        key["retired"] == false
            && origin.iter().any(|(next, other)| {
                next > hour
                    && other["retired"] == false
                    && next
                        .saturating_mul(HOUR)
                        .saturating_add(ORIGIN_RETIRE_AFTER)
                        <= now
            })
    });
    issuer_due || origin_due
}

/// Reports whether `retire` should run: a retirement is due, or the live key history differs
/// from the newest catalog, for example after a following Origin changed its own keys.
pub fn due(config: &Config, root: &Path, now: u64) -> Result<bool> {
    let live = catalog(&issuer_db(config), &origin_db(config))?;
    let recorded = latest_backup(root)?.map(|(_, catalog)| catalog);
    Ok(recorded.as_ref() != Some(&live) || retirement_due(&live, now))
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
        let dir = tempfile::tempdir().unwrap();
        let mut settings = Settings::new("issuer.test", "origin.test");
        settings.issuer_state = "issuer".into();
        settings.origin_state = "origin".into();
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
        Origin::initialize(
            origin_db(&config),
            config.origin_state.join("context"),
            &spki,
            key_id,
        )
        .unwrap();
        (dir, config)
    }

    const T0: u64 = 500_000 * HOUR + 1234;

    #[test]
    fn activation_is_the_first_whole_hour_after_notice_and_margin() {
        assert_eq!(activation_for(0, HOUR), 2 * HOUR);
        assert_eq!(activation_for(HOUR - SCHEDULE_MARGIN, HOUR), 2 * HOUR);
        assert_eq!(activation_for(HOUR - SCHEDULE_MARGIN + 1, HOUR), 3 * HOUR);
        assert_eq!(activation_for(T0, 24 * HOUR) % HOUR, 0);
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
