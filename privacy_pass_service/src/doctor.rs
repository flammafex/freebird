//! A read-only preflight and a visitor's view of the running services.
use crate::{
    app_admission,
    config::{self, Config, Roles, DIRECTORY_PATH},
    exchange,
    follow::{self, Announced, Follower},
    fsutil::{hex, inspect_sqlite},
    issuer::LiveSeries,
    pow, reverse, rotation, tls,
};
use anyhow::{ensure, Context, Result};
use base64ct::{Base64Url, Encoding};
use freebird_common::privacy_pass::TokenChallenge;
use freebird_crypto::privacy_pass::PublicKey;
use reqwest::{header, Client, Response, StatusCode, Url};
use serde_json::{json, Value};
use std::{
    ffi::CString,
    fmt,
    fs::{self, File},
    io,
    net::{IpAddr, SocketAddr},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
        net::SocketAddr as UnixSocketAddr,
    },
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
const METADATA: u16 = 55930;
const PROTECTED: &str = "/private-token/protected";
const NOT_READABLE: &str = "run as root to inspect state files";
/// The server Compose image sets `FREEBIRD_COMPOSE`, so that hints name Compose commands.
fn compose() -> bool {
    std::env::var_os("FREEBIRD_COMPOSE").is_some()
}

fn issuer_log() -> &'static str {
    if compose() {
        "on the host: docker compose ps issuer; docker compose logs --tail 50 issuer"
    } else {
        "systemctl status freebird-issuer; journalctl -u freebird-issuer -n 50"
    }
}

fn origin_log() -> &'static str {
    if compose() {
        "on the host: docker compose ps origin; docker compose logs --tail 50 origin"
    } else {
        "systemctl status freebird-origin; journalctl -u freebird-origin -n 50"
    }
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    pub public: bool,
    pub ca: Option<PathBuf>,
    pub connect: Option<IpAddr>,
    pub nginx: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Ok,
    Info,
    Warn,
    Fail,
}
use Level::{Fail, Info, Ok as Pass, Warn};

#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    pub area: &'static str,
    pub message: String,
    pub fix: Option<String>,
}

#[derive(Debug, Default)]
pub struct Report {
    pub findings: Vec<Finding>,
}

impl Report {
    fn add(&mut self, level: Level, area: &'static str, message: impl Into<String>) {
        self.findings.push(Finding {
            level,
            area,
            message: message.into(),
            fix: None,
        });
    }

    fn advise(
        &mut self,
        level: Level,
        area: &'static str,
        message: impl Into<String>,
        fix: impl Into<String>,
    ) {
        self.add(level, area, message);
        self.findings.last_mut().expect("finding just added").fix = Some(fix.into());
    }

    fn count(&self, level: Level) -> usize {
        self.findings.iter().filter(|f| f.level == level).count()
    }

    pub fn has_failures(&self) -> bool {
        self.count(Fail) != 0
    }
}

fn one_line(text: &str) -> String {
    text.replace(char::is_control, " ")
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for finding in &self.findings {
            let level = match finding.level {
                Pass => "ok  ",
                Info => "info",
                Warn => "warn",
                Fail => "FAIL",
            };
            writeln!(
                f,
                "{level} {}: {}",
                finding.area,
                one_line(&finding.message)
            )?;
            if let Some(fix) = &finding.fix {
                writeln!(f, "      fix: {}", one_line(fix))?;
            }
        }
        write!(
            f,
            "summary: {} ok, {} warnings, {} failures",
            self.count(Pass),
            self.count(Warn),
            self.count(Fail)
        )
    }
}

pub async fn run(path: &Path, options: Options) -> Report {
    let mut report = Report::default();
    let Some(config) = check_config(&mut report, path) else {
        return report;
    };
    let keys = offline(&mut report, &config, path, options.nginx.as_deref());
    let loopback = tls::client_config(None).and_then(|tls| {
        http_client()
            .use_preconfigured_tls(tls)
            .build()
            .context("cannot build loopback client")
    });
    let (origin, directory) = match loopback {
        Ok(client) => {
            let issuer = if config.roles == Roles::Both {
                check_local_issuer(&mut report, &config, &keys, &client).await
            } else {
                None
            };
            let origin = check_local_origin(&mut report, &config, &client).await;
            let directory = if config.roles == Roles::Origin {
                check_remote_issuer(&mut report, &config).await
            } else {
                issuer
            };
            check_trust(
                &mut report,
                "origin (loopback)",
                origin,
                directory.as_deref(),
            );
            check_metrics(&mut report, &config, &client).await;
            (origin, directory)
        }
        Err(error) => {
            report.add(Fail, "origin (loopback)", error.to_string());
            (None, None)
        }
    };
    if options.public {
        check_public(&mut report, &config, &options, directory.as_deref(), origin).await;
    }
    report
}

fn check_config(report: &mut Report, path: &Path) -> Option<Config> {
    let config = match Config::load(path) {
        Ok(config) => config,
        Err(error) => {
            report.advise(
                Fail,
                "config",
                format!("{error:#}"),
                "compare with deploy/freebird.conf.example",
            );
            return None;
        }
    };
    report.add(
        Pass,
        "config",
        match config.roles {
            Roles::Both => "valid configuration for both roles (Issuer and Origin)",
            Roles::Origin => "valid configuration for the Origin role only",
        },
    );
    if fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o022 != 0) {
        report.advise(
            Warn,
            "config",
            "the configuration is group- or world-writable",
            format!("chmod go-w {}", shell_path(path)),
        );
    }
    Some(config)
}

fn offline(report: &mut Report, config: &Config, path: &Path, nginx: Option<&Path>) -> ActiveKeys {
    let issuer_db = config.issuer_state.join("issuer-keys.sqlite");
    let origin_db = config.origin_state.join("origin.sqlite");
    let issuer = config.roles == Roles::Both;
    let setup = format!("run setup {}", shell_path(path));
    let root = running_as_root();
    let issuer_ready = issuer
        && check_state(
            report,
            "Issuer",
            &config.issuer_state,
            &config.issuer_user,
            &["admission.sqlite", "generation", "issuer-keys.sqlite"],
            &setup,
            root,
        );
    if issuer_ready {
        check_features(report, config, &setup);
    }
    if issuer && UnixSocketAddr::from_pathname(config.issuer_state.join("control.sock")).is_err() {
        report.advise(
            Fail,
            "state",
            "the path to the Issuer's control.sock is too long for a Unix socket",
            "move the Issuer state to a shorter path while the service is stopped and update issuer_state",
        );
    }
    let origin_ready = check_state(
        report,
        "Origin",
        &config.origin_state,
        &config.origin_user,
        &["origin.sqlite", "context"],
        &setup,
        root,
    );

    if issuer {
        check_disk(report, "Issuer", &config.issuer_state);
    }
    check_disk(report, "Origin", &config.origin_state);

    let issuer_db = (issuer_ready && readable_db(report, &issuer_db, root)).then_some(issuer_db);
    let origin_db = (origin_ready && readable_db(report, &origin_db, root)).then_some(origin_db);
    let (keys, catalog) = check_keys(
        report,
        config,
        path,
        issuer_db.as_deref(),
        origin_db.as_deref(),
    );
    if issuer {
        check_backup(report, config, path, catalog.as_ref());
    }
    check_systemd(report);
    check_nginx(report, config, path, nginx);
    keys
}

fn shell_path(path: &Path) -> String {
    shell_arg(&path.to_string_lossy())
}

fn shell_arg(value: &str) -> String {
    if !value.is_empty()
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_-.=:".contains(&b))
    {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn running_as_root() -> bool {
    // SAFETY: geteuid has no arguments or preconditions.
    unsafe { libc::geteuid() == 0 }
}

fn service_uid(user: &str) -> Option<u32> {
    let name = CString::new(user).ok()?;
    // SAFETY: libc fills the record and buffer before returning a non-null result.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buffer = vec![0 as libc::c_char; 16 * 1024];
    let mut result = std::ptr::null_mut();
    let code = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    (code == 0 && !result.is_null()).then_some(entry.pw_uid)
}

fn wrong_owner(path: &Path, metadata: &fs::Metadata, uid: u32) -> io::Result<Option<PathBuf>> {
    if metadata.uid() != uid {
        return Ok(Some(path.to_owned()));
    }
    if metadata.is_dir() {
        for child in fs::read_dir(path)? {
            let child = child?;
            // Do not traverse links in the tree. A runtime WAL file can disappear mid-check.
            match fs::symlink_metadata(child.path()) {
                Ok(meta) => {
                    if let Some(path) = wrong_owner(&child.path(), &meta, uid)? {
                        return Ok(Some(path));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(None)
}

/// Returns whether the state directory can be inspected, even if some files are missing.
fn check_state(
    report: &mut Report,
    role: &str,
    dir: &Path,
    user: &str,
    required: &[&str],
    setup: &str,
    root: bool,
) -> bool {
    let metadata = match fs::metadata(dir) {
        Ok(metadata) if metadata.is_dir() => metadata,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied && !root => {
            report.add(Info, "state", format!("{role}: {NOT_READABLE}"));
            return false;
        }
        _ => {
            report.advise(
                Fail,
                "state",
                format!(
                    "{role} state directory {} does not exist or is not accessible",
                    dir.display()
                ),
                setup,
            );
            return false;
        }
    };
    if let Err(error) = fs::read_dir(dir) {
        if !root && error.kind() == io::ErrorKind::PermissionDenied {
            report.add(Info, "state", format!("{role}: {NOT_READABLE}"));
        } else {
            report.add(
                Fail,
                "state",
                format!("cannot inspect {role} state: {error}"),
            );
        }
        return false;
    }
    report.add(
        Pass,
        "state",
        format!("{role} state directory: {}", dir.display()),
    );
    if metadata.permissions().mode() & 0o077 != 0 {
        report.advise(
            Warn,
            "state",
            format!("{role} state directory grants access to group or other users"),
            format!("chmod 700 {}", shell_path(dir)),
        );
    }
    if let Some(uid) = root.then(|| service_uid(user)).flatten() {
        match wrong_owner(dir, &metadata, uid) {
            Ok(Some(path)) => report.advise(
                Fail,
                "state",
                format!("{} is not owned by {user}", path.display()),
                format!(
                    "chown -R {} {}",
                    shell_arg(&format!("{user}:")),
                    shell_path(dir)
                ),
            ),
            Ok(None) => report.add(Pass, "state", format!("{role} state is owned by {user}")),
            Err(error) => report.add(
                Fail,
                "state",
                format!("cannot verify {role} ownership: {error}"),
            ),
        }
    }
    for name in required {
        match fs::metadata(dir.join(name)) {
            Ok(meta) if meta.is_file() => {}
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied && !root => {
                report.add(Info, "state", format!("{role}: {NOT_READABLE}"));
                return false;
            }
            _ => report.advise(
                Fail,
                "state",
                format!("{role} is missing the required state file {name}"),
                format!("restore it from backup, or {setup} for fresh state"),
            ),
        }
    }
    true
}

fn check_features(report: &mut Report, config: &Config, setup: &str) {
    let dir = &config.issuer_state;
    let owner = &config.issuer_user;
    match fs::symlink_metadata(dir.join("signing.pk8")) {
        Ok(_) => report.advise(
            Fail,
            "state",
            "unsupported experimental state: signing.pk8 exists; no migration or reset supported",
            format!("keep the old directory as a backup and {setup} with a fresh state directory"),
        ),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => report.add(Fail, "state", "cannot inspect issuer state"),
    }
    let init = |command, disable| {
        format!(
            "run {command} {} as {owner} while the Issuer is stopped, or set {disable}",
            shell_path(dir)
        )
    };
    let fresh = |setting, disable| {
        format!("{setup} with {setting} set and fresh state directories, or set {disable}")
    };
    let mut check = |name, exists: Result<bool>, refusal, fix| match exists {
        Ok(false) => report.advise(Fail, "state", refusal, fix),
        Ok(true) => {}
        Err(_) => report.add(Fail, "state", format!("cannot inspect {name} state")),
    };
    if config.pow {
        check(
            "PoW",
            (|| {
                Ok(pow::enabled(dir)?
                    && dir.join("pow-key").try_exists()?
                    && dir.join("pow.sqlite").try_exists()?)
            })(),
            "cannot open PoW state (missing, invalid, or already owned); initialize explicitly",
            init("init-issuer-pow", "pow = false"),
        );
    }
    if config.app_admission {
        check(
            "app admission",
            app_admission::enabled(dir),
            "config enables app_admission but its state is missing; run init-issuer-app-admission",
            init("init-issuer-app-admission", "app_admission = false"),
        );
    }
    if config.exchange {
        check(
            "exchange",
            exchange::enabled(dir),
            "config enables exchange but its state is missing; run init-issuer-exchange",
            init("init-issuer-exchange", "exchange = false"),
        );
    }
    if config.public_metadata {
        check(
            "public metadata",
            dir.join("issuer-metadata-keys.sqlite").try_exists().map_err(Into::into),
            "config enables public_metadata but its state is missing; run init-issuer-public-metadata",
            init("init-issuer-public-metadata", "public_metadata = false"),
        );
    }
    if config.credit_amount > 0 {
        check(
            "credit",
            (|| Ok(dir.join("issuer-credit-keys.sqlite").try_exists()? && dir.join("credit.sqlite").try_exists()?))(),
            "config enables credit_amount but its state is missing; run setup with credit_amount set",
            fresh("credit_amount", "credit_amount = 0"),
        );
    }
    if config.reverse_max_tokens > 0 {
        check(
            "reverse",
            reverse::enabled(dir),
            "config enables reverse issuance but its state is missing; run setup with reverse_max_tokens set",
            fresh("reverse_max_tokens", "reverse_max_tokens = 0 (and standing_tokens = false)"),
        );
    }
}

fn disk_free(dir: &Path) -> io::Result<(u128, u128)> {
    let path = CString::new(dir.as_os_str().as_bytes())?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: path is NUL-terminated and libc initializes stats on success.
    let stats = unsafe {
        if libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        stats.assume_init()
    };
    let blocks = u128::from(stats.f_bavail);
    let bytes = blocks * u128::from(stats.f_frsize);
    let percent = (100 * blocks)
        .checked_div(u128::from(stats.f_blocks))
        .unwrap_or(0);
    Ok((bytes, percent))
}

fn check_disk(report: &mut Report, role: &str, dir: &Path) {
    const MIB: u128 = 1024 * 1024;
    match disk_free(dir) {
        Ok((bytes, percent)) => {
            let message = format!(
                "{role} state filesystem: {} MiB free ({percent}%)",
                bytes / MIB
            );
            let level = if bytes < 16 * MIB {
                Fail
            } else if bytes < 256 * MIB || percent < 5 {
                Warn
            } else {
                Pass
            };
            if level == Pass {
                report.add(level, "disk", message);
            } else {
                report.advise(
                    level,
                    "disk",
                    message,
                    "free up disk space or expand the state filesystem",
                );
            }
        }
        // Missing state was already diagnosed.
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => report.add(Info, "disk", format!("cannot check {role} disk space: {e}")),
    }
}

fn readable_db(report: &mut Report, path: &Path, root: bool) -> bool {
    match File::open(path) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false, // Already reported as missing.
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied && !root => {
            report.add(Info, "keys", format!("{}: {NOT_READABLE}", path.display()));
            false
        }
        Err(e) => {
            key_failure(report, format!("cannot open {}: {e}", path.display()));
            false
        }
    }
}

fn key_failure(report: &mut Report, reason: impl fmt::Display) {
    report.add(
        Fail,
        "keys",
        format!(
            "this binary cannot use this state (schema/integrity): {reason}; do not start this binary on it"
        ),
    );
}

#[derive(Default)]
struct ActiveKeys {
    ordinary: Option<String>,
    metadata: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key<'a> {
    id: &'a str,
    start: u64,
}

fn catalog_keys<'a>(
    rows: &'a Value,
    live: impl Fn(&Value) -> bool,
) -> impl Iterator<Item = Key<'a>> {
    rows.as_array()
        .into_iter()
        .flatten()
        .filter_map(move |row| {
            if !live(row) {
                return None;
            }
            Some(Key {
                id: row["key_id"].as_str()?,
                start: row["activation_hour"].as_u64()?.saturating_mul(HOUR),
            })
        })
}

fn short_id(id: &str) -> &str {
    id.get(..16).unwrap_or(id)
}

fn check_series<'a>(
    report: &mut Report,
    name: &str,
    keys: impl Iterator<Item = Key<'a>>,
    now: u64,
    no_active: &str,
) -> (Option<Key<'a>>, Vec<Key<'a>>) {
    let (current, mut scheduled): (Vec<_>, Vec<_>) = keys.partition(|key| key.start <= now);
    let current = current.into_iter().max_by_key(|key| key.start);
    if let Some(key) = current {
        let when = if key.start == 0 {
            "(genesis key from setup)".to_owned()
        } else {
            format!(
                "started {} ({} days ago)",
                utc(key.start),
                (now - key.start) / DAY
            )
        };
        report.add(
            Pass,
            "keys",
            format!("{name} current key {} {when}", short_id(key.id)),
        );
    } else {
        report.add(Fail, "keys", no_active);
    }
    scheduled.sort_by_key(|key| key.start);
    for key in &scheduled {
        report.add(
            Info,
            "keys",
            format!(
                "{name} scheduled key {} starts {}",
                short_id(key.id),
                utc(key.start)
            ),
        );
    }
    (current, scheduled)
}

fn check_keys(
    report: &mut Report,
    config: &Config,
    path: &Path,
    issuer: Option<&Path>,
    origin: Option<&Path>,
) -> (ActiveKeys, Option<Value>) {
    let catalog =
        issuer
            .zip(origin)
            .and_then(|(issuer, origin)| match rotation::catalog(issuer, origin) {
                Ok(catalog) => Some(catalog),
                Err(error) => {
                    key_failure(report, format!("{error:#}"));
                    None
                }
            });
    let combined_failed = issuer.is_some() && origin.is_some() && catalog.is_none();
    // Keep checking the healthy stores if the combined read failed.
    let mut partial = Value::Null;
    if catalog.is_none() {
        if issuer.is_some() {
            for (series, entry, file) in [
                (LiveSeries::Blind, "issuer", "issuer-keys.sqlite"),
                (
                    LiveSeries::Metadata,
                    "issuer_metadata",
                    "issuer-metadata-keys.sqlite",
                ),
                (
                    LiveSeries::Credit,
                    "issuer_credit",
                    "issuer-credit-keys.sqlite",
                ),
            ] {
                let db = config.issuer_state.join(file);
                if db.exists() {
                    match rotation::issuer_history(&db, series) {
                        Ok(rows) => partial[entry] = json!(rows),
                        Err(error) if !combined_failed => key_failure(report, format!("{error:#}")),
                        Err(_) => {} // The combined read already reported a failure.
                    }
                }
            }
        }
        if let Some(origin) = origin {
            match rotation::origin_history(origin) {
                Ok(rows) => partial["origin"] = json!(rows),
                Err(error) if !combined_failed => key_failure(report, format!("{error:#}")),
                Err(_) => {}
            }
        }
    }
    if let Some(origin) = origin {
        if let Some(lifetime) = check_origin_metadata(report, config, origin) {
            partial["origin_max_token_lifetime"] = json!(lifetime);
        }
    }
    let history = catalog.as_ref().unwrap_or(&partial);
    let now = unix_now();
    let mut active = ActiveKeys::default();
    for (entry, name, token_type, enabled) in [
        ("issuer", "Issuer type-2", Some(2), true),
        (
            "issuer_metadata",
            "Issuer metadata",
            Some(METADATA),
            config.public_metadata,
        ),
        (
            "issuer_credit",
            "Issuer credit",
            None,
            config.credit_amount > 0,
        ),
    ] {
        if !enabled || history[entry].is_null() {
            continue;
        }
        let (current, scheduled) = check_series(
            report,
            name,
            catalog_keys(&history[entry], |row| row["has_private"] == true),
            now,
            &format!("no active {name} key at this time (see issuer-key-status)"),
        );
        match token_type {
            Some(2) => active.ordinary = current.map(|key| key.id.to_owned()),
            Some(METADATA) => active.metadata = current.map(|key| key.id.to_owned()),
            _ => {}
        }
        if let Some(token_type) = token_type {
            if !history["origin"].is_null() {
                check_agreement(
                    report, config, history, token_type, now, current, &scheduled,
                );
            }
        }
    }
    if !history["origin"].is_null() {
        check_series(
            report,
            "Origin type-2",
            origin_keys(history, 2),
            now,
            "no advertising origin key at this time (see origin-key-status)",
        );
        if config.public_metadata {
            check_series(
                report,
                "Origin metadata",
                origin_keys(history, METADATA),
                now,
                "public_metadata requires an active metadata Origin key; set public_metadata before running setup",
            );
        }
    }
    if rotation::retirement_due(history, now) {
        report.advise(
            Warn,
            "keys",
            "a superseded key is due for retirement",
            retire_fix(path),
        );
    }
    (active, catalog)
}

fn origin_keys(history: &Value, token_type: u16) -> impl Iterator<Item = Key<'_>> {
    catalog_keys(&history["origin"], move |row| {
        row["token_type"] == token_type && row["retired"] == false
    })
}

fn check_agreement(
    report: &mut Report,
    config: &Config,
    history: &Value,
    token_type: u16,
    now: u64,
    current: Option<Key<'_>>,
    scheduled: &[Key<'_>],
) {
    let advertising = origin_keys(history, token_type)
        .filter(|key| key.start <= now)
        .max_by_key(|key| key.start);
    if let Some(key) = current {
        if advertising.is_none_or(|origin| origin.id != key.id) {
            report.advise(
                Fail,
                "keys",
                format!(
                    "the Origin does not advertise the Issuer's active key {}",
                    short_id(key.id)
                ),
                "check the Origin's key schedule and Issuer directory; see docs/troubleshooting.md",
            );
        }
    }
    if !config.follow_issuer {
        for key in scheduled {
            if !origin_keys(history, token_type).any(|origin| origin == *key) {
                report.advise(
                    Warn,
                    "keys",
                    format!(
                        "the Origin has not installed the Issuer's scheduled key {} for {}",
                        short_id(key.id),
                        utc(key.start)
                    ),
                    "enable follow_issuer or install the key on the Origin for the same start time before the Issuer switches",
                );
            }
        }
    }
}

fn check_origin_metadata(report: &mut Report, config: &Config, path: &Path) -> Option<u64> {
    type Metadata = (i64, Option<Vec<u8>>, i64);
    let result = inspect_sqlite(path, |db| {
        let (high_water, names, lifetime): Metadata = db.query_row(
            "SELECT high_water, names, max_token_lifetime FROM metadata WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        Ok((u64::try_from(high_water)?, names, u64::try_from(lifetime)?))
    });
    let (high_water, names, lifetime) = match result {
        Ok(metadata) => metadata,
        Err(error) => {
            key_failure(report, format!("cannot read Origin metadata: {error:#}"));
            return None;
        }
    };
    if unix_now() < high_water {
        report.advise(
            Fail,
            "keys",
            "clock is behind the origin high-water mark",
            "correct the system clock and wait until it catches up; do not edit the database",
        );
    }
    let expected = TokenChallenge::new(&config.issuer_name, &[], &config.origin_name);
    if names.is_some_and(|pinned| expected.is_ok_and(|names| pinned != names.serialize())) {
        report.add(
            Fail,
            "keys",
            "pinned names differ from the configuration: serve-origin will refuse to start; restore issuer_name/origin_name to the values used at setup",
        );
    }
    if lifetime != config.max_token_lifetime_hours * HOUR {
        report.advise(
            Fail,
            "keys",
            format!("the Origin stores a maximum token lifetime of {lifetime} seconds, but config specifies {} seconds", config.max_token_lifetime_hours * HOUR),
            "restore max_token_lifetime_hours to the value used at setup",
        );
    }
    Some(lifetime)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Convert the Unix day via a March-based Gregorian year. Each 400-year era is 146097 days.
fn utc(seconds: u64) -> String {
    let day = seconds / DAY + 719468;
    let era = day / 146097;
    let day_of_era = day % 146097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = (march_month + 2) % 12 + 1;
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    let hours = seconds / HOUR % 24;
    let minutes = seconds / 60 % 60;
    format!("{year:04}-{month:02}-{day:02} {hours:02}:{minutes:02} UTC")
}

fn retire_fix(path: &Path) -> String {
    format!(
        "systemctl start freebird-retire (the freebird-retire.timer does this hourly) or run retire {} with both services stopped",
        shell_path(path)
    )
}

fn check_backup(report: &mut Report, config: &Config, path: &Path, live: Option<&Value>) {
    let Some(dir) = &config.backup_dir else {
        report.advise(
            Warn,
            "backup",
            "backup_dir is empty; rotate and retire refuse without it",
            "create a private backup directory and set backup_dir in the configuration",
        );
        return;
    };
    match fs::metadata(dir) {
        Ok(meta) if meta.is_dir() => {}
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied && !running_as_root() => {
            report.add(Info, "backup", "run as root to inspect backups");
            return;
        }
        _ => {
            report.advise(
                Fail,
                "backup",
                format!("backup_dir {} is missing or not a directory", dir.display()),
                format!(
                    "create the backup directory at {} or correct backup_dir",
                    shell_path(dir)
                ),
            );
            return;
        }
    }
    match rotation::latest_backup(dir) {
        Ok(Some((backup, recorded))) => {
            let timestamp = backup
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_prefix("freebird-"))
                .and_then(|stamp| stamp.parse::<u64>().ok());
            if let Some(at) = timestamp {
                report.add(
                    Info,
                    "backup",
                    format!(
                        "newest backup: {} ({} days ago)",
                        utc(at),
                        unix_now().saturating_sub(at) / DAY
                    ),
                );
            }
            if live.is_some_and(|live| live != &recorded) {
                report.advise(
                    Warn,
                    "backup",
                    "the live key catalog differs from the newest backup",
                    retire_fix(path),
                );
            }
        }
        Ok(None) => report.advise(Warn, "backup", "no cold backup found", retire_fix(path)),
        Err(error) => report.advise(
            Warn,
            "backup",
            format!("cannot inspect the newest backup: {}", error),
            "check permissions and the catalog in backup_dir",
        ),
    }
}

fn check_systemd(report: &mut Report) {
    if compose() {
        if !Path::new("/etc/freebird/serving-enabled").exists() {
            report.advise(
                Warn,
                "compose",
                "serving-enabled is absent from the config directory; the issuer and origin containers wait until it exists",
                "on the host, create config/serving-enabled when ready to start serving",
            );
        }
        return;
    }
    if [
        "/etc/systemd/system/freebird-issuer.service",
        "/etc/systemd/system/freebird-origin.service",
    ]
    .iter()
    .any(|path| Path::new(path).exists())
        && !Path::new("/etc/freebird/serving-enabled").exists()
    {
        report.advise(
            Warn,
            "systemd",
            "/etc/freebird/serving-enabled is absent; systemd skips starting both services until it exists",
            "create /etc/freebird/serving-enabled when ready to start serving",
        );
    }
}

fn check_nginx(report: &mut Report, config: &Config, path: &Path, explicit: Option<&Path>) {
    let file = explicit.unwrap_or(Path::new("/etc/nginx/conf.d/freebird.conf"));
    let fix = format!(
        "freebird-privacy-pass-service render-nginx {} > {} && nginx -t && systemctl reload nginx",
        shell_path(path),
        shell_path(file)
    );
    let actual = match fs::read(file) {
        Ok(contents) => contents,
        Err(error) if explicit.is_none() && error.kind() == io::ErrorKind::NotFound => return,
        Err(error) => {
            report.advise(
                Warn,
                "nginx",
                format!("cannot read {}: {error}", file.display()),
                fix,
            );
            return;
        }
    };
    match config::render_nginx(config, &path.to_string_lossy()) {
        Ok(rendered) if actual == rendered.as_bytes() => {
            report.add(
                Pass,
                "nginx",
                format!("{} matches render-nginx", file.display()),
            );
        }
        Ok(_) => report.advise(
            Warn,
            "nginx",
            format!("{} differs from render-nginx", file.display()),
            fix,
        ),
        Err(error) => report.advise(
            Warn,
            "nginx",
            format!("cannot render the expected nginx configuration: {error}"),
            fix,
        ),
    }
}

fn http_client() -> reqwest::ClientBuilder {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
}

async fn directory(follower: &Follower, issuer_name: &str) -> Result<Vec<Announced>> {
    follow::parse_directory(&follower.fetch().await?, issuer_name)
}

fn report_directory(report: &mut Report, area: &'static str, keys: &[Announced]) {
    let now = unix_now();
    for key in keys {
        let id = hex(&key.key_id);
        let timing = key.not_before.filter(|at| *at > now).map_or_else(
            || "usable now".to_owned(),
            |at| format!("starts {}", utc(at)),
        );
        report.add(
            Info,
            area,
            format!(
                "serves type-{} key {} ({timing})",
                key.token_type,
                short_id(&id)
            ),
        );
    }
}

// The Issuer lists a scheduled key first, then its current key, like the follower expects.
fn current_key(keys: &[Announced], token_type: u16, now: u64) -> Option<[u8; 32]> {
    keys.iter()
        .find(|key| key.token_type == token_type && key.not_before.is_none_or(|at| at <= now))
        .map(|key| key.key_id)
}

async fn check_local_issuer(
    report: &mut Report,
    config: &Config,
    expected: &ActiveKeys,
    client: &Client,
) -> Option<Vec<Announced>> {
    const AREA: &str = "issuer (loopback)";
    let addr = config.issuer_listen;
    let url = format!("http://{addr}{DIRECTORY_PATH}");
    let fetch = Follower::new(&url, &config.issuer_name, config.key_notice, None, None);
    let follower = match fetch {
        Ok(follower) => follower,
        Err(error) => {
            report.add(
                Fail,
                AREA,
                format!("cannot configure the directory probe: {error}"),
            );
            return None;
        }
    };
    let keys = match directory(&follower, &config.issuer_name).await {
        Ok(keys) => {
            report_directory(report, AREA, &keys);
            let now = unix_now();
            for (series, id) in [(2, &expected.ordinary), (METADATA, &expected.metadata)] {
                let served = current_key(&keys, series, now).map(|key| hex(&key));
                if id.is_some() && *id != served {
                    report.advise(
                        Fail,
                        AREA,
                        format!("the served current type-{series} key differs from the Issuer's active key on disk"),
                        "restart the Issuer to load offline key changes",
                    );
                }
            }
            Some(keys)
        }
        Err(error) => {
            if error
                .downcast_ref::<reqwest::Error>()
                .is_some_and(|error| error.is_connect() || error.is_timeout())
            {
                report.advise(
                    Fail,
                    AREA,
                    format!("the Issuer is not running or not listening on {addr}"),
                    issuer_log(),
                );
                // A second request to the same unreachable listener adds no useful finding.
                return None;
            } else {
                report.advise(
                    Fail,
                    AREA,
                    format!("the Issuer directory is not usable: {error}"),
                    issuer_log(),
                );
            }
            None
        }
    };
    // Check only the status. A large/older history must not obscure a working route.
    match client
        .get(format!("http://{addr}{}", crate::key_history::PATH))
        .send()
        .await
    {
        Ok(response) if response.status() == StatusCode::OK => {
            report.add(Pass, AREA, "/freebird/key-history returned HTTP 200");
        }
        Ok(response) => report.advise(
            Warn,
            AREA,
            format!(
                "/freebird/key-history returned HTTP {}",
                response.status().as_u16()
            ),
            issuer_log(),
        ),
        Err(_) => report.advise(
            Warn,
            AREA,
            "/freebird/key-history is unavailable",
            issuer_log(),
        ),
    }
    keys
}

async fn check_remote_issuer(report: &mut Report, config: &Config) -> Option<Vec<Announced>> {
    const AREA: &str = "origin (loopback)";
    let result = async {
        let ca = config
            .issuer_ca
            .as_deref()
            .map(|path| fs::read(path).context("cannot read the issuer_ca file"))
            .transpose()?;
        let follower = Follower::new(
            &config.issuer_directory,
            &config.issuer_name,
            config.key_notice,
            ca.as_deref(),
            config.issuer_address,
        )?;
        directory(&follower, &config.issuer_name).await
    }
    .await;
    match result {
        Ok(keys) => {
            report.add(Info, AREA, "read the configured remote Issuer directory");
            Some(keys)
        }
        Err(error) => {
            report.advise(
                Fail, AREA, format!("cannot check trust against the configured Issuer directory: {error}"),
                "check issuer_directory, issuer_ca, and issuer_address; see docs/post-quantum.md for HTTPS requirements",
            );
            None
        }
    }
}

async fn check_local_origin(
    report: &mut Report,
    config: &Config,
    client: &Client,
) -> Option<[u8; 32]> {
    const AREA: &str = "origin (loopback)";
    let addr = config.origin_listen;
    // Like any visitor, this unauthenticated probe records at most one challenge row per hour.
    match client.get(format!("http://{addr}{PROTECTED}")).send().await {
        Ok(response) => origin_response(report, AREA, response, config, false),
        Err(_) => {
            report.advise(
                Fail,
                AREA,
                format!("the Origin is not running or not listening on {addr}"),
                origin_log(),
            );
            None
        }
    }
}

fn origin_response(
    report: &mut Report,
    area: &'static str,
    response: Response,
    config: &Config,
    public: bool,
) -> Option<[u8; 32]> {
    match response.status() {
        StatusCode::UNAUTHORIZED => {}
        StatusCode::NOT_FOUND if public => {
            report.add(
                Warn,
                area,
                "not served publicly (expected if your own server block protects routes instead)",
            );
            return None;
        }
        StatusCode::TOO_MANY_REQUESTS => {
            report.advise(
                Fail,
                area,
                "HTTP 429: the Origin is busy or rate-limited",
                "retry in a moment; check Origin load and nginx rate limits",
            );
            return None;
        }
        StatusCode::SERVICE_UNAVAILABLE => {
            report.advise(
                Fail,
                area,
                "HTTP 503: the Origin cannot serve a challenge",
                format!("check the Origin's clock and keys; {}", origin_log()),
            );
            return None;
        }
        status => {
            report.advise(
                Fail,
                area,
                format!("HTTP {}: expected 401 on {PROTECTED}", status.as_u16()),
                origin_log(),
            );
            return None;
        }
    }
    let parsed = (|| {
        let mut headers = response.headers().get_all(header::WWW_AUTHENTICATE).iter();
        let value = headers
            .next()
            .context("missing WWW-Authenticate")?
            .to_str()?;
        ensure!(
            headers.next().is_none(),
            "expected one WWW-Authenticate header"
        );
        challenge_key(value, &config.issuer_name, &config.origin_name)
    })();
    match parsed {
        Ok(key) => {
            report.add(
                Pass,
                area,
                format!(
                    "HTTP 401 with a PrivateToken challenge for key {}",
                    short_id(&hex(&key))
                ),
            );
            Some(key)
        }
        Err(error) => {
            report.advise(Fail, area, format!("HTTP 401 without a usable PrivateToken challenge: {error}"), "check the Origin's configured names and ensure the proxy passes one WWW-Authenticate header unchanged");
            None
        }
    }
}

// The reference Origin emits exactly these parameters on the unscoped test route.
// Use the common RFC 9577 wire parser after removing the HTTP framing.
fn challenge_key(value: &str, issuer: &str, origin: &str) -> Result<[u8; 32]> {
    let value = value
        .strip_prefix("PrivateToken challenge=\"")
        .context("expected PrivateToken challenge")?;
    let (challenge, rest) = value
        .split_once("\", token-key=\"")
        .context("missing token-key")?;
    let (spki, age) = rest.split_once("\", max-age=").context("missing max-age")?;
    ensure!(
        age.bytes().all(|b| b.is_ascii_digit()) && age.parse::<u64>().is_ok_and(|n| n > 0),
        "invalid max-age"
    );
    let decode = |s| -> Result<Vec<u8>> {
        let bytes = Base64Url::decode_vec(s).context("invalid base64url in challenge")?;
        ensure!(
            Base64Url::encode_string(&bytes) == s,
            "noncanonical base64url in challenge"
        );
        Ok(bytes)
    };
    let challenge =
        TokenChallenge::parse(&decode(challenge)?).context("invalid challenge encoding")?;
    ensure!(
        challenge.token_type() == 2,
        "expected a type-2 token challenge"
    );
    ensure!(
        challenge.issuer_name() == issuer && challenge.origin_info() == origin,
        "challenge names do not match issuer_name and origin_name; browsers' clients refuse a challenge naming another host"
    );
    let spki = decode(spki)?;
    let public = PublicKey::from_spki(&spki).context("invalid type-2 token-key")?;
    ensure!(
        public.to_spki() == spki.as_slice(),
        "token-key is not canonical SPKI"
    );
    Ok(public.key_id())
}

fn verify_trust(origin: [u8; 32], issuer: [u8; 32]) -> Result<()> {
    ensure!(
        origin == issuer,
        "tokens issued now will be refused: the Origin challenges with key {} but the Issuer signs with key {}",
        short_id(&hex(&origin)),
        short_id(&hex(&issuer))
    );
    Ok(())
}

fn check_trust(
    report: &mut Report,
    area: &'static str,
    origin: Option<[u8; 32]>,
    directory: Option<&[Announced]>,
) {
    let Some(directory) = directory else {
        if origin.is_some() {
            report.add(
                Info,
                area,
                "cannot check challenge trust without the Issuer directory",
            );
        }
        return;
    };
    let Some(issuer) = current_key(directory, 2, unix_now()) else {
        report.add(
            Fail,
            area,
            "the Issuer directory does not serve a current type-2 key",
        );
        return;
    };
    if let Some(origin) = origin {
        match verify_trust(origin, issuer) {
            Ok(()) => report.add(Pass, area, "the Origin challenges with the Issuer's current key"),
            Err(error) => report.advise(
                Fail, area, error.to_string(), "check the Issuer and Origin key schedules; if a rotation started within the last minute, run doctor again",
            ),
        }
    }
}

const OUTCOMES: [&str; 8] = [
    "accepted",
    "no_token",
    "malformed",
    "replayed",
    "expired",
    "unknown_key",
    "bad_signature",
    "wrong_scope",
];

fn parse_metrics(text: &str) -> Option<[u64; OUTCOMES.len()]> {
    let mut found = false;
    let mut counts = [0; OUTCOMES.len()];
    for (label, count) in text.lines().filter_map(|line| {
        let line = line.strip_prefix("freebird_origin_requests_total{outcome=\"")?;
        let (label, value) = line.split_once("\"}")?;
        let count = value
            .strip_prefix(char::is_whitespace)?
            .trim()
            .parse()
            .ok()?;
        Some((label, count))
    }) {
        if let Some(index) = OUTCOMES.iter().position(|name| *name == label) {
            found = true;
            counts[index] = count;
        }
    }
    found.then_some(counts)
}

async fn check_metrics(report: &mut Report, config: &Config, client: &Client) {
    const AREA: &str = "origin metrics";
    const LIMIT: usize = 64 * 1024;
    let counts = async {
        let mut response = client
            .get(format!("http://{}/freebird/metrics", config.origin_listen))
            .send()
            .await
            .ok()?;
        if response.status() != StatusCode::OK {
            return None;
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if chunk.len() > LIMIT - bytes.len() {
                return None;
            }
            bytes.extend_from_slice(&chunk);
        }
        parse_metrics(std::str::from_utf8(&bytes).ok()?)
    }
    .await;
    let Some(counts) = counts else {
        report.add(Info, AREA, "metrics unavailable");
        return;
    };
    let values = OUTCOMES
        .iter()
        .zip(counts)
        .map(|(name, count)| format!("{name}={count}"))
        .collect::<Vec<_>>()
        .join(", ");
    report.add(Info, AREA, format!("requests since start: {values}"));
    if OUTCOMES
        .iter()
        .zip(counts)
        .any(|(&name, count)| count > 0 && matches!(name, "unknown_key" | "bad_signature"))
    {
        report.advise(
            Warn, AREA, "requests have been refused for an unknown key or a bad signature",
            "clients hold tokens from another Issuer or from a key this Origin no longer trusts; check rotation and issuer_name",
        );
    }
}

async fn check_public(
    report: &mut Report,
    config: &Config,
    options: &Options,
    local_directory: Option<&[Announced]>,
    local_key: Option<[u8; 32]>,
) {
    const ISSUER: &str = "issuer (public)";
    const ORIGIN: &str = "origin (public)";
    let ca = match options.ca.as_deref().map(fs::read).transpose() {
        Ok(ca) => ca,
        Err(error) => {
            report.advise(
                Fail,
                "public",
                format!("cannot read --ca PEM file: {error}"),
                "supply a readable PEM CA bundle or omit --ca to use Web PKI roots",
            );
            return;
        }
    };
    let issuer_url = format!("https://{}{DIRECTORY_PATH}", config.issuer_name);
    let result = async {
        let follower = Follower::new(
            &issuer_url,
            &config.issuer_name,
            config.key_notice,
            ca.as_deref(),
            options.connect,
        )?;
        directory(&follower, &config.issuer_name).await
    }
    .await;
    let public_directory = match result {
        Ok(keys) => {
            report_directory(report, ISSUER, &keys);
            if let Some(local) = local_directory {
                if local == keys {
                    report.add(
                        Pass,
                        ISSUER,
                        "the public directory's keys match the checked Issuer directory",
                    );
                } else {
                    report.advise(Fail, ISSUER, "the public directory's keys differ from the checked Issuer directory", "check the nginx upstream, DNS and caches; if a rotation just started, run doctor again");
                }
            }
            Some(keys)
        }
        Err(error) => {
            public_error(report, ISSUER, &config.issuer_name, &error);
            None
        }
    };
    if !config.origin_site {
        report.add(
            Info,
            "public",
            format!(
                "origin_site = false; your own site serves {}. Test a protected route with examples/sidecar_client (docs/protect-a-service.md).",
                config.origin_name
            ),
        );
        return;
    }
    let url = format!("https://{}{PROTECTED}", config.origin_name);
    let result = async {
        let url = Url::parse(&url)?;
        let roots = ca.as_deref().map(tls::certificates).transpose()?;
        let mut client = http_client()
            .https_only(true)
            .use_preconfigured_tls(tls::client_config(roots.as_deref())?);
        if let Some(ip) = options.connect {
            let addr = SocketAddr::new(
                ip,
                url.port_or_known_default().context("missing Origin port")?,
            );
            client = client.resolve(url.host_str().context("missing Origin host")?, addr);
        }
        Ok(client.build()?.get(url).send().await?)
    }
    .await;
    match result {
        Ok(response) => {
            let key = origin_response(report, ORIGIN, response, config, true);
            if let (Some(key), Some(local)) = (key, local_key) {
                if key == local {
                    report.add(Pass, ORIGIN, "the public challenge key matches loopback");
                } else {
                    report.advise(Fail, ORIGIN, "the public challenge key differs from loopback", "check the nginx upstream and caches; if a rotation just started, run doctor again");
                }
            }
            if key.is_some() {
                check_trust(report, ORIGIN, key, public_directory.as_deref());
            }
        }
        Err(error) => public_error(report, ORIGIN, &config.origin_name, &error),
    }
}

fn public_error(report: &mut Report, area: &'static str, name: &str, error: &anyhow::Error) {
    // Classify the connection errors, without printing URLs, response bodies, or raw TLS errors.
    let (message, fix) = if error.chain().any(|cause| cause.to_string() == "dns error") {
        (
            "DNS lookup failed".to_owned(),
            "check DNS records, or use --connect <ip> to test before publishing DNS",
        )
    } else if error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
    }) {
        (
            "connection refused (nginx not running or firewall)".to_owned(),
            "check nginx is listening on the public HTTPS port and that the firewall allows it",
        )
    } else if error.chain().any(|cause| {
        cause.is::<rustls::Error>()
            || cause
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.get_ref().is_some_and(|inner| inner.is::<rustls::Error>()))
    }) {
        ("TLS handshake failed".to_owned(), "check certificate name, expiry, and CA trust, and enable hybrid post-quantum TLS (see docs/post-quantum.md)")
    } else if error.to_string() == "the Issuer directory returned HTTP 404" {
        (
            "HTTP 404: the nginx file may not have been rendered or reloaded".to_owned(),
            "run render-nginx for this configuration, then nginx -t && systemctl reload nginx",
        )
    } else if let Some(error) = error.downcast_ref::<reqwest::Error>() {
        let message = if error.is_timeout() {
            "request timed out"
        } else {
            "HTTPS connection or response failed"
        };
        (
            message.to_owned(),
            "check the public address, firewall and nginx logs",
        )
    } else {
        (
            error.to_string(),
            "check the public route and any --ca certificate bundle",
        )
    };
    report.advise(Fail, area, format!("{name}: {message}"), fix);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        admission::AdmissionStore, config::Settings, issuer::Issuer, key_store::KeyStore,
        origin::Origin, SPAWN_LOCK,
    };
    use freebird_common::privacy_pass::build_challenge_header;
    use std::os::unix::fs::DirBuilderExt;
    use tempfile::TempDir;

    fn settings() -> Settings {
        let mut settings = Settings::new("issuer.example", "origin.example");
        settings.issuer_state = "issuer".into();
        settings.origin_state = "origin".into();
        settings.issuer_user = "freebird-test-no-issuer-user".into();
        settings.origin_user = "freebird-test-no-origin-user".into();
        settings
    }

    fn write_config(temp: &TempDir, settings: &Settings) -> PathBuf {
        let path = temp.path().join("freebird.conf");
        fs::write(&path, settings.file_text()).unwrap();
        path
    }

    fn offline_report(path: &Path) -> Report {
        let mut report = Report::default();
        let config = check_config(&mut report, path).unwrap();
        offline(&mut report, &config, path, None);
        report
    }

    fn initialized(config: &Config) -> ([u8; 32], Vec<u8>) {
        let _guard = SPAWN_LOCK.blocking_read();
        let issuer = &config.issuer_state;
        let origin = &config.origin_state;
        for dir in [issuer, origin] {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        AdmissionStore::initialize(issuer.join("admission.sqlite"), issuer.join("generation"))
            .unwrap();
        Issuer::initialize_key(issuer.join("issuer-keys.sqlite")).unwrap();
        let (id, spki) = {
            let store = KeyStore::open(issuer.join("issuer-keys.sqlite")).unwrap();
            let id = store.manifest(unix_now()).unwrap().keys[0].key_id;
            (id, store.spki(id).unwrap())
        };
        Origin::initialize_with_max_token_lifetime(
            origin.join("origin.sqlite"),
            origin.join("context"),
            &spki,
            id,
            config.max_token_lifetime_hours,
        )
        .unwrap();
        Origin::open(
            origin.join("origin.sqlite"),
            origin.join("context"),
            &config.issuer_name,
            &config.origin_name,
        )
        .unwrap();
        (id, spki)
    }

    #[tokio::test]
    async fn invalid_config_stops_after_a_single_finding() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("bad.conf");
        fs::write(&path, "# comment\npwo = true\n").unwrap();
        let report = run(
            &path,
            Options {
                public: true,
                ..Options::default()
            },
        )
        .await;
        assert_eq!(report.findings.len(), 1);
        let finding = &report.findings[0];
        assert_eq!((finding.level, finding.area), (Fail, "config"));
        assert!(finding.message.contains("line 2"));
        assert_eq!(
            finding.fix.as_deref(),
            Some("compare with deploy/freebird.conf.example")
        );
    }

    #[test]
    fn missing_state_has_setup_fix_for_both_roles() {
        let temp = tempfile::tempdir().unwrap();
        let path = write_config(&temp, &settings());
        let report = offline_report(&path);
        let failures: Vec<_> = report
            .findings
            .iter()
            .filter(|finding| finding.level == Fail)
            .collect();
        assert_eq!(failures.len(), 2, "{report}");
        for (finding, role) in failures.into_iter().zip(["Issuer", "Origin"]) {
            assert!(finding.message.starts_with(role));
            assert_eq!(
                finding.fix.as_deref(),
                Some(format!("run setup {}", shell_path(&path)).as_str())
            );
        }
    }

    #[test]
    fn freshly_initialized_state_checks_out_and_pins_names() {
        let temp = tempfile::tempdir().unwrap();
        let mut settings = settings();
        let path = write_config(&temp, &settings);
        let config = Config::load(&path).unwrap();
        let (id, spki) = initialized(&config);
        let files = || {
            [&config.issuer_state, &config.origin_state]
                .into_iter()
                .flat_map(|dir| fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()))
                .collect::<std::collections::BTreeSet<_>>()
        };
        let before = files();
        let report = offline_report(&path);
        assert!(!report.has_failures(), "{report}");
        assert_eq!(files(), before, "inspection must not create WAL sidecars");
        assert_eq!(
            report
                .findings
                .iter()
                .filter(|finding| finding.area == "keys" && finding.level == Pass)
                .count(),
            2
        );

        let build_header = |issuer, origin| {
            build_challenge_header(
                &TokenChallenge::new(issuer, b"", origin).unwrap(),
                &spki,
                60,
            )
        };
        let challenge = build_header(&config.issuer_name, &config.origin_name);
        assert_eq!(
            challenge_key(&challenge, &config.issuer_name, &config.origin_name).unwrap(),
            id
        );
        assert!(challenge_key(&challenge, &config.issuer_name, "wrong.example").is_err());
        assert!(challenge_key(
            &format!("{challenge}, Basic realm=\"test\""),
            &config.issuer_name,
            &config.origin_name
        )
        .is_err());

        settings.origin_name = "new-origin.example".into();
        write_config(&temp, &settings);
        let report = offline_report(&path);
        assert!(report.findings.iter().any(|finding| finding.level == Fail
            && finding.message.contains("restore issuer_name/origin_name")));
    }

    #[test]
    fn feature_enabled_without_state_predicts_the_refusal() {
        let temp = tempfile::tempdir().unwrap();
        let mut settings = settings();
        let path = write_config(&temp, &settings);
        initialized(&Config::load(&path).unwrap());
        settings.pow = true;
        settings.app_admission = true;
        settings.exchange = true;
        write_config(&temp, &settings);
        let report = offline_report(&path);
        let failures: Vec<_> = report
            .findings
            .iter()
            .filter(|finding| finding.level == Fail)
            .collect();
        assert_eq!(failures.len(), 3, "{report}");
        for (finding, (setting, init)) in failures.into_iter().zip([
            ("pow", "init-issuer-pow"),
            ("app_admission", "init-issuer-app-admission"),
            ("exchange", "init-issuer-exchange"),
        ]) {
            assert_eq!(finding.area, "state");
            let fix = finding.fix.as_ref().unwrap();
            assert!(
                fix.contains(init) && fix.contains(&format!("{setting} = false")),
                "{fix}"
            );
        }
    }

    #[test]
    fn challenge_trust_uses_the_current_key_not_a_future_one() {
        let announced = |id, not_before| Announced {
            token_type: 2,
            key_id: [id; 32],
            spki: Vec::new(),
            not_before,
        };
        let keys = [announced(42, Some(20)), announced(13, None)];
        assert_eq!(current_key(&keys, 2, 19), Some([13; 32]));
        assert!(verify_trust([13; 32], current_key(&keys, 2, 19).unwrap()).is_ok());
        let error = verify_trust([13; 32], current_key(&keys, 2, 20).unwrap()).unwrap_err();
        assert!(error
            .to_string()
            .contains("key 0d0d0d0d0d0d0d0d but the Issuer signs with key 2a2a2a2a2a2a2a2a"));
    }

    #[test]
    fn parses_known_request_counts_only() {
        assert_eq!(
            parse_metrics(concat!(
                "# HELP freebird_origin_requests_total request counts\n",
                "freebird_origin_requests_total{outcome=\"accepted\"} 23\n",
                "freebird_origin_requests_total{outcome=\"replayed\"} 1\r\n",
                "freebird_origin_requests_total{outcome=\"unknown_key\"} \t18446744073709551615\n",
                "freebird_origin_requests_total{outcome=\"bad_signature\"} 8\n",
                "freebird_origin_requests_total{outcome=\"wrong_scope\"} -3\n",
                "freebird_origin_requests_total{outcome=\"other\"} 2\n",
                "different_counter{outcome=\"expired\"} 7\n",
            )),
            Some([23, 0, 0, 1, 0, u64::MAX, 8, 0])
        );
        assert_eq!(
            parse_metrics("freebird_origin_requests_total{outcome=\"accepted\"}nonnumeric"),
            None
        );
        assert_eq!(parse_metrics("# no origin counters"), None);
    }

    #[test]
    fn formats_utc_dates_across_leap_days_and_centuries() {
        for (time, expected) in [
            (0, "1970-01-01 00:00 UTC"),
            (86400 - 1, "1970-01-01 23:59 UTC"),
            (951827696, "2000-02-29 12:34 UTC"),
            (1709251200, "2024-03-01 00:00 UTC"),
            (4107542400, "2100-03-01 00:00 UTC"),
        ] {
            assert_eq!(utc(time), expected);
        }
    }
}
