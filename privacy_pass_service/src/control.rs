//! Operators use the issuer's local socket to provision invitations and manage application admission.
//! A request that does not match the single-line format gets an `error` reply.

use crate::admission::AdmissionStore;
use crate::app_admission::{
    self, AppClients, AppRow, ExpiryRefusal, ScopedError, ScopedPolicy, MAX_DAILY_CAP,
};
use crate::config::PublicName;
use crate::exchange::{self, Evidence, Exchange, Output, SourceChanges, SourceSettings, Start};
use crate::issuer::{
    Issuer, LiveError, LiveSeries, CREDIT_NOT_BOUNDARY, CREDIT_OFF, CREDIT_STATUS_UNREADABLE,
    METADATA_OFF, METADATA_STATUS_UNREADABLE, RELOAD_FAILED,
};
use crate::key_status;
use crate::key_store::{
    ACTIVATE_CANDIDATE_MISMATCH, ACTIVATE_REFUSED, RETIRE_REFUSED, STAGE_REFUSED, STATUS_UNREADABLE,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use freebird_common::privacy_pass::extensions::valid_scope;
use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::timeout,
};

const SOCKET: &str = "control.sock";
const REQUEST: &[u8] = b"provision\n";
/// Caps request reads at 256 bytes: the longest `app-add` line is 80 bytes including its newline, and a
/// `provision-scoped` line can carry a 128-byte scope, a space, and an expiry.
const REQUEST_LIMIT: usize = 256;
/// Exchange-add carries an encoded CA and a fetched public key.
const EXCHANGE_ADD_LIMIT: usize = 16 * 1024;
const EXCHANGE_SET_LIMIT: usize = 512;
/// Caps reply reads at 65,536 bytes, enough for an `app-list` reply with all 256 rows.
const RESPONSE_LIMIT: u64 = 65_536;
const ERROR: &str = "error\n";
const TIMEOUT: Duration = Duration::from_secs(5);
pub const LIVE_ERROR: &str =
    "live provisioning failed; is the issuer running and are you its service user?";
pub const APP_ERROR: &str =
    "app admission command failed; check arguments and state, and whether the issuer is running";
pub const EXCHANGE_ERROR: &str =
    "exchange command failed; check arguments and state, and the running issuer's batch_size";
const HISTORY_WARNING: &str = "warning: the exchange source serves no valid key history\n";
const AMPLIFICATION_NOTE: &str =
    "note: no valid exchange trust list available for the amplification check\n";
const AMPLIFICATION_REFUSAL: &str =
    "direct exchange cycle can amplify tokens; pass --allow-amplification to proceed";
const AMPLIFICATION_OFFLINE: &str =
    "the offline exchange store does not know this Issuer's name; run while the Issuer serves or pass --allow-amplification";
const OUTPUT_REFUSAL: &str = "the running Issuer cannot serve this exchange output";
const EXCHANGE_NETWORK_WAIT: Duration = Duration::from_secs(30);
pub const SCOPE_ARGUMENT: &str = "--scope must be 1 to 128 visible ASCII characters with no spaces";
pub const EXPIRES_ARGUMENT: &str =
    "--expires must be a nonzero whole hour as Unix seconds, such as 1798761600";
pub const SCOPED_METADATA_OFF: &str =
    "scoped invitations need public metadata, and the running Issuer has it off";
pub const SCOPED_NEEDS_LIFETIME: &str =
    "--expires needs max_token_lifetime_hours above 0 on the running Issuer; without a lifetime cap, scoped invitations do not expire";
pub const SCOPED_EXPIRY_RANGE: &str =
    "--expires must be a whole hour from one hour from now up to the Issuer's lifetime cap";
pub const SCOPED_ERROR: &str =
    "scoped live provisioning failed; is the issuer running and are you its service user?";
pub const KEY_ERROR: &str =
    "key command failed; is the issuer running, and are you its service user?";
/// A metadata key takes 10 to 60 seconds to generate in release, so a stage waits up to this long.
pub const KEY_STAGE_TIMEOUT: Duration = Duration::from_secs(180);
/// The wait for every other key change, which only touches the store.
pub const KEY_CHANGE_TIMEOUT: Duration = Duration::from_secs(5);
/// Every refusal message that a key command can return, so that the client maps replies back to the
/// same constants, with no need to echo arbitrary text.
const KEY_MESSAGES: &[&str] = &[
    STAGE_REFUSED,
    ACTIVATE_CANDIDATE_MISMATCH,
    ACTIVATE_REFUSED,
    RETIRE_REFUSED,
    STATUS_UNREADABLE,
    METADATA_OFF,
    METADATA_STATUS_UNREADABLE,
    CREDIT_STATUS_UNREADABLE,
    CREDIT_OFF,
    CREDIT_NOT_BOUNDARY,
    RELOAD_FAILED,
    KEY_ERROR,
];

pub struct ControlListener {
    listener: UnixListener,
    owner_uid: u32,
}

impl ControlListener {
    /// Hold the admission store's lock before binding so that the socket of a running issuer is not replaced.
    pub fn bind(dir: &Path) -> io::Result<Self> {
        let path = dir.join(SOCKET);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(&path)?,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "control path is not a socket",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&path)?;
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_socket() {
            return Err(io::Error::other("control path is not a socket"));
        }
        // The state directory's `0700` permissions block other users from reaching the socket
        // between binding it and setting its mode to `0600`.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            listener,
            owner_uid: metadata.uid(),
        })
    }

    /// Handles one connection at a time to limit the number of open connections and provisioning jobs.
    /// Accept errors stop the server. Errors in a request, store operation, or reply leave it running.
    /// Pass `None` for `apps` to disable application commands. `scoped` applies to `provision-scoped`.
    /// Pass the running Issuer as `keys` to enable the key commands, which change its key series live.
    /// Connections are served one at a time, so each key change finishes before the next begins.
    pub async fn serve(
        self,
        store: Arc<AdmissionStore>,
        apps: Option<Arc<AppClients>>,
        scoped: ScopedPolicy,
        keys: Option<Arc<Issuer>>,
    ) -> io::Result<()> {
        loop {
            let (stream, _) = self.listener.accept().await?;
            // Accept only a verified UID that matches the socket owner, even for root.
            if !matches!(stream.peer_cred(), Ok(cred) if cred.uid() == self.owner_uid) {
                continue;
            }
            handle(stream, store.clone(), apps.clone(), scoped, keys.clone()).await;
        }
    }
}

/// Accepts `provision-scoped <scope>` or `provision-scoped <scope> <expires>`, separated by single
/// spaces and ended by one newline. The scope is visible ASCII, so it cannot contain a space.
pub fn parse_scoped(bytes: &[u8]) -> Option<(Vec<u8>, Option<u64>)> {
    let line = std::str::from_utf8(bytes.strip_suffix(b"\n")?).ok()?;
    let fields: Vec<&str> = line.split(' ').collect();
    match fields.as_slice() {
        ["provision-scoped", scope] if valid_scope(scope.as_bytes()) => {
            Some((scope.as_bytes().to_vec(), None))
        }
        ["provision-scoped", scope, expires] if valid_scope(scope.as_bytes()) => Some((
            scope.as_bytes().to_vec(),
            Some(app_admission::parse_expiry(expires)?),
        )),
        _ => None,
    }
}

/// One live key request. Each change is refused exactly when the offline command refuses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyCommand {
    Status,
    Stage(LiveSeries),
    Schedule {
        series: LiveSeries,
        key_id: [u8; 32],
        at: u64,
    },
    Retire {
        series: LiveSeries,
        key_id: [u8; 32],
    },
}

fn series_named(text: &str) -> Option<LiveSeries> {
    match text {
        "blind" => Some(LiveSeries::Blind),
        "metadata" => Some(LiveSeries::Metadata),
        "credit" => Some(LiveSeries::Credit),
        _ => None,
    }
}

/// Accepts `key-status`, `stage-key <series>`, `schedule-key <series> <key-id> <at>`, or
/// `retire-key <series> <key-id>`, separated by single spaces and ended by one newline. The series is
/// `blind` or `metadata`, the key ID is 64 hex digits, and `at` is decimal Unix seconds.
pub fn parse_key(bytes: &[u8]) -> Option<KeyCommand> {
    let line = std::str::from_utf8(bytes.strip_suffix(b"\n")?).ok()?;
    let fields: Vec<&str> = line.split(' ').collect();
    match fields.as_slice() {
        ["key-status"] => Some(KeyCommand::Status),
        ["stage-key", series] => Some(KeyCommand::Stage(series_named(series)?)),
        ["schedule-key", series, id, at] => {
            if at.is_empty() || !at.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            Some(KeyCommand::Schedule {
                series: series_named(series)?,
                key_id: key_status::parse_key_id(id)?,
                at: at.parse().ok()?,
            })
        }
        ["retire-key", series, id] => Some(KeyCommand::Retire {
            series: series_named(series)?,
            key_id: key_status::parse_key_id(id)?,
        }),
        _ => None,
    }
}

fn failure_reply(error: LiveError) -> String {
    match error {
        LiveError::Refused(message) => format!("refused {message}\n"),
        LiveError::Failed(message) => format!("failed {message}\n"),
    }
}

/// Runs one key command against the running Issuer. Replies are `ok`, `ok <key-id>` for a new key,
/// the status listing ending in `end`, `refused <message>` when nothing changed, or
/// `failed <message>` when a change was committed but could not be reloaded.
fn key_reply(issuer: &Issuer, command: KeyCommand, now: u64) -> String {
    match command {
        KeyCommand::Status => match issuer.status_text(now) {
            Ok(text) => format!("{text}end\n"),
            Err(message) => format!("refused {message}\n"),
        },
        KeyCommand::Stage(series) => match issuer.live_stage(series, now) {
            Ok(id) => format!("ok {}\n", key_status::public_id(&id)),
            Err(error) => failure_reply(error),
        },
        KeyCommand::Schedule { series, key_id, at } => {
            match issuer.live_schedule(series, key_id, at, now) {
                Ok(()) => "ok\n".to_owned(),
                Err(error) => failure_reply(error),
            }
        }
        KeyCommand::Retire { series, key_id } => match issuer.live_retire(series, key_id, now) {
            Ok(()) => "ok\n".to_owned(),
            Err(error) => failure_reply(error),
        },
    }
}

async fn key_task(issuer: Arc<Issuer>, command: KeyCommand) -> String {
    tokio::task::spawn_blocking(move || {
        let now = app_admission::now_seconds().and_then(|now| u64::try_from(now).ok())?;
        Some(key_reply(&issuer, command, now))
    })
    .await
    .ok()
    .flatten()
    .unwrap_or_else(|| ERROR.to_owned())
}

/// Issues one scoped invitation under the same rules as app admission. The reply is `ok <code>`, or
/// `ok <code> <expires>` when the code expires, or `refused <reason>` with a fixed reason.
async fn scoped_reply(
    store: Arc<AdmissionStore>,
    scoped: ScopedPolicy,
    scope: Vec<u8>,
    explicit: Option<u64>,
) -> String {
    let result = tokio::task::spawn_blocking(move || {
        let seconds = app_admission::now_seconds().ok_or(ScopedError::Unavailable)?;
        app_admission::provision_scoped(&store, scoped, seconds, &scope, explicit)
    })
    .await;
    match result {
        Ok(Ok((code, None))) => format!("ok {code}\n"),
        Ok(Ok((code, Some(expires)))) => format!("ok {code} {expires}\n"),
        Ok(Err(ScopedError::MetadataOff)) => "refused metadata-off\n".to_owned(),
        Ok(Err(ScopedError::Scope)) => "refused scope\n".to_owned(),
        Ok(Err(ScopedError::Expiry(ExpiryRefusal::NeedsLifetime))) => {
            "refused expiry-needs-lifetime\n".to_owned()
        }
        Ok(Err(ScopedError::Expiry(ExpiryRefusal::OutOfRange))) => {
            "refused expiry-out-of-range\n".to_owned()
        }
        Ok(Err(ScopedError::Unavailable)) | Err(_) => ERROR.to_owned(),
    }
}

fn valid_request(bytes: &[u8]) -> bool {
    bytes == REQUEST
}

/// Represents a management command whose name and cap, when present, are validated during parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppCommand {
    Add { name: String, cap: i64 },
    Revoke { name: String },
    Cap { name: String, cap: i64 },
    List,
}

/// Accepts decimal caps in `1..=MAX_DAILY_CAP` with no sign or leading zeros.
fn parse_cap(text: &str) -> Option<i64> {
    if text.is_empty()
        || text.len() > 6
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    let cap: i64 = text.parse().ok()?;
    (1..=MAX_DAILY_CAP).contains(&cap).then_some(cap)
}

/// Accepts one command line that separates fields with single spaces and ends in one `\n`.
pub fn parse_app(bytes: &[u8]) -> Option<AppCommand> {
    let line = std::str::from_utf8(bytes.strip_suffix(b"\n")?).ok()?;
    if line.contains('\n') {
        return None;
    }
    let name = |text: &str| app_admission::valid_name(text).then(|| text.to_owned());
    let fields: Vec<&str> = line.split(' ').collect();
    match fields.as_slice() {
        ["app-add", name_text, cap] => Some(AppCommand::Add {
            name: name(name_text)?,
            cap: parse_cap(cap)?,
        }),
        ["app-revoke", name_text] => Some(AppCommand::Revoke {
            name: name(name_text)?,
        }),
        ["app-cap", name_text, cap] => Some(AppCommand::Cap {
            name: name(name_text)?,
            cap: parse_cap(cap)?,
        }),
        ["app-list"] => Some(AppCommand::List),
        _ => None,
    }
}

/// Runs the command and formats its reply, or returns `None` to signal `error`.
/// Only a successful `app-add` includes a secret in its reply.
pub fn run_app(clients: &AppClients, command: AppCommand, now: i64) -> Option<String> {
    match command {
        AppCommand::Add { name, cap } => clients
            .add(&name, cap)
            .ok()
            .flatten()
            .map(|key| format!("ok {key}\n")),
        AppCommand::Revoke { name } => clients
            .revoke(&name)
            .ok()
            .filter(|changed| *changed)
            .map(|_| "ok\n".to_owned()),
        AppCommand::Cap { name, cap } => clients
            .set_cap(&name, cap)
            .ok()
            .filter(|changed| *changed)
            .map(|_| "ok\n".to_owned()),
        AppCommand::List => clients.list(now).ok().map(|rows| {
            let mut reply = String::new();
            for AppRow {
                name,
                daily_cap,
                issued,
                revoked,
            } in rows
            {
                let state = if revoked { "revoked" } else { "active" };
                reply.push_str(&format!("app {name} {daily_cap} {issued} {state}\n"));
            }
            reply.push_str("end\n");
            reply
        }),
    }
}

enum ExchangeCommand {
    Add {
        settings: SourceSettings,
        spki: Vec<u8>,
        start: Start,
        allow_amplification: bool,
    },
    Set {
        name: String,
        changes: SourceChanges,
        allow_amplification: bool,
    },
    Remove {
        name: String,
    },
    List,
}

pub(crate) struct LiveExchangePolicy {
    pub max_rate: usize,
    pub metadata: bool,
    pub max_lifetime: u64,
    pub credit: bool,
    pub issuer_name: String,
}

pub fn parse_exchange_rate(text: &str) -> Option<usize> {
    let rate: usize = text.parse().ok()?;
    (rate.to_string() == text && exchange::valid_rate(rate)).then_some(rate)
}

pub fn parse_exchange_cap(text: &str) -> Option<i64> {
    parse_cap(text)
}

pub fn parse_exchange_notice(text: &str) -> Option<u16> {
    let hours: u16 = text.parse().ok()?;
    (hours.to_string() == text && exchange::valid_notice_hours(hours)).then_some(hours)
}

fn parse_unsigned_seconds(text: &str) -> Option<i64> {
    let at: i64 = text.parse().ok()?;
    (at >= 0 && at.to_string() == text).then_some(at)
}

pub fn parse_exchange_cutoff(text: &str) -> Option<Option<i64>> {
    if text == "none" {
        Some(None)
    } else {
        parse_unsigned_seconds(text).map(Some)
    }
}

pub fn parse_exchange_expiry(text: &str) -> Option<Option<i64>> {
    if text == "none" {
        Some(None)
    } else {
        i64::try_from(app_admission::parse_expiry(text)?)
            .ok()
            .map(Some)
    }
}

fn number<T: ToString>(value: Option<T>, empty: &str) -> String {
    value.map_or_else(|| empty.to_owned(), |value| value.to_string())
}

fn exchange_add_request(
    settings: &SourceSettings,
    spki: &[u8],
    start: Start,
    allow_amplification: bool,
) -> String {
    let ca = settings
        .ca_pem
        .as_deref()
        .map_or_else(|| "-".to_owned(), Base64UrlUnpadded::encode_string);
    let public = Base64UrlUnpadded::encode_string(spki);
    format!(
        "exchange-add {} {} {} {} {} {} {} {} {} {public} {ca} {} {} {}\n",
        settings.name,
        settings.issuer_name,
        settings.directory_url,
        settings.cap,
        settings.rate,
        number(settings.notice_hours, "-"),
        number(settings.cutoff, "none"),
        start.at,
        start.evidence.label(),
        settings.output,
        number(settings.expires, "none"),
        u8::from(allow_amplification),
    )
}

fn request_limit(request: &[u8]) -> usize {
    if request.starts_with(b"exchange-add ") {
        EXCHANGE_ADD_LIMIT
    } else if request.starts_with(b"exchange-set ") {
        EXCHANGE_SET_LIMIT
    } else {
        REQUEST_LIMIT
    }
}

fn parse_exchange(request: &[u8]) -> Option<ExchangeCommand> {
    if request.len() > request_limit(request) {
        return None;
    }
    let line = std::str::from_utf8(request.strip_suffix(b"\n")?).ok()?;
    if line.contains('\n') {
        return None;
    }
    let name = |text: &str| app_admission::valid_name(text).then(|| text.to_owned());
    fn optional<T>(text: &str, parse: impl FnOnce(&str) -> Option<T>) -> Option<Option<T>> {
        if text == "-" {
            Some(None)
        } else {
            parse(text).map(Some)
        }
    }
    let override_flag = |text: &str| match text {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    };
    let fields: Vec<_> = line.split(' ').collect();
    match fields.as_slice() {
        ["exchange-add", source, issuer, url, cap, rate, notice, cutoff, at, evidence, spki, ca, output, expires, allow] =>
        {
            let settings = SourceSettings {
                name: name(source)?,
                issuer_name: (*issuer).to_owned(),
                directory_url: (*url).to_owned(),
                cap: parse_exchange_cap(cap)?,
                rate: parse_exchange_rate(rate)?,
                output: Output::parse(output)?,
                expires: parse_exchange_expiry(expires)?,
                notice_hours: optional(notice, parse_exchange_notice)?,
                cutoff: parse_exchange_cutoff(cutoff)?,
                ca_pem: if *ca == "-" {
                    None
                } else {
                    Some(Base64UrlUnpadded::decode_vec(ca).ok()?)
                },
            };
            if !settings.valid() {
                return None;
            }
            Some(ExchangeCommand::Add {
                settings,
                spki: Base64UrlUnpadded::decode_vec(spki).ok()?,
                start: Start {
                    at: parse_unsigned_seconds(at)?,
                    evidence: Evidence::parse(evidence)?,
                },
                allow_amplification: override_flag(allow)?,
            })
        }
        ["exchange-set", source, cap, rate, notice, cutoff, output, expires, allow]
            if [*cap, *rate, *notice, *cutoff, *output, *expires] != ["-"; 6] =>
        {
            Some(ExchangeCommand::Set {
                name: name(source)?,
                changes: SourceChanges {
                    cap: optional(cap, parse_exchange_cap)?,
                    rate: optional(rate, parse_exchange_rate)?,
                    notice_hours: optional(notice, parse_exchange_notice)?,
                    cutoff: optional(cutoff, parse_exchange_cutoff)?,
                    output: optional(output, Output::parse)?,
                    expires: optional(expires, parse_exchange_expiry)?,
                },
                allow_amplification: override_flag(allow)?,
            })
        }
        ["exchange-remove", source] => Some(ExchangeCommand::Remove {
            name: name(source)?,
        }),
        ["exchange-list"] => Some(ExchangeCommand::List),
        _ => None,
    }
}

fn run_exchange(store: &Exchange, command: &ExchangeCommand, now: i64) -> Option<String> {
    match command {
        ExchangeCommand::Add {
            settings,
            spki,
            start,
            ..
        } => {
            let id = store.add(settings, spki, *start, now).ok()??;
            Some(format!("ok {}\n", key_status::public_id(&id)))
        }
        ExchangeCommand::Set { name, changes, .. } => {
            store.set(name, changes).ok()?.then(|| "ok\n".to_owned())
        }
        ExchangeCommand::Remove { name } => store.remove(name).ok()?.then(|| "ok\n".to_owned()),
        ExchangeCommand::List => {
            use std::fmt::Write;
            let mut result = String::new();
            for row in store.list(now).ok()? {
                let state = if row.active { "active" } else { "removed" };
                writeln!(
                    result,
                    "source {} {} {} {} {} {} {state} {} {} {}",
                    row.name,
                    row.issuer_name,
                    row.cap,
                    row.used,
                    row.rate,
                    row.output,
                    number(row.notice_hours, "default"),
                    number(row.cutoff, "-"),
                    number(row.expires, "-"),
                )
                .ok()?;
            }
            result.push_str("end\n");
            Some(result)
        }
    }
}

async fn amplification_note(
    source: &SourceSettings,
    issuer_name: Option<&str>,
    allow: bool,
) -> Result<&'static str, &'static str> {
    if source.rate <= 1 {
        return Ok("");
    }
    let Some(issuer_name) = issuer_name else {
        return if allow {
            Ok(AMPLIFICATION_NOTE)
        } else {
            Err(AMPLIFICATION_OFFLINE)
        };
    };
    match source.check_amplification(issuer_name).await {
        Ok(true) if !allow => Err(AMPLIFICATION_REFUSAL),
        Ok(_) => Ok(""),
        Err(_) => Ok(AMPLIFICATION_NOTE),
    }
}

async fn execute_exchange(
    store: Arc<Exchange>,
    command: ExchangeCommand,
    live: Option<LiveExchangePolicy>,
) -> Result<String, &'static str> {
    let store_for_checks = store.clone();
    let (command, check) = tokio::task::spawn_blocking(move || {
        let (source, allow) = match &command {
            ExchangeCommand::Add {
                settings,
                allow_amplification,
                ..
            } => {
                if live
                    .as_ref()
                    .is_some_and(|policy| settings.rate > policy.max_rate)
                {
                    return Err(EXCHANGE_ERROR);
                }
                (settings.clone(), *allow_amplification)
            }
            ExchangeCommand::Set {
                name,
                changes,
                allow_amplification,
            } => {
                if live
                    .as_ref()
                    .is_some_and(|policy| changes.rate.is_some_and(|rate| rate > policy.max_rate))
                {
                    return Err(EXCHANGE_ERROR);
                }
                let mut source = store_for_checks
                    .settings(name)
                    .map_err(|_| EXCHANGE_ERROR)?
                    .ok_or(EXCHANGE_ERROR)?;
                if !changes.apply(&mut source) {
                    return Err(EXCHANGE_ERROR);
                }
                (source, *allow_amplification)
            }
            _ => return Ok((command, None)),
        };
        if live.as_ref().is_some_and(|policy| {
            !source.output.supported(
                source.expires,
                policy.metadata,
                policy.max_lifetime,
                policy.credit,
            )
        }) {
            return Err(OUTPUT_REFUSAL);
        }
        let issuer_name = if source.rate <= 1 {
            None
        } else if let Some(policy) = live {
            Some(policy.issuer_name)
        } else {
            store_for_checks.issuer_name().map_err(|_| EXCHANGE_ERROR)?
        };
        let check_history = matches!(&command, ExchangeCommand::Set { changes, .. }
            if changes.cutoff.flatten().is_some());
        Ok((command, Some((source, allow, issuer_name, check_history))))
    })
    .await
    .map_err(|_| EXCHANGE_ERROR)??;
    let note = if let Some((source, allow, name, _)) = &check {
        amplification_note(source, name.as_deref(), *allow).await?
    } else {
        ""
    };
    // The live listener serializes management connections; the offline store holds its
    // exclusive lock, so no other management command can change the checked settings.
    let mut reply = tokio::task::spawn_blocking(move || {
        let now = app_admission::now_seconds()?;
        run_exchange(&store, &command, now)
    })
    .await
    .map_err(|_| EXCHANGE_ERROR)?
    .ok_or(EXCHANGE_ERROR)?;
    if let Some((source, _, _, true)) = check {
        if !source.has_history().await {
            reply.push_str(HISTORY_WARNING);
        }
    }
    reply.push_str(note);
    Ok(reply)
}

/// Stops after a chunk contains a newline or after the command's byte limit.
async fn read_request(stream: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut buffer = vec![0; REQUEST_LIMIT];
    let mut length = 0;
    loop {
        if length == buffer.len() {
            let limit = request_limit(&buffer);
            if length < limit {
                buffer.resize(limit, 0);
            } else {
                break;
            }
        }
        let read = stream.read(&mut buffer[length..]).await?;
        if read == 0 {
            break;
        }
        length += read;
        if buffer[..length].contains(&b'\n') {
            break;
        }
    }
    buffer.truncate(length);
    Ok(buffer)
}

async fn respond(
    request: Vec<u8>,
    store: Arc<AdmissionStore>,
    apps: Option<Arc<AppClients>>,
    scoped: ScopedPolicy,
    keys: Option<Arc<Issuer>>,
) -> String {
    if valid_request(&request) {
        let invitation = tokio::task::spawn_blocking(move || {
            let seconds = app_admission::now_seconds().ok_or(())?;
            store.provision(seconds).map_err(|_| ())
        })
        .await
        .ok()
        .and_then(Result::ok);
        // Provisioning commits before the reply is written, so a failed or timed-out write
        // leaves the invitation valid until it expires after 24 hours. Let it expire.
        return invitation.map_or_else(|| ERROR.to_owned(), |code| format!("ok {code}\n"));
    }
    if let Some((scope, explicit)) = parse_scoped(&request) {
        return scoped_reply(store, scoped, scope, explicit).await;
    }
    if let Some(command) = parse_key(&request) {
        return match keys {
            Some(issuer) => key_task(issuer, command).await,
            None => ERROR.to_owned(),
        };
    }
    if let Some(command) = parse_exchange(&request) {
        let Some((exchange, policy)) = keys.and_then(|issuer| issuer.exchange_policy()) else {
            return ERROR.to_owned();
        };
        return match execute_exchange(exchange, command, Some(policy)).await {
            Ok(reply) => reply,
            Err(AMPLIFICATION_REFUSAL) => "amplification\n".to_owned(),
            Err(OUTPUT_REFUSAL) => "unsupported-output\n".to_owned(),
            Err(_) => ERROR.to_owned(),
        };
    }
    let (Some(apps), Some(command)) = (apps, parse_app(&request)) else {
        return ERROR.to_owned();
    };
    tokio::task::spawn_blocking(move || {
        let now = app_admission::now_seconds()?;
        run_app(&apps, command, now)
    })
    .await
    .ok()
    .flatten()
    .unwrap_or_else(|| ERROR.to_owned())
}

async fn handle(
    mut stream: UnixStream,
    store: Arc<AdmissionStore>,
    apps: Option<Arc<AppClients>>,
    scoped: ScopedPolicy,
    keys: Option<Arc<Issuer>>,
) {
    let response = match timeout(TIMEOUT, read_request(&mut stream)).await {
        Ok(Ok(request)) => respond(request, store, apps, scoped, keys).await,
        _ => ERROR.to_owned(),
    };
    let _ = timeout(TIMEOUT, stream.write_all(response.as_bytes())).await;
}

fn validate_response(bytes: &[u8]) -> Option<&str> {
    if bytes.len() != 47 || !bytes.starts_with(b"ok ") || !bytes.ends_with(b"\n") {
        return None;
    }
    let code = &bytes[3..46];
    if !code
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return None;
    }
    std::str::from_utf8(code).ok()
}

/// Checks the reply format for the command so that unexpected responses are not displayed.
fn valid_app_response(command: &AppCommand, bytes: &[u8]) -> bool {
    match command {
        AppCommand::Add { name, .. } => std::str::from_utf8(bytes)
            .ok()
            .and_then(|text| text.strip_prefix("ok ")?.strip_suffix('\n'))
            .and_then(crate::app_admission::parse_key)
            .is_some_and(|(added, _)| added == *name),
        AppCommand::Revoke { .. } | AppCommand::Cap { .. } => bytes == b"ok\n",
        AppCommand::List => {
            let Ok(text) = std::str::from_utf8(bytes) else {
                return false;
            };
            let Some(rows) = text.strip_suffix("end\n") else {
                return false;
            };
            rows.split_inclusive('\n').all(|line| {
                let Some(fields) = line
                    .strip_suffix('\n')
                    .and_then(|line| line.strip_prefix("app "))
                else {
                    return false;
                };
                let fields: Vec<&str> = fields.split(' ').collect();
                fields.len() == 4
                    && app_admission::valid_name(fields[0])
                    && fields[1].parse::<i64>().is_ok()
                    && fields[2].parse::<i64>().is_ok()
                    && matches!(fields[3], "active" | "revoked")
            })
        }
    }
}

async fn live_app(
    mut stream: UnixStream,
    command: &AppCommand,
    line: &str,
) -> Result<String, &'static str> {
    timeout(TIMEOUT, stream.write_all(line.as_bytes()))
        .await
        .map_err(|_| APP_ERROR)?
        .map_err(|_| APP_ERROR)?;
    let mut response = Vec::new();
    timeout(
        TIMEOUT,
        stream.take(RESPONSE_LIMIT).read_to_end(&mut response),
    )
    .await
    .map_err(|_| APP_ERROR)?
    .map_err(|_| APP_ERROR)?;
    if !valid_app_response(command, &response) {
        return Err(APP_ERROR);
    }
    String::from_utf8(response).map_err(|_| APP_ERROR)
}

/// Takes the store's lock for offline maintenance so that it cannot run while an issuer holds the store open.
fn offline_app(dir: &Path, command: AppCommand) -> Result<String, &'static str> {
    if !app_admission::enabled(dir).map_err(|_| APP_ERROR)? {
        return Err(APP_ERROR);
    }
    let clients = AppClients::open(dir).map_err(|_| APP_ERROR)?;
    let now = app_admission::now_seconds().ok_or(APP_ERROR)?;
    run_app(&clients, command, now).ok_or(APP_ERROR)
}

/// Sends the command to the live socket and only runs it offline if the socket is missing
/// or refuses the connection. Once connected, return the live result, including any error.
pub async fn app_command(dir: &Path, line: &str) -> Result<String, &'static str> {
    let command = parse_app(line.as_bytes()).ok_or(APP_ERROR)?;
    match timeout(TIMEOUT, UnixStream::connect(dir.join(SOCKET))).await {
        Ok(Ok(stream)) => live_app(stream, &command, line).await,
        Ok(Err(error))
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            offline_app(dir, command)
        }
        _ => Err(APP_ERROR),
    }
}

fn valid_exchange_response(command: &ExchangeCommand, text: &str) -> bool {
    match command {
        ExchangeCommand::Add { .. } => text
            .strip_prefix("ok ")
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(key_status::parse_key_id)
            .is_some(),
        ExchangeCommand::Set { changes, .. } => text == "ok\n"
            || (changes.cutoff.flatten().is_some() && text.strip_prefix("ok\n") == Some(HISTORY_WARNING)),
        ExchangeCommand::Remove { .. } => text == "ok\n",
        ExchangeCommand::List => text.strip_suffix("end\n").is_some_and(|rows| {
            rows.split_inclusive('\n').all(|line| {
                let Some(line) = line.strip_suffix('\n') else {
                    return false;
                };
                let fields: Vec<_> = line.split(' ').collect();
                let ["source", name, issuer_name, cap, used, rate, output, state, notice, cutoff, expires] =
                    fields.as_slice()
                else {
                    return false;
                };
                app_admission::valid_name(name)
                    && PublicName::parse(issuer_name).is_ok()
                    && parse_exchange_cap(cap).is_some()
                    && (*used == "0" || parse_exchange_cap(used).is_some())
                    && parse_exchange_rate(rate).zip(Output::parse(output)).is_some_and(|(rate, output)| {
                        (*expires == "-" || parse_exchange_expiry(expires).flatten().is_some())
                            && output.valid_policy(rate, parse_exchange_expiry(expires).flatten())
                    })
                    && matches!(*state, "active" | "removed")
                    && (*notice == "default" || parse_exchange_notice(notice).is_some())
                    && (*cutoff == "-" || parse_unsigned_seconds(cutoff).is_some())
            })
        }),
    }
}

pub async fn exchange_add(
    dir: &Path,
    settings: SourceSettings,
    allow_amplification: bool,
) -> Result<String, &'static str> {
    let (key, start, valid_history) = settings
        .fetch_key()
        .await
        .map_err(|_| "cannot fetch a current type-2 exchange source key")?;
    if settings.cutoff.is_some() && !valid_history {
        eprint!("{HISTORY_WARNING}");
    }
    let reply = exchange_command(
        dir,
        &exchange_add_request(&settings, &key.spki, start, allow_amplification),
    )
    .await?;
    Ok(reply[3..].to_owned())
}

/// Like an app command, never retry offline once the live socket has been reached.
pub async fn exchange_command(dir: &Path, line: &str) -> Result<String, &'static str> {
    let command = parse_exchange(line.as_bytes()).ok_or(EXCHANGE_ERROR)?;
    match timeout(TIMEOUT, UnixStream::connect(dir.join(SOCKET))).await {
        Ok(Ok(mut stream)) => {
            timeout(TIMEOUT, stream.write_all(line.as_bytes()))
                .await
                .map_err(|_| EXCHANGE_ERROR)?
                .map_err(|_| EXCHANGE_ERROR)?;
            let mut response = String::new();
            // Exchange does not cap the number of configured sources. The local socket is in
            // the operator's private state directory. Validate every line before displaying it.
            let wait = if matches!(
                &command,
                ExchangeCommand::Add { .. } | ExchangeCommand::Set { .. }
            ) {
                EXCHANGE_NETWORK_WAIT
            } else {
                TIMEOUT
            };
            timeout(wait, async {
                if matches!(&command, ExchangeCommand::List) {
                    stream.read_to_string(&mut response).await
                } else {
                    stream.take(512).read_to_string(&mut response).await
                }
            })
            .await
            .map_err(|_| EXCHANGE_ERROR)?
            .map_err(|_| EXCHANGE_ERROR)?;
            match response.as_str() {
                "amplification\n" => return Err(AMPLIFICATION_REFUSAL),
                "unsupported-output\n" => return Err(OUTPUT_REFUSAL),
                _ => (),
            }
            check_exchange_response(&command, response)
        }
        Ok(Err(error))
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            let dir = dir.to_owned();
            let store = tokio::task::spawn_blocking(move || Exchange::open(&dir))
                .await
                .map_err(|_| EXCHANGE_ERROR)?
                .map_err(|error| match error.to_string().as_str() {
                    exchange::V1_REFUSAL => exchange::V1_REFUSAL,
                    exchange::V2_REFUSAL => exchange::V2_REFUSAL,
                    _ => EXCHANGE_ERROR,
                })?;
            let response = execute_exchange(Arc::new(store), command, None).await?;
            if let Some(reply) = response.strip_suffix(AMPLIFICATION_NOTE) {
                eprint!("{AMPLIFICATION_NOTE}");
                Ok(reply.to_owned())
            } else {
                Ok(response)
            }
        }
        _ => Err(EXCHANGE_ERROR),
    }
}

fn check_exchange_response(
    command: &ExchangeCommand,
    mut response: String,
) -> Result<String, &'static str> {
    let note = matches!(
        command,
        ExchangeCommand::Add { .. } | ExchangeCommand::Set { .. }
    ) && response.ends_with(AMPLIFICATION_NOTE);
    if note {
        response.truncate(response.len() - AMPLIFICATION_NOTE.len());
    }
    if !valid_exchange_response(command, &response) {
        return Err(EXCHANGE_ERROR);
    }
    if note {
        eprint!("{AMPLIFICATION_NOTE}");
    }
    Ok(response)
}
/// Requests one invitation from the live issuer and returns only the validated code.
pub async fn provision_live(dir: &Path) -> Result<String, &'static str> {
    let mut stream = timeout(TIMEOUT, UnixStream::connect(dir.join(SOCKET)))
        .await
        .map_err(|_| LIVE_ERROR)?
        .map_err(|_| LIVE_ERROR)?;
    timeout(TIMEOUT, stream.write_all(REQUEST))
        .await
        .map_err(|_| LIVE_ERROR)?
        .map_err(|_| LIVE_ERROR)?;
    let mut response = Vec::with_capacity(128);
    // Read until the server closes the connection after its reply, up to 128 bytes.
    timeout(TIMEOUT, stream.take(128).read_to_end(&mut response))
        .await
        .map_err(|_| LIVE_ERROR)?
        .map_err(|_| LIVE_ERROR)?;
    validate_response(&response)
        .map(str::to_owned)
        .ok_or(LIVE_ERROR)
}

/// Requests one scoped invitation from the live issuer. Returns the validated code and, when the code
/// expires, its expiry. The live Issuer applies the scope and expiry rules, and refuses with a message.
pub async fn provision_scoped_live(
    dir: &Path,
    scope: &str,
    expires: Option<u64>,
) -> Result<(String, Option<u64>), &'static str> {
    if !valid_scope(scope.as_bytes()) {
        return Err(SCOPE_ARGUMENT);
    }
    let mut line = format!("provision-scoped {scope}");
    if let Some(expires) = expires {
        if expires == 0 || !expires.is_multiple_of(3600) {
            return Err(EXPIRES_ARGUMENT);
        }
        line.push_str(&format!(" {expires}"));
    }
    line.push('\n');
    let mut stream = timeout(TIMEOUT, UnixStream::connect(dir.join(SOCKET)))
        .await
        .map_err(|_| SCOPED_ERROR)?
        .map_err(|_| SCOPED_ERROR)?;
    timeout(TIMEOUT, stream.write_all(line.as_bytes()))
        .await
        .map_err(|_| SCOPED_ERROR)?
        .map_err(|_| SCOPED_ERROR)?;
    let mut response = Vec::with_capacity(128);
    timeout(TIMEOUT, stream.take(128).read_to_end(&mut response))
        .await
        .map_err(|_| SCOPED_ERROR)?
        .map_err(|_| SCOPED_ERROR)?;
    validate_scoped_response(&response)
}

/// Sends one request and returns the reply text. `wait` covers the reply, which a metadata stage can
/// take minutes to produce.
async fn key_exchange(dir: &Path, line: &str, wait: Duration) -> Result<String, &'static str> {
    let mut stream = timeout(TIMEOUT, UnixStream::connect(dir.join(SOCKET)))
        .await
        .map_err(|_| KEY_ERROR)?
        .map_err(|_| KEY_ERROR)?;
    timeout(TIMEOUT, stream.write_all(line.as_bytes()))
        .await
        .map_err(|_| KEY_ERROR)?
        .map_err(|_| KEY_ERROR)?;
    let mut response = Vec::new();
    timeout(wait, stream.take(RESPONSE_LIMIT).read_to_end(&mut response))
        .await
        .map_err(|_| KEY_ERROR)?
        .map_err(|_| KEY_ERROR)?;
    String::from_utf8(response).map_err(|_| KEY_ERROR)
}

/// Maps a reply's message to the fixed constant of the same text, or to the generic key error.
fn known_message(text: &str) -> &'static str {
    KEY_MESSAGES
        .iter()
        .copied()
        .find(|message| *message == text)
        .unwrap_or(KEY_ERROR)
}

/// Parses a change reply: `ok` gives an empty string, `ok <key-id>` gives the key ID, and a refusal
/// or failure gives its fixed message.
fn change_reply(reply: &str) -> Result<String, &'static str> {
    let line = reply.strip_suffix('\n').ok_or(KEY_ERROR)?;
    if line == "ok" {
        return Ok(String::new());
    }
    if let Some(id) = line.strip_prefix("ok ") {
        return if key_status::parse_key_id(id).is_some() {
            Ok(id.to_owned())
        } else {
            Err(KEY_ERROR)
        };
    }
    if let Some(message) = line
        .strip_prefix("refused ")
        .or_else(|| line.strip_prefix("failed "))
    {
        return Err(known_message(message));
    }
    Err(KEY_ERROR)
}

/// Sends one key change and returns the new key's ID for a stage, or an empty string for the other
/// changes. The error is the fixed message that the Issuer gave, or the generic key error.
pub async fn key_change_live(
    dir: &Path,
    line: &str,
    wait: Duration,
) -> Result<String, &'static str> {
    let reply = key_exchange(dir, line, wait).await?;
    change_reply(&reply)
}

/// Returns the status listing as the offline `issuer-key-status` prints it, with its lines.
pub async fn key_status_live(dir: &Path) -> Result<String, &'static str> {
    let reply = key_exchange(dir, "key-status\n", TIMEOUT).await?;
    if let Some(body) = reply
        .strip_suffix("end\n")
        .filter(|body| body.starts_with("now "))
    {
        return Ok(body.to_owned());
    }
    Err(change_reply(&reply).err().unwrap_or(KEY_ERROR))
}

/// Checks the scoped reply format, and maps each fixed refusal to its message.
fn validate_scoped_response(bytes: &[u8]) -> Result<(String, Option<u64>), &'static str> {
    let text = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.strip_suffix('\n'))
        .ok_or(SCOPED_ERROR)?;
    if let Some(reason) = text.strip_prefix("refused ") {
        return Err(match reason {
            "metadata-off" => SCOPED_METADATA_OFF,
            "scope" => SCOPE_ARGUMENT,
            "expiry-needs-lifetime" => SCOPED_NEEDS_LIFETIME,
            "expiry-out-of-range" => SCOPED_EXPIRY_RANGE,
            _ => SCOPED_ERROR,
        });
    }
    let fields: Vec<&str> = text
        .strip_prefix("ok ")
        .ok_or(SCOPED_ERROR)?
        .split(' ')
        .collect();
    let code = fields.first().copied().unwrap_or_default();
    if code.len() != 43
        || !code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(SCOPED_ERROR);
    }
    match fields.as_slice() {
        [_] => Ok((code.to_owned(), None)),
        [_, expires] => app_admission::parse_expiry(expires)
            .map(|expires| (code.to_owned(), Some(expires)))
            .ok_or(SCOPED_ERROR),
        _ => Err(SCOPED_ERROR),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::{fs::symlink, net::UnixListener as StdUnixListener},
        time::{SystemTime, UNIX_EPOCH},
    };

    fn setup() -> (tempfile::TempDir, Arc<AdmissionStore>) {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let db = dir.path().join("admission.sqlite");
        let generation = dir.path().join("generation");
        AdmissionStore::initialize(&db, &generation).unwrap();
        let store = Arc::new(AdmissionStore::open(db, generation).unwrap());
        (dir, store)
    }

    #[test]
    fn request_must_be_exact() {
        assert!(valid_request(b"provision\n"));
        for request in [
            b"".as_slice(),
            b"provision",
            b"PROVISION\n",
            b"provision\r\n",
            b" provision\n",
            b"provision\n\n",
            b"provision\nextra",
            b"provision\0\n",
            b"provisionprovision\n",
        ] {
            assert!(!valid_request(request));
        }
    }

    #[test]
    fn response_requires_exact_framing_and_base64url_characters() {
        let code = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq";
        let response = format!("ok {code}\n");
        assert_eq!(validate_response(response.as_bytes()), Some(code));
        for character in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-" {
            let code = (*character as char).to_string().repeat(43);
            let response = format!("ok {code}\n");
            assert_eq!(validate_response(response.as_bytes()), Some(code.as_str()));
        }
        for response in [
            String::new(),
            "error\n".to_owned(),
            format!("OK {code}\n"),
            format!("ok {code}"),
            format!("ok {code}\r\n"),
            format!("ok {code}\nextra"),
            format!("ok {}\n", "A".repeat(42)),
            format!("ok {}\n", "A".repeat(44)),
            format!("ok {}=\n", "A".repeat(42)),
            format!("ok {}+\n", "A".repeat(42)),
            format!("ok {}/\n", "A".repeat(42)),
            format!("ok {} \n", "A".repeat(42)),
            format!("ok {}\0\n", "A".repeat(42)),
            format!("ok {}é\n", "A".repeat(41)),
        ] {
            assert!(validate_response(response.as_bytes()).is_none());
        }
    }

    #[tokio::test]
    async fn live_provisioning_consumes_exactly_once() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (dir, store) = setup();
        let listener = ControlListener::bind(dir.path()).unwrap();
        let metadata = fs::symlink_metadata(dir.path().join(SOCKET)).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let server =
            tokio::spawn(listener.serve(store.clone(), None, ScopedPolicy::default(), None));

        // An unknown request returns an error and leaves the listener open for the next request.
        let mut stream = UnixStream::connect(dir.path().join(SOCKET)).await.unwrap();
        stream.write_all(b"unknown\n").await.unwrap();
        let mut response = Vec::new();
        timeout(TIMEOUT, stream.take(128).read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, b"error\n");

        let first = provision_live(dir.path()).await.unwrap();
        let second = provision_live(dir.path()).await.unwrap();
        assert!(first != second, "invitations must differ");
        let now = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
        for code in [first, second] {
            assert!(store.consume(&code, now).unwrap());
            assert!(!store.consume(&code, now).unwrap());
        }
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
    }

    #[test]
    fn app_requests_parse_exactly() {
        let name = "a".repeat(64);
        assert_eq!(parse_app(b"app-list\n"), Some(AppCommand::List));
        assert_eq!(
            parse_app(b"app-add alpha 2\n"),
            Some(AppCommand::Add {
                name: "alpha".to_owned(),
                cap: 2
            })
        );
        assert_eq!(
            parse_app(b"app-add a-1 100000\n"),
            Some(AppCommand::Add {
                name: "a-1".to_owned(),
                cap: 100_000
            })
        );
        assert_eq!(
            parse_app(format!("app-add {name} 1\n").as_bytes()),
            Some(AppCommand::Add {
                name: name.clone(),
                cap: 1
            })
        );
        assert_eq!(
            parse_app(b"app-revoke alpha\n"),
            Some(AppCommand::Revoke {
                name: "alpha".to_owned()
            })
        );
        assert_eq!(
            parse_app(b"app-cap alpha 7\n"),
            Some(AppCommand::Cap {
                name: "alpha".to_owned(),
                cap: 7
            })
        );
        for line in [
            "".to_owned(),
            "app-list".to_owned(),
            "app-list\n\n".to_owned(),
            "app-list x\n".to_owned(),
            " app-list\n".to_owned(),
            "app-list \n".to_owned(),
            "APP-LIST\n".to_owned(),
            "app-list\r\n".to_owned(),
            "app-add alpha 2".to_owned(),
            "app-add alpha 2\r\n".to_owned(),
            "app-add  alpha 2\n".to_owned(),
            "app-add alpha  2\n".to_owned(),
            "app-add alpha 2 \n".to_owned(),
            "app-add Alpha 2\n".to_owned(),
            "app-add -alpha 2\n".to_owned(),
            "app-add alpha_b 2\n".to_owned(),
            "app-add a.b 2\n".to_owned(),
            "app-add alpha 0\n".to_owned(),
            "app-add alpha 100001\n".to_owned(),
            "app-add alpha 1000000\n".to_owned(),
            "app-add alpha 01\n".to_owned(),
            "app-add alpha +1\n".to_owned(),
            "app-add alpha -1\n".to_owned(),
            "app-add alpha 1e3\n".to_owned(),
            "app-add alpha 1\nextra\n".to_owned(),
            "app-add alpha 1\0\n".to_owned(),
            "app-add alpha 1 extra\n".to_owned(),
            "app-add alpha\n".to_owned(),
            "app-add\n".to_owned(),
            format!("app-add {}b 1\n", name),
            "app-revoke\n".to_owned(),
            "app-revoke alpha extra\n".to_owned(),
            "app-cap alpha\n".to_owned(),
            "provision\n\n".to_owned(),
        ] {
            assert_eq!(parse_app(line.as_bytes()), None, "{line:?}");
        }
    }

    #[test]
    fn app_responses_have_exact_shapes_and_store_effects() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (dir, _store) = setup();
        app_admission::initialize(dir.path()).unwrap();
        let clients = AppClients::open(dir.path()).unwrap();
        let now = 20_000 * 86_400;
        let add = AppCommand::Add {
            name: "alpha".to_owned(),
            cap: 2,
        };
        let reply = run_app(&clients, add.clone(), now).unwrap();
        assert!(
            valid_app_response(&add, reply.as_bytes()),
            "add reply shape"
        );
        assert_eq!(reply.len(), 57);
        assert!(run_app(&clients, add, now).is_none(), "active name refused");
        let revoke_missing = AppCommand::Revoke {
            name: "missing".to_owned(),
        };
        assert_eq!(run_app(&clients, revoke_missing, now), None);
        let cap = AppCommand::Cap {
            name: "alpha".to_owned(),
            cap: 3,
        };
        assert_eq!(run_app(&clients, cap.clone(), now).as_deref(), Some("ok\n"));
        assert!(valid_app_response(&cap, b"ok\n"));
        let revoke = AppCommand::Revoke {
            name: "alpha".to_owned(),
        };
        assert_eq!(
            run_app(&clients, revoke.clone(), now).as_deref(),
            Some("ok\n")
        );
        assert_eq!(run_app(&clients, cap, now), Some("ok\n".to_owned()));
        assert!(run_app(
            &clients,
            AppCommand::Cap {
                name: "alpha".to_owned(),
                cap: 0
            },
            now
        )
        .is_none());
        let add_beta = AppCommand::Add {
            name: "beta".to_owned(),
            cap: 1,
        };
        run_app(&clients, add_beta, now).unwrap();
        let list = run_app(&clients, AppCommand::List, now).unwrap();
        assert_eq!(list, "app alpha 3 0 revoked\napp beta 1 0 active\nend\n");
        assert!(valid_app_response(&AppCommand::List, list.as_bytes()));
        for invalid in [
            "app alpha 3 0 revoked\n",
            "app alpha 3 0 revoked\nend",
            "app alpha 3 0 gone\nend\n",
            "app Alpha 3 0 active\nend\n",
            "app alpha x 0 active\nend\n",
            "app alpha 3 0 active extra\nend\n",
            "ok\n",
        ] {
            assert!(
                !valid_app_response(&AppCommand::List, invalid.as_bytes()),
                "{invalid:?}"
            );
        }
        assert!(valid_app_response(&AppCommand::List, b"end\n"));
        assert!(valid_app_response(
            &AppCommand::Add {
                name: "x".to_owned(),
                cap: 1
            },
            format!("ok fba_x.{}\n", "A".repeat(43)).as_bytes()
        ));
        for reply in [
            format!("ok fba_x.{}\n", "A".repeat(42)),
            format!("ok fba_y.{}\n", "A".repeat(43)),
            format!("ok fba_{}\n", "A".repeat(43)),
            format!("ok fba_x.{}", "A".repeat(43)),
        ] {
            assert!(!valid_app_response(
                &AppCommand::Add {
                    name: "x".to_owned(),
                    cap: 1
                },
                reply.as_bytes()
            ));
        }
    }

    #[tokio::test]
    async fn app_commands_are_error_when_disabled_and_never_fall_back_after_a_reply() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (dir, store) = setup();
        app_admission::initialize(dir.path()).unwrap();
        let listener = ControlListener::bind(dir.path()).unwrap();
        let server = tokio::spawn(listener.serve(store, None, ScopedPolicy::default(), None));
        // The server returns `error` because application admission is disabled. An offline retry
        // could run against the store on disk, so the client must return the live error.
        let mut stream = UnixStream::connect(dir.path().join(SOCKET)).await.unwrap();
        stream.write_all(b"app-list\n").await.unwrap();
        let mut response = Vec::new();
        timeout(TIMEOUT, stream.take(128).read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, b"error\n");
        assert_eq!(app_command(dir.path(), "app-list\n").await, Err(APP_ERROR));
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        // Removing the socket allows the same command to run offline under the store's lock.
        assert_eq!(
            app_command(dir.path(), "app-list\n").await.unwrap(),
            "end\n"
        );
    }

    #[tokio::test]
    async fn live_app_commands_are_exact_over_the_socket() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (dir, store) = setup();
        app_admission::initialize(dir.path()).unwrap();
        let clients = Arc::new(AppClients::open(dir.path()).unwrap());
        let listener = ControlListener::bind(dir.path()).unwrap();
        let server = tokio::spawn(listener.serve(
            store,
            Some(clients.clone()),
            ScopedPolicy::default(),
            None,
        ));
        let key = app_command(dir.path(), "app-add alpha 2\n").await.unwrap();
        assert!(key.starts_with("ok fba_alpha.") && key.ends_with('\n') && key.len() == 57);
        assert_eq!(
            app_command(dir.path(), "app-add alpha 2\n").await,
            Err(APP_ERROR),
            "active name"
        );
        assert_eq!(
            app_command(dir.path(), "app-cap alpha 5\n").await.unwrap(),
            "ok\n"
        );
        assert_eq!(
            app_command(dir.path(), "app-revoke alpha\n").await.unwrap(),
            "ok\n"
        );
        assert_eq!(
            app_command(dir.path(), "app-list\n").await.unwrap(),
            "app alpha 5 0 revoked\nend\n"
        );
        assert_eq!(
            app_command(dir.path(), "app-list x\n").await,
            Err(APP_ERROR)
        );
        // Sending a malformed line over the socket returns exactly `error\n`.
        let mut stream = UnixStream::connect(dir.path().join(SOCKET)).await.unwrap();
        stream.write_all(b"app-add Bad 1\n").await.unwrap();
        let mut response = Vec::new();
        timeout(TIMEOUT, stream.take(128).read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, b"error\n");
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        drop(clients);
        // Shutdown releases the lock, so offline commands can read the same stored state.
        assert_eq!(
            app_command(dir.path(), "app-list\n").await.unwrap(),
            "app alpha 5 0 revoked\nend\n"
        );
    }

    #[tokio::test]
    async fn stale_socket_is_replaced() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (dir, store) = setup();
        let path = dir.path().join(SOCKET);
        let stale = StdUnixListener::bind(&path).unwrap();
        drop(stale);
        assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket());
        let listener = ControlListener::bind(dir.path()).unwrap();
        let server = tokio::spawn(listener.serve(store, None, ScopedPolicy::default(), None));
        assert!(provision_live(dir.path()).await.is_ok());
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn regular_file_and_symlinks_are_refused_without_changes() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (dir, _store) = setup();
        let path = dir.path().join(SOCKET);
        fs::write(&path, b"do not remove").unwrap();
        assert!(ControlListener::bind(dir.path()).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"do not remove");
        fs::remove_file(&path).unwrap();

        let target = dir.path().join("target");
        fs::write(&target, b"do not follow").unwrap();
        let mode = fs::metadata(&target).unwrap().permissions().mode();
        symlink(&target, &path).unwrap();
        assert!(ControlListener::bind(dir.path()).is_err());
        assert!(fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(&target).unwrap(), b"do not follow");
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode(), mode);
        fs::remove_file(&path).unwrap();

        let socket_target = dir.path().join("target.sock");
        let _socket = StdUnixListener::bind(&socket_target).unwrap();
        symlink(&socket_target, &path).unwrap();
        assert!(ControlListener::bind(dir.path()).is_err());
        assert!(fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(fs::symlink_metadata(&socket_target)
            .unwrap()
            .file_type()
            .is_socket());
        fs::remove_file(&path).unwrap();

        symlink(dir.path().join("missing"), &path).unwrap();
        assert!(ControlListener::bind(dir.path()).is_err());
        assert!(fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[test]
    fn provision_scoped_lines_parse_only_in_their_exact_form() {
        assert_eq!(
            parse_scoped(b"provision-scoped ballot:42\n"),
            Some((b"ballot:42".to_vec(), None))
        );
        assert_eq!(
            parse_scoped(b"provision-scoped ballot:42 7200\n"),
            Some((b"ballot:42".to_vec(), Some(7200)))
        );
        for invalid in [
            &b"provision-scoped ballot:42"[..],
            b"provision-scoped\n",
            b"provision-scoped  ballot:42\n",
            b"provision-scoped ballot:42 0\n",
            b"provision-scoped ballot:42 3601\n",
            b"provision-scoped ballot:42 +3600\n",
            b"provision-scoped ballot 42\n",
            b"provision-scoped ballot:42 3600 extra\n",
            b"provision-scoped \x7f\n",
            b"provision-scoped ballot:42\nprovision\n",
            b"provision\n",
        ] {
            assert_eq!(
                parse_scoped(invalid),
                None,
                "{:?}",
                String::from_utf8_lossy(invalid)
            );
        }
        // The longest scope with an expiry fits the request limit.
        let longest = format!("provision-scoped {} 3600\n", "a".repeat(128));
        assert!(longest.len() <= REQUEST_LIMIT);
        assert!(parse_scoped(longest.as_bytes()).is_some());
    }

    #[test]
    fn scoped_replies_are_checked_before_display() {
        let code = "A".repeat(43);
        assert_eq!(
            validate_scoped_response(format!("ok {code}\n").as_bytes()),
            Ok((code.clone(), None))
        );
        assert_eq!(
            validate_scoped_response(format!("ok {code} 7200\n").as_bytes()),
            Ok((code.clone(), Some(7200)))
        );
        for bad in [
            format!("ok {}\n", "A".repeat(42)),
            format!("ok {code} 0\n"),
            format!("ok {code} 3601\n"),
            format!("ok {code} 7200 extra\n"),
            format!("ok {code}"),
            "error\n".to_owned(),
            "refused unknown\n".to_owned(),
        ] {
            assert_eq!(
                validate_scoped_response(bad.as_bytes()),
                Err(SCOPED_ERROR),
                "{bad}"
            );
        }
        assert_eq!(
            validate_scoped_response(b"refused metadata-off\n"),
            Err(SCOPED_METADATA_OFF)
        );
        assert_eq!(
            validate_scoped_response(b"refused expiry-out-of-range\n"),
            Err(SCOPED_EXPIRY_RANGE)
        );
    }

    #[tokio::test]
    async fn scoped_live_invitation_buys_exactly_its_scope_under_app_admission_rules() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (dir, store) = setup();
        let listener = ControlListener::bind(dir.path()).unwrap();
        // A zero lifetime cap: the code does not expire, and an explicit expiry is refused.
        let server =
            tokio::spawn(listener.serve(store.clone(), None, ScopedPolicy::new(true, 0), None));
        let (code, expires) = provision_scoped_live(dir.path(), "ballot:42", None)
            .await
            .unwrap();
        assert_eq!(expires, None);
        let at = app_admission::now_seconds().unwrap();
        assert!(!store.consume_scoped(&code, b"ballot:43", at).unwrap());
        assert!(!store.consume(&code, at).unwrap());
        assert!(store.consume_scoped(&code, b"ballot:42", at).unwrap());
        assert!(!store.consume_scoped(&code, b"ballot:42", at).unwrap());
        let hour = (at as u64) / 3600 * 3600 + 3 * 3600;
        assert_eq!(
            provision_scoped_live(dir.path(), "ballot:42", Some(hour)).await,
            Err(SCOPED_NEEDS_LIFETIME)
        );
        // The client checks the scope and expiry format before it connects.
        assert_eq!(
            provision_scoped_live(dir.path(), "bad scope", None).await,
            Err(SCOPE_ARGUMENT)
        );
        assert_eq!(
            provision_scoped_live(dir.path(), "ballot:42", Some(3601)).await,
            Err(EXPIRES_ARGUMENT)
        );
        server.abort();
    }

    #[tokio::test]
    async fn scoped_live_invitation_takes_the_default_or_an_explicit_expiry_within_the_cap() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (dir, store) = setup();
        let listener = ControlListener::bind(dir.path()).unwrap();
        // A three-hour cap: the default expiry falls between one hour and three hours from now.
        let server =
            tokio::spawn(listener.serve(store.clone(), None, ScopedPolicy::new(true, 3), None));
        let before = app_admission::now_seconds().unwrap() as u64;
        let (_, default) = provision_scoped_live(dir.path(), "ballot:42", None)
            .await
            .unwrap();
        let default = default.expect("a capped scoped code has an expiry");
        let after = app_admission::now_seconds().unwrap() as u64;
        assert_eq!(default % 3600, 0);
        assert!(default >= before + 3600 && default <= after + 10800);
        // An explicit whole hour inside the window is used as given. The first whole hour at least an
        // hour and a minute away keeps a clock tick from pushing it outside the window.
        let explicit = (before + 3660).div_ceil(3600) * 3600;
        assert_eq!(
            provision_scoped_live(dir.path(), "ballot:42", Some(explicit))
                .await
                .unwrap()
                .1,
            Some(explicit)
        );
        // Ten hours ahead is past the three-hour cap.
        assert_eq!(
            provision_scoped_live(dir.path(), "ballot:42", Some(before / 3600 * 3600 + 36000))
                .await,
            Err(SCOPED_EXPIRY_RANGE)
        );
        server.abort();
    }

    #[tokio::test]
    async fn scoped_live_invitation_is_refused_when_metadata_is_off() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (dir, store) = setup();
        let listener = ControlListener::bind(dir.path()).unwrap();
        let server = tokio::spawn(listener.serve(store, None, ScopedPolicy::new(false, 2), None));
        assert_eq!(
            provision_scoped_live(dir.path(), "ballot:42", None).await,
            Err(SCOPED_METADATA_OFF)
        );
        // An unscoped invitation is unaffected by the scoped policy.
        assert!(provision_live(dir.path()).await.is_ok());
        server.abort();
    }

    fn metadata_fixture(second: bool) -> freebird_crypto::public_metadata::MetadataSecretKey {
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

    /// An Issuer in `dir` whose genesis keys are active from hour 0. Public metadata is on when `metadata` is set.
    fn live_issuer(dir: &Path, store: Arc<AdmissionStore>, metadata: bool) -> Arc<Issuer> {
        let key = dir.join("issuer-keys.sqlite");
        Issuer::initialize_key(&key).unwrap();
        let mut issuer = Issuer::open(
            &key,
            store,
            "issuer.test",
            "https://issuer.test/private-token/issue",
            0,
        )
        .unwrap();
        if metadata {
            let path = dir.join("issuer-metadata-keys.sqlite");
            crate::key_store::MetadataKeyStore::initialize_with_key_at(
                &path,
                metadata_fixture(false),
                0,
            )
            .unwrap();
            issuer = issuer.with_metadata_keys(&path, 0).unwrap();
        }
        Arc::new(issuer)
    }

    #[tokio::test]
    async fn exchange_commands_share_the_live_and_offline_store() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (dir, admission) = setup();
        exchange::initialize(dir.path()).unwrap();
        let public = exchange::tests::secret().public_key().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        // No history route: the warning should not prevent the committed cutoff.
        let mut source = exchange::tests::settings(2, 2);
        source.directory_url = format!("http://{}/directory", listener.local_addr().unwrap());
        source.notice_hours = Some(8);
        source.cutoff = Some(25);
        let no_history = tokio::spawn(async move {
            axum::serve(listener, axum::Router::new()).await.unwrap();
        });
        let start = Start::first_seen(0);
        let add = exchange_add_request(&source, public.to_spki(), start, false);
        assert!(add.len() > REQUEST_LIMIT);
        assert_eq!(
            exchange_command(dir.path(), &add).await,
            Err(AMPLIFICATION_OFFLINE)
        );
        Exchange::open(dir.path())
            .unwrap()
            .record_issuer("issuer.test", 1)
            .unwrap();
        let id = format!("ok {}\n", key_status::public_id(&public.key_id()));
        assert_eq!(exchange_command(dir.path(), &add).await.unwrap(), id);
        assert_eq!(
            exchange_command(dir.path(), "exchange-list\n")
                .await
                .unwrap(),
            "source alpha source.test 2 0 2 ordinary active 8 25 -\nend\n"
        );
        assert_eq!(
            exchange_command(dir.path(), "exchange-set alpha - - - 30 - - 0\n")
                .await
                .unwrap(),
            format!("ok\n{HISTORY_WARNING}")
        );
        assert_eq!(
            exchange_command(dir.path(), &add).await,
            Err(EXCHANGE_ERROR)
        );
        assert_eq!(
            exchange_command(dir.path(), "exchange-remove alpha\n")
                .await
                .unwrap(),
            "ok\n"
        );

        let key = dir.path().join("issuer-keys.sqlite");
        Issuer::initialize_key(&key).unwrap();
        let issuer = Arc::new(
            Issuer::open(
                &key,
                admission.clone(),
                "issuer.test",
                "https://issuer.test/private-token/issue",
                0,
            )
            .unwrap()
            .with_exchange(Exchange::open(dir.path()).unwrap()),
        );
        let listener = ControlListener::bind(dir.path()).unwrap();
        let server =
            tokio::spawn(listener.serve(admission, None, ScopedPolicy::default(), Some(issuer)));
        assert_eq!(
            exchange_command(dir.path(), &add).await,
            Err(EXCHANGE_ERROR),
            "batch size is 1"
        );
        source.rate = 1;
        source.notice_hours = Some(2);
        let add = exchange_add_request(&source, public.to_spki(), start, false);
        assert_eq!(exchange_command(dir.path(), &add).await.unwrap(), id);
        for output in ["scoped:ballot", "credit"] {
            assert_eq!(
                exchange_command(
                    dir.path(),
                    &format!("exchange-set alpha - - - - {output} - 0\n")
                )
                .await,
                Err(OUTPUT_REFUSAL)
            );
            let disallowed = SourceSettings {
                name: "beta".to_owned(),
                output: Output::parse(output).unwrap(),
                ..source.clone()
            };
            let line = exchange_add_request(&disallowed, public.to_spki(), start, false);
            assert_eq!(
                exchange_command(dir.path(), &line).await,
                Err(OUTPUT_REFUSAL)
            );
        }
        assert_eq!(
            exchange_command(dir.path(), "exchange-set alpha 5 2 - - - - 0\n").await,
            Err(EXCHANGE_ERROR)
        );
        assert_eq!(
            exchange_command(dir.path(), "exchange-set alpha 4 - 0 40 - - 0\n")
                .await
                .unwrap(),
            format!("ok\n{HISTORY_WARNING}")
        );
        assert_eq!(
            exchange_command(dir.path(), "exchange-list\n")
                .await
                .unwrap(),
            "source alpha source.test 4 0 1 ordinary active 0 40 -\nend\n"
        );
        assert_eq!(
            exchange_command(dir.path(), "exchange-remove alpha\n")
                .await
                .unwrap(),
            "ok\n"
        );
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        assert_eq!(
            exchange_command(dir.path(), "exchange-set alpha - 64 720 none - - 0\n")
                .await
                .unwrap(),
            "ok\n"
        );
        assert_eq!(
            exchange_command(dir.path(), "exchange-list\n")
                .await
                .unwrap(),
            "source alpha source.test 4 0 64 ordinary removed 720 - -\nend\n"
        );
        no_history.abort();
    }

    #[tokio::test]
    async fn exchange_management_checks_the_resulting_policy_and_active_cycles() {
        use axum::{http::StatusCode, routing::get, Router};
        use std::sync::Mutex;

        let _guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        exchange::initialize(dir.path()).unwrap();
        let store = Arc::new(Exchange::open(dir.path()).unwrap());
        let key = exchange::tests::secret().public_key().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let replies = Arc::new(Mutex::new(Some(exchange::trust::partner_document(true))));
        let mut source = exchange::tests::settings(7, 2);
        source.directory_url = format!(
            "http://{}/arbitrary/path?ignored=yes",
            listener.local_addr().unwrap()
        );
        let responses = replies.clone();
        let server = tokio::spawn(async move {
            let app = Router::new().route(
                exchange::trust::PATH,
                get(move || async move {
                    responses
                        .lock()
                        .unwrap()
                        .clone()
                        .ok_or(StatusCode::NOT_FOUND)
                }),
            );
            axum::serve(listener, app).await.unwrap();
        });
        assert_eq!(
            amplification_note(&source, None, false).await,
            Err(AMPLIFICATION_OFFLINE)
        );
        assert_eq!(
            amplification_note(&source, None, true).await,
            Ok(AMPLIFICATION_NOTE)
        );
        let live = || {
            Some(LiveExchangePolicy {
                max_rate: 4,
                metadata: true,
                max_lifetime: 0,
                credit: false,
                issuer_name: "issuer.test".into(),
            })
        };
        let add = |allow| {
            parse_exchange(
                exchange_add_request(&source, key.to_spki(), Start::first_seen(0), allow)
                    .as_bytes(),
            )
            .unwrap()
        };
        assert_eq!(
            execute_exchange(store.clone(), add(false), live()).await,
            Err(AMPLIFICATION_REFUSAL)
        );
        assert!(store.settings("alpha").unwrap().is_none());
        assert!(execute_exchange(store.clone(), add(true), live())
            .await
            .unwrap()
            .starts_with("ok "));
        let set = |line: &str| parse_exchange(line.as_bytes()).unwrap();
        assert_eq!(
            execute_exchange(
                store.clone(),
                set("exchange-set alpha 8 - - - - - 0\n"),
                live()
            )
            .await,
            Err(AMPLIFICATION_REFUSAL)
        );
        assert_eq!(
            execute_exchange(
                store.clone(),
                set("exchange-set alpha 8 - - - - - 1\n"),
                live()
            )
            .await,
            Ok("ok\n".into())
        );
        for body in [None, Some("{\"not\":\"a trust list\"}".into())] {
            *replies.lock().unwrap() = body;
            assert_eq!(
                execute_exchange(
                    store.clone(),
                    set("exchange-set alpha 9 - - - - - 0\n"),
                    live()
                )
                .await,
                Ok(format!("ok\n{AMPLIFICATION_NOTE}"))
            );
        }
        *replies.lock().unwrap() = Some(exchange::trust::partner_document(false));
        assert_eq!(
            execute_exchange(
                store.clone(),
                set("exchange-set alpha 9 - - - - - 0\n"),
                live()
            )
            .await,
            Ok("ok\n".into())
        );
        assert_eq!(
            execute_exchange(
                store.clone(),
                set("exchange-set alpha - - - - credit - 0\n"),
                live()
            )
            .await,
            Err(EXCHANGE_ERROR),
            "credit still needs rate 1"
        );
        assert_eq!(
            execute_exchange(
                store.clone(),
                set("exchange-set alpha - - - - scoped:ballot - 0\n"),
                live()
            )
            .await,
            Err(EXCHANGE_ERROR),
            "scoped still needs rate 1"
        );
        assert_eq!(
            execute_exchange(
                store.clone(),
                set("exchange-set alpha - 1 - - scoped:ballot 7200 0\n"),
                live()
            )
            .await,
            Err(OUTPUT_REFUSAL),
            "explicit expiry still needs lifetime > 0"
        );
        assert_eq!(
            execute_exchange(
                store.clone(),
                set("exchange-set alpha - 1 - - scoped:ballot 7200 0\n"),
                None
            )
            .await,
            Ok("ok\n".into()),
            "offline does not need serving configuration"
        );
        assert_eq!(
            execute_exchange(
                store.clone(),
                set("exchange-set alpha - - - - - none 0\n"),
                live()
            )
            .await,
            Ok("ok\n".into())
        );
        assert_eq!(store.settings("alpha").unwrap().unwrap().expires, None);
        assert_eq!(
            execute_exchange(
                store.clone(),
                set("exchange-set alpha - - - - credit - 0\n"),
                None
            )
            .await,
            Ok("ok\n".into())
        );
        server.abort();
    }

    #[test]
    fn exchange_control_lines_and_replies_are_strict() {
        for line in [
            "exchange-remove -alpha\n",
            "exchange-remove alpha \n",
            "exchange-list",
            "exchange-list\njunk\n",
            "exchange-set alpha - - - - - - 0\n",
            "exchange-set alpha 00 1 - - - - 0\n",
            "exchange-set alpha 100001 1 - - - - 0\n",
            "exchange-set alpha 1 +1 - - - - 0\n",
            "exchange-set alpha 1 65 - - - - 0\n",
            "exchange-set alpha - - 721 - - - 0\n",
            "exchange-set alpha - - 00 - - - 0\n",
            "exchange-set alpha - - - -1 - - 0\n",
            "exchange-set alpha - - - 9223372036854775808 - - 0\n",
            "exchange-set alpha - - - - scoped: - 0\n",
            "exchange-set alpha - - - - credit 3601 0\n",
            "exchange-set alpha - - - - credit - 2\n",
            "exchange-add alpha source.test http://source.test/f 1 1 - none 0 first-seen YQ - ordinary none 0\n",
            "exchange-add alpha source.test https://source.test/f 1 1 - none 0 first-seen YQ fouled-pem ordinary none 0\n",
        ] {
            assert!(parse_exchange(line.as_bytes()).is_none(), "{line:?}");
        }
        assert!(parse_exchange(
            format!("exchange-add {}\n", "x".repeat(EXCHANGE_ADD_LIMIT)).as_bytes()
        )
        .is_none());
        assert!(!valid_exchange_response(
            &ExchangeCommand::List,
            "source alpha source.test 1 0 1 ordinary active default - -\n"
        ));
        assert!(!valid_exchange_response(
            &ExchangeCommand::List,
            "source alpha source.test 1 0 1 unknown active default - -\nend\n"
        ));
    }

    /// An Issuer whose first successor of each series started at hour 1, so the genesis keys are
    /// superseded by the real clock and can be retired.
    fn superseded_issuer(dir: &Path, store: Arc<AdmissionStore>) -> Arc<Issuer> {
        let key = dir.join("issuer-keys.sqlite");
        Issuer::initialize_key(&key).unwrap();
        let blind = crate::key_store::KeyStore::open(&key).unwrap();
        blind.stage(0).unwrap();
        blind.schedule_activation(3600, 0).unwrap();
        drop(blind);
        let path = dir.join("issuer-metadata-keys.sqlite");
        crate::key_store::MetadataKeyStore::initialize_with_key_at(
            &path,
            metadata_fixture(false),
            0,
        )
        .unwrap();
        let metadata = crate::key_store::MetadataKeyStore::open(&path).unwrap();
        metadata.stage_key(0, metadata_fixture(true)).unwrap();
        metadata.schedule_activation(3600, 0).unwrap();
        drop(metadata);
        let issuer = Issuer::open(
            &key,
            store,
            "issuer.test",
            "https://issuer.test/private-token/issue",
            0,
        )
        .unwrap()
        .with_metadata_keys(&path, 0)
        .unwrap();
        Arc::new(issuer)
    }

    #[tokio::test]
    async fn key_commands_stage_schedule_and_refuse_with_the_offline_messages() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (dir, store) = setup();
        let issuer = live_issuer(dir.path(), store.clone(), true);
        let listener = ControlListener::bind(dir.path()).unwrap();
        let server = tokio::spawn(listener.serve(
            store.clone(),
            None,
            ScopedPolicy::default(),
            Some(issuer.clone()),
        ));
        let status = key_status_live(dir.path()).await.unwrap();
        assert!(status.starts_with("now ") && status.contains("\nactive "));
        assert!(status.contains("\nmetadata-active "));

        let now = app_admission::now_seconds().unwrap() as u64;
        let at = (now / 3600 + 3) * 3600;
        let blind = key_change_live(dir.path(), "stage-key blind\n", KEY_STAGE_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(blind.len(), 64);
        key_change_live(
            dir.path(),
            &format!("schedule-key blind {blind} {at}\n"),
            KEY_CHANGE_TIMEOUT,
        )
        .await
        .unwrap();
        // Scheduling reloads at once: the directory lists the new key with its start time.
        let directory: serde_json::Value =
            serde_json::from_str(&issuer.directory_at(now).unwrap()).unwrap();
        assert!(directory["token-keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["token-type"] == 2 && entry["not-before"] == at));

        // Staging a metadata key generates one, which is too slow for a test, so the key is a fixture.
        let metadata =
            key_status::public_id(&issuer.stage_metadata_fixture(metadata_fixture(true), now));
        key_change_live(
            dir.path(),
            &format!("schedule-key metadata {metadata} {at}\n"),
            KEY_CHANGE_TIMEOUT,
        )
        .await
        .unwrap();
        let status = key_status_live(dir.path()).await.unwrap();
        assert!(status.contains(&format!("scheduled {blind} {at} - -\n")));
        assert!(status.contains(&format!("metadata-scheduled {metadata} {at} - -\n")));

        // Refusals carry the offline messages, and nothing changes.
        let unknown = key_status::public_id(&[9; 32]);
        assert_eq!(
            key_change_live(dir.path(), "stage-key blind\n", KEY_STAGE_TIMEOUT).await,
            Err(STAGE_REFUSED)
        );
        assert_eq!(
            key_change_live(
                dir.path(),
                &format!("schedule-key blind {unknown} {at}\n"),
                KEY_CHANGE_TIMEOUT
            )
            .await,
            Err(ACTIVATE_CANDIDATE_MISMATCH)
        );
        assert_eq!(
            key_change_live(
                dir.path(),
                &format!("retire-key blind {unknown}\n"),
                KEY_CHANGE_TIMEOUT
            )
            .await,
            Err(RETIRE_REFUSED)
        );
        server.abort();
    }

    #[tokio::test]
    async fn retire_key_commands_drop_superseded_private_keys_in_both_series() {
        let _spawn_guard = crate::SPAWN_LOCK.read().await;
        let (dir, store) = setup();
        let issuer = superseded_issuer(dir.path(), store.clone());
        let blind = key_status::public_id(&issuer.snapshot().blind[0].public.key_id());
        let metadata = key_status::public_id(&issuer.snapshot().metadata[0].public.key_id());
        let listener = ControlListener::bind(dir.path()).unwrap();
        let server = tokio::spawn(listener.serve(
            store.clone(),
            None,
            ScopedPolicy::default(),
            Some(issuer.clone()),
        ));
        let status = key_status_live(dir.path()).await.unwrap();
        assert!(status.contains(&format!("retired-for-issuance {blind} ")));
        assert!(status.contains(&format!("metadata-retired-for-issuance {metadata} ")));
        key_change_live(
            dir.path(),
            &format!("retire-key blind {blind}\n"),
            KEY_CHANGE_TIMEOUT,
        )
        .await
        .unwrap();
        key_change_live(
            dir.path(),
            &format!("retire-key metadata {metadata}\n"),
            KEY_CHANGE_TIMEOUT,
        )
        .await
        .unwrap();
        // The retired keys leave the signing sets, and a second retirement is refused.
        assert_eq!(issuer.snapshot().blind.len(), 1);
        assert_eq!(issuer.snapshot().metadata.len(), 1);
        let status = key_status_live(dir.path()).await.unwrap();
        assert!(status.contains(&format!("retired {blind} ")));
        assert!(status.contains(&format!("metadata-retired {metadata} ")));
        assert_eq!(
            key_change_live(
                dir.path(),
                &format!("retire-key blind {blind}\n"),
                KEY_CHANGE_TIMEOUT
            )
            .await,
            Err(RETIRE_REFUSED)
        );
        server.abort();
    }

    #[test]
    fn key_command_lines_parse_only_in_their_exact_form() {
        let id = "ab".repeat(32);
        assert_eq!(parse_key(b"key-status\n"), Some(KeyCommand::Status));
        assert_eq!(
            parse_key(b"stage-key metadata\n"),
            Some(KeyCommand::Stage(LiveSeries::Metadata))
        );
        assert_eq!(
            parse_key(b"stage-key credit\n"),
            Some(KeyCommand::Stage(LiveSeries::Credit))
        );
        assert_eq!(
            parse_key(format!("schedule-key blind {id} 7200\n").as_bytes()),
            Some(KeyCommand::Schedule {
                series: LiveSeries::Blind,
                key_id: [0xab; 32],
                at: 7200,
            })
        );
        assert_eq!(
            parse_key(format!("retire-key metadata {id}\n").as_bytes()),
            Some(KeyCommand::Retire {
                series: LiveSeries::Metadata,
                key_id: [0xab; 32],
            })
        );
        for invalid in [
            "key-status".to_owned(),
            "stage-key unknown\n".to_owned(),
            "stage-key blind extra\n".to_owned(),
            format!("schedule-key blind {id} +7200\n"),
            format!("schedule-key blind {id}\n"),
            format!("retire-key blind {}\n", "zz".repeat(32)),
            "stage-key blind\nkey-status\n".to_owned(),
        ] {
            assert_eq!(parse_key(invalid.as_bytes()), None, "{invalid}");
        }
    }

    #[test]
    fn key_replies_are_checked_and_map_to_the_fixed_messages() {
        let id = "cd".repeat(32);
        assert_eq!(change_reply("ok\n"), Ok(String::new()));
        assert_eq!(change_reply(&format!("ok {id}\n")), Ok(id.clone()));
        assert_eq!(
            change_reply(&format!("refused {STAGE_REFUSED}\n")),
            Err(STAGE_REFUSED)
        );
        assert_eq!(
            change_reply(&format!("failed {RELOAD_FAILED}\n")),
            Err(RELOAD_FAILED)
        );
        // Text that is not a fixed message, or a malformed reply, becomes the generic key error.
        for bad in [
            "refused something else\n",
            "ok short\n",
            "ok\nextra\n",
            "error\n",
        ] {
            assert_eq!(change_reply(bad), Err(KEY_ERROR), "{bad}");
        }
    }
}
