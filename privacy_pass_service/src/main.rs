//! This experimental runner serves plain HTTP on loopback addresses for local testing.
//! Use a separate proxy to terminate TLS.
use freebird_crypto::privacy_pass::PublicKey;
use freebird_privacy_pass_service::{
    admission::AdmissionStore,
    app_admission::{self, AppAdmission, AppClients},
    browser::BrowserOrigins,
    config::{self, Config, Roles, Settings},
    control::{self, ControlListener},
    credit_spend::{self, CreditDb},
    doctor,
    exchange::{self, Exchange, Output, SourceSettings},
    follow::{self, Follower},
    issuer::{self, Issuer, LiveSeries},
    key_status::{self, StatusRow},
    key_store::{self, CreditKeyStore, KeyState, KeyStore, MetadataKeyStore},
    origin::{self, Origin, OriginKeyState},
    pow::{self, Pow},
    reverse::{self, Reverse, ReverseDb},
    rotation::{self, LiveAction},
    standing::Standing,
};
use std::{
    ffi::CString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, BufRead, Read, Write},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

const USAGE: &str = "\
Experimental Privacy Pass (one process per role; no failover or multi-instance).

Set up and check:
  freebird-privacy-pass-service setup <config-file>  — Initialize the roles in the configuration.
  freebird-privacy-pass-service setup-origin <config-file>  — Initialize an Origin for a remote Issuer.
  freebird-privacy-pass-service render-nginx <config-file>  — Print the nginx configuration.
  freebird-privacy-pass-service render-nginx <config-file> --auth-snippet  — Print the include file that protects routes of an existing nginx site.
  freebird-privacy-pass-service render-nginx <config-file> --http-only  — Print only the plain-HTTP blocks, for obtaining the first certificates.
  freebird-privacy-pass-service doctor <config-file> [--public] [--ca <pem-file>] [--connect <ip>] [--nginx <file>]  — Check state and test the running services.

Run:
  freebird-privacy-pass-service serve-issuer --config <config-file>  — Start the Issuer.
  freebird-privacy-pass-service serve-origin --config <config-file>  — Start the Origin.

Admit users:
  freebird-privacy-pass-service provision-live <issuer-state-dir> [--scope <scope> [--expires <unix>]]  — Create an invitation without stopping the Issuer.
  freebird-privacy-pass-service provision <issuer-state-dir>  — Create an unscoped invitation offline.
  freebird-privacy-pass-service app-add <issuer-state-dir> <name> <daily-cap>  — Add an application client and print its key.
  freebird-privacy-pass-service app-revoke <issuer-state-dir> <name>  — Revoke an application client.
  freebird-privacy-pass-service app-cap <issuer-state-dir> <name> <daily-cap>  — Change an application's daily cap.
  freebird-privacy-pass-service app-list <issuer-state-dir>  — List applications and their usage.
  freebird-privacy-pass-service exchange-add <issuer-state-dir> <name> <source-issuer-name> <directory-url> <daily-cap> [--ca <pem-file>] [--rate <n>] [--notice-hours <n>] [--cutoff <unix>|none] [--output ordinary|scoped:<scope>|credit] [--expires <unix>|none] [--allow-amplification]  — Add a trusted exchange source.
  freebird-privacy-pass-service exchange-set <issuer-state-dir> <name> [--cap <n>] [--rate <n>] [--notice-hours <n>] [--cutoff <unix>|none] [--output ordinary|scoped:<scope>|credit] [--expires <unix>|none] [--allow-amplification]  — Change an exchange source's policy.
  freebird-privacy-pass-service exchange-remove <issuer-state-dir> <name>  — Disable an exchange source.
  freebird-privacy-pass-service exchange-list <issuer-state-dir>  — List exchange sources.

Keys: routine (the systemd timers run these):
  freebird-privacy-pass-service rotate <config-file>  — Retire due keys, schedule replacements, and back up offline.
  freebird-privacy-pass-service retire <config-file>  — Retire due keys and update the cold backup offline.
  freebird-privacy-pass-service rotation-due <config-file>  — Check whether retire should run.
  freebird-privacy-pass-service rotate-live <config-file>  — Schedule a rotation without stopping the Issuer.
  freebird-privacy-pass-service retire-live <config-file>  — Retire due Issuer keys without stopping it.

Keys: manual:
  freebird-privacy-pass-service stage-issuer-key <issuer-state-dir>  — Generate and stage a new Issuer key.
  freebird-privacy-pass-service activate-issuer-key <issuer-state-dir> <key-id-hex> <activation-unix-seconds>  — Schedule a staged key to start signing.
  freebird-privacy-pass-service retire-issuer-key <issuer-state-dir> <key-id-hex>  — Remove a superseded Issuer private key.
  freebird-privacy-pass-service issuer-key-status <issuer-state-dir>  — Show the Issuer key schedule offline.
  freebird-privacy-pass-service export-issuer-spki <issuer-state-dir> <key-id-hex> <new-output-path>  — Export one Issuer public key.
  freebird-privacy-pass-service install-origin-key <origin-state-dir> <spki-der-path> <key-id-hex> <activation-unix-seconds>  — Install an Issuer public key at the Origin.
  freebird-privacy-pass-service origin-key-status <origin-state-dir>  — Show the Origin key schedule offline.
  freebird-privacy-pass-service retire-origin-key <origin-state-dir> <key-id-hex>  — Stop accepting tokens from a superseded key.
  freebird-privacy-pass-service issuer-key-status-live <issuer-state-dir>  — Show the running Issuer's key schedule.
  freebird-privacy-pass-service stage-issuer-key-live <issuer-state-dir> [--metadata | --credit]  — Stage a key on the running Issuer.
  freebird-privacy-pass-service activate-issuer-key-live <issuer-state-dir> <key-id-hex> <activation-unix-seconds> [--metadata | --credit]  — Schedule a key on the running Issuer.
  freebird-privacy-pass-service retire-issuer-key-live <issuer-state-dir> <key-id-hex> [--metadata | --credit]  — Retire a key on the running Issuer.

Recovery:
  freebird-privacy-pass-service recover-issuer-admission <issuer-state-dir>  — Invalidate old admission credentials after recovery.
  freebird-privacy-pass-service recover-origin-context <origin-state-dir>  — Replace the context so previously issued tokens are no longer accepted.

Low-level initialization and positional serving:
  freebird-privacy-pass-service init-issuer <issuer-state-dir>  — Create basic Issuer state in a fresh directory.
  freebird-privacy-pass-service init-issuer-public-metadata <issuer-state-dir>  — Initialize the public-metadata key series.
  freebird-privacy-pass-service init-issuer-pow <issuer-state-dir>  — Initialize proof-of-work admission.
  freebird-privacy-pass-service init-issuer-app-admission <issuer-state-dir>  — Initialize application admission.
  freebird-privacy-pass-service init-issuer-exchange <issuer-state-dir>  — Initialize exchange admission.
  freebird-privacy-pass-service init-origin <origin-state-dir> <genesis-spki-der-path> <key-id-hex>  — Initialize an Origin with the first Issuer key.
  freebird-privacy-pass-service serve-issuer <issuer-state-dir> <issuer-name> <https-request-url> <loopback-bind>  — Start the Issuer without browser CORS.
  freebird-privacy-pass-service serve-issuer <issuer-state-dir> <issuer-name> <https-request-url> <loopback-bind> <browser-origins>  — Start the Issuer with browser CORS.
  freebird-privacy-pass-service serve-origin <origin-state-dir> <issuer-name> <origin-name> <loopback-bind>  — Start the Origin without a configuration file.

Other:
  freebird-privacy-pass-service help | --help | -h  — Show this help.
  freebird-privacy-pass-service version | --version  — Show the version.";

const DETAILS: &str = "\
Details:
setup asks eight questions and writes <config-file> if it is absent, then
initializes BOTH roles from it (Origin from the Issuer's genesis public key)
and, as root, gives each state directory to its service user. It takes the first
cold backup if backup_dir is set and refuses if either state directory exists.
setup-origin asks four questions instead and
writes an Origin-only config (roles = origin); setup with such a config
initializes the Origin from the remote Issuer's directory over HTTPS.
render-nginx prints the nginx file for the config. With --config, `pow`,
`app_admission`, and `exchange` in the file decide which admission routes exist, and an
enabled one refuses to start without its state.
rotate (both services stopped) retires due keys, stages a key, installs it on the
Origin first, schedules the Issuer at the first whole hour key_notice_hours plus
15 minutes ahead, then writes a cold backup and catalog under backup_dir.
When credit_amount is above 0, credit keys join: a new credit key starts at the first epoch
boundary at least 15 minutes away, and a superseded one keeps its private material for a day after
that boundary, for refunds of its epoch's spends. retire does the same without starting a rotation. rotation-due exits 0 when
retire should run, 1 when nothing is due, and 255 on error.
With --config and follow_issuer = true, the Origin reads the Issuer directory
every five minutes, installs each announced key (RFC 9578 not-before) that is
at least key_notice_hours away, and retires the old key after its tokens expire.
Listeners are loopback HTTP ONLY, not production TLS. The HTTPS request URL
describes an external endpoint; this runner does not provide TLS.
The browser-origins argument enables CORS and never enables the puzzle. Pass up to
16 space-separated HTTPS origins in one quoted argument (or an empty argument for none).
In the positional serve-issuer form, the puzzle is OFF unless init-issuer-pow
created its state.
init-issuer-public-metadata enables the optional metadata key series; key generation
can take a minute.
Offline key maintenance refuses while a process serves the same state: stop the
issuer or origin first. Activation is whole-hour Unix seconds in the future;
for manual rotation, the order is ORIGIN FIRST (install-origin-key), then
activate-issuer-key; a following Origin installs the key itself.
Retire the old Issuer key once now >= successor activation; retire the old
Origin key once now >= successor activation + 420 seconds.
App admission is OFF unless app-clients.sqlite exists (created only by
init-issuer-app-admission). When it exists, serve-issuer serves
POST /freebird/app/admission for applications holding a key from app-add, and
refuses to start if that state is invalid or already owned. app-add prints the
key once on stdout: store it securely. Applications prove possession of the
key on each request without sending it; the Issuer keeps a derived value. Each
application gets an admission cap per UTC day. app-* commands use a running
Issuer's control socket, or run offline only when the Issuer is stopped.
Exchange likewise uses the control socket or runs offline. exchange-add fetches
the source directory and prints the installed public key ID. Positional
serve-issuer enables exchange only if exchange.sqlite exists.
recover-issuer-admission revokes EVERY application and disables EVERY exchange source.
Re-add applications with new keys, and re-add exchange sources.
The -live key commands change a running Issuer through its control socket. They refuse with
the offline commands' messages, and the Issuer reloads each change without a restart.
issuer-key-status-live prints the lines that issuer-key-status prints. stage-issuer-key-live
prints the new key's ID; with --metadata it stages a public-metadata key, which can take a
minute. activate-issuer-key-live and retire-issuer-key-live take the offline arguments, and
--metadata or --credit selects that series (--credit schedules only at an epoch boundary).
rotate-live schedules a rotation at the same
start time as rotate, and needs follow_issuer = true, so that the following origin installs
each new key from the directory. retire-live retires superseded keys in both series. Neither
live rotation nor live retirement writes the cold backup or key-history catalog: run retire
while the services are stopped.
provision-live asks the running Issuer over its control socket for one invitation and
prints the code on stdout. With --scope, the invitation buys one type 0xDA7A token for
exactly that scope: 1 to 128 visible ASCII characters with no spaces. That needs public
metadata on the Issuer. --expires <unix> is a whole hour in Unix seconds. It needs
max_token_lifetime_hours above 0, and it must fall between one hour from now and that
cap. Without --expires, a scoped invitation takes the Issuer's default expiry when the cap
is set, and otherwise does not expire. Output: the code on the first line of stdout, and
the expiry in Unix seconds on a second line when the code expires. Unscoped output is one
line, as before.
provision works offline, and it has no configuration, so it issues unscoped invitations only.
Initialization requires a fresh directory; partial failures are never reset automatically.
doctor can run while services are up. Use --public to check public HTTPS; --ca
replaces Web PKI roots for those checks, and --connect overrides DNS without
changing the name checked by TLS. Warnings do not make doctor exit with an error.

See docs/quickstart.md and docs/troubleshooting.md.";

const HOUR: u64 = 3600;
const KEY_V1: &str = "key schema v1 unsupported; no migration — initialize fresh state";
const ORIGIN_V1: &str = "origin schema v1 unsupported; no migration — initialize fresh state";
const ORIGIN_V2: &str = "origin schema v2 unsupported; no migration — initialize fresh state";
const INVALID_KEY_ID: &str = "invalid key ID (expected 64 hex digits)";
const INVALID_TIME: &str = "invalid activation time (expected decimal Unix seconds)";

type Result<T> = std::result::Result<T, &'static str>;

fn loopback_bind(value: &str) -> Result<SocketAddr> {
    let address: SocketAddr = value
        .parse()
        .map_err(|_| "invalid bind address (expected a loopback IP:port)")?;
    if !address.ip().is_loopback() {
        return Err("non-loopback listeners are unsupported; no production TLS is provided");
    }
    Ok(address)
}

fn fresh_directory(path: &Path) -> Result<()> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| "cannot create fresh state directory (existing paths are never reset)")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)
        .and_then(|file| file.sync_all())
        .map_err(|_| "cannot persist fresh state directory; partial state retained")
}

fn admission(dir: &Path) -> Result<AdmissionStore> {
    reject_legacy(dir)?;
    AdmissionStore::open(dir.join("admission.sqlite"), dir.join("generation"))
        .map_err(|_| "cannot open issuer state (missing, invalid, or already owned)")
}

fn reject_legacy(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir.join("signing.pk8")) {
        Ok(_) => Err(
            "unsupported experimental state: signing.pk8 exists; no migration or reset supported",
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("cannot inspect issuer state"),
    }
}

/// Returns schema-version errors verbatim so that operators can identify unsupported state.
/// Uses the supplied generic message for other errors to avoid exposing secrets.
fn surface(error: &anyhow::Error, generic: &'static str) -> &'static str {
    match error.to_string().as_str() {
        KEY_V1 => KEY_V1,
        ORIGIN_V1 => ORIGIN_V1,
        ORIGIN_V2 => ORIGIN_V2,
        exchange::V1_REFUSAL => exchange::V1_REFUSAL,
        exchange::V2_REFUSAL => exchange::V2_REFUSAL,
        _ => generic,
    }
}

fn keys(dir: &Path) -> Result<KeyStore> {
    reject_legacy(dir)?;
    KeyStore::open(dir.join("issuer-keys.sqlite")).map_err(|error| {
        surface(
            &error,
            "cannot open issuer keys (missing, invalid, or already owned); stop issuer first",
        )
    })
}

/// Opens the application store if its file exists and returns `Ok(None)` if it is absent.
fn app_clients(dir: &Path) -> Result<Option<Arc<AppClients>>> {
    if !app_admission::enabled(dir).map_err(|_| APP_STATE)? {
        return Ok(None);
    }
    AppClients::open(dir)
        .map(|clients| Some(Arc::new(clients)))
        .map_err(|_| APP_STATE)
}

const APP_STATE: &str =
    "cannot open app admission state (invalid, missing, or already owned); stop issuer first";

/// Prints a scoped invitation: the code on the first line, and its expiry in Unix seconds on a second
/// line when it has one. The live Issuer decides the scope and expiry rules.
async fn provision_scoped_command(dir: &str, scope: &str, expires: Option<u64>) -> Result<()> {
    let (code, expiry) = control::provision_scoped_live(Path::new(dir), scope, expires).await?;
    let text = match expiry {
        Some(expiry) => format!("{code}\n{expiry}\n"),
        None => format!("{code}\n"),
    };
    print_app(&text)
}

/// The series argument of a live key command: nothing for type 2, or `--metadata` or `--credit`.
fn series_arg(rest: &[String]) -> Result<&'static str> {
    match rest {
        [] => Ok("blind"),
        [flag] if flag == "--metadata" => Ok("metadata"),
        [flag] if flag == "--credit" => Ok("credit"),
        _ => Err("invalid arguments"),
    }
}

/// The control socket's name for a series.
fn series_word(series: LiveSeries) -> &'static str {
    match series {
        LiveSeries::Blind => "blind",
        LiveSeries::Metadata => "metadata",
        LiveSeries::Credit => "credit",
    }
}

/// Stages a key in the running Issuer and prints its ID. A metadata key can take a minute to generate.
async fn stage_issuer_key_live(dir: &str, series: &str) -> Result<()> {
    let id = control::key_change_live(
        Path::new(dir),
        &format!("stage-key {series}\n"),
        control::KEY_STAGE_TIMEOUT,
    )
    .await?;
    if id.is_empty() {
        return Err(control::KEY_ERROR);
    }
    print_app(&format!("{id}\n"))
}

/// Schedules a staged or scheduled key in the running Issuer, with the offline activation's checks.
async fn activate_issuer_key_live(dir: &str, key_id: &str, at: &str, series: &str) -> Result<()> {
    let key_id = parse_key_id(key_id)?;
    let at = parse_seconds(at)?;
    control::key_change_live(
        Path::new(dir),
        &format!("schedule-key {series} {} {at}\n", public_id(&key_id)),
        control::KEY_CHANGE_TIMEOUT,
    )
    .await
    .map(|_| ())
}

/// Retires a superseded key of the running Issuer, with the offline retirement's checks.
async fn retire_issuer_key_live(dir: &str, key_id: &str, series: &str) -> Result<()> {
    let key_id = parse_key_id(key_id)?;
    control::key_change_live(
        Path::new(dir),
        &format!("retire-key {series} {}\n", public_id(&key_id)),
        control::KEY_CHANGE_TIMEOUT,
    )
    .await
    .map(|_| ())
}

/// Plans and runs a live rotation (`start`) or retirement (`!start`) through the control socket only.
/// The following Origin installs each new type-2 or metadata key from the directory. Credit keys have
/// no follower. The Issuer is not restarted in either case.
async fn rotate_live(path: &str, start: bool) -> Result<()> {
    let config = load_config(path)?;
    if config.roles != Roles::Both {
        return Err(
            "live rotation runs on a host with both roles; an Origin-only host follows its own remote Issuer",
        );
    }
    if start && !config.follow_issuer {
        return Err(
            "rotate-live needs follow_issuer = true, so that the Origin installs each new key from the directory",
        );
    }
    let dir = config.issuer_state.clone();
    let now = unix_now()?;
    let status = control::key_status_live(&dir).await?;
    let credit_epoch =
        (config.credit_amount > 0).then(|| config.credit_epoch_days.saturating_mul(86_400));
    let plan = rotation::live_plan(
        &status,
        config.public_metadata,
        credit_epoch,
        now,
        config.key_notice,
        start,
    )
    .map_err(leak)?;
    let mut retired = 0usize;
    let mut text = String::new();
    for series in &plan.series {
        let name = series_word(series.series);
        for key_id in &series.retire {
            control::key_change_live(
                &dir,
                &format!("retire-key {name} {}\n", public_id(key_id)),
                control::KEY_CHANGE_TIMEOUT,
            )
            .await?;
            retired += 1;
        }
        if !start {
            continue;
        }
        let key_id = match &series.action {
            LiveAction::Nothing => None,
            LiveAction::Schedule(key_id) => Some(*key_id),
            LiveAction::Stage => {
                let id = control::key_change_live(
                    &dir,
                    &format!("stage-key {name}\n"),
                    control::KEY_STAGE_TIMEOUT,
                )
                .await?;
                Some(parse_key_id(&id)?)
            }
        };
        if let Some(key_id) = key_id {
            control::key_change_live(
                &dir,
                &format!("schedule-key {name} {} {}\n", public_id(&key_id), series.at),
                control::KEY_CHANGE_TIMEOUT,
            )
            .await?;
            text.push_str(&format!("New {name} key: {}\n", public_id(&key_id)));
        }
        text.push_str(&match series.series {
            LiveSeries::Credit => format!(
                "The credit key starts at the epoch boundary {} (Unix seconds).\n",
                series.at
            ),
            _ => format!(
                "Scheduled the issuer's {name} keys to start at {} (Unix seconds). The following origin installs them from the directory.\n",
                series.at
            ),
        });
    }
    text.push_str(&format!("Retired {retired} superseded issuer keys live.\n"));
    text.push_str("The cold backup and key-history catalog are not written by a live change. Take them while the services are stopped: run `retire <config-file>` (freebird-retire.timer does this) or a stopped backup.\n");
    print_app(&text)
}

fn print_app(text: &str) -> Result<()> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|_| control::APP_ERROR)
}

fn print_exchange(text: &str) -> Result<()> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|_| "exchange output failed; no automatic retry")
}

fn read_exchange_ca(path: &Path) -> Result<Vec<u8>> {
    const ERROR: &str = "cannot read an exchange CA PEM of at most 8 KiB";
    let mut pem = Vec::new();
    File::open(path)
        .map_err(|_| ERROR)?
        .take(exchange::MAX_CA_BYTES as u64 + 1)
        .read_to_end(&mut pem)
        .map_err(|_| ERROR)?;
    if pem.is_empty() || pem.len() > exchange::MAX_CA_BYTES {
        return Err(ERROR);
    }
    Ok(pem)
}

fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "invalid system clock")
}

fn parse_seconds(value: &str) -> Result<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(INVALID_TIME);
    }
    value.parse().map_err(|_| INVALID_TIME)
}

fn parse_key_id(value: &str) -> Result<[u8; 32]> {
    key_status::parse_key_id(value).ok_or(INVALID_KEY_ID)
}

use freebird_privacy_pass_service::key_status::public_id;

/// Rejects a public key file if it is not canonical SPKI DER or its SHA-256 digest differs from the supplied ID.
/// Run this check before creating a state directory so that invalid input leaves no directory behind.
fn read_checked_spki(path: &str, key_id: [u8; 32]) -> Result<Vec<u8>> {
    let spki = fs::read(path).map_err(|_| "cannot read public SPKI DER")?;
    let key = PublicKey::from_spki(&spki).map_err(|_| "public SPKI is not canonical")?;
    if key.to_spki() != spki.as_slice() || key.key_id() != key_id {
        return Err("key ID does not match the canonical public SPKI");
    }
    Ok(spki)
}

/// Creates the export with mode `0600` and refuses an existing path so that no file is overwritten.
fn export_public(spki: &[u8], path: &Path) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "cannot create export (output must not exist); inspect output before retry")?;
    file.write_all(spki)
        .and_then(|()| file.sync_all())
        .map_err(|_| "export failed; possibly partial output retained for operator inspection")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)
        .and_then(|file| file.sync_all())
        .map_err(|_| "export persistence failed; output retained for operator inspection")
}

fn print_status(now: u64, high_water: u64, rows: &[StatusRow]) -> Result<()> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(key_status::render(now, high_water, rows).as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|_| "key status output failed")
}

fn origin_state(state: OriginKeyState) -> &'static str {
    match state {
        OriginKeyState::Installed => "installed",
        OriginKeyState::Advertising => "advertising",
        OriginKeyState::Verifying => "verifying",
        OriginKeyState::Retired => "retired",
    }
}

fn issuer_key_status(dir: &Path) -> Result<()> {
    let store = keys(dir)?;
    let now = unix_now()?;
    let manifest = store
        .manifest(now)
        .map_err(|error| surface(&error, "cannot read issuer key status"))?;
    let mut rows = Vec::with_capacity(manifest.keys.len());
    rows.extend(key_status::rows(&manifest.keys, key_status::issuer_state)?);
    // Scoped-token keys follow the type-2 lines, as at the Origin, so type-2 output is unchanged.
    let metadata = dir.join("issuer-metadata-keys.sqlite");
    if metadata
        .try_exists()
        .map_err(|_| "cannot inspect public metadata state")?
    {
        let manifest = MetadataKeyStore::open(&metadata)
            .and_then(|store| store.manifest(now))
            .map_err(|error| surface(&error, "cannot read public metadata key status"))?;
        rows.extend(key_status::rows(
            &manifest.keys,
            key_status::metadata_state,
        )?);
    }
    // Anonymous credit keys come last, with their own `credit-` state names.
    let credit = dir.join("issuer-credit-keys.sqlite");
    if credit
        .try_exists()
        .map_err(|_| "cannot inspect credit state")?
    {
        let manifest = CreditKeyStore::open(&credit)
            .and_then(|store| store.manifest(now))
            .map_err(|error| surface(&error, "cannot read credit key status"))?;
        rows.extend(key_status::rows(&manifest.keys, key_status::credit_state)?);
    }
    print_status(manifest.now, manifest.high_water, &rows)
}

fn origin_key_status(dir: &Path) -> Result<()> {
    let now = unix_now()?;
    let status = Origin::status(dir.join("origin.sqlite"), now).map_err(|error| {
        surface(
            &error,
            "cannot read origin key status (missing, invalid, or already owned)",
        )
    })?;
    let mut rows = Vec::with_capacity(status.keys.len());
    for key in &status.keys {
        rows.push(StatusRow {
            state: if key.token_type == 2 {
                origin_state(key.state)
            } else {
                match key.state {
                    OriginKeyState::Installed => "metadata-installed",
                    OriginKeyState::Advertising => "metadata-advertising",
                    OriginKeyState::Verifying => "metadata-verifying",
                    OriginKeyState::Retired => "metadata-retired",
                }
            },
            key_id: key.key_id,
            activation: Some(
                key.activation_hour
                    .checked_mul(HOUR)
                    .ok_or("key status out of range")?,
            ),
            issuance_end: key.issuance_end,
            acceptance_deadline: key.acceptance_deadline,
        });
    }
    print_status(status.now, status.high_water, &rows)
}

async fn serve(
    router: axum::Router,
    bind: SocketAddr,
    metrics: Arc<freebird_privacy_pass_service::metrics::Metrics>,
) -> Result<()> {
    use freebird_privacy_pass_service::metrics;

    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|_| "cannot bind loopback listener")?;
    eprintln!("Experimental loopback HTTP only; no TLS or production-readiness claim.");
    // Use matched route patterns only. Add the scrape route afterward to exclude scrapes.
    let router = router
        .route_layer(axum::middleware::from_fn_with_state(
            metrics.clone(),
            metrics::count_response,
        ))
        .merge(metrics::router(metrics.clone()));
    let summary = tokio::spawn(metrics::summarize(metrics));
    let result = axum::serve(listener, router)
        .await
        .map_err(|_| "HTTP server failed");
    summary.abort();
    result
}

/// Keeps a configuration error's text for the exit message. The file holds no secrets, and the
/// process exits right after printing, so leaking the string is harmless.
fn leak(error: anyhow::Error) -> &'static str {
    Box::leak(format!("invalid configuration: {error:#}").into_boxed_str())
}

fn load_config(path: &str) -> Result<Config> {
    Config::load(Path::new(path)).map_err(leak)
}

/// Describes one Issuer start. `pow`, `app`, and `exchange` are `None` for the positional form, where each
/// admission method follows its state, and `Some` for `--config`, where the file decides.
struct IssuerRun<'a> {
    dir: &'a Path,
    name: &'a str,
    request_url: &'a str,
    bind: SocketAddr,
    browser: Option<BrowserOrigins>,
    pow: Option<bool>,
    app: Option<bool>,
    exchange: Option<bool>,
    key_notice: u64,
    public_metadata: Option<bool>,
    /// The most tokens per admission in a generic batch; 1 turns batching off.
    batch_size: usize,
    max_token_lifetime_hours: u64,
    reverse_max_tokens: usize,
    standing_tokens: bool,
    /// Credits in each credential, or 0 when anonymous credits are off.
    credit_amount: u64,
    credit_epoch_days: u64,
    origin_name: &'a str,
}

const POW_STATE: &str =
    "cannot open PoW state (missing, invalid, or already owned); initialize explicitly";
const EXCHANGE_STATE: &str = "cannot open exchange state (invalid or already owned)";

async fn serve_issuer(run: IssuerRun<'_>) -> Result<()> {
    let uri: axum::http::Uri = run
        .request_url
        .parse()
        .map_err(|_| "invalid HTTPS request URL")?;
    if uri.scheme_str() != Some("https") {
        return Err("issuer request URL must use HTTPS (listener itself is local HTTP only)");
    }
    let now = unix_now()?;
    let dir = run.dir;
    if run.reverse_max_tokens > 0
        && !reverse::enabled(dir).map_err(|_| "cannot inspect reverse state")?
    {
        return Err("config enables reverse issuance but its state is missing; run setup with reverse_max_tokens set");
    }
    if run.credit_amount > 0
        && !(dir
            .join("issuer-credit-keys.sqlite")
            .try_exists()
            .map_err(|_| "cannot inspect credit state")?
            && dir
                .join("credit.sqlite")
                .try_exists()
                .map_err(|_| "cannot inspect credit state")?)
    {
        return Err("config enables credit_amount but its state is missing; run setup with credit_amount set");
    }
    let store = Arc::new(admission(dir)?);
    let issuer = Issuer::open(
        dir.join("issuer-keys.sqlite"),
        store.clone(),
        run.name,
        run.request_url,
        now,
    )
    .map_err(|error| {
        surface(
            &error,
            "cannot open issuer (invalid configuration, key, or state; or no active key)",
        )
    })?;
    let metadata_path = dir.join("issuer-metadata-keys.sqlite");
    let metadata_exists = metadata_path
        .try_exists()
        .map_err(|_| "cannot inspect public metadata state")?;
    let metadata_on = run.public_metadata.unwrap_or(metadata_exists);
    if run.public_metadata == Some(true) && !metadata_exists {
        return Err("config enables public_metadata but its state is missing; run init-issuer-public-metadata");
    }
    let issuer = if metadata_on {
        issuer.with_metadata_keys(&metadata_path, now)
            .map_err(|_| "cannot open public metadata issuer keys (invalid state, already owned, or no active key)")?
    } else {
        issuer
    };
    let issuer = if run.credit_amount > 0 {
        issuer
            .with_credit(
                dir.join("issuer-credit-keys.sqlite"),
                now,
                run.credit_amount,
                run.credit_epoch_days,
                run.origin_name,
            )
            .map_err(|_| {
                "cannot open credit issuer keys (invalid state, already owned, or no active key)"
            })?
            .with_credit_spends(Arc::new(
                CreditDb::open(dir)
                    .map_err(|_| "cannot open credit spend state (invalid or already owned)")?,
            ))
    } else {
        issuer
    };
    let clients = match run.app {
        None => app_clients(dir)?,
        Some(false) => None,
        Some(true) => {
            if !app_admission::enabled(dir).map_err(|_| APP_STATE)? {
                return Err("config enables app_admission but its state is missing; run init-issuer-app-admission");
            }
            app_clients(dir)?
        }
    };
    let exchange_on = match run.exchange {
        Some(false) => false,
        mode => {
            let exists = exchange::enabled(dir).map_err(|_| EXCHANGE_STATE)?;
            if mode == Some(true) && !exists {
                return Err(
                    "config enables exchange but its state is missing; run init-issuer-exchange",
                );
            }
            exists
        }
    };
    let issuer = if exchange_on {
        let exchange = Exchange::open(dir).map_err(|error| surface(&error, EXCHANGE_STATE))?;
        let notice_hours = u16::try_from(run.key_notice / HOUR).map_err(|_| EXCHANGE_STATE)?;
        exchange
            .record_issuer(run.name, notice_hours)
            .map_err(|_| EXCHANGE_STATE)?;
        let now = i64::try_from(now).map_err(|_| "invalid system clock")?;
        for source in exchange.list(now).map_err(|_| EXCHANGE_STATE)? {
            if source.rate > run.batch_size {
                eprintln!("warning: an exchange source's rate exceeds the issuer's batch_size");
            }
            if !source.output.supported(
                source.expires,
                metadata_on,
                run.max_token_lifetime_hours,
                run.credit_amount > 0,
            ) {
                eprintln!(
                    "warning: the Issuer cannot serve the exchange output configured for {}",
                    source.name
                );
            }
        }
        issuer.with_exchange(exchange)
    } else {
        issuer
    };
    // The reverse state is opened from the Issuer's schedule before the Issuer is shared, and the
    // standing checks use the same state, so the two cannot disagree about a key's window.
    let reverse_db = if run.reverse_max_tokens > 0 {
        Some(Arc::new(ReverseDb::open(dir, &issuer, now).map_err(
            |_| "cannot open reverse state (invalid or already owned)",
        )?))
    } else {
        None
    };
    let issuer = match (&reverse_db, run.standing_tokens) {
        (Some(db), true) => issuer.with_standing(Standing::new(
            db.clone(),
            clients
                .clone()
                .ok_or("standing tokens require app admission")?,
            store.clone(),
            run.name,
        )),
        _ => issuer,
    };
    let issuer = Arc::new(
        issuer
            .with_batch_size(run.batch_size)
            .with_max_token_lifetime(run.max_token_lifetime_hours),
    );
    // Spend routes stay off the browser-facing router: nginx's `auth_request` and an app's
    // settlement reach them over loopback only.
    let spending =
        (run.credit_amount > 0).then(|| credit_spend::router(issuer.clone(), clients.clone()));
    let app = clients.clone().map(|clients| {
        Arc::new(
            AppAdmission::new(clients, store.clone())
                .with_scopes(metadata_on)
                .with_max_token_lifetime(run.max_token_lifetime_hours),
        )
    });
    let reverse = match reverse_db {
        Some(db) => Some(Arc::new(
            Reverse::new(
                issuer.clone(),
                clients
                    .clone()
                    .ok_or("reverse issuance requires app admission")?,
                run.reverse_max_tokens,
                db,
            )
            .map_err(|_| "invalid reverse configuration")?,
        )),
        None => None,
    };
    let pow_on = match run.pow {
        Some(enabled) => enabled,
        None => pow::enabled(dir).map_err(|_| POW_STATE)?,
    };
    let pow = if pow_on {
        Some(Arc::new(
            Pow::open(dir, store.clone())
                .map_err(|_| POW_STATE)?
                .with_scoped_policy(app_admission::ScopedPolicy::new(
                    metadata_on,
                    run.max_token_lifetime_hours,
                )),
        ))
    } else {
        None
    };
    // The control socket keeps its own handle, so that live key changes reach the running Issuer.
    let live_issuer = issuer.clone();
    // Browser access and the puzzle are independent; either can be on without the other.
    let router = issuer::router_with_browser_origins(issuer, pow.clone(), run.browser);
    // Merge the application route after browser CORS so that server-to-server replies have no CORS headers.
    let router = issuer::with_app_admission(router, app);
    let router = match reverse {
        Some(reverse) => router.merge(reverse::router(reverse)),
        None => router,
    };
    let router = match spending {
        Some(spending) => router.merge(spending),
        None => router,
    };
    let control = ControlListener::bind(dir).map_err(|_| "cannot bind issuer control socket")?;
    let exchange_task = live_issuer.start_exchange_followers(run.key_notice);
    let stats_task = pow.map(|pow| tokio::spawn(async move { pow.flush_stats().await }));
    let metrics = Arc::new(freebird_privacy_pass_service::metrics::Metrics::issuer(now));
    let result = tokio::select! {
        result = serve(router, run.bind, metrics) => result,
        result = control.serve(store, clients, app_admission::ScopedPolicy::new(
            metadata_on,
            run.max_token_lifetime_hours,
        ), Some(live_issuer)) =>
            result.map_err(|_| "issuer control server failed"),
    };
    if let Some(task) = stats_task {
        task.abort();
    }
    if let Some(task) = exchange_task {
        task.abort();
    }
    result
}

/// Serves the Origin. With a follower, it also follows the Issuer's directory, installing
/// announced keys and retiring superseded ones while it serves.
async fn serve_origin(
    dir: &Path,
    issuer_name: &str,
    origin_name: &str,
    bind: SocketAddr,
    follower: Option<Follower>,
    public_metadata: Option<bool>,
    max_token_lifetime_hours: Option<u64>,
) -> Result<()> {
    let db = dir.join("origin.sqlite");
    let now = unix_now()?;
    // Check the clock and the advertising key before startup so that requests do not
    // fail with HTTP 503. `Origin::open` does not take a clock value.
    let status = Origin::status(&db, now).map_err(|error| {
        surface(
            &error,
            "cannot open origin (invalid configuration/state or already owned)",
        )
    })?;
    if now < status.high_water {
        return Err("clock is behind the origin high-water mark");
    }
    if !status
        .keys
        .iter()
        .any(|key| key.token_type == 2 && key.state == OriginKeyState::Advertising)
    {
        return Err("no advertising origin key at this time (see origin-key-status)");
    }
    let origin =
        Origin::open(db, dir.join("context"), issuer_name, origin_name).map_err(|error| {
            surface(
                &error,
                "cannot open origin (invalid configuration/state or already owned)",
            )
        })?;
    if let Some(hours) = max_token_lifetime_hours {
        origin.check_max_token_lifetime_hours(hours).map_err(|_| {
            "max_token_lifetime_hours cannot change after setup; set it before running setup"
        })?;
    }
    let metadata_on = public_metadata.unwrap_or_else(|| {
        status.max_token_lifetime > 0 || status.keys.iter().any(|key| key.token_type == 55930)
    });
    let origin = Arc::new(origin.with_public_metadata(metadata_on, now)
        .map_err(|_| "public_metadata requires an active metadata Origin key; set public_metadata before running setup")?);
    if let Some(follower) = follower {
        tokio::spawn(follower.run(origin.clone()));
    }
    let metrics = Arc::new(freebird_privacy_pass_service::metrics::Metrics::origin(
        now,
        origin.outcomes(),
    ));
    serve(origin::router(origin), bind, metrics).await
}

/// Asks one question on stderr and reads one line from `input`. An empty line takes the default.
/// Invalid answers are explained and asked again. End of input stops setup before anything is written.
fn ask(
    input: &mut impl BufRead,
    question: &str,
    default: Option<&str>,
    check: impl Fn(&str) -> std::result::Result<String, String>,
) -> Result<String> {
    loop {
        match default {
            Some(value) if !value.is_empty() => eprint!("{question} [{value}]: "),
            _ => eprint!("{question}: "),
        }
        let mut line = String::new();
        let read = input
            .read_line(&mut line)
            .map_err(|_| "cannot read setup answer")?;
        if read == 0 {
            eprintln!();
            return Err("setup stopped before all answers were given; nothing was written");
        }
        let answer = line.trim();
        let answer = match (answer, default) {
            ("", Some(value)) => value,
            (answer, _) => answer,
        };
        match check(answer) {
            Ok(value) => return Ok(value),
            Err(reason) => eprintln!("  {reason}"),
        }
    }
}

fn yes_no(answer: &str) -> std::result::Result<String, String> {
    match answer.to_ascii_lowercase().as_str() {
        "y" | "yes" => Ok("true".into()),
        "n" | "no" => Ok("false".into()),
        _ => Err("answer y or n".into()),
    }
}

/// Collects the answers for a new configuration and validates the whole file before returning it.
fn guided(path: &Path, input: &mut impl BufRead) -> Result<String> {
    eprintln!(
        "No configuration at {}. Answer eight questions to create it.\nPress Enter to accept a [default]. You can edit the file later.",
        path.display()
    );
    let name = |answer: &str| {
        config::PublicName::parse(answer)
            .map(|_| answer.to_owned())
            .map_err(|_| {
                "use a lowercase DNS name such as issuer.example.org, optionally with :port".into()
            })
    };
    let issuer_name = ask(
        input,
        "1/8 Issuer public name (for example issuer.example.org)",
        None,
        name,
    )?;
    let origin_name = ask(
        input,
        "2/8 Origin public name (for example origin.example.org)",
        None,
        |answer: &str| {
            let value = name(answer)?;
            let host = |n: &str| n.split(':').next().unwrap_or_default().to_owned();
            if host(&value) == host(&issuer_name) {
                return Err("the Origin needs a different host from the Issuer".into());
            }
            Ok(value)
        },
    )?;
    eprintln!(
        "  Allow up to 16 browser origins, for example the demo at https://{origin_name}.\n  This enables CORS only. Leave it empty if no browser page needs tokens."
    );
    let browser_origin = ask(
        input,
        "3/8 Browser origins (space-separated https://host[:port], empty for none)",
        Some(""),
        |answer: &str| {
            BrowserOrigins::parse(answer)
                .map(|_| answer.to_owned())
                .map_err(str::to_owned)
        },
    )?;
    let pow = ask(
        input,
        "4/8 Offer the public proof-of-work puzzle to anyone? (y/n)",
        Some("n"),
        yes_no,
    )? == "true";
    let app_admission = ask(
        input,
        "5/8 Let application servers request admission codes (app admission)? (y/n)",
        Some("n"),
        yes_no,
    )? == "true";
    let directory = |answer: &str| {
        if answer.is_empty() || answer.contains(['"', '\\']) || !answer.is_ascii() {
            return Err("use a printable ASCII path without quotes or backslashes".into());
        }
        Ok(answer.to_owned())
    };
    let issuer_state = ask(
        input,
        "6/8 Issuer state directory",
        Some(config::DEFAULT_ISSUER_STATE),
        directory,
    )?;
    let origin_state = ask(
        input,
        "7/8 Origin state directory",
        Some(config::DEFAULT_ORIGIN_STATE),
        directory,
    )?;
    let backup_dir = ask(
        input,
        "8/8 Backup directory on storage outside server snapshots (absolute path, empty to set later)",
        Some(""),
        |answer| {
            if answer.is_empty()
                || (Path::new(answer).is_absolute()
                    && answer.bytes().all(|b| matches!(b, b' '..=b'~') && !matches!(b, b'"' | b'\\')))
            {
                Ok(answer.to_owned())
            } else {
                Err("use an absolute printable ASCII path without quotes or backslashes, or leave it empty".into())
            }
        },
    )?;
    let mut settings = Settings::new(&issuer_name, &origin_name);
    settings.browser_origin = browser_origin;
    settings.pow = pow;
    settings.app_admission = app_admission;
    settings.issuer_state = issuer_state;
    settings.origin_state = origin_state;
    settings.backup_dir = backup_dir;
    let text = settings.file_text();
    let base = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Config::parse(&text, base).map_err(leak)?;
    Ok(text)
}

/// Collects the answers for an Origin that follows a remote Issuer, and validates the file.
fn guided_origin(path: &Path, input: &mut impl BufRead) -> Result<String> {
    eprintln!(
        "No configuration at {}. Answer four questions to set up an Origin that follows a remote Issuer.\nPress Enter to accept a [default]. You can edit the file later.",
        path.display()
    );
    let name = |answer: &str| {
        config::PublicName::parse(answer)
            .map(|_| answer.to_owned())
            .map_err(|_| {
                "use a lowercase DNS name such as issuer.example.org, optionally with :port".into()
            })
    };
    let issuer_name = ask(
        input,
        "1/4 Remote Issuer's public name (for example issuer.example.net)",
        None,
        name,
    )?;
    let origin_name = ask(
        input,
        "2/4 This Origin's public name (for example origin.example.org)",
        None,
        |answer: &str| {
            let value = name(answer)?;
            let host = |n: &str| n.split(':').next().unwrap_or_default().to_owned();
            if host(&value) == host(&issuer_name) {
                return Err("the Origin needs a different host from the Issuer".into());
            }
            Ok(value)
        },
    )?;
    let path_answer = |allow_empty: bool| {
        move |answer: &str| {
            if answer.is_empty() && allow_empty {
                return Ok(String::new());
            }
            if answer.is_empty() || answer.contains(['"', '\\']) || !answer.is_ascii() {
                return Err("use a printable ASCII path without quotes or backslashes".into());
            }
            Ok(answer.to_owned())
        }
    };
    let origin_state = ask(
        input,
        "3/4 Origin state directory",
        Some(config::DEFAULT_ORIGIN_STATE),
        path_answer(false),
    )?;
    let issuer_ca = ask(
        input,
        "4/4 PEM file with the CA for the Issuer's certificate (empty for the built-in Web PKI roots)",
        Some(""),
        path_answer(true),
    )?;
    let mut settings = Settings::origin_only(&issuer_name, &origin_name);
    settings.origin_state = origin_state;
    settings.issuer_ca = issuer_ca;
    let text = settings.file_text();
    let base = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Config::parse(&text, base).map_err(leak)?;
    Ok(text)
}

/// Writes a new configuration file readable by both service users. It never overwrites a file.
fn write_config(path: &Path, text: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.exists() {
        DirBuilder::new()
            .mode(0o755)
            .create(parent)
            .map_err(|_| "cannot create the configuration directory (its parent must exist)")?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path)
        .map_err(|_| "cannot create configuration file (it must not exist)")?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|_| "configuration write failed; inspect the partial file before retrying")?;
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| "cannot persist the configuration directory")
}

fn running_as_root() -> bool {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// Looks up a service account. Role users must exist, must not be root, and must differ.
fn service_user(name: &str) -> Result<(u32, u32)> {
    const MISSING: &str = "service user not found; create freebird-issuer and freebird-origin first (deployment guide)";
    let name = CString::new(name).map_err(|_| MISSING)?;
    // SAFETY: `getpwnam_r` writes only into `entry`, `buffer`, and `result`, which outlive the call.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buffer = vec![0 as libc::c_char; 16 * 1024];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let status = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() {
        return Err(MISSING);
    }
    if entry.pw_uid == 0 {
        return Err("service users must not be root");
    }
    Ok((entry.pw_uid, entry.pw_gid))
}

/// Gives a state tree to its service user. Only directories, regular files, and the Issuer's
/// control socket belong there, so a symbolic link or other special file is refused.
fn chown_tree(path: &Path, owner: (u32, u32)) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    let metadata = fs::symlink_metadata(path)?;
    let kind = metadata.file_type();
    if kind.is_dir() {
        for entry in fs::read_dir(path)? {
            chown_tree(&entry?.path(), owner)?;
        }
    } else if !kind.is_file() && !kind.is_socket() {
        return Err(io::Error::other("unexpected file type in state"));
    }
    std::os::unix::fs::lchown(path, Some(owner.0), Some(owner.1))
}

/// Runs `rotate` (`start`) or `retire` with both services stopped, then takes a cold backup
/// and writes the key-history catalog. As root, it gives both state trees back to their
/// service users afterwards, even after a refusal, because opening a store can create files.
fn rotate(path: &str, start: bool) -> Result<()> {
    let config = load_config(path)?;
    if config.roles != Roles::Both {
        return Err(
            "rotation runs on a host with both roles; an Origin-only host follows its Issuer",
        );
    }
    let root = config
        .backup_dir
        .clone()
        .ok_or("set backup_dir in the config file before rotating")?;
    let owners = if running_as_root() {
        Some((
            service_user(&config.issuer_user)?,
            service_user(&config.origin_user)?,
        ))
    } else {
        None
    };
    let now = unix_now()?;
    let result = rotation::advance(&config, now, start)
        .map_err(|error| leak_with("rotation refused", error))
        .and_then(|report| {
            rotation::backup_if_changed(&config, &root, now)
                .map(|backup| (report, backup))
                .map_err(|error| {
                    leak_with(
                        "the key changes are committed but the backup failed; take a backup before serving",
                        error,
                    )
                })
        });
    if let Some((issuer, origin)) = owners {
        chown_tree(&config.issuer_state, issuer)
            .and_then(|()| chown_tree(&config.origin_state, origin))
            .map_err(|_| "cannot give the state back to the service users")?;
    }
    let (report, (dir, created)) = result?;
    let mut summary = String::new();
    for key in &report.retired_issuer {
        summary.push_str(&format!("Retired Issuer key: {}\n", public_id(key)));
    }
    for key in &report.retired_origin {
        summary.push_str(&format!("Retired Origin key: {}\n", public_id(key)));
    }
    if let Some((key, at)) = report.started {
        summary.push_str(&format!(
            "Started rotation: key {} starts at {at}, in {} seconds\n",
            public_id(&key),
            at - now
        ));
    }
    if let Some((key, at)) = report.pending {
        summary.push_str(&format!(
            "Pending rotation: key {} starts at {at}\n",
            public_id(&key)
        ));
    }
    for key in &report.metadata_retired_issuer {
        summary.push_str(&format!(
            "Retired metadata Issuer key: {}\n",
            public_id(key)
        ));
    }
    for key in &report.metadata_retired_origin {
        summary.push_str(&format!(
            "Retired metadata Origin key: {}\n",
            public_id(key)
        ));
    }
    if let Some((key, at)) = report.metadata_started {
        summary.push_str(&format!(
            "Started metadata rotation: key {} starts at {at}, in {} seconds\n",
            public_id(&key),
            at - now
        ));
    }
    if let Some((key, at)) = report.metadata_pending {
        summary.push_str(&format!(
            "Pending metadata rotation: key {} starts at {at}\n",
            public_id(&key)
        ));
    }
    for key in &report.credit.retired {
        summary.push_str(&format!("Retired credit Issuer key: {}\n", public_id(key)));
    }
    if let Some((key, at)) = report.credit.started {
        summary.push_str(&format!(
            "Started credit rotation: key {} starts at epoch boundary {at}, in {} seconds\n",
            public_id(&key),
            at - now
        ));
    }
    if let Some((key, at)) = report.credit.pending {
        summary.push_str(&format!(
            "Pending credit rotation: key {} starts at epoch boundary {at}\n",
            public_id(&key)
        ));
    }
    if report == rotation::Report::default() {
        summary.push_str("Nothing to retire or start.\n");
    }
    summary.push_str(&format!(
        "{}: {}\nCatalog: {}\n",
        if created {
            "Backup"
        } else {
            "Key history unchanged since backup"
        },
        dir.display(),
        dir.join("key-history.json").display()
    ));
    if let Some((_, at)) = report
        .started
        .or(report.pending)
        .or(report.metadata_started)
        .or(report.metadata_pending)
    {
        summary.push_str(&format!(
            "Next: start both services. Run retire after {} to retire the old keys and back up \
             again; the freebird-retire timer does this.\n",
            at + 420
        ));
    }
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(summary.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|_| "rotation completed, but its summary could not be printed")
}

/// Answers for a systemd `ExecCondition=`: exit 0 when `retire` should run, 1 when nothing is
/// due, and 255 on any error so that systemd reports a failure instead of skipping quietly.
fn rotation_due(path: &str) -> i32 {
    let result = (|| -> Result<bool> {
        let config = load_config(path)?;
        if config.roles != Roles::Both {
            return Err("rotation runs on a host with both roles");
        }
        let root = config
            .backup_dir
            .clone()
            .ok_or("set backup_dir in the config file before rotating")?;
        rotation::due(&config, &root, unix_now()?)
            .map_err(|error| leak_with("cannot check the recovery catalog", error))
    })();
    match result {
        Ok(true) => {
            eprintln!("retire is due: a key retirement is due or the catalog changed since the last backup");
            0
        }
        Ok(false) => {
            eprintln!("nothing is due");
            1
        }
        Err(message) => {
            print_error(message, Some("rotation-due"));
            255
        }
    }
}

/// Creates a missing parent of a state directory with mode `0700` and, as root, gives it to the
/// role user. Only the immediate parent is created so that no root-owned directory blocks the role.
fn state_parent(dir: &Path, owner: Option<(u32, u32)>) -> Result<()> {
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    match fs::symlink_metadata(parent) {
        Ok(metadata) if metadata.is_dir() => return Ok(()),
        Ok(_) => return Err("a state directory's parent is not a directory"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err("cannot inspect a state directory's parent"),
    }
    DirBuilder::new()
        .mode(0o700)
        .create(parent)
        .map_err(|_| "cannot create a state directory's parent (its own parent must exist)")?;
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::lchown(parent, Some(uid), Some(gid))
            .map_err(|_| "cannot give a state directory's parent to its service user")?;
    }
    Ok(())
}

/// Creates the configuration if needed, then initializes the roles that it names on this host.
/// `origin_questions` selects the questions for an Origin that follows a remote Issuer.
async fn setup(path: &Path, origin_questions: bool) -> Result<()> {
    let created = match fs::symlink_metadata(path) {
        Ok(_) => false,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut input = io::stdin().lock();
            let text = if origin_questions {
                guided_origin(path, &mut input)?
            } else {
                guided(path, &mut input)?
            };
            write_config(path, &text)?;
            true
        }
        Err(_) => return Err("cannot inspect the configuration path"),
    };
    let config = Config::load(path).map_err(leak)?;
    match config.roles {
        Roles::Both => setup_both(path, &config, created),
        Roles::Origin => setup_origin(path, &config, created).await,
    }
}

/// Keeps an error's text for the exit message, like `leak`, with a different prefix.
fn leak_with(prefix: &str, error: anyhow::Error) -> &'static str {
    Box::leak(format!("{prefix}: {error:#}").into_boxed_str())
}

/// Builds the directory client for this configuration, with its CA file and address override.
fn follower_for(config: &Config) -> Result<Follower> {
    let ca = config
        .issuer_ca
        .as_ref()
        .map(|path| fs::read(path).map_err(|_| "cannot read the issuer_ca file"))
        .transpose()?;
    Follower::new(
        &config.issuer_directory,
        &config.issuer_name,
        config.key_notice,
        ca.as_deref(),
        config.issuer_address,
    )
    .map_err(leak)
}

async fn remote_announcements(config: &Config) -> Result<Vec<follow::Announced>> {
    let body = follower_for(config)?
        .fetch()
        .await
        .map_err(|error| leak_with("cannot read the Issuer directory", error))?;
    follow::parse_directory(&body, &config.issuer_name)
        .map_err(|error| leak_with("the Issuer directory is not usable", error))
}

fn current_announced(
    announced: &[follow::Announced],
    token_type: u16,
    now: u64,
) -> Option<&follow::Announced> {
    announced
        .iter()
        .find(|key| key.token_type == token_type && key.not_before.is_none_or(|at| at <= now))
}

/// Initializes an Origin from the current key in a remote Issuer's directory.
async fn setup_origin(path: &Path, config: &Config, created: bool) -> Result<()> {
    let origin = config.origin_state.as_path();
    match fs::symlink_metadata(origin) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        _ => {
            return Err(
                "setup refused: the Origin state directory already exists (setup initializes fresh state only; nothing changed)",
            )
        }
    }
    let owner = if running_as_root() {
        Some(service_user(&config.origin_user)?)
    } else {
        None
    };
    // Read the directory before creating anything, so that an unreachable Issuer leaves no state.
    let announced = remote_announcements(config).await?;
    let now = unix_now()?;
    let current = current_announced(&announced, 2, now)
        .ok_or("the Issuer directory has no key that is usable now")?;
    let metadata = if config.public_metadata {
        Some(current_announced(&announced, 55930, now)
            .ok_or("public_metadata requires a current 0xDA7A metadata key in the Issuer directory; nothing created")?)
    } else {
        None
    };
    let upcoming = announced
        .iter()
        .filter(|key| key.token_type == 2 && key.not_before.is_some_and(|at| at > now))
        .min_by_key(|key| key.not_before);
    state_parent(origin, owner)?;
    fresh_directory(origin)?;
    Origin::initialize_with_max_token_lifetime(
        origin.join("origin.sqlite"),
        origin.join("context"),
        &current.spki,
        current.key_id,
        config.max_token_lifetime_hours,
    )
    .map_err(|error| {
        surface(
            &error,
            "origin initialization failed; partial state retained",
        )
    })?;
    if let Some(key) = metadata {
        // Remote type-2 genesis is installed at hour 0. Use the same convention
        // for metadata because the current directory key has no activation time.
        Origin::install_first_key(
            origin.join("origin.sqlite"),
            55930,
            &key.spki,
            key.key_id,
            0,
            now,
        )
        .map_err(|error| {
            leak_with(
                "metadata Origin initialization failed; partial state retained",
                error,
            )
        })?;
    }
    // Pin both names now so that a later change to the file is refused at startup.
    drop(
        Origin::open(
            origin.join("origin.sqlite"),
            origin.join("context"),
            &config.issuer_name,
            &config.origin_name,
        )
        .map_err(|_| "cannot pin the Origin's names; partial state retained")?,
    );
    if let Some(owner) = owner {
        chown_tree(origin, owner)
            .map_err(|_| "cannot give Origin state to its service user; partial state retained")?;
    }
    let mut summary = String::new();
    if created {
        summary.push_str(&format!("Wrote configuration: {}\n", path.display()));
    }
    summary.push_str(&format!(
        "Initialized Origin state: {}\n\
         Issuer directory: {}\n\
         Issuer's current key ID: {}\n\
         Confirm this key ID with the Issuer's operator. Setup trusted the directory as served.\n",
        origin.display(),
        config.issuer_directory,
        public_id(&current.key_id),
    ));
    if let Some(next) = upcoming {
        summary.push_str(&format!(
            "Announced key {} starts at {}. The Origin installs it once it serves.\n",
            public_id(&next.key_id),
            next.not_before.unwrap_or_default(),
        ));
    }
    summary.push_str(&format!(
        "Next steps:\n\
         \x20 1. Write the nginx file: freebird-privacy-pass-service render-nginx {} > /etc/nginx/conf.d/freebird.conf\n\
         \x20 2. Obtain a TLS certificate for the Origin's name, then run nginx -t.\n\
         \x20 3. Let the Origin reach the Issuer: install deploy/systemd/freebird-origin-remote-issuer.conf as a drop-in.\n\
         \x20 4. Create /etc/freebird/serving-enabled, then start freebird-origin.\n\
         \x20 5. Check everything: freebird-privacy-pass-service doctor {}\n",
        path.display(),
        path.display(),
    ));
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(summary.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|_| "setup completed, but its summary could not be printed")
}

/// Initializes both roles on this host from a configuration that runs both.
fn setup_both(path: &Path, config: &Config, created: bool) -> Result<()> {
    // Check everything before creating any state so that a refusal leaves nothing behind.
    for dir in [&config.issuer_state, &config.origin_state] {
        match fs::symlink_metadata(dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => {
                return Err(
                    "setup refused: a state directory already exists (setup initializes fresh state only; nothing changed)",
                )
            }
        }
    }
    let owners = if running_as_root() {
        let issuer = service_user(&config.issuer_user)?;
        let origin = service_user(&config.origin_user)?;
        if issuer.0 == origin.0 {
            return Err("the Issuer and Origin service users must have different UIDs");
        }
        Some((issuer, origin))
    } else {
        None
    };
    state_parent(&config.issuer_state, owners.map(|o| o.0))?;
    state_parent(&config.origin_state, owners.map(|o| o.1))?;

    let issuer = config.issuer_state.as_path();
    fresh_directory(issuer)?;
    AdmissionStore::initialize(issuer.join("admission.sqlite"), issuer.join("generation"))
        .map_err(|_| "issuer initialization failed; partial state retained")?;
    Issuer::initialize_key(issuer.join("issuer-keys.sqlite"))
        .map_err(|_| "signing key initialization failed; partial state retained")?;
    if config.credit_amount > 0 {
        CreditKeyStore::initialize_at(issuer.join("issuer-credit-keys.sqlite"), unix_now()?)
            .map_err(|_| "credit key initialization failed; partial state retained")?;
        CreditDb::initialize(issuer)
            .map_err(|_| "credit spend state initialization failed; partial state retained")?;
    }
    if config.public_metadata {
        eprintln!("Generating public metadata key; this can take a minute.");
        MetadataKeyStore::initialize_at(issuer.join("issuer-metadata-keys.sqlite"), unix_now()?)
            .map_err(|_| "public metadata key initialization failed; partial state retained")?;
    }
    if config.pow {
        pow::initialize(issuer).map_err(|_| "PoW initialization failed; partial state retained")?;
    }
    if config.app_admission {
        app_admission::initialize(issuer)
            .map_err(|_| "app admission initialization failed; partial state retained")?;
    }
    if config.exchange {
        exchange::initialize(issuer)
            .map_err(|_| "exchange initialization failed; partial state retained")?;
    }
    if config.reverse_max_tokens > 0 {
        reverse::initialize(issuer)
            .map_err(|_| "reverse initialization failed; partial state retained")?;
    }
    // Read the genesis public key in process, so no key file is exported or copied by hand.
    let (key_id, spki) = {
        let store = keys(issuer)?;
        let manifest = store
            .manifest(unix_now()?)
            .map_err(|_| "cannot read the new issuer key; partial state retained")?;
        let key_id = manifest
            .keys
            .iter()
            .find(|key| key.state == KeyState::Active)
            .map(|key| key.key_id)
            .ok_or("new issuer has no active key; partial state retained")?;
        let spki = store
            .spki(key_id)
            .map_err(|_| "cannot read the new public key; partial state retained")?;
        (key_id, spki)
    };

    let origin = config.origin_state.as_path();
    fresh_directory(origin)?;
    Origin::initialize_with_max_token_lifetime(
        origin.join("origin.sqlite"),
        origin.join("context"),
        &spki,
        key_id,
        config.max_token_lifetime_hours,
    )
    .map_err(|error| {
        surface(
            &error,
            "origin initialization failed; partial state retained",
        )
    })?;
    // Pin both names now so that a later change to the file is refused at startup.
    drop(
        Origin::open(
            origin.join("origin.sqlite"),
            origin.join("context"),
            &config.issuer_name,
            &config.origin_name,
        )
        .map_err(|_| "cannot pin the Origin's names; partial state retained")?,
    );
    if config.public_metadata {
        let now = unix_now()?;
        let store = MetadataKeyStore::open(issuer.join("issuer-metadata-keys.sqlite"))
            .map_err(|_| "cannot open new metadata key; partial state retained")?;
        let manifest = store
            .manifest(now)
            .map_err(|_| "cannot read new metadata key; partial state retained")?;
        let key = manifest
            .keys
            .iter()
            .find(|key| key.state == KeyState::Active)
            .ok_or("no active metadata key; partial state retained")?;
        Origin::install_first_key(
            origin.join("origin.sqlite"),
            55930,
            &key.spki,
            key.key_id,
            key.activation_hour
                .ok_or("metadata key has no activation")?
                * HOUR,
            now,
        )
        .map_err(|_| "metadata Origin key installation failed; partial state retained")?;
    }
    if let Some((issuer_owner, origin_owner)) = owners {
        chown_tree(issuer, issuer_owner)
            .map_err(|_| "cannot give Issuer state to its service user; partial state retained")?;
        chown_tree(origin, origin_owner)
            .map_err(|_| "cannot give Origin state to its service user; partial state retained")?;
    }

    let backup = config
        .backup_dir
        .as_deref()
        .map(|root| {
            let take = || -> anyhow::Result<_> {
                match fs::metadata(root) {
                    Ok(metadata) => anyhow::ensure!(metadata.is_dir(), "backup_dir is not a directory"),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        // Create only the final component; a missing mount/parent is a refusal.
                        DirBuilder::new().mode(0o700).create(root)?;
                        File::open(root.parent().unwrap_or(Path::new("/")))?.sync_all()?;
                    }
                    Err(error) => return Err(error.into()),
                }
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                Ok(rotation::backup_if_changed(config, root, now)?.0)
            };
            take().map_err(|error| {
                leak_with(
                    &format!(
                        "state is initialized but not backed up; fix backup_dir or move any incomplete backup aside, then run retire {} with both services stopped",
                        path.display(),
                    ),
                    error,
                )
            })
        })
        .transpose()?;

    let on = |enabled: bool| if enabled { "on" } else { "off" };
    let browser = config
        .browser_origin
        .as_ref()
        .map_or_else(|| "none".to_owned(), ToString::to_string);
    let mut summary = String::new();
    if created {
        summary.push_str(&format!("Wrote configuration: {}\n", path.display()));
    }
    summary.push_str(&format!(
        "Initialized Issuer state: {}\n\
         Initialized Origin state: {}\n\
         Genesis key ID: {}\n\
         Puzzle: {}; app admission: {}; browser origin: {}\n",
        issuer.display(),
        origin.display(),
        public_id(&key_id),
        on(config.pow),
        on(config.app_admission),
        browser,
    ));
    if let Some(backup) = &backup {
        summary.push_str(&format!("First backup: {}\n", backup.display()));
    }
    summary.push_str(&format!(
        "Next steps:\n\
         \x20 1. Write the nginx file: freebird-privacy-pass-service render-nginx {} > /etc/nginx/conf.d/freebird.conf\n\
         \x20 2. Obtain TLS certificates for both names, then run nginx -t.\n",
        path.display()
    ));
    let start = if backup.is_none() {
        summary.push_str(&format!(
            "  3. Set backup_dir, then run freebird-privacy-pass-service retire {} once with both services stopped to take the first cold backup.\n",
            path.display()
        ));
        4
    } else {
        3
    };
    summary.push_str(&format!(
        "  {start}. Create /etc/freebird/serving-enabled, then start freebird-issuer and freebird-origin.\n\
         \x20 {}. Create invitations with provision-live as the Issuer's service user.\n\
         \x20 {}. Check everything: freebird-privacy-pass-service doctor {}\n",
        start + 1,
        start + 2,
        path.display()
    ));
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(summary.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|_| "setup completed, but its summary could not be printed")
}

async fn run(args: &[String]) -> Result<()> {
    match args {
        [command] if matches!(command.as_str(), "help" | "--help" | "-h") => {
            println!("{USAGE}\n\n{DETAILS}");
            Ok(())
        }
        [command] if matches!(command.as_str(), "version" | "--version") => {
            println!(
                "freebird-privacy-pass-service {} (experimental; not independently reviewed)",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
        [command, dir] if command == "init-issuer" => {
            let dir = Path::new(dir);
            reject_legacy(dir)?;
            fresh_directory(dir)?;
            AdmissionStore::initialize(dir.join("admission.sqlite"), dir.join("generation"))
                .map_err(|_| "issuer initialization failed; partial state retained")?;
            Issuer::initialize_key(dir.join("issuer-keys.sqlite"))
                .map_err(|_| "signing key initialization failed; partial state retained")
        }
        [command, dir] if command == "init-issuer-pow" => {
            let dir = Path::new(dir);
            reject_legacy(dir)?;
            pow::initialize(dir)
                .map_err(|_| "PoW initialization refused or failed; partial state retained")
        }
        [command, dir] if command == "init-issuer-public-metadata" => {
            let dir = Path::new(dir);
            reject_legacy(dir)?;
            eprintln!("Generating public metadata key; this can take a minute.");
            MetadataKeyStore::initialize_at(dir.join("issuer-metadata-keys.sqlite"), unix_now()?)
                .map_err(|_| {
                    "public metadata key initialization refused or failed; partial state retained"
                })
        }
        [command, dir] if command == "stage-issuer-key" => {
            let now = unix_now()?;
            keys(Path::new(dir))?
                .stage(now)
                .map(|_| ())
                .map_err(|error| surface(&error, key_store::STAGE_REFUSED))
        }
        [command, dir, key_id, output] if command == "export-issuer-spki" => {
            let key_id = parse_key_id(key_id)?;
            let store = keys(Path::new(dir))?;
            let spki = store
                .spki(key_id)
                .map_err(|_| "unknown key ID or invalid issuer state")?;
            export_public(&spki, Path::new(output))
        }
        [command, dir] if command == "issuer-key-status" => issuer_key_status(Path::new(dir)),
        [command, dir] if command == "issuer-key-status-live" => {
            let text = control::key_status_live(Path::new(dir)).await?;
            print_app(&text)
        }
        [command, dir, rest @ ..] if command == "stage-issuer-key-live" => {
            stage_issuer_key_live(dir, series_arg(rest)?).await
        }
        [command, dir, key_id, at, rest @ ..] if command == "activate-issuer-key-live" => {
            activate_issuer_key_live(dir, key_id, at, series_arg(rest)?).await
        }
        [command, dir, key_id, rest @ ..] if command == "retire-issuer-key-live" => {
            retire_issuer_key_live(dir, key_id, series_arg(rest)?).await
        }
        [command, path] if command == "rotate-live" => rotate_live(path, true).await,
        [command, path] if command == "retire-live" => rotate_live(path, false).await,
        [command, dir, key_id] if command == "retire-issuer-key" => {
            let key_id = parse_key_id(key_id)?;
            let now = unix_now()?;
            keys(Path::new(dir))?
                .retire(key_id, now)
                .map_err(|error| surface(&error, key_store::RETIRE_REFUSED))
        }
        [command, dir, key_id, at] if command == "activate-issuer-key" => {
            let key_id = parse_key_id(key_id)?;
            let at = parse_seconds(at)?;
            let now = unix_now()?;
            let store = keys(Path::new(dir))?;
            let manifest = store
                .manifest(now)
                .map_err(|_| key_store::STATUS_UNREADABLE)?;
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
                return Err(key_store::ACTIVATE_CANDIDATE_MISMATCH);
            }
            store
                .schedule_activation(at, now)
                .map(|_| ())
                .map_err(|error| surface(&error, key_store::ACTIVATE_REFUSED))
        }
        [command, dir, spki_path, key_id] if command == "init-origin" => {
            let key_id = parse_key_id(key_id)?;
            let spki = read_checked_spki(spki_path, key_id)?;
            let dir = Path::new(dir);
            fresh_directory(dir)?;
            Origin::initialize(
                dir.join("origin.sqlite"),
                dir.join("context"),
                &spki,
                key_id,
            )
            .map_err(|error| {
                surface(
                    &error,
                    "origin initialization failed; partial state retained",
                )
            })
        }
        [command, dir, spki_path, key_id, at] if command == "install-origin-key" => {
            let key_id = parse_key_id(key_id)?;
            let spki = read_checked_spki(spki_path, key_id)?;
            let at = parse_seconds(at)?;
            let now = unix_now()?;
            Origin::install_key(Path::new(dir).join("origin.sqlite"), &spki, key_id, at, now)
                .map_err(|error| {
                    surface(
                        &error,
                        "origin key installation refused (state missing, already owned by a running origin, or invalid key/time); no change committed",
                    )
                })
        }
        [command, dir] if command == "origin-key-status" => origin_key_status(Path::new(dir)),
        [command, dir] if command == "recover-origin-context" => {
            let now = unix_now()?;
            let dir = Path::new(dir);
            origin::invalidate_context_for_restore(
                dir.join("origin.sqlite"),
                dir.join("context"),
                now,
            )
            .map_err(|error| {
                surface(
                    &error,
                    "Origin recovery refused; keep both services stopped",
                )
            })
        }
        [command, dir, key_id] if command == "retire-origin-key" => {
            let key_id = parse_key_id(key_id)?;
            let now = unix_now()?;
            Origin::retire_key(Path::new(dir).join("origin.sqlite"), key_id, now)
                .map_err(|error| {
                    surface(
                        &error,
                        "origin key retirement refused (unknown, already retired, too early, already owned, or invalid state/clock); no change committed",
                    )
                })
        }
        [command, dir] if command == "init-issuer-app-admission" => {
            let dir = Path::new(dir);
            reject_legacy(dir)?;
            app_admission::initialize(dir).map_err(|_| {
                "app admission initialization refused or failed; partial state retained"
            })
        }
        [command, dir, name, cap] if command == "app-add" => {
            let reply =
                control::app_command(Path::new(dir), &format!("app-add {name} {cap}\n")).await?;
            // Strip the protocol's `ok ` prefix so that stdout contains just the key.
            print_app(reply.strip_prefix("ok ").ok_or(control::APP_ERROR)?)
        }
        [command, dir, name] if command == "app-revoke" => {
            let reply =
                control::app_command(Path::new(dir), &format!("app-revoke {name}\n")).await?;
            print_app(&reply)
        }
        [command, dir, name, cap] if command == "app-cap" => {
            let reply =
                control::app_command(Path::new(dir), &format!("app-cap {name} {cap}\n")).await?;
            print_app(&reply)
        }
        [command, dir] if command == "app-list" => {
            let reply = control::app_command(Path::new(dir), "app-list\n").await?;
            print_app(&reply)
        }
        [command, dir] if command == "init-issuer-exchange" => {
            let dir = Path::new(dir);
            reject_legacy(dir)?;
            exchange::initialize(dir)
                .map_err(|_| "exchange initialization refused or failed; partial state retained")
        }
        [command, dir, name, issuer_name, url, cap, options @ ..] if command == "exchange-add" => {
            let mut source = SourceSettings {
                name: name.clone(),
                issuer_name: issuer_name.clone(),
                directory_url: url.clone(),
                cap: control::parse_exchange_cap(cap).ok_or(control::EXCHANGE_ERROR)?,
                rate: 1,
                output: Output::Ordinary,
                expires: None,
                ca_pem: None,
                notice_hours: None,
                cutoff: None,
            };
            let mut have_rate = false;
            let mut have_cutoff = false;
            let mut have_output = false;
            let mut have_expiry = false;
            let mut allow = false;
            let mut options = options.iter();
            while let Some(flag) = options.next() {
                if flag == "--allow-amplification" && !allow {
                    allow = true;
                    continue;
                }
                let value = options.next().ok_or(control::EXCHANGE_ERROR)?;
                match (flag.as_str(), value) {
                    ("--ca", path) if source.ca_pem.is_none() => {
                        source.ca_pem = Some(read_exchange_ca(Path::new(path))?);
                    }
                    ("--rate", rate) if !have_rate => {
                        source.rate =
                            control::parse_exchange_rate(rate).ok_or(control::EXCHANGE_ERROR)?;
                        have_rate = true;
                    }
                    ("--notice-hours", value) if source.notice_hours.is_none() => {
                        source.notice_hours = Some(
                            control::parse_exchange_notice(value).ok_or(control::EXCHANGE_ERROR)?,
                        );
                    }
                    ("--cutoff", value) if !have_cutoff => {
                        source.cutoff =
                            control::parse_exchange_cutoff(value).ok_or(control::EXCHANGE_ERROR)?;
                        have_cutoff = true;
                    }
                    ("--output", value) if !have_output => {
                        source.output = Output::parse(value).ok_or(control::EXCHANGE_ERROR)?;
                        have_output = true;
                    }
                    ("--expires", value) if !have_expiry => {
                        source.expires =
                            control::parse_exchange_expiry(value).ok_or(control::EXCHANGE_ERROR)?;
                        have_expiry = true;
                    }
                    _ => return Err(control::EXCHANGE_ERROR),
                }
            }
            if !source.valid() || (have_expiry && !matches!(source.output, Output::Scoped(_))) {
                return Err(control::EXCHANGE_ERROR);
            }
            let id = control::exchange_add(Path::new(dir), source, allow).await?;
            print_exchange(&id)
        }
        [command, dir, name, options @ ..] if command == "exchange-set" => {
            if !app_admission::valid_name(name) || options.is_empty() {
                return Err(control::EXCHANGE_ERROR);
            }
            let (mut cap, mut rate, mut notice, mut cutoff, mut output, mut expires) =
                ("-", "-", "-", "-", "-", "-");
            let mut allow = false;
            let mut options = options.iter();
            while let Some(flag) = options.next() {
                if flag == "--allow-amplification" && !allow {
                    allow = true;
                    continue;
                }
                let value = options.next().ok_or(control::EXCHANGE_ERROR)?;
                match flag.as_str() {
                    "--cap" if cap == "-" && control::parse_exchange_cap(value).is_some() => {
                        cap = value
                    }
                    "--rate" if rate == "-" && control::parse_exchange_rate(value).is_some() => {
                        rate = value
                    }
                    "--notice-hours"
                        if notice == "-" && control::parse_exchange_notice(value).is_some() =>
                    {
                        notice = value
                    }
                    "--cutoff"
                        if cutoff == "-" && control::parse_exchange_cutoff(value).is_some() =>
                    {
                        cutoff = value
                    }
                    "--output" if output == "-" && Output::parse(value).is_some() => output = value,
                    "--expires"
                        if expires == "-" && control::parse_exchange_expiry(value).is_some() =>
                    {
                        expires = value
                    }
                    _ => return Err(control::EXCHANGE_ERROR),
                }
            }
            let reply = control::exchange_command(
                Path::new(dir),
                &format!(
                    "exchange-set {name} {cap} {rate} {notice} {cutoff} {output} {expires} {}\n",
                    u8::from(allow)
                ),
            )
            .await?;
            print_exchange(&reply)
        }
        [command, dir, name] if command == "exchange-remove" => {
            let reply =
                control::exchange_command(Path::new(dir), &format!("exchange-remove {name}\n"))
                    .await?;
            print_exchange(&reply)
        }
        [command, dir] if command == "exchange-list" => {
            let reply = control::exchange_command(Path::new(dir), "exchange-list\n").await?;
            print_exchange(&reply)
        }
        [command, dir] if command == "provision" => {
            let store = admission(Path::new(dir))?;
            let now = i64::try_from(unix_now()?).map_err(|_| "invalid system clock")?;
            let invitation = store
                .provision(now)
                .map_err(|_| "invitation provisioning failed")?;
            // Print the invitation only to stdout to keep it out of diagnostics.
            // Provisioning has committed, so a failed write leaves the invitation valid until it expires.
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{invitation}")
                .and_then(|()| stdout.flush())
                .map_err(|_| "invitation output failed; no automatic retry")
        }
        [command, dir, flag, scope] if command == "provision-live" && flag == "--scope" => {
            provision_scoped_command(dir, scope, None).await
        }
        [command, dir, flag, scope, expires_flag, expires]
            if command == "provision-live" && flag == "--scope" && expires_flag == "--expires" =>
        {
            let expires = app_admission::parse_expiry(expires).ok_or(control::EXPIRES_ARGUMENT)?;
            provision_scoped_command(dir, scope, Some(expires)).await
        }
        [command, dir] if command == "provision-live" => {
            let invitation = control::provision_live(Path::new(dir)).await?;
            // Print the live invitation only to stdout to keep it out of diagnostics.
            // A failed write leaves the committed invitation valid until it expires.
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{invitation}")
                .and_then(|()| stdout.flush())
                .map_err(|_| control::LIVE_ERROR)
        }
        [command, dir] if command == "recover-issuer-admission" => {
            let dir = Path::new(dir);
            let store = admission(dir)?;
            // Revoke application keys first so that keys from the restored database cannot be used.
            if app_admission::enabled(dir)
                .map_err(|_| "app admission recovery refused; keep both services stopped")?
            {
                AppClients::open(dir)
                    .and_then(|clients| clients.revoke_all_for_restore())
                    .map_err(|_| "app admission recovery refused; keep both services stopped")?;
            }
            // Commit exchange disablement before rotating admission, just like app revocation.
            let exchange = exchange::enabled(dir)
                .map_err(|_| "exchange recovery refused; keep both services stopped")?;
            if exchange {
                Exchange::open(dir)
                    .and_then(|store| store.disable_all_for_restore())
                    .map_err(|_| "exchange recovery refused; keep both services stopped")?;
            }
            pow::invalidate_for_restore(dir)
                .map_err(|_| "PoW recovery refused; keep both services stopped")?;
            store
                .rotate_generation_for_restore()
                .map_err(|_| "admission recovery refused; keep both services stopped")?;
            if exchange {
                println!("Exchange sources disabled; re-add them after recovery.");
            }
            Ok(())
        }
        [command, flag, path] if command == "serve-issuer" && flag == "--config" => {
            let config = load_config(path)?;
            if config.roles == Roles::Origin {
                return Err("this configuration runs only an Origin (roles = \"origin\")");
            }
            serve_issuer(IssuerRun {
                dir: &config.issuer_state,
                name: &config.issuer_name,
                request_url: &config.request_url(),
                bind: config.issuer_listen,
                browser: config.browser_origin.clone(),
                pow: Some(config.pow),
                app: Some(config.app_admission),
                exchange: Some(config.exchange),
                key_notice: config.key_notice,
                public_metadata: Some(config.public_metadata),
                batch_size: config.batch_size,
                max_token_lifetime_hours: config.max_token_lifetime_hours,
                reverse_max_tokens: config.reverse_max_tokens,
                standing_tokens: config.standing_tokens,
                credit_amount: config.credit_amount,
                credit_epoch_days: config.credit_epoch_days,
                origin_name: &config.origin_name,
            })
            .await
        }
        [command, flag, path] if command == "serve-origin" && flag == "--config" => {
            let config = load_config(path)?;
            let follower = if config.follow_issuer {
                Some(follower_for(&config)?)
            } else {
                None
            };
            serve_origin(
                &config.origin_state,
                &config.issuer_name,
                &config.origin_name,
                config.origin_listen,
                follower,
                Some(config.public_metadata),
                Some(config.max_token_lifetime_hours),
            )
            .await
        }
        [command, path, options @ ..] if command == "render-nginx" => {
            let render = match options {
                [] => config::render_nginx,
                [flag] if flag == "--auth-snippet" => config::render_auth_snippet,
                [flag] if flag == "--http-only" => config::render_nginx_http_only,
                _ => return Err("invalid arguments"),
            };
            let config = load_config(path)?;
            let text = render(&config, path).map_err(leak)?;
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(text.as_bytes())
                .and_then(|()| stdout.flush())
                .map_err(|_| "nginx output failed")
        }
        [command, path] if command == "setup" => setup(Path::new(path), false).await,
        [command, path] if command == "setup-origin" => setup(Path::new(path), true).await,
        [command, path] if command == "rotate" => rotate(path, true),
        [command, path] if command == "retire" => rotate(path, false),
        [command, dir, name, request_url, bind] | [command, dir, name, request_url, bind, _]
            if command == "serve-issuer" =>
        {
            let browser = BrowserOrigins::parse(args.get(5).map_or("", String::as_str))?;
            serve_issuer(IssuerRun {
                dir: Path::new(dir),
                name,
                request_url,
                bind: loopback_bind(bind)?,
                browser,
                pow: None,
                app: None,
                exchange: None,
                key_notice: config::DEFAULT_KEY_NOTICE_HOURS * HOUR,
                public_metadata: None,
                batch_size: 1,
                max_token_lifetime_hours: 0,
                reverse_max_tokens: 0,
                standing_tokens: false,
                // The flag form has no configuration file, so anonymous credits stay off.
                credit_amount: 0,
                credit_epoch_days: config::DEFAULT_CREDIT_EPOCH_DAYS,
                origin_name: "",
            })
            .await
        }
        [command, dir, issuer_name, origin_name, bind] if command == "serve-origin" => {
            serve_origin(
                Path::new(dir),
                issuer_name,
                origin_name,
                loopback_bind(bind)?,
                None,
                None,
                None,
            )
            .await
        }
        _ => Err("invalid arguments"),
    }
}

fn doctor_options(mut args: &[String]) -> Result<doctor::Options> {
    let mut options = doctor::Options::default();
    while let Some((flag, rest)) = args.split_first() {
        if flag == "--public" && !options.public {
            options.public = true;
            args = rest;
            continue;
        }
        let (value, rest) = rest.split_first().ok_or("invalid arguments")?;
        if value.starts_with("--") {
            return Err("invalid arguments");
        }
        match flag.as_str() {
            "--ca" if options.ca.is_none() => options.ca = Some(value.into()),
            "--connect" if options.connect.is_none() => {
                options.connect = Some(value.parse().map_err(|_| "invalid arguments")?);
            }
            "--nginx" if options.nginx.is_none() => options.nginx = Some(value.into()),
            _ => return Err("invalid arguments"),
        }
        args = rest;
    }
    Ok(options)
}

fn command_synopsis(command: &str) -> impl Iterator<Item = &'static str> + '_ {
    let command = match command {
        "-h" | "--help" => "help",
        "--version" => "version",
        other => other,
    };
    USAGE.lines().filter(move |line| {
        line.strip_prefix("  freebird-privacy-pass-service ")
            .and_then(|synopsis| synopsis.split_ascii_whitespace().next())
            == Some(command)
    })
}

fn print_error(message: &str, command: Option<&str>) {
    // Print only the selected diagnostic, never the underlying request or state contents.
    eprintln!("error: {message}");
    if message == "invalid arguments" {
        let mut lines = command.into_iter().flat_map(command_synopsis).peekable();
        if lines.peek().is_none() {
            eprintln!("\n{USAGE}");
        } else {
            for line in lines {
                eprintln!("{line}");
            }
        }
        eprintln!("Run 'freebird-privacy-pass-service help' for details.");
    }
    if message.contains("already owned") {
        eprintln!("hint: another process (usually the running service) holds this state. Stop it first, or use the -live command.");
    }
    if message.contains("invalid configuration") {
        eprintln!("hint: run 'freebird-privacy-pass-service doctor <config>' for a full check.");
    }
}

#[tokio::main]
async fn main() {
    let first = std::env::args_os().nth(1);
    let args: std::result::Result<Vec<_>, _> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect();
    if let Ok([command, path]) = args.as_deref() {
        if command == "rotation-due" {
            std::process::exit(rotation_due(path));
        }
    }
    let result = match args.as_deref() {
        Ok([command, path, rest @ ..]) if command == "doctor" && !path.starts_with('-') => {
            match doctor_options(rest) {
                Ok(options) => {
                    let report = doctor::run(Path::new(path), options).await;
                    println!("{report}");
                    if report.has_failures() {
                        std::process::exit(1);
                    }
                    Ok(())
                }
                Err(error) => Err(error),
            }
        }
        Ok(args) => run(args).await,
        Err(_) => Err("invalid arguments"),
    };
    if let Err(message) = result {
        print_error(message, first.as_deref().and_then(|arg| arg.to_str()));
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::{loopback_bind, parse_key_id, parse_seconds, public_id};

    #[tokio::test]
    async fn positional_serve_issuer_validates_the_browser_origins_argument() {
        let args = [
            "serve-issuer",
            "/unused",
            "issuer.test",
            "https://issuer.test/private-token/issue",
            "invalid-bind",
        ];
        let bind_error = "invalid bind address (expected a loopback IP:port)";
        for (origins, expected) in [
            (None, bind_error),
            (Some(""), bind_error),
            (Some("https://a.test"), bind_error),
            (Some("https://a.test  https://b.test:8443"), bind_error),
            (
                Some("https://a.test https://a.test"),
                "duplicate browser origin",
            ),
            (
                Some("https://a.test https://b.test/path"),
                "invalid browser origin (expected https://host[:port] without a path)",
            ),
        ] {
            let args = args
                .into_iter()
                .chain(origins)
                .map(str::to_owned)
                .collect::<Vec<_>>();
            assert_eq!(super::run(&args).await, Err(expected));
        }
    }

    #[test]
    fn guided_setup_accepts_a_browser_origin_list() {
        let mut answers =
            &b"issuer.test\norigin.test\n https://origin.test   https://b.test:8443 \n\n\n\n\n\n"[..];
        let text = super::guided(std::path::Path::new("freebird.conf"), &mut answers).unwrap();
        assert!(text.contains("browser_origin = \"https://origin.test https://b.test:8443\"\n"));
    }

    #[test]
    fn only_numeric_loopback_listeners() {
        for value in ["127.0.0.1:8080", "127.1.2.3:0", "[::1]:8080"] {
            assert!(loopback_bind(value).is_ok());
        }
        for value in [
            "0.0.0.0:8080",
            "[::]:8080",
            "192.0.2.1:8080",
            "localhost:8080",
            "https://127.0.0.1:8080",
        ] {
            assert!(loopback_bind(value).is_err());
        }
    }

    #[test]
    fn key_id_hex_round_trips_and_rejects_malformed_input() {
        let id: [u8; 32] = core::array::from_fn(|i| i as u8 * 7);
        let text = public_id(&id);
        assert_eq!(text.len(), 64);
        assert_eq!(parse_key_id(&text).unwrap(), id);
        assert_eq!(parse_key_id(&text.to_uppercase()).unwrap(), id);
        let long = format!("{text}0");
        let bad_digit = text.replacen('0', "g", 1);
        for value in ["", &text[..63], long.as_str(), bad_digit.as_str()] {
            assert!(parse_key_id(value).is_err());
        }
    }

    #[tokio::test]
    async fn serving_refuses_credits_without_their_state() {
        use super::*;
        let dir = tempfile::tempdir().unwrap();
        let run = IssuerRun {
            dir: dir.path(),
            name: "issuer.test",
            request_url: "https://issuer.test/private-token/issue",
            bind: "127.0.0.1:0".parse().unwrap(),
            browser: None,
            pow: Some(false),
            app: Some(false),
            exchange: Some(false),
            key_notice: config::DEFAULT_KEY_NOTICE_HOURS * HOUR,
            public_metadata: Some(false),
            batch_size: 1,
            max_token_lifetime_hours: 0,
            reverse_max_tokens: 0,
            standing_tokens: false,
            credit_amount: 5,
            credit_epoch_days: 30,
            origin_name: "origin.test",
        };
        let error = serve_issuer(run).await.err().unwrap().to_string();
        assert!(
            error.contains("run setup with credit_amount set"),
            "{error}"
        );
        assert!(!dir.path().join("admission.sqlite").exists());
    }

    #[tokio::test]
    async fn serving_refuses_credits_without_their_spend_state() {
        use super::*;
        let dir = tempfile::tempdir().unwrap();
        // The keys exist, but the spend state does not, so the refusal comes from the second check.
        freebird_privacy_pass_service::key_store::CreditKeyStore::initialize_at(
            dir.path().join("issuer-credit-keys.sqlite"),
            0,
        )
        .unwrap();
        let run = IssuerRun {
            dir: dir.path(),
            name: "issuer.test",
            request_url: "https://issuer.test/private-token/issue",
            bind: "127.0.0.1:0".parse().unwrap(),
            browser: None,
            pow: Some(false),
            app: Some(false),
            exchange: Some(false),
            key_notice: config::DEFAULT_KEY_NOTICE_HOURS * HOUR,
            public_metadata: Some(false),
            batch_size: 1,
            max_token_lifetime_hours: 0,
            reverse_max_tokens: 0,
            standing_tokens: false,
            credit_amount: 5,
            credit_epoch_days: 30,
            origin_name: "origin.test",
        };
        let error = serve_issuer(run).await.err().unwrap().to_string();
        assert!(
            error.contains("run setup with credit_amount set"),
            "{error}"
        );
    }

    #[test]
    fn credit_key_states_use_the_credit_prefix() {
        use super::*;
        for state in [
            KeyState::Staged,
            KeyState::Scheduled,
            KeyState::Active,
            KeyState::RetiredForIssuance,
            KeyState::Retired,
        ] {
            assert!(key_status::credit_state(state).starts_with("credit-"));
        }
        assert_eq!(key_status::credit_state(KeyState::Active), "credit-active");
    }

    #[test]
    fn activation_seconds_are_plain_decimal() {
        assert_eq!(parse_seconds("7200").unwrap(), 7200);
        for value in ["", "-1", "+1", "1e3", " 1", "0x10"] {
            assert!(parse_seconds(value).is_err());
        }
    }

    #[tokio::test]
    async fn serving_refuses_changed_stored_token_lifetime() {
        use super::*;
        let dir = tempfile::tempdir().unwrap();
        let key = freebird_crypto::privacy_pass::SecretKey::generate()
            .unwrap()
            .public_key()
            .unwrap();
        Origin::initialize_with_max_token_lifetime(
            dir.path().join("origin.sqlite"),
            dir.path().join("context"),
            key.to_spki(),
            key.key_id(),
            48,
        )
        .unwrap();
        let error = serve_origin(
            dir.path(),
            "issuer.test",
            "origin.test",
            "127.0.0.1:0".parse().unwrap(),
            None,
            Some(true),
            Some(0),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            "max_token_lifetime_hours cannot change after setup; set it before running setup"
        );
    }

    #[tokio::test]
    async fn remote_setup_requires_metadata_before_creating_state_and_installs_both_series() {
        use super::*;
        use axum::{routing::get, Router};
        use base64ct::{Base64Url, Encoding};
        use std::sync::Mutex;
        let dir = tempfile::tempdir().unwrap();
        let ordinary = freebird_crypto::privacy_pass::SecretKey::generate()
            .unwrap()
            .public_key()
            .unwrap();
        let metadata =
            freebird_crypto::public_metadata::MetadataSecretKey::from_pkcs8(include_bytes!(
                "../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-test-key.pk8"
            ))
            .unwrap()
            .public_key()
            .unwrap();
        let entry = |token_type, spki: &[u8]| {
            serde_json::json!({
                "token-type": token_type, "token-key": Base64Url::encode_string(spki),
            })
        };
        let document = |keys| {
            serde_json::json!({
                "issuer-request-uri": "https://issuer.test/private-token/issue", "token-keys": keys,
            })
            .to_string()
        };
        let body = Arc::new(Mutex::new(document(vec![entry(2, ordinary.to_spki())])));
        let served = body.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new().route(
            config::DIRECTORY_PATH,
            get(move || {
                let body = served.lock().unwrap().clone();
                async move {
                    (
                        [(
                            axum::http::header::CONTENT_TYPE,
                            "application/private-token-issuer-directory",
                        )],
                        body,
                    )
                }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let mut settings = Settings::origin_only("issuer.test", "origin.test");
        settings.origin_state = dir.path().join("origin").to_str().unwrap().to_owned();
        settings.issuer_directory = format!("http://{address}{}", config::DIRECTORY_PATH);
        settings.public_metadata = true;
        if running_as_root() {
            settings.origin_user = "root".to_owned();
        }
        let config = Config::from_settings(&settings, dir.path()).unwrap();
        let path = dir.path().join("freebird.conf");
        assert!(setup_origin(&path, &config, false)
            .await
            .unwrap_err()
            .contains("requires a current 0xDA7A"));
        assert!(!config.origin_state.exists());
        // Put metadata first to ensure the type-2 bootstrap does not select it.
        *body.lock().unwrap() = document(vec![
            entry(55930, metadata.to_spki()),
            entry(2, ordinary.to_spki()),
        ]);
        setup_origin(&path, &config, false).await.unwrap();
        let status = Origin::status(
            config.origin_state.join("origin.sqlite"),
            unix_now().unwrap(),
        )
        .unwrap();
        assert_eq!(status.keys.len(), 2);
        assert_eq!(status.keys[0].key_id, ordinary.key_id());
        assert_eq!(status.keys[1].key_id, metadata.key_id());
        assert_eq!(status.keys[1].activation_hour, 0);
    }
}
