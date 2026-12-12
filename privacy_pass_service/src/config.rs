//! One operator configuration file drives both services, `setup`, and the nginx file.
//!
//! The file is a strict subset of TOML so that standard tools can read it: one `key = value`
//! per line, `#` comments, double-quoted printable-ASCII strings without escapes, and `true` or
//! `false`. Tables, arrays, other value types, unknown keys, and repeated keys are refused.
//! The file holds public names, paths, and switches only, never invitations or keys.
use crate::browser::{origin_entries, BrowserOrigins};
use anyhow::{bail, ensure, Context, Result};
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

pub const DEFAULT_ISSUER_STATE: &str = "/var/lib/freebird-issuer/state";
pub const DEFAULT_ORIGIN_STATE: &str = "/var/lib/freebird-origin/state";
pub const DEFAULT_ISSUER_LISTEN: &str = "127.0.0.1:8081";
pub const DEFAULT_ORIGIN_LISTEN: &str = "127.0.0.1:8082";
pub const DEFAULT_ISSUER_USER: &str = "freebird-issuer";
pub const DEFAULT_ORIGIN_USER: &str = "freebird-origin";
pub const DEFAULT_KEY_NOTICE_HOURS: u64 = 1;
pub const MAX_KEY_NOTICE_HOURS: u64 = 720;
/// Signing cost is linear in the batch size, so a batch is capped to keep one request short.
pub const MAX_BATCH_SIZE: u64 = 64;
/// The largest credit amount: the credit parameter set uses `CREDIT_BITS` bits per amount.
pub const MAX_CREDIT_AMOUNT: u64 = (1 << freebird_crypto::credit::CREDIT_BITS) - 1;
pub const DEFAULT_CREDIT_EPOCH_DAYS: u64 = 30;
/// The well-known path of the Issuer directory (RFC 9578 Section 4).
pub const DIRECTORY_PATH: &str = "/.well-known/private-token-issuer-directory";

/// The nginx template that `render_nginx` fills in. It stays readable as a hand-edited example.
const TEMPLATE: &str = include_str!("../../deploy/nginx/freebird.conf");
/// The internal auth location that an existing site includes to protect its own routes.
const AUTH_SNIPPET: &str = include_str!("../../deploy/nginx/freebird-auth.conf");

/// Which roles this host runs. An Origin-only host follows an Issuer that runs elsewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Roles {
    Both,
    Origin,
}

/// Settings that configure the local Issuer. An Origin-only file refuses them.
const ISSUER_ONLY: [&str; 13] = [
    "reverse_max_tokens",
    "standing_tokens",
    "credit_amount",
    "credit_epoch_days",
    "browser_origin",
    "pow",
    "app_admission",
    "exchange",
    "batch_size",
    "issuer_state",
    "issuer_listen",
    "issuer_user",
    "backup_dir",
];

/// The values an operator writes. `Config::parse` validates them; `file_text` writes them back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub roles: Roles,
    pub issuer_name: String,
    pub origin_name: String,
    /// Space-separated HTTPS origins. An empty string disables browser CORS.
    pub browser_origin: String,
    pub pow: bool,
    pub app_admission: bool,
    pub exchange: bool,
    /// The most tokens one admission can buy in a generic batch; 1 turns batching off.
    pub batch_size: u64,
    /// Type `0xDA7A` tokens that carry their scope as public metadata (experimental).
    pub public_metadata: bool,
    pub max_token_lifetime_hours: u64,
    pub reverse_max_tokens: u64,
    /// Standing tokens let an app vouch for a client; they need reverse issuance (experimental).
    pub standing_tokens: bool,
    /// Credits in each new anonymous credential, or 0 for none (experimental).
    pub credit_amount: u64,
    /// The length of a credit epoch in days. A credential covers one epoch.
    pub credit_epoch_days: u64,
    pub issuer_state: String,
    pub origin_state: String,
    pub issuer_listen: String,
    pub origin_listen: String,
    pub issuer_user: String,
    pub origin_user: String,
    pub follow_issuer: bool,
    /// An empty string reads the directory from `issuer_listen` on this host, or from
    /// `https://<issuer_name>` on an Origin-only host.
    pub issuer_directory: String,
    pub key_notice_hours: u64,
    /// A PEM file with the only certificate authority trusted for a remote Issuer, or "".
    pub issuer_ca: String,
    /// An IP address to connect to instead of looking up the Issuer's host, or "".
    pub issuer_address: String,
    /// Where `rotate` and `retire` write cold backups and key-history catalogs, or "".
    pub backup_dir: String,
    /// Whether `render-nginx` writes the Origin's own server blocks (demo page and public
    /// `/private-token/protected`). `false` leaves `origin_name` to an existing site that
    /// protects its own routes with the auth snippet.
    pub origin_site: bool,
}

impl Settings {
    /// Returns the defaults for every optional key with the two required names.
    pub fn new(issuer_name: &str, origin_name: &str) -> Self {
        Self {
            roles: Roles::Both,
            issuer_name: issuer_name.to_owned(),
            origin_name: origin_name.to_owned(),
            browser_origin: String::new(),
            pow: false,
            app_admission: false,
            exchange: false,
            batch_size: 1,
            public_metadata: false,
            max_token_lifetime_hours: 0,
            reverse_max_tokens: 0,
            standing_tokens: false,
            credit_amount: 0,
            credit_epoch_days: DEFAULT_CREDIT_EPOCH_DAYS,
            issuer_state: DEFAULT_ISSUER_STATE.to_owned(),
            origin_state: DEFAULT_ORIGIN_STATE.to_owned(),
            issuer_listen: DEFAULT_ISSUER_LISTEN.to_owned(),
            origin_listen: DEFAULT_ORIGIN_LISTEN.to_owned(),
            issuer_user: DEFAULT_ISSUER_USER.to_owned(),
            origin_user: DEFAULT_ORIGIN_USER.to_owned(),
            follow_issuer: true,
            issuer_directory: String::new(),
            key_notice_hours: DEFAULT_KEY_NOTICE_HOURS,
            issuer_ca: String::new(),
            issuer_address: String::new(),
            backup_dir: String::new(),
            origin_site: true,
        }
    }

    /// Returns the defaults for an Origin-only host that follows a remote Issuer.
    pub fn origin_only(issuer_name: &str, origin_name: &str) -> Self {
        Self {
            roles: Roles::Origin,
            ..Self::new(issuer_name, origin_name)
        }
    }

    /// Writes the settings as a commented configuration file that `Config::parse` accepts.
    /// Callers must validate the result with `Config::parse` before saving it.
    pub fn file_text(&self) -> String {
        if self.roles == Roles::Origin {
            return self.origin_file_text();
        }
        format!(
            r#"# Freebird configuration. Both services, `setup`, and `render-nginx` read this file.
# It holds public names, paths, and switches only. Never put invitations or keys here.
# After changing names, listeners, `pow`, or `app_admission`, run `render-nginx` again.

# Public DNS names, each optionally with :port. They must match the TLS certificates.
# The Origin pins both names in its state, so they cannot change after setup.
issuer_name = "{issuer_name}"
origin_name = "{origin_name}"

# Space-separated HTTPS origins of browser pages that may call the Issuer (up to 16), or "" for none.
# This enables CORS only. It does not enable the puzzle.
browser_origin = "{browser_origin}"

# Admission methods in addition to operator invitations. Each needs its state, which
# `setup` creates. Setting one to false turns it off even if its state exists.
pow = {pow}
app_admission = {app_admission}
# Exchange between Issuers (experimental). Accept tokens from trusted Issuers in place of
# admission codes. Initialize the state with `setup` or `init-issuer-exchange`.
exchange = {exchange}
# The most tokens that one admission can buy in a single generic batch request, following
# draft-ietf-privacypass-batched-tokens-10 (experimental). 1 turns batching off.
batch_size = {batch_size}
# Scoped tokens that carry their scope as public metadata (token type 0xDA7A), following
# draft-ietf-privacypass-public-metadata-issuance-03 (experimental). The Issuer signs them
# with a separate key, which `setup` creates, and app admission can then request a code
# for one scope by sending a `Freebird-Scope` header.
public_metadata = {public_metadata}
# Fetch-ahead scoped token lifetime cap: 0 disables expiry; otherwise 2..=2160 hours.
max_token_lifetime_hours = {max_token_lifetime_hours}
# Server-to-server reverse issuance: 0 disables it; otherwise 1..=64 tokens per redemption.
reverse_max_tokens = {reverse_max_tokens}
# Standing tokens let an app vouch for a well-behaved client: `true` requires public_metadata and reverse_max_tokens.
standing_tokens = {standing_tokens}
# Anonymous credits (token type 0xE5AD, experimental): credits in each new credential, or 0 for none.
# Every credential holds this amount, and an admission code or a standing token buys one.
# `setup` creates the credit key when this is above 0.
credit_amount = {credit_amount}
# Days in one credit epoch, from 1 to 365. A credential covers one epoch, so a new epoch needs a new one.
credit_epoch_days = {credit_epoch_days}

# Local state and loopback listeners. Each state directory belongs to one role.
# Relative paths are resolved against the directory that contains this file.
issuer_state = "{issuer_state}"
origin_state = "{origin_state}"
issuer_listen = "{issuer_listen}"
origin_listen = "{origin_listen}"

# Service accounts that own each state directory when `setup` runs as root.
issuer_user = "{issuer_user}"
origin_user = "{origin_user}"

# The Origin reads the Issuer's directory every five minutes. It installs each announced
# key before the key starts and retires the old key after its last tokens expire.
# "" reads the directory from `issuer_listen` on this host.
follow_issuer = {follow_issuer}
issuer_directory = "{issuer_directory}"
# The Origin installs a key automatically only if its start time is at least this many
# whole hours away when the Origin first sees it. `rotate` schedules keys this far ahead
# plus 15 minutes, so set it to the largest notice that any following Origin uses.
key_notice_hours = {key_notice_hours}

# An absolute directory on storage outside every snapshot you might restore. `rotate` and
# `retire` write a cold backup and a key-history catalog there after each key change.
backup_dir = "{backup_dir}"

# true: `render-nginx` also writes a site for origin_name with the demo page. false: an existing
# nginx site already serves origin_name and protects its own routes with the auth snippet
# (`render-nginx <config> --auth-snippet`); `render-nginx` then writes only the Issuer's site.
origin_site = {origin_site}
"#,
            issuer_name = self.issuer_name,
            origin_name = self.origin_name,
            browser_origin = origin_entries(&self.browser_origin)
                .collect::<Vec<_>>()
                .join(" "),
            pow = self.pow,
            app_admission = self.app_admission,
            exchange = self.exchange,
            batch_size = self.batch_size,
            public_metadata = self.public_metadata,
            max_token_lifetime_hours = self.max_token_lifetime_hours,
            reverse_max_tokens = self.reverse_max_tokens,
            standing_tokens = self.standing_tokens,
            credit_amount = self.credit_amount,
            credit_epoch_days = self.credit_epoch_days,
            issuer_state = self.issuer_state,
            origin_state = self.origin_state,
            issuer_listen = self.issuer_listen,
            origin_listen = self.origin_listen,
            issuer_user = self.issuer_user,
            origin_user = self.origin_user,
            follow_issuer = self.follow_issuer,
            issuer_directory = self.issuer_directory,
            key_notice_hours = self.key_notice_hours,
            backup_dir = self.backup_dir,
            origin_site = self.origin_site,
        )
    }

    fn origin_file_text(&self) -> String {
        format!(
            r#"# Freebird configuration for an Origin whose Issuer runs elsewhere. `setup`,
# `serve-origin`, and `render-nginx` read this file. It holds public names, paths, and
# switches only. Never put invitations or keys here.
roles = "origin"

# Public DNS names, each optionally with :port. The Issuer is reached at its name over HTTPS.
# The Origin pins both names in its state, so they cannot change after setup.
issuer_name = "{issuer_name}"
origin_name = "{origin_name}"

# This Origin's state directory, loopback listener, and service account.
# Relative paths are resolved against the directory that contains this file.
origin_state = "{origin_state}"
origin_listen = "{origin_listen}"
origin_user = "{origin_user}"

# The Origin reads the Issuer's directory every five minutes. It installs each announced
# key before the key starts and retires the old key after its last tokens expire.
# "" reads https://<issuer_name>/.well-known/private-token-issuer-directory.
follow_issuer = {follow_issuer}
issuer_directory = "{issuer_directory}"
# The Origin installs a key automatically only if its start time is at least this many
# whole hours away when the Origin first sees it.
key_notice_hours = {key_notice_hours}

# A PEM file with the only certificate authority trusted for the Issuer's HTTPS certificate,
# or "" for the built-in Web PKI roots.
issuer_ca = "{issuer_ca}"
# An IP address to connect to instead of looking up the Issuer's host, or "" to use DNS.
# TLS still checks the certificate against issuer_name.
issuer_address = "{issuer_address}"
# Require metadata tokens on scoped routes (experimental).
public_metadata = {public_metadata}
# Fetch-ahead scoped token lifetime cap: 0 disables expiry; otherwise 2..=2160 hours.
max_token_lifetime_hours = {max_token_lifetime_hours}

# true: `render-nginx` writes a site for origin_name with the demo page. false: an existing
# nginx site already serves origin_name and protects its own routes with the auth snippet
# (`render-nginx <config> --auth-snippet`); `render-nginx` then writes nothing else.
origin_site = {origin_site}
"#,
            issuer_name = self.issuer_name,
            origin_name = self.origin_name,
            origin_state = self.origin_state,
            origin_listen = self.origin_listen,
            origin_user = self.origin_user,
            follow_issuer = self.follow_issuer,
            issuer_directory = self.issuer_directory,
            key_notice_hours = self.key_notice_hours,
            issuer_ca = self.issuer_ca,
            issuer_address = self.issuer_address,
            public_metadata = self.public_metadata,
            max_token_lifetime_hours = self.max_token_lifetime_hours,
            origin_site = self.origin_site,
        )
    }
}

/// A validated configuration with state paths resolved against the file's directory.
#[derive(Clone)]
pub struct Config {
    pub roles: Roles,
    pub issuer_name: String,
    pub origin_name: String,
    pub browser_origin: Option<BrowserOrigins>,
    pub pow: bool,
    pub app_admission: bool,
    pub exchange: bool,
    pub batch_size: usize,
    pub public_metadata: bool,
    pub max_token_lifetime_hours: u64,
    pub reverse_max_tokens: usize,
    pub standing_tokens: bool,
    pub credit_amount: u64,
    pub credit_epoch_days: u64,
    pub issuer_state: PathBuf,
    pub origin_state: PathBuf,
    pub issuer_listen: SocketAddr,
    pub origin_listen: SocketAddr,
    pub issuer_user: String,
    pub origin_user: String,
    pub follow_issuer: bool,
    /// The directory URL the Origin follows: loopback HTTP on one host, or HTTPS at `issuer_name`.
    pub issuer_directory: String,
    /// The minimum notice, in seconds, before an announced key's start time.
    pub key_notice: u64,
    pub issuer_ca: Option<PathBuf>,
    pub issuer_address: Option<IpAddr>,
    pub backup_dir: Option<PathBuf>,
    /// Whether `render-nginx` writes the Origin's own server blocks.
    pub origin_site: bool,
}

enum Value {
    Text(String),
    Flag(bool),
    Number(u64),
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).context("cannot read configuration file")?;
        let base = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        Self::parse(&text, base)
    }

    /// Parses and validates the file text. `base` resolves relative state paths.
    pub fn parse(text: &str, base: &Path) -> Result<Self> {
        let mut settings = Settings::new("", "");
        let mut seen = HashSet::new();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let number = index + 1;
            let (key, value) =
                parse_line(line).with_context(|| format!("line {number}: invalid syntax"))?;
            ensure!(
                seen.insert(key.clone()),
                "line {number}: repeated key `{key}`"
            );
            let wrong = || anyhow::anyhow!("line {number}: wrong value type for `{key}`");
            match (key.as_str(), value) {
                ("roles", Value::Text(v)) => {
                    settings.roles = match v.as_str() {
                        "both" => Roles::Both,
                        "origin" => Roles::Origin,
                        _ => bail!("line {number}: `roles` must be \"both\" or \"origin\""),
                    }
                }
                ("issuer_name", Value::Text(v)) => settings.issuer_name = v,
                ("origin_name", Value::Text(v)) => settings.origin_name = v,
                ("browser_origin", Value::Text(v)) => settings.browser_origin = v,
                ("pow", Value::Flag(v)) => settings.pow = v,
                ("app_admission", Value::Flag(v)) => settings.app_admission = v,
                ("exchange", Value::Flag(v)) => settings.exchange = v,
                ("batch_size", Value::Number(v)) => settings.batch_size = v,
                ("public_metadata", Value::Flag(v)) => settings.public_metadata = v,
                ("max_token_lifetime_hours", Value::Number(v)) => {
                    settings.max_token_lifetime_hours = v
                }
                ("reverse_max_tokens", Value::Number(v)) => settings.reverse_max_tokens = v,
                ("standing_tokens", Value::Flag(v)) => settings.standing_tokens = v,
                ("credit_amount", Value::Number(v)) => settings.credit_amount = v,
                ("credit_epoch_days", Value::Number(v)) => settings.credit_epoch_days = v,
                ("issuer_state", Value::Text(v)) => settings.issuer_state = v,
                ("origin_state", Value::Text(v)) => settings.origin_state = v,
                ("issuer_listen", Value::Text(v)) => settings.issuer_listen = v,
                ("origin_listen", Value::Text(v)) => settings.origin_listen = v,
                ("issuer_user", Value::Text(v)) => settings.issuer_user = v,
                ("origin_user", Value::Text(v)) => settings.origin_user = v,
                ("follow_issuer", Value::Flag(v)) => settings.follow_issuer = v,
                ("issuer_directory", Value::Text(v)) => settings.issuer_directory = v,
                ("key_notice_hours", Value::Number(v)) => settings.key_notice_hours = v,
                ("issuer_ca", Value::Text(v)) => settings.issuer_ca = v,
                ("issuer_address", Value::Text(v)) => settings.issuer_address = v,
                ("backup_dir", Value::Text(v)) => settings.backup_dir = v,
                ("origin_site", Value::Flag(v)) => settings.origin_site = v,
                (
                    "roles"
                    | "issuer_name"
                    | "origin_name"
                    | "browser_origin"
                    | "pow"
                    | "app_admission"
                    | "exchange"
                    | "issuer_state"
                    | "origin_state"
                    | "issuer_listen"
                    | "origin_listen"
                    | "issuer_user"
                    | "origin_user"
                    | "follow_issuer"
                    | "issuer_directory"
                    | "key_notice_hours"
                    | "issuer_ca"
                    | "issuer_address"
                    | "backup_dir"
                    | "batch_size"
                    | "public_metadata"
                    | "max_token_lifetime_hours"
                    | "reverse_max_tokens"
                    | "standing_tokens"
                    | "credit_amount"
                    | "credit_epoch_days"
                    | "origin_site",
                    _,
                ) => return Err(wrong()),
                _ => bail!("line {number}: unknown key `{key}`"),
            }
        }
        ensure!(seen.contains("issuer_name"), "missing `issuer_name`");
        ensure!(seen.contains("origin_name"), "missing `origin_name`");
        if settings.roles == Roles::Origin {
            if let Some(key) = ISSUER_ONLY.iter().find(|key| seen.contains(**key)) {
                bail!("`{key}` configures an Issuer, which this host does not run (roles = \"origin\")");
            }
        }
        Self::from_settings(&settings, base)
    }

    pub fn from_settings(settings: &Settings, base: &Path) -> Result<Self> {
        ensure!(
            settings.roles != Roles::Origin || !settings.exchange,
            "`exchange` configures an Issuer, which this host does not run"
        );
        ensure!(
            settings.reverse_max_tokens <= 64,
            "`reverse_max_tokens` must be between 0 and 64"
        );
        ensure!(
            settings.reverse_max_tokens == 0 || settings.app_admission,
            "`reverse_max_tokens` requires `app_admission = true`"
        );
        ensure!(
            !settings.standing_tokens || settings.public_metadata,
            "`standing_tokens` requires `public_metadata = true`"
        );
        ensure!(
            !settings.standing_tokens || settings.reverse_max_tokens > 0,
            "`standing_tokens` requires `reverse_max_tokens` above 0"
        );
        ensure!(settings.max_token_lifetime_hours == 0 || (2..=2160).contains(&settings.max_token_lifetime_hours),
            "`max_token_lifetime_hours` must be 0 (off) or between 2 and 2160; 1 hour cannot guarantee an aligned expiry at least an hour away");
        ensure!(
            settings.credit_amount <= MAX_CREDIT_AMOUNT,
            "`credit_amount` must be between 0 (off) and {MAX_CREDIT_AMOUNT}"
        );
        ensure!(
            (1..=365).contains(&settings.credit_epoch_days),
            "`credit_epoch_days` must be between 1 and 365"
        );
        ensure!(
            settings.max_token_lifetime_hours == 0 || settings.public_metadata,
            "`max_token_lifetime_hours` requires `public_metadata = true`"
        );
        let issuer = PublicName::parse(&settings.issuer_name).context("invalid `issuer_name`")?;
        let origin = PublicName::parse(&settings.origin_name).context("invalid `origin_name`")?;
        ensure!(
            issuer.host != origin.host,
            "`issuer_name` and `origin_name` must use different hosts"
        );
        let browser_origin = BrowserOrigins::parse(&settings.browser_origin)
            .map_err(|reason| anyhow::anyhow!("invalid `browser_origin`: {reason}"))?;
        let both = settings.roles == Roles::Both;
        let issuer_listen = loopback(&settings.issuer_listen).context("invalid `issuer_listen`")?;
        let origin_listen = loopback(&settings.origin_listen).context("invalid `origin_listen`")?;
        ensure!(
            !both || issuer_listen != origin_listen,
            "`issuer_listen` and `origin_listen` must differ"
        );
        let issuer_state =
            state_path(base, &settings.issuer_state).context("invalid `issuer_state`")?;
        let origin_state =
            state_path(base, &settings.origin_state).context("invalid `origin_state`")?;
        // Keep the roles apart so that the Origin's directory never contains the signing key.
        ensure!(
            !both
                || (!issuer_state.starts_with(&origin_state)
                    && !origin_state.starts_with(&issuer_state)),
            "`issuer_state` and `origin_state` must be separate directories, neither inside the other"
        );
        user_name(&settings.issuer_user).context("invalid `issuer_user`")?;
        user_name(&settings.origin_user).context("invalid `origin_user`")?;
        ensure!(
            !both || settings.issuer_user != settings.origin_user,
            "`issuer_user` and `origin_user` must differ"
        );
        ensure!(
            (1..=MAX_KEY_NOTICE_HOURS).contains(&settings.key_notice_hours),
            "`key_notice_hours` must be between 1 and 720"
        );
        ensure!(
            (1..=MAX_BATCH_SIZE).contains(&settings.batch_size),
            "`batch_size` must be between 1 and {MAX_BATCH_SIZE}"
        );
        let issuer_directory = match (settings.issuer_directory.as_str(), both) {
            ("", true) => format!("http://{issuer_listen}{DIRECTORY_PATH}"),
            ("", false) => format!("https://{}{DIRECTORY_PATH}", settings.issuer_name),
            (url, _) => directory_url(url, &settings.issuer_name)
                .context("invalid `issuer_directory`")?
                .to_owned(),
        };
        let issuer_ca = match settings.issuer_ca.as_str() {
            "" => None,
            path => Some(state_path(base, path).context("invalid `issuer_ca`")?),
        };
        let issuer_address = match settings.issuer_address.as_str() {
            "" => None,
            address => Some(
                address
                    .parse::<IpAddr>()
                    .context("invalid `issuer_address` (expected a numeric IP address)")?,
            ),
        };
        ensure!(
            (issuer_ca.is_none() && issuer_address.is_none())
                || issuer_directory.starts_with("https://"),
            "`issuer_ca` and `issuer_address` apply only to an HTTPS `issuer_directory`"
        );
        let backup_dir = match settings.backup_dir.as_str() {
            "" => None,
            path => {
                let path = state_path(base, path).context("invalid `backup_dir`")?;
                ensure!(
                    Path::new(&settings.backup_dir).is_absolute(),
                    "`backup_dir` must be an absolute path"
                );
                // A backup inside a state directory would be restored, and copied, with it.
                for state in [&issuer_state, &origin_state] {
                    ensure!(
                        !path.starts_with(state) && !state.starts_with(&path),
                        "`backup_dir` must be outside both state directories"
                    );
                }
                Some(path)
            }
        };
        Ok(Self {
            roles: settings.roles,
            issuer_name: settings.issuer_name.clone(),
            origin_name: settings.origin_name.clone(),
            browser_origin,
            pow: settings.pow,
            app_admission: settings.app_admission,
            exchange: settings.exchange,
            batch_size: usize::try_from(settings.batch_size)?,
            public_metadata: settings.public_metadata,
            max_token_lifetime_hours: settings.max_token_lifetime_hours,
            reverse_max_tokens: usize::try_from(settings.reverse_max_tokens)?,
            standing_tokens: settings.standing_tokens,
            credit_amount: settings.credit_amount,
            credit_epoch_days: settings.credit_epoch_days,
            issuer_state,
            origin_state,
            issuer_listen,
            origin_listen,
            issuer_user: settings.issuer_user.clone(),
            origin_user: settings.origin_user.clone(),
            follow_issuer: settings.follow_issuer,
            issuer_directory,
            key_notice: settings.key_notice_hours * 3600,
            issuer_ca,
            issuer_address,
            backup_dir,
            origin_site: settings.origin_site,
        })
    }

    /// Returns the public issuance URL that the Issuer advertises in its directory.
    pub fn request_url(&self) -> String {
        format!("https://{}/private-token/issue", self.issuer_name)
    }
}

/// Accepts only the Issuer's own directory: HTTPS at `issuer_name`, or plain HTTP at a numeric
/// loopback address on this host. Both use the well-known path, with no query or fragment.
fn directory_url<'a>(url: &'a str, issuer_name: &str) -> Result<&'a str> {
    if let Some(rest) = url.strip_prefix("https://") {
        ensure!(
            rest.strip_suffix(DIRECTORY_PATH) == Some(issuer_name),
            "use https://<issuer_name>{DIRECTORY_PATH}"
        );
    } else if let Some(rest) = url.strip_prefix("http://") {
        let address = rest
            .strip_suffix(DIRECTORY_PATH)
            .context("use the well-known directory path")?;
        loopback(address).context("plain HTTP is allowed only to a numeric loopback IP:port")?;
    } else {
        bail!("expected an https:// or loopback http:// URL");
    }
    Ok(url)
}

fn parse_line(line: &str) -> Result<(String, Value)> {
    ensure!(!line.starts_with('['), "tables are not supported");
    let (key, rest) = line.split_once('=').context("expected key = value")?;
    let key = key.trim();
    ensure!(
        !key.is_empty() && key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
        "invalid key"
    );
    let rest = rest.trim_start();
    let (value, tail) = if let Some(body) = rest.strip_prefix('"') {
        let end = body.find('"').context("unterminated string")?;
        let text = &body[..end];
        ensure!(
            text.bytes()
                .all(|b| (0x20..0x7f).contains(&b) && b != b'\\'),
            "strings must be printable ASCII without backslashes"
        );
        (Value::Text(text.to_owned()), &body[end + 1..])
    } else {
        let end = rest
            .find(|c: char| c.is_ascii_whitespace() || c == '#')
            .unwrap_or(rest.len());
        let word = &rest[..end];
        let value = match word {
            "true" => Value::Flag(true),
            "false" => Value::Flag(false),
            // TOML decimal integers without signs, underscores, or leading zeros.
            _ if !word.is_empty()
                && word.bytes().all(|b| b.is_ascii_digit())
                && (word == "0" || !word.starts_with('0')) =>
            {
                Value::Number(word.parse().context("number out of range")?)
            }
            _ => bail!("expected a double-quoted string, a whole number, true, or false"),
        };
        (value, &rest[end..])
    };
    let tail = tail.trim_start();
    ensure!(
        tail.is_empty() || tail.starts_with('#'),
        "unexpected text after value"
    );
    Ok((key.to_owned(), value))
}

/// Parses a numeric loopback `IP:port`, because the services serve plain HTTP behind nginx.
pub fn loopback(value: &str) -> Result<SocketAddr> {
    let address: SocketAddr = value
        .parse()
        .context("expected a numeric loopback IP:port")?;
    ensure!(
        address.ip().is_loopback(),
        "non-loopback listeners are unsupported; nginx terminates TLS"
    );
    Ok(address)
}

fn state_path(base: &Path, value: &str) -> Result<PathBuf> {
    ensure!(!value.is_empty(), "empty path");
    let path = Path::new(value);
    ensure!(
        path.components().all(|c| !matches!(
            c,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )),
        "path must not contain `.` or `..` components"
    );
    ensure!(path.file_name().is_some(), "path must name a directory");
    Ok(if path.is_absolute() {
        path.to_owned()
    } else {
        base.join(path)
    })
}

fn user_name(value: &str) -> Result<()> {
    ensure!(
        (1..=32).contains(&value.len())
            && value.as_bytes()[0].is_ascii_lowercase()
            && value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'),
        "expected a lowercase system user name"
    );
    Ok(())
}

/// A public name is a lowercase DNS host with an optional port, such as `issuer.example.org`.
#[derive(Debug, PartialEq, Eq)]
pub struct PublicName {
    pub host: String,
    pub port: Option<u16>,
}

impl PublicName {
    pub fn parse(value: &str) -> Result<Self> {
        let (host, port) = match value.split_once(':') {
            Some((host, port)) => {
                ensure!(
                    !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()),
                    "invalid port"
                );
                let number: u16 = port.parse().context("invalid port")?;
                ensure!(number != 0, "invalid port");
                (host, Some(number))
            }
            None => (value, None),
        };
        ensure!(
            !host.is_empty()
                && host.len() <= 253
                && host.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                }),
            "expected a lowercase DNS name without a trailing dot, optionally with :port"
        );
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }

    fn tls_port(&self) -> u16 {
        self.port.unwrap_or(443)
    }

    fn host_regex(&self) -> String {
        self.host.replace('.', "\\.")
    }
}

/// Replaces exactly `count` occurrences so that a changed template fails instead of rendering wrongly.
fn replace(text: &str, from: &str, to: &str, count: usize) -> Result<String> {
    let found = text.matches(from).count();
    ensure!(
        found == count,
        "nginx template changed: expected {count} of {from:?}, found {found}"
    );
    Ok(text.replace(from, to))
}

/// Removes one block that starts with `start` and ends at the first following `end`.
fn remove_block(text: &str, start: &str, end: &str) -> Result<String> {
    ensure!(
        text.matches(start).count() == 1,
        "nginx template changed: missing {start:?}"
    );
    let begin = text.find(start).context("nginx template changed")?;
    let length = text[begin..]
        .find(end)
        .context("nginx template changed: unterminated block")?
        + end.len();
    Ok(format!("{}{}", &text[..begin], &text[begin + length..]))
}

const POW_ZONE: &str = "limit_req_zone $binary_remote_addr zone=freebird_pow:10m rate=10r/m;\n";
const APP_ZONE: &str = "limit_req_zone $binary_remote_addr zone=freebird_app:10m rate=60r/m;\n";
const CREDIT_ZONE: &str =
    "limit_req_zone $binary_remote_addr zone=freebird_credit:10m rate=30r/m;\n";
const POW_LOCATION: &str = "    location ^~ /freebird/pow/ {\n";
const APP_LOCATION: &str = "    # Application servers request admission with an empty `POST`. The endpoint does not allow CORS.\n    location = /freebird/app/admission {\n";
const REVERSE_LOCATION: &str = "    location = /freebird/app/reverse {\n";
const CREDIT_LOCATION: &str = "    # A browser fetches the anonymous-credit challenge for the current epoch and credit key.\n    location = /freebird/credit/challenge {\n";
const CREDIT_REFUND_LOCATION: &str = "    # A client collects the refund of an anonymous-credit spend whose response it lost.\n    location = /freebird/credit/refund {\n";
const CREDIT_SETTLE_LOCATION: &str = "    # An application settles a held anonymous-credit spend with the amount it used.\n    # The endpoint does not allow CORS.\n    location = /freebird/app/credit/settle {\n";
const STANDING_LOCATION: &str = "    # A browser or app fetches the standing-token challenge for one application.\n    location ^~ /freebird/standing/ {\n";
const EXCHANGE_LOCATION: &str = "    # A client fetches the challenge for one exchange source, or posts an issuance request that a\n    # browser completes on its own retry with a source token.\n    location ^~ /freebird/exchange/ {\n";
const EXCHANGE_SOURCES_LOCATION: &str = "    # The Issuer publishes its exchange trust-list history.\n    location = /freebird/exchange-sources {\n";
const BLOCK_END: &str = "\n    }\n";

// Placeholders hold each value until every template literal is replaced, so that a configured
// value can never be matched by a later replacement. Values are printable ASCII and never contain them.
const ISSUER_HOST: &str = "\u{1}issuer-host\u{1}";
const ISSUER_HOST_RE: &str = "\u{1}issuer-host-re\u{1}";
const ISSUER_NAME: &str = "\u{1}issuer-name\u{1}";
const ISSUER_PORT: &str = "\u{1}issuer-port\u{1}";
const ISSUER_LISTEN: &str = "\u{1}issuer-listen\u{1}";
const ORIGIN_HOST: &str = "\u{1}origin-host\u{1}";
const ORIGIN_HOST_RE: &str = "\u{1}origin-host-re\u{1}";
const ORIGIN_NAME: &str = "\u{1}origin-name\u{1}";
const ORIGIN_PORT: &str = "\u{1}origin-port\u{1}";
const ORIGIN_LISTEN: &str = "\u{1}origin-listen\u{1}";

/// Renders the nginx `conf.d` file for this configuration from the shipped template.
/// It sets both server names, TLS ports, upstreams, the demo's CSP and Issuer, and omits the
/// optional routes unless the configuration enables them.
pub fn render_nginx(config: &Config, source: &str) -> Result<String> {
    let issuer = PublicName::parse(&config.issuer_name)?;
    let origin = PublicName::parse(&config.origin_name)?;
    let mut text = TEMPLATE.to_owned();
    let mut issuer_upstreams = 14;
    let origin_only = config.roles == Roles::Origin;
    if origin_only {
        // An Origin-only host serves no Issuer, so it drops both Issuer server blocks and the
        // rate-limit zones that only Issuer routes use. The demo's CSP still names the Issuer.
        text = replace(&text, POW_ZONE, "", 1)?;
        text = replace(&text, APP_ZONE, "", 1)?;
        text = replace(&text, CREDIT_ZONE, "", 1)?;
        let blocks: Vec<&str> = text.split("\nserver {\n").collect();
        let kept: Vec<&str> = blocks
            .iter()
            .enumerate()
            .filter(|(index, block)| {
                *index == 0 || !block.contains("server_name issuer.example.org;")
            })
            .map(|(_, block)| *block)
            .collect();
        ensure!(
            blocks.len() == kept.len() + 2,
            "nginx template changed: expected two Issuer server blocks"
        );
        text = kept.join("\nserver {\n");
        // The commented credit example names the Issuer's loopback listener, so this host drops it.
        text = remove_block(&text, "# BEGIN credit example\n", "# END credit example\n")?;
        issuer_upstreams = 0;
    } else if !config.pow {
        text = replace(&text, POW_ZONE, "", 1)?;
        text = remove_block(&text, POW_LOCATION, BLOCK_END)?;
        issuer_upstreams -= 1;
    }
    let origin_site = config.origin_site;
    if !origin_site {
        // An existing site serves `origin_name` and includes the auth snippet, so drop both
        // Origin server blocks: the demo page and the public challenge route. Text after the
        // last block, such as the commented examples, stays.
        let mut parts = text.split("\nserver {\n");
        let mut kept = parts.next().unwrap_or_default().to_owned();
        let mut removed = 0;
        for block in parts {
            if block.contains("server_name origin.example.org;") {
                let end = block
                    .find("\n}\n")
                    .context("nginx template changed: unterminated Origin server block")?;
                kept.push_str(&block[end + 3..]);
                removed += 1;
            } else {
                kept.push_str("\nserver {\n");
                kept.push_str(block);
            }
        }
        ensure!(
            removed == 2,
            "nginx template changed: expected two Origin server blocks"
        );
        text = kept;
    }
    if !origin_only && !config.app_admission {
        text = replace(&text, APP_ZONE, "", 1)?;
        text = remove_block(&text, APP_LOCATION, BLOCK_END)?;
        issuer_upstreams -= 1;
    }
    if !origin_only && config.reverse_max_tokens == 0 {
        text = remove_block(&text, REVERSE_LOCATION, BLOCK_END)?;
        issuer_upstreams -= 1;
    }
    if !origin_only && !config.standing_tokens {
        text = remove_block(&text, STANDING_LOCATION, BLOCK_END)?;
        issuer_upstreams -= 1;
    }
    if !origin_only && !config.exchange {
        text = remove_block(&text, EXCHANGE_LOCATION, BLOCK_END)?;
        text = remove_block(&text, EXCHANGE_SOURCES_LOCATION, BLOCK_END)?;
        issuer_upstreams -= 2;
    }
    if !origin_only && config.credit_amount == 0 {
        text = replace(&text, CREDIT_ZONE, "", 1)?;
        text = remove_block(&text, CREDIT_LOCATION, BLOCK_END)?;
        text = remove_block(&text, CREDIT_REFUND_LOCATION, BLOCK_END)?;
        issuer_upstreams -= 2;
    }
    if !origin_only && (config.credit_amount == 0 || !config.app_admission) {
        text = remove_block(&text, CREDIT_SETTLE_LOCATION, BLOCK_END)?;
        issuer_upstreams -= 1;
    }
    // A generic batch of `batch_size` requests needs a larger issuance body than one request.
    let batch_body = 8 + config.batch_size * freebird_common::privacy_pass::TOKEN_REQUEST_LEN;
    // The demo page reads how many tokens one admission buys. An Origin-only host does not know
    // the Issuer's batch size, so its demo keeps 1.
    if !origin_only && origin_site && config.batch_size > 1 {
        text = replace(
            &text,
            "<meta name=\"freebird-batch\" content=\"1\">",
            &format!(
                "<meta name=\"freebird-batch\" content=\"{}\">",
                config.batch_size
            ),
            1,
        )?;
    }
    if !origin_only && batch_body > 4096 {
        // The exchange route accepts the same issuance bodies as `/private-token/issue`.
        text = replace(
            &text,
            "        client_max_body_size 4k;\n",
            &format!(
                "        client_max_body_size {}k;\n",
                batch_body.div_ceil(1024)
            ),
            if config.exchange { 2 } else { 1 },
        )?;
    }
    // Give each TLS server block its own port before the names that identify the blocks change.
    let mut blocks: Vec<String> = text.split("\nserver {\n").map(str::to_owned).collect();
    let mut tls_blocks = 0;
    for block in blocks.iter_mut().skip(1) {
        if !block.contains("    listen 443 ssl;\n") {
            continue;
        }
        let port = if block.contains("server_name issuer.example.org;") {
            ISSUER_PORT
        } else if block.contains("server_name origin.example.org;") {
            ORIGIN_PORT
        } else {
            bail!("nginx template changed: unknown TLS server block");
        };
        *block = replace(
            block,
            "    listen 443 ssl;\n",
            &format!("    listen {port} ssl;\n"),
            1,
        )?;
        *block = replace(
            block,
            "    listen [::]:443 ssl;\n",
            &format!("    listen [::]:{port} ssl;\n"),
            1,
        )?;
        tls_blocks += 1;
    }
    ensure!(
        tls_blocks == usize::from(!origin_only) + usize::from(origin_site),
        "nginx template changed: unexpected number of TLS server blocks"
    );
    text = blocks.join("\nserver {\n");
    // Without the Issuer blocks, its name remains only in the demo's CSP and meta tag, which
    // the Origin's TLS block holds.
    let demo = if origin_site { 2 } else { 0 };
    let (issuer_blocks, issuer_others) = if origin_only {
        (0, demo)
    } else {
        (1, 3 + demo)
    };
    let origin_blocks = usize::from(origin_site);
    for (literal, host, host_re, name, port, blocks, others) in [
        (
            "issuer",
            ISSUER_HOST,
            ISSUER_HOST_RE,
            ISSUER_NAME,
            ISSUER_PORT,
            issuer_blocks,
            issuer_others,
        ),
        (
            "origin",
            ORIGIN_HOST,
            ORIGIN_HOST_RE,
            ORIGIN_NAME,
            ORIGIN_PORT,
            origin_blocks,
            2 * origin_blocks,
        ),
    ] {
        let dns = format!("{literal}.example.org");
        let re = format!("{literal}\\.example\\.org");
        // Each name has one HTTP block and one TLS block with these fixed lines.
        text = replace(
            &text,
            &format!("/etc/letsencrypt/live/{dns}/"),
            &format!("/etc/letsencrypt/live/{host}/"),
            2 * blocks,
        )?;
        text = replace(
            &text,
            &format!("server_name {dns};"),
            &format!("server_name {host};"),
            2 * blocks,
        )?;
        text = replace(
            &text,
            &format!("\"^{re}(:80)?$\""),
            &format!("\"^{host_re}(:80)?$\""),
            blocks,
        )?;
        text = replace(
            &text,
            &format!("\"^{re}(:443)?$\""),
            &format!("\"^{host_re}(:{port})?$\""),
            blocks,
        )?;
        // The rest are redirects, the upstream `Host`, and for the Issuer the CSP and demo meta tag.
        text = replace(&text, &dns, name, others)?;
    }
    text = replace(
        &text,
        DEFAULT_ISSUER_LISTEN,
        ISSUER_LISTEN,
        issuer_upstreams,
    )?;
    // The Origin upstream plus the two auth locations in the commented app-protection example.
    text = replace(
        &text,
        DEFAULT_ORIGIN_LISTEN,
        ORIGIN_LISTEN,
        2 + origin_blocks,
    )?;
    let issuer_listen = config.issuer_listen.to_string();
    let origin_listen = config.origin_listen.to_string();
    let issuer_port = issuer.tls_port().to_string();
    let origin_port = origin.tls_port().to_string();
    for (placeholder, value) in [
        (ISSUER_HOST_RE, issuer.host_regex()),
        (ORIGIN_HOST_RE, origin.host_regex()),
        (ISSUER_HOST, issuer.host.clone()),
        (ORIGIN_HOST, origin.host.clone()),
        (ISSUER_NAME, config.issuer_name.clone()),
        (ORIGIN_NAME, config.origin_name.clone()),
        (ISSUER_PORT, issuer_port),
        (ORIGIN_PORT, origin_port),
        (ISSUER_LISTEN, issuer_listen),
        (ORIGIN_LISTEN, origin_listen),
    ] {
        text = text.replace(placeholder, &value);
    }
    ensure!(
        !text.contains('\u{1}'),
        "nginx rendering left a placeholder"
    );
    ensure!(
        source.bytes().all(|b| (0x20..0x7f).contains(&b)),
        "configuration path must be printable ASCII"
    );
    Ok(format!(
        "# Generated by `freebird-privacy-pass-service render-nginx {source}`.\n\
         # Edit that file and render again instead of editing this one.\n{text}"
    ))
}

/// Renders only the plain-HTTP server blocks, which answer ACME HTTP-01 challenges from
/// `/var/lib/letsencrypt`, so that nginx can start before the first certificates exist.
/// Replace it with the full rendering once the certificates are in place.
pub fn render_nginx_http_only(config: &Config, source: &str) -> Result<String> {
    let full = render_nginx(config, source)?;
    let mut parts = full.split("\nserver {\n");
    let mut text = parts.next().unwrap_or_default().to_owned();
    let mut kept = 0;
    for block in parts {
        if block.contains(" ssl;\n") {
            let end = block
                .find("\n}\n")
                .context("nginx rendering changed: unterminated TLS server block")?;
            text.push_str(&block[end + 3..]);
        } else {
            text.push_str("\nserver {\n");
            text.push_str(block);
            kept += 1;
        }
    }
    ensure!(
        kept > 0,
        "no server block to render: origin_site = false on an Origin-only host needs none"
    );
    Ok(text.replacen(
        "# Edit that file and render again instead of editing this one.\n",
        "# Edit that file and render again instead of editing this one.\n\
         # HTTP only, for obtaining the first certificates: render again without --http-only once\n\
         # they exist, because the services need HTTPS.\n",
        1,
    ))
}

/// Renders the internal auth location that an existing nginx site includes to protect its own
/// routes with this Origin. Only the Origin's loopback listener changes.
pub fn render_auth_snippet(config: &Config, source: &str) -> Result<String> {
    ensure!(
        source.bytes().all(|b| (0x20..0x7f).contains(&b)),
        "configuration path must be printable ASCII"
    );
    let text = replace(
        AUTH_SNIPPET,
        DEFAULT_ORIGIN_LISTEN,
        &config.origin_listen.to_string(),
        2,
    )?;
    Ok(format!(
        "# Generated by `freebird-privacy-pass-service render-nginx {source} --auth-snippet`.\n{text}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exchange_is_an_issuer_only_boolean_that_defaults_off() {
        let dir = Path::new(".");
        let names = "issuer_name = \"issuer.test\"\norigin_name = \"origin.test\"\n";
        assert!(!Config::parse(names, dir).unwrap().exchange);
        assert!(Settings::new("issuer.test", "origin.test")
            .file_text()
            .contains("exchange = false\n"));
        assert!(
            Config::parse(&format!("{names}exchange = true\n"), dir)
                .unwrap()
                .exchange
        );
        for tail in [
            "exchange = \"true\"",
            "exchange = 1",
            "exchange = true\nexchange = false",
            "roles = \"origin\"\nexchange = false",
            "roles = \"origin\"\nexchange = true",
        ] {
            assert!(Config::parse(&format!("{names}{tail}\n"), dir).is_err());
        }
        assert!(!Settings::origin_only("issuer.test", "origin.test")
            .file_text()
            .contains("exchange ="));
    }

    #[test]
    fn exchange_locations_render_only_on_the_enabled_issuer() {
        let mut settings = Settings::new("issuer.test", "origin.test");
        settings.issuer_listen = "127.0.0.1:8311".into();
        for enabled in [false, true] {
            settings.exchange = enabled;
            let config = Config::from_settings(&settings, Path::new(".")).unwrap();
            let text = render_nginx(&config, "freebird.conf").unwrap();
            for location in [
                "location ^~ /freebird/exchange/ {",
                "location = /freebird/exchange-sources {",
            ] {
                if !enabled {
                    assert!(!text.contains(location));
                    continue;
                }
                let (before, after) = text.split_once(location).unwrap();
                assert!(before
                    .rsplit_once("\nserver {\n")
                    .unwrap()
                    .1
                    .contains("server_name issuer.test;"));
                // The exchange route also takes issuance bodies, as `/private-token/issue` does.
                let expected = if location.contains("exchange/") {
                    "\n        if ($request_uri != $uri) { return 404; }\n\
                     \x20       if ($request_method !~ ^(GET|POST|OPTIONS)$) { return 405; }\n\
                     \x20       client_max_body_size 4k;\n\
                     \x20       proxy_pass http://127.0.0.1:8311;"
                } else {
                    "\n        if ($request_uri != $uri) { return 404; }\n\
                     \x20       if ($request_method !~ ^(GET|OPTIONS)$) { return 405; }\n\
                     \x20       proxy_pass http://127.0.0.1:8311;"
                };
                assert_eq!(after.split_once(BLOCK_END).unwrap().0, expected);
            }
        }
        // A larger batch raises the exchange route's body limit with the issuance route's.
        settings.batch_size = 64;
        let config = Config::from_settings(&settings, Path::new(".")).unwrap();
        let text = render_nginx(&config, "freebird.conf").unwrap();
        assert_eq!(
            text.matches("        client_max_body_size 17k;\n").count(),
            2
        );
        assert!(!text.contains("        client_max_body_size 4k;\n"));
    }

    #[test]
    fn token_lifetime_requires_metadata_and_zero_or_two_to_2160_hours() {
        let mut settings = Settings::new("issuer.test", "origin.test");
        assert_eq!(
            Config::from_settings(&settings, Path::new("."))
                .unwrap()
                .max_token_lifetime_hours,
            0
        );
        settings.max_token_lifetime_hours = 2;
        assert!(Config::from_settings(&settings, Path::new("."))
            .err()
            .unwrap()
            .to_string()
            .contains("requires"));
        settings.public_metadata = true;
        for hours in [0, 2, 2160] {
            settings.max_token_lifetime_hours = hours;
            let config = Config::parse(&settings.file_text(), Path::new(".")).unwrap();
            assert_eq!(config.max_token_lifetime_hours, hours);
        }
        for hours in [1, 2161, u64::MAX] {
            settings.max_token_lifetime_hours = hours;
            assert!(Config::from_settings(&settings, Path::new(".")).is_err());
        }
        let mut settings = Settings::origin_only("issuer.test", "origin.test");
        settings.public_metadata = true;
        settings.max_token_lifetime_hours = 24;
        assert_eq!(
            Config::parse(&settings.file_text(), Path::new("."))
                .unwrap()
                .max_token_lifetime_hours,
            24
        );
    }

    const EXAMPLE: &str = include_str!("../../deploy/freebird.conf.example");

    fn example_settings() -> Settings {
        Settings::new("issuer.example.org", "origin.example.org")
    }

    fn header(source: &str) -> String {
        format!(
            "# Generated by `freebird-privacy-pass-service render-nginx {source}`.\n\
             # Edit that file and render again instead of editing this one.\n"
        )
    }

    #[test]
    fn shipped_example_is_the_written_default() {
        assert_eq!(example_settings().file_text(), EXAMPLE);
        let config = Config::parse(EXAMPLE, Path::new("/etc/freebird")).unwrap();
        assert_eq!(config.issuer_name, "issuer.example.org");
        assert!(config.browser_origin.is_none());
        assert!(!config.pow && !config.app_admission);
        assert_eq!(config.issuer_state, Path::new(DEFAULT_ISSUER_STATE));
        assert_eq!(config.origin_listen.to_string(), DEFAULT_ORIGIN_LISTEN);
        assert_eq!(
            config.request_url(),
            "https://issuer.example.org/private-token/issue"
        );
        assert!(config.follow_issuer);
        assert_eq!(
            config.issuer_directory,
            "http://127.0.0.1:8081/.well-known/private-token-issuer-directory"
        );
        assert_eq!(config.key_notice, 3600);
        assert!(config.backup_dir.is_none());
        for (value, ok) in [
            ("/srv/freebird-backups", true),
            ("backups", false),
            ("/var/lib/freebird-issuer/state/backups", false),
            ("/var/lib", false),
        ] {
            let text = EXAMPLE.replace("backup_dir = \"\"", &format!("backup_dir = \"{value}\""));
            assert_eq!(
                Config::parse(&text, Path::new("/etc/freebird")).is_ok(),
                ok,
                "{value}"
            );
        }
    }

    #[test]
    fn directory_and_notice_settings() {
        let base = Path::new("/etc/freebird");
        let names =
            "issuer_name = \"issuer.example.org:8443\"\norigin_name = \"origin.example.org\"\n";
        for (extra, directory, notice) in [
            (
                "issuer_listen = \"127.0.0.1:9001\"\nkey_notice_hours = 24\n",
                "http://127.0.0.1:9001/.well-known/private-token-issuer-directory",
                86_400,
            ),
            (
                "issuer_directory = \"https://issuer.example.org:8443/.well-known/private-token-issuer-directory\"\n",
                "https://issuer.example.org:8443/.well-known/private-token-issuer-directory",
                3600,
            ),
            (
                "issuer_directory = \"http://[::1]:8081/.well-known/private-token-issuer-directory\"\n",
                "http://[::1]:8081/.well-known/private-token-issuer-directory",
                3600,
            ),
        ] {
            let config = Config::parse(&format!("{names}{extra}"), base).unwrap();
            assert_eq!(config.issuer_directory, directory);
            assert_eq!(config.key_notice, notice);
        }
        for bad in [
            "key_notice_hours = 0\n",
            "key_notice_hours = 721\n",
            "key_notice_hours = 01\n",
            "key_notice_hours = -1\n",
            "key_notice_hours = 1.5\n",
            "key_notice_hours = \"1\"\n",
            "follow_issuer = 1\n",
            "issuer_directory = \"https://other.example.org:8443/.well-known/private-token-issuer-directory\"\n",
            "issuer_directory = \"https://issuer.example.org/.well-known/private-token-issuer-directory\"\n",
            "issuer_directory = \"https://issuer.example.org:8443/directory\"\n",
            "issuer_directory = \"http://192.0.2.1:8081/.well-known/private-token-issuer-directory\"\n",
            "issuer_directory = \"http://localhost:8081/.well-known/private-token-issuer-directory\"\n",
            "issuer_directory = \"ftp://issuer.example.org:8443/.well-known/private-token-issuer-directory\"\n",
        ] {
            assert!(Config::parse(&format!("{names}{bad}"), base).is_err(), "{bad}");
        }
    }

    #[test]
    fn written_settings_round_trip() {
        let mut settings = Settings::new("issuer.localhost:8443", "origin.localhost:8443");
        settings.browser_origin = "https://origin.localhost:8443".into();
        settings.pow = true;
        settings.app_admission = true;
        settings.issuer_state = "trial/issuer".into();
        settings.origin_state = "trial/origin".into();
        let config = Config::parse(&settings.file_text(), Path::new("/srv/fb")).unwrap();
        assert!(config.pow && config.app_admission);
        assert!(config.browser_origin.is_some());
        assert_eq!(config.issuer_state, Path::new("/srv/fb/trial/issuer"));
        assert_eq!(config.origin_state, Path::new("/srv/fb/trial/origin"));
    }

    #[test]
    fn browser_origin_list_is_validated_and_rendered_with_single_spaces() {
        let base = Path::new("/etc/freebird");
        let parse = |value: &str| {
            Config::parse(
                &EXAMPLE.replace(
                    "browser_origin = \"\"",
                    &format!("browser_origin = \"{value}\""),
                ),
                base,
            )
        };
        let a = "https://a.example";
        let b = "https://b.example:8443";
        assert!(parse("").unwrap().browser_origin.is_none());
        assert!(parse("   ").unwrap().browser_origin.is_none());
        assert_eq!(parse(a).unwrap().browser_origin.unwrap().to_string(), a);

        let mut settings = example_settings();
        settings.browser_origin = format!("  {a}   {b} ");
        let normalized = format!("{a} {b}");
        let config = parse(&settings.browser_origin).unwrap();
        assert_eq!(
            config.browser_origin.as_ref().unwrap().to_string(),
            normalized
        );
        assert!(settings
            .file_text()
            .contains(&format!("browser_origin = \"{normalized}\"\n")));
        assert_eq!(
            render_nginx(&config, "freebird.conf").unwrap(),
            render_nginx(&parse("").unwrap(), "freebird.conf").unwrap()
        );

        let limit = (1..=16)
            .map(|n| format!("https://site-{n}.example"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            parse(&limit).unwrap().browser_origin.unwrap().to_string(),
            limit
        );
        for (text, expected) in [
            (format!("{a} {b} {a}"), "duplicate browser origin"),
            (
                format!("{a} {b}/"),
                "invalid browser origin (expected https://host[:port] without a path)",
            ),
            (
                format!("{limit} https://site-17.example"),
                "at most 16 browser origins are allowed",
            ),
        ] {
            assert_eq!(
                parse(&text).err().unwrap().to_string(),
                format!("invalid `browser_origin`: {expected}")
            );
        }
        assert!(parse(&format!("{a}\t{b}")).is_err());
    }

    #[test]
    fn strict_syntax_and_values() {
        let base = Path::new("/etc/freebird");
        let ok = "issuer_name = \"issuer.example.org\"\norigin_name=\"origin.example.org\" # comment\n  pow = true\n";
        assert!(Config::parse(ok, base).unwrap().pow);
        let names = "issuer_name = \"issuer.example.org\"\norigin_name = \"origin.example.org\"\n";
        for bad in [
            "",
            "issuer_name = \"issuer.example.org\"\n",
            &format!("{names}unknown = \"x\"\n"),
            &format!("{names}issuer_name = \"issuer.example.org\"\n"),
            &format!("{names}pow = \"true\"\n"),
            &format!("{names}pow = yes\n"),
            &format!("{names}pow = true false\n"),
            &format!("{names}issuer_user = true\n"),
            &format!("{names}[issuer]\n"),
            &format!("{names}issuer_state = 'single'\n"),
            &format!("{names}issuer_state = \"a\\\\b\"\n"),
            &format!("{names}issuer_state = \"unterminated\n"),
            &format!("{names}issuer_state = \"x\" trailing\n"),
            &format!("{names}issuer_state = \"../escape\"\n"),
            &format!("{names}issuer_state = \"\"\n"),
            &format!("{names}origin_state = \"/var/lib/freebird-issuer/state/origin\"\n"),
            &format!("{names}issuer_state = \"/var/lib/freebird-origin/state\"\n"),
            &format!("{names}issuer_listen = \"0.0.0.0:8081\"\n"),
            &format!("{names}issuer_listen = \"localhost:8081\"\n"),
            &format!("{names}origin_listen = \"127.0.0.1:8081\"\n"),
            &format!("{names}browser_origin = \"http://origin.example.org\"\n"),
            &format!("{names}browser_origin = \"https://origin.example.org/\"\n"),
            &format!("{names}issuer_user = \"Root\"\n"),
            &format!("{names}origin_user = \"freebird-issuer\"\n"),
            "issuer_name = \"Issuer.example.org\"\norigin_name = \"origin.example.org\"\n",
            "issuer_name = \"issuer.example.org.\"\norigin_name = \"origin.example.org\"\n",
            "issuer_name = \"https://issuer.example.org\"\norigin_name = \"origin.example.org\"\n",
            "issuer_name = \"issuer.example.org:0\"\norigin_name = \"origin.example.org\"\n",
            "issuer_name = \"issuer.example.org:65536\"\norigin_name = \"origin.example.org\"\n",
            "issuer_name = \"same.example.org\"\norigin_name = \"same.example.org:8443\"\n",
        ] {
            assert!(Config::parse(bad, base).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn example_renders_to_the_shipped_template() {
        let mut settings = example_settings();
        settings.pow = true;
        settings.app_admission = true;
        settings.exchange = true;
        settings.reverse_max_tokens = 1;
        settings.public_metadata = true;
        settings.standing_tokens = true;
        settings.credit_amount = 1;
        let config = Config::from_settings(&settings, Path::new("/")).unwrap();
        let rendered = render_nginx(&config, "/etc/freebird/freebird.conf").unwrap();
        assert_eq!(
            rendered,
            format!("{}{TEMPLATE}", header("/etc/freebird/freebird.conf"))
        );
    }

    #[test]
    fn rendering_follows_names_ports_listeners_and_switches() {
        let mut settings = Settings::new("issuer.localhost:8443", "origin.localhost:9443");
        settings.issuer_listen = "127.0.0.1:18081".into();
        settings.origin_listen = "127.0.0.1:18082".into();
        let config = Config::from_settings(&settings, Path::new("/")).unwrap();
        let text = render_nginx(&config, "freebird.conf").unwrap();
        assert!(!text.contains("example.org"));
        assert!(!text.contains(":8081;") && !text.contains(":8082"));
        assert!(!text.contains("/freebird/pow/") && !text.contains("freebird_pow"));
        assert!(!text.contains("/freebird/app/admission") && !text.contains("freebird_app"));
        for expected in [
            "server_name issuer.localhost;",
            "server_name origin.localhost;",
            "/etc/letsencrypt/live/issuer.localhost/fullchain.pem",
            "\"^issuer\\.localhost(:8443)?$\"",
            "\"^origin\\.localhost(:9443)?$\"",
            "\"^issuer\\.localhost(:80)?$\"",
            "return 308 https://issuer.localhost:8443/private-token/issue;",
            "proxy_set_header Host origin.localhost:9443;",
            "connect-src 'self' https://issuer.localhost:8443;",
            "content=\"https://issuer.localhost:8443\">';",
            "proxy_pass http://127.0.0.1:18081;",
            "proxy_pass http://127.0.0.1:18082;",
            "#     proxy_pass http://127.0.0.1:18082/private-token/protected;",
        ] {
            assert!(text.contains(expected), "{expected}");
        }
        // Each TLS block listens on its own name's port.
        let issuer_block = text
            .split("\nserver {\n")
            .find(|b| b.contains("listen 8443 ssl;"))
            .unwrap();
        assert!(issuer_block.contains("server_name issuer.localhost;"));
        assert!(issuer_block.contains("listen [::]:8443 ssl;"));
        let origin_block = text
            .split("\nserver {\n")
            .find(|b| b.contains("listen 9443 ssl;"))
            .unwrap();
        assert!(origin_block.contains("server_name origin.localhost;"));
        assert_eq!(
            text.matches("proxy_pass http://127.0.0.1:18081;").count(),
            3
        );
        assert!(text.contains("location = /freebird/key-history {"));

        settings.pow = true;
        let config = Config::from_settings(&settings, Path::new("/")).unwrap();
        let text = render_nginx(&config, "freebird.conf").unwrap();
        assert!(
            text.contains("location ^~ /freebird/pow/ {") && text.contains("zone=freebird_pow")
        );
        assert!(!text.contains("/freebird/app/admission"));
        assert!(text.contains("        client_max_body_size 4k;\n"));
        settings.batch_size = 64;
        let config = Config::from_settings(&settings, Path::new("/")).unwrap();
        let text = render_nginx(&config, "freebird.conf").unwrap();
        assert!(text.contains("        client_max_body_size 17k;\n"));
        assert!(text.contains("<meta name=\"freebird-batch\" content=\"64\">"));
        assert!(!text.contains("        client_max_body_size 4k;\n"));
    }

    #[test]
    fn origin_only_files_follow_a_remote_issuer_over_https() {
        let base = Path::new("/etc/freebird");
        let mut settings = Settings::origin_only("issuer.example.net", "origin.example.org");
        settings.issuer_ca = "issuer-ca.pem".into();
        settings.issuer_address = "192.0.2.10".into();
        settings.origin_listen = "127.0.0.1:8081".into();
        let text = settings.file_text();
        assert!(text.starts_with("# Freebird configuration for an Origin"));
        let config = Config::parse(&text, base).unwrap();
        assert_eq!(config.roles, Roles::Origin);
        assert_eq!(
            config.issuer_directory,
            "https://issuer.example.net/.well-known/private-token-issuer-directory"
        );
        assert_eq!(
            config.issuer_ca.as_deref(),
            Some(Path::new("/etc/freebird/issuer-ca.pem"))
        );
        assert_eq!(config.issuer_address, Some("192.0.2.10".parse().unwrap()));
        // Settings for the local Issuer are refused on an Origin-only host.
        for key in ISSUER_ONLY {
            let value = match key {
                "pow" | "app_admission" | "exchange" | "standing_tokens" => "false",
                "batch_size" | "reverse_max_tokens" | "credit_amount" | "credit_epoch_days" => "1",
                "issuer_listen" => "\"127.0.0.1:9000\"",
                "browser_origin" => "\"\"",
                _ => "\"freebird-x\"",
            };
            let bad = format!("{text}{key} = {value}\n");
            let error = Config::parse(&bad, base).err().unwrap();
            assert!(
                error.to_string().contains("does not run"),
                "{key}: {error:#}"
            );
        }
        for bad in [
            "roles = \"issuer\"\n",
            "roles = true\n",
            "issuer_address = \"issuer.example.net\"\n",
            "issuer_address = \"192.0.2.10:443\"\n",
        ] {
            let names =
                "issuer_name = \"issuer.example.net\"\norigin_name = \"origin.example.org\"\n";
            assert!(
                Config::parse(&format!("{names}{bad}"), base).is_err(),
                "{bad}"
            );
        }
        // The CA and address settings make sense only for an HTTPS directory.
        let local = "issuer_name = \"issuer.example.net\"\norigin_name = \"origin.example.org\"\nissuer_ca = \"ca.pem\"\n";
        assert!(Config::parse(local, base).is_err());
    }

    #[test]
    fn origin_only_rendering_omits_the_issuer_server_blocks() {
        let mut settings = Settings::origin_only("issuer.example.net", "origin.localhost:9443");
        settings.origin_listen = "127.0.0.1:18082".into();
        let config = Config::from_settings(&settings, Path::new("/")).unwrap();
        let text = render_nginx(&config, "freebird.conf").unwrap();
        assert!(!text.contains("example.org"));
        assert!(!text.contains("server_name issuer"));
        assert!(!text.contains("limit_req_zone"));
        assert!(!text.contains("/private-token/issue"));
        assert!(!text.contains("/freebird/key-history"));
        assert!(!text.contains(":8081"));
        assert_eq!(text.matches("\nserver {\n").count(), 2);
        for expected in [
            "server_name origin.localhost;",
            "listen 9443 ssl;",
            "\"^origin\\.localhost(:9443)?$\"",
            "proxy_pass http://127.0.0.1:18082;",
            "connect-src 'self' https://issuer.example.net;",
            "content=\"https://issuer.example.net\">';",
        ] {
            assert!(text.contains(expected), "{expected}");
        }
    }

    #[test]
    fn without_the_origin_site_only_the_issuer_site_and_examples_render() {
        let base = Path::new("/");
        let mut settings = Settings::new("issuer.localhost:9443", "app.localhost:9443");
        settings.origin_site = false;
        settings.pow = true;
        settings.batch_size = 4;
        settings.origin_listen = "127.0.0.1:18082".into();
        let text = settings.file_text();
        assert!(text.contains("\norigin_site = false\n"));
        let config = Config::parse(&text, base).unwrap();
        assert!(!config.origin_site);
        let rendered = render_nginx(&config, "freebird.conf").unwrap();
        assert!(!rendered.contains("server_name app.localhost;"));
        assert!(!rendered.contains("root /var/www/freebird-demo;"));
        assert!(!rendered.contains("proxy_pass http://127.0.0.1:18082;"));
        assert_eq!(rendered.matches("\nserver {\n").count(), 2);
        assert_eq!(rendered.matches("server_name issuer.localhost;").count(), 2);
        assert!(rendered.contains("location ^~ /freebird/pow/ {"));
        // The commented examples after the last server block survive, with this listener.
        assert!(rendered.contains("# BEGIN app-protection example"));
        assert!(rendered.contains("# END credit example"));
        assert_eq!(rendered.matches("127.0.0.1:18082").count(), 2);
        assert!(!rendered.contains("example.org"));

        // An Origin-only host whose site is its own renders no server block at all.
        let mut origin = Settings::origin_only("issuer.example.net", "app.example.org");
        origin.origin_site = false;
        let text = origin.file_text();
        assert!(text.contains("\norigin_site = false\n"));
        let config = Config::parse(&text, base).unwrap();
        let rendered = render_nginx(&config, "freebird.conf").unwrap();
        assert!(!rendered.contains("\nserver {\n"));
        assert!(rendered.contains("# BEGIN app-protection example"));
    }

    #[test]
    fn logs_are_set_in_each_freebird_server_block() {
        let config = Config::parse(EXAMPLE, Path::new("/etc/freebird")).unwrap();
        let rendered = render_nginx(&config, "freebird.conf").unwrap();
        let (http, servers) = rendered.split_once("\nserver {\n").unwrap();
        // Nothing at http level changes the logs of other sites on the same nginx.
        assert!(!http.contains("\naccess_log") && !http.contains("\nerror_log"));
        for block in servers.split("\nserver {\n") {
            assert!(block
                .contains("    access_log /var/log/nginx/freebird-access.log freebird_minimal;\n"));
        }
    }

    #[test]
    fn http_only_rendering_keeps_the_acme_blocks_and_drops_tls() {
        let config = Config::parse(EXAMPLE, Path::new("/etc/freebird")).unwrap();
        let text = render_nginx_http_only(&config, "/etc/freebird/freebird.conf").unwrap();
        assert!(text.contains("# HTTP only, for obtaining the first certificates"));
        assert_eq!(text.matches("\nserver {\n").count(), 2);
        assert_eq!(text.matches("    listen 80;\n").count(), 2);
        assert_eq!(
            text.matches("location ^~ /.well-known/acme-challenge/ {")
                .count(),
            2
        );
        assert!(!text.contains(" ssl;") && !text.contains("/etc/letsencrypt/live/"));
        assert!(text.contains("# BEGIN app-protection example"));
        let mut settings = Settings::new("issuer.example.org", "app.example.org");
        settings.origin_site = false;
        let config = Config::from_settings(&settings, Path::new("/")).unwrap();
        let text = render_nginx_http_only(&config, "freebird.conf").unwrap();
        assert_eq!(text.matches("\nserver {\n").count(), 1);
        assert!(text.contains("server_name issuer.example.org;"));
    }

    #[test]
    fn the_auth_snippet_names_the_configured_origin_listener() {
        let mut settings = Settings::new("issuer.example.org", "app.example.org");
        settings.origin_listen = "127.0.0.1:18082".into();
        let config = Config::from_settings(&settings, Path::new("/")).unwrap();
        let snippet = render_auth_snippet(&config, "/etc/freebird/freebird.conf").unwrap();
        assert!(snippet.starts_with("# Generated by `freebird-privacy-pass-service render-nginx /etc/freebird/freebird.conf --auth-snippet`.\n"));
        assert_eq!(
            snippet
                .matches("proxy_pass http://127.0.0.1:18082/private-token/protected;")
                .count(),
            2
        );
        assert!(snippet.contains("location = /_freebird_auth_writes {"));
        assert!(!snippet.contains("127.0.0.1:8082"));
        assert!(snippet.contains("    internal;\n"));
        assert!(snippet.contains("    proxy_pass_request_headers off;\n"));
        assert!(snippet.contains("    proxy_set_header Freebird-Scope \"\";\n"));
    }

    #[test]
    fn a_name_equal_to_a_template_literal_renders_safely() {
        // The Origin is named like the template's Issuer, which a naive replacement would corrupt.
        let settings = Settings::new("origin.example.org", "issuer.example.org");
        let config = Config::from_settings(&settings, Path::new("/")).unwrap();
        let text = render_nginx(&config, "freebird.conf").unwrap();
        assert!(text.contains("connect-src 'self' https://origin.example.org;"));
        assert!(text.contains("proxy_set_header Host issuer.example.org;\n    proxy_set_header Content-Type $http_content_type;\n    proxy_set_header Authorization $http_authorization;\n    proxy_set_header Freebird-Admission $http_freebird_admission;\n    proxy_set_header Connection close;"));
    }
}

#[cfg(test)]
mod standing_config_tests {
    use super::*;

    #[test]
    fn standing_tokens_need_metadata_and_reverse_and_stay_issuer_only() {
        let mut settings = Settings::new("issuer.test", "origin.test");
        settings.standing_tokens = true;
        let error = Config::from_settings(&settings, Path::new("."))
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("requires `public_metadata = true`"),
            "{error}"
        );
        settings.public_metadata = true;
        let error = Config::from_settings(&settings, Path::new("."))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("`reverse_max_tokens` above 0"), "{error}");
        settings.reverse_max_tokens = 1;
        settings.app_admission = true;
        assert!(
            Config::from_settings(&settings, Path::new("."))
                .unwrap()
                .standing_tokens
        );
        let origin = "roles = \"origin\"\nissuer_name = \"issuer.test\"\norigin_name = \"origin.test\"\nstanding_tokens = true\n";
        let error = Config::parse(origin, Path::new("."))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("`standing_tokens`"), "{error}");
    }

    #[test]
    fn standing_location_is_rendered_only_when_enabled() {
        let mut settings = Settings::new("issuer.test", "origin.test");
        settings.public_metadata = true;
        settings.app_admission = true;
        settings.reverse_max_tokens = 1;
        let off = Config::from_settings(&settings, Path::new(".")).unwrap();
        let text = render_nginx(&off, "freebird.conf").unwrap();
        assert!(!text.contains("/freebird/standing/"));
        assert!(!text.contains("standing-token challenge"));
        assert!(text.contains("/freebird/app/reverse"));
        assert_eq!(text.matches("127.0.0.1:8081").count(), 7);

        settings.standing_tokens = true;
        let on = Config::from_settings(&settings, Path::new(".")).unwrap();
        let text = render_nginx(&on, "freebird.conf").unwrap();
        assert!(text.contains("location ^~ /freebird/standing/ {"));
        assert!(text.contains("# A browser or app fetches the standing-token challenge"));
        assert_eq!(text.matches("127.0.0.1:8081").count(), 8);
    }
}

#[cfg(test)]
mod credit_config_tests {
    use super::*;

    #[test]
    fn credit_settings_are_validated_and_issuer_only() {
        let mut settings = Settings::new("issuer.test", "origin.test");
        assert_eq!(settings.credit_amount, 0);
        assert_eq!(settings.credit_epoch_days, 30);
        settings.credit_amount = MAX_CREDIT_AMOUNT;
        assert_eq!(
            Config::from_settings(&settings, Path::new("."))
                .unwrap()
                .credit_amount,
            16_777_215
        );
        settings.credit_amount = MAX_CREDIT_AMOUNT + 1;
        let error = Config::from_settings(&settings, Path::new("."))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("`credit_amount`"), "{error}");
        settings.credit_amount = 100;
        for days in [0, 366] {
            settings.credit_epoch_days = days;
            let error = Config::from_settings(&settings, Path::new("."))
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("`credit_epoch_days`"), "{error}");
        }
        settings.credit_epoch_days = 365;
        assert!(Config::from_settings(&settings, Path::new(".")).is_ok());
        // An Origin-only file refuses both keys, as it refuses the other Issuer settings.
        for line in ["credit_amount = 5", "credit_epoch_days = 7"] {
            let origin = format!(
                "roles = \"origin\"\nissuer_name = \"issuer.test\"\norigin_name = \"origin.test\"\n{line}\n"
            );
            let error = Config::parse(&origin, Path::new("."))
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("`credit_"), "{error}");
        }
    }

    #[test]
    fn credit_locations_are_rendered_only_when_enabled() {
        let mut settings = Settings::new("issuer.test", "origin.test");
        settings.public_metadata = true;
        settings.app_admission = true;
        settings.reverse_max_tokens = 1;
        settings.standing_tokens = true;
        let off = Config::from_settings(&settings, Path::new(".")).unwrap();
        let text = render_nginx(&off, "freebird.conf").unwrap();
        assert!(!text.contains("location = /freebird/credit/challenge {"));
        assert!(!text.contains("location = /freebird/credit/refund {"));
        assert!(!text.contains("location = /freebird/app/credit/settle {"));
        assert!(!text.contains("zone=freebird_credit"));
        assert!(text.contains("/freebird/standing/"));
        // Credits off removes the challenge, refund, and settle locations, leaving the two
        // loopback lines of the commented example.
        assert_eq!(text.matches("127.0.0.1:8081").count(), 8);

        settings.credit_amount = 100;
        let on = Config::from_settings(&settings, Path::new(".")).unwrap();
        let text = render_nginx(&on, "freebird.conf").unwrap();
        assert!(text.contains("location = /freebird/credit/challenge {"));
        assert!(text.contains("location = /freebird/credit/refund {"));
        assert!(text.contains("location = /freebird/app/credit/settle {"));
        assert!(text.contains("limit_req zone=freebird_app burst=20 nodelay;"));
        assert!(text.contains("# A browser fetches the anonymous-credit challenge"));
        // The public refund endpoint has its own rate limit, which exists whenever credits do.
        assert!(text.contains("zone=freebird_credit:10m rate=30r/m;"));
        assert!(text.contains("limit_req zone=freebird_credit burst=10 nodelay;"));
        assert_eq!(text.matches("127.0.0.1:8081").count(), 11);

        // Without app admission, settlement is not served, but refunds still are.
        settings.app_admission = false;
        settings.reverse_max_tokens = 0;
        settings.standing_tokens = false;
        let no_app = Config::from_settings(&settings, Path::new(".")).unwrap();
        let text = render_nginx(&no_app, "freebird.conf").unwrap();
        assert!(text.contains("location = /freebird/credit/refund {"));
        assert!(!text.contains("location = /freebird/app/credit/settle {"));
        assert!(
            text.contains("zone=freebird_credit:10m") && !text.contains("zone=freebird_app:10m")
        );
        assert_eq!(text.matches("127.0.0.1:8081").count(), 7);

        // Credits are issuer-only, so an Origin-only rendering never has these locations.
        let origin =
            "roles = \"origin\"\nissuer_name = \"issuer.test\"\norigin_name = \"origin.test\"\n";
        let origin = Config::parse(origin, Path::new(".")).unwrap();
        let text = render_nginx(&origin, "freebird.conf").unwrap();
        assert!(!text.contains("location = /freebird/credit/refund {"));
        assert!(!text.contains("location = /freebird/credit/challenge {"));
        assert!(!text.contains("limit_req_zone"));
    }
}
