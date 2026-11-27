//! One operator configuration file drives both services, `setup`, and the nginx file.
//!
//! The file is a strict subset of TOML so that standard tools can read it: one `key = value`
//! per line, `#` comments, double-quoted printable-ASCII strings without escapes, and `true` or
//! `false`. Tables, arrays, other value types, unknown keys, and repeated keys are refused.
//! The file holds public names, paths, and switches only, never invitations or keys.
use crate::browser::BrowserOrigin;
use anyhow::{bail, ensure, Context, Result};
use std::{
    collections::HashSet,
    net::SocketAddr,
    path::{Path, PathBuf},
};

pub const DEFAULT_ISSUER_STATE: &str = "/var/lib/freebird-issuer/state";
pub const DEFAULT_ORIGIN_STATE: &str = "/var/lib/freebird-origin/state";
pub const DEFAULT_ISSUER_LISTEN: &str = "127.0.0.1:8081";
pub const DEFAULT_ORIGIN_LISTEN: &str = "127.0.0.1:8082";
pub const DEFAULT_ISSUER_USER: &str = "freebird-issuer";
pub const DEFAULT_ORIGIN_USER: &str = "freebird-origin";

/// The nginx template that `render_nginx` fills in. It stays readable as a hand-edited example.
const TEMPLATE: &str = include_str!("../../deploy/nginx/freebird.conf");

/// The values an operator writes. `Config::parse` validates them; `file_text` writes them back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub issuer_name: String,
    pub origin_name: String,
    /// An empty string disables browser CORS.
    pub browser_origin: String,
    pub pow: bool,
    pub app_admission: bool,
    pub issuer_state: String,
    pub origin_state: String,
    pub issuer_listen: String,
    pub origin_listen: String,
    pub issuer_user: String,
    pub origin_user: String,
}

impl Settings {
    /// Returns the defaults for every optional key with the two required names.
    pub fn new(issuer_name: &str, origin_name: &str) -> Self {
        Self {
            issuer_name: issuer_name.to_owned(),
            origin_name: origin_name.to_owned(),
            browser_origin: String::new(),
            pow: false,
            app_admission: false,
            issuer_state: DEFAULT_ISSUER_STATE.to_owned(),
            origin_state: DEFAULT_ORIGIN_STATE.to_owned(),
            issuer_listen: DEFAULT_ISSUER_LISTEN.to_owned(),
            origin_listen: DEFAULT_ORIGIN_LISTEN.to_owned(),
            issuer_user: DEFAULT_ISSUER_USER.to_owned(),
            origin_user: DEFAULT_ORIGIN_USER.to_owned(),
        }
    }

    /// Writes the settings as a commented configuration file that `Config::parse` accepts.
    /// Callers must validate the result with `Config::parse` before saving it.
    pub fn file_text(&self) -> String {
        format!(
            r#"# Freebird configuration. Both services, `setup`, and `render-nginx` read this file.
# It holds public names, paths, and switches only. Never put invitations or keys here.
# After changing names, listeners, `pow`, or `app_admission`, run `render-nginx` again.

# Public DNS names, each optionally with :port. They must match the TLS certificates.
# The Origin pins both names in its state, so they cannot change after setup.
issuer_name = "{issuer_name}"
origin_name = "{origin_name}"

# The one browser page that may call the Issuer across origins, or "" for none.
# This enables CORS only. It does not enable the puzzle.
browser_origin = "{browser_origin}"

# Admission methods in addition to operator invitations. Each needs its state, which
# `setup` creates. Setting one to false turns it off even if its state exists.
pow = {pow}
app_admission = {app_admission}

# Local state and loopback listeners. Each state directory belongs to one role.
# Relative paths are resolved against the directory that contains this file.
issuer_state = "{issuer_state}"
origin_state = "{origin_state}"
issuer_listen = "{issuer_listen}"
origin_listen = "{origin_listen}"

# Service accounts that own each state directory when `setup` runs as root.
issuer_user = "{issuer_user}"
origin_user = "{origin_user}"
"#,
            issuer_name = self.issuer_name,
            origin_name = self.origin_name,
            browser_origin = self.browser_origin,
            pow = self.pow,
            app_admission = self.app_admission,
            issuer_state = self.issuer_state,
            origin_state = self.origin_state,
            issuer_listen = self.issuer_listen,
            origin_listen = self.origin_listen,
            issuer_user = self.issuer_user,
            origin_user = self.origin_user,
        )
    }
}

/// A validated configuration with state paths resolved against the file's directory.
#[derive(Clone)]
pub struct Config {
    pub issuer_name: String,
    pub origin_name: String,
    pub browser_origin: Option<BrowserOrigin>,
    pub pow: bool,
    pub app_admission: bool,
    pub issuer_state: PathBuf,
    pub origin_state: PathBuf,
    pub issuer_listen: SocketAddr,
    pub origin_listen: SocketAddr,
    pub issuer_user: String,
    pub origin_user: String,
}

enum Value {
    Text(String),
    Flag(bool),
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
                ("issuer_name", Value::Text(v)) => settings.issuer_name = v,
                ("origin_name", Value::Text(v)) => settings.origin_name = v,
                ("browser_origin", Value::Text(v)) => settings.browser_origin = v,
                ("pow", Value::Flag(v)) => settings.pow = v,
                ("app_admission", Value::Flag(v)) => settings.app_admission = v,
                ("issuer_state", Value::Text(v)) => settings.issuer_state = v,
                ("origin_state", Value::Text(v)) => settings.origin_state = v,
                ("issuer_listen", Value::Text(v)) => settings.issuer_listen = v,
                ("origin_listen", Value::Text(v)) => settings.origin_listen = v,
                ("issuer_user", Value::Text(v)) => settings.issuer_user = v,
                ("origin_user", Value::Text(v)) => settings.origin_user = v,
                (
                    "issuer_name" | "origin_name" | "browser_origin" | "pow" | "app_admission"
                    | "issuer_state" | "origin_state" | "issuer_listen" | "origin_listen"
                    | "issuer_user" | "origin_user",
                    _,
                ) => return Err(wrong()),
                _ => bail!("line {number}: unknown key `{key}`"),
            }
        }
        ensure!(seen.contains("issuer_name"), "missing `issuer_name`");
        ensure!(seen.contains("origin_name"), "missing `origin_name`");
        Self::from_settings(&settings, base)
    }

    pub fn from_settings(settings: &Settings, base: &Path) -> Result<Self> {
        let issuer = PublicName::parse(&settings.issuer_name).context("invalid `issuer_name`")?;
        let origin = PublicName::parse(&settings.origin_name).context("invalid `origin_name`")?;
        ensure!(
            issuer.host != origin.host,
            "`issuer_name` and `origin_name` must use different hosts"
        );
        let browser_origin = match settings.browser_origin.as_str() {
            "" => None,
            value => Some(BrowserOrigin::parse(value).context(
                "invalid `browser_origin` (expected https://host[:port] without a path)",
            )?),
        };
        let issuer_listen = loopback(&settings.issuer_listen).context("invalid `issuer_listen`")?;
        let origin_listen = loopback(&settings.origin_listen).context("invalid `origin_listen`")?;
        ensure!(
            issuer_listen != origin_listen,
            "`issuer_listen` and `origin_listen` must differ"
        );
        let issuer_state =
            state_path(base, &settings.issuer_state).context("invalid `issuer_state`")?;
        let origin_state =
            state_path(base, &settings.origin_state).context("invalid `origin_state`")?;
        // Keep the roles apart so that the Origin's directory never contains the signing key.
        ensure!(
            !issuer_state.starts_with(&origin_state) && !origin_state.starts_with(&issuer_state),
            "`issuer_state` and `origin_state` must be separate directories, neither inside the other"
        );
        user_name(&settings.issuer_user).context("invalid `issuer_user`")?;
        user_name(&settings.origin_user).context("invalid `origin_user`")?;
        ensure!(
            settings.issuer_user != settings.origin_user,
            "`issuer_user` and `origin_user` must differ"
        );
        Ok(Self {
            issuer_name: settings.issuer_name.clone(),
            origin_name: settings.origin_name.clone(),
            browser_origin,
            pow: settings.pow,
            app_admission: settings.app_admission,
            issuer_state,
            origin_state,
            issuer_listen,
            origin_listen,
            issuer_user: settings.issuer_user.clone(),
            origin_user: settings.origin_user.clone(),
        })
    }

    /// Returns the public issuance URL that the Issuer advertises in its directory.
    pub fn request_url(&self) -> String {
        format!("https://{}/private-token/issue", self.issuer_name)
    }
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
        let flag = match &rest[..end] {
            "true" => true,
            "false" => false,
            _ => bail!("expected a double-quoted string, true, or false"),
        };
        (Value::Flag(flag), &rest[end..])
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
const POW_LOCATION: &str = "    location ^~ /freebird/pow/ {\n";
const APP_LOCATION: &str = "    # Application servers request admission with an empty `POST`. The endpoint does not allow CORS.\n    location = /freebird/app/admission {\n";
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
/// puzzle and app-admission routes unless the configuration enables them.
pub fn render_nginx(config: &Config, source: &str) -> Result<String> {
    let issuer = PublicName::parse(&config.issuer_name)?;
    let origin = PublicName::parse(&config.origin_name)?;
    let mut text = TEMPLATE.to_owned();
    let mut issuer_upstreams = 4;
    if !config.pow {
        text = replace(&text, POW_ZONE, "", 1)?;
        text = remove_block(&text, POW_LOCATION, BLOCK_END)?;
        issuer_upstreams -= 1;
    }
    if !config.app_admission {
        text = replace(&text, APP_ZONE, "", 1)?;
        text = remove_block(&text, APP_LOCATION, BLOCK_END)?;
        issuer_upstreams -= 1;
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
        tls_blocks == 2,
        "nginx template changed: expected two TLS server blocks"
    );
    text = blocks.join("\nserver {\n");
    for (literal, host, host_re, name, port, server_names, others) in [
        (
            "issuer",
            ISSUER_HOST,
            ISSUER_HOST_RE,
            ISSUER_NAME,
            ISSUER_PORT,
            2,
            5,
        ),
        (
            "origin",
            ORIGIN_HOST,
            ORIGIN_HOST_RE,
            ORIGIN_NAME,
            ORIGIN_PORT,
            2,
            2,
        ),
    ] {
        let dns = format!("{literal}.example.org");
        let re = format!("{literal}\\.example\\.org");
        text = replace(
            &text,
            &format!("/etc/letsencrypt/live/{dns}/"),
            &format!("/etc/letsencrypt/live/{host}/"),
            2,
        )?;
        text = replace(
            &text,
            &format!("server_name {dns};"),
            &format!("server_name {host};"),
            server_names,
        )?;
        text = replace(
            &text,
            &format!("\"^{re}(:80)?$\""),
            &format!("\"^{host_re}(:80)?$\""),
            1,
        )?;
        text = replace(
            &text,
            &format!("\"^{re}(:443)?$\""),
            &format!("\"^{host_re}(:{port})?$\""),
            1,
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
    text = replace(&text, DEFAULT_ORIGIN_LISTEN, ORIGIN_LISTEN, 3)?;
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

#[cfg(test)]
mod tests {
    use super::*;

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
            2
        );

        settings.pow = true;
        let config = Config::from_settings(&settings, Path::new("/")).unwrap();
        let text = render_nginx(&config, "freebird.conf").unwrap();
        assert!(
            text.contains("location ^~ /freebird/pow/ {") && text.contains("zone=freebird_pow")
        );
        assert!(!text.contains("/freebird/app/admission"));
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
