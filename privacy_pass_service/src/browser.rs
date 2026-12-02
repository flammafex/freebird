//! Browser access lets one configured web page call the Issuer across origins.
//! It is independent of every admission method: a page can use invitations, app admission,
//! or the optional puzzle, and enabling CORS never enables the puzzle.
use crate::exchange::CHALLENGE_PREFIX;

/// The standing-token challenge, which a page fetches cross-origin and reads from `WWW-Authenticate`.
const STANDING_PREFIX: &str = "/freebird/standing/";
use anyhow::{ensure, Context, Result};
use axum::{
    extract::{Request, State},
    http::{header, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::net::Ipv6Addr;

/// Stores one validated HTTPS origin for CORS and excludes wildcards and credentials.
#[derive(Clone)]
pub struct BrowserOrigin(HeaderValue);

impl BrowserOrigin {
    pub fn parse(value: &str) -> Result<Self> {
        let authority = value.strip_prefix("https://").context("invalid origin")?;
        let uri: axum::http::Uri = value.parse()?;
        let parsed = uri.authority().context("invalid origin")?;
        ensure!(
            parsed.as_str() == authority && !authority.contains('@'),
            "invalid origin"
        );
        let host = parsed.host();
        if host.starts_with('[') {
            host.strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .context("invalid origin")?
                .parse::<Ipv6Addr>()?;
        } else {
            ensure!(
                !host.is_empty()
                    && host.len() <= 253
                    && host.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && label.as_bytes()[0].is_ascii_alphanumeric()
                            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    }),
                "invalid origin"
            );
        }
        let suffix = &authority[host.len()..];
        if !suffix.is_empty() {
            let port = suffix.strip_prefix(':').context("invalid origin")?;
            ensure!(
                !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
                "invalid origin"
            );
            port.parse::<u16>()?;
        }
        Ok(Self(HeaderValue::from_str(value)?))
    }

    pub(crate) fn header(&self) -> &HeaderValue {
        &self.0
    }

    /// Returns the origin text. `parse` accepted only visible ASCII, so the conversion cannot fail.
    pub fn as_str(&self) -> &str {
        self.0.to_str().unwrap_or_default()
    }
}

/// Answers preflights and adds `Access-Control-Allow-Origin` only for the exact configured origin.
pub(crate) async fn cors(
    State(origin): State<BrowserOrigin>,
    request: Request,
    next: Next,
) -> Response {
    let mut origins = request.headers().get_all(header::ORIGIN).iter();
    let allowed = origins.next() == Some(origin.header()) && origins.next().is_none();
    let preflight = request.method() == Method::OPTIONS;
    // A page reads these challenges from `WWW-Authenticate`, which browsers hide from
    // cross-origin scripts unless the response exposes it.
    let exposes_challenge = request.method() == Method::GET && {
        let path = request.uri().path();
        path.starts_with(CHALLENGE_PREFIX) || path.starts_with(STANDING_PREFIX)
    };
    let mut response = if preflight {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
    if allowed {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.header().clone());
        if preflight {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, POST"),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                // `Authorization` carries a standing or exchange token on issuance, and
                // `Freebird-Scope` asks the puzzle challenge for a scoped code (see pow.rs).
                HeaderValue::from_static(
                    "Content-Type, Freebird-Admission, Authorization, Freebird-Scope",
                ),
            );
            headers.insert(
                header::ACCESS_CONTROL_MAX_AGE,
                HeaderValue::from_static("600"),
            );
        } else {
            let exposes = match (
                exposes_challenge && headers.contains_key(header::WWW_AUTHENTICATE),
                headers.contains_key(header::RETRY_AFTER),
            ) {
                (true, true) => Some("WWW-Authenticate, Retry-After"),
                (true, false) => Some("WWW-Authenticate"),
                (false, true) => Some("Retry-After"),
                (false, false) => None,
            };
            if let Some(exposes) = exposes {
                headers.insert(
                    header::ACCESS_CONTROL_EXPOSE_HEADERS,
                    HeaderValue::from_static(exposes),
                );
            }
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::BrowserOrigin;

    #[test]
    fn browser_origin_is_one_strict_https_authority() {
        for origin in [
            "https://origin.example",
            "https://localhost:8443",
            "https://[::1]:443",
        ] {
            assert!(BrowserOrigin::parse(origin).is_ok(), "{origin}");
        }
        for origin in [
            "",
            "*",
            "null",
            "http://origin.example",
            "https://origin.example/",
            "https://origin.example/path",
            "https://origin.example?x",
            "https://origin.example#x",
            "https://user@origin.example",
            "https://origin.example:65536",
            "https://origin.example:",
            "https://origin.example:abc",
            "https://-bad.example",
            "https://origin..example",
            "https://origin.example https://other.example",
        ] {
            assert!(BrowserOrigin::parse(origin).is_err(), "{origin}");
        }
    }
}
