//! Browser access lets configured web pages call the Issuer across origins.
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
use std::{fmt, net::Ipv6Addr, sync::Arc};

const MAX_BROWSER_ORIGINS: usize = 16;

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

    /// Returns the origin text. `parse` accepted only visible ASCII, so the conversion cannot fail.
    pub fn as_str(&self) -> &str {
        self.0.to_str().unwrap_or_default()
    }
}

pub(crate) fn origin_entries(text: &str) -> impl Iterator<Item = &str> {
    text.split(' ').filter(|entry| !entry.is_empty())
}

/// A nonempty list of distinct HTTPS origins. Cloning shares the immutable CORS state.
#[derive(Clone)]
pub struct BrowserOrigins(Arc<[BrowserOrigin]>);

impl BrowserOrigins {
    pub fn parse(text: &str) -> std::result::Result<Option<Self>, &'static str> {
        let mut origins: Vec<BrowserOrigin> = Vec::new();
        for entry in origin_entries(text) {
            if origins.len() == MAX_BROWSER_ORIGINS {
                return Err("at most 16 browser origins are allowed");
            }
            let origin = BrowserOrigin::parse(entry).map_err(|_| {
                "invalid browser origin (expected https://host[:port] without a path)"
            })?;
            if origins.iter().any(|existing| existing.0 == origin.0) {
                return Err("duplicate browser origin");
            }
            origins.push(origin);
        }
        Ok((!origins.is_empty()).then(|| Self(origins.into())))
    }
}

impl From<BrowserOrigin> for BrowserOrigins {
    fn from(origin: BrowserOrigin) -> Self {
        Self(Arc::new([origin]))
    }
}

impl fmt::Display for BrowserOrigins {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, origin) in self.0.iter().enumerate() {
            if index != 0 {
                f.write_str(" ")?;
            }
            f.write_str(origin.as_str())?;
        }
        Ok(())
    }
}

/// Answers preflights and echoes the exact request origin only if it is configured.
pub(crate) async fn cors(
    State(allowed_origins): State<BrowserOrigins>,
    request: Request,
    next: Next,
) -> Response {
    let mut origins = request.headers().get_all(header::ORIGIN).iter();
    let allowed = origins.next().filter(|origin| {
        origins.next().is_none() && allowed_origins.0.iter().any(|allowed| allowed.0 == *origin)
    });
    let allowed = allowed.cloned();
    let preflight = request.method() == Method::OPTIONS;
    // A page reads these challenges from `WWW-Authenticate`, which browsers hide from
    // cross-origin scripts unless the response exposes it.
    // The exchange route also answers a POST with a challenge, which a browser completes on its
    // own retry.
    let exposes_challenge = {
        let path = request.uri().path();
        (request.method() == Method::GET
            && (path.starts_with(CHALLENGE_PREFIX) || path.starts_with(STANDING_PREFIX)))
            || (request.method() == Method::POST && path.starts_with(CHALLENGE_PREFIX))
    };
    let mut response = if preflight {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(origin) = allowed {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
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
    use super::*;
    use axum::{body::Body, middleware, routing::get, Router};
    use tower::Service;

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

    #[tokio::test]
    async fn cors_echoes_only_one_configured_origin_and_always_varies() {
        let a = "https://a.example";
        let b = "https://b.example:8443";
        let router = Router::new()
            .route(
                "/freebird/exchange/alpha",
                get(|| async {
                    (
                        StatusCode::UNAUTHORIZED,
                        [
                            (header::WWW_AUTHENTICATE, "PrivateToken"),
                            (header::RETRY_AFTER, "30"),
                            (header::VARY, "Accept"),
                        ],
                    )
                }),
            )
            .route_layer(middleware::from_fn_with_state(
                BrowserOrigins::parse(&format!("{a} {b}")).unwrap().unwrap(),
                cors,
            ));
        for method in [Method::GET, Method::OPTIONS] {
            let preflight = method == Method::OPTIONS;
            for (origins, expected) in [
                (&[a][..], Some(a)),
                (&[b][..], Some(b)),
                (&["https://other.example"][..], None),
                (&[a, b][..], None),
                (&[b, b][..], None),
                (&[][..], None),
            ] {
                let mut request = Request::builder()
                    .method(method.clone())
                    .uri("/freebird/exchange/alpha");
                for origin in origins {
                    request = request.header(header::ORIGIN, *origin);
                }
                let response = router
                    .clone()
                    .call(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let headers = response.headers();
                assert_eq!(
                    headers
                        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                        .map(|value| value.to_str().unwrap()),
                    expected
                );
                let vary: Vec<_> = headers.get_all(header::VARY).iter().collect();
                if preflight {
                    assert_eq!(response.status(), StatusCode::NO_CONTENT);
                    assert_eq!(vary, ["Origin"]);
                    assert_eq!(
                        headers.contains_key(header::ACCESS_CONTROL_ALLOW_METHODS),
                        expected.is_some()
                    );
                } else {
                    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                    assert_eq!(vary, ["Accept", "Origin"]);
                    assert_eq!(
                        headers
                            .get(header::ACCESS_CONTROL_EXPOSE_HEADERS)
                            .map(|value| value.to_str().unwrap()),
                        expected.map(|_| "WWW-Authenticate, Retry-After")
                    );
                }
            }
        }
    }
}
