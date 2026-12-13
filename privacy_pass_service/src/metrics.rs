//! In-memory process counters. The only request-derived labels are matched route patterns
//! and response statuses; token-check outcomes are a fixed set.
use axum::{
    extract::{MatchedPath, Request, State},
    http::header,
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Outcome {
    Accepted,
    BadSignature,
    Expired,
    Malformed,
    NoToken,
    Replayed,
    UnknownKey,
    WrongScope,
}

impl Outcome {
    const ALL: [Self; 8] = [
        Self::Accepted,
        Self::BadSignature,
        Self::Expired,
        Self::Malformed,
        Self::NoToken,
        Self::Replayed,
        Self::UnknownKey,
        Self::WrongScope,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::BadSignature => "bad_signature",
            Self::Expired => "expired",
            Self::Malformed => "malformed",
            Self::NoToken => "no_token",
            Self::Replayed => "replayed",
            Self::UnknownKey => "unknown_key",
            Self::WrongScope => "wrong_scope",
        }
    }
}

#[derive(Default)]
pub struct OriginOutcomes {
    accepted: AtomicU64,
    bad_signature: AtomicU64,
    expired: AtomicU64,
    malformed: AtomicU64,
    no_token: AtomicU64,
    replayed: AtomicU64,
    unknown_key: AtomicU64,
    wrong_scope: AtomicU64,
}

impl OriginOutcomes {
    fn counter(&self, outcome: Outcome) -> &AtomicU64 {
        match outcome {
            Outcome::Accepted => &self.accepted,
            Outcome::BadSignature => &self.bad_signature,
            Outcome::Expired => &self.expired,
            Outcome::Malformed => &self.malformed,
            Outcome::NoToken => &self.no_token,
            Outcome::Replayed => &self.replayed,
            Outcome::UnknownKey => &self.unknown_key,
            Outcome::WrongScope => &self.wrong_scope,
        }
    }

    pub fn record(&self, outcome: Outcome) {
        self.counter(outcome).fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> BTreeMap<Outcome, u64> {
        Outcome::ALL
            .into_iter()
            .map(|outcome| (outcome, self.counter(outcome).load(Ordering::Relaxed)))
            .collect()
    }
}

// Pattern -> status -> count. The nested map lets requests look up a pattern by str
// and allocate a label only the first time it is seen.
type HttpCounts = BTreeMap<String, BTreeMap<u16, u64>>;

#[derive(Default)]
struct Snapshot {
    http: HttpCounts,
    origin: Option<BTreeMap<Outcome, u64>>,
}

pub struct Metrics {
    role: &'static str,
    start_time_seconds: u64,
    http: Mutex<HttpCounts>,
    origin: Option<Arc<OriginOutcomes>>,
}

impl Metrics {
    pub fn issuer(start_time_seconds: u64) -> Self {
        Self::new("issuer", start_time_seconds, None)
    }

    pub fn origin(start_time_seconds: u64, outcomes: Arc<OriginOutcomes>) -> Self {
        Self::new("origin", start_time_seconds, Some(outcomes))
    }

    fn new(
        role: &'static str,
        start_time_seconds: u64,
        origin: Option<Arc<OriginOutcomes>>,
    ) -> Self {
        Self {
            role,
            start_time_seconds,
            http: Mutex::default(),
            origin,
        }
    }

    fn record_response(&self, route: &str, status: u16) {
        let mut http = self.http.lock().unwrap_or_else(|err| err.into_inner());
        let counts = match http.get_mut(route) {
            Some(counts) => counts,
            None => http.entry(route.to_owned()).or_default(),
        };
        *counts.entry(status).or_default() += 1;
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            http: self
                .http
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .clone(),
            origin: self.origin.as_ref().map(|outcomes| outcomes.snapshot()),
        }
    }
}

pub async fn count_response(
    State(metrics): State<Arc<Metrics>>,
    request: Request,
    next: Next,
) -> Response {
    let route = request.extensions().get::<MatchedPath>().cloned();
    let response = next.run(request).await;
    if let Some(route) = route {
        metrics.record_response(route.as_str(), response.status().as_u16());
    }
    response
}

pub fn router(metrics: Arc<Metrics>) -> Router {
    Router::new()
        .route("/freebird/metrics", get(scrape))
        .with_state(metrics)
}

async fn scrape(State(metrics): State<Arc<Metrics>>) -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        prometheus(&metrics),
    )
}

fn prometheus(metrics: &Metrics) -> String {
    let snapshot = metrics.snapshot();
    let mut text = format!(
        "# HELP freebird_build_info Build and role of this process.\n\
         # TYPE freebird_build_info gauge\n\
         freebird_build_info{{role=\"{}\",version=\"{}\"}} 1\n\
         # HELP freebird_start_time_seconds Unix time when this process started serving.\n\
         # TYPE freebird_start_time_seconds gauge\n\
         freebird_start_time_seconds {}\n\
         # HELP freebird_http_responses_total HTTP responses by route pattern and status since start.\n\
         # TYPE freebird_http_responses_total counter\n",
        metrics.role,
        env!("CARGO_PKG_VERSION"),
        metrics.start_time_seconds,
    );
    for (route, counts) in snapshot.http {
        let route = route
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        for (status, count) in counts {
            writeln!(
                text,
                "freebird_http_responses_total{{route=\"{route}\",status=\"{status}\"}} {count}"
            )
            .unwrap();
        }
    }
    if let Some(outcomes) = snapshot.origin {
        text.push_str(
            "# HELP freebird_origin_requests_total Token checks at the Origin by outcome since start.\n\
             # TYPE freebird_origin_requests_total counter\n",
        );
        for (outcome, count) in outcomes {
            writeln!(
                text,
                "freebird_origin_requests_total{{outcome=\"{}\"}} {count}",
                outcome.label()
            )
            .unwrap();
        }
    }
    text
}

fn format_summary(previous: &Snapshot, current: &Snapshot) -> Option<String> {
    let http = current.http.iter().flat_map(|(route, counts)| {
        let old = previous.http.get(route);
        counts.iter().filter_map(move |(&status, &count)| {
            let delta = count.wrapping_sub(
                old.and_then(|counts| counts.get(&status))
                    .copied()
                    .unwrap_or(0),
            );
            (delta != 0).then_some((route, status, delta))
        })
    });
    if let Some(counts) = &current.origin {
        let delta = |outcome| {
            counts[&outcome].wrapping_sub(
                previous
                    .origin
                    .as_ref()
                    .map_or(0, |counts| counts[&outcome]),
            )
        };
        let mut changed = Outcome::ALL.into_iter().any(|outcome| delta(outcome) != 0);
        let mut errors = [0, 0, 0];
        for (_, status, count) in http {
            changed = true;
            match status {
                400 => errors[0] += count,
                429 => errors[1] += count,
                503 => errors[2] += count,
                _ => {}
            }
        }
        changed.then(|| {
            use Outcome::*;
            format!(
                "origin summary (last hour): {} accepted, {} challenged without a token; \
                 refused {} replayed, {} expired, {} unknown key, {} bad signature, \
                 {} wrong scope, {} malformed; HTTP {}x400 {}x429 {}x503",
                delta(Accepted),
                delta(NoToken),
                delta(Replayed),
                delta(Expired),
                delta(UnknownKey),
                delta(BadSignature),
                delta(WrongScope),
                delta(Malformed),
                errors[0],
                errors[1],
                errors[2],
            )
        })
    } else {
        let mut line = String::from("issuer summary (last hour):");
        let mut last_route = None;
        for (route, status, count) in http {
            if last_route != Some(route) {
                if last_route.is_some() {
                    line.push(';');
                }
                write!(line, " {route}").unwrap();
                last_route = Some(route);
            }
            write!(line, " {count}x{status}").unwrap();
        }
        last_route.map(|_| line)
    }
}

const HOUR: u64 = 3600;

pub async fn summarize(metrics: Arc<Metrics>) {
    let mut previous = Snapshot::default();
    loop {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let wait = Duration::from_secs(HOUR - now.as_secs() % HOUR)
            - Duration::from_nanos(u64::from(now.subsec_nanos()));
        tokio::time::sleep(wait).await;
        let current = metrics.snapshot();
        if let Some(line) = format_summary(&previous, &current) {
            eprintln!("{line}");
        }
        previous = current;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body, http::StatusCode, middleware};
    use tower::Service;

    #[test]
    fn origin_summary_is_hourly_and_skips_idle_hours() {
        let outcomes = Arc::new(OriginOutcomes::default());
        let metrics = Metrics::origin(1, outcomes.clone());
        outcomes.record(Outcome::Accepted);
        metrics.record_response("/private-token/protected", 200);
        let previous = metrics.snapshot();
        assert_eq!(format_summary(&previous, &previous), None);
        for outcome in [
            Outcome::Accepted,
            Outcome::NoToken,
            Outcome::Replayed,
            Outcome::BadSignature,
        ] {
            outcomes.record(outcome);
        }
        for status in [200, 400, 429, 429, 503] {
            metrics.record_response("/private-token/protected", status);
        }
        assert_eq!(
            format_summary(&previous, &metrics.snapshot()).as_deref(),
            Some(
                "origin summary (last hour): 1 accepted, 1 challenged without a token; \
                  refused 1 replayed, 0 expired, 0 unknown key, 1 bad signature, \
                  0 wrong scope, 0 malformed; HTTP 1x400 2x429 1x503"
            )
        );
    }

    #[test]
    fn issuer_summary_groups_only_changed_counts_by_route() {
        let metrics = Metrics::issuer(1);
        metrics.record_response("/private-token/issue", 503);
        let previous = metrics.snapshot();
        assert_eq!(format_summary(&previous, &previous), None);
        for status in [403, 200, 200] {
            metrics.record_response("/private-token/issue", status);
        }
        metrics.record_response("/.well-known/private-token-issuer-directory", 200);
        assert_eq!(
            format_summary(&previous, &metrics.snapshot()).as_deref(),
            Some(
                "issuer summary (last hour): /.well-known/private-token-issuer-directory 1x200; \
                  /private-token/issue 2x200 1x403"
            )
        );
    }

    #[tokio::test]
    async fn scrapes_use_route_patterns_and_are_not_counted() -> anyhow::Result<()> {
        let outcomes = Arc::new(OriginOutcomes::default());
        let metrics = Arc::new(Metrics::origin(1, outcomes));
        let mut app = Router::new()
            .route(
                "/freebird/standing/:name",
                get(|| async { StatusCode::FORBIDDEN }),
            )
            .route_layer(middleware::from_fn_with_state(
                metrics.clone(),
                count_response,
            ))
            .merge(router(metrics));
        for path in [
            "/freebird/standing/first?query=foo",
            "/freebird/standing/second",
        ] {
            let response = app
                .call(Request::builder().uri(path).body(body::Body::empty())?)
                .await?;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        let not_found = app
            .call(
                Request::builder()
                    .uri("/missing")
                    .body(body::Body::empty())?,
            )
            .await?;
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
        for _ in 0..2 {
            let response = app
                .call(
                    Request::builder()
                        .uri("/freebird/metrics")
                        .body(body::Body::empty())?,
                )
                .await?;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "text/plain; version=0.0.4; charset=utf-8"
            );
            let text =
                String::from_utf8(body::to_bytes(response.into_body(), 4096).await?.to_vec())?;
            assert!(text.contains("freebird_start_time_seconds 1\n"));
            assert_eq!(
                text.lines()
                    .filter(|line| line.starts_with("freebird_http_responses_total{"))
                    .collect::<Vec<_>>(),
                ["freebird_http_responses_total{route=\"/freebird/standing/:name\",status=\"403\"} 2"]
            );
            for outcome in Outcome::ALL {
                assert!(text.contains(&format!(
                    "freebird_origin_requests_total{{outcome=\"{}\"}} 0\n",
                    outcome.label()
                )));
            }
        }
        Ok(())
    }
}
