//! Standing tokens let an app vouch for a well-behaved client. The app obtains one through the
//! reverse flow, with the scope `standing:<app>` and no expiry, and hands it out. The client
//! later presents it in place of an admission code to buy fresh tokens. Apps make standing
//! tokens a requirement by giving codes only to new users.
//!
//! A standing token is spent once, and it is accepted only while its metadata key is current,
//! or superseded by at most 24 hours. The challenge context is keyed by the admission generation,
//! so recovery invalidates standing tokens.
use crate::{
    admission::AdmissionStore,
    app_admission::{valid_name, AppClients},
    reverse::ReverseDb,
};
use anyhow::Result;
use axum::http::StatusCode;
use freebird_common::privacy_pass::{
    public_metadata::METADATA_TOKEN_TYPE, PresentedToken, TokenChallenge,
};
use freebird_crypto::public_metadata::MetadataPublicKey;
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// The scope prefix that names the app. The full scope is `standing:<app>`.
pub(crate) const STANDING_PREFIX: &[u8] = b"standing:";

pub(crate) fn scope_for(name: &str) -> String {
    format!("standing:{name}")
}

/// A standing spend, recorded before signing. `prune_at` is empty while the key is current.
pub(crate) struct StandingSpend {
    pub(crate) token_id: [u8; 32],
    pub(crate) key_id: [u8; 32],
    pub(crate) prune_at: Option<i64>,
}

/// The Issuer-side standing checks. It shares the reverse state, so spends and reverse rows
/// use one lock and one prune rule.
pub struct Standing {
    db: Arc<ReverseDb>,
    clients: Arc<AppClients>,
    admission: Arc<AdmissionStore>,
    issuer_name: String,
}

impl Standing {
    pub fn new(
        db: Arc<ReverseDb>,
        clients: Arc<AppClients>,
        admission: Arc<AdmissionStore>,
        issuer_name: impl Into<String>,
    ) -> Self {
        Self {
            db,
            clients,
            admission,
            issuer_name: issuer_name.into(),
        }
    }

    /// The standing challenge for `scope`: a type-0xDA7A challenge whose redemption context comes
    /// from the admission generation.
    fn challenge(&self, scope: &[u8]) -> Result<TokenChallenge> {
        let context = self.admission.standing_context(scope)?;
        Ok(TokenChallenge::new_typed(
            METADATA_TOKEN_TYPE,
            &self.issuer_name,
            &context,
            &self.issuer_name,
        )?)
    }

    /// The challenge for an active app, or `None` if the app is unknown or revoked.
    pub(crate) fn challenge_for_name(&self, name: &str) -> Result<Option<TokenChallenge>> {
        if !self.clients.is_active(name)? {
            return Ok(None);
        }
        let scope = scope_for(name);
        Ok(Some(self.challenge(scope.as_bytes())?))
    }

    /// Checks a presented standing token and returns its spend. Every failure is 403, and nothing
    /// is recorded: the caller records the spend only after the rest of the request is valid.
    pub(crate) fn authorize(
        &self,
        presented: &PresentedToken,
        now: u64,
    ) -> std::result::Result<StandingSpend, StatusCode> {
        let PresentedToken::Metadata(token, extensions) = presented else {
            return Err(StatusCode::FORBIDDEN);
        };
        let scope = extensions.freebird_scope().ok_or(StatusCode::FORBIDDEN)?;
        let name = scope
            .strip_prefix(STANDING_PREFIX)
            .and_then(|name| std::str::from_utf8(name).ok())
            .filter(|name| valid_name(name))
            .ok_or(StatusCode::FORBIDDEN)?;
        match self.clients.is_active(name) {
            Ok(true) => {}
            Ok(false) => return Err(StatusCode::FORBIDDEN),
            Err(_) => return Err(StatusCode::SERVICE_UNAVAILABLE),
        }
        let challenge = self
            .challenge(scope)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if challenge.digest() != token.challenge_digest {
            return Err(StatusCode::FORBIDDEN);
        }
        let snapshot = self.db.keys();
        let (_, record) = snapshot
            .records
            .iter()
            .find(|(kind, key)| *kind == METADATA_TOKEN_TYPE && key.key_id == token.token_key_id)
            .ok_or(StatusCode::FORBIDDEN)?;
        if record
            .activation_hour
            .is_none_or(|hour| hour.saturating_mul(3600) > now)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        // A current key has no successor, so the row waits until one appears. A superseded key
        // is accepted until its successor's start plus 24 hours, and then the window closes.
        let prune_at = match record.issuance_end {
            None => None,
            Some(successor) => {
                let end = successor
                    .checked_add(crate::reverse::STANDING_WINDOW)
                    .ok_or(StatusCode::FORBIDDEN)?;
                if now >= end {
                    return Err(StatusCode::FORBIDDEN);
                }
                Some(i64::try_from(end).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?)
            }
        };
        let public =
            MetadataPublicKey::from_spki(&record.spki).map_err(|_| StatusCode::FORBIDDEN)?;
        public
            .verify(
                &extensions.serialize(),
                &token.token_input(),
                &token.authenticator,
            )
            .map_err(|_| StatusCode::FORBIDDEN)?;
        Ok(StandingSpend {
            token_id: Sha256::digest(token.to_bytes()).into(),
            key_id: token.token_key_id,
            prune_at,
        })
    }

    /// Records a standing spend before signing. Returns `false` if the token was already spent.
    pub(crate) fn spend(&self, spend: &StandingSpend, now: u64) -> Result<bool> {
        self.db.spend_standing(spend, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::issuer::credit_support as credit;
    use crate::{
        app_admission::{self, AppClients},
        issuer::{self, Issuer},
        key_store::{CreditKeyStore, KeyStore, MetadataKeyStore},
        reverse::{self, Reverse, ReverseDb},
    };
    use axum::{
        body::{to_bytes, Body},
        http::{header, request::Parts, Request, StatusCode},
        response::Response,
    };
    use base64ct::{Base64Url, Encoding};
    use freebird_common::privacy_pass::{
        batch, build_authorization_header, build_metadata_authorization_header,
        extensions::Extensions,
        parse_presented_token,
        public_metadata::{
            metadata_token_input, ExtendedTokenRequest, MetadataToken, MetadataTokenRequest,
        },
        token_input, Token, TokenChallenge, TokenRequest,
    };
    use freebird_crypto::{
        privacy_pass::{PublicKey, SecretKey},
        public_metadata::MetadataSecretKey,
    };
    use std::path::Path;
    use tower::Service;

    const T0: u64 = 1_000;
    const H: u64 = 3600;
    const S: u64 = 10 * H;
    const DAY: u64 = 24 * H;
    const ISSUER: &str = "issuer.test";

    /// The fixture metadata keys. Tests never call `generate`, which is far too slow in debug.
    fn metadata_secret(second: bool) -> MetadataSecretKey {
        let der: &[u8] = if second {
            include_bytes!(
                "../../common/test-fixtures/privacy-pass/freebird-test-metadata-key-1.pk8"
            )
        } else {
            include_bytes!(
                "../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-test-key.pk8"
            )
        };
        MetadataSecretKey::from_pkcs8(der).unwrap()
    }

    /// Creates every store with the first metadata key active from `t0`, and with the second key
    /// scheduled at `second_at` if given. Returns the type-2 key and the apps' bearer keys.
    fn setup(dir: &Path, t0: u64, second_at: Option<u64>) -> (SecretKey, String, String) {
        let type2 = SecretKey::generate().unwrap();
        KeyStore::initialize_with_key_at(
            dir.join("keys.sqlite"),
            SecretKey::from_pkcs8(&type2.to_pkcs8().unwrap()).unwrap(),
            0,
        )
        .unwrap();
        AdmissionStore::initialize(dir.join("admission.sqlite"), dir.join("generation")).unwrap();
        app_admission::initialize(dir).unwrap();
        reverse::initialize(dir).unwrap();
        CreditKeyStore::initialize_at(dir.join("issuer-credit-keys.sqlite"), t0).unwrap();
        let metadata = dir.join("metadata.sqlite");
        MetadataKeyStore::initialize_with_key_at(&metadata, metadata_secret(false), t0).unwrap();
        if let Some(at) = second_at {
            let store = MetadataKeyStore::open(&metadata).unwrap();
            store.stage_key(t0, metadata_secret(true)).unwrap();
            store.schedule_activation(at, t0).unwrap();
        }
        let clients = AppClients::open(dir).unwrap();
        let alpha = clients.add("alpha", 10).unwrap().unwrap();
        let test = clients.add("test", 10).unwrap().unwrap();
        (type2, alpha, test)
    }

    struct Env {
        dir: tempfile::TempDir,
        type2: SecretKey,
        alpha: String,
        test: String,
        admission: Arc<AdmissionStore>,
        clients: Arc<AppClients>,
        issuer: Arc<Issuer>,
        reverse: Arc<Reverse>,
    }

    impl Env {
        /// Opens every store at `t`. With `standing` off, the Issuer has no standing checks.
        fn open(
            dir: tempfile::TempDir,
            type2: SecretKey,
            alpha: String,
            test: String,
            t: u64,
            standing: bool,
            credit: bool,
        ) -> Self {
            let admission = Arc::new(
                AdmissionStore::open(
                    dir.path().join("admission.sqlite"),
                    dir.path().join("generation"),
                )
                .unwrap(),
            );
            let clients = Arc::new(AppClients::open(dir.path()).unwrap());
            let issuer = Issuer::open(
                dir.path().join("keys.sqlite"),
                admission.clone(),
                ISSUER,
                "https://issuer.test/private-token/issue",
                t,
            )
            .unwrap()
            .with_metadata_keys(dir.path().join("metadata.sqlite"), t)
            .unwrap()
            .with_batch_size(3)
            // A lifetime cap is on, so the standing exception in `reverse_target` is exercised.
            .with_max_token_lifetime(2);
            let issuer = if credit {
                issuer
                    .with_credit(
                        dir.path().join("issuer-credit-keys.sqlite"),
                        t,
                        100,
                        30,
                        "origin.test",
                    )
                    .unwrap()
            } else {
                issuer
            };
            let db = Arc::new(ReverseDb::open(dir.path(), &issuer, t).unwrap());
            let issuer = if standing {
                issuer.with_standing(Standing::new(
                    db.clone(),
                    clients.clone(),
                    admission.clone(),
                    ISSUER,
                ))
            } else {
                issuer
            };
            let issuer = Arc::new(issuer);
            let reverse = Arc::new(Reverse::new(issuer.clone(), clients.clone(), 3, db).unwrap());
            Self {
                dir,
                type2,
                alpha,
                test,
                admission,
                clients,
                issuer,
                reverse,
            }
        }

        /// Drops every store so that the directory can change offline. Returns the directory and
        /// the keys that `open` needs.
        fn close(self) -> (tempfile::TempDir, SecretKey, String, String) {
            let Self {
                dir,
                type2,
                alpha,
                test,
                admission,
                clients,
                issuer,
                reverse,
            } = self;
            drop(reverse);
            drop(issuer);
            drop(clients);
            drop(admission);
            (dir, type2, alpha, test)
        }

        fn type2_public(&self) -> PublicKey {
            self.type2.public_key().unwrap()
        }
    }

    fn fixture(second_at: Option<u64>) -> Env {
        let dir = tempfile::tempdir().unwrap();
        let (type2, alpha, test) = setup(dir.path(), T0, second_at);
        Env::open(dir, type2, alpha, test, T0, true, false)
    }

    /// The standing challenge digest for `name`, computed from the admission generation.
    fn challenge_digest(env: &Env, name: &str) -> [u8; 32] {
        let scope = scope_for(name);
        let context = env.admission.standing_context(scope.as_bytes()).unwrap();
        TokenChallenge::new_typed(METADATA_TOKEN_TYPE, ISSUER, &context, ISSUER)
            .unwrap()
            .digest()
    }

    /// Mints a 0xDA7A token for `scope` with the given challenge digest and returns its header.
    fn metadata_header(
        secret: &MetadataSecretKey,
        nonce: u8,
        digest: [u8; 32],
        scope: &[u8],
    ) -> String {
        let extensions = Extensions::scope(scope).unwrap();
        let public = secret.public_key().unwrap();
        let mut token = MetadataToken {
            nonce: [nonce; 32],
            challenge_digest: digest,
            token_key_id: public.key_id(),
            authenticator: [0; 256],
        };
        let (blinded, state) = public
            .blind(&extensions.serialize(), &token.token_input())
            .unwrap();
        token.authenticator = public
            .finalize(
                state,
                &secret
                    .blind_sign(&extensions.serialize(), &blinded)
                    .unwrap(),
            )
            .unwrap();
        build_metadata_authorization_header(&token, &extensions)
    }

    /// The standing token for `name` that the app would hand out, minted with `secret`.
    fn standing_header(env: &Env, secret: &MetadataSecretKey, nonce: u8, name: &str) -> String {
        metadata_header(
            secret,
            nonce,
            challenge_digest(env, name),
            scope_for(name).as_bytes(),
        )
    }

    /// A type-2 blinded request for the Issuer's key, with the input it blinds.
    fn type2_request(
        public: &PublicKey,
    ) -> (
        TokenRequest,
        freebird_crypto::privacy_pass::BlindState,
        [u8; 98],
    ) {
        let input = token_input(&[3; 32], &[8; 32], &public.key_id());
        let (blinded_msg, state) = public.blind(&input).unwrap();
        (
            TokenRequest {
                blinded_msg,
                truncated_token_key_id: public.key_id()[31],
            },
            state,
            input,
        )
    }

    fn parts(authorization: Option<&str>, admission: Option<&str>, media: &str) -> Parts {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/private-token/issue")
            .header(header::CONTENT_TYPE, media);
        if let Some(value) = authorization {
            builder = builder.header(header::AUTHORIZATION, value);
        }
        if let Some(value) = admission {
            builder = builder.header("freebird-admission", value);
        }
        builder.body(()).unwrap().into_parts().0
    }

    async fn issue(
        env: &Env,
        authorization: Option<&str>,
        admission: Option<&str>,
        body: &[u8],
        now: u64,
    ) -> Response {
        let parts = parts(
            authorization,
            admission,
            "application/private-token-request",
        );
        env.issuer.issue_at(&parts, body, now).await
    }

    async fn bytes_of(response: Response) -> Vec<u8> {
        to_bytes(response.into_body(), 4096).await.unwrap().to_vec()
    }

    /// Reads one quoted parameter from a PrivateToken challenge header.
    fn param<'a>(header: &'a str, name: &str) -> &'a str {
        let prefix = format!("{name}=\"");
        let start = header.find(&prefix).unwrap() + prefix.len();
        let end = header[start..].find('"').unwrap() + start;
        &header[start..end]
    }

    #[tokio::test]
    async fn browser_cors_exposes_the_standing_challenge_to_the_configured_origin() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let env = fixture(None);
        let origin = "https://origin.test";
        let router = issuer::router_with(
            env.issuer.clone(),
            None,
            Some(crate::browser::BrowserOrigin::parse(origin).unwrap()),
        );
        let call = |from: &'static str| {
            let mut router = router.clone();
            let request = Request::builder()
                .method("GET")
                .uri("/freebird/standing/alpha")
                .header(header::ORIGIN, from)
                .body(Body::empty())
                .unwrap();
            async move { router.call(request).await.unwrap() }
        };
        let allowed = call(origin).await;
        assert_eq!(allowed.status(), axum::http::StatusCode::UNAUTHORIZED);
        assert!(allowed.headers().contains_key(header::WWW_AUTHENTICATE));
        assert_eq!(
            allowed.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            origin
        );
        assert_eq!(
            allowed.headers()[header::ACCESS_CONTROL_EXPOSE_HEADERS],
            "WWW-Authenticate"
        );
        let denied = call("https://other.test").await;
        assert!(!denied
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
        assert!(!denied
            .headers()
            .contains_key(header::ACCESS_CONTROL_EXPOSE_HEADERS));
    }

    #[tokio::test]
    async fn challenge_endpoint_advertises_the_standing_scope_and_refuses_bad_names() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let env = fixture(None);
        let router = issuer::router(env.issuer.clone());
        let get = |path: &str| {
            let mut router = router.clone();
            let request = Request::builder()
                .method("GET")
                .uri(path)
                .body(Body::empty())
                .unwrap();
            async move { router.call(request).await.unwrap() }
        };
        let response = get("/freebird/standing/alpha").await;
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let value = response.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(value.starts_with("PrivateToken challenge=\""), "{value}");
        assert!(value.ends_with(", max-age=3600"), "{value}");
        let challenge =
            TokenChallenge::parse(&Base64Url::decode_vec(param(&value, "challenge")).unwrap())
                .unwrap();
        assert_eq!(challenge.digest(), challenge_digest(&env, "alpha"));
        let extensions =
            Extensions::parse(&Base64Url::decode_vec(param(&value, "extensions")).unwrap())
                .unwrap();
        assert_eq!(extensions, Extensions::scope(b"standing:alpha").unwrap());
        let advertised = MetadataSecretKey::from_pkcs8(include_bytes!(
            "../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-test-key.pk8"
        ))
        .unwrap()
        .public_key()
        .unwrap();
        assert_eq!(
            Base64Url::decode_vec(param(&value, "token-key")).unwrap(),
            advertised.to_spki()
        );
        for path in [
            "/freebird/standing/beta",
            "/freebird/standing/Alpha",
            "/freebird/standing/a_b",
        ] {
            assert_eq!(
                get(path).await.status(),
                axum::http::StatusCode::NOT_FOUND,
                "{path}"
            );
        }
        env.clients.revoke("alpha").unwrap();
        assert_eq!(
            get("/freebird/standing/alpha").await.status(),
            axum::http::StatusCode::NOT_FOUND
        );
        let dir = tempfile::tempdir().unwrap();
        let (type2, alpha, test) = setup(dir.path(), T0, None);
        let off = Env::open(dir, type2, alpha, test, T0, false, false);
        let off_router = issuer::router(off.issuer.clone());
        let request = Request::builder()
            .method("GET")
            .uri("/freebird/standing/test")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            off_router.clone().call(request).await.unwrap().status(),
            axum::http::StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn reverse_issues_a_standing_token_from_a_type_two_redemption() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let env = fixture(None);
        let mint = |nonce: u8| {
            let public = env.type2_public();
            let mut token = Token {
                nonce: [nonce; 32],
                challenge_digest: [8; 32],
                token_key_id: public.key_id(),
                authenticator: [0; 256],
            };
            let (request, state) = public.blind(&token.token_input()).unwrap();
            token.authenticator = public
                .finalize(state, &env.type2.blind_sign(&request).unwrap())
                .unwrap();
            build_authorization_header(&token)
        };
        let redeemed = mint(1);
        let secret = metadata_secret(false);
        let public = secret.public_key().unwrap();
        let input = metadata_token_input(&[3; 32], &[8; 32], &public.key_id());
        let extensions = Extensions::scope(b"standing:alpha").unwrap();
        let (blinded_msg, state) = public.blind(&extensions.serialize(), &input).unwrap();
        let request = ExtendedTokenRequest {
            request: MetadataTokenRequest {
                truncated_token_key_id: public.key_id()[31],
                blinded_msg,
            },
            extensions: extensions.clone(),
        };
        let body = |authorization: &str, app_request: &ExtendedTokenRequest| {
            serde_json::to_vec(&serde_json::json!({
                "authorization": authorization,
                "request": Base64Url::encode_string(&app_request.to_bytes()),
            }))
            .unwrap()
        };
        let headers = |key: &str, body: &[u8]| {
            let mut headers = axum::http::HeaderMap::new();
            let proof = crate::app_admission::authorization(
                key,
                "POST",
                "/freebird/app/reverse",
                &axum::http::HeaderMap::new(),
                body,
                T0,
            )
            .unwrap();
            headers.insert(header::AUTHORIZATION, proof.parse().unwrap());
            headers
        };
        let first = body(&redeemed, &request);
        let response = env
            .reverse
            .issue_at(&headers(&env.alpha, &first), &first, T0)
            .await;
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let value: serde_json::Value = serde_json::from_slice(&bytes_of(response).await).unwrap();
        let signed = Base64Url::decode_vec(value["response"].as_str().unwrap()).unwrap();
        let signature = public
            .finalize(state, signed.as_slice().try_into().unwrap())
            .unwrap();
        public
            .verify(&extensions.serialize(), &input, &signature)
            .unwrap();
        // The app `test` may not ask for `alpha`'s standing scope.
        let mut other = request.clone();
        other.extensions = Extensions::scope(b"standing:alpha").unwrap();
        let second = body(&mint(2), &other);
        let response = env
            .reverse
            .issue_at(&headers(&env.test, &second), &second, T0)
            .await;
        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    /// The rows of `standing_spent`, read through a separate connection.
    fn standing_rows(env: &Env) -> Vec<(Vec<u8>, Option<i64>)> {
        let db = rusqlite::Connection::open(env.dir.path().join("reverse.sqlite")).unwrap();
        let mut statement = db
            .prepare("SELECT token_id, prune_at FROM standing_spent ORDER BY token_id")
            .unwrap();
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        rows
    }

    fn token_id(header: &str) -> Vec<u8> {
        match parse_presented_token(header).unwrap() {
            PresentedToken::Metadata(token, _) => Sha256::digest(token.to_bytes()).to_vec(),
            PresentedToken::Blind(_) => unreachable!(),
        }
    }

    fn refreshed_type2(public: &PublicKey) -> TokenRequest {
        type2_request(public).0
    }

    #[tokio::test]
    async fn standing_admission_buys_one_anonymous_credential_and_refuses_reuse() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let dir = tempfile::tempdir().unwrap();
        let (type2, alpha, test) = setup(dir.path(), T0, None);
        let env = Env::open(dir, type2, alpha, test, T0, true, true);
        let (challenge, key) = credit::challenge(&env.issuer, T0).await;
        let token = standing_header(&env, &metadata_secret(false), 4, "alpha");
        let c = credit::client(&challenge, &key);
        let body = c.body.clone();
        let response = env
            .issuer
            .issue_at(&credit::parts(Some(&token), None), &body, T0)
            .await;
        assert_eq!(
            credit::credential(response, c).await.balance().unwrap(),
            100
        );
        // The standing token is spent by that credential, so a second one is refused.
        let again = credit::client(&challenge, &key);
        let body = again.body.clone();
        assert_eq!(
            env.issuer
                .issue_at(&credit::parts(Some(&token), None), &body, T0)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        // Standing admission still charges no app cap.
        let alpha = env
            .clients
            .list(T0 as i64)
            .unwrap()
            .into_iter()
            .find(|row| row.name == "alpha")
            .unwrap();
        assert_eq!(alpha.issued, 0);
    }

    #[tokio::test]
    async fn standing_admission_buys_one_type_two_token_and_refuses_reuse() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let env = fixture(None);
        let public = env.type2_public();
        let token = standing_header(&env, &metadata_secret(false), 1, "alpha");
        let (request, state, input) = type2_request(&public);
        let response = issue(&env, Some(&token), None, &request.to_bytes(), T0).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/private-token-response"
        );
        let signed: [u8; 256] = bytes_of(response).await.try_into().unwrap();
        let signature = public.finalize(state, &signed).unwrap();
        public.verify(&input, &signature).unwrap();
        // A second use of the same standing token is refused, even with a new request.
        let again = refreshed_type2(&public);
        assert_eq!(
            issue(&env, Some(&token), None, &again.to_bytes(), T0)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        // Standing admission charges nothing: the app paid when it handed the token out.
        let alpha = env
            .clients
            .list(T0 as i64)
            .unwrap()
            .into_iter()
            .find(|row| row.name == "alpha")
            .unwrap();
        assert_eq!(alpha.issued, 0);
        assert_eq!(standing_rows(&env), vec![(token_id(&token), None)]);
    }

    #[tokio::test]
    async fn standing_admission_buys_a_batch_and_refuses_every_other_token() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let env = fixture(None);
        let public = env.type2_public();
        let secret = metadata_secret(false);
        let ballot = metadata_header(&secret, 2, challenge_digest(&env, "alpha"), b"ballot:1");
        let wrong_digest = metadata_header(&secret, 3, [9; 32], b"standing:alpha");
        let unknown_app = standing_header(&env, &secret, 4, "beta");
        let forged =
            match parse_presented_token(&standing_header(&env, &secret, 5, "alpha")).unwrap() {
                PresentedToken::Metadata(mut token, extensions) => {
                    token.authenticator[0] ^= 1;
                    build_metadata_authorization_header(&token, &extensions)
                }
                PresentedToken::Blind(_) => unreachable!(),
            };
        let (single, _, _) = type2_request(&public);
        let single_bytes = single.to_bytes();
        for refused in [&ballot, &wrong_digest, &unknown_app, &forged] {
            assert_eq!(
                issue(&env, Some(refused), None, &single_bytes, T0)
                    .await
                    .status(),
                StatusCode::FORBIDDEN
            );
        }
        // A scoped (0xDA7A) request is refused for a standing token, before anything is spent.
        let good = standing_header(&env, &secret, 6, "alpha");
        let extended = ExtendedTokenRequest {
            request: MetadataTokenRequest {
                truncated_token_key_id: secret.public_key().unwrap().key_id()[31],
                blinded_msg: [0; 256],
            },
            extensions: Extensions::scope(b"ballot:1").unwrap(),
        };
        assert_eq!(
            issue(&env, Some(&good), None, &extended.to_bytes(), T0)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert!(standing_rows(&env).is_empty());

        // A batch of three uses the same token, which is spent once.
        let blinded: Vec<_> = (0..3).map(|_| type2_request(&public)).collect();
        let requests: Vec<TokenRequest> = blinded
            .iter()
            .map(|(request, _, _)| request.clone())
            .collect();
        let batch_request = batch::generic_batch_request(&requests);
        let parts = parts(Some(&good), None, batch::REQUEST_MEDIA_TYPE);
        let response = env.issuer.issue_at(&parts, &batch_request, T0).await;
        assert_eq!(response.status(), StatusCode::OK);
        let responses = batch::parse_generic_batch_response(&bytes_of(response).await).unwrap();
        assert_eq!(responses.len(), 3);
        for ((_, state, input), response) in blinded.into_iter().zip(responses) {
            let signature = public
                .finalize(state, &response.unwrap().blind_sig)
                .unwrap();
            public.verify(&input, &signature).unwrap();
        }
        assert_eq!(
            issue(&env, Some(&good), None, &single_bytes, T0)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );

        // A request that carries an admission code takes the code path: the code is consumed and
        // the standing token is neither needed nor spent by that request.
        let fresh = standing_header(&env, &secret, 7, "alpha");
        let code = env.admission.provision(T0 as i64).unwrap();
        assert_eq!(
            issue(
                &env,
                Some(&fresh),
                Some(&code),
                &refreshed_type2(&public).to_bytes(),
                T0
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert!(
            !env.admission.consume(&code, T0 as i64).unwrap(),
            "the code path must consume the code"
        );
        assert_eq!(
            issue(
                &env,
                Some(&fresh),
                None,
                &refreshed_type2(&public).to_bytes(),
                T0
            )
            .await
            .status(),
            StatusCode::OK,
            "the standing token was not spent by the code path"
        );

        // Once the app is revoked, its standing tokens stop working.
        let revoked = standing_header(&env, &secret, 8, "alpha");
        env.clients.revoke("alpha").unwrap();
        assert_eq!(
            issue(&env, Some(&revoked), None, &single_bytes, T0)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn superseded_metadata_key_is_accepted_until_successor_plus_a_day() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let env = fixture(Some(S));
        let public = env.type2_public();
        let first = metadata_secret(false);
        let second = metadata_secret(true);
        let until = standing_header(&env, &first, 1, "alpha");
        let closed = standing_header(&env, &first, 2, "alpha");
        let current = standing_header(&env, &second, 3, "alpha");
        let body = refreshed_type2(&public).to_bytes();
        assert_eq!(
            issue(&env, Some(&until), None, &body, S + DAY - 1)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            issue(&env, Some(&closed), None, &body, S + DAY)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            issue(&env, Some(&current), None, &body, S + DAY)
                .await
                .status(),
            StatusCode::OK
        );
        // The successful request at S + DAY pruned the superseded key's spend, whose window closed.
        assert_eq!(standing_rows(&env), vec![(token_id(&current), None)]);
    }

    #[tokio::test]
    async fn a_successor_started_offline_fills_in_the_window_of_an_earlier_spend() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let env = fixture(None);
        let public = env.type2_public();
        let first = standing_header(&env, &metadata_secret(false), 1, "alpha");
        assert_eq!(
            issue(
                &env,
                Some(&first),
                None,
                &refreshed_type2(&public).to_bytes(),
                T0
            )
            .await
            .status(),
            StatusCode::OK
        );
        // While its key is current, the spend has no window yet.
        assert_eq!(standing_rows(&env), vec![(token_id(&first), None)]);
        let (dir, type2, alpha, test) = env.close();
        let store = MetadataKeyStore::open(dir.path().join("metadata.sqlite")).unwrap();
        store.stage_key(T0 + 1, metadata_secret(true)).unwrap();
        store.schedule_activation(S, T0 + 1).unwrap();
        drop(store);
        let env = Env::open(dir, type2, alpha, test, T0 + 1, true, false);
        // Startup fills the window from the successor: the spend stays until S + one day.
        assert_eq!(
            standing_rows(&env),
            vec![(token_id(&first), Some((S + DAY) as i64))]
        );
        assert_eq!(
            issue(
                &env,
                Some(&first),
                None,
                &refreshed_type2(&env.type2_public()).to_bytes(),
                S
            )
            .await
            .status(),
            StatusCode::FORBIDDEN,
            "a spent token stays refused until it is pruned"
        );
        let next = standing_header(&env, &metadata_secret(true), 2, "alpha");
        assert_eq!(
            issue(
                &env,
                Some(&next),
                None,
                &refreshed_type2(&env.type2_public()).to_bytes(),
                S + DAY
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(standing_rows(&env), vec![(token_id(&next), None)]);
    }

    #[tokio::test]
    async fn recovery_rotates_the_generation_and_invalidates_standing_tokens() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let env = fixture(None);
        let public = env.type2_public();
        let old_digest = challenge_digest(&env, "alpha");
        let token = standing_header(&env, &metadata_secret(false), 1, "alpha");
        env.admission.rotate_generation_for_restore().unwrap();
        assert_ne!(challenge_digest(&env, "alpha"), old_digest);
        assert_eq!(
            issue(
                &env,
                Some(&token),
                None,
                &refreshed_type2(&public).to_bytes(),
                T0
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn a_standing_token_never_gates_reverse_issuance() {
        let _guard = crate::SPAWN_LOCK.read().await;
        let env = fixture(None);
        let standing = standing_header(&env, &metadata_secret(false), 1, "alpha");
        let extensions = Extensions::scope(b"standing:alpha").unwrap();
        let public = metadata_secret(false).public_key().unwrap();
        let input = metadata_token_input(&[3; 32], &[8; 32], &public.key_id());
        let (blinded_msg, _) = public.blind(&extensions.serialize(), &input).unwrap();
        let request = ExtendedTokenRequest {
            request: MetadataTokenRequest {
                truncated_token_key_id: public.key_id()[31],
                blinded_msg,
            },
            extensions,
        };
        let body = serde_json::to_vec(&serde_json::json!({
            "authorization": standing,
            "request": Base64Url::encode_string(&request.to_bytes()),
        }))
        .unwrap();
        let mut headers = axum::http::HeaderMap::new();
        let proof = crate::app_admission::authorization(
            &env.alpha,
            "POST",
            "/freebird/app/reverse",
            &axum::http::HeaderMap::new(),
            &body,
            T0,
        )
        .unwrap();
        headers.insert(header::AUTHORIZATION, proof.parse().unwrap());
        assert_eq!(
            env.reverse.issue_at(&headers, &body, T0).await.status(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn standing_context_depends_on_scope_and_generation() {
        let dir = tempfile::tempdir().unwrap();
        AdmissionStore::initialize(dir.path().join("a.sqlite"), dir.path().join("g")).unwrap();
        let store =
            AdmissionStore::open(dir.path().join("a.sqlite"), dir.path().join("g")).unwrap();
        let alpha = store.standing_context(b"standing:alpha").unwrap();
        assert_eq!(alpha, store.standing_context(b"standing:alpha").unwrap());
        assert_ne!(alpha, store.standing_context(b"standing:beta").unwrap());
        assert!(store.standing_context(b"").is_err());
        store.rotate_generation_for_restore().unwrap();
        assert_ne!(alpha, store.standing_context(b"standing:alpha").unwrap());
    }
}
