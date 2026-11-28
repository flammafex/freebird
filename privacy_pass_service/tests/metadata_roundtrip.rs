use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    response::Response,
    Router,
};
use base64ct::{Base64Url, Encoding};
use freebird_common::privacy_pass::{
    extensions::Extensions,
    public_metadata::{
        ExtendedTokenRequest, MetadataToken, MetadataTokenRequest, METADATA_TOKEN_TYPE,
    },
    TokenChallenge,
};
use freebird_crypto::public_metadata::{MetadataPublicKey, MetadataSecretKey};
use freebird_privacy_pass_service::{
    admission::AdmissionStore,
    issuer::{self, Issuer},
    key_store::{KeyStore, MetadataKeyStore},
    origin::{self, Origin},
};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tower::Service;

async fn protected(router: &Router, scope: &str, authorization: Option<&str>) -> Response {
    let mut request = Request::builder()
        .uri("/private-token/protected")
        .header("Freebird-Scope", scope);
    if let Some(authorization) = authorization {
        request = request.header(header::AUTHORIZATION, authorization);
    }
    router
        .clone()
        .call(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn scoped_metadata_issuance_redemption_replay_and_other_scope() {
    let dir = tempfile::tempdir().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let keys = dir.path().join("issuer-keys.sqlite");
    let metadata_keys = dir.path().join("issuer-metadata-keys.sqlite");
    let db = dir.path().join("origin.sqlite");
    let context = dir.path().join("context");
    let admission_db = dir.path().join("admission.sqlite");
    let generation = dir.path().join("generation");
    KeyStore::initialize(&keys).unwrap();
    let genesis = KeyStore::open(&keys)
        .unwrap()
        .manifest(now)
        .unwrap()
        .keys
        .remove(0);
    let secret = MetadataSecretKey::from_pkcs8(include_bytes!(
        "../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-test-key.pk8"
    ))
    .unwrap();
    let public = secret.public_key().unwrap();
    MetadataKeyStore::initialize_with_key_at(&metadata_keys, secret, now).unwrap();
    Origin::initialize(&db, &context, &genesis.spki, genesis.key_id).unwrap();
    Origin::install_first_key(
        &db,
        METADATA_TOKEN_TYPE,
        public.to_spki(),
        public.key_id(),
        now / 3600 * 3600,
        now,
    )
    .unwrap();
    AdmissionStore::initialize(&admission_db, &generation).unwrap();
    let admission = Arc::new(AdmissionStore::open(&admission_db, &generation).unwrap());
    let issuer = Arc::new(
        Issuer::open(
            &keys,
            admission.clone(),
            "issuer.test",
            "https://issuer.test/private-token/issue",
            now,
        )
        .unwrap()
        .with_metadata_keys(&metadata_keys, now)
        .unwrap(),
    );
    let mut issuer = issuer::router(issuer);
    let origin = origin::router(Arc::new(
        Origin::open(&db, &context, "issuer.test", "origin.test")
            .unwrap()
            .with_public_metadata(true, now)
            .unwrap(),
    ));
    let challenge = protected(&origin, "ballot:1", None).await;
    assert_eq!(challenge.status(), StatusCode::UNAUTHORIZED);
    let field = challenge.headers()[header::WWW_AUTHENTICATE]
        .to_str()
        .unwrap();
    let parameter = |name: &str| {
        let prefix = format!("{name}=\"");
        let start = field.find(&prefix).unwrap() + prefix.len();
        let end = field[start..].find('"').unwrap() + start;
        Base64Url::decode_vec(&field[start..end]).unwrap()
    };
    let challenge = TokenChallenge::parse(&parameter("challenge")).unwrap();
    assert_eq!(
        &challenge.serialize()[..2],
        &METADATA_TOKEN_TYPE.to_be_bytes()
    );
    let advertised = MetadataPublicKey::from_spki(&parameter("token-key")).unwrap();
    assert_eq!(advertised.key_id(), public.key_id());
    let extensions = Extensions::parse(&parameter("extensions")).unwrap();
    assert_eq!(extensions, Extensions::scope(b"ballot:1").unwrap());
    let mut token = MetadataToken {
        nonce: [7; 32],
        challenge_digest: challenge.digest(),
        token_key_id: advertised.key_id(),
        authenticator: [0; 256],
    };
    let (blinded_msg, state) = advertised
        .blind(&extensions.serialize(), &token.token_input())
        .unwrap();
    let request = ExtendedTokenRequest {
        request: MetadataTokenRequest {
            truncated_token_key_id: advertised.key_id()[31],
            blinded_msg,
        },
        extensions: extensions.clone(),
    };
    let code = admission.provision_scoped(now as i64, b"ballot:1").unwrap();
    let response = issuer
        .call(
            Request::builder()
                .method("POST")
                .uri("/private-token/issue")
                .header(header::CONTENT_TYPE, "application/private-token-request")
                .header("Freebird-Admission", code)
                .body(Body::from(request.to_bytes()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response: [u8; 256] = to_bytes(response.into_body(), 256)
        .await
        .unwrap()
        .as_ref()
        .try_into()
        .unwrap();
    token.authenticator = advertised.finalize(state, &response).unwrap();
    advertised
        .verify(
            &extensions.serialize(),
            &token.token_input(),
            &token.authenticator,
        )
        .unwrap();
    let authorization = format!(
        "PrivateToken token=\"{}\", extensions=\"{}\"",
        Base64Url::encode_string(&token.to_bytes()),
        Base64Url::encode_string(&extensions.serialize())
    );
    assert_eq!(
        protected(&origin, "ballot:1", Some(&authorization))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        protected(&origin, "ballot:1", Some(&authorization))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        protected(&origin, "ballot:2", Some(&authorization))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}
