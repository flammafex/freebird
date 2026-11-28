//! Checks Freebird's type `0xDA7A` codecs and partially blind RSA adapter against an exchange
//! recorded with `@cloudflare/privacypass-ts` 0.9.0 (`interop/ts/public-metadata.mjs`), using the
//! published CFRG test key. Blind signing is deterministic, so signing the recorded request must
//! reproduce the recorded response exactly. The test key is for conformance tests only.
use freebird_common::privacy_pass::{
    build_metadata_authorization_header,
    extensions::{Extensions, FREEBIRD_SCOPE},
    parse_presented_token,
    public_metadata::{ExtendedTokenRequest, MetadataToken},
    PresentedToken, TokenChallenge,
};
use freebird_crypto::public_metadata::{MetadataPublicKey, MetadataSecretKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

const TEST_KEY: &[u8] =
    include_bytes!("../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-test-key.pk8");

fn exchange() -> Value {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../common/test-fixtures/privacy-pass/public-metadata-03-privacypass-ts.json"
    ))
    .unwrap();
    assert_eq!(fixture["extension_type"], u64::from(FREEBIRD_SCOPE));
    fixture["exchange"].clone()
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn privacypass_ts_exchange_parses_signs_and_verifies() {
    let x = exchange();
    let secret = MetadataSecretKey::from_pkcs8(TEST_KEY).unwrap();
    let public = secret.public_key().unwrap();
    assert_eq!(public.to_spki(), hex(&x["token_key"]));
    let key = MetadataPublicKey::from_spki(&hex(&x["token_key"])).unwrap();
    let scope = x["scope"].as_str().unwrap().as_bytes();

    let challenge = TokenChallenge::parse(&hex(&x["token_challenge"])).unwrap();
    assert_eq!(challenge.token_type(), 0xDA7A);
    let extensions = Extensions::scope(scope).unwrap();
    assert_eq!(extensions.serialize(), hex(&x["extensions"]));

    // The request carries the scope, and signing it reproduces the recorded response.
    let bytes = hex(&x["extended_token_request"]);
    let request = ExtendedTokenRequest::from_bytes(&bytes).unwrap();
    assert_eq!(request.to_bytes(), bytes);
    assert_eq!(request.extensions.freebird_scope(), Some(scope));
    assert_eq!(request.request.truncated_token_key_id, key.key_id()[31]);
    let response = secret
        .blind_sign(
            &request.extensions.serialize(),
            &request.request.blinded_msg,
        )
        .unwrap();
    assert_eq!(response.to_vec(), hex(&x["token_response"]));

    // The token binds the challenge and key, and verifies only for its own scope.
    let token = MetadataToken::from_bytes(&hex(&x["token"])).unwrap();
    assert_eq!(
        token.challenge_digest,
        <[u8; 32]>::from(Sha256::digest(challenge.serialize()))
    );
    assert_eq!(token.token_key_id, key.key_id());
    let metadata = extensions.serialize();
    key.verify(&metadata, &token.token_input(), &token.authenticator)
        .unwrap();
    let other = Extensions::scope(b"ballot:43").unwrap().serialize();
    assert!(key
        .verify(&other, &token.token_input(), &token.authenticator)
        .is_err());

    // The token and its extensions survive the Authorization header.
    let header = build_metadata_authorization_header(&token, &extensions);
    assert_eq!(
        parse_presented_token(&header).unwrap(),
        PresentedToken::Metadata(token, extensions)
    );
}
