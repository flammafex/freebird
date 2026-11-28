//! Checks Freebird's generic batch codec and blind RSA signer against the type `0x0002`
//! entries in draft-ietf-privacypass-batched-tokens-10, Appendix A.4. Blind RSA signing is
//! deterministic, so signing each blinded request with the published key must reproduce the
//! published response exactly. The published keys are for conformance tests only.
use base64ct::{Base64, Encoding};
use freebird_common::privacy_pass::{
    batch::{self, GenericRequestEntry},
    Token,
};
use freebird_crypto::privacy_pass::{PublicKey, SecretKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn fixtures() -> Value {
    serde_json::from_str(include_str!(
        "../../common/test-fixtures/privacy-pass/batched-tokens-10-a4.json"
    ))
    .unwrap()
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Decodes the hex of a PEM `PRIVATE KEY` block into PKCS#8 DER.
fn pkcs8(value: &Value) -> Vec<u8> {
    let pem = String::from_utf8(hex(value)).unwrap();
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    Base64::decode_vec(&body).unwrap()
}

#[test]
fn type_2_entries_reproduce_the_draft_responses_and_tokens() {
    let fixtures = fixtures();
    let mut checked = 0;
    for vector in fixtures["vectors"].as_array().unwrap() {
        let entries = batch::parse_generic_batch_request(&hex(&vector["token_request"])).unwrap();
        // Responses for other token types cannot be parsed by the type-2 decoder, so read the
        // type-2 response entries by position from the raw response vector.
        let response = hex(&vector["token_response"]);
        let signatures = type_2_signatures(&response, &vector["types"]);
        for ((entry, issuance), signature) in entries
            .iter()
            .zip(vector["issuance"].as_array().unwrap())
            .zip(signatures)
        {
            let GenericRequestEntry::BlindRsa(request) = entry else {
                continue;
            };
            let secret = SecretKey::from_pkcs8(&pkcs8(&issuance["skS"]))
                .expect("the draft's PKCS#8 key is accepted");
            let public = PublicKey::from_spki(&hex(&issuance["pkS"])).unwrap();
            assert_eq!(request.truncated_token_key_id, public.key_id()[31]);
            assert_eq!(
                secret.blind_sign(&request.blinded_msg).unwrap().to_vec(),
                signature.unwrap(),
                "vector {}",
                vector["vector"]
            );
            let token = Token::from_bytes(&hex(&issuance["token"])).unwrap();
            let challenge_digest: [u8; 32] =
                Sha256::digest(hex(&issuance["token_challenge"])).into();
            assert_eq!(token.challenge_digest, challenge_digest);
            assert_eq!(token.token_key_id, public.key_id());
            assert_eq!(token.nonce.to_vec(), hex(&issuance["nonce"]));
            public
                .verify(&token.token_input(), &token.authenticator)
                .unwrap();
            checked += 1;
        }
    }
    // Vectors 2, 4 (two), 5, 6, 7, and 8 (two) contain type-2 entries.
    assert_eq!(checked, 8);
}

/// Walks a generic batch response and returns, per entry, the 256-byte type-2 signature, or
/// `None` for other token types. Lengths for types 0x0001 and 0x0005 follow RFC 9578 and the
/// draft: 49 + 96 and 32 + 64 bytes.
fn type_2_signatures(response: &[u8], types: &Value) -> Vec<Option<Vec<u8>>> {
    let mut input = response;
    let length = batch::read_varint(&mut input).unwrap();
    assert_eq!(length as usize, input.len());
    let mut out = Vec::new();
    for token_type in types.as_array().unwrap() {
        assert_eq!(input[0], 1, "every draft entry is present");
        let found = u16::from_be_bytes([input[1], input[2]]);
        assert_eq!(format!("{found:04x}"), token_type.as_str().unwrap());
        let size = match found {
            0x0002 => 256,
            0x0001 => 49 + 96,
            0x0005 => 32 + 64,
            other => panic!("unexpected token type {other:#06x}"),
        };
        let body = &input[3..3 + size];
        out.push((found == 0x0002).then(|| body.to_vec()));
        input = &input[3 + size..];
    }
    assert!(input.is_empty());
    out
}
