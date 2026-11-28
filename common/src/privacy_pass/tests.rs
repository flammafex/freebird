use super::*;
use proptest::prelude::*;
use serde_json::Value;

fn field(v: &Value, name: &str) -> Vec<u8> {
    hex::decode(v[name].as_str().unwrap()).unwrap()
}
fn vectors(text: &str) -> Vec<Value> {
    serde_json::from_str::<Value>(text).unwrap()["vectors"]
        .as_array()
        .unwrap()
        .clone()
}

#[test]
fn rfc9577_inputs() {
    for v in vectors(include_str!(
        "../../test-fixtures/privacy-pass/rfc9577-a1.json"
    )) {
        let input = field(&v, "token_authenticator_input");
        if v["token_type"] == "0000" {
            assert!(Token::from_bytes(&input).is_err());
            assert!(TokenRequest::from_bytes(&input).is_err());
            assert!(TokenChallenge::parse(&input).is_err());
            continue;
        }
        let issuer = String::from_utf8(field(&v, "issuer_name")).unwrap();
        let origins = String::from_utf8(field(&v, "origin_info")).unwrap();
        let c = TokenChallenge::from_parts(
            TOKEN_TYPE,
            &issuer,
            &field(&v, "redemption_context"),
            &origins,
        )
        .unwrap();
        assert_eq!(TokenChallenge::parse(&c.serialize()).unwrap(), c);
        assert_eq!(
            token_input(
                &field(&v, "nonce").try_into().unwrap(),
                &c.digest(),
                &field(&v, "token_key_id").try_into().unwrap()
            )
            .as_slice(),
            input
        );
        if origins.is_empty() || origins.contains(',') {
            assert!(TokenChallenge::new(&issuer, &[], &origins).is_err());
        }
    }
}

#[test]
fn rfc9578_wire_bytes() {
    for v in vectors(include_str!(
        "../../test-fixtures/privacy-pass/rfc9578-a2.json"
    )) {
        let request = field(&v, "token_request");
        let response = field(&v, "token_response");
        let token = field(&v, "token");
        let challenge = field(&v, "token_challenge");
        let r = TokenRequest::from_bytes(&request).unwrap();
        let t = Token::from_bytes(&token).unwrap();
        let c = TokenChallenge::parse(&challenge).unwrap();
        assert_eq!(r.to_bytes().as_slice(), request);
        assert_eq!(
            TokenResponse::from_bytes(&response)
                .unwrap()
                .to_bytes()
                .as_slice(),
            response
        );
        assert_eq!(t.to_bytes().as_slice(), token);
        assert_eq!(t.token_input().as_slice(), &token[..98]);
        assert_eq!(c.serialize(), challenge);
        assert_eq!(c.digest(), t.challenge_digest);
        assert_eq!(token_key_id(&field(&v, "pkI")), t.token_key_id);
        assert_eq!(
            truncated_token_key_id(&t.token_key_id),
            r.truncated_token_key_id
        );
        for bytes in [&request, &response, &token, &challenge] {
            for end in 0..bytes.len() {
                let invalid = &bytes[..end];
                if std::ptr::eq(bytes, &request) {
                    assert!(TokenRequest::from_bytes(invalid).is_err());
                } else if std::ptr::eq(bytes, &response) {
                    assert!(TokenResponse::from_bytes(invalid).is_err());
                } else if std::ptr::eq(bytes, &token) {
                    assert!(Token::from_bytes(invalid).is_err());
                } else {
                    assert!(TokenChallenge::parse(invalid).is_err());
                }
            }
        }
        let mut extra = request.clone();
        extra.push(0);
        assert!(TokenRequest::from_bytes(&extra).is_err());
        let mut extra = response.clone();
        extra.push(0);
        assert!(TokenResponse::from_bytes(&extra).is_err());
        let mut extra = token.clone();
        extra.push(0);
        assert!(Token::from_bytes(&extra).is_err());
        let mut extra = challenge.clone();
        extra.push(0);
        assert!(TokenChallenge::parse(&extra).is_err());
        for typ in [[0, 0], [0, 1], [2, 0]] {
            let mut bad = token.clone();
            bad[..2].copy_from_slice(&typ);
            assert!(Token::from_bytes(&bad).is_err());
            let mut bad = request.clone();
            bad[..2].copy_from_slice(&typ);
            assert!(TokenRequest::from_bytes(&bad).is_err());
        }
    }
}

#[test]
fn challenge_rejects_bad_names_contexts_and_lengths() {
    for name in [
        "",
        "user@issuer.example",
        "https://issuer.example",
        "a\r\nb",
        "é",
        "a b",
        "a,b",
    ] {
        assert!(TokenChallenge::new(name, &[], "origin.example").is_err());
        assert!(TokenChallenge::new("issuer.example", &[], name).is_err());
    }
    for n in [1, 31, 33, 255, 256] {
        assert!(TokenChallenge::new("issuer.example", &vec![0; n], "origin.example").is_err());
    }
    let c = TokenChallenge::new("issuer.example", &[], "origin.example").unwrap();
    let mut bad = c.serialize();
    bad[2..4].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(TokenChallenge::parse(&bad).is_err());
    let mut bad = c.serialize();
    bad[18] = 1;
    assert!(TokenChallenge::parse(&bad).is_err());
}

#[test]
fn http_headers() {
    let t = Token {
        nonce: [1; 32],
        challenge_digest: [2; 32],
        token_key_id: [3; 32],
        authenticator: [4; 256],
    };
    let h = build_authorization_header(&t);
    assert_eq!(parse_authorization_header(&h).unwrap(), t);
    let value = Base64Url::encode_string(&t.to_bytes());
    assert_eq!(
        parse_authorization_header(&format!(
            "pRiVaTeToKeN extra=\"a,b\\\"c\", ToKeN=\"{value}\", ignored=yes"
        ))
        .unwrap(),
        t
    );
    // Use challenge values to test padding because full token lengths are multiples of three bytes.
    let c = TokenChallenge::new("issuer.example", &[], "origin.example").unwrap();
    assert_eq!(
        build_challenge_header(&c, &[0], 42),
        format!(
            "PrivateToken challenge=\"{}\", token-key=\"AA==\", max-age=42",
            Base64Url::encode_string(&c.serialize())
        )
    );
    for h in [
        format!("PrivateToken token=\"{value}\", TOKEN=\"{value}\""),
        format!("PrivateToken token=\"{value}"),
        format!("PrivateToken token=\"{value}\"junk"),
        format!("PrivateToken token=\"{value}\","),
        format!("PrivateToken token=\"{value}\"\r\nX: y"),
        format!("Basic token=\"{value}\""),
        "PrivateToken token=\"AA==\"".into(),
        "PrivateToken token=\"%%%\"".into(),
        "PrivateToken unknown=yes".into(),
        format!("PrivateToken token=\"{value}=\""),
    ] {
        assert!(parse_authorization_header(&h).is_err(), "{h}");
    }
}

// Mix arbitrary inputs with inputs of the right size and type to test successful decoding.
fn wire_bytes(length: usize) -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        4 => proptest::collection::vec(any::<u8>(), 0..=4096),
        2 => proptest::collection::vec(any::<u8>(), length - 1..=length + 1),
        2 => proptest::collection::vec(any::<u8>(), length).prop_map(|mut bytes| {
            bytes[..2].copy_from_slice(&TOKEN_TYPE.to_be_bytes());
            bytes
        }),
    ]
}

fn challenge_bytes() -> impl Strategy<Value = Vec<u8>> {
    let structured = (
        "[a-zA-Z0-9.-]{1,64}(:[0-9]{1,5})?",
        prop_oneof![
            Just(Vec::new()),
            any::<[u8; 32]>().prop_map(|bytes| bytes.to_vec()),
        ],
        proptest::collection::vec("[a-zA-Z0-9.-]{1,64}", 0..=3),
    )
        .prop_map(|(issuer, context, origins)| {
            TokenChallenge::from_parts(TOKEN_TYPE, &issuer, &context, &origins.join(","))
                .unwrap()
                .serialize()
        });
    prop_oneof![proptest::collection::vec(any::<u8>(), 0..=4096), structured,]
}

fn authorization_bytes() -> impl Strategy<Value = Vec<u8>> {
    let structured = (
        proptest::collection::vec(any::<u8>(), TOKEN_LEN - 2),
        0..4u8,
    )
        .prop_map(|(body, variant)| {
            let mut bytes = TOKEN_TYPE.to_be_bytes().to_vec();
            bytes.extend_from_slice(&body);
            let token = Token::from_bytes(&bytes).unwrap();
            let value = Base64Url::encode_string(&bytes);
            match variant {
                0 => build_authorization_header(&token),
                1 => format!("pRiVaTeToKeN\tToKeN = \"{value}\""),
                2 => format!("PrivateToken extra=\"a,b\\\"c\", token=\"{value}\", ignored=yes"),
                _ => format!("PrivateToken token={value}"),
            }
            .into_bytes()
        });
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..=4096),
        any::<String>().prop_map(String::into_bytes),
        structured,
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn arbitrary_token_request_round_trip(bytes in wire_bytes(TOKEN_REQUEST_LEN)) {
        let decoded = TokenRequest::from_bytes(&bytes);
        prop_assert_eq!(
            decoded.is_ok(),
            bytes.len() == TOKEN_REQUEST_LEN && bytes.starts_with(&TOKEN_TYPE.to_be_bytes())
        );
        if let Ok(request) = decoded {
            let encoded = request.to_bytes();
            prop_assert_eq!(encoded.as_slice(), bytes.as_slice());
        }
    }

    #[test]
    fn arbitrary_token_response_round_trip(bytes in wire_bytes(TOKEN_RESPONSE_LEN)) {
        let decoded = TokenResponse::from_bytes(&bytes);
        prop_assert_eq!(decoded.is_ok(), bytes.len() == TOKEN_RESPONSE_LEN);
        if let Ok(response) = decoded {
            let encoded = response.to_bytes();
            prop_assert_eq!(encoded.as_slice(), bytes.as_slice());
        }
    }

    #[test]
    fn arbitrary_token_round_trip(bytes in wire_bytes(TOKEN_LEN)) {
        let decoded = Token::from_bytes(&bytes);
        prop_assert_eq!(
            decoded.is_ok(),
            bytes.len() == TOKEN_LEN && bytes.starts_with(&TOKEN_TYPE.to_be_bytes())
        );
        if let Ok(token) = decoded {
            let encoded = token.to_bytes();
            prop_assert_eq!(encoded.as_slice(), bytes.as_slice());
        }
    }

    #[test]
    fn arbitrary_challenge_round_trip(bytes in challenge_bytes()) {
        if let Ok(challenge) = TokenChallenge::parse(&bytes) {
            let encoded = challenge.serialize();
            prop_assert_eq!(encoded.as_slice(), bytes.as_slice());
            let digest = challenge.digest();
            prop_assert_eq!(digest, challenge.digest());
            let reparsed = TokenChallenge::parse(&bytes).unwrap();
            prop_assert_eq!(digest, reparsed.digest());
            prop_assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&bytes)));
        }
    }

    #[test]
    fn arbitrary_authorization_header_round_trip(bytes in authorization_bytes()) {
        // Test only valid UTF-8 because the header parser accepts strings.
        if let Ok(header) = std::str::from_utf8(&bytes) {
            if let Ok(token) = parse_authorization_header(header) {
                let canonical = build_authorization_header(&token);
                prop_assert_eq!(parse_authorization_header(&canonical).unwrap(), token);
            }
        }
    }
}

mod public_metadata_headers {
    use super::super::{
        build_authorization_header, build_challenge_header_with_extensions,
        build_metadata_authorization_header, extensions::Extensions, parse_authorization_header,
        parse_presented_token, public_metadata::MetadataToken, PresentedToken, Token,
        TokenChallenge, TOKEN_TYPE,
    };
    use base64ct::{Base64Url, Encoding};

    fn metadata_token() -> MetadataToken {
        MetadataToken {
            nonce: [1; 32],
            challenge_digest: [2; 32],
            token_key_id: [3; 32],
            authenticator: [4; 256],
        }
    }

    fn blind_token() -> Token {
        Token {
            nonce: [1; 32],
            challenge_digest: [2; 32],
            token_key_id: [3; 32],
            authenticator: [4; 256],
        }
    }

    #[test]
    fn challenges_carry_their_token_type() {
        let challenge =
            TokenChallenge::new_typed(0xDA7A, "issuer.test", &[9; 32], "origin.test").unwrap();
        let bytes = challenge.serialize();
        assert_eq!(&bytes[..2], &[0xDA, 0x7A]);
        let parsed = TokenChallenge::parse(&bytes).unwrap();
        assert_eq!(parsed.token_type(), 0xDA7A);
        assert_eq!(parsed, challenge);
        assert_ne!(
            parsed.digest(),
            TokenChallenge::new("issuer.test", &[9; 32], "origin.test")
                .unwrap()
                .digest()
        );
        assert_eq!(
            TokenChallenge::new("issuer.test", &[], "origin.test")
                .unwrap()
                .token_type(),
            TOKEN_TYPE
        );
        assert!(TokenChallenge::new_typed(0x0001, "issuer.test", &[], "origin.test").is_err());
        let mut other = bytes.clone();
        other[..2].copy_from_slice(&[0, 3]);
        assert!(TokenChallenge::parse(&other).is_err());
    }

    #[test]
    fn presented_tokens_pair_type_0xda7a_with_extensions() {
        let extensions = Extensions::scope(b"ballot:1").unwrap();
        let header = build_metadata_authorization_header(&metadata_token(), &extensions);
        assert_eq!(
            parse_presented_token(&header).unwrap(),
            PresentedToken::Metadata(metadata_token(), extensions.clone())
        );
        let blind = build_authorization_header(&blind_token());
        assert_eq!(
            parse_presented_token(&blind).unwrap(),
            PresentedToken::Blind(blind_token())
        );
        let encoded_extensions = Base64Url::encode_string(&extensions.serialize());
        let encoded_metadata = Base64Url::encode_string(&metadata_token().to_bytes());
        for bad in [
            // A type-2 token with extensions, and a type-0xDA7A token without them.
            format!("{blind}, extensions=\"{encoded_extensions}\""),
            format!("PrivateToken token=\"{encoded_metadata}\""),
            // Repeated or non-canonical extensions.
            format!("{header}, extensions=\"{encoded_extensions}\""),
            format!(
                "PrivateToken token=\"{encoded_metadata}\", extensions=\"{}\"",
                encoded_extensions.trim_end_matches('=')
            ),
            // Extensions that do not parse.
            format!("PrivateToken token=\"{encoded_metadata}\", extensions=\"AAEA\""),
        ] {
            assert!(parse_presented_token(&bad).is_err(), "{bad}");
        }
        // The type-2 parser still skips `extensions` like any other parameter, as before.
        for skipped in [encoded_extensions.as_str(), "not base64", "AAEA"] {
            assert_eq!(
                parse_authorization_header(&format!("{blind}, extensions=\"{skipped}\"")).unwrap(),
                blind_token()
            );
        }
        assert!(parse_authorization_header(&header).is_err());
    }

    #[test]
    fn challenges_can_suggest_extensions() {
        let challenge =
            TokenChallenge::new_typed(0xDA7A, "issuer.test", &[9; 32], "origin.test").unwrap();
        let extensions = Extensions::scope(b"pool:7").unwrap();
        let header = build_challenge_header_with_extensions(&challenge, b"spki", &extensions, 60);
        assert!(header.starts_with("PrivateToken challenge=\""));
        assert!(header.contains(&format!(
            "extensions=\"{}\"",
            Base64Url::encode_string(&extensions.serialize())
        )));
        assert!(header.ends_with(", max-age=60"));
    }
}
