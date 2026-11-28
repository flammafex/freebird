//! Generic batched issuance for type `0x0002`, as specified in
//! draft-ietf-privacypass-batched-tokens-10, Section 7. This is an experimental draft; the
//! revision is pinned in [`DRAFT`] and the wire format may change in a later revision.
//!
//! A request is a vector with a QUIC variable-length integer length prefix, holding one RFC
//! 9578 `TokenRequest` per entry (each begins with its own two-octet token type). A response is
//! a vector of optional entries in request order: `0x00` for a refused entry, or `0x01`
//! followed by the token type and that type's `TokenResponse`.
use super::{
    Error, TokenRequest, TokenResponse, TOKEN_REQUEST_LEN, TOKEN_RESPONSE_LEN, TOKEN_TYPE,
};

/// The draft revision whose wire format this module implements.
pub const DRAFT: &str = "draft-ietf-privacypass-batched-tokens-10";
pub const REQUEST_MEDIA_TYPE: &str = "application/private-token-generic-batch-request";
pub const RESPONSE_MEDIA_TYPE: &str = "application/private-token-generic-batch-response";

/// RFC 9578 type `0x0001` requests are 2 + 1 + 49 bytes.
const VOPRF_P384: (u16, usize) = (0x0001, 52);
/// Type `0x0005` (VOPRF ristretto255) requests are 2 + 1 + 32 bytes.
const VOPRF_RISTRETTO255: (u16, usize) = (0x0005, 35);

/// One entry of a generic batch request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GenericRequestEntry {
    /// A type `0x0002` request, which Freebird can issue.
    BlindRsa(Box<TokenRequest>),
    /// A request of another registered type whose length is known, which Freebird refuses.
    Unsupported { token_type: u16 },
}

/// Reads a QUIC variable-length integer (RFC 9000, Section 16). Non-minimal encodings are
/// accepted, as the draft requires.
pub fn read_varint(input: &mut &[u8]) -> Result<u64, Error> {
    let first = *input.first().ok_or(Error)?;
    let length = 1usize << (first >> 6);
    let bytes = input.get(..length).ok_or(Error)?;
    let value = bytes[1..]
        .iter()
        .fold(u64::from(first & 0x3f), |value, byte| {
            (value << 8) | u64::from(*byte)
        });
    *input = &input[length..];
    Ok(value)
}

/// Appends a minimal QUIC variable-length integer.
pub fn write_varint(value: u64, out: &mut Vec<u8>) {
    match value {
        0..=0x3f => out.push(value as u8),
        0x40..=0x3fff => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        0x4000..=0x3fff_ffff => out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Reads the vector's length prefix and requires it to cover exactly the rest of the input.
fn vector_body(bytes: &[u8]) -> Result<&[u8], Error> {
    let mut input = bytes;
    let length = read_varint(&mut input)?;
    if u64::try_from(input.len()).map_err(|_| Error)? != length {
        return Err(Error);
    }
    Ok(input)
}

/// Parses a generic batch request. An entry whose token type is not one of the known types
/// rejects the whole request, because its length cannot be determined.
pub fn parse_generic_batch_request(bytes: &[u8]) -> Result<Vec<GenericRequestEntry>, Error> {
    let mut input = vector_body(bytes)?;
    let mut entries = Vec::new();
    while !input.is_empty() {
        let token_type =
            u16::from_be_bytes(input.get(..2).ok_or(Error)?.try_into().map_err(|_| Error)?);
        let length = match token_type {
            TOKEN_TYPE => TOKEN_REQUEST_LEN,
            t if t == VOPRF_P384.0 => VOPRF_P384.1,
            t if t == VOPRF_RISTRETTO255.0 => VOPRF_RISTRETTO255.1,
            _ => return Err(Error),
        };
        let entry = input.get(..length).ok_or(Error)?;
        entries.push(if token_type == TOKEN_TYPE {
            GenericRequestEntry::BlindRsa(Box::new(TokenRequest::from_bytes(entry)?))
        } else {
            GenericRequestEntry::Unsupported { token_type }
        });
        input = &input[length..];
    }
    if entries.is_empty() {
        return Err(Error);
    }
    Ok(entries)
}

/// Encodes a generic batch request of type `0x0002` requests.
pub fn generic_batch_request(requests: &[TokenRequest]) -> Vec<u8> {
    let mut out = Vec::new();
    write_varint((requests.len() * TOKEN_REQUEST_LEN) as u64, &mut out);
    for request in requests {
        out.extend_from_slice(&request.to_bytes());
    }
    out
}

/// Encodes a generic batch response. `None` marks an entry that the Issuer refused.
pub fn generic_batch_response(responses: &[Option<TokenResponse>]) -> Vec<u8> {
    let mut body = Vec::new();
    for response in responses {
        match response {
            None => body.push(0),
            Some(response) => {
                body.push(1);
                body.extend_from_slice(&TOKEN_TYPE.to_be_bytes());
                body.extend_from_slice(&response.to_bytes());
            }
        }
    }
    let mut out = Vec::with_capacity(body.len() + 8);
    write_varint(body.len() as u64, &mut out);
    out.extend_from_slice(&body);
    out
}

/// Parses a generic batch response whose present entries are type `0x0002`. Returns one item
/// per entry, in request order, with `None` for refused entries.
pub fn parse_generic_batch_response(bytes: &[u8]) -> Result<Vec<Option<TokenResponse>>, Error> {
    let mut input = vector_body(bytes)?;
    let mut responses = Vec::new();
    while let Some((&present, rest)) = input.split_first() {
        input = rest;
        match present {
            0 => responses.push(None),
            1 => {
                let entry = input.get(..2 + TOKEN_RESPONSE_LEN).ok_or(Error)?;
                if entry[..2] != TOKEN_TYPE.to_be_bytes() {
                    return Err(Error);
                }
                responses.push(Some(TokenResponse::from_bytes(&entry[2..])?));
                input = &input[2 + TOKEN_RESPONSE_LEN..];
            }
            _ => return Err(Error),
        }
    }
    Ok(responses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::Value;

    fn fixtures() -> Value {
        serde_json::from_str(include_str!(
            "../../test-fixtures/privacy-pass/batched-tokens-10-a4.json"
        ))
        .unwrap()
    }

    fn bytes(value: &Value) -> Vec<u8> {
        hex::decode(value.as_str().unwrap()).unwrap()
    }

    #[test]
    fn draft_vectors_parse_and_type_2_vectors_round_trip() {
        let fixtures = fixtures();
        let vectors = fixtures["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 8);
        for vector in vectors {
            let request = bytes(&vector["token_request"]);
            let entries = parse_generic_batch_request(&request).unwrap();
            let types: Vec<String> = entries
                .iter()
                .map(|entry| match entry {
                    GenericRequestEntry::BlindRsa(_) => "0002".to_owned(),
                    GenericRequestEntry::Unsupported { token_type } => format!("{token_type:04x}"),
                })
                .collect();
            let expected: Vec<String> = vector["types"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t.as_str().unwrap().to_owned())
                .collect();
            assert_eq!(types, expected);
            if expected.iter().all(|t| t == "0002") {
                let requests: Vec<TokenRequest> = entries
                    .iter()
                    .map(|entry| match entry {
                        GenericRequestEntry::BlindRsa(request) => (**request).clone(),
                        _ => unreachable!(),
                    })
                    .collect();
                assert_eq!(generic_batch_request(&requests), request);
                let response = bytes(&vector["token_response"]);
                let parsed = parse_generic_batch_response(&response).unwrap();
                assert_eq!(parsed.len(), requests.len());
                assert!(parsed.iter().all(Option::is_some));
                assert_eq!(generic_batch_response(&parsed), response);
            } else {
                // A response that carries other token types is refused by the type-2 parser.
                assert!(parse_generic_batch_response(&bytes(&vector["token_response"])).is_err());
            }
        }
    }

    #[test]
    fn varints_follow_rfc_9000_and_accept_non_minimal_encodings() {
        for (value, encoded) in [
            (37u64, vec![0x25]),
            (15_293, vec![0x7b, 0xbd]),
            (494_878_333, vec![0x9d, 0x7f, 0x3e, 0x7d]),
            (
                151_288_809_941_952_652,
                vec![0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
            ),
        ] {
            let mut out = Vec::new();
            write_varint(value, &mut out);
            assert_eq!(out, encoded);
            assert_eq!(read_varint(&mut encoded.as_slice()).unwrap(), value);
        }
        // RFC 9000 example: 37 encoded in two bytes.
        assert_eq!(read_varint(&mut [0x40, 0x25].as_slice()).unwrap(), 37);
        assert!(read_varint(&mut [0x40].as_slice()).is_err());
        assert!(read_varint(&mut [].as_slice()).is_err());
    }

    #[test]
    fn malformed_requests_and_responses_are_refused() {
        let request = TokenRequest {
            truncated_token_key_id: 7,
            blinded_msg: [9; 256],
        };
        let good = generic_batch_request(&[request.clone(), request.clone()]);
        assert_eq!(parse_generic_batch_request(&good).unwrap().len(), 2);
        let mut long = good.clone();
        long.push(0);
        let mut unknown = good.clone();
        unknown[2..4].copy_from_slice(&0x0003u16.to_be_bytes());
        for bad in [
            vec![],
            vec![0x00],
            good[..good.len() - 1].to_vec(),
            long,
            unknown,
            // A length prefix that claims more than the input holds.
            vec![0x41, 0x04, 0x00, 0x02],
        ] {
            assert!(parse_generic_batch_request(&bad).is_err(), "{bad:?}");
        }
        let response = TokenResponse {
            blind_sig: [5; 256],
        };
        let good = generic_batch_response(&[Some(response.clone()), None]);
        assert_eq!(
            parse_generic_batch_response(&good).unwrap(),
            vec![Some(response), None]
        );
        let mut bad_presence = good.clone();
        bad_presence[2] = 2;
        let mut bad_type = good.clone();
        bad_type[4] = 1;
        for bad in [bad_presence, bad_type, good[..good.len() - 2].to_vec()] {
            assert!(parse_generic_batch_response(&bad).is_err());
        }
    }

    proptest! {
        #[test]
        fn parsing_arbitrary_bytes_never_panics(input in proptest::collection::vec(any::<u8>(), 0..=2048)) {
            let _ = parse_generic_batch_request(&input);
            let _ = parse_generic_batch_response(&input);
        }

        #[test]
        fn requests_and_responses_round_trip(count in 1usize..=8, key in any::<u8>(), refused in any::<u8>()) {
            let requests: Vec<TokenRequest> = (0..count)
                .map(|i| TokenRequest { truncated_token_key_id: key, blinded_msg: [i as u8; 256] })
                .collect();
            let encoded = generic_batch_request(&requests);
            let parsed: Vec<_> = parse_generic_batch_request(&encoded).unwrap();
            prop_assert_eq!(parsed.len(), count);
            let responses: Vec<Option<TokenResponse>> = (0..count)
                .map(|i| (refused & (1 << (i % 8)) == 0).then_some(TokenResponse { blind_sig: [i as u8; 256] }))
                .collect();
            prop_assert_eq!(parse_generic_batch_response(&generic_batch_response(&responses)).unwrap(), responses);
        }
    }
}
