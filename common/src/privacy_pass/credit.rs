//! Wire structures for token type `0xE5AD`, anonymous credit tokens (ACT), from
//! draft-schlesinger-privacypass-act-01. This is an Internet-Draft and may change.
//!
//! The draft gives fixed sizes for each message under one parameter set. Freebird keeps the
//! CBOR payloads opaque here, because `freebird-crypto::credit` checks them. Variable-length
//! payloads take the rest of the message, and each has an upper bound so that a token still fits
//! in an `Authorization` header.
use super::{private_token_params, server_name, Error, Reader};
use base64ct::{Base64Url, Encoding};
use sha2::{Digest, Sha256};

pub const CREDIT_TOKEN_TYPE: u16 = 0xE5AD;
const TYPE_BYTES: [u8; 2] = CREDIT_TOKEN_TYPE.to_be_bytes();

/// The largest encoded token. Its base64url form, 6144 bytes, leaves room for the rest of an
/// `Authorization` header under nginx's 8 KiB per-line default.
pub const MAX_CREDIT_TOKEN_LEN: usize = 4608;
/// Upper bounds for the CBOR payloads of the issuance and refund messages. The measured sizes are
/// 141, 211 and 176 bytes.
pub const MAX_CREDIT_REQUEST_LEN: usize = 1024;
pub const MAX_CREDIT_RESPONSE_LEN: usize = 1024;
pub const MAX_CREDIT_REFUND_LEN: usize = 1024;

fn typed_prefix(bytes: &[u8]) -> Result<(), Error> {
    if bytes.get(..2) != Some(&TYPE_BYTES[..]) {
        return Err(Error);
    }
    Ok(())
}

/// The truncated issuer key ID is the least significant byte of `issuer_key_id`.
pub fn truncated_credit_key_id(issuer_key_id: &[u8; 32]) -> u8 {
    issuer_key_id[31]
}

/// `TokenChallenge` for type `0xE5AD`. It has the same fields as the type `0x0002` challenge, and
/// it adds `credential_context`, which is either empty or 32 bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditTokenChallenge {
    issuer_name: String,
    redemption_context: Vec<u8>,
    origin_info: String,
    credential_context: Vec<u8>,
}

impl CreditTokenChallenge {
    /// Builds a challenge. The issuer name is a single host name. The origin info is empty, one
    /// name, or a comma-separated list of names. Each context is empty or 32 bytes.
    pub fn new(
        issuer_name: &str,
        redemption_context: &[u8],
        origin_info: &str,
        credential_context: &[u8],
    ) -> Result<Self, Error> {
        Self::from_parts(
            issuer_name,
            redemption_context,
            origin_info,
            credential_context,
        )
    }

    fn from_parts(
        issuer: &str,
        redemption: &[u8],
        origins: &str,
        credential: &[u8],
    ) -> Result<Self, Error> {
        if !server_name(issuer)
            || issuer.len() > u16::MAX as usize
            || !matches!(redemption.len(), 0 | 32)
            || origins.len() > u16::MAX as usize
            || (!origins.is_empty() && !origins.split(',').all(server_name))
            || !matches!(credential.len(), 0 | 32)
        {
            return Err(Error);
        }
        Ok(Self {
            issuer_name: issuer.into(),
            redemption_context: redemption.into(),
            origin_info: origins.into(),
            credential_context: credential.into(),
        })
    }

    pub fn issuer_name(&self) -> &str {
        &self.issuer_name
    }

    pub fn redemption_context(&self) -> &[u8] {
        &self.redemption_context
    }

    pub fn origin_info(&self) -> &str {
        &self.origin_info
    }

    pub fn credential_context(&self) -> &[u8] {
        &self.credential_context
    }

    /// Parses the challenge and refuses trailing bytes, a different token type, or any field
    /// whose length or characters are not allowed.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        typed_prefix(bytes)?;
        let mut r = Reader(bytes);
        r.take(2)?;
        let n = r.u16()? as usize;
        let issuer = std::str::from_utf8(r.take(n)?).map_err(|_| Error)?;
        let n = r.take(1)?[0] as usize;
        let redemption = r.take(n)?;
        let n = r.u16()? as usize;
        let origins = std::str::from_utf8(r.take(n)?).map_err(|_| Error)?;
        let n = r.take(1)?[0] as usize;
        let credential = r.take(n)?;
        if !r.0.is_empty() {
            return Err(Error);
        }
        Self::from_parts(issuer, redemption, origins, credential)
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = TYPE_BYTES.to_vec();
        out.extend_from_slice(&(self.issuer_name.len() as u16).to_be_bytes());
        out.extend_from_slice(self.issuer_name.as_bytes());
        out.push(self.redemption_context.len() as u8);
        out.extend_from_slice(&self.redemption_context);
        out.extend_from_slice(&(self.origin_info.len() as u16).to_be_bytes());
        out.extend_from_slice(self.origin_info.as_bytes());
        out.push(self.credential_context.len() as u8);
        out.extend_from_slice(&self.credential_context);
        out
    }

    /// SHA-256 of the serialized challenge, which tokens carry as `challenge_digest`.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.serialize()).into()
    }
}

/// `TokenRequest` for type `0xE5AD`: the truncated issuer key ID and the encoded issuance request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditTokenRequest {
    pub truncated_issuer_key_id: u8,
    pub encoded_request: Vec<u8>,
}

impl CreditTokenRequest {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        typed_prefix(bytes)?;
        let (truncated, encoded) = bytes
            .get(2..)
            .and_then(|rest| rest.split_first())
            .ok_or(Error)?;
        if encoded.is_empty() || encoded.len() > MAX_CREDIT_REQUEST_LEN {
            return Err(Error);
        }
        Ok(Self {
            truncated_issuer_key_id: *truncated,
            encoded_request: encoded.to_vec(),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = TYPE_BYTES.to_vec();
        out.push(self.truncated_issuer_key_id);
        out.extend_from_slice(&self.encoded_request);
        out
    }
}

/// `TokenResponse` for type `0xE5AD`: the encoded issuance response, with no type prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditTokenResponse {
    pub encoded_response: Vec<u8>,
}

impl CreditTokenResponse {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > MAX_CREDIT_RESPONSE_LEN {
            return Err(Error);
        }
        Ok(Self {
            encoded_response: bytes.to_vec(),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.encoded_response.clone()
    }
}

/// `Token` for type `0xE5AD`: the challenge digest, the issuer key ID, and the encoded spend proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditToken {
    pub challenge_digest: [u8; 32],
    pub issuer_key_id: [u8; 32],
    pub encoded_spend_proof: Vec<u8>,
}

impl CreditToken {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        typed_prefix(bytes)?;
        if bytes.len() <= 2 + 32 + 32 || bytes.len() > MAX_CREDIT_TOKEN_LEN {
            return Err(Error);
        }
        Ok(Self {
            challenge_digest: bytes[2..34].try_into().map_err(|_| Error)?,
            issuer_key_id: bytes[34..66].try_into().map_err(|_| Error)?,
            encoded_spend_proof: bytes[66..].to_vec(),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = TYPE_BYTES.to_vec();
        out.extend_from_slice(&self.challenge_digest);
        out.extend_from_slice(&self.issuer_key_id);
        out.extend_from_slice(&self.encoded_spend_proof);
        out
    }
}

/// `Refund` for type `0xE5AD`: the encoded refund, with no type prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditRefund {
    pub encoded_refund: Vec<u8>,
}

impl CreditRefund {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > MAX_CREDIT_REFUND_LEN {
            return Err(Error);
        }
        Ok(Self {
            encoded_refund: bytes.to_vec(),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.encoded_refund.clone()
    }
}

/// Builds the `PrivateToken challenge` header for a type `0xE5AD` challenge. `token_key_bytes` is
/// the canonical public key, and `cost` is the number of credits to spend, as a JSON number.
pub fn build_credit_challenge_header(
    challenge: &CreditTokenChallenge,
    token_key_bytes: &[u8],
    cost: u64,
    max_age: u64,
) -> String {
    format!(
        "PrivateToken challenge=\"{}\", token-key=\"{}\", cost={}, max-age={}",
        Base64Url::encode_string(&challenge.serialize()),
        Base64Url::encode_string(token_key_bytes),
        cost,
        max_age
    )
}

/// Builds the `PrivateToken challenge` header that tells a client which credential to request. It
/// names no price, because the spend endpoint sets the cost of each request.
pub fn build_credit_issuance_challenge_header(
    challenge: &CreditTokenChallenge,
    token_key_bytes: &[u8],
) -> String {
    format!(
        "PrivateToken challenge=\"{}\", token-key=\"{}\"",
        Base64Url::encode_string(&challenge.serialize()),
        Base64Url::encode_string(token_key_bytes)
    )
}

/// Builds the `Authorization` value for a type `0xE5AD` token.
pub fn build_credit_authorization_header(token: &CreditToken) -> String {
    format!(
        "PrivateToken token=\"{}\"",
        Base64Url::encode_string(&token.to_bytes())
    )
}

/// Parses a type `0xE5AD` token from an `Authorization` header. Credit tokens do not bind
/// `extensions`, so a header that carries that parameter is refused.
pub fn parse_credit_authorization_header(header: &str) -> Result<CreditToken, Error> {
    let (token, extensions) = private_token_params(header)?;
    if !extensions.is_empty() {
        return Err(Error);
    }
    CreditToken::from_bytes(&token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const ORIGIN: &str = "origin.example";

    fn challenge() -> CreditTokenChallenge {
        CreditTokenChallenge::new("issuer.example", &[], ORIGIN, &[7; 32]).unwrap()
    }

    fn token() -> CreditToken {
        CreditToken {
            challenge_digest: [1; 32],
            issuer_key_id: [2; 32],
            encoded_spend_proof: vec![3; 100],
        }
    }

    #[test]
    fn challenges_use_the_draft_layout_and_round_trip() {
        let challenge = challenge();
        let bytes = challenge.serialize();
        assert_eq!(&bytes[..2], &[0xE5, 0xAD]);
        // issuer_name, then redemption_context (0 bytes), origin_info, then credential_context.
        assert_eq!(&bytes[2..4], &[0, 14]);
        assert_eq!(bytes[4 + 14], 0);
        assert_eq!(CreditTokenChallenge::parse(&bytes).unwrap(), challenge);
        assert_eq!(challenge.digest(), challenge.digest());
        let changed = CreditTokenChallenge::new("issuer.example", &[], ORIGIN, &[8; 32]).unwrap();
        assert_ne!(challenge.digest(), changed.digest());
    }

    #[test]
    fn challenges_refuse_bad_fields_and_trailing_bytes() {
        assert!(CreditTokenChallenge::new("issuer.example", &[1; 16], ORIGIN, &[]).is_err());
        assert!(CreditTokenChallenge::new("issuer.example", &[], ORIGIN, &[1; 16]).is_err());
        assert!(CreditTokenChallenge::new("", &[], ORIGIN, &[]).is_err());
        assert!(CreditTokenChallenge::new("issuer example", &[], ORIGIN, &[]).is_err());
        assert!(CreditTokenChallenge::new("issuer.example", &[], "a.example,", &[]).is_err());
        let bytes = challenge().serialize();
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(CreditTokenChallenge::parse(&trailing).is_err());
        assert!(CreditTokenChallenge::parse(&bytes[..bytes.len() - 1]).is_err());
        let mut type_2 = bytes.clone();
        type_2[..2].copy_from_slice(&[0, 2]);
        assert!(CreditTokenChallenge::parse(&type_2).is_err());
        // The credential_context length octet sits 33 bytes from the end. Claiming 16 bytes leaves
        // trailing bytes, which must be refused.
        let mut bad_length = bytes.clone();
        let index = bytes.len() - 33;
        bad_length[index] = 16;
        assert!(CreditTokenChallenge::parse(&bad_length).is_err());
    }

    #[test]
    fn requests_carry_the_truncated_key_id_and_the_rest_of_the_message() {
        let mut key_id = [0u8; 32];
        key_id[31] = 42;
        assert_eq!(truncated_credit_key_id(&key_id), 42);
        let request = CreditTokenRequest {
            truncated_issuer_key_id: 42,
            encoded_request: vec![9; 141],
        };
        let bytes = request.to_bytes();
        assert_eq!(&bytes[..3], &[0xE5, 0xAD, 42]);
        assert_eq!(CreditTokenRequest::from_bytes(&bytes).unwrap(), request);
        assert!(CreditTokenRequest::from_bytes(&bytes[..3]).is_err());
        assert!(CreditTokenRequest::from_bytes(&[0xE5, 0xAD]).is_err());
        let too_long = [&bytes[..], &vec![0; MAX_CREDIT_REQUEST_LEN]].concat();
        assert!(CreditTokenRequest::from_bytes(&too_long).is_err());
        assert!(CreditTokenRequest::from_bytes(&[0, 2, 42, 1]).is_err());
    }

    #[test]
    fn responses_and_refunds_are_bounded_payloads() {
        let response = CreditTokenResponse::from_bytes(&[5; 211]).unwrap();
        assert_eq!(response.to_bytes(), vec![5; 211]);
        assert!(CreditTokenResponse::from_bytes(&[]).is_err());
        assert!(CreditTokenResponse::from_bytes(&[0; MAX_CREDIT_RESPONSE_LEN + 1]).is_err());
        let refund = CreditRefund::from_bytes(&[6; 176]).unwrap();
        assert_eq!(refund.to_bytes(), vec![6; 176]);
        assert!(CreditRefund::from_bytes(&[]).is_err());
        assert!(CreditRefund::from_bytes(&[0; MAX_CREDIT_REFUND_LEN + 1]).is_err());
    }

    #[test]
    fn tokens_round_trip_and_refuse_bad_lengths_or_types() {
        let token = token();
        let bytes = token.to_bytes();
        assert_eq!(&bytes[..2], &[0xE5, 0xAD]);
        assert_eq!(CreditToken::from_bytes(&bytes).unwrap(), token);
        assert!(CreditToken::from_bytes(&bytes[..66]).is_err());
        let mut type_2 = bytes.clone();
        type_2[..2].copy_from_slice(&[0, 2]);
        assert!(CreditToken::from_bytes(&type_2).is_err());
        let too_long = [&bytes[..], &vec![0; MAX_CREDIT_TOKEN_LEN]].concat();
        assert!(CreditToken::from_bytes(&too_long).is_err());
        // The base64url form of the largest token fits in the 6 KiB budget.
        let largest = CreditToken {
            challenge_digest: [0; 32],
            issuer_key_id: [0; 32],
            encoded_spend_proof: vec![0; MAX_CREDIT_TOKEN_LEN - 66],
        };
        assert_eq!(Base64Url::encode_string(&largest.to_bytes()).len(), 6144);
        assert!(build_credit_authorization_header(&largest).len() < 6200);
    }

    #[test]
    fn headers_carry_the_cost_and_refuse_extensions_and_other_types() {
        let header = build_credit_challenge_header(&challenge(), &[0x58, 0x20], 30, 3600);
        assert!(header.starts_with("PrivateToken challenge=\""));
        assert!(header.ends_with(", cost=30, max-age=3600"));
        let issuance = build_credit_issuance_challenge_header(&challenge(), &[0x58, 0x20]);
        assert!(issuance.starts_with("PrivateToken challenge=\""));
        assert!(issuance.ends_with("\", token-key=\"WCA=\""));
        let auth = build_credit_authorization_header(&token());
        assert_eq!(parse_credit_authorization_header(&auth).unwrap(), token());
        assert!(
            parse_credit_authorization_header(&format!("{auth}, extensions=\"AAA=\"")).is_err()
        );
        // The shared presenter still refuses this type, so existing paths see no change.
        assert!(super::super::parse_presented_token(&auth).is_err());
        let blind = super::super::build_authorization_header(&super::super::Token {
            nonce: [0; 32],
            challenge_digest: [0; 32],
            token_key_id: [0; 32],
            authenticator: [0; 256],
        });
        assert!(parse_credit_authorization_header(&blind).is_err());
    }

    proptest! {
        #[test]
        fn parsing_arbitrary_bytes_never_panics(input in proptest::collection::vec(any::<u8>(), 0..=5000)) {
            if let Ok(challenge) = CreditTokenChallenge::parse(&input) {
                assert_eq!(challenge.serialize(), input);
            }
            let _ = CreditTokenRequest::from_bytes(&input);
            let _ = CreditTokenResponse::from_bytes(&input);
            let _ = CreditRefund::from_bytes(&input);
            if let Ok(token) = CreditToken::from_bytes(&input) {
                assert_eq!(token.to_bytes(), input);
            }
        }
    }
}
