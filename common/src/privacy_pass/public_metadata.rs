//! Wire structures for token type `0xDA7A`, partially blind RSA with public metadata, from
//! draft-ietf-privacypass-public-metadata-issuance-03, Section 6. This is an expired
//! Internet-Draft, so the format may change.
//!
//! A request is an RFC 9578-style `TokenRequest` of type `0xDA7A` followed by the `Extensions`
//! that the Client wants bound into the token. The token has the same layout as type `0x0002`
//! with type `0xDA7A`, and it is presented with its `Extensions` in the `extensions`
//! authentication parameter.
use super::{extensions::Extensions, Error, TOKEN_INPUT_LEN, TOKEN_LEN, TOKEN_REQUEST_LEN};

pub const METADATA_TOKEN_TYPE: u16 = 0xDA7A;
const TYPE_BYTES: [u8; 2] = METADATA_TOKEN_TYPE.to_be_bytes();

fn typed(bytes: &[u8], len: usize) -> Result<(), Error> {
    if bytes.len() != len || bytes[..2] != TYPE_BYTES {
        return Err(Error);
    }
    Ok(())
}

/// Builds the 98-byte message that partially blind RSA signs for a type `0xDA7A` token.
pub fn metadata_token_input(
    nonce: &[u8; 32],
    challenge_digest: &[u8; 32],
    token_key_id: &[u8; 32],
) -> [u8; TOKEN_INPUT_LEN] {
    let mut out = [0; TOKEN_INPUT_LEN];
    out[..2].copy_from_slice(&TYPE_BYTES);
    out[2..34].copy_from_slice(nonce);
    out[34..66].copy_from_slice(challenge_digest);
    out[66..].copy_from_slice(token_key_id);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetadataTokenRequest {
    pub truncated_token_key_id: u8,
    pub blinded_msg: [u8; 256],
}

impl MetadataTokenRequest {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        typed(bytes, TOKEN_REQUEST_LEN)?;
        Ok(Self {
            truncated_token_key_id: bytes[2],
            blinded_msg: bytes[3..].try_into().map_err(|_| Error)?,
        })
    }

    pub fn to_bytes(&self) -> [u8; TOKEN_REQUEST_LEN] {
        let mut out = [0; TOKEN_REQUEST_LEN];
        out[..2].copy_from_slice(&TYPE_BYTES);
        out[2] = self.truncated_token_key_id;
        out[3..].copy_from_slice(&self.blinded_msg);
        out
    }
}

/// `ExtendedTokenRequest`: the request and the `Extensions` the Client asks to bind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedTokenRequest {
    pub request: MetadataTokenRequest,
    pub extensions: Extensions,
}

impl ExtendedTokenRequest {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let request =
            MetadataTokenRequest::from_bytes(bytes.get(..TOKEN_REQUEST_LEN).ok_or(Error)?)?;
        let extensions = Extensions::parse(&bytes[TOKEN_REQUEST_LEN..])?;
        Ok(Self {
            request,
            extensions,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.request.to_bytes().to_vec();
        out.extend_from_slice(&self.extensions.serialize());
        out
    }
}

/// A type `0xDA7A` token: `token_type || nonce || challenge_digest || token_key_id || authenticator`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetadataToken {
    pub nonce: [u8; 32],
    pub challenge_digest: [u8; 32],
    pub token_key_id: [u8; 32],
    pub authenticator: [u8; 256],
}

impl MetadataToken {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        typed(bytes, TOKEN_LEN)?;
        Ok(Self {
            nonce: bytes[2..34].try_into().map_err(|_| Error)?,
            challenge_digest: bytes[34..66].try_into().map_err(|_| Error)?,
            token_key_id: bytes[66..98].try_into().map_err(|_| Error)?,
            authenticator: bytes[98..].try_into().map_err(|_| Error)?,
        })
    }

    pub fn token_input(&self) -> [u8; TOKEN_INPUT_LEN] {
        metadata_token_input(&self.nonce, &self.challenge_digest, &self.token_key_id)
    }

    pub fn to_bytes(&self) -> [u8; TOKEN_LEN] {
        let mut out = [0; TOKEN_LEN];
        out[..98].copy_from_slice(&self.token_input());
        out[98..].copy_from_slice(&self.authenticator);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn token() -> MetadataToken {
        MetadataToken {
            nonce: [1; 32],
            challenge_digest: [2; 32],
            token_key_id: [3; 32],
            authenticator: [4; 256],
        }
    }

    #[test]
    fn requests_and_tokens_round_trip_with_type_0xda7a() {
        let request = ExtendedTokenRequest {
            request: MetadataTokenRequest {
                truncated_token_key_id: 9,
                blinded_msg: [5; 256],
            },
            extensions: Extensions::scope(b"ballot:1").unwrap(),
        };
        let bytes = request.to_bytes();
        assert_eq!(&bytes[..3], &[0xDA, 0x7A, 9]);
        assert_eq!(ExtendedTokenRequest::from_bytes(&bytes).unwrap(), request);
        let token = token();
        let bytes = token.to_bytes();
        assert_eq!(&bytes[..2], &[0xDA, 0x7A]);
        assert_eq!(MetadataToken::from_bytes(&bytes).unwrap(), token);
        assert_eq!(&token.token_input()[..2], &[0xDA, 0x7A]);
    }

    #[test]
    fn other_types_lengths_and_missing_extensions_are_refused() {
        let mut type_2 = token().to_bytes();
        type_2[..2].copy_from_slice(&[0, 2]);
        assert!(MetadataToken::from_bytes(&type_2).is_err());
        assert!(MetadataToken::from_bytes(&token().to_bytes()[..353]).is_err());
        let request = MetadataTokenRequest {
            truncated_token_key_id: 1,
            blinded_msg: [0; 256],
        }
        .to_bytes();
        // A request without its extensions list, or with a broken one, is refused.
        assert!(ExtendedTokenRequest::from_bytes(&request).is_err());
        assert!(ExtendedTokenRequest::from_bytes(&[&request[..], &[0, 5, 0]].concat()).is_err());
        assert!(ExtendedTokenRequest::from_bytes(&[&request[..], &[0, 0]].concat()).is_ok());
    }

    proptest! {
        #[test]
        fn parsing_arbitrary_bytes_never_panics(input in proptest::collection::vec(any::<u8>(), 0..=700)) {
            let _ = ExtendedTokenRequest::from_bytes(&input);
            let _ = MetadataToken::from_bytes(&input);
        }
    }
}
