//! This experimental adapter provides partially blind RSA for Privacy Pass token type `0xDA7A`,
//! which binds public metadata into each token.
//!
//! It follows draft-irtf-cfrg-partially-blind-rsa-02 (RSAPBSSA-SHA384-PSS-Deterministic, with a
//! 48-byte salt) and draft-ietf-privacypass-public-metadata-issuance-03. Both are expired
//! Internet-Drafts, so the format may change. Keys must be built from two safe primes, and a key
//! for this type must never be used for type `0x0002`. Each operation derives a per-metadata
//! key from the base key, so a token verifies only with the metadata it was issued for.
//! The pinned implementation has not been audited for production use or resistance to
//! side-channel attacks.
use crate::privacy_pass::Error;
use blind_rsa_signatures::{
    pbrsa::{PartiallyBlindKeyPair, PartiallyBlindPublicKey, PartiallyBlindSecretKey},
    reexports::rsa::{traits::PublicKeyParts, PublicKey as RsaPublicKey},
    BlindSignature, BlindingResult, DefaultRng, Deterministic, PublicKeySha384PSSDeterministic,
    Sha384, Signature, PSS,
};
use sha2::{Digest, Sha256};

/// The token type from draft-ietf-privacypass-public-metadata-issuance-03.
pub const TOKEN_TYPE: u16 = 0xDA7A;
const TYPE_BYTES: [u8; 2] = TOKEN_TYPE.to_be_bytes();
const MODULUS_BYTES: usize = 256;

type Public = PartiallyBlindPublicKey<Sha384, PSS, Deterministic>;
type Secret = PartiallyBlindSecretKey<Sha384, PSS, Deterministic>;
type Pair = PartiallyBlindKeyPair<Sha384, PSS, Deterministic>;

/// A base public key. Its SPKI uses the RSASSA-PSS OID, like type `0x0002`, and its key ID is
/// the SHA-256 hash of that SPKI. Clients and Origins derive the per-metadata key from it.
pub struct MetadataPublicKey {
    inner: Public,
    spki: Vec<u8>,
}

/// A base private key built from safe primes. It omits `Debug` to keep key material out of
/// debug output.
pub struct MetadataSecretKey(Pair);

/// Finalization consumes this state, which keeps the blinding secret and token input private.
pub struct MetadataBlindState {
    inner: BlindingResult,
    input: [u8; 98],
    key_id: [u8; 32],
    metadata: Vec<u8>,
}

impl MetadataPublicKey {
    /// Requires a 2048-bit modulus with its top bit set and the public exponent 65537.
    fn from_rsa(rsa: RsaPublicKey) -> Result<Self, Error> {
        let base = PublicKeySha384PSSDeterministic::new(rsa.clone());
        let components = base.components();
        let (n, e) = (components.n(), components.e());
        let exponent: Vec<u8> = e.iter().copied().skip_while(|byte| *byte == 0).collect();
        if n.len() != MODULUS_BYTES || n[0] & 0x80 == 0 || exponent != [1, 0, 1] {
            return Err(Error::InvalidKey);
        }
        let spki = base.to_spki().map_err(|_| Error::InvalidKey)?;
        Ok(Self {
            inner: Public::new(rsa),
            spki,
        })
    }

    /// Parses a canonical RSASSA-PSS SPKI (SHA-384, MGF1 with SHA-384, 48-byte salt).
    pub fn from_spki(bytes: &[u8]) -> Result<Self, Error> {
        let base =
            PublicKeySha384PSSDeterministic::from_spki(bytes).map_err(|_| Error::InvalidKey)?;
        let key = Self::from_rsa(base.as_ref().clone())?;
        if key.spki != bytes {
            return Err(Error::InvalidKey);
        }
        Ok(key)
    }

    pub fn to_spki(&self) -> &[u8] {
        &self.spki
    }

    pub fn key_id(&self) -> [u8; 32] {
        Sha256::digest(&self.spki).into()
    }

    fn derived(&self, metadata: &[u8]) -> Result<Public, Error> {
        self.inner
            .derive_public_key_for_metadata(metadata)
            .map_err(|_| Error::Crypto)
    }

    /// Blinds a type `0xDA7A` token input for `metadata`. The input must begin with `0xDA7A`.
    pub fn blind(
        &self,
        metadata: &[u8],
        input: &[u8; 98],
    ) -> Result<([u8; MODULUS_BYTES], MetadataBlindState), Error> {
        if input[..2] != TYPE_BYTES {
            return Err(Error::InvalidInput);
        }
        let inner = self
            .derived(metadata)?
            .blind(&mut DefaultRng, input, Some(metadata))
            .map_err(|_| Error::Crypto)?;
        let request = inner
            .blind_message
            .0
            .as_slice()
            .try_into()
            .map_err(|_| Error::Crypto)?;
        Ok((
            request,
            MetadataBlindState {
                inner,
                input: *input,
                key_id: self.key_id(),
                metadata: metadata.to_vec(),
            },
        ))
    }

    /// Unblinds the Issuer's response and verifies the result for the state's metadata.
    pub fn finalize(
        &self,
        state: MetadataBlindState,
        response: &[u8; MODULUS_BYTES],
    ) -> Result<[u8; MODULUS_BYTES], Error> {
        if state.key_id != self.key_id() {
            return Err(Error::InvalidKey);
        }
        let signature = self
            .derived(&state.metadata)?
            .finalize(
                &BlindSignature(response.to_vec()),
                &state.inner,
                state.input,
                Some(&state.metadata),
            )
            .map_err(|_| Error::Crypto)?;
        signature.0.try_into().map_err(|_| Error::Crypto)
    }

    /// Verifies a token's authenticator over its input for exactly `metadata`.
    pub fn verify(
        &self,
        metadata: &[u8],
        input: &[u8; 98],
        signature: &[u8; MODULUS_BYTES],
    ) -> Result<(), Error> {
        if input[..2] != TYPE_BYTES {
            return Err(Error::InvalidInput);
        }
        self.derived(metadata)?
            .verify(&Signature(signature.to_vec()), None, input, Some(metadata))
            .map_err(|_| Error::Crypto)
    }
}

impl MetadataSecretKey {
    /// Generates a 2048-bit key from two safe primes. Each attempt takes seconds to minutes.
    /// The product of two 1024-bit primes can have 2047 bits, so attempts repeat until the
    /// modulus has its top bit set, which happens more often than not.
    pub fn generate() -> Result<Self, Error> {
        for _ in 0..16 {
            let key = Self(Pair::generate(&mut DefaultRng, 2048).map_err(|_| Error::Crypto)?);
            match key.public_key() {
                Ok(_) => return Ok(key),
                Err(Error::InvalidKey) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::Crypto)
    }

    /// Imports a private key only if its bytes are the canonical PKCS#8 DER encoding and both
    /// primes are safe primes.
    pub fn from_pkcs8(bytes: &[u8]) -> Result<Self, Error> {
        let sk = Secret::from_der(bytes).map_err(|_| Error::InvalidKey)?;
        if sk.to_der().map_err(|_| Error::InvalidKey)? != bytes {
            return Err(Error::InvalidKey);
        }
        let pk = sk.public_key().map_err(|_| Error::InvalidKey)?;
        let key = Self(Pair { pk, sk });
        key.public_key()?;
        Ok(key)
    }

    /// Store the exported key bytes securely and erase them after use.
    pub fn to_pkcs8(&self) -> Result<Vec<u8>, Error> {
        self.0.sk.to_der().map_err(|_| Error::Crypto)
    }

    pub fn public_key(&self) -> Result<MetadataPublicKey, Error> {
        let spki = self.0.pk.to_der().map_err(|_| Error::InvalidKey)?;
        let rsa = rsa_public(&spki)?;
        MetadataPublicKey::from_rsa(rsa)
    }

    /// Signs a blinded request with the key derived for `metadata`.
    pub fn blind_sign(
        &self,
        metadata: &[u8],
        request: &[u8; MODULUS_BYTES],
    ) -> Result<[u8; MODULUS_BYTES], Error> {
        let derived = self
            .0
            .derive_key_pair_for_metadata(metadata)
            .map_err(|_| Error::Crypto)?;
        let signature = derived.sk.blind_sign(request).map_err(|_| Error::Crypto)?;
        signature.0.try_into().map_err(|_| Error::Crypto)
    }
}

/// Reads the RSA public key from the base key's rsaEncryption SPKI.
fn rsa_public(der: &[u8]) -> Result<RsaPublicKey, Error> {
    use blind_rsa_signatures::reexports::rsa::pkcs8::DecodePublicKey;
    let key = RsaPublicKey::from_public_key_der(der).map_err(|_| Error::InvalidKey)?;
    if key.size() != MODULUS_BYTES {
        return Err(Error::InvalidKey);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use blind_rsa_signatures::reexports::{
        crypto_bigint::{BoxedUint, NonZero},
        rsa::{pkcs8::EncodePrivateKey, PrivateKey as RsaPrivateKey},
    };
    use serde_json::Value;

    fn fixtures() -> Value {
        serde_json::from_str(include_str!(
            "../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-b.json"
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

    fn uint(value: &Value) -> BoxedUint {
        BoxedUint::from_be_slice(&hex(value), 2048).unwrap()
    }

    /// Builds the canonical PKCS#8 for the vector's published test key.
    fn vector_key(vector: &Value) -> Vec<u8> {
        let p = BoxedUint::from_be_slice(&hex(&vector["p"]), 1024).unwrap();
        let q = BoxedUint::from_be_slice(&hex(&vector["q"]), 1024).unwrap();
        let key = RsaPrivateKey::from_components(
            uint(&vector["n"]),
            BoxedUint::from_be_slice(&hex(&vector["e"]), 64).unwrap(),
            uint(&vector["d"]),
            vec![p, q],
        )
        .unwrap();
        key.to_pkcs8_der().unwrap().as_bytes().to_vec()
    }

    fn padded(bytes: Vec<u8>) -> [u8; MODULUS_BYTES] {
        let mut out = [0; MODULUS_BYTES];
        out[MODULUS_BYTES - bytes.len()..].copy_from_slice(&bytes);
        out
    }

    #[test]
    fn cfrg_vectors_reproduce_derivation_signing_unblinding_and_verification() {
        for vector in fixtures()["vectors"].as_array().unwrap() {
            let secret = MetadataSecretKey::from_pkcs8(&vector_key(vector)).unwrap();
            let public = secret.public_key().unwrap();
            let info = hex(&vector["info"]);
            // The derived exponent matches the vector.
            let derived = public.derived(&info).unwrap();
            assert_eq!(
                derived.components().e().to_vec(),
                hex(&vector["eprime"]),
                "vector {}",
                vector["vector"]
            );
            // Signing the vector's blinded message reproduces its blind signature exactly.
            let blind_sig = secret
                .blind_sign(&info, &padded(hex(&vector["blind_msg"])))
                .unwrap();
            assert_eq!(blind_sig.to_vec(), hex(&vector["blind_sig"]));
            // Unblinding with the inverse of the vector's r reproduces its signature.
            let n = NonZero::new(uint(&vector["n"])).unwrap();
            let r_inverse = uint(&vector["r"]).invert_mod(&n).unwrap();
            let state = BlindingResult {
                blind_message: blind_rsa_signatures::BlindMessage(hex(&vector["blind_msg"])),
                secret: blind_rsa_signatures::Secret(
                    padded(r_inverse.to_be_bytes().to_vec()).to_vec(),
                ),
                msg_randomizer: None,
            };
            let signature = derived
                .finalize(
                    &BlindSignature(blind_sig.to_vec()),
                    &state,
                    hex(&vector["msg"]),
                    Some(&info),
                )
                .unwrap();
            assert_eq!(signature.0, hex(&vector["sig"]));
        }
    }

    fn token_input() -> [u8; 98] {
        let mut input = [7; 98];
        input[..2].copy_from_slice(&TYPE_BYTES);
        input
    }

    #[test]
    fn tokens_verify_only_with_their_metadata() {
        let vector = &fixtures()["vectors"][0];
        let secret = MetadataSecretKey::from_pkcs8(&vector_key(vector)).unwrap();
        let public = MetadataPublicKey::from_spki(secret.public_key().unwrap().to_spki()).unwrap();
        let input = token_input();
        let (request, state) = public.blind(b"ballot:1", &input).unwrap();
        let response = secret.blind_sign(b"ballot:1", &request).unwrap();
        let signature = public.finalize(state, &response).unwrap();
        public.verify(b"ballot:1", &input, &signature).unwrap();
        assert!(public.verify(b"ballot:2", &input, &signature).is_err());
        assert!(public.verify(b"", &input, &signature).is_err());
        // A response signed for other metadata does not finalize.
        let (request, state) = public.blind(b"ballot:1", &input).unwrap();
        let wrong = secret.blind_sign(b"ballot:2", &request).unwrap();
        assert!(public.finalize(state, &wrong).is_err());
        // Inputs for another token type are refused.
        let mut type_2 = input;
        type_2[..2].copy_from_slice(&[0, 2]);
        assert!(public.blind(b"ballot:1", &type_2).is_err());
        assert!(public.verify(b"ballot:1", &type_2, &signature).is_err());
    }

    /// The CFRG vector key, stored as canonical PKCS#8 for compatibility tests. It is a
    /// published test key: never use it in a deployment.
    const TEST_KEY: &[u8] = include_bytes!(
        "../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-test-key.pk8"
    );

    #[test]
    fn the_stored_test_key_is_the_cfrg_vector_key() {
        let der = vector_key(&fixtures()["vectors"][0]);
        assert_eq!(TEST_KEY, der.as_slice());
        assert!(MetadataSecretKey::from_pkcs8(TEST_KEY).is_ok());
    }

    #[test]
    fn freebird_test_keys_load_with_distinct_truncated_ids() {
        let keys: [&[u8]; 4] = [
            TEST_KEY,
            include_bytes!(
                "../../common/test-fixtures/privacy-pass/freebird-test-metadata-key-1.pk8"
            ),
            include_bytes!(
                "../../common/test-fixtures/privacy-pass/freebird-test-metadata-key-2.pk8"
            ),
            include_bytes!(
                "../../common/test-fixtures/privacy-pass/freebird-test-metadata-key-3.pk8"
            ),
        ];
        let mut suffixes: Vec<u8> = keys
            .iter()
            .map(|der| {
                let key = MetadataSecretKey::from_pkcs8(der).unwrap();
                assert_eq!(&key.to_pkcs8().unwrap(), der);
                key.public_key().unwrap().key_id()[31]
            })
            .collect();
        suffixes.sort_unstable();
        suffixes.dedup();
        assert_eq!(suffixes.len(), 4);
    }

    /// Safe-prime generation can take minutes, so this runs only on request:
    /// `cargo test --release -p freebird-crypto -- --ignored generated_keys`.
    #[test]
    #[ignore]
    fn generated_keys_round_trip() {
        let secret = MetadataSecretKey::generate().unwrap();
        let again = MetadataSecretKey::from_pkcs8(&secret.to_pkcs8().unwrap()).unwrap();
        let public = again.public_key().unwrap();
        let input = token_input();
        let (request, state) = public.blind(b"scope", &input).unwrap();
        let response = secret.blind_sign(b"scope", &request).unwrap();
        let signature = public.finalize(state, &response).unwrap();
        public.verify(b"scope", &input, &signature).unwrap();
    }

    #[test]
    fn keys_must_be_canonical_and_use_safe_primes() {
        let vector = &fixtures()["vectors"][0];
        let der = vector_key(vector);
        let secret = MetadataSecretKey::from_pkcs8(&der).unwrap();
        assert_eq!(secret.to_pkcs8().unwrap(), der);
        let mut trailing = der.clone();
        trailing.push(0);
        assert!(MetadataSecretKey::from_pkcs8(&trailing).is_err());
        // An ordinary RSA key for type 0x0002 does not use safe primes and is refused.
        let ordinary = crate::privacy_pass::SecretKey::generate().unwrap();
        assert!(MetadataSecretKey::from_pkcs8(&ordinary.to_pkcs8().unwrap()).is_err());
        // The SPKI is the same RSASSA-PSS encoding that type 0x0002 uses, so key IDs match in form.
        let spki = secret.public_key().unwrap().to_spki().to_vec();
        assert!(crate::privacy_pass::PublicKey::from_spki(&spki).is_ok());
        let mut changed = spki.clone();
        changed.push(0);
        assert!(MetadataPublicKey::from_spki(&changed).is_err());
    }
}
