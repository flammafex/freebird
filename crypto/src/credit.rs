//! This experimental adapter wraps anonymous credit tokens (ACT) for Privacy Pass token type
//! `0xE5AD`, following draft-schlesinger-cfrg-act-01 and draft-schlesinger-privacypass-act-01.
//!
//! It uses the `anonymous-credit-tokens` crate pinned to `=0.4.2`, which is an unaudited
//! implementation. The Issuer alone holds the secret key and verifies spends. Origins need only
//! the public key, and this module does not give them any verification path.
//!
//! Every amount is a `u64` that must fit in [`CREDIT_BITS`] bits. The `request_context` mapping
//! in [`request_context`] is Freebird's own choice, because the draft concatenates fields without
//! defining how to turn them into a scalar.
//!
//! The implementation has not been audited for production use or resistance to side-channel
//! attacks. The format may change in later drafts.
use anonymous_credit_tokens::{
    cbor::CborError, credit_to_scalar, rand_core::OsRng, scalar_to_credit, CreditToken, ErrorCode,
    IssuanceRequest, IssuanceResponse, Params, PreIssuance, PreRefund, PrivateKey, PublicKey,
    Refund, Scalar, SpendProof,
};
use sha2::{Digest, Sha256, Sha512};
use std::sync::Arc;

/// Bits in each credit amount. This is the largest value in the measured range whose base64url
/// spend proof fits in a 6 KiB `Authorization` header. The crate's own test vectors use L = 8.
/// The measurements are in `measured_spend_proofs_fit_the_header_budget`.
pub const CREDIT_BITS: usize = 24;

/// Freebird's parameter version. Changing it invalidates every credential.
pub const PARAMS_VERSION: &str = "2026-11-28";

const CONTEXT_LABEL: &[u8] = b"freebird-act-ctx-v1";
/// A CBOR byte string of 32 bytes that holds the identity point, which is an invalid public key.
const IDENTITY_KEY: [u8; 34] = {
    let mut bytes = [0; 34];
    bytes[0] = 0x58;
    bytes[1] = 0x20;
    bytes
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The bytes are not canonical CBOR for the message or key.
    Malformed,
    /// The key is not a canonical ACT key, or it is the identity point.
    InvalidKey,
    /// An input is not a valid value for this parameter set.
    InvalidInput,
    /// The amount is zero or does not fit in [`CREDIT_BITS`] bits, or a refund exceeds its spend.
    InvalidAmount,
    /// The spend asks for more credits than the credential holds.
    Insufficient,
    /// The context does not match the one the credential or spend is bound to.
    WrongContext,
    /// A proof did not verify.
    Rejected,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "anonymous credit token error: {self:?}")
    }
}
impl std::error::Error for Error {}

fn map_code(code: ErrorCode) -> Error {
    match code {
        ErrorCode::InvalidAmount => Error::InvalidAmount,
        _ => Error::Rejected,
    }
}

fn amount(value: u64) -> Result<Scalar, Error> {
    credit_to_scalar::<CREDIT_BITS>(u128::from(value)).map_err(|_| Error::InvalidAmount)
}

fn charge_of(scalar: &Scalar) -> Result<u64, Error> {
    let value = scalar_to_credit::<CREDIT_BITS>(scalar).map_err(|_| Error::InvalidAmount)?;
    u64::try_from(value).map_err(|_| Error::InvalidAmount)
}

fn canonical_scalar(bytes: &[u8; 32]) -> Result<Scalar, Error> {
    Option::from(Scalar::from_canonical_bytes(*bytes)).ok_or(Error::InvalidInput)
}

/// Decodes a CBOR message and refuses any input that does not re-encode to the same bytes.
fn decode_canonical<T>(
    bytes: &[u8],
    decode: fn(&[u8]) -> Result<T, CborError>,
    encode: fn(&T) -> Result<Vec<u8>, CborError>,
) -> Result<T, Error> {
    let value = decode(bytes).map_err(|_| Error::Malformed)?;
    if encode(&value).map_err(|_| Error::Malformed)? != bytes {
        return Err(Error::Malformed);
    }
    Ok(value)
}

/// Reads the `context` field (key 6) from a credit token's CBOR. The crate does not expose it.
fn token_context(token: &CreditToken) -> Result<[u8; 32], Error> {
    let bytes = token.to_cbor().map_err(|_| Error::Malformed)?;
    let value: ciborium::Value =
        ciborium::from_reader(bytes.as_slice()).map_err(|_| Error::Malformed)?;
    let ciborium::Value::Map(entries) = value else {
        return Err(Error::Malformed);
    };
    entries
        .iter()
        .find_map(|(key, value)| match (key, value) {
            (ciborium::Value::Integer(k), ciborium::Value::Bytes(v)) if *k == 6.into() => {
                v.as_slice().try_into().ok()
            }
            _ => None,
        })
        .ok_or(Error::Malformed)
}

/// The public parameters for one Issuer. The Issuer name is part of the domain separator, so
/// keys and credentials for one name do not verify under another. The crate's tables are large,
/// so the parameters sit behind an `Arc`, which keeps futures and structs that hold them small.
#[derive(Clone)]
pub struct CreditParams(Arc<Params>);

impl CreditParams {
    /// Builds the parameters `freebird / service / credits / PARAMS_VERSION`, where `service` is
    /// the Issuer name with each `:` written as `%3A`. The domain separator joins its fields with
    /// `:`, and an Issuer name such as `issuer.example.org:8443` or `[::1]:8443` contains one.
    /// Freebird's Issuer names never contain `%`, so the encoding is unambiguous, and names
    /// without `:` map to themselves. The name must be non-empty and at most 65535 bytes.
    pub fn new(issuer_name: &str) -> Result<Self, Error> {
        if issuer_name.is_empty()
            || issuer_name.len() > u16::MAX as usize
            || issuer_name.contains('%')
        {
            return Err(Error::InvalidInput);
        }
        let service = issuer_name.replace(':', "%3A");
        Ok(Self(Arc::new(Params::new(
            "freebird",
            &service,
            "credits",
            PARAMS_VERSION,
        ))))
    }
}

/// The Issuer's secret key. It omits `Debug` to keep key material out of debug output.
pub struct CreditSecretKey(PrivateKey);

/// The Issuer's public key. Clients use it to finalize credentials and refunds. It keeps its
/// canonical CBOR, so the key ID and the directory encoding never fail.
#[derive(Clone)]
pub struct CreditPublicKey {
    inner: PublicKey,
    bytes: Vec<u8>,
}

impl CreditSecretKey {
    /// Generates a fresh key from the operating system's randomness.
    pub fn generate() -> Self {
        Self(PrivateKey::random(OsRng))
    }

    /// Parses the canonical CBOR form of a secret key. The public key must match the secret
    /// scalar, and the identity point is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let key = decode_canonical(bytes, PrivateKey::from_cbor, PrivateKey::to_cbor)
            .map_err(|_| Error::InvalidKey)?;
        if key.public().to_cbor().map_err(|_| Error::InvalidKey)? == IDENTITY_KEY {
            return Err(Error::InvalidKey);
        }
        Ok(Self(key))
    }

    /// Returns the canonical CBOR of the key. Callers must treat the output as secret and zeroize
    /// it after use.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        self.0.to_cbor().map_err(|_| Error::InvalidKey)
    }

    pub fn public_key(&self) -> Result<CreditPublicKey, Error> {
        let inner = self.0.public().clone();
        let bytes = inner.to_cbor().map_err(|_| Error::InvalidKey)?;
        Ok(CreditPublicKey { inner, bytes })
    }

    /// Issues `credits` (1 to 2^CREDIT_BITS - 1) to the client's `request_bytes` under `ctx`.
    /// Returns the canonical CBOR response.
    pub fn issue(
        &self,
        params: &CreditParams,
        request_bytes: &[u8],
        credits: u64,
        ctx: &[u8; 32],
    ) -> Result<Vec<u8>, Error> {
        let request = decode_canonical(
            request_bytes,
            IssuanceRequest::from_cbor,
            IssuanceRequest::to_cbor,
        )?;
        let c = amount(credits)?;
        if c == Scalar::ZERO {
            return Err(Error::InvalidAmount);
        }
        let ctx = canonical_scalar(ctx)?;
        let response = self
            .0
            .issue::<CREDIT_BITS>(&params.0, &request, c, ctx, OsRng)
            .map_err(map_code)?;
        response.to_cbor().map_err(|_| Error::Malformed)
    }

    /// Verifies a spend under `expected_ctx`, then returns `t` credits to the client. The result is
    /// the nullifier (32 bytes), the amount the spend charged, and the canonical CBOR refund.
    ///
    /// The caller must check that the charge matches the cost in its challenge. It must also check
    /// that the nullifier is new before it accepts the spend. A repeated nullifier means the same
    /// credential was spent twice.
    pub fn verify_and_refund(
        &self,
        params: &CreditParams,
        spend_proof_bytes: &[u8],
        expected_ctx: &[u8; 32],
        t: u64,
    ) -> Result<([u8; 32], u64, Vec<u8>), Error> {
        let proof = decode_canonical(
            spend_proof_bytes,
            SpendProof::<CREDIT_BITS>::from_cbor,
            SpendProof::<CREDIT_BITS>::to_cbor,
        )?;
        if proof.context() != canonical_scalar(expected_ctx)? {
            return Err(Error::WrongContext);
        }
        let charge = charge_of(&proof.charge())?;
        if t > charge {
            return Err(Error::InvalidAmount);
        }
        let refund = self
            .0
            .refund::<CREDIT_BITS>(&params.0, &proof, amount(t)?, OsRng)
            .map_err(map_code)?;
        Ok((
            proof.nullifier().to_bytes(),
            charge,
            refund.to_cbor().map_err(|_| Error::Malformed)?,
        ))
    }
}

impl CreditPublicKey {
    /// Parses the canonical CBOR form of a public key and refuses the identity point.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes == IDENTITY_KEY {
            return Err(Error::InvalidKey);
        }
        let inner = decode_canonical(bytes, PublicKey::from_cbor, PublicKey::to_cbor)
            .map_err(|_| Error::InvalidKey)?;
        Ok(Self {
            inner,
            bytes: bytes.to_vec(),
        })
    }

    /// The canonical CBOR of the key, as published in the directory.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The issuer key ID: SHA-256 of the canonical public key, as in draft-schlesinger-privacypass-act-01 §6.
    pub fn key_id(&self) -> [u8; 32] {
        Sha256::digest(&self.bytes).into()
    }
}

/// Reads the nullifier from canonical spend-proof bytes without verifying the proof. Use it only to
/// find a stored spend; the spend must still be verified before it is trusted.
pub fn spend_nullifier(spend_proof_bytes: &[u8]) -> Result<[u8; 32], Error> {
    let proof = decode_canonical(
        spend_proof_bytes,
        SpendProof::<CREDIT_BITS>::from_cbor,
        SpendProof::<CREDIT_BITS>::to_cbor,
    )?;
    Ok(proof.nullifier().to_bytes())
}

/// Checks that `request_bytes` is a canonical issuance request whose proof verifies. The proof
/// depends only on the public parameters, so a throwaway key does the check and the Issuer's
/// secret is never used. Issuers call this before they consume admission.
pub fn validate_request(params: &CreditParams, request_bytes: &[u8]) -> Result<(), Error> {
    let request = decode_canonical(
        request_bytes,
        IssuanceRequest::from_cbor,
        IssuanceRequest::to_cbor,
    )?;
    PrivateKey::random(OsRng)
        .issue::<CREDIT_BITS>(&params.0, &request, Scalar::ONE, Scalar::ZERO, OsRng)
        .map(|_| ())
        .map_err(map_code)
}

/// Client state for one issuance. It holds blinding secrets, so it omits `Debug`, and
/// [`CreditRequest::finalize`] consumes it so that it can be used only once.
pub struct CreditRequest {
    state: PreIssuance,
    request: IssuanceRequest,
    request_bytes: Vec<u8>,
    ctx: [u8; 32],
}

impl CreditRequest {
    /// Starts an issuance for the request context `ctx`. The client must know `ctx` before it
    /// asks, and it checks that the Issuer signed the same value in [`CreditRequest::finalize`].
    pub fn new(params: &CreditParams, ctx: &[u8; 32]) -> Result<(Self, Vec<u8>), Error> {
        canonical_scalar(ctx)?;
        let state = PreIssuance::random(OsRng);
        let request = state.request(&params.0, OsRng);
        let request_bytes = request.to_cbor().map_err(|_| Error::Malformed)?;
        let sent = request_bytes.clone();
        Ok((
            Self {
                state,
                request,
                request_bytes,
                ctx: *ctx,
            },
            sent,
        ))
    }

    /// Verifies the Issuer's response and returns the credential. Fails if the response is for
    /// another request, is not valid, or was issued under a different context.
    pub fn finalize(
        self,
        params: &CreditParams,
        public: &CreditPublicKey,
        request_bytes: &[u8],
        response_bytes: &[u8],
    ) -> Result<Credential, Error> {
        if request_bytes != self.request_bytes.as_slice() {
            return Err(Error::InvalidInput);
        }
        let response = decode_canonical(
            response_bytes,
            IssuanceResponse::from_cbor,
            IssuanceResponse::to_cbor,
        )?;
        let token = self
            .state
            .to_credit_token::<CREDIT_BITS>(&params.0, &public.inner, &self.request, &response)
            .map_err(map_code)?;
        if token_context(&token)? != self.ctx {
            return Err(Error::WrongContext);
        }
        Ok(Credential { token })
    }
}

/// A credential that holds a balance of credits. It omits `Debug` because it holds secrets.
/// Spend each credential once, and then use the refunded credential that comes back.
pub struct Credential {
    token: CreditToken,
}

impl Credential {
    /// The number of credits this credential holds.
    pub fn balance(&self) -> Result<u64, Error> {
        charge_of(&self.token.credits())
    }

    /// Canonical CBOR for client storage. The output holds secrets, so the client must protect it.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        self.token.to_cbor().map_err(|_| Error::Malformed)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        decode_canonical(bytes, CreditToken::from_cbor, CreditToken::to_cbor)
            .map(|token| Self { token })
    }

    /// Spends `cost` credits and returns the spend proof and the state needed for the refund.
    /// Refuses a cost of zero, or one above the balance.
    ///
    /// The method takes `&self`, so a caller can spend the same credential twice. Two spends of
    /// one credential carry the same nullifier, and the Issuer refuses the second one.
    pub fn prove_spend(
        &self,
        params: &CreditParams,
        cost: u64,
    ) -> Result<(Vec<u8>, PendingRefund), Error> {
        if cost == 0 {
            return Err(Error::InvalidAmount);
        }
        if cost > self.balance()? {
            return Err(Error::Insufficient);
        }
        let (proof, pre) = self
            .token
            .prove_spend::<CREDIT_BITS>(&params.0, amount(cost)?, OsRng)
            .map_err(map_code)?;
        Ok((
            proof.to_cbor().map_err(|_| Error::Malformed)?,
            PendingRefund { pre },
        ))
    }
}

/// Client state between a spend and its refund. It holds secrets, so it omits `Debug`.
pub struct PendingRefund {
    pre: PreRefund,
}

impl PendingRefund {
    /// Canonical CBOR of the refund state, so that a client can keep a spend until its refund
    /// arrives, even across a page reload. It holds secrets, so the caller must protect it.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        self.pre.to_cbor().map_err(|_| Error::Malformed)
    }

    /// Parses the output of [`PendingRefund::to_bytes`] and refuses any other encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        decode_canonical(bytes, PreRefund::from_cbor, PreRefund::to_cbor).map(|pre| Self { pre })
    }

    /// Builds the refunded credential from the spend proof and the Issuer's refund.
    pub fn finalize(
        self,
        params: &CreditParams,
        public: &CreditPublicKey,
        spend_proof_bytes: &[u8],
        refund_bytes: &[u8],
    ) -> Result<Credential, Error> {
        let spend = decode_canonical(
            spend_proof_bytes,
            SpendProof::<CREDIT_BITS>::from_cbor,
            SpendProof::<CREDIT_BITS>::to_cbor,
        )?;
        let refund = decode_canonical(refund_bytes, Refund::from_cbor, Refund::to_cbor)?;
        let token = self
            .pre
            .to_credit_token::<CREDIT_BITS>(&params.0, &spend, &refund, &public.inner)
            .map_err(map_code)?;
        Ok(Credential { token })
    }
}

/// Maps the draft's `request_context` fields to a scalar, as
/// `SHA-512("freebird-act-ctx-v1" || u16 len || issuer_name || u16 len || origin_info ||
/// u8 len || credential_context || issuer_key_id)` reduced modulo the group order.
///
/// The draft concatenates these fields without a mapping, so the length prefixes and the
/// reduction are Freebird's own choice. `issuer_name` must be non-empty. `credential_context`
/// must be empty or 32 bytes. Returns the canonical 32-byte encoding of the scalar.
pub fn request_context(
    issuer_name: &str,
    origin_info: &str,
    credential_context: &[u8],
    issuer_key_id: &[u8; 32],
) -> Result<[u8; 32], Error> {
    let name_len = u16::try_from(issuer_name.len()).map_err(|_| Error::InvalidInput)?;
    let origin_len = u16::try_from(origin_info.len()).map_err(|_| Error::InvalidInput)?;
    if name_len == 0 || !matches!(credential_context.len(), 0 | 32) {
        return Err(Error::InvalidInput);
    }
    let mut input = Vec::new();
    input.extend_from_slice(CONTEXT_LABEL);
    input.extend_from_slice(&name_len.to_be_bytes());
    input.extend_from_slice(issuer_name.as_bytes());
    input.extend_from_slice(&origin_len.to_be_bytes());
    input.extend_from_slice(origin_info.as_bytes());
    input.push(credential_context.len() as u8);
    input.extend_from_slice(credential_context);
    input.extend_from_slice(issuer_key_id);
    let wide: [u8; 64] = Sha512::digest(&input).into();
    Ok(Scalar::from_bytes_mod_order_wide(&wide).to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUER: &str = "issuer.example";
    const ORIGIN: &str = "origin.example";

    fn setup() -> (CreditParams, CreditSecretKey, CreditPublicKey, [u8; 32]) {
        let params = CreditParams::new(ISSUER).unwrap();
        let sk = CreditSecretKey::generate();
        let pk = sk.public_key().unwrap();
        let ctx = request_context(ISSUER, ORIGIN, &[], &pk.key_id()).unwrap();
        (params, sk, pk, ctx)
    }

    /// Runs issuance and returns a credential that holds `credits`.
    fn issued(
        params: &CreditParams,
        sk: &CreditSecretKey,
        pk: &CreditPublicKey,
        ctx: &[u8; 32],
        credits: u64,
    ) -> Credential {
        let (state, request) = CreditRequest::new(params, ctx).unwrap();
        let response = sk.issue(params, &request, credits, ctx).unwrap();
        state.finalize(params, pk, &request, &response).unwrap()
    }

    #[test]
    fn full_cycle_spends_refunds_and_spends_the_rest() {
        let (params, sk, pk, ctx) = setup();
        let credential = issued(&params, &sk, &pk, &ctx, 100);
        assert_eq!(credential.balance().unwrap(), 100);

        let (spend, pending) = credential.prove_spend(&params, 30).unwrap();
        let (_, charge, refund) = sk.verify_and_refund(&params, &spend, &ctx, 0).unwrap();
        assert_eq!(charge, 30);
        let credential = pending.finalize(&params, &pk, &spend, &refund).unwrap();
        assert_eq!(credential.balance().unwrap(), 70);

        let (spend, pending) = credential.prove_spend(&params, 70).unwrap();
        let (_, charge, refund) = sk.verify_and_refund(&params, &spend, &ctx, 0).unwrap();
        assert_eq!(charge, 70);
        let credential = pending.finalize(&params, &pk, &spend, &refund).unwrap();
        assert_eq!(credential.balance().unwrap(), 0);
    }

    #[test]
    fn partial_refund_returns_the_requested_credits() {
        let (params, sk, pk, ctx) = setup();
        let credential = issued(&params, &sk, &pk, &ctx, 100);
        let (spend, pending) = credential.prove_spend(&params, 30).unwrap();
        let (_, charge, refund) = sk.verify_and_refund(&params, &spend, &ctx, 10).unwrap();
        assert_eq!(charge, 30);
        let credential = pending.finalize(&params, &pk, &spend, &refund).unwrap();
        assert_eq!(credential.balance().unwrap(), 80);
    }

    #[test]
    fn a_second_spend_of_the_same_credential_repeats_the_nullifier() {
        let (params, sk, pk, ctx) = setup();
        let credential = issued(&params, &sk, &pk, &ctx, 100);
        let (first, _) = credential.prove_spend(&params, 10).unwrap();
        let (second, _) = credential.prove_spend(&params, 10).unwrap();
        let (nullifier_a, _, _) = sk.verify_and_refund(&params, &first, &ctx, 0).unwrap();
        let (nullifier_b, _, _) = sk.verify_and_refund(&params, &second, &ctx, 0).unwrap();
        // The Issuer does not track nullifiers. The caller's store must refuse the second use.
        assert_eq!(nullifier_a, nullifier_b);
    }

    #[test]
    fn a_wrong_context_is_refused_at_spend_and_at_finalization() {
        let (params, sk, pk, ctx) = setup();
        let other = request_context(ISSUER, "other.example", &[], &pk.key_id()).unwrap();
        let credential = issued(&params, &sk, &pk, &ctx, 100);
        let (spend, _) = credential.prove_spend(&params, 5).unwrap();
        assert_eq!(
            sk.verify_and_refund(&params, &spend, &other, 0).err(),
            Some(Error::WrongContext)
        );

        // The client asked under `ctx`, but the Issuer signed `other`.
        let (state, request) = CreditRequest::new(&params, &ctx).unwrap();
        let response = sk.issue(&params, &request, 10, &other).unwrap();
        assert_eq!(
            state.finalize(&params, &pk, &request, &response).err(),
            Some(Error::WrongContext)
        );
    }

    #[test]
    fn spending_above_the_balance_is_refused() {
        let (params, sk, pk, ctx) = setup();
        let credential = issued(&params, &sk, &pk, &ctx, 100);
        assert!(matches!(
            credential.prove_spend(&params, 101),
            Err(Error::Insufficient)
        ));
        assert!(matches!(
            credential.prove_spend(&params, u64::MAX),
            Err(Error::Insufficient)
        ));
        assert!(matches!(
            credential.prove_spend(&params, 0),
            Err(Error::InvalidAmount)
        ));
        assert!(credential.prove_spend(&params, 100).is_ok());
    }

    #[test]
    fn a_refund_above_the_charge_is_refused() {
        let (params, sk, pk, ctx) = setup();
        let credential = issued(&params, &sk, &pk, &ctx, 100);
        let (spend, _) = credential.prove_spend(&params, 30).unwrap();
        assert_eq!(
            sk.verify_and_refund(&params, &spend, &ctx, 31).err(),
            Some(Error::InvalidAmount)
        );
        assert!(sk.verify_and_refund(&params, &spend, &ctx, 30).is_ok());
    }

    #[test]
    fn tampered_proofs_and_refunds_are_refused() {
        let (params, sk, pk, ctx) = setup();
        let credential = issued(&params, &sk, &pk, &ctx, 100);
        let (spend, pending) = credential.prove_spend(&params, 30).unwrap();
        let mut tampered_spend = spend.clone();
        let middle = tampered_spend.len() / 2;
        tampered_spend[middle] ^= 1;
        assert!(sk
            .verify_and_refund(&params, &tampered_spend, &ctx, 0)
            .is_err());

        let (_, _, refund) = sk.verify_and_refund(&params, &spend, &ctx, 0).unwrap();
        let mut tampered_refund = refund.clone();
        let last = tampered_refund.len() - 2;
        tampered_refund[last] ^= 1;
        assert!(pending
            .finalize(&params, &pk, &spend, &tampered_refund)
            .is_err());
    }

    #[test]
    fn messages_must_be_canonical() {
        let (params, sk, pk, ctx) = setup();
        let (state, request) = CreditRequest::new(&params, &ctx).unwrap();
        let mut padded = request.clone();
        padded.push(0);
        assert_eq!(
            sk.issue(&params, &padded, 5, &ctx).err(),
            Some(Error::Malformed)
        );
        let response = sk.issue(&params, &request, 5, &ctx).unwrap();
        let mut padded_response = response.clone();
        padded_response.push(0);
        assert_eq!(
            state
                .finalize(&params, &pk, &request, &padded_response)
                .err(),
            Some(Error::Malformed)
        );
    }

    #[test]
    fn amounts_must_fit_the_parameter_set() {
        let (params, sk, pk, ctx) = setup();
        let (_, request) = CreditRequest::new(&params, &ctx).unwrap();
        assert_eq!(
            sk.issue(&params, &request, 0, &ctx).err(),
            Some(Error::InvalidAmount)
        );
        assert_eq!(
            sk.issue(&params, &request, 1 << CREDIT_BITS, &ctx).err(),
            Some(Error::InvalidAmount)
        );
        let largest = (1u64 << CREDIT_BITS) - 1;
        let credential = issued(&params, &sk, &pk, &ctx, largest);
        assert_eq!(credential.balance().unwrap(), largest);
    }

    #[test]
    fn credentials_round_trip_through_storage() {
        let (params, sk, pk, ctx) = setup();
        let credential = issued(&params, &sk, &pk, &ctx, 42);
        let bytes = credential.to_bytes().unwrap();
        let again = Credential::from_bytes(&bytes).unwrap();
        assert_eq!(again.balance().unwrap(), 42);
        assert_eq!(again.to_bytes().unwrap(), bytes);
        let mut padded = bytes.clone();
        padded.push(0);
        assert!(Credential::from_bytes(&padded).is_err());
    }

    #[test]
    fn pending_refunds_round_trip_through_bytes() {
        let (params, sk, pk, ctx) = setup();
        let credential = issued(&params, &sk, &pk, &ctx, 100);
        let (spend, pending) = credential.prove_spend(&params, 30).unwrap();
        let bytes = pending.to_bytes().unwrap();
        let (_, _, refund) = sk.verify_and_refund(&params, &spend, &ctx, 0).unwrap();
        let restored = PendingRefund::from_bytes(&bytes).unwrap();
        assert_eq!(restored.to_bytes().unwrap(), bytes);
        let rebalanced = restored.finalize(&params, &pk, &spend, &refund).unwrap();
        assert_eq!(rebalanced.balance().unwrap(), 70);
        assert!(PendingRefund::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn spend_nullifiers_match_the_verified_spend() {
        let (params, sk, pk, ctx) = setup();
        let credential = issued(&params, &sk, &pk, &ctx, 100);
        let (spend, _) = credential.prove_spend(&params, 30).unwrap();
        let (nullifier, _, _) = sk.verify_and_refund(&params, &spend, &ctx, 0).unwrap();
        assert_eq!(spend_nullifier(&spend).unwrap(), nullifier);
        assert_eq!(
            spend_nullifier(&spend[..spend.len() - 1]),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn requests_are_checked_before_admission_is_spent() {
        let (params, _sk, _pk, ctx) = setup();
        let (_state, request) = CreditRequest::new(&params, &ctx).unwrap();
        validate_request(&params, &request).unwrap();
        let mut tampered = request.clone();
        tampered[request.len() / 2] ^= 1;
        assert!(validate_request(&params, &tampered).is_err());
        let mut padded = request.clone();
        padded.push(0);
        assert_eq!(validate_request(&params, &padded), Err(Error::Malformed));
        assert_eq!(validate_request(&params, &[]), Err(Error::Malformed));
    }

    #[test]
    fn keys_are_canonical_and_the_identity_is_refused() {
        let (_, sk, pk, _) = setup();
        let secret = sk.to_bytes().unwrap();
        assert_eq!(
            CreditSecretKey::from_bytes(&secret)
                .unwrap()
                .to_bytes()
                .unwrap(),
            secret
        );
        let mut padded = secret.clone();
        padded.push(0);
        assert!(CreditSecretKey::from_bytes(&padded).is_err());

        let public = pk.to_bytes().to_vec();
        assert_eq!(
            CreditPublicKey::from_bytes(&public).unwrap().to_bytes(),
            public.as_slice()
        );
        let mut padded = public.clone();
        padded.push(0);
        assert_eq!(
            CreditPublicKey::from_bytes(&padded).err(),
            Some(Error::InvalidKey)
        );
        assert_eq!(
            CreditPublicKey::from_bytes(&IDENTITY_KEY).err(),
            Some(Error::InvalidKey)
        );
        let expected: [u8; 32] = Sha256::digest(&public).into();
        assert_eq!(pk.key_id(), expected);
    }

    #[test]
    fn request_context_depends_on_every_field() {
        let key = [9u8; 32];
        let base = request_context(ISSUER, ORIGIN, &[], &key).unwrap();
        assert_ne!(
            base,
            request_context(ISSUER, "other.example", &[], &key).unwrap()
        );
        assert_ne!(
            base,
            request_context("other.example", ORIGIN, &[], &key).unwrap()
        );
        assert_ne!(
            base,
            request_context(ISSUER, ORIGIN, &[1; 32], &key).unwrap()
        );
        assert_ne!(
            base,
            request_context(ISSUER, ORIGIN, &[], &[8; 32]).unwrap()
        );
        // The length prefixes stop shifting bytes between fields from giving the same input.
        assert_ne!(
            request_context("ab", "c", &[], &key).unwrap(),
            request_context("a", "bc", &[], &key).unwrap()
        );
        assert!(request_context("", ORIGIN, &[], &key).is_err());
        assert!(request_context(ISSUER, ORIGIN, &[0; 5], &key).is_err());
    }

    #[test]
    fn issuer_names_with_ports_get_their_own_parameters() {
        assert!(CreditParams::new("").is_err());
        assert!(CreditParams::new("issuer%3Aexample").is_err());
        for name in [ISSUER, "issuer.test:8443", "[::1]:8443"] {
            let params = CreditParams::new(name).unwrap();
            let sk = CreditSecretKey::generate();
            let pk = sk.public_key().unwrap();
            let ctx = request_context(name, ORIGIN, &[], &pk.key_id()).unwrap();
            let credential = issued(&params, &sk, &pk, &ctx, 10);
            let (spend, _) = credential.prove_spend(&params, 3).unwrap();
            sk.verify_and_refund(&params, &spend, &ctx, 0).unwrap();
            // A spend made under one Issuer name's parameters does not verify under another's.
            let other = CreditParams::new(if name == ISSUER {
                "issuer.test:8443"
            } else {
                ISSUER
            })
            .unwrap();
            assert!(sk.verify_and_refund(&other, &spend, &ctx, 0).is_err());
        }
    }

    /// The base64url `Authorization` value for a token is `(66 + spend) * 4 / 3`. That must stay
    /// under 6144 bytes, which is the budget that leaves room for other headers under nginx's 8 KiB
    /// per-line default.
    #[test]
    fn measured_spend_proofs_fit_the_header_budget() {
        let (params, sk, pk, ctx) = setup();
        let credential = issued(&params, &sk, &pk, &ctx, 100);
        let (spend, _) = credential.prove_spend(&params, 30).unwrap();
        let token_len = 2 + 32 + 32 + spend.len();
        let base64_len = token_len.div_ceil(3) * 4;
        assert!(base64_len < 6144, "token needs {base64_len} base64 bytes");
    }
}
