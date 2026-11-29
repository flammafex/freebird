//! Experimental WebAssembly client for anonymous credits (token type 0xE5AD, unaudited).
//!
//! The module exports only the client side of `freebird-crypto::credit`: it blinds a request,
//! finalizes a credential, spends it, and finalizes a refund. It has no secret-key functions, so
//! the Issuer's key never reaches a browser. Binary values are `Uint8Array`s, and errors are thrown
//! as `Error`s with fixed messages.
use freebird_crypto::credit::{
    self, Credential, CreditParams, CreditPublicKey, CreditRequest, Error, PendingRefund,
};
use js_sys::{Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;

fn fail(error: Error) -> JsValue {
    let message = match error {
        Error::Malformed => "credit message is malformed",
        Error::InvalidKey => "credit public key is invalid",
        Error::InvalidInput => "credit input is invalid",
        Error::InvalidAmount => "credit amount is invalid",
        Error::Insufficient => "credit balance is too low",
        Error::WrongContext => "credit context does not match the challenge",
        Error::Rejected => "credit proof did not verify",
    };
    JsError::new(message).into()
}

fn invalid(message: &str) -> JsValue {
    JsError::new(message).into()
}

fn params(issuer_name: &str) -> Result<CreditParams, JsValue> {
    CreditParams::new(issuer_name).map_err(fail)
}

fn key_id(value: &[u8]) -> Result<[u8; 32], JsValue> {
    value
        .try_into()
        .map_err(|_| invalid("credit key id must be 32 bytes"))
}

fn object(entries: Vec<(&str, JsValue)>) -> Result<JsValue, JsValue> {
    let object = Object::new();
    for (name, value) in entries {
        Reflect::set(&object, &JsValue::from_str(name), &value)?;
    }
    Ok(object.into())
}

/// `{ credential, balance }` for a credential whose encoding is kept by the caller.
fn credential_object(credential: Credential) -> Result<JsValue, JsValue> {
    let balance = credential.balance().map_err(fail)?;
    let encoded = credential.to_bytes().map_err(fail)?;
    object(vec![
        ("credential", Uint8Array::from(&encoded[..]).into()),
        ("balance", JsValue::from_f64(balance as f64)),
    ])
}

/// The request context that binds a credential to one challenge: the issuer name, origin info,
/// credential context, and issuer key ID. Returns the canonical 32-byte scalar.
#[wasm_bindgen(js_name = requestContext)]
pub fn request_context(
    issuer_name: &str,
    origin_info: &str,
    credential_context: &[u8],
    issuer_key_id: &[u8],
) -> Result<Uint8Array, JsValue> {
    let key = key_id(issuer_key_id)?;
    let context = credit::request_context(issuer_name, origin_info, credential_context, &key)
        .map_err(fail)?;
    Ok(Uint8Array::from(&context[..]))
}

/// The client's state between its request and the Issuer's response. It holds blinding secrets,
/// so the page must finalize it once and then drop it. It is kept in memory only.
#[wasm_bindgen]
pub struct CreditRequestState {
    inner: CreditRequest,
    params: CreditParams,
    request: Vec<u8>,
}

/// Starts an issuance for one challenge. Returns `{ state, request }`: send `request` in a
/// `CreditTokenRequest`, and pass `state` to `finalizeCredential` with the response.
#[wasm_bindgen(js_name = creditRequest)]
pub fn credit_request(
    issuer_name: &str,
    origin_info: &str,
    credential_context: &[u8],
    issuer_key_id: &[u8],
) -> Result<JsValue, JsValue> {
    let params = params(issuer_name)?;
    let context = credit::request_context(
        issuer_name,
        origin_info,
        credential_context,
        &key_id(issuer_key_id)?,
    )
    .map_err(fail)?;
    let (inner, request) = CreditRequest::new(&params, &context).map_err(fail)?;
    let state = CreditRequestState {
        inner,
        params,
        request: request.clone(),
    };
    object(vec![
        ("state", JsValue::from(state)),
        ("request", Uint8Array::from(&request[..]).into()),
    ])
}

/// Verifies the Issuer's response and returns `{ credential, balance }`. `publicKey` is the
/// canonical CBOR of the Issuer's credit key from the directory.
#[wasm_bindgen(js_name = finalizeCredential)]
pub fn finalize_credential(
    state: CreditRequestState,
    public_key: &[u8],
    response: &[u8],
) -> Result<JsValue, JsValue> {
    let CreditRequestState {
        inner,
        params,
        request,
    } = state;
    let public = CreditPublicKey::from_bytes(public_key).map_err(fail)?;
    let credential = inner
        .finalize(&params, &public, &request, response)
        .map_err(fail)?;
    credential_object(credential)
}

/// The number of credits that a stored credential holds.
#[wasm_bindgen(js_name = creditBalance)]
pub fn credit_balance(credential: &[u8]) -> Result<f64, JsValue> {
    let balance = Credential::from_bytes(credential)
        .map_err(fail)?
        .balance()
        .map_err(fail)?;
    Ok(balance as f64)
}

/// The state that finishes a refund. It holds secrets: store it with `pendingToBytes` before the
/// spend is sent, because the refund cannot be finalized without it.
#[wasm_bindgen]
pub struct PendingSpend {
    inner: PendingRefund,
}

/// Spends `cost` credits from a stored credential. Returns `{ proof, pending }`: `proof` is the
/// spend-proof bytes for the token, and `pending` finishes the refund.
#[wasm_bindgen(js_name = proveSpend)]
pub fn prove_spend(issuer_name: &str, credential: &[u8], cost: u32) -> Result<JsValue, JsValue> {
    let params = params(issuer_name)?;
    let credential = Credential::from_bytes(credential).map_err(fail)?;
    let (proof, pending) = credential
        .prove_spend(&params, u64::from(cost))
        .map_err(fail)?;
    object(vec![
        ("proof", Uint8Array::from(&proof[..]).into()),
        ("pending", JsValue::from(PendingSpend { inner: pending })),
    ])
}

/// The canonical bytes of a pending spend, for storage. The output holds secrets.
#[wasm_bindgen(js_name = pendingToBytes)]
pub fn pending_to_bytes(pending: &PendingSpend) -> Result<Uint8Array, JsValue> {
    let encoded = pending.inner.to_bytes().map_err(fail)?;
    Ok(Uint8Array::from(&encoded[..]))
}

/// Restores a pending spend from `pendingToBytes`. Any other encoding is refused.
#[wasm_bindgen(js_name = pendingFromBytes)]
pub fn pending_from_bytes(bytes: &[u8]) -> Result<PendingSpend, JsValue> {
    PendingRefund::from_bytes(bytes)
        .map(|inner| PendingSpend { inner })
        .map_err(fail)
}

/// Finalizes the refund from the Issuer and returns `{ credential, balance }`. The proof must be
/// the one from the spend, and the refund must be the Issuer's answer for it.
#[wasm_bindgen(js_name = finalizeRefund)]
pub fn finalize_refund(
    issuer_name: &str,
    pending: PendingSpend,
    public_key: &[u8],
    proof: &[u8],
    refund: &[u8],
) -> Result<JsValue, JsValue> {
    let params = params(issuer_name)?;
    let public = CreditPublicKey::from_bytes(public_key).map_err(fail)?;
    let credential = pending
        .inner
        .finalize(&params, &public, proof, refund)
        .map_err(fail)?;
    credential_object(credential)
}

/// The nullifier of a spend proof, without verifying it. It identifies the credential in the
/// Issuer's spend records.
#[wasm_bindgen(js_name = spendNullifier)]
pub fn spend_nullifier(proof: &[u8]) -> Result<Uint8Array, JsValue> {
    let nullifier = credit::spend_nullifier(proof).map_err(fail)?;
    Ok(Uint8Array::from(&nullifier[..]))
}

/// The issuer key ID of a canonical credit public key: its SHA-256 hash.
#[wasm_bindgen(js_name = creditKeyId)]
pub fn credit_key_id(public_key: &[u8]) -> Result<Uint8Array, JsValue> {
    let public = CreditPublicKey::from_bytes(public_key).map_err(fail)?;
    Ok(Uint8Array::from(&public.key_id()[..]))
}
