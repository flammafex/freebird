//! Test-only Issuer for the browser client tests. It takes the secret key on the command line, so
//! it must never run in a deployment, and it is built only as an example. Inputs and outputs are
//! lowercase hex.
//!
//! Usage:
//! - `generate` prints `secret=<hex>` and `public=<hex>`.
//! - `issue <secret> <issuer> <request> <credits> <context>` prints the response in hex.
//! - `verify <secret> <issuer> <proof> <context> <t>` prints `nullifier=`, `charge=`, and `refund=`.
use freebird_crypto::credit::{CreditParams, CreditSecretKey};
use std::{env, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("credit_test_issuer: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<String, String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["generate"] => {
            let key = CreditSecretKey::generate();
            let secret = key.to_bytes().map_err(|e| e.to_string())?;
            let public = key.public_key().map_err(|e| e.to_string())?;
            Ok(format!(
                "secret={}\npublic={}\n",
                hex(&secret),
                hex(public.to_bytes())
            ))
        }
        ["issue", secret, issuer, request, credits, context] => {
            let key = secret_key(secret)?;
            let params = CreditParams::new(issuer).map_err(|e| e.to_string())?;
            let response = key
                .issue(
                    &params,
                    &unhex(request)?,
                    credits.parse().map_err(|_| "credits is not a number")?,
                    &array32(context)?,
                )
                .map_err(|e| e.to_string())?;
            Ok(format!("{}\n", hex(&response)))
        }
        ["verify", secret, issuer, proof, context, t] => {
            let key = secret_key(secret)?;
            let params = CreditParams::new(issuer).map_err(|e| e.to_string())?;
            let (nullifier, charge, refund) = key
                .verify_and_refund(
                    &params,
                    &unhex(proof)?,
                    &array32(context)?,
                    t.parse().map_err(|_| "t is not a number")?,
                )
                .map_err(|e| e.to_string())?;
            Ok(format!(
                "nullifier={}\ncharge={charge}\nrefund={}\n",
                hex(&nullifier),
                hex(&refund)
            ))
        }
        _ => Err(
            "usage: generate | issue <secret> <issuer> <request> <credits> <context> | verify <secret> <issuer> <proof> <context> <t>"
                .into(),
        ),
    }
}

fn secret_key(value: &str) -> Result<CreditSecretKey, String> {
    CreditSecretKey::from_bytes(&unhex(value)?).map_err(|e| e.to_string())
}

fn array32(value: &str) -> Result<[u8; 32], String> {
    unhex(value)?
        .try_into()
        .map_err(|_| "expected 32 bytes".to_owned())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(value: &str) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected hexadecimal input".into());
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}
