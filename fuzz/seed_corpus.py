#!/usr/bin/env python3
"""Generate small, repeatable sets of fuzz inputs from the RFC and draft test vectors in the repository."""

import base64
import json
from pathlib import Path

FUZZ = Path(__file__).resolve().parent
FIXTURES = FUZZ.parent / "common/test-fixtures/privacy-pass"
TARGETS = (
    "token_request",
    "token_response",
    "token",
    "token_challenge",
    "authorization_header",
    "public_key_spki",
    "secret_key_pkcs8",
    "presented_token",
    "extended_token_request",
    "metadata_public_key_spki",
    "credit_token_challenge",
    "credit_token",
)


def seed(target, name, data):
    directory = FUZZ / "corpus" / target
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_bytes(data)


def header(token, extensions=None):
    value = b'PrivateToken token="' + base64.urlsafe_b64encode(token) + b'"'
    if extensions is not None:
        value += b', extensions="' + base64.urlsafe_b64encode(extensions) + b'"'
    return value


def challenge(issuer, context, origins, token_type=b"\x00\x02"):
    return (
        token_type
        + len(issuer).to_bytes(2, "big")
        + issuer
        + bytes([len(context)])
        + context
        + len(origins).to_bytes(2, "big")
        + origins
    )


def main():
    for target in TARGETS:
        for name, data in {
            "empty": b"",
            "one-byte": b"\x00",
            "type-only": b"\x00\x02",
            "max-length-prefix": b"\x00\x02\xff\xff",
            "der-empty-sequence": b"\x30\x00",
            "der-indefinite-length": b"\x30\x80\x00\x00",
        }.items():
            seed(target, name, data)

    for path in sorted(FIXTURES.glob("*.json")):
        for vector in json.loads(path.read_text()).get("vectors", []):
            prefix = f"{path.stem}-{vector['vector']}"
            fields = {
                key: bytes.fromhex(value)
                for key, value in vector.items()
                if key != "vector" and isinstance(value, str)
            }
            for field, target in {
                "token_request": "token_request",
                "token_response": "token_response",
                "token": "token",
                "token_challenge": "token_challenge",
                "pkI": "public_key_spki",
                "skI": "secret_key_pkcs8",
            }.items():
                if field not in fields:
                    continue
                data = fields[field]
                seed(target, f"{prefix}-{field}", data)
                seed(target, f"{prefix}-{field}-truncated", data[:-1])
                seed(target, f"{prefix}-{field}-trailing", data + b"\x00")
                if field == "token":
                    seed("authorization_header", prefix, header(data))
                    seed("presented_token", prefix, header(data))
                elif field == "skI":
                    # Decode the PEM from the RFC's hex field to seed the fuzzer with PKCS#8 DER.
                    der = base64.b64decode(
                        b"".join(line for line in data.splitlines() if not line.startswith(b"-")),
                        validate=True,
                    )
                    seed(target, f"{prefix}-pkcs8-der", der)
            if "issuer_name" in fields:
                seed(
                    "token_challenge",
                    prefix,
                    challenge(
                        fields["issuer_name"],
                        fields["redemption_context"],
                        fields["origin_info"],
                        fields["token_type"],
                    ),
                )
            # Use the other decoded hex fields to exercise malformed wire inputs.
            for field in (
                "token_type", "issuer_name", "redemption_context", "origin_info",
                "nonce", "token_key_id", "token_authenticator_input", "blind", "salt",
            ):
                if field in fields:
                    seed("token", f"{prefix}-{field}", fields[field])
            if "token_authenticator_input" in fields:
                seed("token_request", prefix, fields["token_authenticator_input"])

    # Seed the type 0xDA7A targets from the privacypass-ts recording.
    exchange = json.loads((FIXTURES / "public-metadata-03-privacypass-ts.json").read_text())["exchange"]
    fields = {key: bytes.fromhex(value) for key, value in exchange.items() if key != "scope"}
    for target, data in (
        ("extended_token_request", fields["extended_token_request"]),
        ("metadata_public_key_spki", fields["token_key"]),
        ("token_challenge", fields["token_challenge"]),
    ):
        seed(target, "privacypass-ts", data)
        seed(target, "privacypass-ts-truncated", data[:-1])
        seed(target, "privacypass-ts-trailing", data + b"\x00")
    token, extensions = fields["token"], fields["extensions"]
    for name, value in {
        "privacypass-ts": header(token, extensions),
        "privacypass-ts-no-extensions": header(token),
        "privacypass-ts-empty-extensions": header(token, b"\x00\x00"),
        "privacypass-ts-repeated-extensions": header(token, extensions) + header(token, extensions)[len(header(token)):],
        "type-2-with-extensions": header(b"\x00\x02" + bytes(352), extensions),
    }.items():
        seed("presented_token", name, value)

    for target, length in (("token_request", 259), ("token_response", 256), ("token", 354)):
        wire = b"\x00\x02" + bytes(length - 2)
        seed(target, "zero-body", wire)
        seed(target, "wrong-type", b"\x00\x00" + wire[2:])
        seed(target, "too-short", wire[:-1])
        seed(target, "too-long", wire + b"\x00")
    for context in (b"", bytes(32)):
        for origins in (b"", b"origin.example", b"a.example,b.example"):
            seed(
                "token_challenge",
                f"handmade-{len(context)}-{len(origins)}",
                challenge(b"issuer.example", context, origins),
            )
    for name, value in {
        "zero-token": header(b"\x00\x02" + bytes(352)),
        "missing-token": b"PrivateToken ignored=yes",
        "unterminated-quote": b'PrivateToken token="',
        "escaped-quote": b'PrivateToken extra="a,b\\\"c", token="AA=="',
        "non-ascii": b"PrivateToken token=\xff",
        "crlf": b'PrivateToken token="AA=="\r\nX: y',
        "duplicate-token": b'PrivateToken token="AA==", TOKEN="AA=="',
    }.items():
        seed("authorization_header", name, value)

    # Type 0xE5AD challenges: an empty and a 32-byte credential_context, one or several origins.
    for context in (b"", bytes(32)):
        for origins in (b"", b"origin.example"):
            credit = (
                b"\xe5\xad"
                + len(b"issuer.example").to_bytes(2, "big")
                + b"issuer.example"
                + bytes([0])
                + len(origins).to_bytes(2, "big")
                + origins
                + bytes([len(context)])
                + context
            )
            seed("credit_token_challenge", f"handmade-{len(context)}-{len(origins)}", credit)
            seed("credit_token_challenge", f"handmade-{len(context)}-{len(origins)}-trailing", credit + b"\x00")
    seed("credit_token_challenge", "wrong-type", b"\x00\x02" + bytes(20))
    seed("credit_token", "zero-body", b"\xe5\xad" + bytes(96))
    seed("credit_token", "type-only", b"\xe5\xad")
    seed("credit_token", "too-short", b"\xe5\xad" + bytes(65))
    seed("credit_token", "minimal", b"\xe5\xad" + bytes(66))
    seed("credit_token", "wrong-type", b"\x00\x02" + bytes(96))

    size = sum(path.stat().st_size for path in (FUZZ / "corpus").glob("*/*"))
    assert size < 1_000_000, size
    print(f"Seed corpus: {size} bytes")


if __name__ == "__main__":
    main()
