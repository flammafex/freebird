"""Request proofs for the end-to-end scripts: what an application sends instead of its key.

The encoding follows the protocol contract's app admission section. The scripts import this
module from their own directory.
"""
import base64
import hashlib
import hmac
import os
import re
import struct
import time

KEY = re.compile(r"fba_([a-z0-9][a-z0-9-]{0,63})\.([A-Za-z0-9_-]{43})")
KEY_BYTES = re.compile(rb"fba_[a-z0-9][a-z0-9-]{0,63}\.[A-Za-z0-9_-]{43}")


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def app_authorization(key, path, body=b"", scope=None, expires=None, now=None, nonce=None):
    """Returns the `Authorization` value for one POST to `path` with these headers and body."""
    if isinstance(key, bytes):
        key = key.decode("ascii")
    match = KEY.fullmatch(key)
    if match is None:
        raise ValueError("malformed application key")
    name, secret = match.group(1), base64.urlsafe_b64decode(match.group(2) + "=")
    stamp = int(time.time()) if now is None else now
    nonce = os.urandom(16) if nonce is None else nonce

    def field(value):
        return struct.pack(">H", len(value)) + value

    def header(value):
        return b"\0" if value is None else b"\1" + field(str(value).encode("ascii"))

    message = (b"freebird-app-request-v1" + field(name.encode("ascii")) + struct.pack(">Q", stamp)
               + nonce + field(b"POST") + field(path.encode("ascii")) + header(scope)
               + header(expires) + hashlib.sha256(body).digest())
    mac_key = hmac.new(secret, b"freebird-app-mac-v1", hashlib.sha256).digest()
    mac = hmac.new(mac_key, message, hashlib.sha256).digest()
    return f'Freebird-App app="{name}", time="{stamp}", nonce="{_b64(nonce)}", mac="{_b64(mac)}"'
