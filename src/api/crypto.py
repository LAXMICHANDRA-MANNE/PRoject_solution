"""Authenticated symmetric field encryption (Encrypt-then-MAC) and DSN redaction."""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Optional
from urllib.parse import urlparse, urlunparse

from config.settings import settings

_PREFIX = "enc_v1"


def _derive_keys(master_secret: str) -> tuple[bytes, bytes]:
    raw = master_secret.encode("utf-8")
    enc_key = hmac.new(raw, b"bfsi-field-encryption-key-v1", hashlib.sha256).digest()
    mac_key = hmac.new(raw, b"bfsi-field-mac-key-v1", hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream(enc_key: bytes, iv: bytes, length: int) -> bytes:
    blocks = bytearray()
    counter = 0
    while len(blocks) < length:
        ctr_bytes = counter.to_bytes(4, "big")
        blocks.extend(hmac.new(enc_key, iv + ctr_bytes, hashlib.sha256).digest())
        counter += 1
    return bytes(blocks[:length])


def encrypt_secret(plaintext: str, master_secret: Optional[str] = None) -> str:
    """Encrypt a sensitive string using SHA256-CTR + HMAC-SHA256 (Encrypt-then-MAC)."""
    if plaintext == "":
        return ""
    secret = master_secret or settings.data_encryption_key
    enc_key, mac_key = _derive_keys(secret)
    iv = os.urandom(16)
    pt_bytes = plaintext.encode("utf-8")
    stream = _keystream(enc_key, iv, len(pt_bytes))
    ct_bytes = bytes(a ^ b for a, b in zip(pt_bytes, stream))
    mac = hmac.new(mac_key, iv + ct_bytes, hashlib.sha256).hexdigest()
    return f"{_PREFIX}${iv.hex()}${ct_bytes.hex()}${mac}"


def decrypt_secret(token: str, master_secret: Optional[str] = None) -> str:
    """Verify HMAC-SHA256 tag in constant time and decrypt a stored field."""
    if token == "":
        return ""
    parts = token.split("$")
    if len(parts) != 4 or parts[0] != _PREFIX:
        raise ValueError("Unsupported encrypted token format.")
    _, iv_hex, ct_hex, expected_mac = parts
    iv = bytes.fromhex(iv_hex)
    ct_bytes = bytes.fromhex(ct_hex)
    secret = master_secret or settings.data_encryption_key
    enc_key, mac_key = _derive_keys(secret)
    actual_mac = hmac.new(mac_key, iv + ct_bytes, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(actual_mac, expected_mac):
        raise ValueError("Encrypted field authentication check failed.")
    stream = _keystream(enc_key, iv, len(ct_bytes))
    pt_bytes = bytes(a ^ b for a, b in zip(ct_bytes, stream))
    return pt_bytes.decode("utf-8")


def redact_dsn(dsn: str) -> str:
    """Mask embedded credentials inside a SQLAlchemy connection URL for safe display."""
    parsed = urlparse(dsn)
    if not parsed.password:
        return dsn
    host_part = parsed.hostname or ""
    if parsed.port:
        host_part = f"{host_part}:{parsed.port}"
    user_part = parsed.username or ""
    netloc = f"{user_part}:***@{host_part}" if user_part else f"***@{host_part}"
    return urlunparse(parsed._replace(netloc=netloc))
