from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SENSITIVE_KEYS = {
    "api_key",
    "password",
    "secret",
    "token",
    "x-api-key",
    "authorization",
    "private_key",
    "passphrase",
    "psk",
}


def _derive_aes_key(raw_key: str) -> bytes:
    """Derive a deterministic 32-byte AES-256 key from either base64 or arbitrary secret text."""
    try:
        decoded = base64.urlsafe_b64decode(raw_key.encode("utf-8"))
        if len(decoded) == 32:
            return decoded
    except Exception:
        pass
    return hashlib.sha256(raw_key.encode("utf-8")).digest()


class SecretVault:
    """AES-256-GCM envelope encryption for storing connector credentials at rest."""

    def __init__(self, master_key: str) -> None:
        self._key = _derive_aes_key(master_key)
        self._aead = AESGCM(self._key)

    def encrypt_dict(self, payload: dict[str, Any]) -> str:
        nonce = os.urandom(12)
        plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ciphertext = self._aead.encrypt(nonce, plaintext, None)
        return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")

    def decrypt_dict(self, token: str) -> dict[str, Any]:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        nonce, ciphertext = raw[:12], raw[12:]
        plaintext = self._aead.decrypt(nonce, ciphertext, None)
        return json.loads(plaintext.decode("utf-8"))


def hash_password(password: str) -> str:
    """Hash password with stdlib scrypt (no external bcrypt/passlib dependency issues)."""
    salt = os.urandom(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return (
        f"scrypt$16384$8$1$"
        f"{base64.urlsafe_b64encode(salt).decode('ascii')}$"
        f"{base64.urlsafe_b64encode(derived).decode('ascii')}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, n_s, r_s, p_s, salt_b64, dk_b64 = stored_hash.split("$")
        if algo != "scrypt":
            return False
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(dk_b64.encode("ascii"))
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def redact_secrets(data: Any) -> Any:
    """Recursively scrub sensitive keys before logging, returning, or exporting payloads."""
    if isinstance(data, dict):
        cleaned: dict[str, Any] = {}
        for k, v in data.items():
            if str(k).lower() in SENSITIVE_KEYS:
                cleaned[k] = "***REDACTED***"
            else:
                cleaned[k] = redact_secrets(v)
        return cleaned
    if isinstance(data, list):
        return [redact_secrets(item) for item in data]
    return data
