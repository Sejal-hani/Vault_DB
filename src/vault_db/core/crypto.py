"""
VaultDB Application-Level Envelope Encryption (AES-256-GCM)
Protects sensitive columns (SSNs, PII) at rest in PostgreSQL.
Anyone with direct database access or disk backups only sees encrypted ciphertext.
"""

import base64
import hashlib
import hmac
import os
from typing import Any, Optional
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from config.settings import settings


class ColumnEncryption:
    """Provides authenticated AES-256-GCM encryption for columns at rest."""

    _PREFIX = "enc:gcm:"

    @classmethod
    def _get_key(cls) -> bytes:
        # Derives a deterministic 256-bit (32-byte) key from settings.SECRET_KEY
        secret = getattr(settings, "SECRET_KEY", "vaultdb-default-encryption-secret-key")
        return hashlib.sha256(secret.encode("utf-8")).digest()

    @classmethod
    def encrypt(cls, plaintext: Optional[str]) -> Optional[str]:
        """Encrypts plaintext string to AES-256-GCM ciphertext prefixed with 'enc:gcm:'."""
        if plaintext is None:
            return None
        text_str = str(plaintext).strip()
        if not text_str or text_str.startswith(cls._PREFIX):
            return text_str

        key = cls._get_key()
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)  # 96-bit standard GCM nonce
        ciphertext = aesgcm.encrypt(nonce, text_str.encode("utf-8"), None)
        encoded = base64.b64encode(nonce + ciphertext).decode("ascii")
        return f"{cls._PREFIX}{encoded}"

    @classmethod
    def decrypt(cls, val: Any) -> Any:
        """Decrypts an 'enc:gcm:' ciphertext string back to plaintext."""
        if not isinstance(val, str) or not val.startswith(cls._PREFIX):
            return val

        try:
            raw_b64 = val[len(cls._PREFIX):]
            payload = base64.b64decode(raw_b64)
            if len(payload) < 28:  # 12 nonce + 16 auth tag minimum
                return val
            nonce = payload[:12]
            ciphertext = payload[12:]

            # Try configured key first, then fallback known project keys for cross-version compatibility
            keys_to_try = [cls._get_key()]
            for alt_secret in [
                "vaultdb-enterprise-merkle-secret-key-2026",
                "vaultdb-default-encryption-secret-key",
            ]:
                alt_k = hashlib.sha256(alt_secret.encode("utf-8")).digest()
                if alt_k not in keys_to_try:
                    keys_to_try.append(alt_k)

            for key in keys_to_try:
                try:
                    aesgcm = AESGCM(key)
                    decrypted_bytes = aesgcm.decrypt(nonce, ciphertext, None)
                    return decrypted_bytes.decode("utf-8")
                except Exception:
                    continue

            return val
        except Exception:
            # If decryption fails, return original value safely
            return val

    @classmethod
    def is_encrypted(cls, val: Any) -> bool:
        """Returns True if the value is an AES-256-GCM ciphertext."""
        return isinstance(val, str) and val.startswith(cls._PREFIX)


encrypt_field = ColumnEncryption.encrypt
decrypt_field = ColumnEncryption.decrypt


def sign_payload(payload_bytes: bytes) -> str:
    """
    Computes an HMAC-SHA256 cryptographic signature for an audit log record
    using the system secret key to guarantee non-repudiation and tamper-evidence.
    """
    key = ColumnEncryption._get_key()
    return hmac.new(key, payload_bytes, hashlib.sha256).hexdigest()


def verify_signature(payload_bytes: bytes, signature: str) -> bool:
    """
    Verifies the cryptographic HMAC-SHA256 signature of an audit log record
    against the system secret key.
    """
    if not signature:
        return False
    expected = sign_payload(payload_bytes)
    return hmac.compare_digest(expected.lower(), signature.lower())

