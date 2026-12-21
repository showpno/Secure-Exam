"""
aesgcm.py — authenticated encryption for the question paper.

Assignment p. 3 allows AES from PyCryptodome. We use AES-256? No: the AES key is
the 16-byte (128-bit) key the assignment specifies for the four-block wrap, so
AES-128-GCM. GCM gives us confidentiality AND integrity (the authentication tag),
and lets us bind canonical associated data (record id, sender/recipient key ids,
version, algorithm identifiers) so a tampered envelope fails authentication
before any plaintext is produced.

Only AES and SHA-256 are taken from libraries; RSA/ElGamal/number-theory are
hand-written per the assignment.
"""

from __future__ import annotations

from dataclasses import dataclass

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

__all__ = ["AESGCMCiphertext", "aes_gcm_encrypt", "aes_gcm_decrypt", "new_aes_key", "new_nonce"]

NONCE_LEN = 12  # 96-bit nonce, the GCM-recommended size
TAG_LEN = 16


@dataclass(frozen=True)
class AESGCMCiphertext:
    nonce: bytes
    ciphertext: bytes
    tag: bytes


def new_aes_key() -> bytes:
    """Fresh random 16-byte AES key (new key for every paper, p. 6)."""
    return get_random_bytes(16)


def new_nonce() -> bytes:
    """Fresh unique 96-bit GCM nonce."""
    return get_random_bytes(NONCE_LEN)


def aes_gcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> AESGCMCiphertext:
    """Encrypt with AES-128-GCM, binding `aad` as authenticated associated data."""
    if len(key) != 16:
        raise ValueError("AES key must be 16 bytes")
    nonce = new_nonce()
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    if aad:
        cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return AESGCMCiphertext(nonce=nonce, ciphertext=ct, tag=tag)


def aes_gcm_decrypt(key: bytes, box: AESGCMCiphertext, aad: bytes = b"") -> bytes:
    """Authenticate + decrypt. Raises ValueError on tag mismatch (tamper)."""
    if len(key) != 16:
        raise ValueError("AES key must be 16 bytes")
    cipher = AES.new(key, AES.MODE_GCM, nonce=box.nonce)
    if aad:
        cipher.update(aad)
    try:
        return cipher.decrypt_and_verify(box.ciphertext, box.tag)
    except ValueError as exc:  # pragma: no cover - re-raised with clear message
        raise ValueError("AES-GCM authentication failed (tampered or wrong key)") from exc
