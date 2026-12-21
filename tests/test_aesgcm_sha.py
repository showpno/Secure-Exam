"""Known-answer tests for SHA-256 and round-trip/tamper tests for AES-GCM."""
import hashlib
import pytest

from client.crypto.digest import sha256_bytes, sha256_hex
from client.crypto.aesgcm import (
    aes_gcm_encrypt, aes_gcm_decrypt, new_aes_key, AESGCMCiphertext,
)


def test_sha256_known_answer():
    # T-SHA-KAT: NIST/FIPS 180-4 well-known vectors.
    assert sha256_hex(b"") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert sha256_hex(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    assert sha256_bytes(b"abc") == hashlib.sha256(b"abc").digest()


def test_aes_gcm_roundtrip_with_aad():
    # T-AES-KAT (round trip + AAD binding)
    key = new_aes_key()
    pt = b"CSE-321 Final exam question paper (synthetic)."
    aad = b"record=42;v=1"
    box = aes_gcm_encrypt(key, pt, aad)
    assert aes_gcm_decrypt(key, box, aad) == pt


def test_aes_gcm_tamper_ciphertext_fails():
    key = new_aes_key()
    box = aes_gcm_encrypt(key, b"secret paper", b"aad")
    bad = AESGCMCiphertext(box.nonce, box.ciphertext[:-1] + bytes([box.ciphertext[-1] ^ 1]), box.tag)
    with pytest.raises(ValueError):
        aes_gcm_decrypt(key, bad, b"aad")


def test_aes_gcm_tamper_aad_fails():
    key = new_aes_key()
    box = aes_gcm_encrypt(key, b"secret paper", b"aad")
    with pytest.raises(ValueError):
        aes_gcm_decrypt(key, box, b"different-aad")


def test_aes_gcm_wrong_key_fails():
    box = aes_gcm_encrypt(new_aes_key(), b"secret", b"")
    with pytest.raises(ValueError):
        aes_gcm_decrypt(new_aes_key(), box, b"")
