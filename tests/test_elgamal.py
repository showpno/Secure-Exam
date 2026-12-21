"""Tests for hand-written ElGamal signatures."""
import pytest

from client.crypto.elgamal import (
    generate_elgamal_keypair, sign, verify, ElGamalSignature, RFC3526_GROUP14,
)
from client.crypto.numbertheory import is_probable_prime
from client.crypto.digest import sha256_bytes


@pytest.fixture(scope="module")
def key():
    return generate_elgamal_keypair()


def test_domain_prime_is_safe_prime():
    p = RFC3526_GROUP14.p
    assert p.bit_length() == 2048
    assert is_probable_prime(p, 20)
    assert is_probable_prime((p - 1) // 2, 20)  # safe prime


def test_sign_verify_roundtrip(key):
    # T-EG-SIGN
    d = sha256_bytes(b"CSE-321 Final exam paper")
    sig = sign(d, key)
    assert verify(d, sig, key.public())


def test_verify_rejects_wrong_message(key):
    sig = sign(sha256_bytes(b"paper A"), key)
    assert not verify(sha256_bytes(b"paper B"), sig, key.public())


def test_verify_rejects_tampered_signature(key):
    d = sha256_bytes(b"paper")
    sig = sign(d, key)
    assert not verify(d, ElGamalSignature(sig.r ^ 1, sig.s), key.public())
    assert not verify(d, ElGamalSignature(sig.r, sig.s ^ 1), key.public())


def test_verify_rejects_out_of_range(key):
    d = sha256_bytes(b"paper")
    sig = sign(d, key)
    p = key.params.p
    assert not verify(d, ElGamalSignature(0, sig.s), key.public())
    assert not verify(d, ElGamalSignature(p, sig.s), key.public())
    assert not verify(d, ElGamalSignature(sig.r, 0), key.public())
    assert not verify(d, ElGamalSignature(sig.r, p - 1), key.public())


def test_fresh_nonce_per_signature(key):
    d = sha256_bytes(b"same message")
    sigs = {(sign(d, key).r) for _ in range(5)}
    assert len(sigs) == 5  # r depends on k; fresh k each time


def test_wrong_key_fails(key):
    other = generate_elgamal_keypair()
    d = sha256_bytes(b"paper")
    sig = sign(d, key)
    assert not verify(d, sig, other.public())
