"""Tests for hand-written RSA: keygen, CRT, OAEP, four-block weak wrap."""
import pytest

from client.crypto.rsa import (
    generate_rsa_keypair, rsa_encrypt_int, rsa_crt_decrypt,
    oaep_wrap, oaep_unwrap, fourblock_wrap, fourblock_unwrap,
    AES_KEY_LEN, PUBLIC_EXPONENT,
)


# A single 2048-bit key is expensive; generate once per module.
@pytest.fixture(scope="module")
def prod_key():
    return generate_rsa_keypair(2048)


@pytest.fixture(scope="module")
def weak_key():
    return generate_rsa_keypair(48, prime_bits=24)


def test_prod_key_shape(prod_key):
    # T-RSA-GEN
    assert prod_key.n.bit_length() == 2048
    assert prod_key.e == PUBLIC_EXPONENT
    assert prod_key.p != prod_key.q
    assert prod_key.p * prod_key.q == prod_key.n


def test_crt_matches_plain_rsa(prod_key):
    # T-CRT-01: CRT decryption equals direct exponentiation.
    for m in [0, 1, 2, 12345, prod_key.n - 1, 0xDEADBEEFCAFE % prod_key.n]:
        c = rsa_encrypt_int(m, prod_key.public())
        via_crt = rsa_crt_decrypt(c, prod_key)
        via_plain = pow(c, prod_key.d, prod_key.n)
        assert via_crt == via_plain == m


def test_oaep_roundtrip_including_leading_zero(prod_key):
    # T-OAEP-01 + leading-zero AES key
    for key in [b"\x00" * AES_KEY_LEN, b"\x00\x01" + b"\xAB" * 14,
                bytes(range(16))]:
        wrapped = oaep_wrap(key, prod_key.public())
        assert oaep_unwrap(wrapped, prod_key) == key


def test_oaep_rejects_weak_key(weak_key):
    with pytest.raises(ValueError):
        oaep_wrap(b"\x00" * 16, weak_key.public())


def test_weak_key_shape(weak_key):
    # T-RSA-WEAK
    assert weak_key.n.bit_length() == 48
    assert weak_key.p.bit_length() == 24
    assert weak_key.q.bit_length() == 24


def test_fourblock_roundtrip_normal_unwrap(weak_key):
    # T-4BLK-02: Test Controller can legitimately open its own papers.
    key = bytes(range(16))
    blocks = fourblock_wrap(key, weak_key.public())
    assert len(blocks) == 4
    assert fourblock_unwrap(blocks, weak_key) == key


def test_fourblock_leading_zero_blocks(weak_key):
    key = b"\x00\x00\x00\x01" + b"\x00\x00\x00\x02" + b"\xFF" * 8
    blocks = fourblock_wrap(key, weak_key.public())
    assert fourblock_unwrap(blocks, weak_key) == key
