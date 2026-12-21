"""Tests for the hand-written number-theory core."""
import pytest

from client.crypto.numbertheory import (
    egcd, mod_inverse, is_probable_prime, generate_prime,
)


def test_egcd_bezout_identity():
    for a, b in [(240, 46), (65537, 3120), (17, 3120), (99991, 12345)]:
        g, x, y = egcd(a, b)
        assert a * x + b * y == g
        from math import gcd
        assert g == gcd(a, b)


def test_mod_inverse_roundtrip():
    # T-NT-INV
    for a, m in [(65537, 999999999999), (3, 11), (17, 3120), (42, 2017)]:
        inv = mod_inverse(a, m)
        assert (a * inv) % m == 1


def test_mod_inverse_no_inverse_raises():
    with pytest.raises(ValueError):
        mod_inverse(6, 9)  # gcd(6,9)=3 != 1


def test_is_probable_prime_known_values():
    primes = [2, 3, 5, 7, 11, 13, 97, 7919, 104729, 1000003]
    composites = [1, 4, 9, 15, 21, 100, 7917, 104730, 1000005]
    for p in primes:
        assert is_probable_prime(p), p
    for c in composites:
        assert not is_probable_prime(c), c


def test_generate_prime_exact_bitlength():
    # T-NT-MR
    for bits in (24, 48, 64, 128):
        p = generate_prime(bits)
        assert p.bit_length() == bits
        assert is_probable_prime(p)


def test_generate_24bit_primes_distinct_and_small():
    # The weak Test Controller key uses two 24-bit primes -> ~48-bit modulus.
    p = generate_prime(24)
    q = generate_prime(24)
    n = p * q
    assert p.bit_length() == 24 and q.bit_length() == 24
    # Raw product of two 24-bit primes is 47 or 48 bits. (Keygen enforces an
    # exact 48-bit modulus for the weak key; see test_rsa::test_weak_key_shape.)
    assert 47 <= n.bit_length() <= 48
