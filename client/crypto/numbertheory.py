"""
numbertheory.py — hand-written number theory primitives for SecureExam.

This module is part of the "write yourself" requirement (assignment p. 3:
"Write yourself: RSA (with Miller-Rabin and CRT)"). It contains:

  * egcd / mod_inverse  — Extended Euclidean Algorithm. This is the SAME modular
    inverse routine the attack module (client/rsa_complexity_benchmark.py) calls
    to recover d = e^-1 mod phi(n). No library shortcut (assignment p. 10).
  * is_probable_prime    — Miller-Rabin probabilistic primality test.
  * generate_prime       — bit-length-parameterized prime generator built on
    Miller-Rabin. The SAME generator produces both the 2048-bit production primes
    and the 24-bit primes of the deliberately-weak Test Controller key
    (assignment p. 9); only the bit length and round count differ.

Randomness for prime generation uses the `secrets` module (CSPRNG), never the
`random` module, because these primes protect real documents in the demo.

These are educational, handwritten implementations. They are NOT constant-time
and must not be used to protect real secrets outside this teaching project.
"""

from __future__ import annotations

import secrets
from math import gcd, isqrt

__all__ = [
    "egcd",
    "mod_inverse",
    "is_probable_prime",
    "generate_prime",
    "miller_rabin_rounds_for_bits",
    "isqrt",
    "gcd",
]


# ---------------------------------------------------------------------------
# Extended Euclidean Algorithm
# ---------------------------------------------------------------------------
def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Return (g, x, y) such that a*x + b*y = g = gcd(a, b).

    Iterative Extended Euclidean Algorithm. Used for modular inversion in RSA
    key generation, in RSA-CRT, and in the attacker's key recovery. Keeping a
    single implementation means the attack uses exactly the same arithmetic the
    legitimate system uses, as the assignment requires (p. 10).
    """
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    # old_r == gcd; coefficients are old_s, old_t
    return old_r, old_s, old_t


def mod_inverse(a: int, m: int) -> int:
    """Return the modular inverse of a modulo m, i.e. x with a*x == 1 (mod m).

    Raises ValueError when the inverse does not exist (gcd(a, m) != 1). This is
    the project's single modular-inverse routine; RSA d-computation, CRT, and the
    attack's `d = e^-1 mod phi(n)` all route through here.
    """
    if m <= 0:
        raise ValueError("modulus must be positive")
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError("modular inverse does not exist (a and m not coprime)")
    return x % m


# ---------------------------------------------------------------------------
# Miller-Rabin primality
# ---------------------------------------------------------------------------
# A handful of small primes to cheaply reject obvious composites before the
# (more expensive) Miller-Rabin rounds.
_SMALL_PRIMES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
    71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139,
    149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199,
)


def miller_rabin_rounds_for_bits(bits: int) -> int:
    """Documented Miller-Rabin round counts, parameterized by key size.

    Larger moduli need fewer rounds for the same error bound because a random
    large number is far more likely to be prime, but we keep generous margins:

      * >= 2048-bit production primes: 40 rounds  (error < 4^-40, negligible)
      * >= 512-bit:                    20 rounds
      * small demo primes (e.g. 24-bit test-key primes): 24 rounds

    The 24-bit case uses MORE rounds than strictly necessary precisely because
    small candidates are cheap to test; this keeps the weak Test Controller key
    a genuine semiprime (two distinct real primes) rather than an accidental
    prime power or a composite, so the factorization demonstration is honest.
    """
    if bits >= 2048:
        return 40
    if bits >= 1024:
        return 32
    if bits >= 512:
        return 20
    return 24


def is_probable_prime(n: int, rounds: int | None = None) -> bool:
    """Miller-Rabin probabilistic primality test (hand-written).

    Deterministic for the small-prime short-circuit; otherwise probabilistic
    with `rounds` independent random witnesses drawn from a CSPRNG.
    """
    if n < 2:
        return False
    for sp in _SMALL_PRIMES:
        if n == sp:
            return True
        if n % sp == 0:
            return False

    if rounds is None:
        rounds = miller_rabin_rounds_for_bits(n.bit_length())

    # write n-1 = d * 2^r with d odd
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        # witness a in [2, n-2]
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False  # definitely composite
    return True  # probably prime


def generate_prime(bits: int, rounds: int | None = None) -> int:
    """Generate a probable prime of exactly `bits` bits using Miller-Rabin.

    The top bit is forced so the result has exactly `bits` bits, and the bottom
    bit is forced so the candidate is odd. This same function generates the
    2048-bit production primes and the 24-bit Test Controller primes; only
    `bits` (and the documented round count) changes.
    """
    if bits < 3:
        raise ValueError("bits must be >= 3 to sample a non-trivial prime")
    if rounds is None:
        rounds = miller_rabin_rounds_for_bits(bits)

    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1))  # force exact bit length (top bit)
        candidate |= 1                   # force odd (bottom bit)
        if is_probable_prime(candidate, rounds):
            return candidate
