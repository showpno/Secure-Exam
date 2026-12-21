"""
rsa.py — hand-written RSA for SecureExam (assignment p. 3: "Write yourself: RSA").

Covers:
  * generate_rsa_keypair(bits)      — key generation via the project's own
    Miller-Rabin generator. bits=2048 for production (Teacher / Exam Controller);
    bits=48 (two 24-bit primes) for the deliberately-weak Test Controller key.
  * rsa_crt_decrypt                 — RSA decryption accelerated with the Chinese
    Remainder Theorem (assignment p. 3 "Faster decryption: RSA with CRT").
  * oaep_wrap / oaep_unwrap         — RFC 8017 RSAES-OAEP (SHA-256 + MGF1) for
    wrapping the 16-byte AES key under a *production* 2048-bit key. Implemented
    on top of PyCryptodome's vetted OAEP (framework dependency), with our own
    key objects. Documented as a design choice.
  * fourblock_wrap / fourblock_unwrap — the deliberately-insecure textbook wrap
    used ONLY for the ~48-bit Test Controller key, where OAEP cannot be used
    because the modulus (~48 bits) is far smaller than an OAEP-padded block.
    The 16-byte AES key is split into four 4-byte integers m1..m4, each wrapped
    as c_i = m_i^e mod n. This exists purely so the factorization demonstration
    (Task 4) has something real to recover. It is marked as a weak format in the
    envelope's algorithm identifiers and is never used on production keys.

Textbook (unpadded) RSA is confined to the four-block weak format. Production
key wrapping always uses OAEP.
"""

from __future__ import annotations

from dataclasses import dataclass

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA as _PyRSA

from .numbertheory import generate_prime, mod_inverse, miller_rabin_rounds_for_bits

__all__ = [
    "RSAPublicKey",
    "RSAPrivateKey",
    "generate_rsa_keypair",
    "rsa_encrypt_int",
    "rsa_crt_decrypt",
    "oaep_wrap",
    "oaep_unwrap",
    "fourblock_wrap",
    "fourblock_unwrap",
    "AES_KEY_LEN",
    "FOURBLOCK_BLOCK_LEN",
    "FOURBLOCK_COUNT",
]

PUBLIC_EXPONENT = 65537
AES_KEY_LEN = 16            # 128-bit AES key
FOURBLOCK_BLOCK_LEN = 4     # 4 bytes per weak-wrap block
FOURBLOCK_COUNT = 4         # four blocks -> 16-byte AES key


@dataclass(frozen=True)
class RSAPublicKey:
    """RSA public key (n, e). Safe to publish."""
    n: int
    e: int

    @property
    def bits(self) -> int:
        return self.n.bit_length()


@dataclass(frozen=True)
class RSAPrivateKey:
    """RSA private key with CRT parameters.

    p, q       : the two prime factors
    d          : private exponent
    dp, dq     : d mod (p-1), d mod (q-1)
    qinv       : q^-1 mod p
    """
    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int

    @property
    def bits(self) -> int:
        return self.n.bit_length()

    def public(self) -> RSAPublicKey:
        return RSAPublicKey(n=self.n, e=self.e)


def generate_rsa_keypair(
    bits: int = 2048,
    e: int = PUBLIC_EXPONENT,
    *,
    prime_bits: int | None = None,
) -> RSAPrivateKey:
    """Generate an RSA key pair of the requested modulus size.

    For production keys (bits=2048) each prime is `bits // 2` bits and the
    modulus is checked to be exactly `bits` bits. For the weak Test Controller
    key, pass bits=48 (or prime_bits=24): two 24-bit Miller-Rabin primes give an
    ~48-bit modulus. The same Miller-Rabin generator is used for both; only the
    size and documented round count change.

    Guarantees:
      * p != q, both probable-prime (Miller-Rabin)
      * gcd(e, phi) == 1 so d exists
      * for production sizes, n has exactly `bits` bits
      * CRT parameters are verified by a round-trip before the key is returned
    """
    if prime_bits is None:
        if bits % 2 != 0:
            raise ValueError("bits must be even when prime_bits is not given")
        prime_bits = bits // 2

    rounds = miller_rabin_rounds_for_bits(prime_bits)
    # Enforce an exact modulus bit length. For production (2048) this is the
    # standard requirement; for the weak key (bits=48, two 24-bit primes) it
    # keeps n at a full 48 bits so the Page 9 comparison table's "48 bits" label
    # is literally accurate, while the primes stay genuine 24-bit MR primes.
    exact_modulus = True

    while True:
        p = generate_prime(prime_bits, rounds)
        q = generate_prime(prime_bits, rounds)
        if p == q:
            continue
        n = p * q
        if exact_modulus and n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if phi % e == 0:
            continue  # e not coprime with phi
        try:
            d = mod_inverse(e, phi)
        except ValueError:
            continue
        # Order p > q for the standard qinv = q^-1 mod p formulation.
        if p < q:
            p, q = q, p
        dp = d % (p - 1)
        dq = d % (q - 1)
        qinv = mod_inverse(q, p)
        key = RSAPrivateKey(n=n, e=e, d=d, p=p, q=q, dp=dp, dq=dq, qinv=qinv)
        # Verify CRT output before use (assignment p. 3 "Check CRT output").
        sample = 0xDEADBEEF % n
        if rsa_crt_decrypt(rsa_encrypt_int(sample, key.public()), key) == sample:
            return key
        # extremely unlikely; regenerate on failure


def rsa_encrypt_int(m: int, pub: RSAPublicKey) -> int:
    """Raw RSA primitive: c = m^e mod n. (Used internally and by four-block wrap.)"""
    if not (0 <= m < pub.n):
        raise ValueError("message integer out of range for modulus")
    return pow(m, pub.e, pub.n)


def rsa_crt_decrypt(c: int, priv: RSAPrivateKey) -> int:
    """RSA decryption via the Chinese Remainder Theorem.

    Instead of m = c^d mod n, we compute the exponentiation modulo p and q
    separately (with the smaller exponents dp, dq) and recombine:

        m1 = c^dp mod p
        m2 = c^dq mod q
        h  = qinv * (m1 - m2) mod p
        m  = m2 + h * q

    This is ~4x faster than the direct exponentiation and is required by the
    assignment ("RSA with CRT", p. 3 / p. 7).
    """
    if not (0 <= c < priv.n):
        raise ValueError("ciphertext integer out of range for modulus")
    m1 = pow(c, priv.dp, priv.p)
    m2 = pow(c, priv.dq, priv.q)
    h = (priv.qinv * (m1 - m2)) % priv.p
    return m2 + h * priv.q


# ---------------------------------------------------------------------------
# Production key wrap: RSAES-OAEP (SHA-256 + MGF1)
# ---------------------------------------------------------------------------
def _to_pycryptodome(priv: RSAPrivateKey | None = None,
                     pub: RSAPublicKey | None = None):
    """Adapt our key objects to a PyCryptodome key for OAEP only.

    OAEP (padding, MGF1, strict decoding) is delicate; RFC 8017 compliance is a
    framework-security concern, distinct from the assigned hand-written RSA core.
    We therefore layer OAEP on PyCryptodome while still using our own keygen,
    our own CRT for verification, and our own arithmetic everywhere else.
    """
    if priv is not None:
        return _PyRSA.construct(
            (priv.n, priv.e, priv.d, priv.p, priv.q),
            consistency_check=True,
        )
    if pub is not None:
        return _PyRSA.construct((pub.n, pub.e))
    raise ValueError("either priv or pub must be given")


def oaep_wrap(aes_key: bytes, pub: RSAPublicKey) -> bytes:
    """Wrap a 16-byte AES key under a production RSA public key with OAEP-SHA256.

    Returns the fixed-length ciphertext (same length as the modulus in bytes).
    """
    if len(aes_key) != AES_KEY_LEN:
        raise ValueError(f"AES key must be {AES_KEY_LEN} bytes")
    if pub.bits < 2048:
        raise ValueError("OAEP wrap is only for production (>=2048-bit) keys")
    cipher = PKCS1_OAEP.new(_to_pycryptodome(pub=pub), hashAlgo=SHA256)
    return cipher.encrypt(aes_key)


def oaep_unwrap(wrapped: bytes, priv: RSAPrivateKey) -> bytes:
    """Unwrap an OAEP-wrapped AES key. Raises on any decoding failure (generic)."""
    cipher = PKCS1_OAEP.new(_to_pycryptodome(priv=priv), hashAlgo=SHA256)
    return cipher.decrypt(wrapped)


# ---------------------------------------------------------------------------
# Weak evaluation key wrap: textbook four-block (Test Controller only)
# ---------------------------------------------------------------------------
def fourblock_wrap(aes_key: bytes, pub: RSAPublicKey) -> list[int]:
    """Deliberately-insecure textbook wrap for the ~48-bit Test Controller key.

    The 16-byte AES key is split into four 4-byte big-endian integers
    m1..m4 (each < 2^32, hence < the ~48-bit modulus) and each is wrapped as
    c_i = m_i^e mod n. Returns [c1, c2, c3, c4].

    This has NO padding and is trivially breakable once n is factored; that is
    the entire point of the Task 4 demonstration. It is used ONLY for the weak
    evaluation key and is tagged as a weak format in the envelope.
    """
    if len(aes_key) != AES_KEY_LEN:
        raise ValueError(f"AES key must be {AES_KEY_LEN} bytes")
    blocks = []
    for i in range(FOURBLOCK_COUNT):
        chunk = aes_key[i * FOURBLOCK_BLOCK_LEN:(i + 1) * FOURBLOCK_BLOCK_LEN]
        m = int.from_bytes(chunk, "big")
        if m >= pub.n:
            # Would corrupt on reduction; the ~48-bit modulus is comfortably
            # larger than 2^32 so this should never trigger, but we check.
            raise ValueError("block integer exceeds modulus; weak key too small")
        blocks.append(rsa_encrypt_int(m, pub))
    return blocks


def fourblock_unwrap(blocks: list[int], priv: RSAPrivateKey) -> bytes:
    """Legitimate (non-attack) unwrap of a four-block weak envelope.

    Lets the Test Controller itself open papers sent to it: m_i = c_i^d mod n
    via CRT, reassembled into the 16-byte AES key. The attacker's recovery in
    rsa_complexity_benchmark.py performs the same reassembly but with a d it
    derived by factoring n, not a d it was given.
    """
    if len(blocks) != FOURBLOCK_COUNT:
        raise ValueError("expected exactly four blocks")
    out = bytearray()
    for c in blocks:
        m = rsa_crt_decrypt(c, priv)
        out += int(m).to_bytes(FOURBLOCK_BLOCK_LEN, "big")
    if len(out) != AES_KEY_LEN:
        raise ValueError("reassembled key has wrong length")
    return bytes(out)
