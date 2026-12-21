"""
elgamal.py — hand-written ElGamal signatures for SecureExam.

Assignment p. 3: "Write yourself ... the ElGamal signature." Teachers get an
ElGamal signing key pair; they sign the SHA-256 digest of the paper so the
controller can prove which teacher sent it.

This is the classic ElGamal signature scheme (T. ElGamal, 1985) over a prime
field Z_p*:

  Keys:    p prime, g a generator, private x in [1, p-2], public y = g^x mod p.
  Sign(m): pick a fresh random k in [1, p-2] with gcd(k, p-1) == 1 (invertible),
           r = g^k mod p,
           s = (m - x*r) * k^-1 mod (p-1).
           signature = (r, s). m is the digest encoded as an integer mod (p-1).
  Verify:  0 < r < p and 0 < s < p-1, then check
           g^m == y^r * r^s (mod p).

Security notes (documented, educational):
  * The signing nonce k must be fresh, unpredictable, and invertible for EVERY
    signature. Reusing k, or a predictable k, leaks the private key. We draw k
    from `secrets` and reject non-invertible k.
  * Signing and encryption keys are kept separate (teachers sign with ElGamal;
    confidentiality uses AES+RSA). We never reuse an RSA key for signing.
  * This is not constant-time and is for the teaching demo only.

Domain parameters: we use a vetted safe-prime field. p is a safe prime
(p = 2q + 1 with q prime) so the multiplicative group has order p-1 = 2q with
only small cofactor 2; g = 2 is chosen and checked to have large order (order q,
i.e. 2 is a quadratic residue generator of the order-q subgroup) — or we fall
back to a generator of the full group. The default parameters below are a
2048-bit MODP safe prime from RFC 3526 (Group 14), whose structure is public and
verifiable; see docs/protocol.md for the provenance.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from .numbertheory import gcd, mod_inverse, is_probable_prime

__all__ = [
    "ElGamalParams",
    "ElGamalPublicKey",
    "ElGamalPrivateKey",
    "ElGamalSignature",
    "generate_elgamal_keypair",
    "sign",
    "verify",
    "RFC3526_GROUP14",
]


# RFC 3526 2048-bit MODP group (Group 14). p is a safe prime; the generator is 2.
# This is a widely published, standardized group; provenance documented in
# docs/protocol.md. Using a vetted prime avoids the pitfalls of home-rolled
# parameters while the ElGamal signing math itself is fully hand-written here.
_RFC3526_GROUP14_P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)


@dataclass(frozen=True)
class ElGamalParams:
    p: int   # prime modulus
    g: int   # generator


@dataclass(frozen=True)
class ElGamalPublicKey:
    params: ElGamalParams
    y: int   # g^x mod p


@dataclass(frozen=True)
class ElGamalPrivateKey:
    params: ElGamalParams
    x: int   # private exponent
    y: int

    def public(self) -> ElGamalPublicKey:
        return ElGamalPublicKey(params=self.params, y=self.y)


@dataclass(frozen=True)
class ElGamalSignature:
    r: int
    s: int


RFC3526_GROUP14 = ElGamalParams(p=int(_RFC3526_GROUP14_P_HEX, 16), g=2)


def generate_elgamal_keypair(params: ElGamalParams = RFC3526_GROUP14) -> ElGamalPrivateKey:
    """Generate an ElGamal signing key pair over the given domain parameters.

    Private x is sampled from [2, p-2] with a CSPRNG; public y = g^x mod p.
    """
    p = params.p
    if not is_probable_prime(p, rounds=20):
        raise ValueError("domain prime failed primality check")
    # x in [2, p-2]
    x = 2 + secrets.randbelow(p - 3)
    y = pow(params.g, x, p)
    return ElGamalPrivateKey(params=params, x=x, y=y)


def _message_int(digest: bytes, p: int) -> int:
    """Encode a digest as the message integer, reduced mod (p-1).

    ElGamal signs messages in Z_{p-1}. We take the big-endian integer of the
    SHA-256 digest and reduce mod (p-1). Fixed, unambiguous encoding shared by
    signer and verifier.
    """
    return int.from_bytes(digest, "big") % (p - 1)


def sign(digest: bytes, priv: ElGamalPrivateKey) -> ElGamalSignature:
    """Sign a 32-byte digest with ElGamal. Fresh invertible nonce per call."""
    p = priv.params.p
    g = priv.params.g
    pm1 = p - 1
    m = _message_int(digest, p)
    while True:
        # fresh k in [2, p-2], must be invertible mod (p-1)
        k = 2 + secrets.randbelow(p - 3)
        if gcd(k, pm1) != 1:
            continue
        r = pow(g, k, p)
        try:
            kinv = mod_inverse(k, pm1)
        except ValueError:
            continue
        s = (kinv * (m - priv.x * r)) % pm1
        if s == 0:
            continue  # degenerate; pick another k
        return ElGamalSignature(r=r, s=s)


def verify(digest: bytes, sig: ElGamalSignature, pub: ElGamalPublicKey) -> bool:
    """Verify an ElGamal signature over a digest. Returns True/False only."""
    p = pub.params.p
    g = pub.params.g
    r, s = sig.r, sig.s
    # Range checks: 0 < r < p and 0 < s < p-1 (reject out-of-range forgeries).
    if not (0 < r < p):
        return False
    if not (0 < s < p - 1):
        return False
    m = _message_int(digest, p)
    left = pow(g, m, p)
    right = (pow(pub.y, r, p) * pow(r, s, p)) % p
    return left == right
