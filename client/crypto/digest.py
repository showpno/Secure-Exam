"""
digest.py — SHA-256 over exact bytes (assignment p. 3: SHA-256 from hashlib).

The teacher hashes the exact PDF bytes; the controller recomputes the digest over
the exact decrypted bytes and compares against the signed digest. "Exact bytes"
matters: any re-encoding would change the hash and (correctly) read as tampering.
"""

from __future__ import annotations

import hashlib

__all__ = ["sha256_bytes", "sha256_hex", "digest_to_int"]


def sha256_bytes(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of `data`."""
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_to_int(digest: bytes) -> int:
    """Big-endian integer encoding of a digest, for ElGamal signing.

    Fixed, unambiguous encoding so signer and verifier agree on the message
    integer (assignment: "specify digest-to-integer encoding").
    """
    return int.from_bytes(digest, "big")
