"""
fingerprint.py — short public-key fingerprints for display and pinning.

We show fingerprints (not raw keys) in the UI, and pin identities + key versions
so an unexpected key change is detected. A fingerprint is the SHA-256 of a
canonical encoding of the public key, rendered as grouped hex for readability.
"""

from __future__ import annotations

import hashlib

from .rsa import RSAPublicKey
from .elgamal import ElGamalPublicKey


def _group(hex_digest: str, groups: int = 8, size: int = 4) -> str:
    chunk = hex_digest[: groups * size].upper()
    return " ".join(chunk[i:i + size] for i in range(0, len(chunk), size))


def rsa_fingerprint(pub: RSAPublicKey) -> str:
    canon = f"rsa:{pub.n}:{pub.e}".encode("utf-8")
    return _group(hashlib.sha256(canon).hexdigest())


def elgamal_fingerprint(pub: ElGamalPublicKey) -> str:
    canon = f"elgamal:{pub.params.p}:{pub.params.g}:{pub.y}".encode("utf-8")
    return _group(hashlib.sha256(canon).hexdigest())


def key_id(prefix: str, *parts: int) -> str:
    """Deterministic short key id used in envelopes and pinning (not secret)."""
    canon = (prefix + ":" + ":".join(str(p) for p in parts)).encode("utf-8")
    return prefix + "-" + hashlib.sha256(canon).hexdigest()[:16]
