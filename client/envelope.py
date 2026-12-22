"""
envelope.py — versioned sealed-record format for SecureExam.

A "sealed record" is everything the teacher commits to storage. It exists in two
variants, distinguished by `alg` in the header:

  * "rsa-oaep-sha256+aesgcm"      — production format, AES key wrapped with
    RSA-OAEP under a 2048-bit controller key.
  * "rsa-4block-textbook+aesgcm"  — WEAK evaluation format, AES key wrapped as
    four textbook-RSA blocks under the ~48-bit Test Controller key. Explicitly
    tagged weak; it exists only so the Task 4 factorization demo has something
    real to recover.

Byte-level layout and the canonical associated-data (AAD) construction are
documented in docs/protocol.md. The protocol-sensitive secrets — digest,
signature, original filename, and the PDF itself — live INSIDE the AES-GCM
authenticated ciphertext, so tampering with any of them fails authentication.
The header fields (record id, version, alg, key ids, nonce, wrapped key) are
bound as canonical AAD so they cannot be swapped without detection.

Nothing here logs secrets. Storage only ever receives `to_storage_json()`,
which carries ciphertext + routing metadata, never plaintext or private keys.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from .crypto.aesgcm import AESGCMCiphertext, aes_gcm_encrypt, aes_gcm_decrypt
from .crypto.digest import sha256_bytes
from .crypto.elgamal import ElGamalPrivateKey, ElGamalPublicKey, ElGamalSignature, sign, verify
from .crypto.rsa import (
    RSAPublicKey, RSAPrivateKey,
    oaep_wrap, oaep_unwrap, fourblock_wrap, fourblock_unwrap,
)

__all__ = [
    "ENVELOPE_VERSION",
    "ALG_OAEP",
    "ALG_FOURBLOCK",
    "SealedRecord",
    "InnerPayload",
    "seal_paper",
    "open_record",
    "VerifyError",
    "TamperError",
    "canonical_aad",
]

ENVELOPE_VERSION = "1"
ALG_OAEP = "rsa-oaep-sha256+aesgcm"
ALG_FOURBLOCK = "rsa-4block-textbook+aesgcm"


class VerifyError(Exception):
    """Raised for non-tamper failures (missing key, decode error, etc.)."""


class TamperError(Exception):
    """Raised when integrity/authentication/signature checks fail: Tampered."""


# ---------------------------------------------------------------------------
# Canonical associated data
# ---------------------------------------------------------------------------
def canonical_aad(
    record_id: str,
    version: str,
    alg: str,
    sender_key_id: str,
    recipient_key_id: str,
) -> bytes:
    """Deterministic AAD binding routing identity to the ciphertext.

    A compact, unambiguous, order-fixed encoding. Binding these as AAD means an
    attacker cannot re-point a sealed record at a different record id, sender, or
    recipient without the AES-GCM tag failing.
    """
    parts = [
        ("rid", record_id),
        ("v", version),
        ("alg", alg),
        ("skid", sender_key_id),
        ("rkid", recipient_key_id),
    ]
    canon = ";".join(f"{k}={v}" for k, v in parts)
    return canon.encode("utf-8")


# ---------------------------------------------------------------------------
# Inner authenticated payload (lives inside AES-GCM)
# ---------------------------------------------------------------------------
@dataclass
class InnerPayload:
    """Plaintext fields protected by AES-GCM authentication."""
    filename: str
    pdf_bytes: bytes
    paper_digest: bytes          # SHA-256 over the exact pdf_bytes
    paper_sig: ElGamalSignature  # teacher's ElGamal signature over paper_digest

    def encode(self) -> bytes:
        obj = {
            "filename": self.filename,
            "pdf_b64": _b64(self.pdf_bytes),
            "digest_hex": self.paper_digest.hex(),
            "sig_r": str(self.paper_sig.r),
            "sig_s": str(self.paper_sig.s),
        }
        return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")

    @staticmethod
    def decode(raw: bytes) -> "InnerPayload":
        obj = json.loads(raw.decode("utf-8"))
        return InnerPayload(
            filename=obj["filename"],
            pdf_bytes=_unb64(obj["pdf_b64"]),
            paper_digest=bytes.fromhex(obj["digest_hex"]),
            paper_sig=ElGamalSignature(r=int(obj["sig_r"]), s=int(obj["sig_s"])),
        )


# ---------------------------------------------------------------------------
# Sealed record (what storage sees)
# ---------------------------------------------------------------------------
@dataclass
class SealedRecord:
    record_id: str
    version: str
    alg: str
    sender_key_id: str          # teacher's ElGamal public-key id (for pinning)
    recipient_key_id: str       # controller's RSA public-key id
    nonce: bytes
    ciphertext: bytes
    tag: bytes
    wrapped_key: bytes | None           # OAEP bytes, for ALG_OAEP
    key_blocks: list[int] | None        # four ints, for ALG_FOURBLOCK
    # Separate dispatch-context signature binding recipient+record to the teacher.
    dispatch_sig: ElGamalSignature
    dispatch_digest_hex: str
    # The signature over the paper hash travels INSIDE the GCM ciphertext; it is
    # kept here only on the sender side so the dispatch receipt can show it. It
    # is never serialized to storage.
    paper_sig: ElGamalSignature | None = None

    def to_storage_json(self) -> dict[str, Any]:
        """Serializable view committed to storage (no plaintext, no secrets)."""
        return {
            "record_id": self.record_id,
            "version": self.version,
            "alg": self.alg,
            "sender_key_id": self.sender_key_id,
            "recipient_key_id": self.recipient_key_id,
            "nonce_hex": self.nonce.hex(),
            "ciphertext_hex": self.ciphertext.hex(),
            "tag_hex": self.tag.hex(),
            "wrapped_key_hex": self.wrapped_key.hex() if self.wrapped_key else None,
            "key_blocks": [str(b) for b in self.key_blocks] if self.key_blocks else None,
            "dispatch_sig_r": str(self.dispatch_sig.r),
            "dispatch_sig_s": str(self.dispatch_sig.s),
            "dispatch_digest_hex": self.dispatch_digest_hex,
        }

    @staticmethod
    def from_storage_json(obj: dict[str, Any]) -> "SealedRecord":
        return SealedRecord(
            record_id=obj["record_id"],
            version=obj["version"],
            alg=obj["alg"],
            sender_key_id=obj["sender_key_id"],
            recipient_key_id=obj["recipient_key_id"],
            nonce=bytes.fromhex(obj["nonce_hex"]),
            ciphertext=bytes.fromhex(obj["ciphertext_hex"]),
            tag=bytes.fromhex(obj["tag_hex"]),
            wrapped_key=bytes.fromhex(obj["wrapped_key_hex"]) if obj.get("wrapped_key_hex") else None,
            key_blocks=[int(b) for b in obj["key_blocks"]] if obj.get("key_blocks") else None,
            dispatch_sig=ElGamalSignature(r=int(obj["dispatch_sig_r"]), s=int(obj["dispatch_sig_s"])),
            dispatch_digest_hex=obj["dispatch_digest_hex"],
        )

    @property
    def aad(self) -> bytes:
        return canonical_aad(
            self.record_id, self.version, self.alg,
            self.sender_key_id, self.recipient_key_id,
        )


def _dispatch_digest(record_id: str, recipient_key_id: str, paper_digest: bytes) -> bytes:
    """Digest over the canonical dispatch context, bound to the paper digest.

    This is DISTINCT from the signature over the paper hash: it binds *who the
    paper was dispatched to* and *under which record id* to the teacher, so a
    valid paper cannot be silently re-addressed. Documented in docs/protocol.md.
    """
    ctx = f"dispatch:v{ENVELOPE_VERSION};rid={record_id};rkid={recipient_key_id};phash={paper_digest.hex()}"
    return sha256_bytes(ctx.encode("utf-8"))


# ---------------------------------------------------------------------------
# Seal (teacher) / open (controller)
# ---------------------------------------------------------------------------
def seal_paper(
    *,
    record_id: str,
    filename: str,
    pdf_bytes: bytes,
    aes_key: bytes,
    teacher_eg_priv: ElGamalPrivateKey,
    sender_key_id: str,
    recipient_rsa_pub: RSAPublicKey,
    recipient_key_id: str,
) -> SealedRecord:
    """Produce a sealed record: hash -> sign -> AES-GCM encrypt -> RSA-wrap key.

    Chooses the production OAEP format for 2048-bit keys and the weak four-block
    format for the ~48-bit Test Controller key, tagging `alg` accordingly.
    """
    # 1. hash exact bytes
    paper_digest = sha256_bytes(pdf_bytes)
    # 2. sign the digest (teacher's ElGamal)
    paper_sig = sign(paper_digest, teacher_eg_priv)
    # choose format by key size
    if recipient_rsa_pub.bits >= 2048:
        alg = ALG_OAEP
        wrapped_key = oaep_wrap(aes_key, recipient_rsa_pub)
        key_blocks = None
    else:
        alg = ALG_FOURBLOCK
        wrapped_key = None
        key_blocks = fourblock_wrap(aes_key, recipient_rsa_pub)
    # 3. build inner payload and AES-GCM encrypt with canonical AAD
    inner = InnerPayload(filename, pdf_bytes, paper_digest, paper_sig).encode()
    aad = canonical_aad(record_id, ENVELOPE_VERSION, alg, sender_key_id, recipient_key_id)
    box = aes_gcm_encrypt(aes_key, inner, aad)
    # extra dispatch-context signature (binds recipient + record to teacher)
    dctx = _dispatch_digest(record_id, recipient_key_id, paper_digest)
    dispatch_sig = sign(dctx, teacher_eg_priv)

    return SealedRecord(
        record_id=record_id,
        version=ENVELOPE_VERSION,
        alg=alg,
        sender_key_id=sender_key_id,
        recipient_key_id=recipient_key_id,
        nonce=box.nonce,
        ciphertext=box.ciphertext,
        tag=box.tag,
        wrapped_key=wrapped_key,
        key_blocks=key_blocks,
        dispatch_sig=dispatch_sig,
        dispatch_digest_hex=dctx.hex(),
        paper_sig=paper_sig,
    )


@dataclass
class OpenResult:
    status: str                 # "Verified"
    filename: str
    pdf_bytes: bytes
    paper_digest: bytes
    recovered_aes_key: bytes


def open_record(
    record: SealedRecord,
    *,
    recipient_rsa_priv: RSAPrivateKey,
    teacher_eg_pub: ElGamalPublicKey,
) -> OpenResult:
    """Open + fully verify a sealed record (controller side).

    Order: unwrap AES key (RSA-CRT) -> AES-GCM authenticate+decrypt (AAD bound)
    -> recompute digest and compare to signed digest -> verify ElGamal signature
    over the paper hash -> verify the dispatch-context signature. EVERY check must
    pass before any bytes are released. Raises TamperError on any modification of
    ciphertext, AAD/header, wrapped key or signature; VerifyError only for an
    unsupported envelope version (a format this client does not know).
    """
    if record.version != ENVELOPE_VERSION:
        raise VerifyError(f"unknown envelope version {record.version!r}")

    # 1. unwrap the AES key with our RSA (CRT inside both paths)
    if record.alg == ALG_OAEP:
        if record.wrapped_key is None:
            raise TamperError("OAEP record has no wrapped key (envelope modified)")
        try:
            aes_key = oaep_unwrap(record.wrapped_key, recipient_rsa_priv)
        except Exception as exc:
            raise TamperError(f"OAEP unwrap failed: {exc}") from exc
    elif record.alg == ALG_FOURBLOCK:
        if not record.key_blocks:
            raise TamperError("four-block record has no key blocks (envelope modified)")
        try:
            aes_key = fourblock_unwrap(record.key_blocks, recipient_rsa_priv)
        except Exception as exc:
            raise TamperError(f"four-block unwrap failed: {exc}") from exc
    else:
        # within envelope v1 the alg tag is AAD-bound; an unknown value means the
        # header was modified, not that the format is merely unsupported
        raise TamperError(f"unknown alg tag {record.alg!r} (envelope modified)")

    # 2. authenticate + decrypt (AAD binds header identity)
    box = AESGCMCiphertext(nonce=record.nonce, ciphertext=record.ciphertext, tag=record.tag)
    try:
        inner_raw = aes_gcm_decrypt(aes_key, box, record.aad)
    except ValueError as exc:
        raise TamperError(f"AES-GCM authentication failed: {exc}") from exc

    try:
        inner = InnerPayload.decode(inner_raw)
    except Exception as exc:
        raise TamperError(f"inner payload decode failed: {exc}") from exc

    # 3. recompute digest over exact decrypted bytes, compare to signed digest
    recomputed = sha256_bytes(inner.pdf_bytes)
    if recomputed != inner.paper_digest:
        raise TamperError("recomputed digest does not match embedded digest")

    # 4. verify ElGamal signature over the paper hash (pinned sender key)
    if not verify(inner.paper_digest, inner.paper_sig, teacher_eg_pub):
        raise TamperError("ElGamal signature over paper hash is invalid")

    # 5. verify the separate dispatch-context signature
    dctx = _dispatch_digest(record.record_id, record.recipient_key_id, inner.paper_digest)
    if dctx.hex() != record.dispatch_digest_hex:
        raise TamperError("dispatch context digest mismatch")
    if not verify(dctx, record.dispatch_sig, teacher_eg_pub):
        raise TamperError("dispatch-context signature is invalid")

    return OpenResult(
        status="Verified",
        filename=inner.filename,
        pdf_bytes=inner.pdf_bytes,
        paper_digest=inner.paper_digest,
        recovered_aes_key=aes_key,
    )


# ---------------------------------------------------------------------------
# small base64 helpers (kept local to avoid import churn)
# ---------------------------------------------------------------------------
import base64


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))
