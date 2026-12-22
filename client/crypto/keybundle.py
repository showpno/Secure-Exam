"""
keybundle.py — local, password-encrypted private-key bundle.

Private keys never leave the client. They are stored in a versioned, authenticated
bundle file encrypted with a key derived from the user's passphrase via Argon2id
(a maintained, memory-hard KDF — a framework-security dependency, distinct from
the assigned hand-written algorithms). The passphrase (the "unlock phrase") is
NEVER transmitted to storage.

File format (JSON):
  {
    "format": "secureexam-bundle",
    "version": 1,
    "kdf": {"name": "argon2id", "time_cost":…, "memory_cost":…, "parallelism":…,
            "salt_b64": …, "hash_len": 32},
    "cipher": "aes-128-gcm",
    "nonce_b64": …, "ct_b64": …, "tag_b64": …
  }

The file is written with 0600 permissions. The authenticated ciphertext means a
wrong passphrase (or a tampered bundle) fails to decrypt rather than silently
returning garbage.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import stat
from dataclasses import dataclass

from argon2.low_level import hash_secret_raw, Type
from Crypto.Cipher import AES

BUNDLE_FORMAT = "secureexam-bundle"
BUNDLE_VERSION = 1

# Argon2id parameters (documented, versioned). Modest memory so the demo runs on
# constrained machines while staying memory-hard.
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 64 * 1024   # 64 MiB
ARGON2_PARALLELISM = 2
ARGON2_HASH_LEN = 16             # 128-bit bundle key (AES-128-GCM)
SALT_LEN = 16


class BundleError(Exception):
    pass


@dataclass
class KdfParams:
    time_cost: int
    memory_cost: int
    parallelism: int
    salt: bytes
    hash_len: int


def _derive_key(passphrase: str, kdf: KdfParams) -> bytes:
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=kdf.salt,
        time_cost=kdf.time_cost,
        memory_cost=kdf.memory_cost,
        parallelism=kdf.parallelism,
        hash_len=kdf.hash_len,
        type=Type.ID,
    )


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def create_bundle(path: str, passphrase: str, payload: dict) -> None:
    """Encrypt `payload` (a JSON-serializable dict) to `path` under `passphrase`."""
    if not passphrase:
        raise BundleError("passphrase must not be empty")
    kdf = KdfParams(
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        salt=os.urandom(SALT_LEN),
        hash_len=ARGON2_HASH_LEN,
    )
    key = _derive_key(passphrase, kdf)
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    nonce = os.urandom(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(raw)
    doc = {
        "format": BUNDLE_FORMAT,
        "version": BUNDLE_VERSION,
        "kdf": {
            "name": "argon2id",
            "time_cost": kdf.time_cost,
            "memory_cost": kdf.memory_cost,
            "parallelism": kdf.parallelism,
            "salt_b64": _b64(kdf.salt),
            "hash_len": kdf.hash_len,
        },
        "cipher": "aes-128-gcm",
        "nonce_b64": _b64(nonce),
        "ct_b64": _b64(ct),
        "tag_b64": _b64(tag),
    }
    write_private_file(path, json.dumps(doc).encode("utf-8"))


def write_private_file(path: str, data: bytes) -> None:
    """Write `data` so the file is owner-only (0600) from the moment it exists.

    The parent directory is created 0700, the bytes go to a temp file opened with
    O_CREAT|O_EXCL and mode 0600 (no window with default-umask permissions), then
    the temp file atomically replaces the target, so a crash never leaves a
    half-written bundle behind.
    """
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, mode=0o700, exist_ok=True)
    try:
        os.chmod(d, stat.S_IRWXU)  # 0700
    except OSError:
        pass
    tmp = f"{path}.tmp-{os.getpid()}-{secrets.token_hex(4)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, stat.S_IRUSR | stat.S_IWUSR)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)  # 0600 (umask-independent)
    except OSError:
        pass  # best effort on platforms without POSIX perms


def open_bundle(path: str, passphrase: str) -> dict:
    """Decrypt and return the payload dict. Raises BundleError on wrong passphrase."""
    if not os.path.exists(path):
        raise BundleError("bundle file not found")
    with open(path, "r", encoding="utf-8") as f:
        doc = json.load(f)
    if doc.get("format") != BUNDLE_FORMAT:
        raise BundleError("not a SecureExam bundle")
    if doc.get("version") != BUNDLE_VERSION:
        raise BundleError(f"unsupported bundle version {doc.get('version')}")
    k = doc["kdf"]
    kdf = KdfParams(
        time_cost=k["time_cost"],
        memory_cost=k["memory_cost"],
        parallelism=k["parallelism"],
        salt=_unb64(k["salt_b64"]),
        hash_len=k["hash_len"],
    )
    key = _derive_key(passphrase, kdf)
    cipher = AES.new(key, AES.MODE_GCM, nonce=_unb64(doc["nonce_b64"]))
    try:
        raw = cipher.decrypt_and_verify(_unb64(doc["ct_b64"]), _unb64(doc["tag_b64"]))
    except ValueError as exc:
        raise BundleError("wrong passphrase or corrupted bundle") from exc
    return json.loads(raw.decode("utf-8"))


def bundle_exists(path: str) -> bool:
    return os.path.exists(path)
