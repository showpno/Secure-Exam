# SecureExam — Architecture and Trust Boundaries

## Two-process split

SecureExam runs as **two distinct local processes**, both bound to loopback:

```
            ┌─────────────────────────────────────────────┐
            │  LOCAL CLIENT  (Flask + Jinja, port 5001)    │
            │  - the only place plaintext PDFs live        │
            │  - crypto module (client/crypto/*)           │
            │  - private-key bundle unlock (in memory)     │
            │  - Attacker "Try to break" engine            │
            └───────────────┬─────────────────────────────┘
                            │  ONLY sealed envelopes +
                            │  public keys cross this line
                            ▼
            ┌─────────────────────────────────────────────┐
            │  STORAGE SERVICE (Flask + SQLite, port 5002) │
            │  - stores sealed records + published pubkeys │
            │  - NO plaintext file endpoint                │
            │  - Attacker feed = server-side allowlist     │
            └─────────────────────────────────────────────┘
```

**Ports / origins / data paths (demo defaults)**

| Component | Bind | Origin | Data path |
|---|---|---|---|
| Storage service | 127.0.0.1:5002 | http://127.0.0.1:5002 | `storage/data/secureexam.sqlite3` |
| Local client | 127.0.0.1:5001 | http://127.0.0.1:5001 | `client/profiles/<login>/` |

Each demo identity gets its own client profile directory
(`client/profiles/<login>/`) holding only that identity's password-encrypted
private-key bundle. Storage keeps only public keys and sealed records.

## Data flow (teacher → controller)

1. The teacher selects a PDF **in the local client**. The plaintext never leaves
   the client process; it is held in memory, size-capped, and streamed as bounded
   raw bytes (no multipart spooling, no temp files).
2. The client computes SHA-256 over the exact bytes, signs the digest with the
   teacher's ElGamal key, generates a fresh AES-128 key + GCM nonce, encrypts the
   PDF, and wraps the AES key with the recipient controller's RSA public key
   (OAEP for 2048-bit; four-block textbook for the weak Test Controller key).
3. Only the **sealed envelope** crosses to storage. The storage API has no
   plaintext file endpoint and never sees the AES key or the unlock phrase.
4. The controller pulls the sealed record, unlocks its bundle locally, unwraps
   with RSA-CRT, authenticates + decrypts AES-GCM, recomputes the digest, and
   verifies the ElGamal signature against the pinned sender key. Only after every
   check passes are any plaintext bytes released.

## What the storage service sees

Routing metadata only: record id, sender/recipient **public** key ids, envelope
version and algorithm identifiers, timestamps, and the ciphertext blobs. It never
sees filenames in the clear (the filename is inside the authenticated envelope),
plaintext, digests in the clear, signatures tied to names, passwords, or private
keys.

## Trust boundaries and limitations

- **Enrollment trust.** A self-selected demo role cannot establish institutional
  identity; in a real deployment the public-key directory would be authority-signed.
- **Public-key directory trust.** Verification is only as good as the pinned
  public key. We pin identities + key versions and stop on an unexpected change.
- **Client device trust.** Plaintext and unlocked keys live in client process
  memory; same-machine isolation is the boundary. A compromised client host sees
  plaintext. We document this rather than claim otherwise.
- **Hand-written crypto.** RSA/ElGamal/number-theory are educational and not
  constant-time; side-channel resistance is out of scope and stated as such.
- **No independent audit.** This is a teaching project.

## Security posture (web)

Loopback bind; Host/Origin allowlist; separate sessions per port; CSRF tokens on
state-changing requests; debug mode off; restrictive CSP; `Cache-Control: no-store`;
opaque server-side sessions with logout invalidation; rate limiting on auth;
parameterized SQL; object-level authorization on every record read. TLS is
required for any non-loopback deployment (documented, not used in the local demo).
