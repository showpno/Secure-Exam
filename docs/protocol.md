# SecureExam — Envelope Protocol (v1)

This document defines the versioned sealed-record format committed to storage,
the byte-level encodings, the canonical associated data, and the two wrap
variants. Implemented in `client/envelope.py`.

## Versioning

- `version = "1"`. Unknown versions are rejected (`VerifyError` → UI status
  *Unable to verify*: a format this client does not know, not evidence of tampering).
- Inside v1, an unknown `alg` tag, a missing `wrapped_key_hex` / `key_blocks`,
  or a stored record that no longer parses is treated as modification
  (`TamperError` → *Tampered*, zero bytes released).
- Storage refuses malformed records at intake (schema check in
  `storage/app.py::validate_sealed`) and accepts papers only for controllers.
- `alg` selects the wrap variant and is bound into the AAD:
  - `rsa-oaep-sha256+aesgcm` — production (2048-bit RSA-OAEP).
  - `rsa-4block-textbook+aesgcm` — **weak evaluation format** (48-bit Test
    Controller key, four textbook-RSA blocks). Intentionally insecure; present
    only so the Task 4 factorization demonstration has a real target.

## Cryptographic pipeline (teacher → controller)

```
pdf_bytes
  │  SHA-256 (hashlib)            -> paper_digest (32 bytes)
  │  ElGamal sign(paper_digest)  -> paper_sig (r, s)     [teacher's signing key]
  │  AES-128-GCM encrypt(inner, aad)                      [fresh key + nonce]
  │        inner = { filename, pdf_bytes, paper_digest, paper_sig }
  │  RSA wrap(aes_key)
  │        2048-bit recipient -> OAEP(SHA-256, MGF1)       -> wrapped_key
  │        48-bit  recipient  -> four blocks c_i = m_i^e mod n -> key_blocks
  └  dispatch_sig = ElGamal sign( SHA-256(dispatch context) )
```

### Inner payload (inside AES-GCM, authenticated)

JSON, UTF-8, compact, keys sorted:

```json
{"digest_hex":"…","filename":"…","pdf_b64":"…","sig_r":"…","sig_s":"…"}
```

The digest, signature, filename and PDF are **inside** the authenticated
ciphertext, so altering any of them breaks the GCM tag.

### Canonical associated data (AAD)

```
rid=<record_id>;v=<version>;alg=<alg>;skid=<sender_key_id>;rkid=<recipient_key_id>
```

Order-fixed, UTF-8. Binds routing identity (record id, version, algorithm,
sender key id, recipient key id) to the ciphertext. Re-pointing a record at a
different recipient or record id invalidates the tag.

### Two signatures, distinct purposes

1. **Signature over the paper hash** (`paper_sig`): proves the teacher authored
   the exact paper bytes. Inside the authenticated payload.
2. **Dispatch-context signature** (`dispatch_sig`) over
   `SHA-256("dispatch:v1;rid=<record_id>;rkid=<recipient_key_id>;phash=<paper_digest_hex>")`:
   binds *which recipient* and *which record id* the paper was dispatched to,
   back to the teacher. This is explicitly separate from (1); it stops a valid
   paper being silently re-addressed to another controller.

## Sealed record (what storage stores)

`SealedRecord.to_storage_json()` — the only thing that crosses to storage:

| Field | Meaning | Visible to storage |
|---|---|---|
| `record_id` | unique id (duplicate ids rejected) | yes (routing) |
| `version`, `alg` | format selectors | yes |
| `sender_key_id` | teacher ElGamal pubkey id (for pinning) | yes |
| `recipient_key_id` | controller RSA pubkey id | yes |
| `nonce_hex` | 96-bit GCM nonce | yes |
| `ciphertext_hex` | AES-GCM ciphertext of inner payload | yes |
| `tag_hex` | GCM authentication tag | yes |
| `wrapped_key_hex` | OAEP-wrapped AES key (production) | yes |
| `key_blocks` | four textbook-RSA blocks (weak format) | yes |
| `dispatch_sig_*`, `dispatch_digest_hex` | dispatch-context signature | yes |

Storage never sees: plaintext PDF, AES key, filename in the clear (it is inside
the ciphertext), unlock phrase, or any private key.

## Encodings

- Integers that must survive JSON (RSA blocks, signature r/s) are serialized as
  **decimal strings** to avoid precision loss.
- Byte strings are hex (`*_hex`) or base64 (`pdf_b64`) as noted.
- Rejected on open: unknown `version`, unknown `alg`, missing wrap field for the
  declared `alg`, duplicate `record_id` (enforced at storage).

## ElGamal domain parameters

- Field prime `p`: **RFC 3526 2048-bit MODP group (Group 14)**, a published safe
  prime (p = 2q+1, q prime). Generator `g = 2`. Provenance: IETF RFC 3526,
  "More Modular Exponential (MODP) Diffie-Hellman groups for IKE" (2003). Using a
  vetted standardized prime avoids home-rolled-parameter pitfalls; the ElGamal
  signing/verification arithmetic itself is hand-written in
  `client/crypto/elgamal.py`.
- Signing nonce `k`: fresh per signature, drawn from `secrets`, required coprime
  with `p-1` (invertible). Reuse or predictability would leak the private key.

## Security properties and limits

- **Confidentiality:** AES-128-GCM; a fresh key per paper; key wrapped to the
  recipient only.
- **Integrity + authentication of transit:** GCM tag over ciphertext + AAD.
- **Authorship:** ElGamal signature over the paper hash, verified against the
  pinned teacher key.
- **Anti-re-addressing:** dispatch-context signature.
- **Known weak path:** the four-block format has no padding and is breakable once
  n is factored — by design, for the 48-bit Test Controller key only.
- **Not covered:** a malicious client host (sees plaintext in memory), traffic
  analysis of ciphertext sizes, and the trust of the public-key directory itself.
