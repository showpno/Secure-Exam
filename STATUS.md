# STATUS — SecureExam build

_Living status. Updated each milestone with commands, results, and open items._

## Environment

- Python: 3.12 venv at `.venv` (project targets Python 3.12).
- Installed (verified): Flask 3.1.3, pycryptodome 4.8.0, argon2-cffi 25.1.0,
  pytest 9.2.0, requests 2.34.2.
- Run tests: `.venv/bin/python -m pytest -q`

## Milestone progress

| Milestone | Scope | State |
|---|---|---|
| M1  | Requirements matrix, architecture, crypto core (NT/RSA/AES/SHA) | **Done — verified** |
| M1b | `client/rsa_complexity_benchmark.py` (Task 4 engine) + tests | **Done — verified** |
| M2  | ElGamal signing, versioned envelope, protocol doc | Next |
| M3  | Storage + client Flask services, 4 roles/screens, Attacker view | Pending |
| M4  | Full suite, browser evidence, README, evidence manifest | Pending |

## What runs today (M1 + M1b)

Command: `.venv/bin/python -m pytest -q` → **21 passed**.

Collected:
- `tests/test_numbertheory.py` — 6 (egcd/Bezout, mod_inverse, Miller-Rabin KAT, exact-bit prime gen)
- `tests/test_aesgcm_sha.py`   — 5 (SHA-256 KAT, AES-GCM round trip + 3 tamper branches)
- `tests/test_rsa.py`          — 7 (2048 keygen shape, CRT==plain RSA, OAEP incl. leading-zero, weak-key shape, four-block round trip)
- `tests/test_benchmark.py`    — 3 (toy key broken end to end; 2048 benchmark stops at bound; cooperative cancel)

### Task 4 real-run sample (captured 2026-12-21, source = fresh keys each run)

Toy key break (`factor_toy_semiprime`), one real run:
- n = 135462519361577 (47-bit sample that run; keygen now enforces exact 48-bit n)
- p = 10706723, q = 12652099, p·q == n ✓
- d recovered == real private exponent ✓
- recovered AES key == key the teacher sent ✓
- decrypted synthetic paper == original bytes ✓
- trial divisions = 5,353,361 · factor time ≈ 0.27 s · total ≈ 0.27 s
- Page-9 row: Test key · 48 bits · Yes, in seconds · **Broken**

Real-key benchmark (`benchmark_2048_semiprime`, 3 s demo bound):
- 2048-bit n, factored = False, stopped_at_limit = True
- ~7.5M divisions in the window, estimate = √n ≈ 2^1024 divisions
- Page-9 row: Real key · 2048 bits · No, stopped at 60 s · **Secure**

> These figures come from actual code runs. Full-timing 60 s evidence and
> screenshots are captured in M3/M4 once the Attacker screen is wired.

## Honest gap list (not yet done)

- ElGamal sign/verify (M2).
- Versioned envelope encode/decode + `docs/protocol.md` (M2).
- Key bundle (Argon2id) + fingerprint + pinning store (M3).
- Storage Flask service, client Flask app, all four screens, Attacker feed + raw
  allowlist, "Try to break" wiring, live comparison table (M3).
- PowerShell + POSIX launchers (M3).
- Browser screenshots at 1440×900 / 1024×768 / 390×844, evidence/manifest.json,
  README + demo script + 12 viva questions (M4).
- 60-second real-key benchmark captured at the full bound with evidence (M4).

## Known decisions

- OAEP layered on PyCryptodome (RFC 8017 compliance is a framework concern);
  keygen, CRT, number theory, ElGamal are hand-written.
- Weak key modulus forced to exactly 48 bits so the Page 9 "48 bits" label is literal.
