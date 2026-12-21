# STATUS — SecureExam build

_Living status. Updated each milestone with commands, results, and open items._

## Environment

- Python: 3.12 venv at `.venv`.
- Installed (verified): Flask 3.1.3, pycryptodome 4.8.0, argon2-cffi 25.1.0,
  pytest 9.2.0, requests 2.34.2. Playwright + pre-installed Chromium for evidence.
- Run tests: `.venv/bin/python -m pytest -q`
- Launch demo: `./run_demo.sh` (POSIX) or `./run_demo.ps1` (Windows).

## Independent review (Prompt 3)

Reviewed as a strict examiner from a clean `git archive` of HEAD in a fresh venv:
- Archive carries no secrets, no machine-specific absolute paths, no `.venv/`,
  `client/profiles/` or `storage/data/`; `pip install -r requirements.txt`
  resolves every dependency; full suite **48 passed**; report rebuilds to 23 pp.
- Security rubric verified from LIVE runs (not fixtures): attacker feed exposes
  only public values (empirically scanned — no names/filenames/signatures/
  digests/logins); toy 48-bit key broken end to end with fresh p/q/d/key that
  differ run-to-run; real 2048-bit key not factored, stopped at 60 s with a live
  division count and the √n ≈ 2^1024 estimate.
- **Defect fixed (in scope):** the Screen-3 inbox table overflowed the 390 px
  mobile viewport (page forced to 532 px). Wrapped the inbox and attacker tables
  in a `.table-wrap` horizontal-scroll container; the page now fits 390 px with
  the table swipeable inside its card. `inbox_mobile.png` refreshed; 48 tests
  still pass.
- Note (not a defect): storage records keep sender/recipient logins for delivery
  and a second-level `dispatch_digest_hex`; neither is exposed to the attacker
  feed, and the digest commits to — but does not reveal — the paper hash.

## Milestone progress — ALL COMPLETE

| Milestone | Scope | State |
|---|---|---|
| M1  | Requirements matrix, architecture, crypto core (NT/RSA/AES/SHA) | **Done — verified** |
| M1b | `client/rsa_complexity_benchmark.py` (Task 4 engine) + tests | **Done — verified** |
| M2  | ElGamal signing, versioned envelope, protocol doc | **Done — verified** |
| M3  | Storage + client Flask services, 4 roles/screens, Attacker view | **Done — verified** |
| M4  | Full suite, browser evidence, README, evidence manifest | **Done — verified** |

## Test suite

`.venv/bin/python -m pytest -q` → **48 passed** (last run 18.2 s).

| File | Tests | Covers |
|---|---|---|
| test_numbertheory.py | 6 | egcd/Bezout, mod_inverse, Miller-Rabin KAT, exact-bit prime gen |
| test_aesgcm_sha.py | 5 | SHA-256 KAT, AES-GCM round trip + 3 tamper branches |
| test_rsa.py | 7 | 2048 keygen, CRT==plain RSA, OAEP (incl. leading-zero), weak key, four-block |
| test_elgamal.py | 7 | safe-prime check, sign/verify, range/forgery, fresh nonce |
| test_envelope.py | 9 | OAEP + four-block envelopes, tamper/AAD/wrong-key/version branches |
| test_benchmark.py | 3 | toy-key break end to end; 2048 benchmark stop; cooperative cancel |
| test_integration.py | 11 | live 4-role round trip, role isolation, tamper, raw attacker allowlist, Task-4 break + real benchmark |

## Task 4 — Semiprime Factorization Complexity Demonstration (captured evidence)

All figures from actual runs. Captured at source revision in
`evidence/manifest.json`.

**Toy key broken end to end (3 marks)** — `evidence/screenshots/06_break.png`
- n = 48-bit; p = 11669159, q = 12889237, p·q == n ✓
- d = 124305649722209 (equals the real private exponent)
- recovered AES key = f460c43138c6daa117f0035f2dc6de46 (equals the key sent)
- paper decrypted = yes (2076 bytes), downloadable
- trial divisions = 5,834,579 · factor ≈ 0.29 s (one run; fresh keys each run)
- Page-9 row: Test key · 48 bits · Yes, in seconds · **Broken**

**Real key resists 60 s (1 mark)** — `evidence/screenshots/07_table.png`
- 2048-bit n, factored = False, stopped at 60 s
- 149,150,000 trial divisions in 60.01 s; estimate √n ≈ 2^1024 divisions
- Page-9 row: Real key · 2048 bits · No, stopped at 60 s · **Secure**

**Attacker role + screen (1 mark)** — `evidence/screenshots/05_attacker.png`
- read-only; server-side allowlist verified on the RAW response
  (`tests/test_integration.py::test_attacker_raw_feed_allowlist`).

## Security inspection — `evidence/security_inspection.json`

- Storage DB plaintext markers: **NONE** (records hold only sealed ciphertext).
- Account secrets: **Argon2id** hashes.
- Private-key bundle: AES-128-GCM under Argon2id; file mode **0600**; no plaintext
  key material.
- Logs: no secrets.
- Limits: static inspection only; plaintext legitimately lives in client process
  memory while a paper is open (same-machine isolation is the trust boundary).

## Evidence index

- `evidence/manifest.json` — tests + screenshots → command, env, source hash,
  timestamp, observed result, file path.
- `evidence/screenshots/` — 01 register, 02 dispatch, 03 inbox, 04 blocked,
  05 attacker, 06 break, 07 table, + responsive (tablet/mobile) inbox & attacker.
- `evidence/security_inspection.json` — plaintext/secret scan.

## Report (Prompt 2)

- `report/SecureExam_Report.pdf` — 23-page A4 academic report (allowed range
  20–30), built with ReportLab (no LaTeX). Every measured figure comes from the
  live runs in `evidence/manifest.json` (48-bit p/q/d, recovered AES key,
  5,834,579 divisions in 0.29 s; 2048-bit 149,150,000 divisions in 60.01 s,
  √n ≈ 2^1024 estimate explicitly labelled). The Page-9 comparison table is
  reproduced verbatim. All 11 screenshots and 5 vector diagrams are embedded.
- Rebuild: `.venv/bin/python report/prepare_figures.py && .venv/bin/python report/build_report.py`
- Editable cover/course fields live in `report/metadata.json` (course code,
  instructor, semester and date are left as `TODO` for the student to fill in).

## Honest gap list (remaining / out of scope for Prompt 1)

- The real-key benchmark evidence was captured at the full 60 s bound once; the
  automated test uses a 2 s bound (`SECUREEXAM_REAL_BENCH_SECONDS`) to keep CI
  fast — it asserts the stop behaviour and result shape, never a specific time.
- Hand-written crypto is educational and not constant-time (side channels out of
  scope, documented).
- No independent security audit (teaching project).

## Known decisions

- OAEP layered on PyCryptodome (RFC 8017 compliance is a framework concern);
  keygen, CRT, number theory, ElGamal are hand-written.
- Weak key modulus forced to exactly 48 bits so the Page 9 "48 bits" label is literal.
- Storage auth uses a random per-account secret kept inside the client's encrypted
  bundle (never the passphrase), so "never transmit the unlock phrase" holds.
