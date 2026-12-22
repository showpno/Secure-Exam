# STATUS — SecureExam build

_Living status. Updated each milestone with commands, results, and open items._

## Environment

- Python: 3.12 venv at `.venv`.
- Installed (verified): Flask 3.1.3, pycryptodome 4.8.0, argon2-cffi 25.1.0,
  pytest 9.2.0, requests 2.34.2. Playwright + pre-installed Chromium for evidence.
- Run tests: `.venv/bin/python -m pytest -q`
- Launch demo: `./run_demo.sh` (POSIX) or `./run_demo.ps1` (Windows).

## User-experience pass

- "Next step" hints on every screen, Copy buttons, attack results kept across a
  reload, and an expired storage session now returns to sign-in instead of
  showing empty lists.

## Cold-start review

- One shared launcher, `scripts/launch.py`, used by `run_demo.sh`, `run_demo.ps1`
  and `run_demo.bat`: checks Python, ports and service health; stops both services.
- Fixed: malformed built-in sample PDF; storage calls going through a system proxy;
  a failed enrolment blocking its login; bare framework error pages; POSIX-only
  permission checks failing on Windows; the text preview stalling on large PDFs.
- `Instructor_User_Guide.html` added (self-contained, with screenshots).

## Final walkthrough (examiner walkthrough)

- Literal README walkthrough from the extracted `SecureExam_Submission.zip`
  (fresh `.venv`, `./run_demo.sh`, real browser): all four roles, tamper helper,
  both "Try to break" runs, outage check.
- Defect found and fixed: 13 inline `style="…"` attributes in the templates were
  blocked by the app's own CSP (`style-src 'self'`), logging console errors and
  dropping those spacing/layout rules. Replaced with CSS classes; regression test
  `test_templates_have_no_inline_styles_or_scripts`. Evidence, figures, report
  numbers and manifest regenerated from a fresh capture afterwards.
- Second defect found: every first page load logged a 404 for `/favicon.ico`.
  Added an SVG favicon (linked in `base.html`, also served at `/favicon.ico`)
  and a test.
- README rewritten for examiners (both platforms, exact steps, reset,
  troubleshooting); `scripts/tamper_record.py` added for the tamper step.

## Final hardening audit (security)

Audit of every requirement against `client/`, `storage/`, templates and tests;
fixes implemented and covered by `tests/test_hardening.py` (63 tests):

- **Storage authz**: `/directory` and `/pubkey/<login>` require a session;
  sessions expire (`SECUREEXAM_SESSION_TTL`, default 8 h); `/pubkey` returns role.
- **Record intake**: strict sealed-record schema (record-id/key-id formats, hex
  and length checks, only the two alg tags, exactly four decimal key blocks, no
  extra fields); recipient must be an Exam/Test Controller; malformed → 400.
- **Login identifiers**: `^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$` on client and
  storage; `_profile_dir` refuses anything that resolves outside `PROFILES_DIR`.
- **Tamper classification**: removed wrapped key / key blocks and unknown alg
  tag now count as Tampered; malformed or corrupt stored JSON → Tampered; record
  id mismatch → Tampered; storage down / sender key missing / pin changed →
  Unable to verify or Locked, never Tampered. 20 stored-field edits tested live.
- **Pins persisted** per login (`pins.json`, 0600, HMAC keyed from the bundle
  secret); a tampered pin file fails closed (Locked).
- **Attacker jobs** bound to the starting attacker login (other accounts get
  404), max 2 concurrent per account; tampered key block reports an error
  instead of crashing (`OverflowError` fixed in `factor_toy_semiprime`).
- **Client guards**: exact Host allowlist (was prefix match), constant-time
  CSRF and dispatch-nonce comparison, session rotation on login.
- **Files**: bundle and pin files written 0600 from creation via O_EXCL temp
  file + atomic replace; profile dir 0700.
- **Uploads**: filename sanitised before display and Content-Disposition.
- **UI**: receipt shows the paper signature (r, s), 96-bit nonce and AAD
  binding; verified view lists each check and shows the paper text on screen;
  the attacker's successful break shows the recovered paper on screen; weak key
  labelled in the role chip, recipient list and inbox; all controls ≥ 44 px
  (skip link, Sign out, summary toggles, auth links); 390 px: zero horizontal
  overflow on login, register, dispatch receipt, inbox, verified paper, attacker
  after a break.
- **Report**: cover page removed (page 1 = Abstract); figures re-cropped from
  the final capture; new Screen 3 verified-view figure.

## Independent review (review)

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

`.venv/bin/python -m pytest -q` → **121 passed** (last run ≈ 51 s).

| File | Tests | Covers |
|---|---|---|
| test_numbertheory.py | 6 | egcd/Bezout, mod_inverse, Miller-Rabin KAT, exact-bit prime gen |
| test_aesgcm_sha.py | 5 | SHA-256 KAT, AES-GCM round trip + 3 tamper branches |
| test_rsa.py | 7 | 2048 keygen, CRT==plain RSA, OAEP (incl. leading-zero), weak key, four-block |
| test_elgamal.py | 7 | safe-prime check, sign/verify, range/forgery, fresh nonce |
| test_envelope.py | 9 | OAEP + four-block envelopes, tamper/AAD/wrong-key/version branches |
| test_benchmark.py | 4 | toy-key break end to end; 2048 benchmark stop; cooperative cancel; altered block |
| test_integration.py | 11 | live 4-role round trip, role isolation, tamper, raw attacker allowlist, Task-4 break + real benchmark |
| test_ux.py | 5 | guided hints, copy hooks, expired session, failed sign-in, scripted demo |
| test_demo_seed.py | 4 | ready-made demo accounts, sign-in box, reset script |
| test_hardening.py | 63 | IDOR, login/path validation, schema, tamper matrix, availability ≠ tamper, pins, job ownership, guards, perms |

## Task 4 — Semiprime Factorization Complexity Demonstration (captured evidence)

All figures from actual runs. Captured at source revision in
`evidence/manifest.json`.

**Toy key broken end to end (3 marks)** — `evidence/screenshots/06_break.png`
- n = 48-bit; p = 15954101, q = 16299137 (final capture)
- d = 227573463977473
- recovered AES key = 2d1f9384d20386dd6514a3fec1fe58f0
- paper decrypted = yes (2379 bytes inner payload), shown on screen and downloadable
- trial divisions = 7,977,050 · factor 0.3953 s · total 0.3955 s (fresh keys each run)
- Page-9 row: Test key · 48 bits · Yes, in seconds · **Broken**

**Real key resists 60 s (1 mark)** — `evidence/screenshots/07_table.png`
- 2048-bit n, factored = False, stopped at 60 s
- 149,250,000 trial divisions in 60.00 s; estimate √n ≈ 2^1024 divisions (labelled estimate)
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
- `evidence/screenshots/` — 09 sign-in, 01 register, 02 dispatch, 03 inbox, 04 blocked,
  05 attacker, 06 break, 07 table, + responsive (tablet/mobile) inbox & attacker.
- `evidence/security_inspection.json` — plaintext/secret scan.

## Report

- `report/SecureExam_Report.pdf` — A4 academic report without a cover page (allowed range
  20–30), built with ReportLab (no LaTeX). Every measured figure comes from the
  live runs in `evidence/manifest.json` (48-bit p/q/d, recovered AES key,
  7,977,050 divisions in 0.40 s; 2048-bit 149,250,000 divisions in 60.00 s,
  √n ≈ 2^1024 estimate explicitly labelled). The Page-9 comparison table is
  reproduced verbatim. 10 screenshot figures and 5 vector diagrams are embedded.
- Rebuild: `.venv/bin/python report/prepare_figures.py && .venv/bin/python report/build_report.py`
- Editable header/course fields live in `report/metadata.json` (course code,
  instructor, semester and date are left as `TODO` for the student to fill in).

## Bundled demo accounts

`scripts/build_zip.py` seeds `teacher_demo`, `exam_controller`, `test_controller`
and `attacker_demo` (passphrase `SecureExam2026!`) through the real registration
flow and adds them to the ZIP. The passphrase is public, so those keys protect
nothing; this is a deliberate trade-off for unattended evaluation.

## Honest gap list (remaining / out of scope)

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
