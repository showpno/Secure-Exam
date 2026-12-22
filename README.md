# SecureExam

SecureExam sends an exam question paper from a **Teacher** to a **Controller** so
that no one else can read or change it. An **Attacker** screen then tries to break
it: a deliberately weak 48-bit key falls in seconds, a real 2048-bit key does not.

> **Prefer pictures?** Double-click **`Instructor_User_Guide.html`** in this folder.
> It opens in any browser, works offline, and has the same steps with screenshots.

- **Secrecy:** AES-128-GCM
- **Key sharing:** RSA with Miller–Rabin primes and CRT decryption
- **Proof of sender:** ElGamal signature
- **Change detection:** SHA-256

All identities, keys and papers are synthetic. Every number on the Attacker screen
comes from an actual run.

**Contents:** [Quick start](#quick-start) · [Demo accounts](#ready-to-use-demo-accounts-no-sign-up-needed) ·
[Visual walkthrough](#visual-walkthrough) · [Reset](#reset-the-demo-data) · [Troubleshooting](#troubleshooting) ·
[Architecture](#architecture) · [Security model](#security-model-in-brief) ·
[Repository layout](#repository-layout)

## Quick start

You need **Python 3.12 or newer** and a web browser. Internet is needed once, to
download the Python packages.

### Windows (PowerShell)

1. Extract the ZIP (right-click, **Extract All**). Open the `SecureExam` folder that
   contains `run_demo.ps1`, click the address bar, type `powershell`, press Enter.
2. Check that Python is 3.12 or newer.

   ```powershell
   py -3 --version
   ```

3. Create the virtual environment.

   ```powershell
   py -3 -m venv .venv
   ```

4. Install the packages.

   ```powershell
   .venv\Scripts\python -m pip install -r requirements.txt
   ```

5. Run the tests. Expect **121 passed**.

   ```powershell
   .venv\Scripts\python -m pytest -v
   ```

6. Start SecureExam.

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\run_demo.ps1
   ```

Shortcut: double-click `run_demo.bat`. It does steps 3, 4 and 6 for you.

### Linux and macOS

1. Extract the ZIP and enter the folder.

   ```bash
   unzip SecureExam_Submission.zip
   ```

   ```bash
   cd SecureExam
   ```

2. Check that Python is 3.12 or newer.

   ```bash
   python3 --version
   ```

3. Create the virtual environment.

   ```bash
   python3 -m venv .venv
   ```

4. Install the packages.

   ```bash
   .venv/bin/python -m pip install -r requirements.txt
   ```

5. Run the tests. Expect **121 passed**.

   ```bash
   .venv/bin/python -m pytest -v
   ```

6. Start SecureExam.

   ```bash
   ./run_demo.sh
   ```

Shortcut: `./run_demo.sh` on its own also does steps 3 and 4 if they were skipped.

### Then

When the window says **SecureExam is running**, open **http://127.0.0.1:5001**. Keep
the window open while you test, and press **Ctrl+C** in it to stop.

## Ready-to-Use Demo Accounts (No Sign-Up Needed)

The ZIP already contains these four accounts. Start SecureExam and sign in. The
same list is on the sign-in page, with a Copy button on every value.

| Role | Login | What it is for |
|---|---|---|
| Teacher | `teacher_demo` | Sends papers (2048-bit RSA and ElGamal signing key) |
| Exam Controller | `exam_controller` | Receives papers, real 2048-bit key |
| Test Controller | `test_controller` | Receives papers, weak 48-bit key made to be broken |
| Attacker | `attacker_demo` | Sees intercepted data and tries to break it |

Passphrase for all four:

```text
SecureExam2026!
```

Both inboxes start empty, so you watch each paper arrive. These credentials and
keys are public demonstration material and protect only synthetic data.

## Visual walkthrough

Every screen has a **Next step** box that says what to do now, based on what you
have already done. Fingerprints, record IDs, digests, recovered values and the
tamper command have a **Copy** button.

**The whole demo:** sign in as `teacher_demo` → send a paper to each controller → verify
and download → tamper and see it blocked → run both **Try to break** attacks.

### Screen 1: Sign in (or register your own)

Copy a login and the passphrase from the box on the sign-in page.

![Sign-in page with the demo accounts](evidence/screenshots/09_login.png)

**Optional: test registration.** Click **Register and generate keys**, choose a
new login (the four demo logins are taken), a role and a passphrase of at least 8
characters, and click **Create account**. The next page shows the new keys and
fingerprints.

![Registration form](evidence/screenshots/01_register.png)

### Screen 2: Teacher paper dispatch

1. Sign in as `teacher_demo`.
2. Under **Send to**, choose `exam_controller`. Leave the file empty to use the built-in
   sample, or choose any PDF up to 5 MiB.
3. Click **Seal and send**. The receipt lists every cryptographic step.
4. Choose `test_controller` and click **Seal and send** again. This receipt says *four
   textbook RSA blocks (WEAK 48-bit key)*.
5. Click **Sign out**.

![Dispatch form and receipt](evidence/screenshots/02_dispatch.png)

### Screen 3: Controller inbox, verification and tamper detection

**Verify and download**

1. Sign in as `exam_controller`. The paper is marked **Verified**.
2. Click **Open verified paper** to see the five checks and the paper's text.
3. Click **Download verified PDF**, then **Sign out**.

![Verified paper](evidence/screenshots/08_paper.png)

**Test tamper blocking**

1. Leave SecureExam running. Open a **second** terminal in the same folder.
2. Flip one bit of the newest encrypted paper sent to `exam_controller`.

   Windows:

   ```powershell
   .venv\Scripts\python scripts\tamper_record.py
   ```

   Linux and macOS:

   ```bash
   .venv/bin/python scripts/tamper_record.py
   ```

3. Sign in as `exam_controller` again, or reload the inbox. The paper is now marked
   **Tampered** and has no open button. Its direct address,
   `http://127.0.0.1:5001/paper/` followed by the record ID, shows *This paper is
   blocked*.

![Inbox with one tampered paper](evidence/screenshots/03_inbox.png)

### Screen 4: Security evaluation and factorization benchmark

1. Sign in as `attacker_demo`.
2. On the intercept marked **Weak test key**, click **Try to break**. Within a few
   seconds it shows p, q, d, the AES key, the divisions, the time and the paper.
3. Click **Download recovered paper**.
4. On the intercept marked **Real key**, click **Try to break** and wait **60
   seconds**. You can reload the page; the results stay.
5. Scroll down to **Comparison**:

| Target key | n size | Factored? | Result |
|---|---|---|---|
| Test key | 48 bits | Yes, in seconds | Broken |
| Real key | 2048 bits | No, stopped at 60 s | Secure |

Your primes, times and division counts will differ from the pictures, because keys
are generated when the accounts are created.

![Both attacks and the comparison table](evidence/screenshots/07_table.png)

## Reset the demo data

Stop SecureExam with Ctrl+C first. This deletes all accounts and papers and
creates the four demo accounts again (it takes a few seconds).

Windows:

```powershell
.venv\Scripts\python scripts\reset_demo.py
```

Linux and macOS:

```bash
.venv/bin/python scripts/reset_demo.py
```

Add `--empty` to start with no accounts at all.

## Troubleshooting

| What you see | What to do |
|---|---|
| `py` is not recognized (Windows) | Use `python` instead of `py -3`. If that fails too, install Python from python.org and tick **Add python.exe to PATH**. |
| Running scripts is disabled (Windows) | Use the full command in step 6, or double-click `run_demo.bat`. |
| Windows protected your PC | Click **More info**, then **Run anyway**, or use the PowerShell steps. |
| Permission denied for `run_demo.sh` | Run `bash run_demo.sh`. |
| `venv` fails on Ubuntu or Debian | Run `sudo apt install python3-venv`, delete `.venv` and try again. |
| Port 5001 or 5002 is already in use | SecureExam is probably running in another window. Stop that one with Ctrl+C. |
| That login is already registered | Sign in with it, choose another login, or reset the demo data. |
| Storage does not know this account | The two data folders are out of step. Run the reset command above. |
| A demo account cannot sign in | It was changed or removed. Run the reset command above. |
| Too many attempts | Wait one minute. Each login allows 10 sign-ins per minute. |

## Architecture

Two loopback processes (details in `docs/architecture.md`):

| Component | Bind | Role |
|---|---|---|
| **Client** | `127.0.0.1:5001` | The only place plaintext PDFs and unlocked private keys live. Crypto, UI, attack engine. |
| **Storage** | `127.0.0.1:5002` | SQLite store of **public keys, Argon2id secret hashes and sealed records only**. No plaintext endpoint. |

Only an encrypted envelope ever crosses from client to storage.

## Security model in brief

- **Passphrase stays local.** It only unlocks the private-key bundle
  (`client/profiles/<login>/bundle.json`: Argon2id + AES-128-GCM, file mode
  0600, folder 0700). Storage authenticates a separate random secret from that
  bundle, checked against an Argon2id hash, with 10 attempts per minute per login.
- **Sessions.** Opaque random tokens on both services, cleared at sign-out;
  storage sessions expire after 8 h. Every form carries a CSRF token. Both
  services allow only their exact loopback Host and Origin. Every response
  sends a restrictive Content-Security-Policy and `Cache-Control: no-store`.
- **Authorisation.** A controller can list and open only papers addressed to
  it; a teacher can send only to Exam or Test Controllers. The Attacker feed is
  a separate server-side allow-list, and attack jobs belong to the account that
  started them.
- **Key pinning.** The first time a controller sees a sender, it stores the
  fingerprint and key version in `client/profiles/<login>/pins.json` (0600,
  HMAC-protected). A changed key, or a modified pin file, stops verification
  with **Locked** instead of trusting the new key.
- **Status rules.**
  - **Verified:** every check passed.
  - **Tampered:** the ciphertext, header/AAD, wrapped key, a key block, a
    signature or the stored structure was changed. Nothing is released.
  - **Locked / Unable to verify:** not authorised, a missing or changed key, or
    storage unreachable. These are never reported as tampering.

Details: `docs/protocol.md` (envelope format) and `docs/architecture.md`.

## What is hand-written vs library

- **Hand-written** (assignment "write yourself"):
  - RSA key generation (e = 65537), with Miller–Rabin rounds set by bit length
  - RSA-CRT decryption, checked against direct `c^d mod n`
  - the Extended Euclidean modular inverse, shared by key generation, CRT and
    the attack
  - ElGamal over RFC 3526 Group 14, with a fresh CSPRNG `k` coprime to p−1

  See `client/crypto/numbertheory.py`, `rsa.py` and `elgamal.py`.
- **Library** (assignment "library allowed"):
  - AES-128-GCM and SHA-256 via PyCryptodome / hashlib
  - RSA-OAEP (SHA-256/MGF1) padding via PyCryptodome
  - Argon2id via argon2-cffi

## Repository layout

```
client/            local client app (loopback 5001)
  crypto/          hand-written number theory, RSA, ElGamal; AES-GCM, SHA-256, Argon2id bundle
  rsa_complexity_benchmark.py   Task-4 engine: factor_toy_semiprime + benchmark_2048_semiprime
  envelope.py      versioned sealed-record format (OAEP + weak four-block)
  samplepdf.py     the built-in sample paper
  pdfpreview.py    in-memory text view of a decrypted PDF (no temp files)
  templates/ static/   registrar's-dispatch-book UI
storage/           storage service (loopback 5002, SQLite)
docs/              requirements matrix, architecture, protocol, milestone notes, viva
tests/             pytest suite (unit + live integration + hardening)
evidence/          screenshots, manifest.json, security_inspection.json
report/            SecureExam_Report.pdf and its ReportLab sources
scripts/           launch, reset_demo, build_zip, tamper_record, smoke_demo, capture_evidence, inspect_security, build_manifest, build_guide
run_demo.ps1 / run_demo.bat / run_demo.sh   launchers
Instructor_User_Guide.html   illustrated guide (built from docs/guide_template.html)
```

`scripts/smoke_demo.py` repeats the whole demo over HTTP, registration included,
against a running system that was reset with `reset_demo.py --empty`, and exits non-zero on any failure.

## Report

`report/SecureExam_Report.pdf` (A4, 23 pages) has no cover page. It starts on
page 1 with the Abstract, so a university cover page can be placed in front of
it. Rebuild it with:

```bash
.venv/bin/python report/prepare_figures.py && .venv/bin/python report/build_report.py
```

## Submission archive

`SecureExam_Submission.zip` holds the committed source tree, the report and
freshly generated demo accounts (`client/profiles/` and
`storage/data/secureexam.sqlite3`). It contains no `.venv/`, caches or logs, and
no one's own local accounts. The zip is git-ignored. Rebuild it with:

```bash
.venv/bin/python scripts/build_zip.py
```

See **`docs/viva.md`** for 13 viva questions with short English answers and
Bangla explanations.
