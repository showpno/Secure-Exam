# Milestone notes — "how it works" + viva

Each milestone ends with a short Bangla explanation and one viva question
(English answer), as required by the build brief.

---

## Milestone 1 — Requirements matrix, architecture, crypto core, Task 4 engine

**How it works (English).** We first mapped all 12 PDF pages to a requirements
matrix (`docs/requirements.md`), then built the hand-written cryptography core:
`numbertheory.py` (Extended Euclidean modular inverse + Miller–Rabin prime
generator), `rsa.py` (key generation, CRT decryption, OAEP wrap, and the weak
four-block wrap), plus library-backed `aesgcm.py` and `digest.py`. The same
Miller–Rabin generator makes both the 2048-bit production primes and the 24-bit
weak-key primes. The Task 4 engine `rsa_complexity_benchmark.py` factors the
48-bit toy key by odd trial division, recovers `d` with our own modular inverse,
rebuilds the AES key from the four intercepted blocks, and decrypts the paper —
then runs the same loop against a 2048-bit key with a hard 60-second stop. 21
tests pass, including a real end-to-end toy-key break.

**কীভাবে কাজ করে (বাংলা).** প্রথমে অ্যাসাইনমেন্টের ১২টি পৃষ্ঠা একটি
requirements ম্যাট্রিক্সে ম্যাপ করেছি। তারপর নিজ হাতে লেখা ক্রিপ্টোগ্রাফি কোর
বানিয়েছি: `numbertheory.py`-তে Extended Euclidean দিয়ে modular inverse এবং
Miller–Rabin দিয়ে মৌলিক সংখ্যা তৈরি; `rsa.py`-তে কী জেনারেশন, CRT ডিক্রিপশন,
OAEP ও দুর্বল four-block র‍্যাপ। একই Miller–Rabin জেনারেটর দিয়ে ২০৪৮-বিট আসল
প্রাইম এবং ২৪-বিট দুর্বল প্রাইম—দুটোই তৈরি হয়। Task 4 ইঞ্জিন
`rsa_complexity_benchmark.py` ৪৮-বিট দুর্বল কী-কে trial division দিয়ে ভাঙে,
আমাদের নিজের modular inverse দিয়ে `d` বের করে, চারটি ব্লক থেকে AES কী পুনরুদ্ধার
করে পেপার ডিক্রিপ্ট করে; তারপর একই লুপ ২০৪৮-বিট কী-র উপর চালিয়ে ঠিক ৬০ সেকেন্ডে
থেমে যায়। ২১টি টেস্ট পাস করেছে, যার মধ্যে একটি সত্যিকারের toy-key ভাঙার টেস্টও আছে।

**Viva question.** *Why can the attacker factor the 48-bit key in under a second
but not the 2048-bit key in 60 seconds, even though both use the same trial
division?*
Trial division tests divisors up to √n. For a 48-bit modulus, √n ≈ 2²⁴ ≈ 16.7
million — a few million odd divisions, done in a fraction of a second. For a
2048-bit modulus, √n ≈ 2¹⁰²⁴ divisions; at a few million per second that is far
beyond the age of the universe. The algorithm is identical; only the size of the
search space changes, and that size is what makes large Miller–Rabin primes safe.

---

## Milestone 2 — ElGamal signatures + versioned envelope protocol

**How it works (English).** We added hand-written ElGamal signatures
(`client/crypto/elgamal.py`) over the RFC 3526 Group-14 safe prime: key
generation, `sign` with a fresh invertible nonce per signature, and `verify`
with full range checks. On top of it, `client/envelope.py` defines the versioned
sealed record: the teacher hashes the PDF, signs the digest, AES-GCM encrypts the
inner payload (filename, PDF, digest, signature) with the record identity bound as
canonical AAD, and wraps the AES key with OAEP (2048-bit) or the four textbook
blocks (48-bit weak key). A second "dispatch-context" signature binds recipient
and record id to the teacher. `open_record` runs every check in order and raises
Tampered on any integrity/signature failure. 37 tests pass.

**কীভাবে কাজ করে (বাংলা).** আমরা নিজ হাতে ElGamal স্বাক্ষর যোগ করেছি
(`elgamal.py`), RFC 3526 Group-14 নিরাপদ মৌলিক সংখ্যার উপর: কী জেনারেশন, প্রতি
স্বাক্ষরে নতুন invertible nonce দিয়ে `sign`, এবং পূর্ণ range-check সহ `verify`।
এর উপরে `envelope.py` ভার্সনড sealed record তৈরি করে: শিক্ষক PDF হ্যাশ করেন,
digest স্বাক্ষর করেন, inner payload (ফাইলনাম, PDF, digest, signature) AES-GCM
দিয়ে এনক্রিপ্ট করেন—record পরিচয় canonical AAD হিসেবে bind করা—এবং AES কী OAEP
(২০৪৮-বিট) বা চারটি textbook ব্লক (৪৮-বিট দুর্বল কী) দিয়ে র‍্যাপ করা হয়। একটি
দ্বিতীয় "dispatch" স্বাক্ষর প্রাপক ও record id-কে শিক্ষকের সাথে bind করে।
`open_record` প্রতিটি যাচাই ক্রমানুসারে চালায়; কোনো ব্যর্থতায় Tampered দেয়।

**Viva question.** *Why do you keep the signature inside the AES-GCM ciphertext
and also bind the record id as associated data — isn't the signature enough?*
The signature proves the teacher authored the paper bytes, but on its own it says
nothing about *where* that paper was meant to go. Putting the signed payload
inside GCM and binding the record id / recipient as AAD means an attacker cannot
copy a validly-signed paper into a different record or re-address it to another
controller without breaking the GCM tag. Signature = authorship; AAD + dispatch
signature = routing integrity. Both are needed.

---

## Milestone 3 — Two-process Flask app, four roles/screens, Attacker view

**How it works (English).** We built the storage service (`storage/`, port 5002)
and the local client (`client/`, port 5001). Storage keeps only public keys and
sealed records, authenticates with Argon2id over a per-account secret, issues
opaque bearer sessions, enforces object-level authorization, and serves a
dedicated server-side allowlisted Attacker feed. The client holds plaintext and
unlocked keys in memory only: registration generates role-appropriate keys and an
Argon2id-encrypted bundle; teacher dispatch hashes→signs→encrypts→wraps and shows
a live receipt; the controller inbox auto-verifies and labels Verified/Tampered/
Locked; the Attacker screen shows only public values, runs "Try to break" via an
async job wired to `rsa_complexity_benchmark.py`, and fills the Page-9 table from
real runs. Verified live end to end.

**কীভাবে কাজ করে (বাংলা).** আমরা storage সার্ভিস (পোর্ট 5002) ও লোকাল client
(পোর্ট 5001) বানিয়েছি। Storage শুধু পাবলিক কী ও sealed record রাখে, Argon2id দিয়ে
auth করে, opaque session দেয়, object-level authorization প্রয়োগ করে, এবং আলাদা
সার্ভার-সাইড allowlist দিয়ে Attacker feed দেয়। Client প্লেইনটেক্সট ও কী শুধু
মেমরিতে রাখে; রেজিস্ট্রেশনে রোল অনুযায়ী কী ও Argon2id-এনক্রিপ্টেড bundle তৈরি হয়;
teacher dispatch হ্যাশ→সাইন→এনক্রিপ্ট→র‍্যাপ করে receipt দেখায়; controller inbox
স্বয়ংক্রিয় যাচাই করে Verified/Tampered/Locked দেখায়; Attacker স্ক্রিন শুধু পাবলিক
মান দেখিয়ে "Try to break" চালায় ও Page-9 টেবিল বাস্তব রান থেকে পূরণ করে।

**Viva question.** *Your Attacker screen shows ciphertext — how do you ensure it
never leaks a filename or signature even if someone bypasses the page?*
The allowlist is server-side: a dedicated storage endpoint builds the attacker's
view from scratch with only public transmission values; it never includes names,
filenames, signatures or digests. We test the raw JSON response, not just the
rendered page, so hiding fields in the template is not what protects them.

---

## Milestone 4 — Tests, browser evidence, docs, manifest

**How it works (English).** We added a live two-process integration test suite
(48 tests total) covering the four-role round trip, role isolation, the tamper
path, the raw Attacker allowlist, the toy-key break and the real-key stop. We
captured real Chromium screenshots of every screen at 1440×900 plus responsive
tablet/mobile shots, including the toy-key break (p, q, d, key, divisions, time,
recovered paper) and the Page-9 comparison table from a genuine 60-second run
(149,150,000 divisions, not factored). A security inspection confirmed no
plaintext/secret leakage, and `evidence/manifest.json` ties every test and
screenshot to a command, environment, source hash, timestamp and result.

**কীভাবে কাজ করে (বাংলা).** আমরা লাইভ দুই-প্রসেস integration টেস্ট (মোট ৪৮টি) যোগ
করেছি — চার রোলের round trip, role isolation, tamper path, raw Attacker allowlist,
toy-key break ও real-key stop। প্রতিটি স্ক্রিনের বাস্তব Chromium স্ক্রিনশট
(১৪৪০×৯০০ ও responsive) নিয়েছি, toy-key break (p, q, d, কী, division, সময়,
পুনরুদ্ধার করা পেপার) ও Page-9 টেবিল সহ — যা সত্যিকারের ৬০ সেকেন্ডের রান থেকে
(১৪,৯১,৫০,০০০ division, ভাঙেনি)। নিরাপত্তা পরিদর্শনে কোনো plaintext/গোপন ফাঁস
পাওয়া যায়নি; `evidence/manifest.json` প্রতিটি টেস্ট ও স্ক্রিনশটকে command, env,
source hash, timestamp ও ফলাফলের সাথে যুক্ত করে।

**Viva question.** *How do you prove the numbers on the Attacker screen are real
and not hard-coded?*
Three ways. The engine (`rsa_complexity_benchmark.py`) computes every value from
the intercepted record at call time — no fixtures of expected answers. The tests
generate a FRESH toy key each run and assert the recovered d, AES key and paper
match what was actually sent, so a hard-coded answer would fail. And the captured
real-key run shows 147 million divisions in 60 s factoring nothing — a number you
can only get by actually running the loop.
