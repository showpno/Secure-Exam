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
