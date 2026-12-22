# SecureExam — 13 viva questions

Short English answers with a Bangla explanation each. Written to be defended
orally.

---

### 1. Why do you encrypt the paper with AES but the AES key with RSA?
**English.** AES is fast and handles large files, but both sides would need the
same key — which we cannot share safely in the open. RSA is slow and size-limited
but is public-key, so the teacher can wrap the small AES key with the controller's
public key and only the controller can unwrap it. This "hybrid" approach gives
AES's speed and RSA's safe key delivery.
**বাংলা.** AES দ্রুত ও বড় ফাইলের জন্য উপযুক্ত, কিন্তু দুই পক্ষের একই কী লাগে যা
খোলাখুলি পাঠানো নিরাপদ নয়। RSA ধীর ও ছোট ডেটার জন্য, কিন্তু পাবলিক-কী — তাই ছোট
AES কী-টি কন্ট্রোলারের পাবলিক কী দিয়ে মুড়ে দেওয়া হয়, শুধু কন্ট্রোলারই খুলতে পারে।

### 2. What does Miller–Rabin do, and why is it "probable"?
**English.** It tests whether a number is prime by checking a mathematical
witness relation for several random bases. A composite number fails for most
bases, so each passing round makes "composite" exponentially unlikely. We use 40
rounds for 2048-bit primes (error < 4⁻⁴⁰). It is "probable" because it never
proves primality, only makes a false positive astronomically rare.
**বাংলা.** Miller–Rabin কয়েকটি এলোমেলো ভিত্তিতে একটি সম্পর্ক পরীক্ষা করে সংখ্যা
মৌলিক কি না যাচাই করে। যৌগিক সংখ্যা বেশিরভাগ ভিত্তিতে ব্যর্থ হয়, তাই প্রতি রাউন্ডে
ভুলের সম্ভাবনা দ্রুত কমে। ২০৪৮-বিটে ৪০ রাউন্ড ব্যবহার করি; এটি "সম্ভাব্য" কারণ ভুল
ধনাত্মক ফল প্রায় অসম্ভব হলেও শতভাগ প্রমাণ নয়।

### 3. What is CRT and why use it for RSA decryption?
**English.** The Chinese Remainder Theorem lets us decrypt modulo the two primes
p and q separately (with smaller exponents dp, dq) and recombine, instead of one
big exponentiation modulo n. It is about 4× faster. We verify the CRT output with
a round-trip before trusting a freshly generated key.
**বাংলা.** CRT ব্যবহার করে আমরা n-এর পরিবর্তে দুটি মৌলিক p ও q দিয়ে আলাদাভাবে
(ছোট সূচক dp, dq সহ) ডিক্রিপ্ট করে আবার জোড়া লাগাই — প্রায় ৪ গুণ দ্রুত। নতুন কী
ব্যবহারের আগে একটি রাউন্ড-ট্রিপ দিয়ে CRT ফলাফল যাচাই করি।

### 4. Why can a hash alone not authenticate the sender?
**English.** A SHA-256 hash only proves the bytes were not changed *if* you have a
trusted copy of the hash. Anyone can recompute a hash over a forged paper, so a
hash by itself proves neither authorship nor integrity against an active attacker.
We sign the hash with the teacher's ElGamal key, so only the teacher could have
produced it — and verification depends on trusting the teacher's public key.
**বাংলা.** শুধু হ্যাশ প্রমাণ করে ডেটা বদলায়নি, কিন্তু যে কেউ জাল পেপারের হ্যাশও
বানাতে পারে। তাই হ্যাশ একা প্রেরক প্রমাণ করে না। আমরা হ্যাশটি শিক্ষকের ElGamal কী
দিয়ে স্বাক্ষর করি, যা শুধু শিক্ষকই বানাতে পারেন; যাচাই নির্ভর করে শিক্ষকের বিশ্বস্ত
পাবলিক কী-র উপর।

### 5. Why must the ElGamal signing nonce k be fresh and secret every time?
**English.** s = (m − x·r)·k⁻¹ mod (p−1). If k is reused or predictable, an
attacker can solve those equations for the private key x. So we draw k from a
CSPRNG, require it coprime with p−1 (invertible), and never reuse it.
**বাংলা.** s = (m − x·r)·k⁻¹ mod (p−1)। k পুনরায় ব্যবহার বা অনুমানযোগ্য হলে আক্রমণকারী
সমীকরণ থেকে ব্যক্তিগত কী x বের করতে পারে। তাই প্রতিবার CSPRNG থেকে নতুন k নিই,
p−1-এর সাথে সহমৌলিক (invertible) রাখি, কখনো পুনরায় ব্যবহার করি না।

### 6. What does AES-GCM give you beyond encryption, and how do you use it?
**English.** GCM is authenticated encryption: besides the ciphertext it produces a
tag that detects any change to the ciphertext *or* to the associated data (AAD).
We bind the record id, version, algorithm and key ids as AAD, so an attacker
cannot re-point a sealed record at a different record or recipient without the tag
failing.
**বাংলা.** GCM কেবল এনক্রিপশন নয়, একটি tag-ও দেয় যা ciphertext বা associated data
(AAD) যেকোনো পরিবর্তন ধরে ফেলে। record id, version, algorithm ও key id-কে AAD
হিসেবে bind করি, তাই আক্রমণকারী sealed record অন্য প্রাপকে বদলাতে পারে না।

### 7. Why is the 48-bit test key breakable but the 2048-bit key is not?
**English.** Trial division searches divisors up to √n. For 48-bit n, √n ≈ 2²⁴ ≈
16.7 million — a few million divisions, under a second. For 2048-bit n, √n ≈ 2¹⁰²⁴
divisions, which no computer can finish. Same algorithm, astronomically bigger
search space. In the final captured run the toy key fell after 7,147,020
divisions in 0.39 s, while 147,000,000 divisions in 60 s still factored nothing
(real key). Exact counts vary per run because fresh keys are generated.
**বাংলা.** Trial division √n পর্যন্ত ভাজক খোঁজে। ৪৮-বিটে √n ≈ ২²⁴ ≈ ১.৬৭ কোটি —
এক সেকেন্ডেরও কম। ২০৪৮-বিটে √n ≈ ২¹⁰²⁴ — কোনো কম্পিউটার শেষ করতে পারে না। একই
অ্যালগরিদম, বিশাল বড় search space। চূড়ান্ত রানে টয়-কী ৭৯,৭৭,০৫০ ভাগে ০.৪০
সেকেন্ডে ভাঙে, আসল কী ৬০ সেকেন্ডে ১৪,৯২,৫০,০০০ ভাগেও ভাঙে না। প্রতি রানে নতুন কী
তৈরি হয়, তাই সংখ্যা একটু বদলায়।

### 8. Why four blocks for the Test Controller instead of OAEP?
**English.** OAEP pads the message up to the modulus size; a 48-bit modulus is far
too small to hold an OAEP-padded 16-byte key. So the weak format splits the AES
key into four 4-byte integers (each < 2³² < n) and wraps each with textbook
RSA, cᵢ = mᵢ^e mod n. This is intentionally insecure — it exists so the
factorization demo has something real to recover — and is tagged as a weak format.
**বাংলা.** OAEP বার্তাকে modulus আকার পর্যন্ত প্যাড করে; ৪৮-বিট modulus-এ ১৬-বাইট
কী OAEP সহ আঁটে না। তাই দুর্বল ফরম্যাটে AES কী-কে চারটি ৪-বাইট সংখ্যায় ভাগ করে
প্রতিটি textbook RSA দিয়ে মোড়া হয়, cᵢ = mᵢ^e mod n। এটি ইচ্ছাকৃত অনিরাপদ — শুধু
ডেমোর জন্য।

### 9. How does the attacker's `d` match the real private exponent without ever seeing it?
**English.** Once the attacker factors n into p and q, they compute φ(n) =
(p−1)(q−1) and d = e⁻¹ mod φ(n) with the Extended Euclidean Algorithm — the same
routine the legitimate system uses. Because d is uniquely determined by e and
φ(n), the attacker's d equals the teacher-side d. Factoring n is the whole game.
**বাংলা.** n-কে p ও q-তে ভাঙার পর আক্রমণকারী φ(n) = (p−1)(q−1) ও d = e⁻¹ mod φ(n)
Extended Euclidean দিয়ে বের করে — বৈধ সিস্টেমের একই রুটিন। d একমাত্রভাবে e ও φ(n)
দিয়ে নির্ধারিত, তাই আক্রমণকারীর d আসল d-র সমান। অর্থাৎ n ভাঙাই মূল কাজ।

### 10. The Attacker screen shows ciphertext and a public key — how do you prevent leaks?
**English.** The allowlist is enforced **server-side**: a dedicated storage
endpoint returns only the public transmission values (encrypted paper framing,
encrypted AES key / four blocks, recipient public key, a local row number). Names,
filenames, signatures, digests, passwords, private keys and storage paths are never
in that response. We test the **raw** response, not just the rendered page, so the
allowlist can't be bypassed.
**বাংলা.** Allowlist **সার্ভার-সাইডে** প্রয়োগ হয়: একটি নির্দিষ্ট endpoint শুধু
পাবলিক মান ফেরত দেয় (এনক্রিপ্টেড পেপার framing, এনক্রিপ্টেড AES কী/চার ব্লক, প্রাপকের
পাবলিক কী, লোকাল row number)। নাম, ফাইলনাম, স্বাক্ষর, digest, পাসওয়ার্ড, প্রাইভেট
কী কখনো থাকে না। আমরা শুধু রেন্ডার করা পেজ নয়, raw রেসপন্সও টেস্ট করি।

### 11. How are private keys protected on the client, and what is the risk if the bundle is lost?
**English.** Private keys live only in a local bundle encrypted with AES-128-GCM
under a key derived from the passphrase via Argon2id (salted, memory-hard,
versioned parameters), with file mode 0600. The passphrase never leaves the
machine. If the bundle or passphrase is lost, the keys are unrecoverable and
papers sent to that identity cannot be opened — so the profile directory must be
backed up.
**বাংলা.** প্রাইভেট কী শুধু লোকাল bundle-এ থাকে, Argon2id (salted, memory-hard)
দিয়ে উদ্ভূত কী-তে AES-128-GCM দিয়ে এনক্রিপ্ট করা, ফাইল পারমিশন 0600। passphrase
কখনো মেশিন ছাড়ে না। bundle বা passphrase হারালে কী আর ফেরানো যায় না — তাই profile
ডিরেক্টরি ব্যাকআপ রাখা জরুরি।

### 12. What does this system *not* guarantee?
**English.** It does not protect a compromised client host — plaintext and
unlocked keys live in client memory while a paper is open. The hand-written crypto
is not constant-time (side channels out of scope). Trust in the public-key
directory is assumed; a self-selected demo role is not institutional identity. And
a valid signature proves authorship, not that PDF content is safe to open. These
are documented, not hidden.
**বাংলা.** আপসকৃত ক্লায়েন্ট হোস্ট থেকে রক্ষা নেই — পেপার খোলা থাকলে plaintext ও কী
মেমরিতে থাকে। হাতে-লেখা ক্রিপ্টো constant-time নয় (side-channel বাইরে)। পাবলিক-কী
ডিরেক্টরির উপর আস্থা ধরে নেওয়া হয়; ডেমো রোল প্রাতিষ্ঠানিক পরিচয় নয়। আর বৈধ স্বাক্ষর
লেখকত্ব প্রমাণ করে, PDF কন্টেন্ট নিরাপদ তা নয়।

### 13. How does the controller tell tampering apart from an outage or a key change?
**English.** Only an integrity failure is called **Tampered**. That covers a
changed ciphertext, nonce, tag or header/AAD field, an altered wrapped key or key
block, a bad signature, or a stored record that no longer parses; nothing is
released. A missing sender key, a sender whose fingerprint or key version
differs from the pinned one, or a record addressed to someone else is
**Locked**. Storage being unreachable is **Unable to verify**. Pins are saved
per login in an HMAC-protected, owner-only file, so a key swap is caught even in
a later session. The live tests edit 20 different stored fields and check each
outcome.
**বাংলা.** শুধু অখণ্ডতা ভাঙলেই **Tampered** বলা হয় — ciphertext, nonce, tag, হেডার/AAD,
wrapped key বা key block, স্বাক্ষর বদলালে বা রেকর্ড নষ্ট হলে; তখন কোনো বাইট দেওয়া হয় না।
প্রেরকের কী না থাকলে, পিন করা fingerprint বা key version বদলালে, বা অন্যের রেকর্ড হলে
**Locked**। স্টোরেজ বন্ধ থাকলে **Unable to verify**। পিন প্রতি লগইনে HMAC-সুরক্ষিত, শুধু
মালিক-পাঠযোগ্য ফাইলে থাকে, তাই পরের সেশনেও কী বদল ধরা পড়ে। লাইভ টেস্টে ২০টি ভিন্ন
ফিল্ড বদলে প্রতিটির ফল যাচাই করা হয়।
